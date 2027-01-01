"""Model providers behind one small interface.

    provider.chat(system, messages, tools) -> Reply

Messages use a neutral format that each provider converts:
    {"role": "user", "content": str}
    {"role": "assistant", "text": str, "tool_calls": [{"id", "name", "arguments"}], "raw": <provider data>}
    {"role": "tool", "results": [{"id", "name", "content": str, "is_error": bool}]}
Tools: [{"name", "description", "parameters": <JSON schema>}].

Providers: ollama (local), anthropic (Claude API), openrouter (hosted open-weight models), fake (tests). "none" means no model at all.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

from .config import PROJECT_DIR, AnthropicSettings, OllamaSettings, OpenRouterSettings


class LLMError(RuntimeError):
    pass


class ToolCallParseError(LLMError):
    """The model wrote a tool call that is not valid JSON (Ollama answers HTTP 500)."""


class Refusal(LLMError):
    pass


@dataclass
class Reply:
    text: str = ""
    tool_calls: list[dict] = field(default_factory=list)
    usage: dict = field(default_factory=dict)  # input_tokens, output_tokens, cache_read, cache_write
    raw: Any = None
    stop: str = ""


class Provider(Protocol):
    name: str

    def chat(self, system: str, messages: list[dict], tools: list[dict]) -> Reply: ...


_MEMBER = threading.local()


def write_code(provider, system: str, messages: list[dict], command: str) -> Reply:
    """The reply that holds a code change. In the commands `openrouter.fix_thinking` lists the model reasons first
    (plan step 26.6); thinking that fails or leaves no text is asked again without it."""
    think = getattr(provider, "chat_thinking", None)
    if think is not None and command in (getattr(getattr(provider, "cfg", None), "fix_thinking", None) or []):
        try:
            reply = think(system, messages)
            if reply.text and reply.stop != "length":
                return reply
        except LLMError:
            pass
    return provider.chat(system, messages, [])


class PairProvider:
    """Two (or more) models given as 'a+b' (plan step 9). It is one object, so callers and wrappers (the feature
    pack's recorder, the live suite's spies) handle it like any provider and see every call. Which model answers
    a call is set per thread with `member(i)`: the engine runs each member's assessment in its own thread and
    merges the verdicts. Outside a member context, calls go to the first model: commands that write code (depfix,
    mitigate) or answer one question (reach, check) use the pair's first model."""

    def __init__(self, members: list):
        self.members = list(members)
        self.pair_size = len(self.members)

    @staticmethod
    def member(i: int | None) -> None:
        _MEMBER.i = i

    def _cur(self):
        i = getattr(_MEMBER, "i", None)
        return self.members[i if i is not None and 0 <= i < len(self.members) else 0]

    @property
    def name(self) -> str:
        i = getattr(_MEMBER, "i", None)
        return self._cur().name if i is not None else "+".join(m.name for m in self.members)

    def member_name(self, i: int) -> str:
        return self.members[i].name

    def chat(self, system: str, messages: list[dict], tools: list[dict]) -> Reply:
        return self._cur().chat(system, messages, tools)

    def structured(self, system: str, messages: list[dict], schema: dict) -> Reply:
        cur = self._cur()
        if not hasattr(cur, "structured"):
            raise LLMError(f"{cur.name} cannot force JSON output")
        return cur.structured(system, messages, schema)

    def cost(self, usage: dict) -> float:
        cur = self._cur()
        return cur.cost(usage) if hasattr(cur, "cost") else 0.0

    def __getattr__(self, name):            # direct, small, num_ctx, context_chars, ... of the current member
        if name.startswith("__") or name in ("members", "pair_size"):
            raise AttributeError(name)
        return getattr(self._cur(), name)


def provider_for(model: str, ollama: OllamaSettings, anthropic: AnthropicSettings,
                 openrouter: OpenRouterSettings | None = None) -> Provider | None:
    """'none' -> None; 'claude-*' or 'anthropic:<id>' -> Claude API; 'openrouter:<vendor/model>' -> OpenRouter;
    'ollama:<name>' or anything else -> Ollama; 'a+b' -> a PairProvider of both (plan step 9)."""
    if model in ("", "none"):
        return None
    if "+" in model:
        parts = [m.strip() for m in model.split("+") if m.strip()]
        made = [provider_for(m, ollama, anthropic, openrouter) for m in parts]
        made = [p for p in made if p is not None]
        if len(made) == 1:
            return made[0]
        return PairProvider(made) if made else None
    if model.startswith("openrouter:"):
        return OpenRouterProvider(model.split(":", 1)[1], openrouter or OpenRouterSettings())
    if model.startswith("anthropic:"):
        return AnthropicProvider(model.split(":", 1)[1], anthropic)
    if model.startswith("claude-"):
        return AnthropicProvider(model, anthropic)
    if model.startswith("ollama:"):
        model = model.split(":", 1)[1]
    return OllamaProvider(model, ollama)


# =========================================================================== Ollama

_THINK = re.compile(r"<think>.*?</think>", re.DOTALL)
_TEXT_TOOL_CALL = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.DOTALL)


def _norm_args(args: Any) -> tuple[dict, str | None]:
    if isinstance(args, str):
        try:
            args = json.loads(args) if args.strip() else {}
        except json.JSONDecodeError as exc:
            return {}, f"arguments are not valid JSON ({exc.msg})"
    if args is None:
        return {}, None
    if not isinstance(args, dict):
        return {}, "arguments must be a JSON object"
    return args, None


class OllamaProvider:
    small = True  # small context: the agent sends less
    direct = True  # can force JSON output: the agent asks for the verdict directly, without a tool loop

    def __init__(self, model: str, cfg: OllamaSettings, client: httpx.Client | None = None):
        self.model = model
        self.name = model
        self.cfg = cfg
        self.base = cfg.url.rstrip("/")
        self.client = client or httpx.Client(timeout=cfg.timeout_seconds)
        # chars left for the conversation: ~3 chars/token, minus system prompt + tool schemas (~1.5K tokens)
        # and room for the answer
        self.context_chars = max(2000, (cfg.num_ctx - 1500 - 600) * 3)
        self.num_ctx = cfg.num_ctx

    def _convert(self, system: str, messages: list[dict]) -> list[dict]:
        out = [{"role": "system", "content": system}]
        for m in messages:
            if m["role"] == "user":
                out.append({"role": "user", "content": m["content"]})
            elif m["role"] == "assistant":
                msg: dict = {"role": "assistant", "content": m.get("text", "")}
                if m.get("tool_calls"):
                    msg["tool_calls"] = [{"function": {"name": c["name"], "arguments": c["arguments"]}}
                                         for c in m["tool_calls"]]
                out.append(msg)
            elif m["role"] == "tool":
                for r in m["results"]:
                    out.append({"role": "tool", "content": r["content"], "tool_name": r["name"]})
                if m.get("note"):
                    out.append({"role": "user", "content": m["note"]})
        return out

    def _post(self, system: str, messages: list[dict], **extra) -> dict:
        """One /api/chat request (`extra`: tools or format); the decoded JSON answer."""
        options: dict = {"num_ctx": self.cfg.num_ctx, "temperature": self.cfg.temperature,
                         "num_predict": self.cfg.num_predict}
        if self.cfg.num_gpu is not None:
            options["num_gpu"] = self.cfg.num_gpu
        payload = {"model": self.model, "messages": self._convert(system, messages), "stream": False,
                   "think": self.cfg.think, "options": options, **extra}
        try:
            resp = self.client.post(f"{self.base}/api/chat", json=payload)
        except httpx.HTTPError as exc:
            raise LLMError(f"cannot reach Ollama at {self.base} ({exc}). Is Ollama running?") from None
        if resp.status_code != 200:
            if "tools" in extra and "error parsing tool call" in resp.text:
                raise ToolCallParseError(f"Ollama could not parse the model's tool call: {resp.text[:300]}")
            raise LLMError(f"Ollama returned HTTP {resp.status_code}: {resp.text[:300]}")
        return resp.json()

    @staticmethod
    def _usage(data: dict) -> dict:
        return {"input_tokens": data.get("prompt_eval_count") or 0, "output_tokens": data.get("eval_count") or 0}

    def chat(self, system: str, messages: list[dict], tools: list[dict]) -> Reply:
        data = self._post(system, messages, tools=[{"type": "function", "function": t} for t in tools])
        msg = data.get("message") or {}
        text = _THINK.sub("", msg.get("content") or "").strip()
        raw_calls = msg.get("tool_calls") or []
        if not raw_calls:  # some models write the call as text
            for blob in _TEXT_TOOL_CALL.findall(text):
                try:
                    raw_calls.append(json.loads(blob))
                except json.JSONDecodeError:
                    pass
            text = _TEXT_TOOL_CALL.sub("", text).strip()
        calls = []
        for i, item in enumerate(raw_calls):
            fn = item.get("function", item) if isinstance(item, dict) else {}
            args, err = _norm_args(fn.get("arguments", {}))
            call = {"id": f"call_{len(messages)}_{i}", "name": str(fn.get("name", "")).strip(), "arguments": args}
            if err:
                call["error"] = err
            calls.append(call)
        return Reply(text, calls, self._usage(data), None, "tool_use" if calls else "end_turn")

    def structured(self, system: str, messages: list[dict], schema: dict) -> Reply:
        """One reply with no tools, constrained to JSON matching `schema` (Ollama `format`).
        Used as a last resort when a small model will not call submit_assessment."""
        data = self._post(system, messages, format=schema)
        text = _THINK.sub("", (data.get("message") or {}).get("content") or "").strip()
        return Reply(text, [], self._usage(data), None, "end_turn")


# =========================================================================== Claude API

class AnthropicProvider:
    """Claude via the official SDK (`uv sync --extra anthropic`). Key from ANTHROPIC_API_KEY (or an `ant` profile)."""

    small = False

    def __init__(self, model: str, cfg: AnthropicSettings, client: Any = None):
        self.model = model
        self.name = model
        self.cfg = cfg
        if client is None:
            try:
                import anthropic
            except ImportError:
                raise LLMError("the anthropic package is not installed: run `uv sync --extra anthropic`") from None
            client = anthropic.Anthropic(timeout=cfg.timeout_seconds, max_retries=3)
        self.client = client

    def _convert(self, messages: list[dict]) -> list[dict]:
        out = []
        for m in messages:
            if m["role"] == "user":
                out.append({"role": "user", "content": m["content"]})
            elif m["role"] == "assistant":
                if m.get("raw") is not None:
                    out.append({"role": "assistant", "content": m["raw"]})  # unchanged, thinking blocks included
                else:
                    blocks: list[dict] = [{"type": "text", "text": m["text"]}] if m.get("text") else []
                    blocks += [{"type": "tool_use", "id": c["id"], "name": c["name"], "input": c["arguments"]}
                               for c in m.get("tool_calls", [])]
                    out.append({"role": "assistant", "content": blocks})
            elif m["role"] == "tool":
                out.append({"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": r["id"], "content": r["content"],
                     **({"is_error": True} if r.get("is_error") else {})} for r in m["results"]]
                    + ([{"type": "text", "text": m["note"]}] if m.get("note") else [])})
        if out and out[-1]["role"] == "user" and isinstance(out[-1]["content"], list):
            # cache the conversation so far: each turn re-reads the previous ones at the cache price
            last = out[-1]["content"][-1]
            out[-1]["content"][-1] = {**last, "cache_control": {"type": "ephemeral"}}
        return out

    def chat(self, system: str, messages: list[dict], tools: list[dict]) -> Reply:
        api_tools = [{"name": t["name"], "description": t["description"], "input_schema": t["parameters"]}
                     for t in tools]
        if api_tools:
            api_tools[-1] = {**api_tools[-1], "cache_control": {"type": "ephemeral"}}
        kwargs: dict = dict(
            model=self.model, max_tokens=self.cfg.max_tokens,
            system=[{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
            tools=api_tools, messages=self._convert(messages),
            output_config={"effort": self.cfg.effort},
        )
        try:
            if self.cfg.fallbacks:
                resp = self.client.beta.messages.create(
                    betas=["server-side-fallback-2026-07-01"], extra_body={"fallbacks": "default"}, **kwargs)
            else:
                resp = self.client.messages.create(**kwargs)
        except Exception as exc:  # SDK errors: keep the type name, never the request body
            raise LLMError(f"Claude API error: {type(exc).__name__}: {str(exc)[:300]}") from None
        if resp.stop_reason == "refusal":
            raise Refusal(f"the model declined (refusal: {getattr(resp, 'stop_details', None)})")
        text = "".join(b.text for b in resp.content if b.type == "text").strip()
        calls = []
        for b in resp.content:
            if b.type == "tool_use":
                args, err = _norm_args(b.input)
                call = {"id": b.id, "name": b.name, "arguments": args}
                if err:
                    call["error"] = err
                calls.append(call)
        u = resp.usage
        usage = {"input_tokens": u.input_tokens or 0, "output_tokens": u.output_tokens or 0,
                 "cache_read": getattr(u, "cache_read_input_tokens", 0) or 0,
                 "cache_write": getattr(u, "cache_creation_input_tokens", 0) or 0}
        raw = [b.model_dump(exclude_none=True) if hasattr(b, "model_dump") else b for b in resp.content]
        return Reply(text, calls, usage, raw, resp.stop_reason or "")

    def cost(self, usage: dict) -> float:
        p = self.cfg.prices.get(self.model)
        if not p:
            return 0.0
        return round((usage.get("input_tokens", 0) * p[0] + usage.get("output_tokens", 0) * p[1]
                      + usage.get("cache_write", 0) * p[2] + usage.get("cache_read", 0) * p[3]) / 1e6, 6)


def has_anthropic_credentials() -> bool:
    return bool((os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN") or "").strip())


# =========================================================================== OpenRouter

def openrouter_key(env_file: Path | None = None) -> str:
    """OPENROUTER_API_KEY from the environment, else from change-intel/.env (git-ignored). Never logged."""
    key = (os.environ.get("OPENROUTER_API_KEY") or "").strip()
    if key:
        return key
    f = env_file or (PROJECT_DIR / ".env")
    if f.is_file():
        for line in f.read_text(encoding="utf-8").splitlines():
            name, sep, value = line.partition("=")
            if sep and name.strip() == "OPENROUTER_API_KEY":
                return value.strip().strip('"').strip("'")
    return ""


class OpenRouterProvider:
    """OpenAI-style /chat/completions on OpenRouter. Large context, so the agent uses the normal budget."""

    small = False
    direct = True  # can force JSON output: the agent asks for the verdict directly, without a tool loop

    def __init__(self, model: str, cfg: OpenRouterSettings, client: httpx.Client | None = None,
                 key: str | None = None):
        self.model = model
        self.name = f"openrouter:{model}"
        self.cfg = cfg
        self.key = key if key is not None else openrouter_key()
        if not self.key:
            raise LLMError("no OpenRouter key: set OPENROUTER_API_KEY or put it in change-intel/.env")
        self.client = client or httpx.Client(timeout=cfg.timeout_seconds)
        self.base = cfg.url.rstrip("/")

    @staticmethod
    def _convert(system: str, messages: list[dict]) -> list[dict]:
        out: list[dict] = [{"role": "system", "content": system}]
        for m in messages:
            if m["role"] == "user":
                out.append({"role": "user", "content": m["content"]})
            elif m["role"] == "assistant":
                msg: dict = {"role": "assistant", "content": m.get("text", "") or ""}
                if m.get("tool_calls"):
                    msg["tool_calls"] = [{"id": c["id"], "type": "function",
                                          "function": {"name": c["name"], "arguments": json.dumps(c["arguments"])}}
                                         for c in m["tool_calls"]]
                out.append(msg)
            elif m["role"] == "tool":
                for r in m["results"]:
                    out.append({"role": "tool", "tool_call_id": r["id"], "content": r["content"]})
                if m.get("note"):
                    out.append({"role": "user", "content": m["note"]})
        return out

    def _post(self, payload: dict, timeout: float | None = None) -> dict:
        extra = {"timeout": timeout} if timeout else {}
        headers = {"Authorization": f"Bearer {self.key}", "Content-Type": "application/json",
                   "X-Title": "change-intel"}
        last = ""
        for attempt in range(self.cfg.retries + 1):
            if attempt:
                time.sleep(min(30, 2 ** attempt))
            try:
                resp = self.client.post(f"{self.base}/chat/completions", json=payload, headers=headers, **extra)
            except httpx.HTTPError as exc:
                last = f"cannot reach OpenRouter ({type(exc).__name__})"
                continue
            if resp.status_code == 200:
                try:
                    data = resp.json()
                except ValueError:
                    last = "OpenRouter sent a reply that is not JSON"
                    continue
                err = data.get("error")
                if err and not data.get("choices"):
                    last = f"OpenRouter error: {str(err)[:300]}"
                    code = err.get("code") if isinstance(err, dict) else None
                    if code in (429, 500, 502, 503, 504):
                        continue
                    raise LLMError(last)
                return data
            last = f"OpenRouter returned HTTP {resp.status_code}: {resp.text[:300]}"
            if resp.status_code not in (408, 429, 500, 502, 503, 504):
                raise LLMError(last)
        raise LLMError(last)

    def _payload(self, system: str, messages: list[dict]) -> dict:
        return {"model": self.model, "messages": self._convert(system, messages),
                "max_tokens": self.cfg.max_tokens, "temperature": self.cfg.temperature,
                "reasoning": {"enabled": bool(self.cfg.reasoning)}, "usage": {"include": True}}

    def structured_thinking(self, system: str, messages: list[dict], schema: dict) -> Reply:
        """`structured`, but the model reasons first (whatever `reasoning` says for the other questions)."""
        return self.structured(system, messages, schema, think=True)

    def structured(self, system: str, messages: list[dict], schema: dict, think: bool = False) -> Reply:
        """One reply with no tools, constrained to JSON matching `schema` (OpenAI-style `response_format`).
        `require_parameters` makes OpenRouter pick only a provider that honours it, so the constraint is
        never silently dropped."""
        payload = self._payload(system, messages)
        if think:
            payload["reasoning"] = dict(self.cfg.thinking.get(self.model, {"effort": "low"}))
            payload["max_tokens"] = self.cfg.thinking_max_tokens
        payload["response_format"] = {"type": "json_schema",
                                      "json_schema": {"name": "answer", "strict": False, "schema": schema}}
        payload["provider"] = {"require_parameters": True}
        return self._reply(self._post(payload, self.cfg.thinking_timeout_seconds if think else None), messages)

    def chat(self, system: str, messages: list[dict], tools: list[dict]) -> Reply:
        payload = self._payload(system, messages)
        if tools:
            payload["tools"] = [{"type": "function", "function": t} for t in tools]
        return self._reply(self._post(payload), messages)

    def chat_thinking(self, system: str, messages: list[dict]) -> Reply:
        """`chat` without tools, but the model reasons first."""
        payload = self._payload(system, messages)
        payload["reasoning"] = dict(self.cfg.thinking.get(self.model, {"effort": "low"}))
        payload["max_tokens"] = self.cfg.thinking_max_tokens
        return self._reply(self._post(payload, self.cfg.thinking_timeout_seconds), messages)

    @staticmethod
    def _reply(data: dict, messages: list[dict]) -> Reply:
        choice = (data.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        text = _THINK.sub("", msg.get("content") or "").strip()
        calls = []
        for i, item in enumerate(msg.get("tool_calls") or []):
            fn = item.get("function") or {}
            args, err = _norm_args(fn.get("arguments", {}))
            call = {"id": item.get("id") or f"call_{len(messages)}_{i}", "name": str(fn.get("name", "")).strip(),
                    "arguments": args}
            if err:
                call["error"] = err
            calls.append(call)
        u = data.get("usage") or {}
        usage = {"input_tokens": u.get("prompt_tokens") or 0, "output_tokens": u.get("completion_tokens") or 0,
                 "reasoning_tokens": (u.get("completion_tokens_details") or {}).get("reasoning_tokens") or 0}
        if u.get("cost") is not None:
            usage["cost_usd"] = float(u["cost"])
        if data.get("provider"):
            usage["provider"] = str(data["provider"])[:60]   # which hosting provider answered
        return Reply(text, calls, usage, None, "tool_use" if calls else (choice.get("finish_reason") or "end_turn"))

    def cost(self, usage: dict) -> float:
        if usage.get("cost_usd") is not None:     # the provider's own price, a reported 0.0 included
            return round(usage["cost_usd"], 6)
        p = self.cfg.prices.get(self.model)
        if not p:
            return 0.0
        return round((usage.get("input_tokens", 0) * p[0] + usage.get("output_tokens", 0) * p[1]) / 1e6, 6)


# =========================================================================== tests

class FakeProvider:
    """Replays scripted replies. Each item: a Reply, a dict {"text", "tool_calls"}, or an Exception."""

    small = False
    direct = False  # tests of the direct mode set this

    def __init__(self, replies: list, name: str = "fake"):
        self.replies = list(replies)
        self.name = name
        self.requests: list[dict] = []

    def chat(self, system: str, messages: list[dict], tools: list[dict]) -> Reply:
        self.requests.append({"system": system, "messages": [dict(m) for m in messages], "tools": tools})
        if not self.replies:
            raise LLMError("FakeProvider has no scripted replies left")
        r = self.replies.pop(0)
        if isinstance(r, Exception):
            raise r
        if isinstance(r, Reply):
            return r
        calls = []
        for i, c in enumerate(r.get("tool_calls", [])):
            args, err = _norm_args(c.get("arguments", {}))
            call = {"id": c.get("id", f"f{len(self.requests)}_{i}"), "name": c["name"], "arguments": args}
            if err:
                call["error"] = err
            calls.append(call)
        return Reply(r.get("text", ""), calls, r.get("usage", {"input_tokens": 10, "output_tokens": 5}),
                     None, "tool_use" if calls else "end_turn")

    def structured(self, system: str, messages: list[dict], schema: dict) -> Reply:
        """Scripted JSON reply (the next item's "text"), like OllamaProvider.structured."""
        r = self.chat(system, messages, [])
        self.requests[-1]["format"] = schema
        return r
