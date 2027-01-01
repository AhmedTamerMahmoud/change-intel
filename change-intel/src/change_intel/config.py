"""Settings: defaults here, overridable by change-intel/config.toml and CLI flags."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[2]  # change-intel/
RULES_DIR = PROJECT_DIR / "rules"
POLICY_FILE = PROJECT_DIR / "policy" / "tests.toml"
CONFIG_FILE = PROJECT_DIR / "config.toml"

RISKS = ("none", "low", "medium", "high", "critical")
CATEGORIES = (
    "authentication", "authorization", "data_access", "input_handling", "crypto_secrets",
    "dependencies", "infrastructure_iac", "containers", "ci_cd_pipeline", "security_config",
    "logging_errors",
)
SCHEMA_VERSION = 1
# What the change does to security, as the model reports it (submit_assessment.change_type).
CHANGE_TYPES = ("weakens_control", "security_fix", "security_neutral", "not_security")
# Change types that set the risk to at least medium (a security fix must be reviewed and its tests re-run).
REVIEW_CHANGE_TYPES = ("weakens_control", "security_fix")


def risk_rank(level: str) -> int:
    return RISKS.index(level) if level in RISKS else 0


def max_risk(*levels: str) -> str:
    return max(levels, key=risk_rank) if levels else "none"


@dataclass
class OllamaSettings:
    url: str = "http://localhost:11434"
    num_ctx: int = 4096               # qwen3:8b fully on a 6 GB GPU only fits with a 4K context
    num_gpu: int | None = 99          # all layers on the GPU; None = let Ollama decide
    num_predict: int = 2048
    temperature: float = 0.1
    think: bool | str = False
    timeout_seconds: float = 300.0


@dataclass
class AnthropicSettings:
    max_tokens: int = 16000
    effort: str = "medium"            # low | medium | high (cost vs depth)
    fallbacks: bool = True            # server-side fallback model on a refusal
    timeout_seconds: float = 300.0
    # USD per million tokens: input, output, cache write, cache read
    prices: dict = field(default_factory=lambda: {
        "claude-sonnet-5-5": (2.0, 10.0, 2.5, 0.2),
        "claude-opus-5-5": (4.0, 20.0, 5.0, 0.2),
        "claude-haiku-5-5": (0.1, 0.5, 0.125, 0.01),
    })


@dataclass
class OpenRouterSettings:
    """OpenRouter (OpenAI-compatible API, many open-weight models). Key: OPENROUTER_API_KEY or change-intel/.env."""
    url: str = "https://openrouter.ai/api/v1"
    max_tokens: int = 4096
    temperature: float = 0.1
    reasoning: bool = False           # off: hidden reasoning tokens are billed as output
    timeout_seconds: float = 90.0     # a normal answer takes 10-30 s; a stuck request is retried sooner
    # The commands in which the model thinks before it writes a code change (plan step 26.6): mitigations went from 13 to 15
    # of 15; "depfix" is not measured yet
    fix_thinking: list = field(default_factory=lambda: ["mitigate"])
    # the QA question only (`structured_thinking`): room for the thinking, and how much of it per model
    thinking_max_tokens: int = 12000
    thinking_timeout_seconds: float = 150.0
    thinking: dict = field(default_factory=lambda: {"google/gemma-4-31b-it": {"enabled": True}})   # others: {"effort": "low"}
    retries: int = 3                  # on HTTP 429 / 5xx / timeouts, with backoff
    # USD per million tokens (input, output), used only when OpenRouter does not report the cost
    prices: dict = field(default_factory=lambda: {
        "google/gemma-4-31b-it": (0.20, 0.40),
        "qwen/qwen3.8-27b": (0.04, 1.35),          # the default pair's second model (OpenRouter list price, 12 Dec)
        "qwen/qwen4-35b-a3b": (0.02, 0.15),        # the third voice: security question and manual QA scores
        "z-ai/glm-4.7": (0.60, 2.20),
        "z-ai/glm-4.6": (0.50, 2.00),
        "qwen/qwen3-235b-a22b-2507": (0.14, 0.80),
        "openai/gpt-oss-120b": (0.15, 0.60),
        "qwen/qwen3-30b-a3b-instruct-2507": (0.10, 0.30),
    })


@dataclass
class AgentSettings:
    max_steps: int = 8                # model turns before it must submit
    # A category only the model names (no rule signal behind it) is kept when the model's confidence is at
    # least this. Signal categories are always kept. 0 keeps every model category.
    min_model_category_confidence: float = 0.8
    # Providers that can force JSON output (Ollama): the engine feeds the diff, the model answers once in JSON
    # constrained to the verdict schema, with no tool loop. Long diffs are read in parts first (one short note
    # per part). False = always use the tool loop.
    direct_verdict: bool = True
    small_direct_diff_chars: int = 5000   # diff budget of one direct request (no tool schemas in the prompt)
    max_diff_parts: int = 8               # parts read of a long diff; later files (tests, docs) are left out
    # When only the model's "security fix" label would raise a change to medium (no rule signal, and the model's
    # own risk is below medium), ask one narrow second question: does the diff show a security control being
    # added or corrected? "No" drops the label. Needs a provider that can force JSON output.
    confirm_fix_label: bool = True
    # After the verdict, one focused question for a change the model found security-relevant: which of the 11
    # areas do the changed lines touch? Each area must quote a changed line that exists in the diff. Adds
    # areas only (the verdict's own categories stay); the guard still decides what is reported. Needs a
    # provider that can force JSON output.
    classify_areas: bool = False
    # Plan step 11: one focused question about only these areas, for a security-relevant change that does not name
    # them yet; each must quote a changed line (checked against the diff). For areas models leave out (on dev:
    # crypto_secrets and logging_errors were never named wrongly but often missed). [] = off.
    focus_areas: list = field(default_factory=list)
    # Plan step 12.3: when the (merged) verdict is a fix / weakening rated medium, or two models are one level apart
    # at medium or above, ask each model one narrow question: who reaches the changed code, past which check. Any
    # answer "high" raises the risk to high (the guard only raises). Never asked below medium (no new false alarms).
    borderline_question: bool = False
    # Plan step 26.7: for a change the rules send to a pentester, one more question writes what to try at each place. Off
    # until measured. `pentest_cut`: a mean score under it moves an unbacked `required` to `consider` (0 = never).
    pentest_model: bool = False
    pentest_cut: int = 0
    # Plan step 27.2: one question of its own for every code change, whatever its risk, to these models (only when the run uses
    # them, and only hosted ones); the mean `need` score can raise the pentest level and add a place. Empty = off. `pentest_lower_under` (step 27.3, 0 = never):
    # under it a `required` becomes `consider`, except at high risk or with a fixed text / AST signal behind it.
    pentest_scorers: list = field(default_factory=lambda: ["qwen/qwen4-35b-a3b"])
    pentest_consider_at: float = 40.0
    pentest_require_at: float = 60.0
    pentest_lower_under: float = 25.0
    # Step 30.1, off: a score from here would be enough for `required` when the answers agree on the danger. At 40 it found 10
    # points more on practice cases but only 3 on the hidden `holdout9` (the plan asked for 8).
    pentest_agree_at: float = 0.0
    pentest_asks: int = 3             # step 29.2: how often each of them is asked, at the same time; the mean counts
    hole_raises_at: float = 40.0      # steps 28.1 / 29.2: a mean of `hole` and `need` from here raises a lower risk to medium (0 = never)
    # Step 29.3, off: a "security fix" only the models see, with `hole` and `closed` under this, would go to low. Measured at
    # 20: false alarms 13.5 -> 7.8% on new practice changes, but detection lost 1.9 points (limit 1).
    fix_confirm_at: float = 0.0
    # One extra model question that may only ADD to the rules' manual QA triage (plan step 20). On since the team's
    # 20.4 decision (14 Dec 2026); asked only when a model runs (rules only: no question).
    qa_model: bool = True
    qa_model_max_level: str = "consider"   # highest QA level the models may raise to (the senior, or all of them without one). Plan step 20.3:
                                           # "required" from the models was right 39% of the time on qa_dev
    # Plan step 25.1: the code around the change and where the changed names are used, for the QA question only (needs a
    # repository; at most about this many characters; 0 = off). Small (4K) models never get it.
    # Hosted models that think before they answer the security question (not the notes on a long diff): a list of OpenRouter
    # model ids, or true for every model. Plan step 26.1: thinking on for the whole default pair missed its bar on dev. Plan
    # step 26.3: the third voice thinks.
    security_thinking: bool | list = field(default_factory=lambda: ["qwen/qwen4-35b-a3b"])
    text_models: int = 2              # with three or more models, how many write the QA / pentest text (the first ones)
    qa_thinking: bool = True          # hosted models think before they answer the QA question (plan step 25.2)
    qa_senior: bool = True            # then the first model checks both answers against the code and writes the final one
    qa_context_chars: int = 9000
    # Plan step 25.8: the level comes from scores first (0-100: any manual look, a full test), averaged over these models and
    # compared with fixed cut-offs; the text is written after. Used only when the assessment runs on OpenRouter with models
    # of this panel: the cut-offs were fitted for it and mean nothing for another model. {model: weight}; empty = off
    qa_panel: dict = field(default_factory=lambda: {
        "google/gemma-4-31b-it": 1.0, "qwen/qwen3.8-27b": 1.0, "qwen/qwen4-35b-a3b": 1.0})
    qa_need_at: float = 35.0                # refitted on all 179 practice cases (1 Jan 2027)
    qa_must_at: float = 60.0
    qa_panel_max_level: str = "required"    # the panel's "required" was right in 96 of 106 runs; `qa_model_max_level` holds without it
    tool_output_chars: int = 6000     # cap per tool result
    inline_diff_chars: int = 12000    # diffs up to this size go in the first message
    # Direct mode, large models: the enclosing function of each changed block (NEW version) and the file's imports,
    # at most this many characters (plan step 10). 0 = off (the default: on dev it gave no gain, step 10.2; set e.g.
    # 6000 in config.toml to try it). Small (4K) models never get it.
    context_chars: int = 0
    max_signals_in_prompt: int = 40
    # Small local models get a smaller budget (a 4K context is ~12K characters in total).
    small_tool_output_chars: int = 2000
    small_inline_diff_chars: int = 3500
    small_max_signals_in_prompt: int = 12


@dataclass
class Settings:
    rules_dir: Path = RULES_DIR
    policy_file: Path = POLICY_FILE
    semgrep: bool = True              # run rules/semgrep on changed files when semgrep is installed
    ast_pairing: bool = False         # plan step 16.2: a text hit its AST twin did not confirm stops setting the floor (off until measured on new code)
    ollama: OllamaSettings = field(default_factory=OllamaSettings)
    anthropic: AnthropicSettings = field(default_factory=AnthropicSettings)
    openrouter: OpenRouterSettings = field(default_factory=OpenRouterSettings)
    agent: AgentSettings = field(default_factory=AgentSettings)


class ConfigError(ValueError):
    """A config file that cannot be used (missing, not TOML, unknown setting): the CLI reports it and exits 2."""


def _apply(obj, data: dict) -> None:
    names = {f.name for f in fields(obj)}
    for k, v in data.items():
        if k not in names:
            raise ConfigError(f"config.toml: unknown setting {k!r} in {type(obj).__name__}")
        cur = getattr(obj, k)
        if hasattr(cur, "__dataclass_fields__") and isinstance(v, dict):
            _apply(cur, v)
        elif isinstance(cur, Path):
            setattr(obj, k, (PROJECT_DIR / v).resolve())
        else:
            setattr(obj, k, v)


def load_settings(path: Path | None = None) -> Settings:
    s = Settings()
    p = path or CONFIG_FILE
    if path is not None and not p.is_file():     # a mistyped --config must not silently mean "defaults"
        raise ConfigError(f"config file not found: {p}")
    if p.is_file():
        try:
            data = tomllib.loads(p.read_text(encoding="utf-8"))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
            raise ConfigError(f"{p.name}: not valid TOML ({exc})") from exc
        _apply(s, data)
    return s
