"""Command line.

    change-intel assess --repo PATH --base REF --head REF [--model none|qwen3:8b|claude-sonnet-5-5]
                        [--out assessment.json] [--summary summary.md] [--meta meta.json]
    change-intel assess --diff change.patch [--repo PATH] ...
    change-intel check --model qwen3:8b       # is the model reachable?
    change-intel serve [--port 8000] [--models qwen3:8b,...]   # web platform (needs the [web] extra)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .change import Change
from .config import load_settings, risk_rank
from .engine import assess_change
from .llm import LLMError, provider_for


def render_summary(a: dict, meta: dict) -> str:
    """Short Markdown for a CI job summary (the PR comment is rendered by ci/render_comment.py)."""
    lines = [f"### change-intel: risk **{a['risk_level']}** (floor {a['deterministic_floor']})", ""]
    lines.append(f"Security-relevant: {'yes' if a['security_relevant'] else 'no'} · "
                 f"human review: {'required' if a['human_review'] else 'not required'} · model: `{a['model']}`")
    if a["categories"]:
        lines.append("")
        lines.append("Categories: " + ", ".join(f"`{c['name']}`" for c in a["categories"]))
    lines += ["", a["explanation"], ""]
    lines.append("Baseline tests: " + ", ".join(f"`{t}`" for t in a["tests"]["baseline"]))
    if a["tests"]["added"]:
        lines.append("")
        lines.append("Added tests:")
        lines += [f"- `{t['id']}`: {t['reason']}" for t in a["tests"]["added"]]
    if a["errors"]:
        lines += ["", "Errors:"] + [f"- {e}" for e in a["errors"]]
    u = meta.get("usage", {})
    if u.get("input_tokens"):
        lines += ["", f"Tokens: {u.get('input_tokens', 0)} in / {u.get('output_tokens', 0)} out"
                      + (f", ${u['cost_usd']:.4f}" if u.get("cost_usd") else "")]
    return "\n".join(lines) + "\n"


def render_text(a: dict) -> str:
    out = [f"risk {a['risk_level']} (floor {a['deterministic_floor']}), relevant={a['security_relevant']}, "
           f"human_review={a['human_review']}, model={a['model']}"]
    for c in a["categories"]:
        out.append(f"  {c['name']} ({c['confidence']:.1f})")
        for e in c["evidence"][:3]:
            out.append(f"    {e['file']}{':' + e['lines'] if e.get('lines') else ''}  {e['why'][:120]}")
    out.append("  " + a["explanation"])
    out.append("  tests: " + ", ".join(a["tests"]["baseline"] + [t["id"] for t in a["tests"]["added"]]))
    for e in a["errors"]:
        out.append(f"  error: {e}")
    return "\n".join(out)


def _write(path: str | None, text: str) -> None:
    if path:
        p = Path(path)
        if p.parent and not p.parent.exists():
            p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def cmd_assess(args) -> int:
    s = load_settings(Path(args.config) if args.config else None)
    if args.policy:
        s.policy_file = Path(args.policy).resolve()
    if args.rules:
        s.rules_dir = Path(args.rules).resolve()
    if args.no_semgrep:
        s.semgrep = False
    desc = ""
    if args.description:
        p = Path(args.description)
        desc = p.read_text(encoding="utf-8", errors="replace") if p.is_file() else args.description
    if args.diff:
        change = Change.from_diff(args.diff, args.repo, args.id, desc)
    elif args.repo and args.base and args.head:
        change = Change.from_git(args.repo, args.base, args.head, args.id, desc)
    else:
        print("give --diff FILE, or --repo with --base and --head", file=sys.stderr)
        return 2
    a, meta = assess_change(change, args.model, s)
    text = json.dumps(a, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        _write(args.out, text)
    if args.meta:
        _write(args.meta, json.dumps(meta, indent=2, ensure_ascii=False, default=str) + "\n")
    if args.summary:
        _write(args.summary, render_summary(a, meta))
    if args.text or args.out:
        print(render_text(a))
    else:
        sys.stdout.write(text)
    if args.fail_on and risk_rank(a["risk_level"]) >= risk_rank(args.fail_on):
        return 3
    return 0


def cmd_check(args) -> int:
    s = load_settings(Path(args.config) if args.config else None)
    try:
        p = provider_for(args.model, s.ollama, s.anthropic, s.openrouter)
        if p is None:
            print("model none: rules only, nothing to check")
            return 0
        r = p.chat("Reply with just: OK", [{"role": "user", "content": "ping"}], [])
        print(f"{p.name}: {r.text[:40]!r} ({r.usage})")
        return 0
    except LLMError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def cmd_serve(args) -> int:
    try:
        from .web.app import serve
    except ImportError:
        print("the web platform needs its extra: uv sync --extra web  (or pip install 'change-intel[web]')", file=sys.stderr)
        return 2
    models = [m.strip() for m in (args.models or "").split(",") if m.strip()]
    serve(args.host, args.port, models, args.db)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="change-intel", description="Security Change Intelligence Engine")
    ap.add_argument("--version", action="version", version=f"change-intel {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("assess", help="assess one change")
    a.add_argument("--repo")
    a.add_argument("--base")
    a.add_argument("--head")
    a.add_argument("--diff", help="unified diff file")
    a.add_argument("--id", help="change id (default: base..head or the patch name)")
    a.add_argument("--description", help="PR title/description: a file, or the text itself")
    a.add_argument("--model", default="none", help="none | <ollama model> | claude-sonnet-5-5 | ...")
    a.add_argument("--out", help="write assessment.json here")
    a.add_argument("--meta", help="write run metadata (tokens, cost, trace) here")
    a.add_argument("--summary", help="write a Markdown summary here")
    a.add_argument("--policy", help="test catalogue (default policy/tests.toml)")
    a.add_argument("--rules", help="rules directory (default rules/)")
    a.add_argument("--config", help="config.toml")
    a.add_argument("--no-semgrep", action="store_true")
    a.add_argument("--text", action="store_true", help="print a readable summary instead of JSON")
    a.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                   help="exit 3 when the risk is at least this level")
    a.set_defaults(fn=cmd_assess)

    c = sub.add_parser("check", help="check that a model answers")
    c.add_argument("--model", required=True)
    c.add_argument("--config")
    c.set_defaults(fn=cmd_check)

    w = sub.add_parser("serve", help="run the web platform")
    w.add_argument("--host", default="127.0.0.1", help="default 127.0.0.1 (this machine only)")
    w.add_argument("--port", type=int, default=8000)
    w.add_argument("--models", default="", help="comma-separated models users may pick, besides rules only")
    w.add_argument("--db", help="SQLite file (default .web/changes.db)")
    w.set_defaults(fn=cmd_serve)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
