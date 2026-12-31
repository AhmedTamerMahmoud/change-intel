"""Command line.

    change-intel assess --repo PATH --base REF --head REF [--model none|qwen3:8b|claude-sonnet-5-5]
                        [--out assessment.json] [--summary summary.md] [--meta meta.json]
    change-intel assess --diff change.patch [--repo PATH] ...
    change-intel check --model qwen3:8b       # is the model reachable?
    change-intel advisory-pack build --out pack/ | verify --pack pack/   # offline OSV data (advisory_pack.py)
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from . import __version__
from .change import Change
from .config import ConfigError, load_settings, risk_rank
from .engine import assess_change
from .llm import LLMError, PairProvider, provider_for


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
    try:
        if args.diff:
            change = Change.from_diff(args.diff, args.repo, args.id, desc)
        elif args.repo and args.base and args.head:
            change = Change.from_git(args.repo, args.base, args.head, args.id, desc)
        else:
            print("give --diff FILE, or --repo with --base and --head", file=sys.stderr)
            return 2
    except OSError as exc:
        print(f"error: cannot read the change: {exc}", file=sys.stderr)
        return 2
    except subprocess.CalledProcessError as exc:
        print(f"error: git failed: {(exc.stderr or b'').decode('utf-8', 'replace').strip()[:300]}", file=sys.stderr)
        return 2
    # Plan step 25.1: the pull request's title and description, for the manual QA question only. An environment variable,
    # not an option: an older engine image ignores it, where an unknown option would fail the run.
    pr_text = os.environ.get("CHANGE_INTEL_QA_PR_TEXT", "")
    if pr_text and Path(pr_text).is_file():
        change.qa_description = Path(pr_text).read_text(encoding="utf-8", errors="replace")[:4000]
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
        members = getattr(p, "members", None)
        if not members:
            r = p.chat("Reply with just: OK", [{"role": "user", "content": "ping"}], [])
            print(f"{p.name}: {r.text[:40]!r} ({r.usage})")
            return 0
        failed = 0                                   # a pair: ask every member, not only the first
        for i in range(len(members)):
            PairProvider.member(i)
            try:
                r = p.chat("Reply with just: OK", [{"role": "user", "content": "ping"}], [])
                print(f"{p.member_name(i)}: {r.text[:40]!r} ({r.usage})")
            except LLMError as exc:
                failed += 1
                print(f"{p.member_name(i)}: error: {exc}", file=sys.stderr)
            finally:
                PairProvider.member(None)
        return 1 if failed else 0
    except LLMError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def cmd_merge_check(args) -> int:
    from .merge_check import MergeCheckError, check_merge, render_markdown, render_text
    s = load_settings(Path(args.config) if args.config else None)
    if args.no_semgrep:
        s.semgrep = False
    try:
        r = check_merge(args.repo, args.a, args.b, model=args.model, settings=s, test_cmd=args.test_cmd,
                        test_timeout=args.test_timeout, present_state=args.present_state)
    except MergeCheckError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(r, indent=2, ensure_ascii=False, default=str) + "\n"
    if args.out:
        _write(args.out, text)
    if args.summary:
        _write(args.summary, render_markdown(r))
    if args.text or args.out:
        print(render_text(r))
    else:
        sys.stdout.write(text)
    if args.fail_on and risk_rank(r["risk_level"]) >= risk_rank(args.fail_on):
        return 3
    return 0


def cmd_depfix(args) -> int:
    from . import depfix
    s = load_settings(Path(args.config) if args.config else None)
    try:
        stages = [depfix.parse_stage(x) for x in args.stage]
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    provider = None
    if args.model != "none":
        try:
            provider = provider_for(args.model, s.ollama, s.anthropic, s.openrouter)
        except LLMError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    r = depfix.run_depfix(args.repo, args.package, stages=stages, to=args.to, fixed_in=args.fixed_in,
                          provider=provider, max_repairs=args.max_repairs, timeout=args.timeout,
                          out_dir=args.out_dir, ecosystem=args.ecosystem,
                          whole_file_max_lines=args.whole_file_max_lines)
    if args.json:
        sys.stdout.write(json.dumps(r, indent=2, ensure_ascii=False, default=str) + "\n")
    else:
        print(depfix.render_text(r))
    return 0 if r["status"] == "verified" else 4


def cmd_reach(args) -> int:
    from . import reachability
    s = load_settings(Path(args.config) if args.config else None)
    provider = None
    if args.model != "none":
        try:
            provider = provider_for(args.model, s.ollama, s.anthropic, s.openrouter)
        except LLMError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    if args.all:
        r = reachability.analyze_all(args.repo, changed_since=args.changed_since, provider=provider,
                                     max_packages=args.max_packages, fix_commits=not args.no_fix_commits,
                                     model_adds_only=args.model_adds_only)
        text = json.dumps(r, indent=2, ensure_ascii=False, default=sorted) + "\n"
        if args.out:
            _write(args.out, text)
        if args.json:
            sys.stdout.write(text)
        else:
            print(f"{r['checked']} direct and {r.get('checked_transitive', 0)} transitive dependencies (lockfiles), "
                  f"{r.get('vulnerable', 0)} with known advisories")
            for p in r["packages"]:
                print(f"  {p['verdict']:22} {p['package']} {p['version']}" + (" (changed here)" if p["changed"] else "")
                      + (f" [transitive via {p.get('via') or '?'}]" if p.get("transitive") else "")
                      + (f"  {', '.join(p['sites'][:3])}" if p["sites"] else ""))
            for n in r["notes"]:
                print(f"  note: {n}")
        if r["status"] != "ok":
            return 2
        bad = [p for p in r["packages"] if p["verdict"] in ("reachable", "unknown")]
        return 3 if args.fail_on_reachable and bad else 0
    if not args.package:
        print("error: give --package, or --all", file=sys.stderr)
        return 2
    r = reachability.analyze(args.repo, args.package, ecosystem=args.ecosystem, version=args.version, provider=provider,
                             fix_commits=not args.no_fix_commits, model_adds_only=args.model_adds_only)
    if args.out:
        _write(args.out, json.dumps(r, indent=2, ensure_ascii=False, default=sorted) + "\n")
    if args.json:
        sys.stdout.write(json.dumps(r, indent=2, ensure_ascii=False, default=sorted) + "\n")
    else:
        print(reachability.render_text(r))
    if r["status"] != "ok":
        return 2
    return 3 if args.fail_on_reachable and r.get("verdict") in ("reachable", "unknown") else 0


def cmd_mitigate(args) -> int:
    from . import depfix, mitigate
    s = load_settings(Path(args.config) if args.config else None)
    try:
        stages = [depfix.parse_stage(x) for x in args.stage]
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.model == "none":
        print("error: a mitigation patch needs a model (--model)", file=sys.stderr)
        return 2
    try:
        provider = provider_for(args.model, s.ollama, s.anthropic, s.openrouter)
    except LLMError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    r = mitigate.run_mitigation(args.repo, args.package, stages=stages, provider=provider,
                                max_repairs=args.max_repairs, timeout=args.timeout, ecosystem=args.ecosystem,
                                out_dir=args.out_dir, whole_file_max_lines=args.whole_file_max_lines)
    if args.json:
        sys.stdout.write(json.dumps(r, indent=2, ensure_ascii=False, default=str) + "\n")
    else:
        print(mitigate.render_text(r))
    return 0 if r["status"] in ("mitigated", "guarded") else 4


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

    m = sub.add_parser("merge-check", help="find logic bugs that appear only when two branches are merged")
    m.add_argument("--repo", required=True)
    m.add_argument("--a", required=True, help="first branch / ref")
    m.add_argument("--b", required=True, help="second branch / ref")
    m.add_argument("--model", default="none")
    m.add_argument("--test-cmd", help="test command to run on the merge result (and on each branch if it fails)")
    m.add_argument("--test-timeout", type=int, default=900)
    m.add_argument("--present-state", action="store_true",
                   help="A is the base branch now: also check B's head on its own (stale names, missing controls)")
    m.add_argument("--out", help="write the report JSON here")
    m.add_argument("--summary", help="write a Markdown report here")
    m.add_argument("--config")
    m.add_argument("--no-semgrep", action="store_true")
    m.add_argument("--text", action="store_true")
    m.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                   help="exit 3 when the finding severity is at least this level")
    m.set_defaults(fn=cmd_merge_check)

    d = sub.add_parser("depfix", help="upgrade a vulnerable dependency to the smallest version that passes every stage")
    d.add_argument("--repo", required=True)
    d.add_argument("--package", required=True)
    d.add_argument("--stage", action="append", default=[], metavar="NAME=COMMAND",
                   help="verification stage, in order (install=..., build=..., test=..., scan=...). Needs one test*. "
                        "{worktree} in the command is replaced by the throw-away checkout. scan* stages run only "
                        "after the upgrade")
    d.add_argument("--to", action="append", help="version to try (repeatable); default: look up the fix and releases")
    d.add_argument("--fixed-in", help="first fixed version (default: OSV advisory lookup)")
    d.add_argument("--ecosystem", choices=["pypi", "npm"])
    d.add_argument("--model", default="none", help="model that may propose a code patch when the upgrade breaks a stage")
    d.add_argument("--max-repairs", type=int, default=2)
    d.add_argument("--whole-file-max-lines", type=int, default=300,
                   help="files up to this many lines are returned whole by the model and the engine computes the "
                        "diff (0 = the model always writes a diff)")
    d.add_argument("--timeout", type=int, default=900, help="seconds per stage")
    d.add_argument("--out-dir", help="write depfix.json, PR.md and depfix.patch here")
    d.add_argument("--config")
    d.add_argument("--json", action="store_true")
    d.set_defaults(fn=cmd_depfix)

    r = sub.add_parser("reach", help="does the project call the vulnerable part of a dependency? (read-only)")
    r.add_argument("--repo", default=".")
    r.add_argument("--package")
    r.add_argument("--all", action="store_true", help="every direct dependency with a known advisory (one OSV batch)")
    r.add_argument("--changed-since", help="with --all: base commit; marks packages this change added or changed")
    r.add_argument("--max-packages", type=int, default=40)
    r.add_argument("--ecosystem", choices=["pypi", "npm"])
    r.add_argument("--version", help="version to check (default: the one in the manifest)")
    r.add_argument("--model", default="none", help="model that maps advisory text to the APIs the project uses")
    r.add_argument("--out", help="write the report JSON here")
    r.add_argument("--json", action="store_true")
    r.add_argument("--fail-on-reachable", action="store_true", help="exit 3 when reachable or unknown")
    r.add_argument("--no-fix-commits", action="store_true",
                   help="do not fetch the advisories' fix commits from GitHub to find the vulnerable functions")
    r.add_argument("--model-adds-only", action="store_true",
                   help="the model may add vulnerable APIs but never makes an advisory 'not affected' (used in CI)")
    r.add_argument("--config")
    r.set_defaults(fn=cmd_reach)

    mt = sub.add_parser("mitigate", help="no safe upgrade: patch the project's calls to the vulnerable API "
                                         "(a mitigation, not a fix; a branch, never merged)")
    mt.add_argument("--repo", required=True)
    mt.add_argument("--package", required=True)
    mt.add_argument("--stage", action="append", default=[], metavar="NAME=COMMAND",
                    help="install / build / test* stages (one test* needed); exploit* / poc* stages run only after "
                         "the patch and must pass (the attack fails); scan* stages are skipped")
    mt.add_argument("--model", default="none", help="model that writes the patch (required)")
    mt.add_argument("--ecosystem", choices=["pypi", "npm"])
    mt.add_argument("--max-repairs", type=int, default=2)
    mt.add_argument("--whole-file-max-lines", type=int, default=300,
                    help="files up to this many lines are returned whole by the model and the engine computes the "
                         "diff (0 = the model always writes a diff)")
    mt.add_argument("--timeout", type=int, default=900)
    mt.add_argument("--out-dir", help="write mitigate.json, PR.md and mitigate.patch here")
    mt.add_argument("--json", action="store_true")
    mt.add_argument("--config")
    mt.set_defaults(fn=cmd_mitigate)

    ap_ = sub.add_parser("advisory-pack", add_help=False,
                         help="offline advisory pack for clients without internet access: build / verify")
    ap_.add_argument("rest", nargs=argparse.REMAINDER)
    ap_.set_defaults(fn=lambda a: __import__("change_intel.advisory_pack", fromlist=["main"]).main(a.rest))

    c = sub.add_parser("check", help="check that a model answers")
    c.add_argument("--model", required=True)
    c.add_argument("--config")
    c.set_defaults(fn=cmd_check)

    args = ap.parse_args(argv)
    # a Windows console (cp1252) cannot encode every file name or model sentence; printing must never crash
    # after the outputs were written (the exit code would then report a failure that did not happen)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    try:
        return args.fn(args)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
