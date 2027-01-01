"""Run `change-intel assess` for CI and always leave a valid assessment.json behind.

    python ci/run_assess.py --repo TARGET --base SHA --head SHA --out assessment.json
                            [--engine-dir change-intel] [--model none]
                            [--anthropic-model claude-sonnet-5-5] [--description pr.txt]
                            [--summary summary.md] [--meta meta.json] [--timeout 900]
                            [--github-output "$GITHUB_OUTPUT"]

Model choice (SPEC: model input default `none`, Anthropic when the secret is set):
  * ANTHROPIC_API_KEY set and non-empty -> `--anthropic-model` (default claude-sonnet-5-5)
  * else OPENROUTER_API_KEY set and non-empty -> openrouter:`--openrouter-model` (default google/gemma-4-31b-it+qwen/qwen3.8-27b+qwen/qwen4-35b-a3b: three models, plan steps 9 and 26.3)
  * otherwise                          -> `--model` (default none = deterministic rules only)
Fork pull requests never receive secrets, so they always get the rules-only assessment.

Fail-closed: if the engine crashes, times out, or writes something that is not a valid assessment,
this script writes a fallback assessment (every catalogue test, risk medium, human_review true, the
error recorded) and exits 0, so every scan and the human-review gate still run. The
engine's own failure is visible in `errors`, in the PR comment and in the job summary.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import (  # noqa: E402
    PROJECT_DIR, SCHEMA_VERSION, load_assessment, load_catalogue, safe_console, write_github_output,
)


def choose_model(model: str, anthropic_model: str, env: dict | None = None,
                 openrouter_model: str = "google/gemma-4-31b-it+qwen/qwen3.8-27b+qwen/qwen4-35b-a3b") -> tuple[str, str]:
    """(model, provider). provider: 'anthropic' when that key is present, else 'openrouter' when that key is present,
    else 'default'. `openrouter_model` may name two models joined by '+' (plan step 9: both assess, verdicts merge)."""
    env = os.environ if env is None else env
    if (env.get("ANTHROPIC_API_KEY") or "").strip():
        return anthropic_model, "anthropic"
    if (env.get("OPENROUTER_API_KEY") or "").strip() and openrouter_model:
        return "+".join(f"openrouter:{m.strip()}" for m in openrouter_model.split("+") if m.strip()), "openrouter"
    return (model or "none"), "default"


def engine_command(args, model: str, provider: str) -> list[str]:
    if args.engine_cmd:
        base = shlex.split(args.engine_cmd)
    else:
        base = ["uv", "run", "--project", str(args.engine_dir), "--frozen"]
        if provider == "anthropic":
            base += ["--extra", "anthropic"]
        base += ["change-intel"]
    cmd = base + ["assess", "--repo", str(args.repo), "--base", args.base, "--head", args.head,
                  "--model", model, "--out", str(args.out),
                  "--policy", str(args.catalogue or PROJECT_DIR / "policy" / "tests.toml")]
    if args.id:
        cmd += ["--id", args.id]
    if args.description and Path(args.description).is_file():
        cmd += ["--description", str(args.description)]
    if args.summary:
        cmd += ["--summary", str(args.summary)]
    if args.meta:
        cmd += ["--meta", str(args.meta)]
    return cmd


def fallback(change_id: str, baseline: list[str], model: str, errors: list[str],
             every_test: list[str] | None = None) -> dict:
    """The assessment CI uses when the engine failed: risk medium, human review, and every catalogue test (the
    engine could not say which ones the change needs, so none is left out: CLAUDE.md "safe fallback")."""
    return {
        "schema": SCHEMA_VERSION,
        "change_id": change_id,
        "security_relevant": True,
        "risk_level": "medium",
        "deterministic_floor": "none",
        "categories": [],
        "signals": [],
        "explanation": ("The change-intel engine could not assess this change, so CI runs every test in the "
                        "catalogue (fail closed) and requires a human security review."),
        "tests": {"baseline": list(baseline),
                  "added": [{"id": t, "reason": "engine failed: fail closed, every catalogue test runs",
                             "categories": []} for t in (every_test or []) if t not in baseline]},
        "human_review": True,
        "model": model,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Run change-intel assess with a fail-closed fallback")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--base", required=True)
    ap.add_argument("--head", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--id")
    ap.add_argument("--engine-dir", default=str(PROJECT_DIR))
    ap.add_argument("--engine-cmd", help="override the engine command prefix (tests)")
    ap.add_argument("--catalogue")
    ap.add_argument("--model", default="none")
    ap.add_argument("--anthropic-model", default="claude-sonnet-5-5")
    ap.add_argument("--openrouter-model", default="google/gemma-4-31b-it+qwen/qwen3.8-27b+qwen/qwen4-35b-a3b")
    ap.add_argument("--description")
    ap.add_argument("--summary")
    ap.add_argument("--meta")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--github-output")
    args = ap.parse_args(argv)

    cat = load_catalogue(args.catalogue)
    model, provider = choose_model(args.model, args.anthropic_model, openrouter_model=args.openrouter_model)
    change_id = args.id or f"{args.base[:12]}..{args.head[:12]}"
    out = Path(args.out)
    if out.exists():
        out.unlink()  # never pick up a stale file
    cmd = engine_command(args, model, provider)
    print(f"model: {model} ({provider + ' API key present' if provider != 'default' else 'no API key'})")
    print("running: " + " ".join(shlex.quote(c) for c in cmd), flush=True)

    errors: list[str] = []
    started = time.monotonic()
    try:
        proc = subprocess.run(cmd, timeout=args.timeout, text=True, capture_output=True,
                              encoding="utf-8", errors="replace")
        sys.stdout.write(proc.stdout[-20000:])
        sys.stderr.write(proc.stderr[-20000:])
        if proc.returncode != 0:
            tail = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or ["no output"]
            errors.append(f"engine exited with {proc.returncode}: {tail[0][:300]}")
    except subprocess.TimeoutExpired:
        errors.append(f"engine timed out after {args.timeout}s")
    except OSError as exc:
        errors.append(f"engine could not start: {exc}")
    elapsed = time.monotonic() - started

    if out.is_file():
        assessment, problems = load_assessment(out)
        errors += [f"invalid assessment: {p}" for p in problems]
    else:
        assessment = None
        errors.append("engine wrote no assessment")
    if errors or assessment is None:
        assessment = fallback(change_id, cat.baseline, model if provider != "default" else "none", errors,
                              cat.added_ids)
        out.write_text(json.dumps(assessment, indent=2) + "\n", encoding="utf-8")
        print("FALLBACK: every catalogue test runs, human_review=true", file=sys.stderr)
        for e in errors:
            print(f"  {e}", file=sys.stderr)
    print(f"assessment: risk {assessment['risk_level']}, human_review {assessment['human_review']}, "
          f"{len(assessment['tests'].get('added', []))} added tests, {elapsed:.1f}s")

    write_github_output({
        "risk": str(assessment["risk_level"]),
        "human_review": "true" if assessment["human_review"] else "false",
        "model": str(assessment.get("model", model))[:100].replace("\n", " "),
        "fallback": "true" if errors else "false",
    }, args.github_output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
