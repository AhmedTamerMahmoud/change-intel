"""Merge logic-bug check for a pull request: does this PR break, or get broken by, what it will be merged with,
in a way git does not see? Always leaves merge.json behind.

    python ci/run_merge.py --repo TARGET --head SHA --base-tip SHA --out-dir merge/
                           [--other LABEL=REF ...] [--engine-dir change-intel] [--engine-cmd CMD]
                           [--model none] [--test-cmd CMD] [--timeout 900] [--github-output "$GITHUB_OUTPUT"]

Pairs checked (`change-intel merge-check`, which builds the merge in memory and never touches a branch):
  * the base branch as it is now vs this PR (what landed since the PR branched); `--test-cmd` runs only here;
  * this PR vs each `--other` open pull request into the same branch (labels like pr-12).

Review rule (only ever adds a review):
  * a finding of severity >= medium on any pair -> review (a `block` verdict is high or critical);
  * fail closed: the check on the base pair fails or times out -> review; on another PR's pair -> a note only;
  * a plain textual conflict is listed, not a review reason (git and GitHub already block it).
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import PROJECT_DIR, risk_rank, safe_console, write_github_output  # noqa: E402
import plain_words as plain  # noqa: E402
from render_comment import esc  # noqa: E402

LABEL = re.compile(r"[A-Za-z0-9_.-]{1,40}")


def engine_prefix(engine_cmd: str | None, engine_dir: str | Path) -> list[str]:
    if engine_cmd:
        return shlex.split(engine_cmd)
    return ["uv", "run", "--project", str(engine_dir), "--frozen", "change-intel"]


def check_pair(prefix: list[str], repo: str, a: str, b: str, model: str, test_cmd: str | None,
               timeout: int, present_state: bool = False) -> tuple[dict | None, str | None]:
    with tempfile.TemporaryDirectory(prefix="ci-merge-") as tmp:
        out = Path(tmp) / "merge.json"
        cmd = prefix + ["merge-check", "--repo", repo, "--a", a, "--b", b, "--model", model, "--out", str(out)]
        if test_cmd:
            cmd += ["--test-cmd", test_cmd]
        if present_state:                       # the base branch now: also check the head on its own (step 21.1)
            cmd += ["--present-state"]
        print("running: " + " ".join(shlex.quote(c) for c in cmd), flush=True)
        try:
            proc = subprocess.run(cmd, timeout=timeout, capture_output=True, text=True, encoding="utf-8",
                                  errors="replace")
        except subprocess.TimeoutExpired:
            return None, f"merge check timed out after {timeout}s"
        except OSError as exc:
            return None, f"merge check could not start: {exc}"
        sys.stdout.write(proc.stdout[-4000:])
        sys.stderr.write(proc.stderr[-4000:])
        if proc.returncode != 0 or not out.is_file():
            tail = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or ["no output"]
            return None, f"merge check exited with {proc.returncode}: {tail[0][:200]}"
        try:
            r = json.loads(out.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return None, "merge check wrote an invalid report"
        if not isinstance(r, dict) or not isinstance(r.get("findings"), list):
            return None, "merge check wrote an invalid report"
        return r, None


def decide(pairs: list[dict]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    for p in pairs:
        if p["error"]:
            if p["required"]:
                reasons.append(f"{p['label']}: the merge check did not complete ({p['error']})")
            continue
        for f in p["report"]["findings"]:
            if risk_rank(f.get("severity")) >= risk_rank("medium"):
                reasons.append(f"{p['label']}: [{f.get('severity')}] {f.get('kind')}: {f.get('title')}")
    return bool(reasons), reasons


def render(pairs: list[dict], review: bool, reasons: list[str], conclusion: bool = True) -> str:
    lines = ["### Merge check", "", "Would this pull request still work once it is merged with the others?", ""]
    for p in pairs:
        head = f"**With {esc(plain.side(p['label']), 60)}**"
        if p["error"]:
            lines.append(f"- {head}: not checked ({esc(p['error'], 200)})" + ("" if p["required"] else ", note only"))
            continue
        r = p["report"]
        if r.get("clean_merge") is False:
            lines.append(f"- {head}: both change the same lines in {len(r.get('conflicts', []))} file(s); git blocks "
                         "the merge until someone resolves it")
        if not r["findings"]:
            if r.get("clean_merge") is not False:
                lines.append(f"- {head}: no hidden conflict found")
            continue
        lines.append(f"- {head}: **needs attention**, {esc(r.get('risk_level'), 20)} risk")
        for f in r["findings"][:8]:
            ev = f.get("evidence") or [{}]
            where = ev[0].get("file", "")
            if ev[0].get("line"):
                where += f":{ev[0]['line']}"
            lines.append(f"  - {esc(plain.cap(plain.merge_kind(f.get('kind'))), 60)} ({esc(f.get('severity'), 20)}): "
                         + esc(plain.merge_sides(f.get('title'), p['label']), 250)
                         + (f" (`{esc(where, 120)}`)" if where else ""))
    lines.append("")
    if review and conclusion:
        lines += ["**Review required:** the merged code can break in a way git does not see. The full test suite "
                  "should run on the merge result."] + [f"- {esc(plain.merge_reason(r), 300)}" for r in reasons]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Merge logic-bug check for a pull request")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--head", required=True)
    ap.add_argument("--base-tip", required=True)
    ap.add_argument("--other", action="append", default=[], metavar="LABEL=REF")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--engine-dir", default=str(PROJECT_DIR))
    ap.add_argument("--engine-cmd", help="override the engine command prefix (tests)")
    ap.add_argument("--model", default="none")
    ap.add_argument("--test-cmd")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--github-output")
    args = ap.parse_args(argv)

    prefix = engine_prefix(args.engine_cmd, args.engine_dir)
    pairs: list[dict] = []
    jobs = [("base branch now", args.base_tip, True, args.test_cmd)]
    for item in args.other:
        label, _, ref = item.partition("=")
        if not LABEL.fullmatch(label) or not ref:
            print(f"ignoring bad --other {item!r}", file=sys.stderr)
            continue
        jobs.append((label, ref, False, None))
    for label, ref, required, test_cmd in jobs:
        report, error = check_pair(prefix, args.repo, ref, args.head, args.model, test_cmd, args.timeout,
                                   present_state=required)
        pairs.append({"label": label, "ref": ref, "required": required, "report": report, "error": error})

    review, reasons = decide(pairs)
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    result = {"review_required": review, "reasons": reasons, "pairs": pairs}
    (out / "merge.json").write_text(json.dumps(result, indent=2, default=str) + "\n", encoding="utf-8")
    (out / "section.md").write_text(render(pairs, review, reasons), encoding="utf-8")
    print(f"merge check: review {'required' if review else 'not required'}" + "".join(f"\n  {r}" for r in reasons))
    write_github_output({"review_required": "true" if review else "false"}, args.github_output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
