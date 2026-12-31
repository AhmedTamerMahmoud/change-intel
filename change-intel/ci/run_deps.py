"""Dependency check for a pull request: known advisories in the direct dependencies, and whether the project
really reaches them (`change-intel reach --all`). Always leaves dependencies.json behind.

    python ci/run_deps.py --repo TARGET --base SHA --head SHA --out-dir deps/
                          [--engine-dir change-intel] [--engine-cmd CMD] [--model none]
                          [--timeout 600] [--github-output "$GITHUB_OUTPUT"]

Writes deps/dependencies.json (the engine report plus `review_required` and `reasons`) and deps/section.md (a
Markdown section for the PR comment; repository text escaped).

Review rule (only ever adds a review; never removes a test; the baseline dependency scan always runs):
  * a dependency this PR adds or changes that has a known advisory and is `reachable` or `unknown` -> review;
  * pre-existing vulnerable dependencies are listed for information only (they are not this PR's doing);
  * fail closed: the engine fails, times out, or cannot reach the advisory database, and the PR touches a
    dependency manifest -> review.
"""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import PROJECT_DIR, safe_console, write_github_output  # noqa: E402
import plain_words as plain  # noqa: E402
from render_comment import esc  # noqa: E402

MANIFESTS = ("requirements", "pyproject.toml", "package.json", "package-lock.json", "npm-shrinkwrap.json", "poetry.lock", "uv.lock",
             "Pipfile", "yarn.lock", "pnpm-lock.yaml")
RISKY = ("reachable", "unknown")


def engine_prefix(engine_cmd: str | None, engine_dir: str | Path) -> list[str]:
    if engine_cmd:
        return shlex.split(engine_cmd)
    return ["uv", "run", "--project", str(engine_dir), "--frozen", "change-intel"]


def touches_manifest(repo: str, base: str, head: str) -> bool:
    r = subprocess.run(["git", "-C", repo, "diff", "--name-only", base, head], capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    if r.returncode != 0:
        return True          # cannot tell: assume it does (fail closed)
    return any(PurePosixPath(p).name.startswith(MANIFESTS) for p in r.stdout.split())


def decide(report: dict | None, error: str | None, manifest_touched: bool) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if report is None or error or report.get("status") != "ok":
        if manifest_touched:
            reasons.append(f"the dependency check did not complete ({error or report.get('status')}) and this "
                           "change touches a dependency manifest")
        return bool(reasons), reasons
    for p in report.get("packages", []):
        if p.get("changed") and p.get("verdict") in RISKY:
            reasons.append(f"{p['package']} {p['version']} ({p['ecosystem']}"
                           + (f", transitive via {p.get('via') or 'a dependency'}" if p.get("transitive") else "")
                           + "): added or changed here, "
                           f"{p['advisories']} known advisor{'y' if p['advisories'] == 1 else 'ies'}, {p['verdict']}")
    return bool(reasons), reasons


def failure(report: dict | None, error) -> str | None:
    """Why the check has no answer, or None: no report, an error, or a lookup that did not work."""
    if error or report is None:
        return str(error or "no report")
    return None if report.get("status") == "ok" else str(report.get("status") or "no status").replace("_", " ")


def render(report: dict | None, review: bool, reasons: list[str], error: str | None, conclusion: bool = True) -> str:
    """`conclusion=False`: only what was checked (the PR comment says the conclusion itself, once)."""
    lines = ["### Dependencies", ""]
    if why := failure(report, error):
        lines.append(f"The dependency check did not complete: {esc(why)}.")
        lines += [f"- {esc(n, 300)}" for n in (report or {}).get("notes", [])]
    else:
        pk = report.get("packages", [])
        lines.append(f"{report.get('checked', 0)} direct and {report.get('checked_transitive', 0)} transitive "
                     f"dependencies checked (lockfiles), {len(pk)} with known vulnerabilities.")
        if pk:
            lines += ["", "| Package | Version | Changed here | Known vulnerabilities | Does your code use the vulnerable part? "
                      "| Where |", "|---|---|---|---|---|---|"]
            for p in pk[:30]:
                where = ", ".join(f"`{esc(s, 120)}`" for s in p.get("sites", [])[:3]) or "-"
                if p.get("transitive"):
                    where = f"via {esc(p.get('via') or 'a dependency', 160)}" + ("" if where == "-" else f"; {where}")
                lines.append(f"| {esc(p['package'], 80)} | {esc(p['version'], 40)} | {'yes' if p.get('changed') else 'no'} | "
                             f"{int(p.get('advisories', 0))} | "
                             f"{esc(plain.VERDICTS.get(str(p.get('verdict')), p.get('verdict')), 60)} | {where} |")
        lines += [f"- {esc(n, 300)}" for n in report.get("notes", [])]
    lines.append("")
    if not conclusion:
        pass
    elif review:
        lines += ["**Review required:**"] + [f"- {esc(plain.dependency_reason(r), 300)}" for r in reasons]
    elif not failure(report, error):
        lines.append("This pull request brings in no package with a known vulnerability that your code uses. Older ones "
                     "stay on the dependency scan's list.")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Dependency advisories + reachability for a pull request")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--base", required=True)
    ap.add_argument("--head", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--engine-dir", default=str(PROJECT_DIR))
    ap.add_argument("--engine-cmd", help="override the engine command prefix (tests)")
    ap.add_argument("--model", default="none")
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--github-output")
    args = ap.parse_args(argv)

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    raw = out / "reach.json"
    if raw.exists():
        raw.unlink()
    cmd = engine_prefix(args.engine_cmd, args.engine_dir) + [
        "reach", "--repo", args.repo, "--all", "--changed-since", args.base, "--model", args.model, "--model-adds-only",
        "--out", str(raw)]
    error = None
    # `reach --all` reads the files on disk: they must be the PR head, or the answer is about other code
    at = subprocess.run(["git", "-C", args.repo, "rev-parse", "HEAD"], capture_output=True, text=True)
    on_disk = at.stdout.strip()
    if at.returncode != 0 or not on_disk or not (on_disk.startswith(args.head) or args.head.startswith(on_disk)):
        error = f"the checkout is not at --head ({on_disk[:12] or 'unknown'} vs {args.head[:12]})"
    else:
        print("running: " + " ".join(shlex.quote(c) for c in cmd), flush=True)
        try:
            proc = subprocess.run(cmd, timeout=args.timeout, capture_output=True, text=True, encoding="utf-8",
                                  errors="replace")
            sys.stdout.write(proc.stdout[-5000:])
            sys.stderr.write(proc.stderr[-5000:])
            if proc.returncode not in (0, 2):        # 2 = lookup failed, the report says so
                error = f"engine exited with {proc.returncode}"
        except subprocess.TimeoutExpired:
            error = f"engine timed out after {args.timeout}s"
        except OSError as exc:
            error = f"engine could not start: {exc}"
    report = None
    if raw.is_file() and not (error or "").startswith("the checkout"):
        try:
            report = json.loads(raw.read_text(encoding="utf-8"))
            if not isinstance(report, dict) or not isinstance(report.get("packages"), list):
                report, error = None, error or "invalid report"
        except json.JSONDecodeError:
            error = error or "invalid report"
    elif error is None:
        error = "engine wrote no report"

    review, reasons = decide(report, error, touches_manifest(args.repo, args.base, args.head))
    result = {"review_required": review, "reasons": reasons, "error": error, "report": report}
    (out / "dependencies.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (out / "section.md").write_text(render(report, review, reasons, error), encoding="utf-8")
    print(f"dependencies: review {'required' if review else 'not required'}"
          + "".join(f"\n  {r}" for r in reasons))
    write_github_output({"review_required": "true" if review else "false"}, args.github_output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
