"""Local end-to-end demo: the five demo pull requests through the whole CI pipeline, offline.

    uv run --no-project python demo/run_demo.py [--run-tests] [--model none] [--keep]

For each patch in demo/patches/ (01 benign, 02 dependency bump, 03 authorization removal, 04 Dockerfile change,
05 new endpoint):
  1. build a throwaway git repo from demo/app/ (commit = the PR base), apply the patch with
     `git am` (commit = the PR head);
  2. run `change-intel assess` through ci/run_assess.py (same wrapper as CI: fail-closed fallback).
     If the engine is not installed yet (workstream A not merged), use demo/expected/<patch>.json
     and say so;
  3. ci/guard_check.py, ci/matrix.py, ci/render_comment.py -> demo/out/<patch>/;
  4. with --run-tests: run every selected test that can run locally (tool on PATH; the two-user
     harness starts the demo app with this Python), then ci/gate.py with the human-review job
     "pending", exactly as the gate job would see it before a reviewer approves.

Needs git. --run-tests also needs Flask (pip install -r demo/app/requirements.txt) and whichever
scanners you have installed (python ci/install_tools.py --dest ~/.local/bin trivy gitleaks ...).
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

DEMO = Path(__file__).resolve().parent
PROJECT = DEMO.parent
CI = PROJECT / "ci"
sys.path.insert(0, str(CI))
from ci_common import load_assessment, load_catalogue, select_tests  # noqa: E402

GIT_ID = ["-c", "user.name=change-intel-demo", "-c", "user.email=demo@change-intel.invalid",
          "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"]


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", *GIT_ID, *args], cwd=repo, check=True, text=True,
                          capture_output=True).stdout.strip()


def make_repo(root: Path) -> Path:
    repo = root / "notes-app"
    shutil.copytree(DEMO / "app", repo, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.db"))
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "Notes demo app")
    return repo


def apply_patch(repo: Path, patch: Path) -> tuple[str, str]:
    """Branch from main, `git am` the patch. Returns (base sha, head sha)."""
    git(repo, "checkout", "-q", "-B", f"demo/{patch.stem}", "main")
    git(repo, "am", "-q", "--keep-cr", str(patch))
    return git(repo, "rev-parse", "main"), git(repo, "rev-parse", "HEAD")


def engine_available() -> bool:
    return (PROJECT / "pyproject.toml").is_file() and (PROJECT / "src" / "change_intel").is_dir() \
        and shutil.which("uv") is not None


def assess(repo: Path, base: str, head: str, patch: Path, out: Path, model: str,
           use_expected: bool = False) -> tuple[Path, str]:
    target = out / "assessment.json"
    if engine_available() and not use_expected:
        desc = out / "pr.txt"
        desc.write_text(git(repo, "log", "-1", "--format=%s%n%n%b"), encoding="utf-8")
        subprocess.run([sys.executable, str(CI / "run_assess.py"), "--repo", str(repo), "--base", base,
                        "--head", head, "--id", f"demo-{patch.stem}", "--model", model,
                        "--description", str(desc), "--out", str(target), "--summary", str(out / "summary.md")],
                       check=True)
        return target, "engine"
    shutil.copyfile(DEMO / "expected" / f"{patch.stem}.json", target)
    why = "--use-expected" if use_expected else "engine not installed"
    return target, f"demo/expected/ ({why})"


def docker_ok() -> bool:
    if shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def app_python(explicit: str | None) -> str | None:
    """A Python that can import Flask (to start the demo app), or None."""
    for py in [explicit, sys.executable]:
        if py and subprocess.run([py, "-c", "import flask"], capture_output=True).returncode == 0:
            return py
    return None


def run_selected(tests: list[str], repo: Path, base: str, head: str, out: Path, py: str | None) -> None:
    cat = load_catalogue()
    has_docker = docker_ok()
    for tid in tests:
        args = [sys.executable, str(CI / "run_test.py"), tid, "--target", str(repo),
                "--reports", str(out / "results" / tid), "--base", base, "--head", head,
                "--timeout", "900", "--no-fail-on-findings"]
        missing = [t for t in cat.tests[tid].needs if t != "zap" and shutil.which(t) is None]
        if ("zap" in cat.tests[tid].needs or cat.tests[tid].runner == "image") and not has_docker:
            missing.append("a running Docker daemon")
        if cat.tests[tid].needs_app:
            if py is None:
                missing.append("Flask for the demo app (pip install -r demo/app/requirements.txt, or --app-python)")
            else:
                args += ["--app-start", f'"{py}" app.py', "--app-url", "http://127.0.0.1:5000",
                         "--app-timeout", "30"]
        if missing:
            print(f"   - {tid}: not run locally (needs {', '.join(missing)})", flush=True)
            continue
        proc = subprocess.run(args, capture_output=True, text=True)
        try:
            res = json.loads((out / "results" / tid / "result.json").read_text(encoding="utf-8"))
            print(f"   - {tid}: {res['status']}  {res.get('detail', '')[:90]}", flush=True)
        except (OSError, json.JSONDecodeError):
            print(f"   - {tid}: no result ({proc.stderr.strip()[-200:]})")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run the demo PRs through the CI pipeline locally")
    ap.add_argument("--run-tests", action="store_true", help="also run the selected tests that are installed")
    ap.add_argument("--model", default="none", help="engine model (default none = rules only)")
    ap.add_argument("--out", default=str(DEMO / "out"))
    ap.add_argument("--keep", action="store_true", help="keep the throwaway git repo")
    ap.add_argument("--app-python", help="Python with Flask installed, used to start the demo app")
    ap.add_argument("--use-expected", action="store_true",
                    help="use demo/expected/*.json instead of running the engine")
    ap.add_argument("--only", help="run only the patch whose name starts with this, e.g. 03")
    args = ap.parse_args(argv)

    cat = load_catalogue()
    out_root = Path(args.out)
    tmp = Path(tempfile.mkdtemp(prefix="change-intel-demo-"))
    rows = []
    try:
        repo = make_repo(tmp)
        py = app_python(args.app_python) if args.run_tests else None
        for patch in sorted((DEMO / "patches").glob("*.patch")):
            if args.only and not patch.stem.startswith(args.only):
                continue
            out = out_root / patch.stem
            out.mkdir(parents=True, exist_ok=True)
            base, head = apply_patch(repo, patch)
            print(f"\n== {patch.stem}: {git(repo, 'log', '-1', '--format=%s')}", flush=True)
            path, source = assess(repo, base, head, patch, out, args.model, args.use_expected)
            a, problems = load_assessment(path)
            sel = select_tests(cat, a)
            print(f"   assessment from {source}: risk {sel.risk}, categories {sel.categories or '-'}, "
                  f"human review {a.get('human_review') if a else 'n/a'}")
            subprocess.run([sys.executable, str(CI / "guard_check.py"), "--assessment", str(path)], check=False)
            with open(out / "matrix.json", "w", encoding="utf-8") as f:
                subprocess.run([sys.executable, str(CI / "matrix.py"), "--assessment", str(path)], stdout=f, check=True)
            subprocess.run([sys.executable, str(CI / "render_comment.py"), "--assessment", str(path),
                            "--out", str(out / "comment.md")], check=True)
            print(f"   tests: baseline {', '.join(sel.baseline)} + added {', '.join(sel.added) or '(none)'}")
            print(f"   PR comment: {out / 'comment.md'}")
            gate = "-"
            if args.run_tests:
                run_selected(sel.all, repo, base, head, out, py)
                needs = json.dumps({"assess": {"result": "success"},
                                    "human-review": {"result": "skipped" if not (a or {}).get("human_review") else "pending"}})
                g = subprocess.run([sys.executable, str(CI / "gate.py"), "--assessment", str(path), "--results",
                                    str(out / "results"), "--needs-json", needs, "--allow-skipped"],
                                   capture_output=True, text=True)
                (out / "gate.md").write_text(g.stdout, encoding="utf-8")
                gate = "pass" if g.returncode == 0 else "blocked"
                print(f"   gate: {gate} (details: {out / 'gate.md'})")
            rows.append((patch.stem, sel.risk, len(sel.added), bool((a or {}).get("human_review")), gate))
    finally:
        if args.keep:
            print(f"\nrepo kept at {tmp / 'notes-app'}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)

    print("\n| PR | risk | added tests | human review | gate |\n|---|---|---|---|---|")
    for r in rows:
        print(f"| {r[0]} | {r[1]} | {r[2]} | {'yes' if r[3] else 'no'} | {r[4]} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
