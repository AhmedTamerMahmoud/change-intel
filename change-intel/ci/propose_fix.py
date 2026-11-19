"""Open a draft pull request for each fix that ci/run_depfix.py produced. Runs no project code.

    python ci/propose_fix.py --results DIR --repo TARGET --base-branch main [--dry-run] [--max-lines 400]

For every DIR/**/result.json with a patch:
  1. the patch is checked again here, without the engine: no CI / workflow files, no existing test changed or deleted,
     no deleted file, no symlink, no binary change outside lockfiles, at most --max-lines changed lines;
  2. skipped when the branch already exists on the remote (a fix already proposed, maybe under review);
  3. a branch is created from the base branch, the patch applied (`git apply`, no hooks, no filters run), committed
     with a bot identity (`--no-verify`, hooks disabled), pushed, and a DRAFT pull request is opened with the
     engine's PR.md as body. Mitigations are titled "Mitigation (not a fix)".
Nothing is ever merged. GH_TOKEN (contents: write, pull-requests: write) is used by git push and gh only.
Note: pull requests opened with the workflow's GITHUB_TOKEN do not start other workflows; pass a separate token
(the `pr-token` secret) for the change-intel PR checks to run on them.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import safe_console  # noqa: E402

BRANCH = re.compile(r"change-intel/(depfix|mitigate)/[a-z0-9][a-z0-9._-]{0,80}")
LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock",
             "Pipfile.lock", "pdm.lock"}
TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "e2e", "testing"}
TEST_FILE = re.compile(r"test_.*\.py|.*_test\.(py|go|rb)|conftest\.py|.*\.(test|spec)\.[cm]?[jt]sx?")
BOT = {"GIT_AUTHOR_NAME": "change-intel", "GIT_AUTHOR_EMAIL": "change-intel@localhost",
       "GIT_COMMITTER_NAME": "change-intel", "GIT_COMMITTER_EMAIL": "change-intel@localhost"}
# hooks are the repository's own code: never run here. Line-ending settings stay as the checkout made them.
SAFE_GIT = ["-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false"]


def files_in(patch: str) -> list[dict]:
    out = []
    for block in re.split(r"(?m)^(?=diff --git )", patch):
        m = re.match(r"diff --git a/(\S+) b/(\S+)", block)
        if not m:
            continue
        added = sum(1 for ln in block.splitlines() if ln.startswith("+") and not ln.startswith("+++"))
        removed = sum(1 for ln in block.splitlines() if ln.startswith("-") and not ln.startswith("---"))
        out.append({"old": m.group(1), "new": m.group(2), "lines": added + removed,
                    "new_file": "\nnew file mode" in block, "deleted": "\ndeleted file mode" in block,
                    "symlink": " 120000" in block.split("\n@@", 1)[0], "binary": "GIT binary patch" in block
                    or "\nBinary files " in block})
    return out


def is_test(path: str) -> bool:
    p = PurePosixPath(path)
    return bool(set(x.lower() for x in p.parts[:-1]) & TEST_DIRS) or bool(TEST_FILE.fullmatch(p.name))


def check_patch(patch: str, max_lines: int) -> list[str]:
    bad, total = [], 0
    files = files_in(patch)
    if not files:
        return ["the patch changes no file"]
    for f in files:
        for path in {f["old"], f["new"]}:
            if path.startswith((".github/", ".gitlab-ci", ".circleci/")) or "/.github/" in path:
                bad.append(f"{path}: CI files must not change")
            if ".." in PurePosixPath(path).parts or path.startswith("/"):
                bad.append(f"{path}: bad path")
        if is_test(f["new"]) and not f["new_file"]:
            bad.append(f"{f['new']}: existing tests must not change")
        if f["deleted"]:
            bad.append(f"{f['old']}: a fix must not delete files")
        if f["symlink"]:
            bad.append(f"{f['new']}: symlinks are not allowed")
        if f["binary"] and PurePosixPath(f["new"]).name not in LOCKFILES:
            bad.append(f"{f['new']}: binary change")
        if PurePosixPath(f["new"]).name not in LOCKFILES:
            total += f["lines"]
    if total > max_lines:
        bad.append(f"the patch changes {total} lines (limit {max_lines}): a person has to do this one")
    return bad


def git(repo: str, *args: str, check: bool = True, env: dict | None = None) -> subprocess.CompletedProcess:
    r = subprocess.run(["git", "-C", repo, *SAFE_GIT, *args], capture_output=True, text=True, encoding="utf-8",
                       errors="replace", env={**os.environ, **(env or {})})
    if check and r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:2])}: {r.stderr.strip()[:300]}")
    return r


def auth_args() -> list[str]:
    token = os.environ.get("GH_TOKEN", "")
    if not token:
        return []
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return ["-c", f"http.https://github.com/.extraheader=AUTHORIZATION: basic {basic}"]


def propose(result_file: Path, repo: str, base_branch: str, max_lines: int, dry_run: bool) -> dict:
    r = json.loads(result_file.read_text(encoding="utf-8"))
    folder = result_file.parent
    rec = {"package": r.get("package"), "kind": r.get("kind"), "action": "none", "why": ""}
    if not r.get("patch"):
        rec["why"] = f"no patch ({r.get('status')})"
        return rec
    branch = str(r.get("branch") or "")
    if not BRANCH.fullmatch(branch):
        rec.update(action="refused", why=f"unexpected branch name {branch[:80]!r}")
        return rec
    patch_file = (folder / r["patch"]).resolve()
    if folder.resolve() not in patch_file.parents or not patch_file.is_file():
        rec.update(action="refused", why="patch file missing or outside the result folder")
        return rec
    patch = patch_file.read_text(encoding="utf-8", errors="replace")
    bad = check_patch(patch, max_lines)
    if bad:
        rec.update(action="refused", why="; ".join(bad)[:500])
        return rec
    if not dry_run and git(repo, *auth_args(), "ls-remote", "--heads", "origin", branch).stdout.strip():
        rec.update(action="skipped", why="the branch already exists on the remote (already proposed)")
        return rec
    git(repo, "checkout", "-q", "-B", branch, f"origin/{base_branch}" if not dry_run else "HEAD")
    chk = git(repo, "apply", "--index", "--whitespace=nowarn", str(patch_file), check=False)
    if chk.returncode != 0:
        rec.update(action="refused", why=f"the patch does not apply: {chk.stderr.strip()[:200]}")
        git(repo, "checkout", "-q", "-f", "-", check=False)
        return rec
    title = str(r.get("title") or f"change-intel fix for {r.get('package')}")[:200]
    git(repo, "commit", "-q", "--no-verify", "-m", title, "-m", "Proposed by the change-intel nightly workflow. "
        "Never merged automatically: review it like any other pull request.", env=BOT)
    rec.update(action="committed", branch=branch, title=title)
    if dry_run:
        return rec
    git(repo, *auth_args(), "push", "-q", "origin", f"HEAD:refs/heads/{branch}")
    body_src = folder / str(r.get("body") or "")
    body = body_src.read_text(encoding="utf-8", errors="replace") if body_src.is_file() else ""
    body_file = folder / "pr-body.md"
    body_file.write_text(("> Opened by the change-intel nightly workflow as a **draft**. It is never merged "
                          "automatically.\n\n" + body)[:60000], encoding="utf-8")
    pr = subprocess.run(["gh", "pr", "create", "--draft", "--base", base_branch, "--head", branch, "--title", title,
                         "--body-file", str(body_file)], cwd=repo, capture_output=True, text=True, encoding="utf-8",
                        errors="replace")
    rec.update(action="opened" if pr.returncode == 0 else "pushed",
               why=(pr.stdout.strip() or pr.stderr.strip())[:300])
    return rec


def main(argv: list[str] | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Open draft pull requests for proposed dependency fixes")
    ap.add_argument("--results", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--base-branch", required=True)
    ap.add_argument("--max-lines", type=int, default=400)
    ap.add_argument("--dry-run", action="store_true", help="check, apply and commit locally; no push, no PR")
    args = ap.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9._/-]{1,100}", args.base_branch) or ".." in args.base_branch:
        print(f"error: bad base branch {args.base_branch!r}", file=sys.stderr)
        return 2
    records = []
    for f in sorted(Path(args.results).rglob("result.json")):
        try:
            records.append(propose(f, args.repo, args.base_branch, args.max_lines, args.dry_run))
        except (RuntimeError, OSError, json.JSONDecodeError) as exc:
            records.append({"package": f.parent.name, "action": "error", "why": str(exc)[:300]})
        git(args.repo, "checkout", "-q", "-f", f"origin/{args.base_branch}" if not args.dry_run else "-", check=False)
    lines = ["## change-intel nightly fixes", "", "| Package | Kind | Action | Detail |", "|---|---|---|---|"]
    for r in records:
        lines.append(f"| {r.get('package')} | {r.get('kind', '-')} | {r['action']} | {str(r.get('why', ''))[:200]} |")
    text = "\n".join(lines) + "\n"
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(text)
    return 1 if any(r["action"] == "error" for r in records) else 0


if __name__ == "__main__":
    sys.exit(main())
