"""Refs for a full scan of a checkout (nightly workflow): every test then sees every file as new.

    python ci/full_scan_base.py target >> "$GITHUB_OUTPUT"      # prints base=<sha> and head=<sha>

The tests are written for a change (`--base` / `--head`: Semgrep's `--baseline-commit`, `git diff base...head`,
gitleaks `base..head`). For a full scan this makes, in the checkout only (nothing is pushed):
  base  a commit with an empty tree and no parents;
  head  a commit with today's tree and two parents, `base` and the checked-out commit, and checks it out.
So `base...head` lists every file, Semgrep reports every finding (none is in the empty base), and `base..head` reaches
the whole real history (gitleaks sees every commit). The files on disk are exactly the checked-out commit's.
"""

from __future__ import annotations

import os
import subprocess
import sys

EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
IDENTITY = {"GIT_AUTHOR_NAME": "change-intel", "GIT_AUTHOR_EMAIL": "change-intel@localhost",
            "GIT_COMMITTER_NAME": "change-intel", "GIT_COMMITTER_EMAIL": "change-intel@localhost"}


def git(repo: str, *args: str) -> str:
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, check=True,
                          env={**os.environ, **IDENTITY}).stdout.strip()


def make(repo: str) -> tuple[str, str]:
    if git(repo, "status", "--porcelain", "--untracked-files=no"):
        raise SystemExit(f"{repo}: the checkout has uncommitted changes")
    tree = git(repo, "hash-object", "-t", "tree", "/dev/null")
    if tree != EMPTY_TREE:
        raise SystemExit(f"unexpected empty tree id {tree} (SHA-256 repository?)")
    base = git(repo, "commit-tree", tree, "-m", "change-intel: empty base for a full scan")
    head = git(repo, "commit-tree", "HEAD^{tree}", "-p", base, "-p", "HEAD",
               "-m", "change-intel: full scan of the checked-out commit")
    git(repo, "checkout", "-q", "--detach", head)
    return base, head


if __name__ == "__main__":
    b, h = make(sys.argv[1] if len(sys.argv) > 1 else ".")
    print(f"base={b}\nhead={h}")
