"""Build the sample project that `measure-tests.yml` runs every catalogue test on (plan step 5.1).

Two commits in a fresh git repository: the base side, then the head side, of every self-test case
(`ci/selftest/<test_id>/{base,head}`, each in its own folder) plus `ci/measure/extra/{base,head}` (a GitHub workflow,
Terraform, dependency manifests and Python code with logging / crypto / Flask settings), so every test that needs no
running app has something it applies to. Prints `base=<sha>` and `head=<sha>` (GitHub output format).

    python3 ci/measure/build_sample.py target >> "$GITHUB_OUTPUT"
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

CI = Path(__file__).resolve().parents[1]
ENV = {"GIT_AUTHOR_NAME": "sample", "GIT_AUTHOR_EMAIL": "sample@localhost", "GIT_COMMITTER_NAME": "sample",
       "GIT_COMMITTER_EMAIL": "sample@localhost", "GIT_AUTHOR_DATE": "2026-11-21T00:00:00Z",
       "GIT_COMMITTER_DATE": "2026-11-21T00:00:00Z"}


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True,
                          env={**os.environ, **ENV}).stdout.strip()


def sources(side: str) -> list[tuple[Path, Path]]:
    """(source folder, folder in the sample) for one side."""
    out = [(case / side, Path(case.name)) for case in sorted((CI / "selftest").iterdir()) if (case / side).is_dir()]
    return out + [(CI / "measure" / "extra" / side, Path("."))]


def build(repo: Path) -> tuple[str, str]:
    if repo.exists():
        sys.exit(f"{repo} already exists")
    repo.mkdir(parents=True)
    git(repo, "init", "-q")
    shas = []
    for side in ("base", "head"):
        for src, rel in sources(side):
            for f in src.rglob("*"):
                if f.is_file():
                    dest = repo / rel / f.relative_to(src)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(f, dest)
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", side)
        shas.append(git(repo, "rev-parse", "HEAD"))
    return shas[0], shas[1]


if __name__ == "__main__":
    base, head = build(Path(sys.argv[1] if len(sys.argv) > 1 else "target"))
    print(f"base={base}\nhead={head}")
