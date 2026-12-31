"""Fetch the projects of the QA cases at each pull request's head, so the QA question can read the code around a change
(plan step 25.1). One bare repository per project, one shallow ref per pull request (`refs/pr/<number>`). Nothing is checked
out and no code of these projects is run.

    uv run python benchmark/fetch_qa_repos.py --split qa_dev --out ../../qa-repos     # about 1 GB, about a minute
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from score_qa import load  # noqa: E402


def fetch(out: Path, repo: str, refs: list[str]) -> str:
    d = out / repo
    subprocess.run(["git", "init", "-q", "--bare", str(d)], check=True)
    owner, name = repo.split("__", 1)
    spec = [f"refs/pull/{r.rsplit('/', 1)[-1]}/head:{r}" for r in refs]
    r = subprocess.run(["git", "-C", str(d), "fetch", "-q", "--depth", "1", "--no-tags", f"https://github.com/{owner}/{name}",
                        *spec], capture_output=True, text=True)
    return f"{'ok  ' if r.returncode == 0 else 'FAIL'} {owner}/{name}: {len(refs)} pull requests {r.stderr.strip()[-200:]}"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--split", choices=["qa_dev"], default="qa_dev")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    todo: dict[str, list[str]] = defaultdict(list)
    for c in load(a.split):
        if re.fullmatch(r"[\w.-]+__[\w.-]+", c["repo"]):
            todo[c["repo"]].append(c["head"])
    a.out.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(4) as pool:
        lines = list(pool.map(lambda kv: fetch(a.out, *kv), todo.items()))
    print("\n".join(lines))
    return int(any(x.startswith("FAIL") for x in lines))


if __name__ == "__main__":
    sys.exit(main())
