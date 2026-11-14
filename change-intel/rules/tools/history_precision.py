#!/usr/bin/env python3
"""Precision check on real history: run every rule over the last N commits of git repos.

Ordinary commits of mature projects are overwhelmingly benign, so the share of commits whose
deterministic floor rises above `low` approximates the false-alarm rate the rules add.

    git clone --shallow-since=2024-01-01 https://github.com/pallets/flask /tmp/repos/flask
    python rules/tools/history_precision.py /tmp/repos/flask [/tmp/repos/other ...] --limit 400

Prints per repo: commits scanned, floor distribution, the commits raised above low (with the
rule ids that raised them) and how often each content rule fired, with sample lines.
Merge commits and root / grafted commits (no single parent) are skipped.
"""

import argparse
import collections
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check  # noqa: E402


def scan_repo(repo: str, limit: int, rules) -> dict:
    by_id = {r.id: r for r in rules.content_rules}
    log = subprocess.run(
        ["git", "-C", repo, "log", "--no-merges", f"--max-count={limit}", "--format=%H %P"],
        capture_output=True, text=True, check=True,
    ).stdout.splitlines()
    shas = [ln.split()[0] for ln in log if len(ln.split()) == 2]
    floors, hits, samples, raised = collections.Counter(), collections.Counter(), collections.defaultdict(list), []
    for sha in shas:
        diff = subprocess.run(["git", "-C", repo, "show", "--no-color", "-M", "--format=", sha], capture_output=True)
        files = check.parse_diff(diff.stdout.decode("utf-8", "replace"))
        signals = check.scan(files, rules, check.git_show_reader(repo, sha))
        floor = check.deterministic_floor(signals)
        floors[floor] += 1
        if check.RISKS.index(floor) > check.RISKS.index("low"):
            raised.append((sha[:10], floor, sorted({s["id"] for s in signals if s["min_risk"] == floor})))
        for s in signals:
            if s["source"] != "content":
                continue
            hits[s["id"]] += 1
            if len(samples[s["id"]]) < 2:
                f = next(f for f in files if f.path == s["file"])
                kind = "+" if by_id[s["id"]].on == "added" else "-"
                text = next((ln.text for ln in f.lines if ln.kind == kind and (ln.new_no if kind == "+" else ln.old_no) == s["line"]), "?")
                samples[s["id"]].append(f"{sha[:10]} {s['file']}:{s['line']}  {text.strip()[:110]}")
    return {"commits": len(shas), "floors": floors, "raised": raised, "hits": hits, "samples": samples}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("repos", nargs="+")
    ap.add_argument("--limit", type=int, default=400, help="commits per repo (default 400)")
    args = ap.parse_args()
    rules = check.load_rules()
    total = total_raised = 0
    for repo in args.repos:
        res = scan_repo(repo, args.limit, rules)
        total += res["commits"]
        total_raised += len(res["raised"])
        floors = {k: res["floors"][k] for k in check.RISKS if res["floors"][k]}
        print(f"== {repo}: {res['commits']} commits, floors {floors}, above low: {len(res['raised'])}")
        for sha, floor, ids in res["raised"]:
            print(f"   raised {sha} {floor:8} {ids}")
        for rid, n in res["hits"].most_common():
            print(f"   {n:4} {rid}")
            for line in res["samples"][rid]:
                print(f"          {line}")
    if total:
        print(f"TOTAL {total} commits, {total_raised} above low ({100 * total_raised / total:.2f}%)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
