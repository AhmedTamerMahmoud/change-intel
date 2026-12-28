"""Measure the tool contracts on the oracle's commits (plan steps 22.2 and 22.5).

    uv run python benchmark/oracle/measure_contracts.py --work DIR --oracle benchmark/results/..._oracle_tune.json [--json OUT]

For every commit of the oracle run: would the contract skip the tool, and did the tool report something new there? A miss
is a skipped commit with a new finding. `rule misses` are stricter: the commit runs, but the contract did not expect the
rule that fired, so it was right by luck. Uses the file versions the oracle already fetched (--work); no scanner runs.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures as cf
import json
import os
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "src")]
import oracle  # noqa: E402
from change_intel import tool_contracts  # noqa: E402


def text(work: Path, repo: str, tool: str, sha: str, path: str) -> str | None:
    if sha == oracle.ZERO:
        return None
    f = work / "blobs" / repo / tool / sha[:2] / (sha + Path(path).suffix)
    if not f.is_file():                                  # one content under two extensions is stored once
        f = next(f.parent.glob(sha + ".*"))
    return f.read_text(encoding="utf-8", errors="replace")


def one(job: tuple) -> list[tuple]:
    work, tool, repo, commits, folder = job
    c, out = tool_contracts.load(tool, folder), []
    for x in commits:
        a = tool_contracts.could_report(c, [(p, text(work, repo, tool, o, p), text(work, repo, tool, n, p))
                                            for o, n, p in x["files"]])
        out.append((x["commit"], a.run, a.reasons, sorted(a.rules)))
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--oracle", type=Path, required=True)
    ap.add_argument("--tool", choices=list(oracle.EXT))
    ap.add_argument("--project")
    ap.add_argument("--contracts", type=Path)
    ap.add_argument("--json", type=Path)
    a = ap.parse_args(argv)
    sel = tomllib.loads((HERE / "selection.toml").read_text(encoding="utf-8"))
    total: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    report = []
    with cf.ProcessPoolExecutor(os.cpu_count()) as ex:
        for run in json.loads(a.oracle.read_text(encoding="utf-8"))["runs"]:
            tool, name = run["tool"], run["repo"].split("/")[1]
            if a.tool not in (None, tool) or a.project not in (None, name):
                continue
            hist = oracle.history(a.work / "repos" / name, run["head"], sel["commits"], oracle.EXT[tool])
            assert len(hist) == run["commits"], (name, len(hist), run["commits"])
            jobs = [(a.work, tool, name, hist[i::16], a.contracts) for i in range(16)]
            pos = {p["commit"]: p["new"] for p in run["positives"]}
            n, misses, luck, why = collections.Counter(), [], [], collections.Counter()
            for commit, runs, reasons, rules in (r for part in ex.map(one, jobs) for r in part):
                new = pos.get(commit, [])
                high = [f for f in new if f[1] != "LOW"]
                n.update(commits=1, skipped=not runs, positives=bool(new), medium=bool(high),
                         missed=bool(new) and not runs, missed_medium=bool(high) and not runs)
                if new and not runs:
                    misses.append({"commit": commit, "new": new})
                if runs:
                    why.update(rules if ": " not in reasons[0] or "could match" in reasons[0] else [reasons[0].split(": ")[-1]])
                    gone = sorted({f[0] for f in new} - set(rules))
                    if gone:
                        n["rule_missed"] += 1
                        luck.append({"commit": commit, "rules": gone, "reason": reasons[0]})
            total[tool].update(n)
            report.append({"tool": tool, "repo": run["repo"], **n, "misses": misses, "rule_misses": luck,
                           "runs_most_for": why.most_common(12)})
            print(f"{tool:<8}{name:<14} skipped {n['skipped']:>4} of {n['commits']:<5} ({n['skipped'] / n['commits']:.0%})  "
                  f"missed {n['missed']} of {n['positives']} (medium+ {n['missed_medium']} of {n['medium']})  "
                  f"rule misses {n['rule_missed']}", flush=True)
    for tool, n in total.items():
        caught = n["positives"] - n["missed"]
        bound = oracle.upper(n["positives"]) if caught == n["positives"] else None
        print(f"{tool:<8}{'ALL':<14} skipped {n['skipped']} of {n['commits']} ({n['skipped'] / n['commits']:.1%})  missed "
              f"{n['missed']} of {n['positives']} (medium+ {n['missed_medium']} of {n['medium']})  95% bound "
              f"{'-' if bound is None else format(bound, '.1%')}")
    if a.json:
        a.json.write_text(json.dumps({"plan_step": "22.5" if "sealed" in a.oracle.name else "22.2", "oracle": a.oracle.name, "total": {k: dict(v) for k, v in total.items()},
                                      "projects": report}, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
