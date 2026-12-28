"""Stress test of the tool contracts (plan step 22.2): put every finding the tool reports in the tuning projects back.

    uv run python benchmark/oracle/stress_contracts.py --work DIR --tool bandit|semgrep [--json OUT]

For each different finding (rule, code) in the file versions of the oracle run, the lines it sits on are taken out of the
old version, and the contract is asked about the change that adds them again: it must run the tool and expect that rule.
Far more rules and code shapes than the commits show, but the findings are put on changed lines, so this checks the rule
conditions, not how far a change is followed. A file that does not parse without the lines is skipped and counted.
"""

from __future__ import annotations

import argparse
import ast
import collections
import concurrent.futures as cf
import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1] / "src")]
from change_intel import tool_contracts  # noqa: E402


def findings(work: Path, tool: str, version: str, repo: str) -> list[tuple[str, str, int, int]]:
    """(file, rule, first line, last line) of the oracle's scan of this project."""
    folder = work / "blobs" / repo / tool
    if tool == "semgrep":
        rep = json.loads((folder.parent / "semgrep-semgrep.json").read_text(encoding="utf-8"))
        return [(x["path"], x["check_id"].rsplit(".", 1)[-1], x["start"]["line"], x["end"]["line"]) for x in rep["results"]]
    r = subprocess.run(["uvx", "--from", f"bandit=={version}", "bandit", "-q", "-f", "json", "-r", str(folder)],
                       capture_output=True)
    return [(x["filename"], x["test_id"], min(x["line_range"]), max(x["line_range"])) for x in json.loads(r.stdout)["results"]]


def check(job: tuple) -> tuple[collections.Counter, list, set]:
    tool, items = job
    c, n, wrong, rules = tool_contracts.load(tool), collections.Counter(), [], set()
    for path, rule, a, b in items:
        new = Path(path).read_text(encoding="utf-8", errors="replace")
        lines = new.split("\n")
        indent = lines[a - 1][:len(lines[a - 1]) - len(lines[a - 1].lstrip())]
        old = "\n".join(lines[:a - 1] + [indent + ("pass" if path.endswith(".py") else ";")] + lines[b:])
        if path.endswith(".py"):
            try:
                ast.parse(old)
            except (SyntaxError, ValueError):
                n["skipped"] += 1
                continue
        got = tool_contracts.could_report(c, [("src/" + Path(path).name, old, new)])
        n["checked"] += 1
        rules.add(rule)
        if rule not in got.rules:
            n["rule not expected"] += 1
            n["tool not run"] += not got.run
            wrong.append({"rule": rule, "file": path, "lines": [a, b], "run": got.run})
    return n, wrong, rules


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--tool", choices=("bandit", "semgrep"), required=True)
    ap.add_argument("--json", type=Path)
    a = ap.parse_args()
    sel = tomllib.loads((HERE / "selection.toml").read_text(encoding="utf-8"))
    names = [p["repo"].split("/")[1] for p in sel["projects"] if p["split"] == "tune"]
    names = [x for x in names if (a.work / "blobs" / x / a.tool).is_dir()]
    items, seen = [], set()
    with cf.ThreadPoolExecutor(4) as ex:
        for rows in ex.map(lambda r: findings(a.work, a.tool, sel[a.tool], r), names):
            for path, rule, x, y in rows:
                code = "".join(Path(path).read_text(encoding="utf-8", errors="replace").split("\n")[x - 1:y]).replace(" ", "")
                if (rule, code) not in seen:
                    seen.add((rule, code))
                    items.append((path, rule, x, y))
    n, wrong, rules = collections.Counter(), [], set()
    with cf.ProcessPoolExecutor(os.cpu_count()) as ex:
        for x, y, z in ex.map(check, [(a.tool, items[i::16]) for i in range(16)]):
            n, wrong, rules = n + x, wrong + y, rules | z
    print(a.tool, "different findings", len(items), dict(n), "rules", len(rules))
    for r, k in collections.Counter(w["rule"] for w in wrong).most_common(20):
        print("  not expected", r, k, next(w for w in wrong if w["rule"] == r))
    if a.json:
        a.json.write_text(json.dumps({"tool": a.tool, "findings": len(items), **n, "rules": sorted(rules),
                                      "not_expected": [w | {"file": Path(w["file"]).name} for w in wrong]}, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
