"""Replay proposed plan step 12 guard rules on saved benchmark results (no engine run, no model call, $0).

A replay is not a measurement: it only re-reads the saved assessments. Every rule here only raises risk or adds a
test, like the guard. Usage, from change-intel/:

    uv run python benchmark/replay_step12.py benchmark/results/20261122-step9.2_openrouter-gemma-4-31b-it+qwen3.8-27b_3pass.json

Rules replayed:
  12.2(b)   a security_fix / weakens_control backed by a firm authentication, authorization or crypto_secrets signal is
           at least high
  12.4     authz_two_user_tests also for a security_fix / weakens_control at any risk (6.2 adds it at high and more)
  dropped  sast_semgrep_deep for every security_fix / weakens_control (an earlier idea: no gain)
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

RISKS = ["none", "low", "medium", "high", "critical"]
REVIEW = {"security_fix", "weakens_control"}
HIGH_AREAS = {"authentication", "authorization", "crypto_secrets"}


def rank(r: str) -> int:
    return RISKS.index(r)


def risk_with_rule(run: dict) -> str:
    """12.2(b): the predicted risk after the proposed guard rule."""
    a = run["assessment"]
    risk = run["predicted"]["risk_level"]
    if a.get("change_type") in REVIEW and rank(risk) < rank("high"):
        firm = {s["category"] for s in a["signals"] if not s.get("hint")}
        if firm & HIGH_AREAS:
            return "high"
    return risk


def risk_table(runs: list[dict], rule: bool) -> dict[str, dict]:
    st: dict[str, Counter] = defaultdict(Counter)
    for x in runs:
        label = x["label"]["risk_level"]
        pred = risk_with_rule(x) if rule else x["predicted"]["risk_level"]
        s = st[x["kind"]]
        s["runs"] += 1
        s["exact"] += pred == label
        s["under"] += rank(pred) < rank(label)
        s["over"] += rank(pred) > rank(label)
        s["review"] += rank(pred) >= rank("high")
        s["raised"] += pred != x["predicted"]["risk_level"]
    out = {}
    for kind, s in sorted(st.items()):
        n = s["runs"]
        out[kind] = {"runs": n, "raised": s["raised"],
                     **{m: round(100 * s[m] / n, 1) for m in ("exact", "under", "over", "review")}}
    return out


def tests_line(runs: list[dict], extra: str | None) -> dict:
    """Test recall (baseline counts as selected, like the scorer), on all runs and on CVE fixes, and unneeded tests."""
    req = hit = unneeded = cve_req = cve_hit = 0
    for x in runs:
        a = x["assessment"]
        sel = set(x["predicted"]["tests_added"]) | set(a["tests"]["baseline"])
        if extra and a.get("change_type") in REVIEW:
            sel.add(extra)
        need = set(x["label"]["required_tests"])
        req += len(need)
        hit += len(need & sel)
        unneeded += len(sel & set(x["label"].get("not_needed_tests", [])))
        if x["kind"] == "cve_fix":
            cve_req += len(need)
            cve_hit += len(need & sel)
    return {"test_recall": round(100 * hit / max(req, 1), 1), "cve_test_recall": round(100 * cve_hit / max(cve_req, 1), 1),
            "unneeded_per_case": round(unneeded / max(len(runs), 1), 2)}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("results", nargs="+", type=Path, help="benchmark/results/*.json files with saved runs")
    args = ap.parse_args()
    for path in args.results:
        runs = json.loads(path.read_text(encoding="utf-8"))["runs"]
        print(f"== {path.name} ({len(runs)} runs)")
        for rule in (False, True):
            print(f"  risk, {'12.2(b) rule' if rule else 'as saved  '}:")
            for kind, row in risk_table(runs, rule).items():
                print(f"    {kind:8} {row}")
        for name, extra in (("as saved", None), ("12.4 access net at any risk", "authz_two_user_tests"),
                            ("dropped: deep Semgrep net", "sast_semgrep_deep")):
            print(f"  tests, {name}: {tests_line(runs, extra)}")


if __name__ == "__main__":
    main()
