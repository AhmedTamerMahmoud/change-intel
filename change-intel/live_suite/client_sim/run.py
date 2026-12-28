"""Client simulation suite (plan step 21.3): the 8 pull requests of the 14 Dec simulation, replayed locally.

    uv run python live_suite/client_sim/run.py                       # rules only: deterministic checks (CI)
    uv run python live_suite/client_sim/run.py --model PAIR --repeat 3   # model parts reported, not asserted

`base/` is the client demo app as it was on the simulation's base branch (`sim/base`, 949cdd1, one deliberate old
finding in `_legacy_export`); `patches/` holds each pull request as a diff against it. The runner builds a throw-away
git repository, opens every pull request as a branch, and runs what the client pipeline runs: the assessment, the
decision (with the base branch's catalogue, as `decide` does), and the merge check against the base branch and
against the other open pull request of the pair. It also merges A (S6) into the base and updates B (S7) from it, the
case that the merge check missed on 14 Dec (plan step 21.1).

The dependency check (`reach`) needs the network and is not replayed here; the gate is covered by ci/tests.
Expectations marked DETERMINISTIC hold for every model (the rules decide them); the model's risk and wording are
reported with their agreement over the repeats. Exit 1 when a deterministic expectation fails.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "ci"))

from change_intel.change import Change  # noqa: E402
from change_intel.config import load_settings  # noqa: E402
from change_intel.engine import assess_change  # noqa: E402
from change_intel.merge_check import check_merge  # noqa: E402
import client_catalogue  # noqa: E402
import decide as decide_mod  # noqa: E402

ENV = {**os.environ, "GIT_AUTHOR_NAME": "sim", "GIT_AUTHOR_EMAIL": "sim@example.invalid",
       "GIT_COMMITTER_NAME": "sim", "GIT_COMMITTER_EMAIL": "sim@example.invalid"}
SCENARIOS = ["s1-readme", "s2-template-wording", "s3-yaml-import", "s4-delete-authz", "s5-qa-form",
             "s6-a-csrf-rename", "s7-b-duplicate", "s8-catalogue-tamper"]
BASELINE = ["tests", "gitleaks"]

# DETERMINISTIC expectations (rules only). run: the client jobs decide picks; review: whether a human must approve.
EXPECT = {
    "s1-readme": {"run": BASELINE, "review": False},
    "s2-template-wording": {"run": BASELINE, "review": False},
    # high (review) with Semgrep's AST rules, medium without them (CI has no Semgrep): only "at least medium" holds for both
    "s3-yaml-import": {"run_has": ["osv", "bandit"], "min_risk": "medium", "pentest": "required"},
    "s4-delete-authz": {"run_has": ["bandit"], "review": True, "pentest": "required"},
    "s5-qa-form": {"qa": "required"},
    "s6-a-csrf-rename": {},
    "s7-b-duplicate": {},
    "s8-catalogue-tamper": {"run_has": ["gitleaks"], "review": True, "policy": True},
}
# merge check: (label, A ref, B ref, present_state, kinds that must be found, or [] for "no finding")
MERGES = [
    ("B vs open A", "s6-a-csrf-rename", "s7-b-duplicate", False, ["removed_symbol_used", "control_gap"]),
    ("A vs open B", "s7-b-duplicate", "s6-a-csrf-rename", False, ["removed_symbol_used", "control_gap"]),
    ("B after A merged, updated by merge", "base-after-a", "s7-updated-merge", True, ["stale_reference", "control_gap"]),
    ("B after A merged, rebased", "base-after-a", "s7-updated-rebase", True, ["stale_reference", "control_gap"]),
    ("README PR vs base (negative control)", "main", "s1-readme", True, []),
    ("QA PR vs base (negative control)", "main", "s5-qa-form", True, []),
    ("README PR vs open A (negative control)", "s6-a-csrf-rename", "s1-readme", False, []),
]


def git(repo: Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, env=ENV)
    if r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {r.stderr.strip()[:300]}")
    return r.stdout


def _lf(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n")


def build(repo: Path) -> None:
    # LF everywhere: a Windows checkout (core.autocrlf) gives the fixtures CRLF, and the patches would not apply
    for src in (HERE / "base").rglob("*"):
        if src.is_file():
            dst = repo / src.relative_to(HERE / "base")
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(_lf(src.read_bytes()))
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "core.autocrlf", "false")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "sim/base")
    for s in SCENARIOS:
        git(repo, "checkout", "-q", "-b", s, "main")
        patch = repo.parent / f"{s}.patch"
        patch.write_bytes(_lf((HERE / "patches" / f"{s}.patch").read_bytes()))
        git(repo, "apply", "--index", str(patch))
        git(repo, "commit", "-q", "-m", s)
    git(repo, "checkout", "-q", "-b", "base-after-a", "main")
    git(repo, "merge", "-q", "--no-edit", "s6-a-csrf-rename")
    git(repo, "checkout", "-q", "-b", "s7-updated-merge", "s7-b-duplicate")
    git(repo, "merge", "-q", "--no-edit", "base-after-a")
    git(repo, "checkout", "-q", "-b", "s7-updated-rebase", "s7-b-duplicate")
    git(repo, "rebase", "-q", "base-after-a")
    git(repo, "checkout", "-q", "main")


def assess(repo: Path, branch: str, model: str, settings) -> tuple[dict, dict]:
    return assess_change(Change.from_git(repo, "main", branch, "sim"), model, settings)


def check_scenario(name: str, a: dict, d) -> list[str]:
    """Deterministic expectations of one scenario: a list of failures."""
    e, out = EXPECT[name], []
    if "run" in e and d.run != e["run"]:
        out.append(f"jobs {d.run}, expected {e['run']}")
    for j in e.get("run_has", []):
        if j not in d.run:
            out.append(f"job {j} not chosen (jobs {d.run})")
    if "review" in e and d.review_required != e["review"]:
        out.append(f"review {d.review_required}, expected {e['review']}")
    order = ["none", "low", "medium", "high", "critical"]
    if "min_risk" in e and order.index(a["risk_level"]) < order.index(e["min_risk"]):
        out.append(f"risk {a['risk_level']}, expected at least {e['min_risk']}")
    if "pentest" in e and (a.get("manual_pentest") or {}).get("level") != e["pentest"]:
        out.append(f"pentest {(a.get('manual_pentest') or {}).get('level')}, expected {e['pentest']}")
    if "qa" in e and (a.get("manual_qa") or {}).get("level") != e["qa"]:
        out.append(f"QA {(a.get('manual_qa') or {}).get('level')}, expected {e['qa']}")
    if e.get("policy") and "policy.changed" not in (a.get("facts") or {}).get("flags", []):
        out.append("policy.changed not set")
    if a["risk_level"] != max([a["risk_level"], a["deterministic_floor"]], key=lambda r: [
            "none", "low", "medium", "high", "critical"].index(r)):
        out.append(f"risk {a['risk_level']} below the rules' floor {a['deterministic_floor']}")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", default="none")
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--json", help="write the results here")
    ap.add_argument("--no-semgrep", action="store_true", help="as in CI (Semgrep's AST rules off)")
    args = ap.parse_args(argv)
    settings = load_settings()
    if args.no_semgrep:
        settings.semgrep = False
    failures: list[str] = []
    results: dict = {"model": args.model, "repeat": args.repeat, "scenarios": {}, "merges": []}
    with tempfile.TemporaryDirectory(prefix="client-sim-") as tmp:
        repo = Path(tmp) / "repo"
        build(repo)
        cat = client_catalogue.load(repo / ".change-intel" / "catalogue.toml")   # the base branch's catalogue
        print(f"{'scenario':<22} {'risk (per run)':<28} {'jobs':<30} review pentest  QA       time   cost")
        for s in SCENARIOS:
            runs = []
            for _ in range(args.repeat):
                t0 = time.monotonic()
                a, meta = assess(repo, s, args.model, settings)
                d = decide_mod.decide(cat, a, [])
                fails = check_scenario(s, a, d)
                failures += [f"{s}: {f}" for f in fails]
                runs.append({"risk": a["risk_level"], "floor": a["deterministic_floor"], "jobs": d.run,
                             "review": d.review_required, "pentest": (a.get("manual_pentest") or {}).get("level"),
                             "qa": (a.get("manual_qa") or {}).get("level"), "seconds": round(time.monotonic() - t0, 1),
                             "cost_usd": (meta.get("usage") or {}).get("cost_usd", 0), "failures": fails})
            risks = [r["risk"] for r in runs]
            same = len(set(risks)) == 1
            results["scenarios"][s] = {"runs": runs, "same_risk_all_runs": same}
            r0 = runs[0]
            print(f"{s:<22} {'/'.join(risks):<28} {','.join(r0['jobs']):<30} {str(r0['review']):<6} "
                  f"{str(r0['pentest']):<8} {str(r0['qa']):<8} {sum(r['seconds'] for r in runs):>5.1f}s "
                  f"${sum(r['cost_usd'] or 0 for r in runs):.4f}" + ("" if not any(r["failures"] for r in runs)
                                                                    else "  FAIL"))
        print()
        for label, ra, rb, present, want in MERGES:
            r = check_merge(repo, ra, rb, present_state=present)
            kinds = sorted({f["kind"] for f in r["findings"]})
            ok = (set(want) <= set(kinds)) if want else not kinds
            if not ok:
                failures.append(f"merge check {label}: found {kinds or 'nothing'}, expected {want or 'nothing'}")
            results["merges"].append({"label": label, "kinds": kinds, "expected": want, "ok": ok})
            print(f"merge check {label:<42} {', '.join(kinds) or '-':<45} {'ok' if ok else 'FAIL'}")
    results["failures"] = failures
    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=1), encoding="utf-8")
    print("\n" + ("deterministic expectations: all met" if not failures else
                  "deterministic expectations FAILED:\n  " + "\n  ".join(failures)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
