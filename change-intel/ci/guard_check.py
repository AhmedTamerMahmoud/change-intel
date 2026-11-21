"""Fail the pipeline if a baseline test is missing anywhere it must appear.

    python ci/guard_check.py [--catalogue policy/tests.toml] [--assessment assessment.json]
                             [--matrix MATRIX_JSON_OR_FILE ...] [--results DIR]

Checks (each one is skipped if its input is not given, except the catalogue):
  1. catalogue: baseline is non-empty, every baseline id has an entry, baseline tests have no
     categories (they always run).
  2. assessment: tests.baseline contains every catalogue baseline test; risk_level is not below the
     deterministic floor; human_review is true when risk_level >= high; every added test exists.
  3. matrix: the union of the given matrices contains every baseline test.
  4. results: every baseline test left a result.json (from ci/run_test.py) and actually ran
     (status passed, findings or not_applicable; error/skipped/missing = the scan did not happen).

Exit 0 = all good, 1 = guard violated, 2 = bad input. Problems are printed one per line; with
$GITHUB_STEP_SUMMARY set they are also added to the job summary.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import Catalogue, load_assessment, load_catalogue, risk_rank, safe_console  # noqa: E402

RAN = {"passed", "findings", "not_applicable"}


def check_catalogue(cat: Catalogue) -> list[str]:
    return [f"catalogue: {e}" for e in cat.errors]


def check_assessment(cat: Catalogue, a: dict) -> list[str]:
    out: list[str] = []
    tests = a.get("tests") if isinstance(a.get("tests"), dict) else {}
    listed = tests.get("baseline") if isinstance(tests.get("baseline"), list) else []
    for b in cat.baseline:
        if b not in listed:
            out.append(f"assessment: baseline test {b!r} is missing from tests.baseline")
    rl, fl = risk_rank(a.get("risk_level")), risk_rank(a.get("deterministic_floor"))
    if rl < 0:
        out.append(f"assessment: invalid risk_level {a.get('risk_level')!r}")
    elif fl >= 0 and rl < fl:
        out.append(f"assessment: risk_level {a['risk_level']} is below the deterministic floor "
                   f"{a['deterministic_floor']}")
    if rl >= risk_rank("high") and a.get("human_review") is not True:
        out.append("assessment: human_review must be true when risk_level is high or critical")
    return out


def matrix_ids(spec: str) -> list[str]:
    """A matrix given as JSON text or as a path to a JSON file."""
    text = spec
    if not spec.lstrip().startswith("{") and Path(spec).is_file():
        text = Path(spec).read_text(encoding="utf-8")
    data = json.loads(text)
    return [e.get("id") for e in data.get("include", []) if isinstance(e, dict)]


def check_matrices(cat: Catalogue, specs: list[str]) -> list[str]:
    ids: set[str] = set()
    for s in specs:
        ids.update(matrix_ids(s))
    return [f"matrix: baseline test {b!r} is not scheduled" for b in cat.baseline if b not in ids]


def read_results(folder: Path) -> dict[str, dict]:
    """The result.json of each test, read only from where ci/run_test.py and the artifact download put it:
    `folder/change-intel-test-<id>/<id>/result.json` (or `folder/<id>/result.json` for a local `reports/` folder),
    and only when the id inside matches the folder. Test jobs run code from the pull request and upload their
    whole `reports/` folder, so a result.json anywhere else, or one that claims another test's id, is ignored: it
    must not be able to stand in for a scan that failed or did not run. Two files for one id fail closed."""
    out: dict[str, dict] = {}
    seen: dict[str, Path] = {}
    for p in sorted(folder.rglob("result.json")):
        tid = p.parent.name
        grand = p.parent.parent
        placed = grand == folder or (grand.name == f"change-intel-test-{tid}" and grand.parent == folder)
        if not placed:
            continue
        try:
            r = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(r, dict) or r.get("id") != tid:
            continue
        if tid in seen:
            out[tid] = {"id": tid, "status": "error",
                        "detail": f"two result.json files for {tid} ({seen[tid]} and {p}): not trusted"}
            continue
        seen[tid] = p
        out[tid] = r
    return out


def check_results(cat: Catalogue, folder: Path) -> list[str]:
    results = read_results(folder)
    out = []
    for b in cat.baseline:
        r = results.get(b)
        if r is None:
            out.append(f"results: baseline test {b!r} produced no result (did not run)")
        elif r.get("status") not in RAN:
            out.append(f"results: baseline test {b!r} did not complete (status {r.get('status')!r}: "
                       f"{str(r.get('detail', ''))[:200]})")
    return out


def main(argv: list[str] | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Fail if a baseline test is missing.")
    ap.add_argument("--catalogue")
    ap.add_argument("--assessment")
    ap.add_argument("--matrix", action="append", default=[], help="matrix JSON or file; repeatable")
    ap.add_argument("--results", help="folder holding result.json files from ci/run_test.py")
    args = ap.parse_args(argv)

    try:
        cat = load_catalogue(args.catalogue)
    except (OSError, ValueError) as exc:
        print(f"cannot load catalogue: {exc}", file=sys.stderr)
        return 2
    problems = check_catalogue(cat)
    if args.assessment:
        a, errs = load_assessment(args.assessment)
        if a is None:
            problems += [f"assessment: {e}" for e in errs]
        else:
            problems += check_assessment(cat, a)
    if args.matrix:
        try:
            problems += check_matrices(cat, args.matrix)
        except (OSError, ValueError) as exc:
            problems.append(f"matrix: unreadable ({exc})")
    if args.results:
        problems += check_results(cat, Path(args.results))

    for p in problems:
        print(f"GUARD: {p}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("### Change-intel guard\n\n")
            if problems:
                f.write("".join(f"- :x: {p}\n" for p in problems))
            else:
                f.write(f"- :white_check_mark: baseline intact ({', '.join(cat.baseline)})\n")
            f.write("\n")
    if not problems:
        print(f"guard ok: baseline {', '.join(cat.baseline)} present")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
