"""assessment.json + policy/tests.toml -> GitHub Actions matrix JSON.

    python ci/matrix.py --assessment assessment.json [--catalogue policy/tests.toml]
                        [--exclude-baseline | --baseline-only] [--github-output "$GITHUB_OUTPUT"]
    python ci/matrix.py --all [--github-output "$GITHUB_OUTPUT"]     # every catalogue test (nightly full scan)

Prints {"include": [{"id": ..., "tool": ..., "baseline": true, ...}, ...]} on stdout.

* Baseline tests are always included (unless --exclude-baseline, used when the workflow runs the
  baseline in its own job that does not depend on the assessment at all).
* Added tests = policy matches for the assessed categories/risk ∪ engine-listed tests that exist in
  the catalogue. Unknown ids are dropped and listed on stderr and in the `dropped` output.
* If the assessment is missing or invalid the matrix still contains the baseline, every added test
  that the deterministic fields still justify, and `review_required=true`; exit code 0 so the
  baseline runs, the gate then fails until a human approves.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import (  # noqa: E402
    Catalogue, load_assessment, load_catalogue, safe_console, select_tests, write_github_output,
)


def entry(cat: Catalogue, tid: str, baseline: bool, reason: str) -> dict:
    t = cat.tests[tid]
    return {
        "id": tid,
        "name": f"{tid} ({t.tool})" if t.tool else tid,
        "tool": t.tool,
        "baseline": baseline,
        "needs_app": t.needs_app,
        "fetch_depth": 0 if t.needs_history else 1,
        "timeout_minutes": t.timeout_minutes,
        "reason": reason,
    }


def build(cat: Catalogue, assessment: dict | None, *, include_baseline: bool = True,
          include_added: bool = True) -> tuple[dict, dict]:
    """Return (matrix, info). info has dropped ids, risk, categories, review_required."""
    sel = select_tests(cat, assessment)
    include = []
    if include_baseline:
        include += [entry(cat, t, True, "baseline (always runs)") for t in sel.baseline]
    if include_added:
        include += [entry(cat, t, False, sel.reasons.get(t, "")) for t in sel.added]
    review = (not isinstance(assessment, dict)) or bool(assessment.get("human_review", True))
    info = {"dropped": sel.dropped, "risk": sel.risk, "categories": sel.categories,
            "review_required": review, "added": sel.added, "baseline": sel.baseline}
    return {"include": include}, info


def main(argv: list[str] | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--assessment", help="assessment.json (omit with --baseline-only)")
    ap.add_argument("--catalogue", help="policy/tests.toml (default: the one next to ci/)")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--exclude-baseline", action="store_true", help="only the added tests")
    g.add_argument("--baseline-only", action="store_true", help="only the baseline tests")
    g.add_argument("--all", action="store_true",
                   help="every catalogue test except `nightly = false` ones, no assessment (nightly full scan)")
    ap.add_argument("--github-output", help="append matrix=..., count=..., has_tests=... here")
    args = ap.parse_args(argv)

    cat = load_catalogue(args.catalogue)
    if cat.errors:
        for e in cat.errors:
            print(f"catalogue error: {e}", file=sys.stderr)
        return 2

    assessment = None
    if args.all:
        include = [entry(cat, t, t in cat.baseline, "nightly full scan: every test") for t, spec in cat.tests.items()
                   if spec.nightly]
        text = json.dumps({"include": include}, separators=(",", ":"))
        print(text)
        write_github_output({"matrix": text, "count": str(len(include)),
                             "has_tests": "true" if include else "false"}, args.github_output)
        return 0
    if not args.baseline_only:
        if not args.assessment:
            ap.error("--assessment is required unless --baseline-only")
        assessment, problems = load_assessment(args.assessment)
        for p in problems:
            print(f"assessment problem: {p}", file=sys.stderr)
        if problems:
            # Keep whatever is usable (categories, signals, risk) but force human review.
            assessment = dict(assessment) if isinstance(assessment, dict) else None
            if assessment is not None:
                assessment["human_review"] = True

    matrix, info = build(cat, assessment, include_baseline=not args.exclude_baseline,
                         include_added=not args.baseline_only)
    for d in info["dropped"]:
        print(f"dropped unknown test id: {d}", file=sys.stderr)
    text = json.dumps(matrix, separators=(",", ":"))
    print(text)
    write_github_output({
        "matrix": text,
        "count": str(len(matrix["include"])),
        "has_tests": "true" if matrix["include"] else "false",
        "dropped": json.dumps(info["dropped"], separators=(",", ":")),
        "risk": info["risk"],
        "review_required": "true" if info["review_required"] else "false",
    }, args.github_output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
