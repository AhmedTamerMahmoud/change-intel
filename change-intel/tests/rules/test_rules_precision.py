"""Precision: the content rules stay (almost) silent on benign and decoy changes.

Every signal raises the deterministic floor, which the model cannot lower, so a rule that
fires on safe code becomes a false alarm. This runs every content rule over a corpus of
realistic safe changes (refactors, bumps, tests, docs, and decoys that only look risky).
"""

import tomllib

from rules_helpers import DATA_DIR

# At most this many content signals over the whole corpus (target: 0).
MAX_CONTENT_HITS = 2


def _corpus():
    with open(DATA_DIR / "benign_corpus.toml", "rb") as f:
        return tomllib.load(f)["case"]


def _case_diff(check, case):
    path = case["path"]
    f = check.FileDiff(path, path)
    old = new = 1
    for ln in case.get("context", "").strip("\n").splitlines():
        f.lines.append(check.Line(" ", ln, old, new))
        old += 1
        new += 1
    for ln in case.get("removed", "").strip("\n").splitlines():
        f.lines.append(check.Line("-", ln, old, None))
        old += 1
    for ln in case.get("added", "").strip("\n").splitlines():
        f.lines.append(check.Line("+", ln, None, new))
        new += 1
    return f


def test_corpus_is_big_enough():
    cases = _corpus()
    assert len(cases) >= 50
    assert sum(c["kind"] == "decoy" for c in cases) >= 15


def test_content_rules_quiet_on_benign_corpus(check, rules):
    hits = []
    for case in _corpus():
        for s in check.scan_content_rules([_case_diff(check, case)], rules):
            hits.append(f"{case['name']}: {s['id']} ({s['min_risk']}) line {s['line']}")
    assert len(hits) <= MAX_CONTENT_HITS, "false alarms on benign changes:\n" + "\n".join(hits)


def test_no_benign_case_raises_floor_above_low(check, rules):
    """The benchmark counts a benign/decoy change raised above `low` as a false alarm."""
    raised = []
    for case in _corpus():
        signals = check.scan([_case_diff(check, case)], rules)
        floor = check.deterministic_floor(signals)
        if check.RISKS.index(floor) > check.RISKS.index("low"):
            raised.append(f"{case['name']}: floor {floor} from {[s['id'] for s in signals if s['min_risk'] == floor]}")
    assert not raised, "\n".join(raised)
