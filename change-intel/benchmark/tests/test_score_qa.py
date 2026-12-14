"""benchmark/score_qa.py: the manual QA metrics (plan step 19.5)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import score_qa  # noqa: E402


def row(gold, pred, gf=(), hf=()):
    return {"gold": gold, "pred": pred, "gold_files": list(gf), "hotspot_files": list(hf)}


def test_metrics():
    rows = [row("required", "required", ["a.py"], ["b.py", "c.py", "a.py"]),
            row("required", "consider", ["x.py"], ["x.py"]),
            row("consider", "required", ["c.py"], ["d.py"]),
            row("none", "none"), row("none", "consider"), row("none", "required")]
    m = score_qa.metrics(rows)
    assert m["required_recall"] == 0.5 and m["required_precision"] == round(1 / 3, 4)
    assert m["required_on_none"] == round(1 / 3, 4) and m["any_on_none"] == round(2 / 3, 4)
    assert m["file_hit_at_3"] == round(2 / 3, 4)          # a.py in the first three; x.py hit too; c.py missed
    assert m["confusion"]["none"] == {"none": 1, "consider": 1, "required": 1}


def test_the_sealed_split_needs_open_sealed(capsys):
    assert score_qa.main(["--split", "qa_holdout", "--no-save"]) == 2
    assert score_qa.main(["--split", "qa_holdout", "--open-sealed", "--cases", "--no-save"]) == 2
