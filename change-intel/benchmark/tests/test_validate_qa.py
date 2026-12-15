"""benchmark/validate_qa.py: the manual QA cases' form (plan step 19.1)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import validate_qa  # noqa: E402

PATCH = ("diff --git a/src/checkout.py b/src/checkout.py\n--- a/src/checkout.py\n+++ b/src/checkout.py\n"
         "@@ -1,1 +1,2 @@\n total = 0\n+total += discount\n")


def case(root: Path, cid="qa-shop-discount", split="qa_dev", project="o/shop", qa=None, second=None, extra="") -> Path:
    d = root / cid
    d.mkdir(parents=True)
    (d / "change.patch").write_text(PATCH, encoding="utf-8")
    qa = qa or 'level = "required"\nrules = ["R3"]\nfiles = ["src/checkout.py"]\n'
    body = (f'id = "{cid}"\nsplit = "{split}"\nproject = "{project}"\nsource_url = "https://x/1"\ntitle = "t"\n{extra}'
            f"[labels.qa]\n{qa}")
    if second is not None:
        body += f"[labels.qa_second]\n{second}"
    (d / "case.toml").write_text(body, encoding="utf-8")
    return d


def test_a_good_case_passes(tmp_path):
    case(tmp_path)
    errors, infos = validate_qa.validate_all(tmp_path)
    assert errors == [] and infos[0]["level"] == "required"


@pytest.mark.parametrize("qa, why", [
    ('level = "maybe"\n', "not in"),
    ('level = "none"\nrules = ["R1"]\n', "no rules and no files"),
    ('level = "required"\nrules = ["C1"]\nfiles = ["src/checkout.py"]\n', "needs a rule of that level"),
    ('level = "required"\nrules = ["R9"]\nfiles = ["src/checkout.py"]\n', "not rules of this guide"),
    ('level = "consider"\nrules = ["C2"]\n', "at least one file"),
    ('level = "consider"\nrules = ["C2"]\nfiles = ["other.py"]\n', "not in the patch"),
    ('level = "none"\nsecurity = "high"\n', "unknown keys"),
])
def test_bad_labels_are_errors(tmp_path, qa, why):
    case(tmp_path, qa=qa)
    errors, _ = validate_qa.validate_all(tmp_path)
    assert any(why in e for e in errors), errors


def test_a_project_in_two_splits_is_an_error(tmp_path):
    case(tmp_path, "qa-shop-a")
    case(tmp_path, "qa-shop-b", split="qa_holdout")
    errors, _ = validate_qa.validate_all(tmp_path)
    assert any("more than one split" in e for e in errors)


def test_second_label_only_on_the_sealed_split(tmp_path):
    second = 'level = "none"\nlabelled_by = "ahmed-ibrahim"\n'
    case(tmp_path, "qa-shop-a", second=second)
    errors, _ = validate_qa.validate_all(tmp_path)
    assert any("is for sealed cases" in e for e in errors)


def test_second_label_on_qa_holdout2(tmp_path):
    second = 'level = "required"\nrules = ["R3"]\nfiles = ["src/checkout.py"]\nlabelled_by = "second-session"\n'
    case(tmp_path, "qa-shop-a", split="qa_holdout2", second=second)
    errors, infos = validate_qa.validate_all(tmp_path)
    assert errors == [] and infos[0]["second"] == "required"


def test_a_project_in_qa_holdout_and_qa_holdout2_is_an_error(tmp_path):
    case(tmp_path, "qa-shop-a", split="qa_holdout")
    case(tmp_path, "qa-shop-b", split="qa_holdout2")
    errors, _ = validate_qa.validate_all(tmp_path)
    assert any("more than one split" in e for e in errors)


def test_counts_never_name_a_case(tmp_path, capsys):
    case(tmp_path, "qa-shop-a", split="qa_holdout", second='level = "required"\nrules = ["R1"]\nfiles = ["src/checkout.py"]\n')
    assert validate_qa.main(["--root", str(tmp_path), "--counts"]) == 0
    out = capsys.readouterr().out
    assert "qa-shop-a" not in out and "two labels on 1, same level on 1" in out


def test_the_real_folder_has_no_errors():
    errors, _ = validate_qa.validate_all()
    assert errors == []
