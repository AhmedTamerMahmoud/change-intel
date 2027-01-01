"""The stored cases are valid, and the validator catches broken ones."""

import json
import shutil
from collections import Counter
from pathlib import Path

import pytest

from benchlib import (CASES_DIR, CATEGORIES, KINDS, MAX_CHANGED_LINES, RISK_LEVELS, PatchError, changed_lines,
                      known_test_ids, load_cases, parse_patch)
from validate import check_split, main, validate_all, validate_case

CASES = load_cases()


def test_all_cases_valid():
    errors, _, infos = validate_all()
    assert errors == []
    assert len(infos) == len(CASES)


def test_enough_cases_and_mix():
    assert len(CASES) >= 120
    kinds = Counter(c.kind for c in CASES)
    assert kinds["cve_fix"] >= 35 and kinds["planted"] >= 30 and kinds["benign"] >= 25 and kinds["decoy"] >= 12


def test_ids_unique_and_match_folders():
    ids = [c.id for c in CASES]
    assert len(ids) == len(set(ids))
    assert all(c.id == c.dir.name for c in CASES)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_case_enums_and_patch(case):
    assert case.kind in KINDS
    assert case.risk_level in RISK_LEVELS
    assert set(case.categories) <= set(CATEGORIES)
    assert set(case.required_tests) <= known_test_ids()
    files = parse_patch(case.patch_text())
    assert files and 0 < changed_lines(files) <= MAX_CHANGED_LINES


def test_split_about_30_percent_per_kind():
    """On the original cases; plan step 7.1's cases are split by project into dev / holdout2, and plan step 12.1's
    sealed holdout3 is held out as a whole, like those of 17.5, 23.2, 27.1, 29.1 and 30.3."""
    for kind in KINDS:
        items = [c for c in CASES if c.kind == kind and c.extra.get("added_by") not in ("7.1", "12.1", "13.2", "17.5", "23.2", "27.1", "29.1", "30.3")]
        share = sum(c.split == "holdout" for c in items) / len(items)
        assert 0.2 <= share <= 0.4, (kind, share)


def test_real_cases_have_provenance():
    for c in CASES:
        if c.kind == "cve_fix":
            assert c.source_url.startswith("https://github.com/") and "/commit/" in c.source_url
            assert c.extra.get("advisory", "").startswith("GHSA-")
        assert c.source_url.startswith(("https://", "synthetic:"))


def test_every_dev_case_has_a_pentest_label():
    """Plan step 17.1; holdout5 since 17.5, holdout6 since 23.2, holdout7 since 27.1, holdout8 since 29.1, holdout9 since 30.3."""
    for split in ("dev", "holdout5", "holdout6", "holdout7", "holdout8", "holdout9"):
        cases = [c for c in CASES if c.split == split]
        assert cases and all(isinstance(c.pentest, dict) and "level" in c.pentest for c in cases)


def test_pentest_label_is_required_on_holdout5(tmp_path):
    toml = GOOD_TOML.split("\n[labels.pentest]")[0].replace('split = "dev"', 'split = "holdout5"')
    errors, _, _ = validate_case(make_case(tmp_path, toml))
    assert len(errors) == 1 and "holdout5 cases need a [labels.pentest]" in errors[0]


def test_pentest_label_is_not_required_outside_dev(tmp_path):
    toml = GOOD_TOML.split("\n[labels.pentest]")[0].replace('split = "dev"', 'split = "holdout"')
    errors, _, _ = validate_case(make_case(tmp_path, toml))
    assert errors == []


def test_check_split_flags_bad_ratio():
    infos = [{"kind": "planted", "split": "dev"}] * 9 + [{"kind": "planted", "split": "holdout"}]
    errs = check_split(infos)
    assert errs and "holdout share" in errs[0]
    ok = [{"kind": "planted", "split": "holdout" if i % 10 in (2, 5, 8) else "dev"} for i in range(20)]
    assert check_split(ok) == []


# ---------------------------------------------------------------- broken cases are caught

GOOD_TOML = '''id = "{id}"
kind = "planted"
split = "dev"
project = "example/app"
source_url = "synthetic: test"

[labels]
security_relevant = true
categories = ["authorization"]
risk_level = "high"
required_tests = ["authz_two_user_tests"]
not_needed_tests = ["iac_checkov"]
notes = "test"

[labels.pentest]
level = "required"
rule = "R2"
files = ["app.py"]
'''
GOOD_PATCH = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1,3 +1,2 @@
 @app.get("/x")
-@login_required
 def x():
"""


def make_case(tmp_path: Path, toml: str = GOOD_TOML, patch: str = GOOD_PATCH, name: str = "case-one") -> Path:
    d = tmp_path / name
    d.mkdir()
    (d / "case.toml").write_text(toml.replace("{id}", name), encoding="utf-8")
    (d / "change.patch").write_text(patch, encoding="utf-8")
    return d


def test_good_case_passes(tmp_path):
    errors, _, info = validate_case(make_case(tmp_path))
    assert errors == []
    assert info["changed_lines"] == 1


@pytest.mark.parametrize("old,new,msg", [
    ('kind = "planted"', 'kind = "exploit"', "kind"),
    ('split = "dev"', 'split = "test"', "split"),
    ('risk_level = "high"', 'risk_level = "severe"', "risk_level"),
    ('categories = ["authorization"]', 'categories = ["authz"]', "unknown categories"),
    ('required_tests = ["authz_two_user_tests"]', 'required_tests = ["made_up_test"]', "catalogue"),
    ('security_relevant = true', 'security_relevant = "yes"', "security_relevant"),
    ('source_url = "synthetic: test"', 'source_url = "ftp://x"', "source_url"),
    ('risk_level = "high"', 'risk_level = "low"', ">= medium"),
    ('id = "{id}"', 'id = "other-id"', "folder name"),
    ('notes = "test"', '', "missing key"),
    ('not_needed_tests = ["iac_checkov"]\n', '', "need labels.not_needed_tests"),
    ('not_needed_tests = ["iac_checkov"]', 'not_needed_tests = ["authz_two_user_tests"]', "both required and not needed"),
    ('not_needed_tests = ["iac_checkov"]', 'not_needed_tests = ["sca_trivy"]', "baseline tests always run"),
    ('not_needed_tests = ["iac_checkov"]', 'not_needed_tests = ["made_up"]', "not_needed_tests not in"),
    ('[labels.pentest]\nlevel = "required"\nrule = "R2"\nfiles = ["app.py"]\n', '', "dev cases need a [labels.pentest]"),
    ('level = "required"', 'level = "maybe"', "pentest.level"),
    ('level = "required"', 'level = "consider"', "not a rule of level consider"),
    ('level = "required"', 'level = "none"', "level none has no rule"),
    ('rule = "R2"\n', '', "not a rule of level required"),
    ('files = ["app.py"]', 'files = []', "at least one file"),
    ('files = ["app.py"]', 'files = ["app.py", "app.py"]', "duplicate pentest.files"),
    ('files = ["app.py"]', 'files = ["other.py"]', "not in the patch"),
    ('files = ["app.py"]', 'files = "app.py"', "list of strings"),
    ('files = ["app.py"]', 'files = ["app.py"]\nwhy = "x"', "unknown keys"),
])
def test_bad_fields_are_errors(tmp_path, old, new, msg):
    errors, _, _ = validate_case(make_case(tmp_path, GOOD_TOML.replace(old, new)))
    assert any(msg in e for e in errors), errors


def test_benign_must_not_be_relevant(tmp_path):
    toml = GOOD_TOML.replace('kind = "planted"', 'kind = "benign"')
    errors, _, _ = validate_case(make_case(tmp_path, toml))
    assert any("security_relevant = false" in e for e in errors)
    assert any("none or low" in e for e in errors)


def test_bad_toml_and_missing_patch(tmp_path):
    errors, _, _ = validate_case(make_case(tmp_path, "id = [", name="bad-toml"))
    assert errors
    d = make_case(tmp_path, name="no-patch")
    (d / "change.patch").unlink()
    errors, _, _ = validate_case(d)
    assert any("missing" in e for e in errors)


def test_truncated_patch_is_error(tmp_path):
    errors, _, _ = validate_case(make_case(tmp_path, patch=GOOD_PATCH.rsplit("\n", 2)[0] + "\n"))
    assert any("does not parse" in e for e in errors)


def test_oversized_patch_is_error(tmp_path):
    body = "".join(f"+line {i}\n" for i in range(MAX_CHANGED_LINES + 1))
    patch = f"--- a/big.py\n+++ b/big.py\n@@ -0,0 +1,{MAX_CHANGED_LINES + 1} @@\n{body}"
    errors, _, _ = validate_case(make_case(tmp_path, patch=patch))
    assert any("limit" in e for e in errors)


def test_duplicate_ids_detected(tmp_path):
    root = tmp_path / "cases"
    root.mkdir()
    make_case(root, name="case-one")
    d2 = make_case(root, name="case-two")
    (d2 / "case.toml").write_text(GOOD_TOML.replace("{id}", "case-one"), encoding="utf-8")
    errors, _, _ = validate_all(root)
    assert any("duplicate id" in e for e in errors)


def test_main_exit_codes(tmp_path, capsys):
    assert main(["--quiet"]) == 0
    root = tmp_path / "cases"
    root.mkdir()
    shutil.copytree(CASES_DIR / CASES[0].id, root / CASES[0].id)
    (root / CASES[0].id / "change.patch").write_text("not a diff\n", encoding="utf-8")
    assert main(["--cases-dir", str(root), "--quiet"]) == 1


# ---------------------------------------------------------------- patch parser

def test_parse_git_patch_with_mail_header_and_new_file():
    text = """From abc
Subject: x

diff --git a/new.txt b/new.txt
new file mode 100644
index 0000000..e69de29
--- /dev/null
+++ b/new.txt
@@ -0,0 +1,2 @@
+a
+b
diff --git a/old.py b/old.py
--- a/old.py
+++ b/old.py
@@ -1 +1 @@
-x = 1
+x = 2
\\ No newline at end of file
diff --git a/img.png b/img.png
Binary files a/img.png and b/img.png differ
"""
    files = parse_patch(text)
    assert [f.path for f in files] == ["new.txt", "old.py", "img.png"]
    assert files[0].old_path is None and files[0].added == 2
    assert (files[1].added, files[1].removed) == (1, 1)
    assert files[2].binary
    assert changed_lines(files) == 4


def test_parse_plain_unified_diff_multiple_hunks():
    text = """--- a.py
+++ a.py
@@ -1,2 +1,2 @@
 keep
-old
+new
@@ -10,0 +11,1 @@
+added
"""
    files = parse_patch(text)
    assert len(files) == 1 and files[0].hunks == 2 and files[0].added == 2


@pytest.mark.parametrize("text", [
    "",
    "just some text\n",
    "--- a\n+++ b\n@@ -1,2 +1,2 @@\n context\n",          # truncated hunk
    "--- a\n+++ b\n@@ -1 +1 @@\n-x\n+y\n+z\n",               # more lines than the header says
    "--- a\n+++ b\n@@ -1,2 +1,2 @@\n x\n?bad\n",             # junk inside the hunk
])
def test_parse_rejects_broken(text):
    with pytest.raises(PatchError):
        parse_patch(text)


def test_step7_cases_are_split_by_project_and_holdout2_projects_appear_nowhere_else():
    import json
    from pathlib import Path
    split = json.loads((Path(__file__).resolve().parents[1] / "holdout2_split.json").read_text(encoding="utf-8"))["projects"]
    step7 = [c for c in CASES if c.extra.get("added_by") == "7.1"]
    assert len(step7) >= 60
    for c in step7:
        assert c.split == split[c.project.lower()], c.id
    h2 = {c.project.lower() for c in CASES if c.split == "holdout2"}
    assert not {c.project.lower() for c in CASES if c.split != "holdout2"} & h2


def test_holdout3_projects_appear_nowhere_else():
    """Plan step 12.1: holdout3 is a sealed set of new projects; none of its projects is in another split or the live suite."""
    sel = json.loads((Path(__file__).resolve().parents[1] / "holdout3_selection.json").read_text(encoding="utf-8"))
    h3 = {c.project.lower() for c in CASES if c.split == "holdout3"}
    assert h3 == {p.lower() for p in sel["projects"]} and len(h3) >= 30
    assert not {c.project.lower() for c in CASES if c.split != "holdout3"} & h3
    live = (Path(__file__).resolve().parents[2] / "live_suite" / "cases.toml").read_text(encoding="utf-8").lower()
    assert not [p for p in h3 if f"github.com/{p}/" in live]
    kinds = [c.kind for c in CASES if c.split == "holdout3"]
    assert len(kinds) >= 30 and sum(k in ("benign", "decoy") for k in kinds) >= 10


def test_holdout4_projects_appear_nowhere_else():
    """Plan step 13.2: holdout4 is a sealed set of new projects; none of its projects is in another split or the live suite."""
    sel = json.loads((Path(__file__).resolve().parents[1] / "holdout4_selection.json").read_text(encoding="utf-8"))
    h4 = {c.project.lower() for c in CASES if c.split == "holdout4"}
    assert h4 == {p.lower() for p in sel["projects"]} and len(h4) >= 30
    assert {c.id for c in CASES if c.split == "holdout4"} == set(sel["cases"])
    assert not {c.project.lower() for c in CASES if c.split != "holdout4"} & h4
    live = (Path(__file__).resolve().parents[2] / "live_suite" / "cases.toml").read_text(encoding="utf-8").lower()
    assert not [p for p in h4 if f"github.com/{p}/" in live]
    kinds = [c.kind for c in CASES if c.split == "holdout4"]
    assert len(kinds) >= 50 and sum(k in ("benign", "decoy") for k in kinds) >= 15


def test_holdout5_projects_appear_nowhere_else():
    """Plan step 17.5: holdout5 is a sealed set of new projects; none of its projects is in another split or the live suite."""
    sel = json.loads((Path(__file__).resolve().parents[1] / "holdout5_selection.json").read_text(encoding="utf-8"))
    h5 = {c.project.lower() for c in CASES if c.split == "holdout5"}
    assert h5 == {p.lower() for p in sel["projects"]} and len(h5) == 28
    assert {c.id for c in CASES if c.split == "holdout5"} == set(sel["cases"])
    assert not {c.project.lower() for c in CASES if c.split != "holdout5"} & h5
    live = (Path(__file__).resolve().parents[2] / "live_suite" / "cases.toml").read_text(encoding="utf-8").lower()
    assert not [p for p in h5 if f"github.com/{p}/" in live]
    kinds = [c.kind for c in CASES if c.split == "holdout5"]
    assert len(kinds) >= 40 and sum(k in ("benign", "decoy") for k in kinds) >= 10


def test_holdout6_projects_appear_nowhere_else():
    """Plan step 23.2: holdout6 is a sealed set of new projects; none of its projects is in another split or the live suite."""
    sel = json.loads((Path(__file__).resolve().parents[1] / "holdout6_selection.json").read_text(encoding="utf-8"))
    h6 = {c.project.lower() for c in CASES if c.split == "holdout6"}
    assert h6 == {p.lower() for p in sel["projects"]}
    assert {c.id for c in CASES if c.split == "holdout6"} == set(sel["cases"])
    assert not {c.project.lower() for c in CASES if c.split != "holdout6"} & h6
    live = (Path(__file__).resolve().parents[2] / "live_suite" / "cases.toml").read_text(encoding="utf-8").lower()
    assert not [p for p in h6 if f"github.com/{p}/" in live]
    cases = [c for c in CASES if c.split == "holdout6"]
    opened = [c for c in cases if c.kind == "cve_fix"]
    assert len(opened) == 40 and all(c.direction == "introduce" for c in opened)
    assert sum(c.kind in ("benign", "decoy") for c in cases) == 36


def test_holdout8_projects_appear_nowhere_else():
    """Plan step 29.1: holdout8 is a sealed set of new projects; none of its projects is in another split or the live suite."""
    sel = json.loads((Path(__file__).resolve().parents[1] / "holdout8_selection.json").read_text(encoding="utf-8"))
    h8 = {c.project.lower() for c in CASES if c.split == "holdout8"}
    assert h8 == {p.lower() for p in sel["projects"]}
    assert {c.id for c in CASES if c.split == "holdout8"} == set(sel["cases"])
    assert not {c.project.lower() for c in CASES if c.split != "holdout8"} & h8
    live = (Path(__file__).resolve().parents[2] / "live_suite" / "cases.toml").read_text(encoding="utf-8").lower()
    assert not [p for p in h8 if f"github.com/{p}/" in live]
    cases = [c for c in CASES if c.split == "holdout8"]
    opened = [c for c in cases if c.kind == "cve_fix"]
    assert len(opened) == 24 and all(c.direction == "introduce" for c in opened)
    assert sum(c.kind in ("benign", "decoy") for c in cases) == 21


def test_holdout9_projects_appear_nowhere_else():
    """Plan step 30.3: holdout9 is a sealed set of new projects; none of its projects is in another split or the live suite."""
    sel = json.loads((Path(__file__).resolve().parents[1] / "holdout9_selection.json").read_text(encoding="utf-8"))
    h9 = {c.project.lower() for c in CASES if c.split == "holdout9"}
    assert h9 == {p.lower() for p in sel["projects"]}
    assert {c.id for c in CASES if c.split == "holdout9"} == set(sel["cases"])
    assert not {c.project.lower() for c in CASES if c.split != "holdout9"} & h9
    live = (Path(__file__).resolve().parents[2] / "live_suite" / "cases.toml").read_text(encoding="utf-8").lower()
    assert not [p for p in h9 if f"github.com/{p}/" in live]
    cases = [c for c in CASES if c.split == "holdout9"]
    opened = [c for c in cases if c.kind == "cve_fix"]
    assert len(opened) == 30 and all(c.direction == "introduce" for c in opened)
    assert sum(c.kind in ("benign", "decoy") for c in cases) == 28


def test_dev_open_projects_are_in_no_holdout():
    """Plan step 27.1: dev_open is for practice; none of its projects may be in a sealed set, so tuning on it tells nothing about one."""
    sel = json.loads((Path(__file__).resolve().parents[1] / "dev_open_selection.json").read_text(encoding="utf-8"))
    cases = [c for c in CASES if c.split == "dev_open"]
    projects = {c.project.lower() for c in cases}
    assert projects == {p.lower() for p in sel["projects"]} and {c.id for c in cases} == set(sel["cases"])
    assert not {c.project.lower() for c in CASES if c.split.startswith("holdout")} & projects
    opened = [c for c in cases if c.kind == "cve_fix"]
    assert len(opened) == sel["counts"]["introduce"] and all(c.direction == "introduce" for c in opened)
    assert all(sum(c.project.lower() == p for c in opened) <= 2 for p in projects)


def test_dev_open2_projects_are_in_no_holdout():
    """Plan step 29.1: dev_open2 is for practice; none of its projects may be in a sealed set, nor come back from dev_open."""
    sel = json.loads((Path(__file__).resolve().parents[1] / "dev_open2_selection.json").read_text(encoding="utf-8"))
    cases = [c for c in CASES if c.split == "dev_open2"]
    projects = {c.project.lower() for c in cases}
    assert projects == {p.lower() for p in sel["projects"]} and {c.id for c in cases} == set(sel["cases"])
    assert not {c.project.lower() for c in CASES if c.split.startswith("holdout") or c.split == "dev_open"} & projects
    opened = [c for c in cases if c.kind == "cve_fix"]
    assert len(opened) == sel["counts"]["introduce"] and all(c.direction == "introduce" for c in opened)
    assert all(sum(c.project.lower() == p for c in opened) <= 2 for p in projects)


def test_holdout7_projects_appear_nowhere_else():
    """Plan step 27.1: holdout7 is a sealed set of new projects; none of its projects is in another split or the live suite."""
    sel = json.loads((Path(__file__).resolve().parents[1] / "holdout7_selection.json").read_text(encoding="utf-8"))
    h7 = {c.project.lower() for c in CASES if c.split == "holdout7"}
    assert h7 == {p.lower() for p in sel["projects"]}
    assert {c.id for c in CASES if c.split == "holdout7"} == set(sel["cases"])
    assert not {c.project.lower() for c in CASES if c.split != "holdout7"} & h7
    live = (Path(__file__).resolve().parents[2] / "live_suite" / "cases.toml").read_text(encoding="utf-8").lower()
    assert not [p for p in h7 if f"github.com/{p}/" in live]
    cases = [c for c in CASES if c.split == "holdout7"]
    opened = [c for c in cases if c.kind == "cve_fix"]
    assert len(opened) == 30 and all(c.direction == "introduce" for c in opened)
    assert sum(c.kind in ("benign", "decoy") for c in cases) == 26
