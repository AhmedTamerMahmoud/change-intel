"""Plan step 22.1: the oracle's counting (no network, no scanner)."""

import collections
import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("oracle", Path(__file__).resolve().parents[1] / "oracle" / "oracle.py")
oracle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oracle)
F = ("B602", "HIGH", "run(x,shell=True)")
A, B, Z = "a" * 40, "b" * 40, "0" * 40


def new(files, found):
    return oracle.introduced({"files": files}, {k: collections.Counter(v) for k, v in found.items()}, lambda s, _p: s)


def test_only_a_finding_that_was_not_there_before_is_new():
    assert new([(A, B, "x.py")], {A: [F], B: [F]}) == {}
    assert new([(A, B, "x.py")], {A: [F], B: [F, F]}) == {F: 1}
    assert new([(A, B, "x.py")], {A: [F], B: []}) == {}
    assert new([(Z, B, "x.py")], {B: [F]}) == {F: 1}


def test_code_moved_between_files_of_one_commit_is_not_new():
    assert new([(A, Z, "old.py"), (Z, B, "new.py")], {A: [F], B: [F]}) == {}


def test_position_and_whitespace_do_not_make_a_finding_new():
    assert oracle.norm("run(x,\n    shell=True)") == oracle.norm("run(x, shell=True)")


def test_raw_log_keeps_only_files_the_tool_reads():
    raw = "\n".join([f"@{'c' * 40}", f":100644 100644 {A} {B} M\tapp/views.py", f":100644 100644 {A} {B} M\tapp/tests/test_x.py",
                     f":100644 100644 {A} {B} M\tREADME.md", f":120000 120000 {A} {B} M\tlink.py", f"@{'d' * 40}",
                     f":000000 100644 {Z} {B} A\tweb/a.min.js"])
    out = oracle.parse_raw(raw, (".py", ".js"))
    assert [(c["commit"], [f[2] for f in c["files"]]) for c in out] == [("c" * 40, ["app/views.py"])]


@pytest.mark.parametrize("n, bound", [(30, 0.095), (150, 0.0198)])
def test_bound_after_no_miss(n, bound):
    assert oracle.upper(n) == pytest.approx(bound, abs=0.001)
    assert oracle.upper(0) is None


def test_sealed_projects_need_the_flag(tmp_path, capsys):
    assert oracle.main(["run", "--tool", "bandit", "--work", str(tmp_path), "--split", "sealed"]) == 2
    assert "22.5" in capsys.readouterr().err
