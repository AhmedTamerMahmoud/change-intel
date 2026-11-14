"""new_case.py argument checks (no network)."""

import pytest

import new_case


@pytest.mark.parametrize("url", [
    "https://github.com/o/r/commit/abc123",                       # short sha
    "https://gitlab.com/o/r/commit/" + "a" * 40,                  # not GitHub
    "https://github.com/o/r/pull/1",
])
def test_rejects_bad_url(url, tmp_path):
    with pytest.raises(SystemExit):
        new_case.main([url, "--id", "x-case", "--kind", "cve_fix", "--cases-dir", str(tmp_path)])


def test_rejects_bad_id_and_existing(tmp_path):
    url = "https://github.com/o/r/commit/" + "a" * 40
    with pytest.raises(SystemExit):
        new_case.main([url, "--id", "Bad ID", "--kind", "planted", "--cases-dir", str(tmp_path)])
    (tmp_path / "taken").mkdir()
    with pytest.raises(SystemExit):
        new_case.main([url, "--id", "taken", "--kind", "planted", "--cases-dir", str(tmp_path)])


def test_toml_str_escapes():
    assert new_case.toml_str('say "hi"\\now\n') == '"say \\"hi\\"\\\\now "'
