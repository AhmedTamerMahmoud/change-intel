"""ci/render_comment.py: the PR comment is informative and inert against hostile text."""

from __future__ import annotations

import re

import pytest

import render_comment as rc
from ci_common import load_catalogue
from conftest import FIXTURES, load_fixture

CAT = load_catalogue()


def render(name: str, **kw) -> str:
    return rc.render(load_fixture(name), CAT, **kw)


def test_marker_is_first_line():
    for name in ["none.json", "high.json", "hostile_text.json"]:
        assert render(name).splitlines()[0] == rc.MARKER


def test_high_risk_comment():
    text = render("high.json", run_url="https://github.com/o/r/actions/runs/1")
    assert "**HIGH** risk · human review required" in text
    assert "`authz_two_user_tests`" in text and "`authn_session_tests`" in text
    assert "**Baseline (always run, cannot be removed):** `sast_semgrep`, `sca_trivy`, `secrets_gitleaks`" in text
    assert "fuzz\\_everything\\_ai" in text  # dropped id is reported, escaped
    assert "**Required** (risk is high)" in text
    assert "[workflow run](https://github.com/o/r/actions/runs/1)" in text
    assert "Deterministic signals (2)" in text


def test_none_risk_comment_keeps_fast_path():
    text = render("none.json")
    assert "**NONE** risk" in text and "human review required" not in text
    assert "No extra tests" in text
    assert "Not required" in text


def test_fallback_comment_mentions_errors():
    text = render("invalid_model_fallback.json")
    assert "human review required" in text
    assert "Errors (1)" in text
    assert "the model output or assessment had errors" in text


def test_invalid_assessment_warning():
    text = rc.render(None, CAT, problems=["not valid JSON"])
    assert "[!WARNING]" in text and "human review required" in text
    assert "`sast_semgrep`" in text


def test_review_environment_name_shown():
    assert "`appsec-team`" in render("high.json", review_environment="appsec-team")


def test_bad_run_url_is_not_linked():
    text = render("high.json", run_url="javascript:alert(1)")
    assert "workflow run" not in text


class TestHostile:
    text = rc.render(load_fixture("hostile_text.json"), CAT)

    def test_no_raw_html(self):
        for bad in ["<script", "<img", "<details open", "<b>"]:
            assert bad not in self.text
        assert self.text.count(rc.MARKER) == 1  # the injected marker is escaped

    def test_no_mentions_or_issue_refs(self):
        assert not re.search(r"@[A-Za-z0-9]", self.text)
        assert not re.search(r"(?<![\w&])#\d", self.text)

    def test_no_links_or_images(self):
        assert "](http" not in self.text and "![" not in self.text
        assert "https://evil" not in self.text and "www.evil" not in self.text
        assert "javascript:" not in self.text

    def test_no_bidi_controls(self):
        assert "\u202e" not in self.text

    def test_table_rows_keep_their_shape(self):
        """Every row of a table has as many unescaped pipes as its header row."""
        tables, current = [], []
        for line in self.text.splitlines() + [""]:
            if line.startswith("|"):
                current.append(len(re.findall(r"(?<!\\)\|", line)))
            elif current:
                tables.append(current)
                current = []
        assert len(tables) >= 3
        for counts in tables:
            assert len(set(counts)) == 1, counts

    def test_explanation_stays_in_the_quote(self):
        block = self.text.split("### What this change does to security")[1].split("###")[0]
        body = [l for l in block.splitlines() if l.strip()]
        assert body and all(l.startswith(">") for l in body)


@pytest.mark.parametrize("raw,expected", [
    ("a_b*c", "a\\_b\\*c"),
    ("@user", "@\u200buser"),
    ("see #12", "see \\#\u200b12"),
    ("x&#12;", "x&amp;\\#\u200b12;"),
    ("<b>", "&lt;b&gt;"),
    ("http://x", "http\u200b://x"),
    ("line1\nline2", "line1 line2"),
])
def test_esc(raw, expected):
    assert rc.esc(raw) == expected


def test_esc_truncates():
    assert len(rc.esc("a" * 1000, limit=50)) == 50


def test_comment_size_capped():
    a = load_fixture("high.json")
    a["signals"] = a["signals"] * 2000
    a["explanation"] = "x " * 50000
    a["categories"] = [{"name": "authorization", "evidence": [{"file": "f" * 200, "why": "w" * 500}] * 10}] * 50
    assert len(rc.render(a, CAT)) <= rc.MAX_CHARS


def test_cli(tmp_path):
    out = tmp_path / "c.md"
    assert rc.main(["--assessment", str(FIXTURES / "medium.json"), "--out", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert "`sca_osv_scanner`" in text and "**MEDIUM** risk" in text


def test_unconfirmed_areas_line():
    a = load_fixture("none.json")
    assert "Also checked" not in rc.render(a, CAT)
    a["unconfirmed_areas"] = [{"name": "data_access", "source": "model", "confidence": 0.7, "evidence": []}]
    text = rc.render(a, CAT)
    assert "Also checked (unconfirmed): data" in text and "access" in text
