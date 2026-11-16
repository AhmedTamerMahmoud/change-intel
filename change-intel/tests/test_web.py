"""Web platform: storage, view logic, pages, and the platform's own security controls."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from change_intel.config import PROJECT_DIR  # noqa: E402
from change_intel.policy import load_catalogue  # noqa: E402
from change_intel.web import views  # noqa: E402
from change_intel.web.app import create_app  # noqa: E402

AUTHZ = (PROJECT_DIR / "demo" / "patches" / "03-authz-removal.patch").read_text(encoding="utf-8")
BENIGN = (PROJECT_DIR / "demo" / "patches" / "01-benign.patch").read_text(encoding="utf-8")


@pytest.fixture
def client(tmp_path: Path):
    app = create_app(tmp_path / "w.db", token="")
    with TestClient(app) as c:
        yield c


def csrf(c: TestClient) -> str:
    m = re.search(r'name="csrf" value="([^"]+)"', c.get("/").text)
    assert m, "the home page must carry a CSRF token"
    return m.group(1)


def assess(c: TestClient, diff: str, title: str = "t") -> int:
    r = c.post("/assess", data={"mode": "paste", "diff": diff, "title": title, "csrf": csrf(c)}, follow_redirects=False)
    assert r.status_code == 303, r.text
    return int(r.headers["location"].rsplit("/", 1)[1])


# ----------------------------------------------------------------------------- view logic

def test_parse_diff_and_markers_land_on_removed_lines():
    files = views.parse_diff(AUTHZ)
    assert [f.path for f in files] == ["app.py"]
    assert (files[0].added, files[0].removed) == (2, 4)
    views.mark_findings(files, [{"n": 1, "file": "app.py", "line": 162}, {"n": 2, "file": "app.py", "line": 165}])
    marked = {ln.marker: ln for ln in files[0].lines if ln.marker}
    assert marked[1].kind == "del" and "login_required" in marked[1].text
    assert marked[2].kind == "del" and "owner_id" in marked[2].text


def test_split_msg_gives_a_short_title():
    assert views.split_msg("ownership check removed: the owner is no longer compared (IDOR)") == \
        ("Ownership check removed", "The owner is no longer compared")
    assert views.split_msg("access-control decorator removed (login_required / jwt_required ...)") == \
        ("Access-control decorator removed", "")


def test_language_scans_do_not_count_as_targeted():
    a = {"human_review": False, "tests": {"added": [{"id": "sast_lang_python", "reason": "trigger: lang:python (app.py)"}]}}
    assert views.path_of(a) == "fast"
    a["tests"]["added"].append({"id": "sca_osv_scanner", "reason": "trigger: deps.changed (requirements.txt)"})
    assert views.path_of(a) == "targeted"
    a["human_review"] = True
    assert views.path_of(a) == "review"


def test_guard_recheck_catches_a_removed_baseline_test(client):
    cid = assess(client, AUTHZ)
    rec = client.get(f"/api/changes/{cid}").json()["assessment"]
    cat = load_catalogue(PROJECT_DIR / "policy" / "tests.toml")
    assert views.guard_problem(rec, cat) is None
    rec["tests"]["baseline"] = rec["tests"]["baseline"][1:]
    assert views.guard_problem(rec, cat) == "baseline changed"
    rec = client.get(f"/api/changes/{cid}").json()["assessment"]
    rec["risk_level"] = "low"
    assert "risk below floor" in views.guard_problem(rec, cat)


def test_simulate_matches_the_catalogue():
    cat = load_catalogue(PROJECT_DIR / "policy" / "tests.toml")
    sim = views.simulate(cat, ["authorization"], "high", ["lang:python"])
    ids = {t["id"] for t in sim["added"]}
    assert "authz_two_user_tests" in ids and "sast_lang_python" in ids
    assert sim["baseline"] == list(cat.baseline) and sim["human_review"]
    assert views.simulate(cat, [], "none", [])["added"] == []


def test_accuracy_view_reads_the_result_files():
    av = views.accuracy_view(views.benchmark_runs(PROJECT_DIR / "benchmark" / "results"))
    if av is None:
        pytest.skip("no benchmark results")
    assert av["tiles"] and all(0 <= t["value"] <= 1 for t in av["tiles"])


# ----------------------------------------------------------------------------- pages

def test_assess_a_risky_change_end_to_end(client):
    cid = assess(client, AUTHZ, "Simplify note deletion")
    page = client.get(f"/changes/{cid}").text
    assert "High risk" in page and "Access-control decorator removed" in page
    assert "authz_two_user_tests" in page and "Guard check passed" in page
    assert "Security review needed" in page
    home = client.get("/").text
    assert "Simplify note deletion" in home and "Waiting for review" in home


def test_review_decision_is_stored_once(client):
    cid = assess(client, AUTHZ)
    r = client.post(f"/changes/{cid}/decision", data={"decision": "changes_requested", "note": "Put it back",
                                                       "csrf": csrf(client)}, follow_redirects=False)
    assert r.status_code == 303
    assert client.get(f"/api/changes/{cid}").json()["decision"] == "changes_requested"
    assert "Put it back" in client.get(f"/changes/{cid}").text
    benign = assess(client, BENIGN)
    r = client.post(f"/changes/{benign}/decision", data={"decision": "approved", "csrf": csrf(client)})
    assert r.status_code == 409  # low risk: nothing to decide


def test_seed_samples_and_filters(client):
    r = client.post("/seed", data={"csrf": csrf(client)}, follow_redirects=False)
    assert r.status_code == 303
    n = client.get("/healthz").json()["changes"]
    assert n >= 20
    home = client.get("/").text
    assert ">Clear<" not in home and "macro" not in home.lower()
    filtered = client.get("/?risk=high&q=auth").text
    assert ">Clear<" in filtered and 'value="high" selected' in filtered
    assert all(r == "high" for r in re.findall(r'<span class="rk (\w+)"', filtered))


def test_policy_and_accuracy_pages(client):
    assert "tests would run" in client.get("/policy?cats=authorization&risk=high").text
    assert client.get("/policy?tab=accuracy").status_code == 200
    assert client.get("/benchmark", follow_redirects=False).status_code == 301


# ----------------------------------------------------------------------------- the platform's own security

def test_forms_need_a_csrf_token(client):
    assert client.post("/assess", data={"mode": "paste", "diff": AUTHZ}).status_code == 403
    assert client.post("/seed", data={"csrf": "1.forged"}).status_code == 403


def test_security_headers(client):
    h = client.get("/").headers
    assert "script-src 'self'" in h["content-security-policy"] and "frame-ancestors 'none'" in h["content-security-policy"]
    assert h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY"


def test_untrusted_text_is_escaped(client):
    cid = assess(client, AUTHZ, '<script>alert(1)</script>')
    page = client.get(f"/changes/{cid}").text
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page


def test_input_limits(client):
    tok = csrf(client)
    assert client.post("/assess", data={"mode": "paste", "diff": "   ", "csrf": tok}).status_code == 400
    assert client.post("/assess", data={"mode": "paste", "diff": "not a diff", "csrf": tok}).status_code == 400
    big = "diff --git a/a b/a\n+++ b/a\n@@ -1 +1 @@\n" + "+x\n" * 1_100_000
    assert client.post("/api/assess", json={"diff": big}).status_code == 413
    assert client.post("/api/assess", json={"diff": AUTHZ, "model": "openrouter:anything"}).status_code == 400


def test_api_token(tmp_path):
    with TestClient(create_app(tmp_path / "t.db", token="s3cret")) as c:
        assert c.post("/api/assess", json={"diff": AUTHZ}).status_code == 401
        r = c.post("/api/assess", json={"diff": AUTHZ, "title": "PR 1"}, headers={"Authorization": "Bearer s3cret"})
        assert r.status_code == 200 and r.json()["assessment"]["risk_level"] == "high"
