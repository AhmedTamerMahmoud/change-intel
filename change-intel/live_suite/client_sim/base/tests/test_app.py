"""Tests of the Notes demo app. The nightly dependency fix (change-intel depfix) only proposes an upgrade when these
pass with the new version, so they cover what the app's dependencies do: routing, JSON, sessions, templates."""

import os
import sys
from pathlib import Path

os.environ.setdefault("NOTES_DB", ":memory:")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402

import app as notes  # noqa: E402


@pytest.fixture
def client():
    notes.app.config["TESTING"] = True
    with notes.app.test_client() as c:
        yield c


def login(c, name, pw):
    return c.post("/login", json={"username": name, "password": pw})


def test_health_and_pages(client):
    assert client.get("/healthz").get_json() == {"ok": True}
    assert client.get("/").status_code == 200 and client.get("/login").status_code == 200


def test_login_and_notes_round_trip(client):
    assert login(client, "alice", "wrong").status_code == 401
    assert login(client, "alice", "alice-demo-pass").status_code == 200
    r = client.post("/api/notes", json={"title": "t", "body": "b"})
    assert r.status_code == 201
    nid = r.get_json()["id"]
    assert client.get(f"/api/notes/{nid}").get_json()["title"] == "t"
    assert client.put(f"/api/notes/{nid}", json={"title": "t2", "body": "b2"}).get_json()["title"] == "t2"
    assert any(n["id"] == nid for n in client.get("/api/notes").get_json())
    assert client.delete(f"/api/notes/{nid}").status_code == 204
    assert client.get(f"/api/notes/{nid}").status_code == 404


def test_notes_need_login_and_belong_to_their_owner(client):
    assert client.get("/api/notes").status_code == 401
    login(client, "alice", "alice-demo-pass")
    nid = client.post("/api/notes", json={"title": "private"}).get_json()["id"]
    client.post("/logout", json={})
    login(client, "bob", "bob-demo-pass")
    assert client.get(f"/api/notes/{nid}").status_code == 404
    assert client.delete(f"/api/notes/{nid}").status_code == 404
