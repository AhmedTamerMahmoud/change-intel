"""ci/authz/two_user.py against a small stdlib app with switchable access-control bugs."""

from __future__ import annotations

import json
import re
import secrets
import sys
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from conftest import CI_DIR, PROJECT_DIR

sys.path.insert(0, str(CI_DIR / "authz"))
import two_user  # noqa: E402

DEMO_CONFIG = PROJECT_DIR / "demo" / "app" / ".change-intel" / "authz.toml"


def make_app(bugs: set[str]):
    users = {"alice": "alice-demo-pass", "bob": "bob-demo-pass"}
    sessions: dict[str, str] = {}
    notes: dict[int, dict] = {}
    counter = [0]

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def user(self):
            c = SimpleCookie(self.headers.get("Cookie", ""))
            sid = c["sid"].value if "sid" in c else ""
            return sessions.get(sid)

        def send(self, status, body=None, cookie=None, location=None):
            data = json.dumps(body).encode() if body is not None else b""
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            if cookie:
                self.send_header("Set-Cookie", cookie)
            if location:
                self.send_header("Location", location)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def body(self):
            return json.loads(self.raw or b"{}")

        def route(self, method):
            # Read the whole request body before answering, even when the answer is an early
            # 302/404: closing a socket with unread data makes Windows send a TCP reset that
            # discards our response on the client side (WinError 10053).
            self.raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            u = self.user()
            if self.path == "/login" and method == "POST":
                b = self.body()
                if users.get(b.get("username")) != b.get("password"):
                    return self.send(401, {"error": "bad"})
                sid = secrets.token_hex(8)
                sessions[sid] = b["username"]
                flags = "" if "cookie" in bugs else "; HttpOnly; SameSite=Lax"
                return self.send(200, {"ok": True}, cookie=f"sid={sid}; Path=/{flags}")
            if self.path == "/logout" and method == "POST":
                if "logout" not in bugs:
                    c = SimpleCookie(self.headers.get("Cookie", ""))
                    sessions.pop(c["sid"].value if "sid" in c else "", None)
                return self.send(200, {"ok": True})
            if self.path == "/api/notes":
                if u is None and "anon-list" not in bugs:
                    return self.send(401, {"error": "login"})
                if method == "POST":
                    counter[0] += 1
                    notes[counter[0]] = {"id": counter[0], "owner": u, **self.body()}
                    return self.send(201, notes[counter[0]])
                return self.send(200, [n for n in notes.values() if n["owner"] == u])
            m = re.fullmatch(r"/api/notes/(\d+)", self.path)
            if m:
                nid = int(m.group(1))
                needs_login = not (method == "DELETE" and "anon-delete" in bugs)
                if u is None and needs_login:
                    return self.send(302, location="/login")
                note = notes.get(nid)
                if note is None:
                    return self.send(404, {"error": "nf"})
                if note["owner"] != u and not (method in bugs or (method == "DELETE" and "anon-delete" in bugs)):
                    return self.send(404, {"error": "nf"})
                if method == "GET":
                    return self.send(200, note)
                if method == "PUT":
                    note.update(self.body())
                    return self.send(200, note)
                if method == "DELETE":
                    del notes[nid]
                    return self.send(204)
            return self.send(404, {"error": "nf"})

        def do_GET(self):
            self.route("GET")

        def do_POST(self):
            self.route("POST")

        def do_PUT(self):
            self.route("PUT")

        def do_DELETE(self):
            self.route("DELETE")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.fixture
def app(request):
    srv = make_app(set(getattr(request, "param", set())))
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def run(url, suite="all", tmp_path=None):
    report = (tmp_path / "r.json") if tmp_path else None
    args = ["--config", str(DEMO_CONFIG), "--base-url", url, "--suite", suite]
    if report:
        args += ["--report", str(report)]
    rc = two_user.main(args)
    return rc, (json.loads(report.read_text()) if report else None)


def test_secure_app_passes(app, tmp_path):
    rc, report = run(app, tmp_path=tmp_path)
    assert rc == 0, report
    assert report["failed"] == 0 and report["passed"] >= 15


@pytest.mark.parametrize("app,check", [
    ({"GET"}, "others cannot read alice's note [as bob]"),
    ({"PUT"}, "others cannot change alice's note [after bob: verify as alice]"),
    ({"DELETE"}, "others cannot delete alice's note [as bob]"),
    ({"anon-delete"}, "others cannot delete alice's note [as anonymous]"),
], indirect=["app"])
def test_idor_bugs_are_found(app, check, tmp_path):
    rc, report = run(app, suite="authz", tmp_path=tmp_path)
    failed = [r["check"] for r in report["results"] if not r["ok"]]
    assert rc == 1 and check in failed, failed


def test_first_attacker_success_does_not_hide_the_second(tmp_path):
    srv = make_app({"DELETE", "anon-delete"})
    try:
        rc, report = run(f"http://127.0.0.1:{srv.server_address[1]}", suite="authz", tmp_path=tmp_path)
    finally:
        srv.shutdown()
        srv.server_close()
    failed = {r["check"] for r in report["results"] if not r["ok"]}
    assert "others cannot delete alice's note [as bob]" in failed
    assert "others cannot delete alice's note [as anonymous]" in failed


@pytest.mark.parametrize("app,check", [
    ({"anon-list"}, "anonymous blocked from /api/notes"),
    ({"logout"}, "old session is rejected after logout"),
    ({"cookie"}, "session cookie is HttpOnly"),
], indirect=["app"])
def test_authn_bugs_are_found(app, check, tmp_path):
    rc, report = run(app, suite="authn", tmp_path=tmp_path)
    failed = [r["check"] for r in report["results"] if not r["ok"]]
    assert rc == 1 and check in failed, failed


def _read_request(conn) -> bytes:
    """Read headers and the full Content-Length body. A single recv() can miss a body sent in a
    second packet; closing with unread data makes Windows reset the connection and the client then
    loses our 200 (the very WinError 10053 the harness retries), which made the test flaky."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(65536)
        if not chunk:
            return data
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    length = 0
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            length = int(value.strip() or 0)
    while len(body) < length:
        chunk = conn.recv(65536)
        if not chunk:
            break
        body += chunk
    return data


def reset_server(resets: int):
    """Raw HTTP server: the first `resets` connections are aborted with a TCP reset (SO_LINGER 0),
    as Windows does when an app closes a socket with an unread request body; later ones get 200."""
    import socket
    import struct

    srv = socket.create_server(("127.0.0.1", 0))
    seen = []

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                _read_request(conn)
                seen.append(1)
                if len(seen) <= resets:
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    continue
                body = b'{"ok": true}'
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
                             b"Content-Length: %d\r\n\r\n%s" % (len(body), body))

    threading.Thread(target=serve, daemon=True).start()
    return srv, seen


def test_reset_connection_is_retried_once():
    srv, seen = reset_server(resets=1)
    try:
        r = two_user.Client(f"http://127.0.0.1:{srv.getsockname()[1]}", "bob").request(
            "PUT", "/api/notes/1", json_body={"title": "x"})
    finally:
        srv.close()
    assert r.status == 200 and r.json() == {"ok": True}
    assert len(seen) == 2


def test_repeated_reset_is_a_config_error():
    srv, seen = reset_server(resets=99)
    try:
        with pytest.raises(two_user.ConfigError, match="cannot reach"):
            two_user.Client(f"http://127.0.0.1:{srv.getsockname()[1]}", "bob").request("DELETE", "/api/notes/1")
    finally:
        srv.close()
    assert len(seen) == 2  # one retry, not a loop


def test_unreachable_app_is_a_config_error(tmp_path):
    rc, report = run("http://127.0.0.1:9", tmp_path=tmp_path)
    assert rc == 2 and "cannot reach" in report["error"]


def test_bad_base_url():
    assert two_user.main(["--config", str(DEMO_CONFIG), "--base-url", "file:///etc/passwd"]) == 2


def test_wrong_credentials_in_config_is_an_error(app, tmp_path):
    cfg = tmp_path / "authz.toml"
    cfg.write_text(DEMO_CONFIG.read_text(encoding="utf-8").replace("alice-demo-pass", "wrong"), encoding="utf-8")
    assert two_user.main(["--config", str(cfg), "--base-url", app]) == 2


def test_config_needs_two_users(tmp_path):
    cfg = tmp_path / "authz.toml"
    cfg.write_text('[users.alice]\npassword = "x"\n', encoding="utf-8")
    assert two_user.main(["--config", str(cfg), "--base-url", "http://127.0.0.1:9"]) == 2


def test_fill_and_dig():
    assert two_user.fill({"a": ["/n/{id}"]}, {"id": "7"}) == {"a": ["/n/7"]}
    with pytest.raises(two_user.ConfigError):
        two_user.fill("{nope}", {})
    assert two_user.dig({"a": [{"b": 3}]}, "a.0.b") == 3
    assert two_user.dig({"a": 1}, "a.b") is None


def test_against_the_real_demo_app(tmp_path):
    """The demo Flask app: secure at the base commit, IDOR after demo patch 03 (needs Flask)."""
    pytest.importorskip("flask")
    import importlib.util
    import subprocess

    from werkzeug.serving import make_server

    def serve(app_dir: Path):
        spec = importlib.util.spec_from_file_location(f"notes_{app_dir.name}", app_dir / "app.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        srv = make_server("127.0.0.1", 0, mod.app, threaded=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv

    base = PROJECT_DIR / "demo" / "app"
    srv = serve(base)
    try:
        rc, _ = run(f"http://127.0.0.1:{srv.server_port}", tmp_path=tmp_path)
        assert rc == 0
    finally:
        srv.shutdown()

    patched = tmp_path / "patched"
    import shutil
    shutil.copytree(base, patched)
    patch = (PROJECT_DIR / "demo" / "patches" / "03-authz-removal.patch").read_text(encoding="utf-8")
    # bytes, not text: text-mode stdin on Windows would turn the patch's LF into CRLF and git apply fails
    subprocess.run(["git", "apply", "-"], input=patch.encode("utf-8"), cwd=patched, check=True)
    srv = serve(patched)
    try:
        rc, report = run(f"http://127.0.0.1:{srv.server_port}", suite="authz", tmp_path=tmp_path)
        assert rc == 1
        assert report["failed"] == 4
    finally:
        srv.shutdown()
