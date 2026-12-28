"""Notes: a tiny multi-user Flask app, the target for the change-intel end-to-end demo.

Each user keeps private notes. Access control lives in two places, on purpose easy to see in a
diff: the @login_required decorator and the owner check in the note routes. Demo patch 03 removes
both from delete_note; the two-user harness (ci/authz/two_user.py) then catches the IDOR.

Run:  pip install -r requirements.txt && python app.py   (http://127.0.0.1:5000)
Demo users come from DEMO_USERS ("name:password,name:password"); defaults are for local demos only.
Sessions are server-side (random id in an HttpOnly cookie), so logout really ends a session.
"""

from __future__ import annotations

import os
import secrets
import sqlite3
from functools import wraps

from flask import Flask, abort, g, jsonify, make_response, redirect, render_template, request
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
DB_PATH = os.environ.get("NOTES_DB", ":memory:")
COOKIE = "sid"
SECURE_COOKIE = os.environ.get("NOTES_HTTPS", "") == "1"
SESSIONS: dict[str, int] = {}  # session id -> user id (server-side, cleared on logout)
_conn: sqlite3.Connection | None = None


def db() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        _conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _conn.executescript(
            "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT UNIQUE, pw TEXT);"
            "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, body TEXT);"
        )
        users = os.environ.get("DEMO_USERS", "alice:alice-demo-pass,bob:bob-demo-pass")
        for pair in users.split(","):
            name, _, pw = pair.partition(":")
            _conn.execute("INSERT OR IGNORE INTO users (name, pw) VALUES (?, ?)",
                          (name.strip(), generate_password_hash(pw.strip())))
        _conn.commit()
    return _conn


def current_user() -> int | None:
    return SESSIONS.get(request.cookies.get(COOKIE, ""))


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        uid = current_user()
        if uid is None:
            if request.path.startswith("/api/"):
                return jsonify(error="login required"), 401
            return redirect("/login")
        g.user_id = uid
        return view(*args, **kwargs)
    return wrapper


def note_or_404(note_id: int) -> sqlite3.Row:
    note = db().execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
    if note is None:
        abort(404)
    return note


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/")
def index():
    uid = current_user()
    notes = []
    if uid is not None:
        notes = db().execute("SELECT id, title, body FROM notes WHERE owner_id = ? ORDER BY id", (uid,)).fetchall()
    return render_template("index.html", logged_in=uid is not None, notes=notes)


@app.get("/login")
def login_form():
    return render_template("index.html", logged_in=False, notes=[])


@app.post("/login")
def login():
    data = request.get_json(silent=True) or request.form
    name, pw = str(data.get("username", "")), str(data.get("password", ""))
    row = db().execute("SELECT id, pw FROM users WHERE name = ?", (name,)).fetchone()
    if row is None or not check_password_hash(row["pw"], pw):
        return jsonify(error="invalid credentials"), 401
    sid = secrets.token_urlsafe(32)
    SESSIONS[sid] = row["id"]
    resp = make_response(jsonify(ok=True) if request.is_json else redirect("/"))
    resp.set_cookie(COOKIE, sid, httponly=True, samesite="Lax", secure=SECURE_COOKIE)
    return resp


@app.post("/logout")
def logout():
    SESSIONS.pop(request.cookies.get(COOKIE, ""), None)
    resp = make_response(jsonify(ok=True) if request.is_json else redirect("/"))
    resp.delete_cookie(COOKIE)
    return resp


@app.get("/api/notes")
@login_required
def list_notes():
    rows = db().execute("SELECT id, title, body FROM notes WHERE owner_id = ? ORDER BY id", (g.user_id,)).fetchall()
    return jsonify([dict(r) for r in rows])


@app.post("/api/notes")
@login_required
def create_note():
    data = request.get_json(silent=True) or {}
    title, body = str(data.get("title", ""))[:200], str(data.get("body", ""))[:5000]
    if not title:
        return jsonify(error="title required"), 400
    cur = db().execute("INSERT INTO notes (owner_id, title, body) VALUES (?, ?, ?)", (g.user_id, title, body))
    db().commit()
    return jsonify(id=cur.lastrowid, title=title, body=body), 201


@app.get("/api/notes/search")
@login_required
def search_notes():
    like = "%" + request.args.get("q", "")[:100] + "%"
    rows = db().execute("SELECT id, title, body FROM notes WHERE owner_id = ? AND (title LIKE ? OR body LIKE ?) "
                        "ORDER BY id", (g.user_id, like, like)).fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/api/notes/<int:note_id>")
@login_required
def get_note(note_id: int):
    note = note_or_404(note_id)
    if note["owner_id"] != g.user_id:
        abort(404)  # do not reveal that the note exists
    return jsonify(id=note["id"], title=note["title"], body=note["body"])


@app.put("/api/notes/<int:note_id>")
@login_required
def update_note(note_id: int):
    note = note_or_404(note_id)
    if note["owner_id"] != g.user_id:
        abort(404)
    data = request.get_json(silent=True) or {}
    title = str(data.get("title", note["title"]))[:200]
    body = str(data.get("body", note["body"]))[:5000]
    db().execute("UPDATE notes SET title = ?, body = ? WHERE id = ?", (title, body, note_id))
    db().commit()
    return jsonify(id=note_id, title=title, body=body)


@app.delete("/api/notes/<int:note_id>")
@login_required
def delete_note(note_id: int):
    note = note_or_404(note_id)
    if note["owner_id"] != g.user_id:
        abort(404)
    db().execute("DELETE FROM notes WHERE id = ?", (note_id,))
    db().commit()
    return "", 204


@app.get("/healthz")
def healthz():
    return jsonify(ok=True)


if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5000")))


def _legacy_export(command: str) -> int:
    """Old export helper, unused (simulation: a finding that is already on the base branch)."""
    import subprocess
    return subprocess.run(command, shell=True, check=False).returncode

