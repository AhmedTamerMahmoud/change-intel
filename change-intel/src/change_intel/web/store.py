"""SQLite store for the web platform: every assessed change, its diff, and the reviewer's decision.

Standard library only. One file (default change-intel/.web/changes.db, git-ignored)."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS changes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created     REAL    NOT NULL,
    title       TEXT    NOT NULL,
    project     TEXT    NOT NULL DEFAULT '',
    source      TEXT    NOT NULL DEFAULT '',      -- paste | upload | sample:<id> | api
    description TEXT    NOT NULL DEFAULT '',
    diff        TEXT    NOT NULL,
    model       TEXT    NOT NULL,
    risk        TEXT    NOT NULL,
    floor       TEXT    NOT NULL,
    human_review INTEGER NOT NULL,
    assessment  TEXT    NOT NULL,                -- assessment.json (the engine's contract, SPEC.md)
    meta        TEXT    NOT NULL,                -- run metadata: seconds, usage, guard notes
    decision    TEXT    NOT NULL DEFAULT 'pending', -- pending | approved | changes_requested | not_required
    decision_note TEXT  NOT NULL DEFAULT '',
    decided     REAL
);
CREATE INDEX IF NOT EXISTS changes_created ON changes(created);
"""

DECISIONS = ("pending", "approved", "changes_requested", "not_required")


@dataclass
class Record:
    id: int
    created: float
    title: str
    project: str
    source: str
    description: str
    diff: str
    model: str
    risk: str
    floor: str
    human_review: bool
    assessment: dict
    meta: dict
    decision: str
    decision_note: str
    decided: float | None


class Store:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._conn() as c:
            c.executescript(SCHEMA)

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.path, timeout=10)
        c.row_factory = sqlite3.Row
        return c

    @staticmethod
    def _record(row: sqlite3.Row) -> Record:
        return Record(row["id"], row["created"], row["title"], row["project"], row["source"], row["description"],
                      row["diff"], row["model"], row["risk"], row["floor"], bool(row["human_review"]),
                      json.loads(row["assessment"]), json.loads(row["meta"]), row["decision"],
                      row["decision_note"], row["decided"])

    def add(self, *, title: str, project: str, source: str, description: str, diff: str,
            assessment: dict, meta: dict, created: float | None = None) -> int:
        decision = "pending" if assessment.get("human_review") else "not_required"
        with self._lock, self._conn() as c:
            cur = c.execute(
                "INSERT INTO changes (created, title, project, source, description, diff, model, risk, floor,"
                " human_review, assessment, meta, decision) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (created or time.time(), title, project, source, description, diff, assessment.get("model", "none"),
                 assessment["risk_level"], assessment["deterministic_floor"], int(bool(assessment["human_review"])),
                 json.dumps(assessment, ensure_ascii=False), json.dumps(meta, ensure_ascii=False, default=str),
                 decision))
            return int(cur.lastrowid)

    def get(self, change_id: int) -> Record | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM changes WHERE id = ?", (change_id,)).fetchone()
        return self._record(row) if row else None

    def all(self, since: float | None = None) -> list[Record]:
        q, args = "SELECT * FROM changes", ()
        if since is not None:
            q, args = q + " WHERE created >= ?", (since,)
        with self._conn() as c:
            return [self._record(r) for r in c.execute(q + " ORDER BY created DESC, id DESC", args)]

    def decide(self, change_id: int, decision: str, note: str = "") -> bool:
        if decision not in ("approved", "changes_requested"):
            raise ValueError(f"unknown decision {decision!r}")
        with self._lock, self._conn() as c:
            cur = c.execute("UPDATE changes SET decision = ?, decision_note = ?, decided = ? "
                            "WHERE id = ? AND human_review = 1", (decision, note[:2000], time.time(), change_id))
            return cur.rowcount == 1

    def count(self) -> int:
        with self._conn() as c:
            return int(c.execute("SELECT COUNT(*) FROM changes").fetchone()[0])
