"""Read a client job's result file: how many findings it reports.

    findings, problem = count_findings(path, "sarif" | "junit")

`problem` is a string when the file cannot be read or is not the format it claims; the gate then fails (a result it
cannot read never means "nothing found"). Standard library only.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

MAX_BYTES = 50 * 1024 * 1024


def _read(path: Path) -> tuple[bytes | None, str | None]:
    try:
        size = path.stat().st_size
    except OSError:
        return None, f"no result file ({path.name})"
    if size > MAX_BYTES:
        return None, f"result file too large ({size} bytes)"
    try:
        return path.read_bytes(), None
    except OSError as exc:
        return None, f"cannot read result file: {exc}"[:200]


def sarif_findings(data: object) -> tuple[int | None, str | None]:
    """Results that are real findings: kind fail (the default), not suppressed, not marked absent from the baseline."""
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        return None, "not a SARIF log (no runs)"
    n = 0
    for run in data["runs"]:
        if not isinstance(run, dict):
            return None, "not a SARIF log (bad run)"
        results = run.get("results") or []
        if not isinstance(results, list):
            return None, "not a SARIF log (bad results)"
        for r in results:
            if not isinstance(r, dict):
                continue
            if r.get("kind", "fail") != "fail":
                continue
            if r.get("baselineState") == "absent":
                continue
            sup = r.get("suppressions")
            if isinstance(sup, list) and any(isinstance(s, dict) and s.get("status", "accepted") == "accepted"
                                             for s in sup):
                continue
            n += 1
    return n, None


def junit_findings(root: ET.Element) -> tuple[int | None, str | None]:
    if root.tag not in ("testsuites", "testsuite"):
        return None, f"not a JUnit report (root <{root.tag}>)"
    return sum(1 for el in root.iter() if el.tag in ("failure", "error")), None


def count_findings(path: str | Path, fmt: str) -> tuple[int | None, str | None]:
    raw, problem = _read(Path(path))
    if problem:
        return None, problem
    if fmt == "sarif":
        try:
            return sarif_findings(json.loads(raw.decode("utf-8-sig")))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, f"SARIF is not valid JSON: {exc}"[:200]
    if fmt == "junit":
        if b"<!DOCTYPE" in raw[:4096] or b"<!ENTITY" in raw:
            return None, "JUnit report with a DTD or entities is refused"
        try:
            return junit_findings(ET.fromstring(raw))
        except ET.ParseError as exc:
            return None, f"JUnit report is not valid XML: {exc}"[:200]
    return None, f"no reader for format {fmt!r}"
