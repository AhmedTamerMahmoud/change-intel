"""Read a client job's result file: how many findings it reports, and how many of them the pull request introduced.

    findings, problem = count_findings(path, "sarif" | "junit")
    changed, problem  = load_changed_lines("changes.diff")      # git diff -U0 of the scanned tree
    (total, new), problem = count_findings(path, "sarif", changed=changed)

`problem` is a string when the file cannot be read or is not the format it claims; the gate then fails (a result it
cannot read never means "nothing found").

New findings (SARIF only): a finding is new when one of its locations (`locations`, `relatedLocations` or a code flow
step) is in a file the pull request changed, on a changed line or with no line given. Whatever cannot be placed counts
as new: a finding with no file, a file-level location in a changed file, a binary file the PR changed. Only a finding
whose every location is in an unchanged file, or on unchanged lines, is treated as one that was there before. Standard
library only.
"""

from __future__ import annotations

import ast
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import unquote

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


Changed = dict[str, "set[int] | None"]     # path -> changed lines of the new file (None: the whole file)

_HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _diff_path(text: str) -> str:
    text = text.rstrip("\r\n")
    if text.endswith("\t"):
        text = text[:-1]
    if text.startswith('"') and text.endswith('"'):          # git C-quotes unusual names
        try:
            text = ast.literal_eval("b" + text).decode("utf-8", "replace")
        except (ValueError, SyntaxError):
            text = text[1:-1]
    return text[2:] if text.startswith("b/") else text


def parse_changed_lines(diff: str) -> Changed:
    """Changed lines per file of the new side of a unified diff (best with -U0). A pure deletion marks the lines on
    both sides of the gap; a binary file the diff changed counts as changed everywhere.

    The body of each hunk is consumed by the line counts in its header, so an added or removed line can never be
    read as a file header ("+++ b/x", "@@ ..."): the pull request writes those lines. Lines end at LF only (a CR,
    form feed or Unicode line separator inside a line is part of it)."""
    changed: Changed = {}
    path = None
    old_left = new_left = 0
    for line in diff.split("\n"):
        if line.endswith("\r"):
            line = line[:-1]
        if old_left > 0 or new_left > 0:              # inside a hunk body
            tag = line[:1]
            if tag == "+" and new_left > 0:
                new_left -= 1
                continue
            if tag == "-" and old_left > 0:
                old_left -= 1
                continue
            if tag == " " and old_left > 0 and new_left > 0:
                old_left -= 1
                new_left -= 1
                continue
            if tag == "\\":                           # "\ No newline at end of file"
                continue
            old_left = new_left = 0                   # a hunk shorter than its header: read the line as a header
        if line.startswith("diff --git "):
            path = None
        elif line.startswith("+++ "):
            target = line[4:]
            path = None if target.rstrip().endswith("/dev/null") else _diff_path(target)
            if path is not None:
                changed.setdefault(path, set())
        elif line.startswith("Binary files ") and line.rstrip().endswith(" differ") and " and " in line:
            target = line[line.rindex(" and ") + 5:line.rstrip().rindex(" differ")]
            if not target.endswith("/dev/null"):
                changed[_diff_path(target)] = None
        elif line.startswith("@@"):
            m = _HUNK.match(line)
            if not m:
                continue
            old_left = int(m.group(1) if m.group(1) is not None else 1)
            start, count = int(m.group(2)), int(m.group(3) if m.group(3) is not None else 1)
            new_left = count
            lines = changed.get(path) if path is not None else None
            if lines is None:
                continue
            if count == 0:
                lines.update(n for n in (start, start + 1) if n > 0)
            else:
                lines.update(range(start, start + count))
    return changed


def load_changed_lines(path: str | Path) -> tuple[Changed | None, str | None]:
    raw, problem = _read(Path(path))
    if problem:
        return None, problem
    try:
        return parse_changed_lines(raw.decode("utf-8", "replace")), None
    except (ValueError, OverflowError) as exc:        # a malformed hunk header
        return None, f"cannot read the diff: {exc}"[:200]


def _norm_uri(uri: str) -> str:
    u = unquote(uri.strip()).replace("\\", "/")
    if u.lower().startswith("file://"):
        u = u[7:]
    while u.startswith("./"):
        u = u[2:]
    return u


def _changed_files_for(uri: str, changed: Changed) -> list[str]:
    """The changed files a location's URI may name: equal, or one a suffix of the other (absolute paths, scanners run
    in a subfolder). More than one match only makes a finding more likely to count."""
    u = _norm_uri(uri)
    if not u:
        return []
    return [p for p in changed if u == p or u.endswith("/" + p) or p.endswith("/" + u)]


def _physical_locations(r: dict, run: dict):
    """(uri or None, startLine or None, endLine or None) for every physical location of a result."""
    artifacts = run.get("artifacts") if isinstance(run.get("artifacts"), list) else []
    pls = []
    for key in ("locations", "relatedLocations"):
        for loc in r.get(key) or []:
            if isinstance(loc, dict):
                pls.append(loc.get("physicalLocation"))
    for flow in r.get("codeFlows") or []:
        for tf in (flow.get("threadFlows") or []) if isinstance(flow, dict) else []:
            for step in (tf.get("locations") or []) if isinstance(tf, dict) else []:
                loc = step.get("location") if isinstance(step, dict) else None
                if isinstance(loc, dict):
                    pls.append(loc.get("physicalLocation"))
    for pl in pls:
        if not isinstance(pl, dict):
            continue
        al = pl.get("artifactLocation") if isinstance(pl.get("artifactLocation"), dict) else {}
        uri = al.get("uri") if isinstance(al.get("uri"), str) else None
        idx = al.get("index")
        if not uri and isinstance(idx, int) and 0 <= idx < len(artifacts):
            a = artifacts[idx]
            loc = a.get("location") if isinstance(a, dict) else None
            if isinstance(loc, dict) and isinstance(loc.get("uri"), str):
                uri = loc["uri"]
        region = pl.get("region") if isinstance(pl.get("region"), dict) else {}
        start = region.get("startLine")
        start = start if isinstance(start, int) and not isinstance(start, bool) and start > 0 else None
        end = region.get("endLine")
        end = end if isinstance(end, int) and not isinstance(end, bool) and start and end >= start else start
        yield uri or None, start, end


def is_new_finding(r: dict, run: dict, changed: Changed) -> bool:
    placed = False
    for uri, start, end in _physical_locations(r, run):
        if not uri:
            continue
        placed = True
        for p in _changed_files_for(uri, changed):
            lines = changed[p]
            if lines is None or start is None:
                return True
            if any(start <= n <= end for n in lines):
                return True
    return not placed          # nothing to place it by: it counts


def _real_results(data: object):
    """(result, run) for results that are real findings: kind fail (the default), not suppressed, not marked absent
    from the baseline. Raises ValueError on a log that is not SARIF."""
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        raise ValueError("not a SARIF log (no runs)")
    for run in data["runs"]:
        if not isinstance(run, dict):
            raise ValueError("not a SARIF log (bad run)")
        results = run.get("results") or []
        if not isinstance(results, list):
            raise ValueError("not a SARIF log (bad results)")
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
            yield r, run


def sarif_findings(data: object) -> tuple[int | None, str | None]:
    try:
        return sum(1 for _ in _real_results(data)), None
    except ValueError as exc:
        return None, str(exc)


def sarif_finding_list(path: str | Path, limit: int = 20) -> tuple[list[tuple[str, str, str, str]], int]:
    """The findings sarif_findings counts, for a person to read: ([(rule, level, "file:line", message)], how many in
    all). At most `limit` are listed; an unreadable file gives ([], 0) (the caller already reports why). The values
    come from the scanner's file: escape them before showing them."""
    raw, problem = _read(Path(path))
    if problem:
        return [], 0
    try:
        found = list(_real_results(json.loads(raw.decode("utf-8-sig"))))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return [], 0
    out = []
    for r, run in found[:limit]:
        rule = r.get("ruleId")
        if not isinstance(rule, str):
            ref = r.get("rule")
            rule = ref.get("id") if isinstance(ref, dict) and isinstance(ref.get("id"), str) else ""
        level = r.get("level") if isinstance(r.get("level"), str) else ""
        where = ""
        for uri, start, _end in _physical_locations(r, run):
            if uri:
                where = _norm_uri(uri) + (f":{start}" if start else "")
                break
        msg = r.get("message")
        text = msg.get("text") if isinstance(msg, dict) and isinstance(msg.get("text"), str) else ""
        out.append((rule, level, where, text))
    return out, len(found)


def sarif_new_findings(data: object, changed: Changed) -> tuple[tuple[int, int] | None, str | None]:
    """(all findings, findings the change introduced)."""
    try:
        found = list(_real_results(data))
    except ValueError as exc:
        return None, str(exc)
    return (len(found), sum(1 for r, run in found if is_new_finding(r, run, changed))), None


def junit_findings(root: ET.Element) -> tuple[int | None, str | None]:
    if root.tag not in ("testsuites", "testsuite"):
        return None, f"not a JUnit report (root <{root.tag}>)"
    return sum(1 for el in root.iter() if el.tag in ("failure", "error")), None


def count_findings(path: str | Path, fmt: str, changed: Changed | None = None):
    """Findings in a result file. With `changed` (SARIF only): (all findings, new findings)."""
    raw, problem = _read(Path(path))
    if problem:
        return None, problem
    if fmt == "sarif":
        try:
            data = json.loads(raw.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, f"SARIF is not valid JSON: {exc}"[:200]
        return sarif_findings(data) if changed is None else sarif_new_findings(data, changed)
    if fmt == "junit":
        if b"<!DOCTYPE" in raw[:4096] or b"<!ENTITY" in raw:
            return None, "JUnit report with a DTD or entities is refused"
        try:
            return junit_findings(ET.fromstring(raw))
        except ET.ParseError as exc:
            return None, f"JUnit report is not valid XML: {exc}"[:200]
    return None, f"no reader for format {fmt!r}"
