"""Code around a change (plan step 10): the enclosing function of each changed block, from the NEW version of the
file, plus the file's imports. The model sees only changed lines otherwise; a fix is often one small check whose
purpose (what it protects) shows only in the function around it.

Where the files come from: `Change.context_dir` (the benchmark's fetched files, `benchmark/fetch_context.py`) or the
head revision of the repository (CI). Only the model reads this; rule signals and Semgrep never do. Everything here is
untrusted text: the agent wraps it like the diff.

A block is found by indentation, which works the same for Python, JS / TS, Go, Java, PHP and Ruby: from the first
changed line go up to the nearest less-indented line that opens a block (a `def` / `function` / `func` / class or a
line ending in `{` or `:`), then down to where the indentation returns to that level. Blocks longer than
`MAX_BLOCK_LINES` become a window around the change. Before anything is shown, every added line of the hunk must match
the file at the hunk's position (`hunks_match`): no context is better than context from another version.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

CODE_EXT = {".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".go",
            ".java", ".kt", ".kts", ".scala", ".php", ".rb", ".cs", ".rs", ".c", ".cc", ".cpp", ".h", ".hpp", ".swift"}
SKIP_FILE = re.compile(r"(^|/)(node_modules|vendor|dist|build|third_party)/|\.min\.\w+$|(^|/)(package-lock\.json|"
                       r"yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock|go\.sum|Cargo\.lock|composer\.lock)$", re.I)
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_OPENER = re.compile(r"^\s*(?:(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:def|function|func|class|fn|sub)\b|"
                     r"(?:public|private|protected|static|final|override|async|internal)\b.*\(|"
                     r".*\)\s*(?:=>|->)?\s*(?::\s*[\w<>\[\], .|]+)?\s*\{\s*$|.*\b(?:if|for|while|with|try)\b.*:\s*$|"
                     r".*:\s*$|.*\{\s*$)")
_IMPORT = re.compile(r"^\s*(?:import\s|from\s+\S+\s+import\s|(?:const|let|var)\s+.*=\s*require\(|use\s|using\s|"
                     r"require(?:_once)?\s*\(?['\"]|#include\s|package\s)")
MAX_BLOCK_LINES = 80
WINDOW = 15


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t").replace("\t", "    ")) if line.strip() else 10 ** 6


def _parse(diff_text: str) -> list[tuple[int, list[tuple[int, str]], list[tuple[int, str]]]]:
    """[(new start, added [(new line no, text)], context [(new line no, text)])] per hunk of one file's diff."""
    out: list[tuple[int, list[tuple[int, str]], list[tuple[int, str]]]] = []
    added: list[tuple[int, str]] | None = None
    ctx: list[tuple[int, str]] = []
    n = 0
    for ln in diff_text.split("\n"):
        m = _HUNK.match(ln)
        if m:
            n = int(m.group(1))
            added, ctx = [], []
            out.append((n, added, ctx))
            continue
        if added is None or ln.startswith(("+++ ", "--- ", "\\")):
            continue
        if ln.startswith("+"):
            added.append((n, ln[1:].rstrip("\r")))
            n += 1
        elif ln.startswith("-"):
            continue
        elif ln.startswith(" "):
            ctx.append((n, ln[1:].rstrip("\r")))
            n += 1
    return out


def hunks(diff_text: str) -> list[tuple[int, list[tuple[int, str]]]]:
    """[(new start, [(new line number, added line)])] per hunk of one file's diff."""
    return [(s, a) for s, a, _c in _parse(diff_text)]


def hunks_match(diff_text: str, file_text: str) -> bool:
    """Every added AND every context line of the diff is in the file at its new line number (ends' whitespace
    ignored). Context lines matter: a hunk that only deletes lines would otherwise match either version."""
    lines = file_text.split("\n")
    parsed = _parse(diff_text)
    if not parsed:
        return False
    for _start, added, ctx in parsed:
        for no, text in added + ctx:
            if no < 1 or no > len(lines) or lines[no - 1].rstrip("\r").strip() != text.strip():
                return False
    return True


def _block(lines: list[str], first: int, last: int) -> tuple[int, int]:
    """0-based inclusive (start, end) of the block enclosing lines first..last (0-based)."""
    body = [i for i in range(first, last + 1) if lines[i].strip()]
    level = min((_indent(lines[i]) for i in body), default=0)
    start = None
    for i in range(first - 1, -1, -1):
        if lines[i].strip() and _indent(lines[i]) < level and _OPENER.match(lines[i]):
            start = i
            break
    if start is None:                                   # top-level change: a window
        return max(0, first - WINDOW), min(len(lines) - 1, last + WINDOW)
    head = _indent(lines[start])
    end = last
    for i in range(last + 1, len(lines)):
        if lines[i].strip() and _indent(lines[i]) <= head:
            closes = lines[i].strip()[:1] in ("}", ")", "]") or lines[i].strip().startswith(("end", "}"))
            end = i if closes else i - 1
            break
    else:
        end = len(lines) - 1
    while end > start and not lines[end].strip():
        end -= 1
    if end - start + 1 > MAX_BLOCK_LINES:               # a long function: its header and a window around the change
        return max(start, first - WINDOW), min(end, last + WINDOW)
    return start, end


def file_context(diff_text: str, file_text: str, max_lines: int = 160) -> str:
    """The imports and the enclosing blocks of every hunk, with line numbers; '' when the file does not match."""
    if not hunks_match(diff_text, file_text):
        return ""
    lines = [ln.rstrip("\r") for ln in file_text.split("\n")]
    spans: list[tuple[int, int]] = []
    for start, added in hunks(diff_text):
        nos = [no - 1 for no, _ in added] or [max(0, start - 1)]
        first, last = min(nos), max(nos)
        last = min(last, len(lines) - 1)
        if first > last:
            continue
        spans.append(_block(lines, first, last))
    spans.sort()
    merged: list[list[int]] = []
    for a, b in spans:
        if merged and a <= merged[-1][1] + 2:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    imports = [i for i, ln in enumerate(lines[:200]) if _IMPORT.match(ln)][:15]
    out: list[str] = []
    if imports and not (merged and merged[0][0] <= imports[0]):
        out += [f"{i + 1:>5}  {lines[i]}" for i in imports] + ["  ..."]
    used = 0
    for a, b in merged:
        if used >= max_lines:
            out.append("  ... (more blocks not shown)")
            break
        b = min(b, a + (max_lines - used) - 1)
        out += [f"{i + 1:>5}  {lines[i][:240]}" for i in range(a, b + 1)] + ["  ..."]
        used += b - a + 1
    return "\n".join(out)


def change_context(change, cap: int) -> str:
    """Context for every changed source file that has a NEW version to read, most changed first, at most `cap`
    characters; '' when there is none."""
    if cap <= 0:
        return ""
    files = [f for f in change.files if f.status != "deleted" and not f.binary
             and PurePosixPath(f.path).suffix.lower() in CODE_EXT and not SKIP_FILE.search(f.path)]
    files.sort(key=lambda f: -(f.added + f.removed))
    parts: list[str] = []
    room = cap
    for f in files:
        text = change.read_context(f.path)
        if not text:
            continue
        ctx = file_context(f.text, text)
        if not ctx:
            continue
        piece = f"### {f.path} (new version, line numbers of the file)\n{ctx}"
        if len(piece) > room:
            if room < 600:
                break
            piece = piece[:room] + "\n  ... (cut)"
        parts.append(piece)
        room -= len(piece)
    return "\n\n".join(parts)
