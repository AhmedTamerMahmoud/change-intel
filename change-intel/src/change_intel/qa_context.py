"""What a senior tester would read next to the diff (plan step 25.1): the code around each change, where the changed
names are used in the rest of the project, and what the author wrote about the change.

Only the manual QA question reads this. The security question, the rules and every test choice never do. The search is
code, not a model. Everything here is untrusted text, private files (`change.private_path`) are never read or listed,
and each part has a fixed size; what does not fit is named as not shown. Without a repository there is nothing to add.
"""

from __future__ import annotations

import re
import subprocess
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from .change import Change, private_path
from .context import _OPENER, CODE_EXT, MAX_BLOCK_LINES, SKIP_FILE, _indent, file_context, hunks
from .manual_qa import changed_lines
from .pentest import _DEF, _function_of

PAGE_EXT = {".html", ".htm", ".erb", ".twig", ".hbs", ".gjs", ".gts", ".tpl", ".j2", ".jinja", ".haml", ".slim", ".liquid",
            ".xml", ".dart", ".ex", ".exs"}
_TEST_FILE = re.compile(r"(^|/)(tests?|specs?|__tests__|e2e|cypress|__mocks__|fixtures|stories)/|(^|/)test_[^/]*$|"
                        r"[._](test|spec|stories)\.[^/]+$|_test\.[^/]+$|Test\.php$", re.I)
_QUIET_FILE = re.compile(r"(^|/)(locales?|i18n|translations?|lang|docs?|changelogs?)/|\.(md|rst|txt|po|pot|xlf|lock|map|svg|snap|"
                         r"json|csv)$|\.min\.\w+$|(^|/)(dist|build|vendor|node_modules)/", re.I)
_NAME = re.compile(r"[A-Za-z_$][\w$]{4,60}")
_ROUTE = re.compile(r"['\"`](/[A-Za-z][\w/{}:<>.-]{2,60})['\"`]")
_NUMBERED = re.compile(r"^\s*(\d+)  (.*)$")
# big text that is not the project's own code: searching it costs seconds and says nothing
SKIP_PATHS = [":(exclude,glob)" + g for g in ("**/*.json", "**/*.lock", "**/*.po", "**/*.pot", "**/*.svg", "**/*.md", "**/*.map",
                                              "**/*.min.*", "**/*.snap", "**/*.csv", "**/*.xlf", "**/node_modules/**",
                                              "**/vendor/**", "**/dist/**", "**/locales/**", "**/translations/**")]
MAX_NAMES = 6
MAX_USES = 4
MAX_HITS = 40                # a name used more often than this says nothing about this change
MAX_LISTED = 240


@dataclass
class QaContext:
    code: str = ""                                    # the code around the changes
    uses: str = ""                                    # where the changed names are used
    not_shown: list[str] = field(default_factory=list)
    lines: dict[str, dict[int, str]] = field(default_factory=dict)     # path -> {line number: text}: what was shown

    def text(self) -> str:
        return self.code + "\n" + self.uses


def _specific(name: str) -> bool:
    """A name that can only be this project's (snake_case, camelCase, CONSTANT), not an ordinary word or keyword."""
    core = name.strip("_$")
    return len(core) > 4 and ("_" in core or any(c.isupper() for c in core[1:])) and not core.startswith(("HTML", "http"))


# `const Name = (...) => {`, `const useX = async () => {`, `name = useCallback(() => {`: a function by assignment
_ASSIGNED = re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\b[^=]*=\s*"
                       r"(?:async\s*)?(?:\(|function\b|\w+\s*=>|(?:use\w+|memo|forwardRef|\w*[Cc]omponent)\()")


def _defines(line: str):
    return _DEF.match(line) or _ASSIGNED.match(line)


def _above(lines: list[str], i: int) -> int | None:
    """The line (0-based) that defines the function around line `i`: up through less and less indented openers until one
    is a definition. None at top level."""
    level = _indent(lines[i]) if 0 <= i < len(lines) and lines[i].strip() else 10 ** 6
    for j in range(i - 1, -1, -1):
        if not lines[j].strip() or _indent(lines[j]) >= level:
            continue
        if _defines(lines[j]):
            return j
        if _OPENER.match(lines[j]):
            level = _indent(lines[j])
        if level == 0:
            return None
    return None


def _function(lines: list[str], first: int, last: int) -> tuple[int, int] | None:
    """0-based (start, end) of the whole function around lines first..last, with its decorators, when it is short enough."""
    top = _above(lines, first)
    if top is None:
        return None
    head, end = _indent(lines[top]), len(lines) - 1
    for j in range(max(last, top) + 1, len(lines)):
        if lines[j].strip() and _indent(lines[j]) <= head:
            end = j if lines[j].strip()[:1] in ("}", ")", "]") or lines[j].strip().startswith("end") else j - 1
            break
    while top > 0 and lines[top - 1].strip().startswith("@") and _indent(lines[top - 1]) == head:
        top -= 1
    while end > top and not lines[end].strip():
        end -= 1
    return (top, end) if end - top < MAX_BLOCK_LINES else None


def _around(diff_text: str, file_text: str) -> str:
    """The whole function around each change where it is short enough, else the nearest block (`context.file_context`)."""
    base = file_context(diff_text, file_text)
    if not base:                                      # the file is not the version of the diff
        return ""
    lines = [ln.rstrip("\r") for ln in file_text.split("\n")]
    want: set[int] = {int(m.group(1)) - 1 for m in map(_NUMBERED.match, base.split("\n")) if m}
    for start, added in hunks(diff_text):
        nos = [no - 1 for no, t in added if t.strip()] or [min(len(lines) - 1, start + 2)]    # only removed: three context lines in
        span = _function(lines, min(nos), max(nos))
        if span:
            want.update(range(span[0], span[1] + 1))
    out, prev = [], None
    for i in sorted(want):
        if prev is not None and i != prev + 1:
            out.append("  ...")
        out.append(f"{i + 1:>5}  {lines[i][:240]}")
        prev = i
    return "\n".join(out)


def _code_around(change: Change, cap: int, ctx: QaContext) -> None:
    files = [f for f in change.files if f.new_path and f.status != "deleted" and not f.binary and not private_path(f.path)
             and PurePosixPath(f.path).suffix.lower() in CODE_EXT | PAGE_EXT and not SKIP_FILE.search(f.path)
             and not _TEST_FILE.search(f.path)]
    files.sort(key=lambda f: -(f.added + f.removed))
    room, parts = cap, []
    for f in files:
        text = change.read_context(f.path)
        got = _around(f.text, text) if text else ""
        if not got:
            continue
        head = f"### {f.path} (after the change, with line numbers)\n"
        if room < 400 + len(head):
            ctx.not_shown.append(f.path)
            continue
        body = got[: room - len(head)]
        if len(body) < len(got):
            body = body.rsplit("\n", 1)[0] + "\n  ... (cut)"
        parts.append(head + body)
        room -= len(head) + len(body) + 2
        seen = ctx.lines.setdefault(f.path, {})
        for ln in body.split("\n"):
            m = _NUMBERED.match(ln)
            if m:
                seen[int(m.group(1))] = m.group(2)
    ctx.code = "\n\n".join(parts)


def _names(change: Change, ctx: QaContext) -> list[str]:
    """The names worth looking up: the changed functions first, then their routes, then specific names on changed lines."""
    first: dict[str, None] = {}
    routes: dict[str, None] = {}
    rest: dict[str, None] = {}
    for f in change.files:
        if not f.path or f.binary or private_path(f.path) or _TEST_FILE.search(f.path) or _QUIET_FILE.search(f.path) \
                or SKIP_FILE.search(f.path):
            continue
        for n, text in changed_lines(f):
            if text.lstrip().startswith(("#", "//", "*", "/*", "<!--")):
                continue
            fn = _function_of(f, n)
            if len(fn) > 4:
                first[fn] = None
            for r in _ROUTE.findall(text):
                routes[r] = None
            for w in _NAME.findall(text):
                if _specific(w):
                    rest[w] = None
    return list(dict.fromkeys([*list(first)[:6], *list(routes)[:4], *list(rest)[:20]]))


def _grep(change: Change, names: list[str]) -> list[tuple[str, int, str]]:
    if not names or change.repo is None:
        return []
    out: list[tuple[str, int, str]] = []
    if not change.head:                               # a checkout on disk: the safe search of change.py
        for n in names[:MAX_NAMES * 2]:
            for h in change.search(n, MAX_HITS + 1):
                m = re.match(r"(.+?):(\d+): (.*)$", h)
                if m:
                    out.append((m.group(1), int(m.group(2)), m.group(3)))
        return list(dict.fromkeys(out))
    cmd = ["git", "-C", str(change.repo), "-c", "core.quotepath=off", "grep", "-n", "-I", "-F", "-w", "-z", "-m", "30"]
    for n in names:
        cmd += ["-e", n]
    try:
        r = subprocess.run([*cmd, change.head, "--", *SKIP_PATHS], capture_output=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return []
    pre = change.head + ":"
    for ln in r.stdout[:4_000_000].decode("utf-8", "replace").split("\n"):
        p = ln.split("\0", 2)                          # <rev>:<path> NUL <line> NUL <text>
        if len(p) == 3 and p[1].isdigit():
            out.append((p[0].removeprefix(pre), int(p[1]), p[2]))
    return out


def _inside(change: Change, path: str, no: int, texts: dict[str, list[str]]) -> str:
    """` (in <function>)` for a use, so the workflow it belongs to has a name; '' when there is none."""
    if path not in texts:
        texts[path] = (change.read_head(path) or "").split("\n")
    top = _above(texts[path], no - 1)
    return f" (in {_defines(texts[path][top]).group(1)})" if top is not None else ""


def _where_used(change: Change, cap: int, ctx: QaContext) -> None:
    names = _names(change, ctx)
    by_name: dict[str, list[tuple[str, int, str]]] = defaultdict(list)
    tests: dict[str, set[str]] = defaultdict(set)
    own = {(f.path, n) for f in change.files for n, _t in changed_lines(f)}
    hits = _grep(change, names)
    pats = {n: re.compile(r"(?<![\w$])" + re.escape(n) + r"(?![\w$])") for n in names}
    for path, no, text in hits:
        if private_path(path) or _QUIET_FILE.search(path) or SKIP_FILE.search(path):
            continue
        for n in names:
            if pats[n].search(text):
                if _TEST_FILE.search(path):
                    tests[n].add(path)
                elif (path, no) not in own and no not in ctx.lines.get(path, {}):
                    by_name[n].append((path, no, text.strip()))
    out, used, shown = [], 0, 0
    texts: dict[str, list[str]] = {}
    for n in names:
        found = by_name.get(n, [])
        if shown >= MAX_NAMES or not found or len(found) > MAX_HITS:
            continue
        picked, files = [], set()
        for h in sorted(found, key=lambda h: h[2].startswith(("import ", "from ", "export ", "use "))):   # real uses first
            if h[0] not in files or len({x[0] for x in found}) < MAX_USES:
                picked.append(h)
                files.add(h[0])
            if len(picked) == MAX_USES:
                break
        block = [f"{n}: also appears in {len(found)} other place(s)" + (f" and {len(tests[n])} test file(s)" if tests[n] else "")]
        block += [f"  {p}:{no}{_inside(change, p, no, texts)}: {t[:MAX_LISTED]}" for p, no, t in picked]
        size = sum(len(x) + 1 for x in block)
        if used + size > cap:
            ctx.not_shown.append(f"uses of {n}")
            continue
        used += size
        shown += 1
        out += block
        for p, no, t in picked:
            ctx.lines.setdefault(p, {})[no] = t[:MAX_LISTED]
    ctx.uses = "\n".join(out)


def build(change: Change, cap: int) -> QaContext:
    """The context for the QA question, at most about `cap` characters; empty without a repository or with cap 0."""
    ctx = QaContext()
    if cap <= 0 or (change.repo is None and change.context_dir is None):
        return ctx
    _code_around(change, cap * 2 // 3, ctx)
    _where_used(change, cap // 3, ctx)
    return ctx
