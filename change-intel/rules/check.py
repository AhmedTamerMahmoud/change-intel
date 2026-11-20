#!/usr/bin/env python3
"""Apply the change-intel deterministic rules to a unified diff and print signals.

Standalone (stdlib only, Python 3.11+), so the rules can be tested before the engine exists.
The engine (workstream A) can import this module or reimplement the same semantics; the
semantics are documented in rules/README.md and pinned by tests/rules/.

Usage:
    python rules/check.py change.patch                 # JSON: floor + signals
    python rules/check.py change.patch --text          # one line per signal
    python rules/check.py --repo PATH --base main --head HEAD
    git diff main...HEAD | python rules/check.py -     # diff on stdin

Public API:
    rules = load_rules(rules_dir)         -> Rules
    files = parse_diff(text)              -> list[FileDiff]
    signals = scan(files, rules, repo=None) -> list[dict]  (SPEC signal objects)
    deterministic_floor(signals)          -> "none" | "low" | ... | "critical"
"""

from __future__ import annotations

import argparse
import itertools
import json
import re
import subprocess
import sys
import tomllib
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

RULES_DIR = Path(__file__).resolve().parent

RISKS = ("none", "low", "medium", "high", "critical")
CATEGORIES = (
    "authentication",
    "authorization",
    "data_access",
    "input_handling",
    "crypto_secrets",
    "dependencies",
    "infrastructure_iac",
    "containers",
    "ci_cd_pipeline",
    "security_config",
    "logging_errors",
)

# Max content signals reported per (rule, file); keeps a big generated change from flooding.
MAX_SIGNALS_PER_RULE_FILE = 5

# Line prefixes treated as comments when a rule has skip_comments = true (the default).
# "#[" is not a comment: PHP 8 / Rust attributes (e.g. #[IsGranted('ROLE_ADMIN')]).
_COMMENT_RE = re.compile(r"^\s*(?:#(?!\[)|//|/\*|\*|<!--|--\s|;;|\"\"\"|''')")


# --------------------------------------------------------------------------- globs


def _expand_braces(pattern: str) -> list[str]:
    """`a/*.{py,js}` -> [`a/*.py`, `a/*.js`] (nested braces supported)."""
    start = pattern.find("{")
    if start < 0:
        return [pattern]
    depth = 0
    for i in range(start, len(pattern)):
        if pattern[i] == "{":
            depth += 1
        elif pattern[i] == "}":
            depth -= 1
            if depth == 0:
                inner = pattern[start + 1 : i]
                parts, buf, d = [], "", 0
                for ch in inner:
                    if ch == "," and d == 0:
                        parts.append(buf)
                        buf = ""
                        continue
                    d += ch == "{"
                    d -= ch == "}"
                    buf += ch
                parts.append(buf)
                out = []
                for p in parts:
                    out.extend(_expand_braces(pattern[:start] + p + pattern[i + 1 :]))
                return out
    return [pattern]  # unbalanced: treat literally


def _glob_body(pattern: str) -> str:
    out = []
    i = 0
    n = len(pattern)
    while i < n:
        c = pattern[i]
        if c == "*":
            if pattern.startswith("**/", i):
                out.append("(?:.*/)?")
                i += 3
                continue
            if pattern.startswith("**", i):
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = pattern.find("]", i + 1)
            if j < 0:
                out.append(re.escape(c))
            else:
                cls = pattern[i + 1 : j]
                if cls.startswith("!"):
                    cls = "^" + cls[1:]
                out.append("[" + cls + "]")
                i = j
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


@lru_cache(maxsize=4096)
def glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a path glob (matched case-insensitively against a repo-relative POSIX path).

    - `**` matches any number of directories (including none), `*` / `?` stay inside one segment.
    - `{a,b}` alternatives, `[abc]` / `[!abc]` classes.
    - A pattern without `/` matches the file name anywhere (gitignore style): `Dockerfile*`.
    - A leading `/` anchors at the repo root; otherwise patterns with `/` are also anchored
      at the root (write `**/x/...` to match at any depth).
    """
    alts = []
    for p in _expand_braces(pattern):
        p = p.replace("\\", "/")
        if p.startswith("/"):
            p = p[1:]
        elif "/" not in p:
            p = "**/" + p
        alts.append(_glob_body(p))
    return re.compile(r"\A(?:" + "|".join(alts) + r")\Z", re.IGNORECASE | re.DOTALL)


def path_matches(path: str, globs) -> bool:
    path = path.replace("\\", "/").lstrip("/")
    return any(glob_to_regex(g).match(path) for g in globs)


# --------------------------------------------------------------------------- diff parsing


@dataclass
class Line:
    kind: str  # "+", "-", " "
    text: str
    old_no: int | None
    new_no: int | None


@dataclass
class FileDiff:
    old_path: str | None  # None for added files
    new_path: str | None  # None for deleted files
    lines: list[Line] = field(default_factory=list)
    binary: bool = False

    @property
    def path(self) -> str:
        """Path to report: the new path, or the old one for deleted files."""
        return self.new_path or self.old_path or ""

    @property
    def paths(self) -> list[str]:
        return [p for p in dict.fromkeys([self.new_path, self.old_path]) if p]

    def added(self) -> list[Line]:
        return [ln for ln in self.lines if ln.kind == "+"]

    def removed(self) -> list[Line]:
        return [ln for ln in self.lines if ln.kind == "-"]

    def new_side_text(self) -> str:
        return "\n".join(ln.text for ln in self.lines if ln.kind in "+ ")


_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _unquote(p: str) -> str:
    p = p.strip()
    if len(p) >= 2 and p[0] == '"' and p[-1] == '"':
        p = p[1:-1].encode("latin-1", "backslashreplace").decode("unicode_escape")
        p = p.encode("latin-1", "ignore").decode("utf-8", "replace")
    return p


def _strip_prefix(p: str) -> str | None:
    p = _unquote(p.split("\t")[0])
    if p == "/dev/null":
        return None
    if p[:2] in ("a/", "b/"):
        p = p[2:]
    return p


def parse_diff(text: str) -> list[FileDiff]:
    """Parse a unified diff (git or plain). Tolerates CRLF and stray text between files."""
    files: list[FileDiff] = []
    cur: FileDiff | None = None
    old_no = new_no = 0
    old_left = new_left = 0
    # only CRLF is a line break: git keeps a lone CR inside a line, and splitting on it would let one CR end the
    # hunk early and hide the added lines after it from every rule
    lines = text.replace("\r\n", "\n").split("\n")
    i = 0
    while i < len(lines):
        raw = lines[i]
        in_hunk = cur is not None and (old_left > 0 or new_left > 0)
        if in_hunk:
            tag, body = raw[:1], raw[1:]
            if tag == "\\":
                i += 1
                continue
            if tag == "+":
                cur.lines.append(Line("+", body, None, new_no))
                new_no += 1
                new_left -= 1
            elif tag == "-":
                cur.lines.append(Line("-", body, old_no, None))
                old_no += 1
                old_left -= 1
            elif tag == " " or raw == "":
                cur.lines.append(Line(" ", body, old_no, new_no))
                old_no += 1
                new_no += 1
                old_left -= 1
                new_left -= 1
            elif raw.startswith(("diff --git ", "@@")) or (raw.startswith("--- ") and i + 1 < len(lines)
                                                             and lines[i + 1].startswith("+++ ")):
                old_left = new_left = 0   # the hunk was shorter than its header said: re-read this as a header
                continue
            else:  # an unexpected line inside a hunk: keep it as context, do not stop reading the hunk
                cur.lines.append(Line(" ", raw, old_no, new_no))
                old_no += 1
                new_no += 1
                old_left -= 1
                new_left -= 1
            i += 1
            continue

        if raw.startswith("diff --git "):
            cur = FileDiff(None, None)
            files.append(cur)
            m = re.match(r'^diff --git ("?a/.*?"?) ("?b/.*"?)$', raw)
            if m:
                cur.old_path = _strip_prefix(m.group(1))
                cur.new_path = _strip_prefix(m.group(2))
        elif raw.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            old = _strip_prefix(raw[4:])
            new = _strip_prefix(lines[i + 1][4:])
            if cur is None or cur.lines:  # plain diff without a "diff --git" header
                cur = FileDiff(None, None)
                files.append(cur)
            cur.old_path, cur.new_path = old, new
            i += 2
            continue
        elif cur is not None and raw.startswith("new file mode"):
            cur.old_path = None
        elif cur is not None and raw.startswith("deleted file mode"):
            cur.new_path = None
        elif cur is not None and raw.startswith("rename from "):
            cur.old_path = _unquote(raw[len("rename from ") :])
        elif cur is not None and raw.startswith("rename to "):
            cur.new_path = _unquote(raw[len("rename to ") :])
        elif cur is not None and (raw.startswith("Binary files ") or raw == "GIT binary patch"):
            cur.binary = True
        elif cur is not None and (m := _HUNK_RE.match(raw)):
            old_no, new_no = int(m.group(1)), int(m.group(3))
            old_left = int(m.group(2)) if m.group(2) is not None else 1
            new_left = int(m.group(4)) if m.group(4) is not None else 1
        i += 1
    return [f for f in files if f.old_path or f.new_path]


# --------------------------------------------------------------------------- rules


def _as_list(v) -> list:
    if v is None:
        return []
    return [v] if isinstance(v, str) else list(v)


@dataclass
class PathRule:
    id: str
    category: str
    min_risk: str
    message: str
    patterns: list[str]
    exclude: list[str]
    example_hit: list[str]
    example_safe: list[str]
    hint: bool = False   # structural-role rule: the file location alone is not evidence of the category
    # firm only when every changed file is matched by a rule of the same category (e.g. a dependency-only
    # change); when the change also touches other files, the signal is a hint (a manifest edited next to code)
    hint_unless_alone: bool = False

    def matches(self, path: str) -> bool:
        return path_matches(path, self.patterns) and not path_matches(path, self.exclude)


@dataclass
class ContentRule:
    id: str
    category: str
    min_risk: str
    message: str
    on: str  # "added" | "removed"
    pattern: re.Pattern[str]
    not_pattern: re.Pattern[str] | None
    file_contains: re.Pattern[str] | None
    unless_file_contains: re.Pattern[str] | None
    not_after: re.Pattern[str] | None
    window: int
    only_after: re.Pattern[str] | None
    followed_by: re.Pattern[str] | None
    window_scope: str  # "side" (context lines included) | "changed" (contiguous changed lines only)
    net_key: re.Pattern[str] | None
    key_on_other_side: bool
    downgrade: bool
    file_globs: list[str]
    exclude: list[str]
    skip_comments: bool
    net: bool
    net_scope: str  # "file" | "change"
    languages: list[str]
    example_hit: list[str]
    example_safe: list[str]
    example_path: str | None
    example_context: str
    example_other: str

    def applies_to(self, path: str) -> bool:
        return path_matches(path, self.file_globs) and not path_matches(path, self.exclude)

    def line_matches(self, text: str) -> bool:
        if self.skip_comments and _COMMENT_RE.match(text):
            return False
        if not self.pattern.search(text):
            return False
        return not (self.not_pattern and self.not_pattern.search(text))


@dataclass
class Rules:
    path_rules: list[PathRule]
    content_rules: list[ContentRule]
    languages: dict[str, list[str]]


class RuleError(ValueError):
    pass


def _expand_vars(globs: list[str], vars_: dict[str, str], where: str) -> list[str]:
    out = []
    for g in globs:
        for name, val in vars_.items():
            g = g.replace("${" + name + "}", val)
        if "${" in g:
            raise RuleError(f"{where}: unknown variable in {g!r}")
        out.append(g)
    return out


def _check_common(r: dict, where: str) -> None:
    for key in ("id", "category", "min_risk", "message"):
        if not isinstance(r.get(key), str) or not r[key]:
            raise RuleError(f"{where}: missing or empty '{key}'")
    if r["category"] not in CATEGORIES:
        raise RuleError(f"{where} {r['id']}: unknown category {r['category']!r}")
    if r["min_risk"] not in RISKS:
        raise RuleError(f"{where} {r['id']}: unknown min_risk {r['min_risk']!r}")


def _compile(rx: str | None, where: str) -> re.Pattern[str] | None:
    if rx is None:
        return None
    try:
        return re.compile(rx)
    except re.error as e:
        raise RuleError(f"{where}: bad regex {rx!r}: {e}") from e


def load_rules(rules_dir: str | Path = RULES_DIR) -> Rules:
    rules_dir = Path(rules_dir)
    with open(rules_dir / "paths.toml", "rb") as f:
        pdoc = tomllib.load(f)
    with open(rules_dir / "content.toml", "rb") as f:
        cdoc = tomllib.load(f)

    pvars = {k: str(v) for k, v in pdoc.get("vars", {}).items()}
    p_default_ex = _expand_vars(
        _as_list(pdoc.get("defaults", {}).get("exclude", [])), pvars, "paths.toml defaults"
    )
    path_rules = []
    for r in pdoc.get("rule", []):
        _check_common(r, "paths.toml")
        if not _as_list(r.get("patterns")):
            raise RuleError(f"paths.toml {r['id']}: no patterns")
        for key in ("hint", "hint_unless_alone"):
            if not isinstance(r.get(key, False), bool):
                raise RuleError(f"paths.toml {r['id']}: '{key}' must be true or false")
        if r.get("hint") and r.get("hint_unless_alone"):
            raise RuleError(f"paths.toml {r['id']}: set 'hint' or 'hint_unless_alone', not both")
        ex = _expand_vars(_as_list(r.get("exclude")), pvars, f"paths.toml {r['id']}")
        if r.get("use_default_excludes", True):
            ex = p_default_ex + ex
        path_rules.append(
            PathRule(
                id=r["id"],
                category=r["category"],
                min_risk=r["min_risk"],
                message=r["message"],
                patterns=_expand_vars(_as_list(r["patterns"]), pvars, f"paths.toml {r['id']}"),
                exclude=ex,
                example_hit=_as_list(r.get("example_hit")),
                example_safe=_as_list(r.get("example_safe")),
                hint=bool(r.get("hint", False)),
                hint_unless_alone=bool(r.get("hint_unless_alone", False)),
            )
        )

    languages = {k: _as_list(v) for k, v in cdoc.get("languages", {}).items()}
    cvars = {k: str(v) for k, v in cdoc.get("vars", {}).items()}

    def rx(r: dict, key: str, rid: str) -> re.Pattern[str] | None:
        val = r.get(key)
        if val is None:
            return None
        for name, sub in cvars.items():
            val = val.replace("${" + name + "}", sub)
        if m := re.search(r"\$\{([A-Z][A-Z0-9_]*)\}", val):
            raise RuleError(f"content.toml {rid}: unknown variable {m.group(1)} in {key}")
        return _compile(val, f"content.toml {rid} {key}")

    c_default_ex = _as_list(cdoc.get("defaults", {}).get("exclude", []))
    content_rules = []
    for r in cdoc.get("rule", []):
        _check_common(r, "content.toml")
        rid = r["id"]
        on = r.get("on")
        if on not in ("added", "removed"):
            raise RuleError(f"content.toml {rid}: 'on' must be 'added' or 'removed'")
        langs = _as_list(r.get("languages"))
        globs = []
        for lang in langs:
            if lang not in languages:
                raise RuleError(f"content.toml {rid}: unknown language {lang!r}")
            globs.extend(languages[lang])
        globs.extend(_as_list(r.get("paths")))
        if not globs:
            raise RuleError(f"content.toml {rid}: needs 'languages' or 'paths'")
        ex = _as_list(r.get("exclude"))
        if r.get("use_default_excludes", True):
            ex = c_default_ex + ex
        content_rules.append(
            ContentRule(
                id=rid,
                category=r["category"],
                min_risk=r["min_risk"],
                message=r["message"],
                on=on,
                pattern=rx(r, "pattern", rid) or _missing(rid),
                not_pattern=rx(r, "not_pattern", rid),
                file_contains=rx(r, "file_contains", rid),
                unless_file_contains=rx(r, "unless_file_contains", rid),
                not_after=rx(r, "not_after", rid),
                window=int(r.get("window", 6)),
                only_after=rx(r, "only_after", rid),
                followed_by=rx(r, "followed_by", rid),
                window_scope=_choice(r, "window_scope", ("side", "changed"), rid),
                net_key=rx(r, "net_key", rid),
                key_on_other_side=bool(r.get("key_on_other_side", False)),
                downgrade=bool(r.get("downgrade", False)),
                file_globs=globs,
                exclude=ex,
                skip_comments=r.get("skip_comments", True),
                net=r.get("net", True),
                net_scope=_net_scope(r, rid),
                languages=langs,
                example_hit=_as_list(r.get("example_hit")),
                example_safe=_as_list(r.get("example_safe")),
                example_path=r.get("example_path"),
                example_context=r.get("example_context", ""),
                example_other=r.get("example_other", ""),
            )
        )

    for cr in content_rules:
        _check_rule_options(cr)
    ids = [r.id for r in path_rules] + [r.id for r in content_rules]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise RuleError(f"duplicate rule ids: {dupes}")
    return Rules(path_rules, content_rules, languages)


def _choice(r: dict, key: str, allowed: tuple[str, ...], rid: str) -> str:
    val = r.get(key, allowed[0])
    if val not in allowed:
        raise RuleError(f"content.toml {rid}: {key} must be one of {allowed}")
    return val


def _check_rule_options(rule: "ContentRule") -> None:
    if rule.downgrade and not {"key", "ver"} <= set(rule.pattern.groupindex):
        raise RuleError(f"content.toml {rule.id}: downgrade = true needs (?P<key>...) and (?P<ver>...) groups")
    if rule.key_on_other_side and rule.net_key is None:
        raise RuleError(f"content.toml {rule.id}: key_on_other_side needs net_key")


def _net_scope(r: dict, rid: str) -> str:
    scope = r.get("net_scope", "change")
    if scope not in ("file", "change"):
        raise RuleError(f"content.toml {rid}: net_scope must be 'file' or 'change'")
    return scope


def _missing(rid: str):
    raise RuleError(f"content.toml {rid}: missing 'pattern'")


# --------------------------------------------------------------------------- scanning


def _signal(source, rule, file, line) -> dict:
    sig = {
        "source": source,
        "id": rule.id,
        "file": file,
        "line": line,
        "message": rule.message,
        "category": rule.category,
        "min_risk": rule.min_risk,
    }
    if getattr(rule, "hint", False):
        sig["hint"] = True
    return sig


def _norm(text: str) -> str:
    return " ".join(text.split())


def scan_path_rules(files: list[FileDiff], rules: Rules) -> list[dict]:
    out = []
    hits: list[tuple[PathRule, str]] = []
    for f in files:
        for rule in rules.path_rules:
            if any(rule.matches(p) for p in f.paths):
                hits.append((rule, f.path))
                out.append(_signal("path", rule, f.path, None))
    # `hint_unless_alone` rules are firm only when every changed file is covered by a rule of their category
    for i, (rule, _) in enumerate(hits):
        if rule.hint_unless_alone:
            covered = {p for r, p in hits if r.category == rule.category}
            if any(f.path not in covered for f in files):
                out[i]["hint"] = True
    return out


# How to read a file's full new text: repo (working tree path) or a callable(path) -> str|None,
# e.g. one that runs `git show <head>:<path>`. Falls back to the diff's own new-side lines.
FileSource = Path | object | None


def _file_text(f: FileDiff, repo: FileSource) -> str:
    if repo is not None and f.new_path:
        if callable(repo):
            text = repo(f.new_path)
            if text is not None:
                return text
        else:
            try:
                return (Path(repo) / f.new_path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass
    return f.new_side_text()


def _window(f: FileDiff, line: Line, rule: ContentRule, after: bool) -> list[Line]:
    """The `rule.window` lines before (or after) `line` on the same side of the diff, context
    lines included. With window_scope "changed", only the contiguous block of changed lines
    around `line` counts (e.g. "the route decorator was deleted together with it")."""
    keep = "+ " if line.kind == "+" else "- "
    seq = [ln for ln in f.lines if ln.kind in keep]
    idx = next(i for i, ln in enumerate(seq) if ln is line)
    part = seq[idx + 1 : idx + 1 + rule.window] if after else seq[max(0, idx - rule.window) : idx][::-1]
    if rule.window_scope == "changed":
        part = list(itertools.takewhile(lambda ln: ln.kind != " ", part))
    return part


def _preceded_by(f: FileDiff, line: Line, rule: ContentRule) -> bool:
    """True if one of the `rule.window` lines before `line` (same side of the diff, context
    lines included) matches `rule.not_after`, e.g. a cidr inside an `egress {` block."""
    return any(rule.not_after.search(ln.text) for ln in _window(f, line, rule, after=False))


def _keys(rule: ContentRule, text: str) -> list[str]:
    """net_key values of one line: the first non-empty group of each match (or the whole match),
    whitespace-normalized. A line with no key is its own key (whole-line comparison)."""
    out = []
    for m in rule.net_key.finditer(text):
        k = _norm(next((g for g in m.groups() if g), m.group(0)))
        if k:
            out.append(k)
    return out or [_norm(text)]  # no key found: the whole line is the key


_VER_RE = re.compile(r"\d+")


def _version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in _VER_RE.findall(v)[:4])


def scan_content_rule(
    f: FileDiff, rule: ContentRule, repo: FileSource = None, other_side_extra: list[str] | None = None
) -> list[dict]:
    """Signals for one rule on one file.

    Net semantics (rule.net, default true): a rule fires only when its pattern matches more
    lines on its side (`on`) than on the other side, counted over the same file plus, with
    net_scope "change" (the default), the change's other files (`other_side_extra`). A
    decorator that was moved, re-indented or re-wrapped is therefore not a removal, and a
    dangerous call that was only reformatted or moved to another module is not new. Exact
    moves are dropped first, so the reported lines are the ones that really changed.
    """
    if f.binary or not any(rule.applies_to(p) for p in f.paths):
        return []
    side, other = (f.added(), f.removed()) if rule.on == "added" else (f.removed(), f.added())
    hits = [ln for ln in side if rule.line_matches(ln.text)]
    if not hits:
        return []
    if rule.not_after is not None:
        hits = [ln for ln in hits if not _preceded_by(f, ln, rule)]
    if rule.only_after is not None:
        hits = [ln for ln in hits if any(rule.only_after.search(x.text) for x in _window(f, ln, rule, after=False))]
    if rule.followed_by is not None:
        hits = [ln for ln in hits if any(rule.followed_by.search(x.text) for x in _window(f, ln, rule, after=True))]
    if not hits:
        return []
    if rule.file_contains is not None or rule.unless_file_contains is not None:
        text = _file_text(f, repo)
        if rule.file_contains is not None and not rule.file_contains.search(text):
            return []
        if rule.unless_file_contains is not None and rule.unless_file_contains.search(text):
            return []
    if rule.downgrade:
        hits = _downgrades(hits, other, rule)
    elif rule.net and rule.net_key is not None:
        hits = _new_keys(hits, other, rule, other_side_extra)
    elif rule.net:
        other_hits = [_norm(ln.text) for ln in other if rule.line_matches(ln.text)]
        other_hits += other_side_extra or []
        net = len(hits) - len(other_hits)
        if net <= 0:
            return []
        pool = list(other_hits)
        remaining = []
        for ln in hits:
            key = _norm(ln.text)
            if key in pool:
                pool.remove(key)
            else:
                remaining.append(ln)
        hits = remaining[:net]
    out = []
    for ln in hits[:MAX_SIGNALS_PER_RULE_FILE]:
        line_no = ln.new_no if rule.on == "added" else ln.old_no
        out.append(_signal("content", rule, f.path, line_no))
    return out


def _new_keys(hits: list[Line], other: list[Line], rule: ContentRule, extra: list[str] | None) -> list[Line]:
    """net_key semantics: a hit line counts only if it has a key (e.g. a variable interpolated
    into SQL, a URL pattern in a permitAll() list, an expression passed to an escaping function)
    that the other side's matching lines don't have. With key_on_other_side, that key must still
    appear (literally) somewhere on the other side of the same file: "escapeHtml(note.body)" was
    removed but "note.body" is still output."""
    pool = [k for ln in other if rule.line_matches(ln.text) for k in _keys(rule, ln.text)]
    for t in extra or []:
        pool += _keys(rule, t)
    other_text = "\n".join(_norm(ln.text) for ln in other)
    out = []
    for ln in hits:
        new = False
        for k in _keys(rule, ln.text):
            if k in pool:
                pool.remove(k)
            elif not rule.key_on_other_side or k in other_text:
                new = True
        if new:
            out.append(ln)
    return out


def _downgrades(hits: list[Line], other: list[Line], rule: ContentRule) -> list[Line]:
    """downgrade semantics (dependency manifests): a hit line counts if the same `key` (package)
    is on the other side with a higher `ver`: added 4.17.1 where 4.22.1 was removed."""
    before = {}
    for ln in other:
        m = rule.pattern.search(ln.text)
        if m and m.group("ver"):
            before[m.group("key").lower()] = _version_tuple(m.group("ver"))
    out = []
    for ln in hits:
        m = rule.pattern.search(ln.text)
        old = before.get(m.group("key").lower()) if m else None
        new = _version_tuple(m.group("ver") or "") if m else ()
        if old and new and new < old:
            out.append(ln)
    return out


def _other_side_by_file(files: list[FileDiff], rule: ContentRule) -> list[tuple[FileDiff, list[str]]]:
    """For net_scope = "change": per file, the matching lines on the rule's other side."""
    out = []
    for g in files:
        if g.binary or not any(rule.applies_to(p) for p in g.paths):
            continue
        other = g.removed() if rule.on == "added" else g.added()
        out.append((g, [_norm(ln.text) for ln in other if rule.line_matches(ln.text)]))
    return out


def _other_side_elsewhere(files: list[FileDiff], f: FileDiff, rule: ContentRule,
                          by_file: list[tuple[FileDiff, list[str]]] | None = None) -> list[str]:
    """For net_scope = "change": matching lines on the other side in the change's OTHER files
    (a scan step moved to another workflow, a check moved to another module)."""
    if by_file is None:
        by_file = _other_side_by_file(files, rule)
    return [ln for g, lines in by_file if g is not f for ln in lines]


def scan_content_rules(files: list[FileDiff], rules: Rules, repo: FileSource = None) -> list[dict]:
    out = []
    # computed once per rule, not once per (file, rule): a 100-file change took 80 s (live suite, 19 Nov)
    by_rule: dict[int, list] = {}
    for f in files:
        for n, rule in enumerate(rules.content_rules):
            extra = None
            if rule.net and rule.net_scope == "change":
                if n not in by_rule:
                    by_rule[n] = _other_side_by_file(files, rule)
                extra = _other_side_elsewhere(files, f, rule, by_rule[n])
            out.extend(scan_content_rule(f, rule, repo, extra))
    return out


def scan(files: list[FileDiff], rules: Rules, repo: str | Path | FileSource = None) -> list[dict]:
    """All path + content signals. `repo`: a checkout path (files read from disk) or a
    callable(path) -> text | None used by file_contains / unless_file_contains."""
    if isinstance(repo, str):
        repo = Path(repo) if repo else None
    return scan_path_rules(files, rules) + scan_content_rules(files, rules, repo)


def deterministic_floor(signals: list[dict]) -> str:
    level = 0
    for s in signals:
        level = max(level, RISKS.index(s["min_risk"]))
    return RISKS[level]


# --------------------------------------------------------------------------- CLI


def _git_diff(repo: str, base: str, head: str) -> str:
    cmd = ["git", "-C", repo, "-c", "core.quotepath=off", "diff", "--no-color", "--no-ext-diff", "--no-textconv", "-M",
           f"{base}...{head}"]
    return subprocess.run(cmd, check=True, capture_output=True, text=True, encoding="utf-8",
                          errors="replace").stdout


def git_show_reader(repo: str, ref: str):
    """A file reader for scan(): the file's text at `ref` (None if missing)."""

    def read(path: str) -> str | None:
        r = subprocess.run(["git", "-C", repo, "show", f"{ref}:{path}"], capture_output=True)
        return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None

    return read


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("diff", nargs="?", help="unified diff file, or - for stdin")
    ap.add_argument("--repo", help="repo checkout (used for --base/--head and file_contains)")
    ap.add_argument("--base")
    ap.add_argument("--head")
    ap.add_argument("--rules", default=str(RULES_DIR), help="rules directory")
    ap.add_argument("--text", action="store_true", help="human-readable output")
    ap.add_argument("--no-path", action="store_true", help="skip path rules")
    args = ap.parse_args(argv)

    if args.diff == "-":
        text = sys.stdin.read()
    elif args.diff:
        text = Path(args.diff).read_text(encoding="utf-8", errors="replace")
    elif args.repo and args.base and args.head:
        text = _git_diff(args.repo, args.base, args.head)
    else:
        ap.error("give a diff file, '-', or --repo with --base and --head")

    rules = load_rules(args.rules)
    files = parse_diff(text)
    if args.no_path:
        rules.path_rules = []
    source = git_show_reader(args.repo, args.head) if (args.repo and args.head) else args.repo
    signals = scan(files, rules, source)
    floor = deterministic_floor(signals)

    if args.text:
        for s in signals:
            loc = f"{s['file']}:{s['line']}" if s["line"] else s["file"]
            print(f"{s['min_risk']:<8} {s['category']:<18} {s['id']:<40} {loc}  {s['message']}")
        print(f"deterministic floor: {floor} ({len(signals)} signals, {len(files)} files)")
    else:
        json.dump({"deterministic_floor": floor, "signals": signals}, sys.stdout, indent=2)
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
