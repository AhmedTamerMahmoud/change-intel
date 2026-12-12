"""Deterministic signals: the rules in rules/ (workstream D) applied to a change.

- Path and content rules: `rules/check.py` (stdlib-only reference implementation) is loaded as a library,
  so the engine and `python rules/check.py` always agree.
- Semgrep rules (`rules/semgrep/`): run on the changed files only, when `semgrep` is installed and the
  head version of the files is available. Only findings on added lines become signals (a change should
  not inherit a risk floor from code it did not touch).

The deterministic floor = the highest min_risk over all signals ("none" if there are none).
"""

from __future__ import annotations

import ast
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from types import ModuleType

from .change import Change
from .config import CATEGORIES, RISKS, max_risk

_CACHE: dict[str, tuple[ModuleType, object]] = {}


class RulesUnavailable(RuntimeError):
    pass


def _load(rules_dir: Path) -> tuple[ModuleType, object]:
    key = str(rules_dir.resolve())
    if key not in _CACHE:
        check_py = rules_dir / "check.py"
        if not check_py.is_file():
            raise RulesUnavailable(f"rules not found: {check_py}")
        spec = importlib.util.spec_from_file_location("change_intel_rules_check", check_py)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod  # dataclasses need the module registered
        spec.loader.exec_module(mod)
        _CACHE[key] = (mod, mod.load_rules(rules_dir))
    return _CACHE[key]


def _valid(sig: dict) -> bool:
    return sig.get("category") in CATEGORIES and sig.get("min_risk") in RISKS


def rule_signals(change: Change, rules_dir: Path) -> list[dict]:
    mod, rules = _load(rules_dir)
    files = mod.parse_diff(change.diff)
    source = change.read_head if change.repo is not None else None
    return [s for s in mod.scan(files, rules, source) if _valid(s)]


def semgrep_skip(change: Change, rules_dir: Path) -> str | None:
    """Why the Semgrep rules cannot run for this change, or None when they can."""
    if not (rules_dir / "semgrep").is_dir():
        return "semgrep rules not found"
    if not shutil.which("semgrep"):
        return "semgrep not installed"
    if change.repo is None and change.context_dir is None and not any(f.status == "added" for f in change.files):
        return "semgrep skipped (no repository checkout)"
    return None


def ast_rules_state(change: Change, rules_dir: Path, use_semgrep: bool, notes: list[str]) -> str:
    """Whether the Semgrep (AST) rules ran, for the assessment's `ast_rules`: ran / off / not installed /
    no repository checkout / rules not found / failed. `notes` are collect()'s notes (a failure is one of them)."""
    if not use_semgrep:
        return "off"
    if any(n.startswith("semgrep failed") for n in notes):
        return "failed"
    skip = semgrep_skip(change, rules_dir)
    if skip is None:
        return "ran"
    return "no repository checkout" if skip.startswith("semgrep skipped") else skip.removeprefix("semgrep ")


def semgrep_signals(change: Change, rules_dir: Path, timeout: int = 300,
                    parsed: set[str] | None = None) -> tuple[list[dict], str | None]:
    """(signals, note). note explains a skip or an error; None when Semgrep ran. When `parsed` is given, it receives
    the changed files Semgrep scanned with no error of any kind (plan step 16.2: only those can leave a text hit
    unconfirmed)."""
    skip = semgrep_skip(change, rules_dir)
    if skip:
        return [], skip
    cfg, exe = rules_dir / "semgrep", shutil.which("semgrep")
    excluded = _default_excludes(rules_dir)
    targets = [f for f in change.files if f.new_path and f.added_lines and not f.binary and not excluded(f.new_path)]
    if not targets:
        return [], None
    out: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="change-intel-sg-") as tmp:
        root = Path(tmp)
        written, unparsable = [], set()
        for f in targets:
            text = change.ast_source(f)
            if text is None:
                continue
            if f.new_path.endswith(".py") and not _parses_as_python(text):
                unparsable.add(f.new_path)       # Semgrep recovers from syntax errors silently: check it ourselves
            dest = (root / f.new_path).resolve()
            if not dest.is_relative_to(root.resolve()):
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(text, encoding="utf-8")
            written.append(f.new_path)
        if not written:
            return [], None
        # `./` in front: a changed file named `--exclude=*` must stay a path, not become a Semgrep option
        cmd = [exe, "scan", "--config", str(cfg), "--json", "--metrics=off", "--quiet", "--disable-version-check",
               *(f"./{w}" for w in written)]
        try:
            r = subprocess.run(cmd, cwd=root, capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return [], f"semgrep failed: {exc}"
        try:
            data = json.loads(r.stdout or "{}")
        except json.JSONDecodeError:
            return [], f"semgrep failed: exit {r.returncode}: {r.stderr[-300:]}"
    by_path = {f.new_path: f for f in targets}
    if parsed is not None:
        bad = {_rel(e.get("path")) for e in data.get("errors") or [] if isinstance(e, dict)}
        if any(isinstance(e, dict) and not e.get("path") for e in data.get("errors") or []):
            bad = set(by_path)                      # an error without a file: trust no file's parse
        scanned = {_rel(x) for x in ((data.get("paths") or {}).get("scanned") or [])}
        parsed.update(p for p in scanned if p in by_path and p not in bad and p not in unparsable)
    for res in data.get("results", []):
        path = _rel(res.get("path"))
        f = by_path.get(path)
        start = int(res.get("start", {}).get("line") or 0)
        end = int(res.get("end", {}).get("line") or start)
        if f is None or not any(n in f.added_lines for n in range(start, end + 1)):
            continue
        meta = res.get("extra", {}).get("metadata", {}) or {}
        sig = {"source": "semgrep", "id": str(res.get("check_id", "")).split(".")[-1], "file": path, "line": start,
               "message": str(res.get("extra", {}).get("message", "")).strip()[:300],
               "category": meta.get("category"), "min_risk": meta.get("min_risk")}
        if _valid(sig):
            out.append(sig)
    return out, None


def _default_excludes(rules_dir: Path):
    """The text rules' default excludes (tests, docs, vendored and generated code: content.toml [defaults]) for the
    AST rules too. Semgrep skips test folders only when it scans a directory; it is given files here."""
    try:
        mod, _rules = _load(rules_dir)
        globs = tomllib.loads((rules_dir / "content.toml").read_text(encoding="utf-8")).get("defaults", {}).get(
            "exclude", [])
    except (RulesUnavailable, OSError, tomllib.TOMLDecodeError):
        return lambda path: False
    return lambda path: mod.path_matches(path, globs)


def _parses_as_python(text: str) -> bool:
    try:
        ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    return True


def _rel(path: object) -> str:
    p = str(path or "").replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def load_twins(rules_dir: Path) -> dict[str, list[str]]:
    """Plan step 16.2: text (content) rule id -> the AST (Semgrep) rules that confirm it (`rules/ast_twins.toml`)."""
    f = rules_dir / "ast_twins.toml"
    if not f.is_file():
        return {}
    data = tomllib.loads(f.read_text(encoding="utf-8"))
    return {str(k): [str(x) for x in v] for k, v in (data.get("twins") or {}).items() if isinstance(v, list)}


def pair_with_ast(signals: list[dict], ast: list[dict], parsed: set[str], twins: dict[str, list[str]]) -> None:
    """Plan step 16.2, in place. A content signal whose rule has AST twins:
    - a twin fired in the same file: confirmed (`ast_confirmed` names it); counts as before;
    - no twin fired and Semgrep parsed that file cleanly: `ast_unconfirmed` (also a hint): it keeps its tests and
      its area as unconfirmed, but no longer sets the floor;
    - Semgrep did not run or could not parse the file: unchanged, the text hit counts in full."""
    fired: dict[str, set[str]] = {}
    for a in ast:
        fired.setdefault(a.get("file", ""), set()).add(a.get("id", ""))
    for s in signals:
        tw = twins.get(s.get("id", "")) if s.get("source") == "content" else None
        if not tw:
            continue
        hit = sorted(set(tw) & fired.get(s.get("file", ""), set()))
        if hit:
            s["ast_confirmed"] = hit[0]
        elif s.get("file") in parsed:
            s["ast_unconfirmed"] = True
            s["hint"] = True


def collect(change: Change, rules_dir: Path, use_semgrep: bool = True,
            ast_pairing: bool = False) -> tuple[list[dict], list[str]]:
    """All signals for a change, plus notes about anything that could not run."""
    notes: list[str] = []
    try:
        signals = rule_signals(change, rules_dir)
    except RulesUnavailable as exc:
        signals = []
        notes.append(str(exc))
    if use_semgrep:
        parsed: set[str] = set()
        sg, note = semgrep_signals(change, rules_dir, parsed=parsed)
        if note is None and ast_pairing:              # plan step 16.2: off by default (agreed 9 Dec)
            pair_with_ast(signals, sg, parsed, load_twins(rules_dir))
        signals += sg
        if note and not note.startswith(("semgrep not installed", "semgrep skipped")):
            notes.append(note)
    return signals, notes


def floor(signals: list[dict]) -> str:
    """The deterministic floor: the highest min_risk of the signals, except text hits the AST rules looked at and
    did not confirm (plan step 16.2, `ast_unconfirmed`)."""
    risks = [s["min_risk"] for s in signals if not s.get("ast_unconfirmed")]
    return max_risk(*risks) if risks else "none"
