"""Deterministic signals: the rules in rules/ (workstream D) applied to a change.

- Path and content rules: `rules/check.py` (stdlib-only reference implementation) is loaded as a library,
  so the engine and `python rules/check.py` always agree.
- Semgrep rules (`rules/semgrep/`): run on the changed files only, when `semgrep` is installed and the
  head version of the files is available. Only findings on added lines become signals (a change should
  not inherit a risk floor from code it did not touch).

The deterministic floor = the highest min_risk over all signals ("none" if there are none).
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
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
    if change.repo is None:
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


def semgrep_signals(change: Change, rules_dir: Path, timeout: int = 300) -> tuple[list[dict], str | None]:
    """(signals, note). note explains a skip or an error; None when Semgrep ran."""
    skip = semgrep_skip(change, rules_dir)
    if skip:
        return [], skip
    cfg, exe = rules_dir / "semgrep", shutil.which("semgrep")
    targets = [f for f in change.files if f.new_path and f.added_lines and not f.binary]
    if not targets:
        return [], None
    out: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="change-intel-sg-") as tmp:
        root = Path(tmp)
        written = []
        for f in targets:
            text = change.read_head(f.new_path)
            if text is None:
                continue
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
    for res in data.get("results", []):
        path = str(res.get("path", "")).replace("\\", "/")
        while path.startswith("./"):
            path = path[2:]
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


def collect(change: Change, rules_dir: Path, use_semgrep: bool = True) -> tuple[list[dict], list[str]]:
    """All signals for a change, plus notes about anything that could not run."""
    notes: list[str] = []
    try:
        signals = rule_signals(change, rules_dir)
    except RulesUnavailable as exc:
        signals = []
        notes.append(str(exc))
    if use_semgrep:
        sg, note = semgrep_signals(change, rules_dir)
        signals += sg
        if note and not note.startswith(("semgrep not installed", "semgrep skipped")):
            notes.append(note)
    return signals, notes


def floor(signals: list[dict]) -> str:
    return max_risk(*(s["min_risk"] for s in signals)) if signals else "none"
