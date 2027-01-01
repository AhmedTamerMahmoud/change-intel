"""Shared code for the benchmark: case loading, a small unified-diff parser, the test catalogue.

Standard library only (Python 3.11+), so the validator and scorer run with or without the engine
package installed.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
CASES_DIR = BENCH_DIR / "cases"
RESULTS_DIR = BENCH_DIR / "results"
PROJECT_DIR = BENCH_DIR.parent  # change-intel/

# Fixed enums from SPEC.md.
CATEGORIES = (
    "authentication", "authorization", "data_access", "input_handling", "crypto_secrets", "dependencies",
    "infrastructure_iac", "containers", "ci_cd_pipeline", "security_config", "logging_errors",
)
RISK_LEVELS = ("none", "low", "medium", "high", "critical")
KINDS = ("cve_fix", "planted", "benign", "decoy")
SPLITS = ("dev", "holdout", "holdout2", "holdout3", "holdout4",
          "holdout5", "holdout6",   # holdout2-7: sealed fresh sets of plan steps 7, 12, 13, 17, 23, 27
          "holdout7", "holdout8", "holdout9", "dev_open", "dev_open2")
SEALED = ("holdout2", "holdout3", "holdout4", "holdout5", "holdout6", "holdout7", "holdout8", "holdout9")   # scored once each (--open-sealed); never in "all"
PRACTICE = ("dev_open", "dev_open2")   # practice cases, real commits that opened a hole (27.1, 29.1); never in "all"
PENTEST_SPLITS = ("dev", *PRACTICE, "holdout5", "holdout6", "holdout7", "holdout8", "holdout9")   # every case carries the pentest label
DIRECTIONS = ("fix", "introduce")
PENTEST_LEVELS = ("none", "consider", "required")   # manual penetration test (plan step 17.1)
PENTEST_RULES = {"required": ("R1", "R2", "R3", "R4", "R5", "R6"), "consider": ("C1", "C2", "C3", "C4", "C5")}

MAX_CHANGED_LINES = 400
HOLDOUT_RANGE = (0.20, 0.40)  # allowed holdout share, overall and per kind
ID_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{2,95}$")

# Seed catalogue (SPEC.md example + workstream A's built-in defaults). Used only when neither
# change-intel/policy/tests.toml nor the engine package can be found.
SEED_BASELINE = ("sast_semgrep", "sca_trivy", "secrets_gitleaks")
SEED_TESTS: dict[str, tuple[tuple[str, ...], str]] = {
    "sast_semgrep": ((), "none"),
    "sca_trivy": ((), "none"),
    "secrets_gitleaks": ((), "none"),
    "authz_two_user_tests": (("authorization", "authentication"), "medium"),
    "sast_semgrep_deep": (("input_handling", "data_access", "crypto_secrets"), "medium"),
    "iac_checkov": (("infrastructure_iac",), "low"),
    "container_trivy_hadolint": (("containers",), "low"),
    "ci_actionlint_zizmor": (("ci_cd_pipeline",), "low"),
    "dast_zap_baseline": (("security_config", "input_handling"), "medium"),
}


def risk_rank(level: str) -> int:
    return RISK_LEVELS.index(level)


# --------------------------------------------------------------------------- cases

@dataclass
class Case:
    id: str
    kind: str
    split: str
    project: str
    source_url: str
    security_relevant: bool
    categories: list[str]
    risk_level: str
    required_tests: list[str]
    notes: str
    dir: Path
    title: str = ""
    direction: str | None = None
    extra: dict = field(default_factory=dict)
    not_needed_tests: list[str] | None = None   # tests the change clearly gives nothing to check (plan step 5.2)
    pentest: dict | None = None   # {level, rule, files, note}: needs a manual penetration test? (plan step 17.1)

    @property
    def patch_path(self) -> Path:
        return self.dir / "change.patch"

    def patch_text(self) -> str:
        return self.patch_path.read_text(encoding="utf-8")


class CaseError(ValueError):
    pass


def load_case(case_dir: Path) -> Case:
    path = Path(case_dir) / "case.toml"
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise CaseError(f"{path}: {exc}") from exc
    labels = data.get("labels")
    if not isinstance(labels, dict):
        raise CaseError(f"{path}: missing [labels] table")
    try:
        return Case(
            id=data["id"], kind=data["kind"], split=data["split"], project=data["project"],
            source_url=data["source_url"], security_relevant=labels["security_relevant"],
            categories=list(labels["categories"]), risk_level=labels["risk_level"],
            required_tests=list(labels["required_tests"]), notes=labels["notes"], dir=Path(case_dir),
            title=data.get("title", ""), direction=data.get("direction"),
            not_needed_tests=(list(labels["not_needed_tests"]) if isinstance(labels.get("not_needed_tests"), list)
                              else labels.get("not_needed_tests")),
            pentest=labels.get("pentest"),
            extra={k: v for k, v in data.items() if k not in {
                "id", "kind", "split", "project", "source_url", "title", "direction", "labels"}},
        )
    except KeyError as exc:
        raise CaseError(f"{path}: missing key {exc}") from exc


def case_dirs(root: Path = CASES_DIR) -> list[Path]:
    return sorted(p for p in Path(root).iterdir() if p.is_dir() and (p / "case.toml").exists())


def load_cases(root: Path = CASES_DIR, split: str | None = None, ids: list[str] | None = None) -> list[Case]:
    """Load cases, optionally filtered by split ('dev' / 'holdout' / 'holdout2'; None or 'all' = every split) and ids.

    An id filter entry matches a case id exactly, or as a glob (``planted-*``)."""
    cases = [load_case(d) for d in case_dirs(root)]
    if split and split != "all":
        cases = [c for c in cases if c.split == split]
    if ids:
        import fnmatch
        cases = [c for c in cases if any(c.id == i or fnmatch.fnmatchcase(c.id, i) for i in ids)]
    return cases


# --------------------------------------------------------------------------- unified diff parser

class PatchError(ValueError):
    pass


@dataclass
class PatchFile:
    old_path: str | None
    new_path: str | None
    added: int = 0
    removed: int = 0
    hunks: int = 0
    binary: bool = False

    @property
    def path(self) -> str:
        return self.new_path or self.old_path or ""


_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _strip(p: str) -> str | None:
    p = p.split("\t", 1)[0].strip()
    if p == "/dev/null":
        return None
    if p.startswith('"') and p.endswith('"'):
        p = p[1:-1]
    return p[2:] if p[:2] in ("a/", "b/") else p


def parse_patch(text: str) -> list[PatchFile]:
    """Parse a (git-style or plain) unified diff. Hunk line counts are checked exactly, so a
    truncated or hand-edited hunk is an error. Mail headers before the first diff are ignored."""
    files: list[PatchFile] = []
    cur: PatchFile | None = None
    lines = text.splitlines()
    i, n = 0, len(lines)
    while i < n:
        line = lines[i]
        if line.startswith("diff --git "):
            m = re.match(r'^diff --git ("?a/.+?"?) ("?b/.+"?)$', line)
            cur = PatchFile(_strip(m.group(1)) if m else None, _strip(m.group(2)) if m else None)
            files.append(cur)
            i += 1
            continue
        if line.startswith("--- ") and i + 1 < n and lines[i + 1].startswith("+++ "):
            old, new = _strip(line[4:]), _strip(lines[i + 1][4:])
            if cur is None or cur.hunks:
                cur = PatchFile(old, new)
                files.append(cur)
            else:
                cur.old_path, cur.new_path = old, new
            i += 2
            continue
        if line.startswith("Binary files ") or line.startswith("GIT binary patch"):
            if cur is None:
                raise PatchError(f"line {i + 1}: binary marker outside a file diff")
            cur.binary = True
            i += 1
            continue
        m = _HUNK_RE.match(line)
        if m:
            if cur is None:
                raise PatchError(f"line {i + 1}: hunk outside a file diff")
            old_len = int(m.group(2)) if m.group(2) is not None else 1
            new_len = int(m.group(4)) if m.group(4) is not None else 1
            cur.hunks += 1
            i += 1
            while old_len > 0 or new_len > 0:
                if i >= n:
                    raise PatchError(f"hunk {cur.hunks} of {cur.path}: truncated (missing lines)")
                body = lines[i]
                tag = body[:1]
                if tag == " " or body == "":
                    old_len -= 1
                    new_len -= 1
                elif tag == "-":
                    old_len -= 1
                    cur.removed += 1
                elif tag == "+":
                    new_len -= 1
                    cur.added += 1
                elif tag == "\\":
                    pass  # "\ No newline at end of file"
                else:
                    raise PatchError(f"line {i + 1}: unexpected line inside hunk of {cur.path}: {body[:40]!r}")
                if old_len < 0 or new_len < 0:
                    raise PatchError(f"hunk {cur.hunks} of {cur.path}: line counts do not match the header")
                i += 1
            while i < n and lines[i].startswith("\\"):
                i += 1
            continue
        if cur is not None and cur.hunks and line[:1] in ("+", "-") and line != "-- ":
            # an added/removed line after the hunk's counted lines: header and body disagree
            raise PatchError(f"line {i + 1}: '{line[:1]}' line outside a hunk of {cur.path}")
        i += 1
    if not files:
        raise PatchError("no file diffs found")
    return files


def changed_lines(files: list[PatchFile]) -> int:
    return sum(f.added + f.removed for f in files)


# --------------------------------------------------------------------------- test catalogue

@dataclass
class Catalogue:
    baseline: tuple[str, ...]
    tests: dict[str, tuple[tuple[str, ...], str]]  # id -> (categories, min_risk)
    source: str
    est_minutes: dict[str, float] = field(default_factory=dict)   # id -> runtime: measured median, else estimate
    measured: frozenset = frozenset()                             # ids whose runtime is measured (plan step 5.1)

    def minutes(self, ids) -> float:
        """Runtime of these tests run one after another (unknown ids count as 0)."""
        return round(sum(self.est_minutes.get(i, 0.0) for i in set(ids)), 2)

    def all_minutes(self) -> float:
        """Estimated runtime of every test in the catalogue: the cost of running everything on every change."""
        return self.minutes(self.tests)

    def selected_for(self, categories: list[str], risk: str) -> list[str]:
        """Tests the catalogue rule adds for these categories at this risk (baseline excluded)."""
        return sorted(t for t, (cats, min_risk) in self.tests.items()
                      if t not in self.baseline and set(cats) & set(categories)
                      and risk_rank(min_risk if min_risk in RISK_LEVELS else "none") <= risk_rank(risk))


def _parse_catalogue(text: str, source: str, measured: dict[str, float] | None = None) -> Catalogue:
    """`measured`: {id: measured median minutes} (policy/measured_minutes.toml); it replaces the estimate."""
    data = tomllib.loads(text)
    measured = measured or {}
    tests = {}
    minutes = {}
    for tid, spec in (data.get("tests") or {}).items():
        tests[tid] = (tuple(spec.get("categories", [])), spec.get("min_risk", "none"))
        minutes[tid] = measured[tid] if tid in measured else max(0.0, float(spec.get("est_minutes", 0.0) or 0.0))
    baseline = tuple(data.get("baseline", ()))
    for b in baseline:
        tests.setdefault(b, ((), "none"))
    return Catalogue(baseline, tests, source, minutes, frozenset(t for t in measured if t in tests))


def load_catalogue() -> Catalogue:
    """policy/tests.toml (workstream C) > engine package defaults (workstream A) > seed copy here."""
    policy = PROJECT_DIR / "policy" / "tests.toml"
    if policy.is_file():
        try:
            from change_intel.policy import MEASURED_FILE, load_measured
            measured = load_measured(policy.parent / MEASURED_FILE)
        except ImportError:
            measured = {}
        try:
            return _parse_catalogue(policy.read_text(encoding="utf-8"), str(policy), measured)
        except tomllib.TOMLDecodeError:
            pass
    try:
        ref = resources.files("change_intel").joinpath("defaults/tests.toml")
        if ref.is_file():
            return _parse_catalogue(ref.read_text(encoding="utf-8"), "change_intel/defaults/tests.toml")
    except (ModuleNotFoundError, TypeError, tomllib.TOMLDecodeError):
        pass
    return Catalogue(SEED_BASELINE, dict(SEED_TESTS), "benchmark seed (SPEC.md)")


def known_test_ids() -> set[str]:
    """Every test id a label may use: the seed list plus whatever the live catalogue defines."""
    return set(SEED_TESTS) | set(load_catalogue().tests)
