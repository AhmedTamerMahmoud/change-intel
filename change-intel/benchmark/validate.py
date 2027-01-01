"""Validate the labelled benchmark cases.

    uv run python benchmark/validate.py [--cases-dir DIR] [--quiet]

Checks every case: case.toml parses and has the SPEC fields, enums are valid, labels are consistent
with the case kind, the patch parses as a unified diff and stays under the size limit, ids are
unique and match their folder, and the dev/holdout split is about 30% per kind.
Exit code 0 = valid (warnings allowed), 1 = errors.
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from benchlib import (  # noqa: E402
    CASES_DIR, CATEGORIES, DIRECTIONS, HOLDOUT_RANGE, ID_RE, KINDS, MAX_CHANGED_LINES, RISK_LEVELS, SPLITS,
    PENTEST_LEVELS, PENTEST_RULES, PENTEST_SPLITS, PRACTICE, SEALED, CaseError, PatchError, case_dirs, changed_lines, known_test_ids, load_case, load_catalogue, parse_patch,
    risk_rank,
)

REQUIRED_TOP = ("id", "kind", "split", "project", "source_url")
REQUIRED_LABELS = ("security_relevant", "categories", "risk_level", "required_tests", "notes")


def validate_case(case_dir: Path, known_tests: set[str] | None = None) -> tuple[list[str], list[str], dict]:
    """Returns (errors, warnings, info) for one case folder."""
    errors: list[str] = []
    warnings: list[str] = []
    info: dict = {}
    name = case_dir.name
    known_tests = known_tests if known_tests is not None else known_test_ids()
    try:
        case = load_case(case_dir)
    except CaseError as exc:
        return [f"{name}: {exc}"], [], info
    info.update(id=case.id, kind=case.kind, split=case.split, added_by=case.extra.get("added_by"))
    e = errors.append

    for key, val in (("id", case.id), ("kind", case.kind), ("split", case.split), ("project", case.project),
                     ("source_url", case.source_url), ("notes", case.notes)):
        if not isinstance(val, str) or not val.strip():
            e(f"{name}: {key} must be a non-empty string")
    if isinstance(case.id, str):
        if case.id != name:
            e(f"{name}: id {case.id!r} does not match the folder name")
        if not ID_RE.match(case.id):
            e(f"{name}: id must be lowercase letters, digits, '-' or '.', 3-96 chars")
    if case.kind not in KINDS:
        e(f"{name}: kind {case.kind!r} not in {KINDS}")
    if case.split not in SPLITS:
        e(f"{name}: split {case.split!r} not in {SPLITS}")
    if isinstance(case.source_url, str) and not (case.source_url.startswith("https://")
                                                 or case.source_url.startswith("synthetic:")):
        e(f"{name}: source_url must be an https:// URL or start with 'synthetic:'")
    if case.direction is not None and case.direction not in DIRECTIONS:
        e(f"{name}: direction {case.direction!r} not in {DIRECTIONS}")
    if case.kind == "cve_fix" and case.direction is None:
        e(f"{name}: cve_fix cases need direction = 'fix' or 'introduce'")

    # labels
    if not isinstance(case.security_relevant, bool):
        e(f"{name}: labels.security_relevant must be true/false")
    if case.risk_level not in RISK_LEVELS:
        e(f"{name}: labels.risk_level {case.risk_level!r} not in {RISK_LEVELS}")
    bad = [c for c in case.categories if c not in CATEGORIES]
    if bad:
        e(f"{name}: unknown categories {bad}")
    if len(set(case.categories)) != len(case.categories):
        e(f"{name}: duplicate categories")
    if not all(isinstance(t, str) for t in case.required_tests):
        e(f"{name}: required_tests must be strings")
    else:
        unknown = sorted(set(case.required_tests) - known_tests)
        if unknown:
            e(f"{name}: required_tests not in the test catalogue: {unknown}")
        if len(set(case.required_tests)) != len(case.required_tests):
            e(f"{name}: duplicate required_tests")

    # not_needed_tests (plan step 5.2): required on every case (holdout labelled 21 Nov, from patches only)
    nn = case.not_needed_tests
    if nn is None:
        e(f"{name}: cases need labels.not_needed_tests (benchmark/not_needed.py proposes them)")
    elif not isinstance(nn, list) or not all(isinstance(t, str) for t in nn):
        e(f"{name}: not_needed_tests must be a list of strings")
    else:
        unknown = sorted(set(nn) - known_tests)
        if unknown:
            e(f"{name}: not_needed_tests not in the test catalogue: {unknown}")
        both = sorted(set(nn) & set(case.required_tests))
        if both:
            e(f"{name}: a test cannot be both required and not needed: {both}")
        base = sorted(set(nn) & set(load_catalogue().baseline))
        if base:
            e(f"{name}: baseline tests always run, they cannot be not needed: {base}")
        if len(set(nn)) != len(nn):
            e(f"{name}: duplicate not_needed_tests")

    # consistency with kind
    if case.risk_level in RISK_LEVELS and isinstance(case.security_relevant, bool):
        r = risk_rank(case.risk_level)
        if case.kind in ("cve_fix", "planted"):
            if not case.security_relevant:
                e(f"{name}: {case.kind} cases must be security_relevant = true")
            if r < risk_rank("medium"):
                e(f"{name}: {case.kind} cases must have risk_level >= medium")
        if case.kind in ("benign", "decoy"):
            if case.security_relevant:
                e(f"{name}: {case.kind} cases must be security_relevant = false")
            if r > risk_rank("low"):
                e(f"{name}: {case.kind} cases must have risk_level none or low")
        if case.security_relevant and not case.categories:
            e(f"{name}: security_relevant cases need at least one category")
        if case.kind == "benign" and case.categories:
            warnings.append(f"{name}: benign case lists categories {case.categories}")

    # patch
    patch_files: set[str] | None = None
    if not case.patch_path.is_file():
        e(f"{name}: change.patch is missing")
    else:
        try:
            text = case.patch_text()
        except UnicodeDecodeError:
            e(f"{name}: change.patch is not UTF-8")
        else:
            try:
                files = parse_patch(text)
            except PatchError as exc:
                e(f"{name}: change.patch does not parse: {exc}")
            else:
                n = changed_lines(files)
                patch_files = {p for f in files for p in (f.old_path, f.new_path) if p}
                info.update(files=len(files), changed_lines=n)
                if n == 0:
                    e(f"{name}: change.patch changes no lines")
                if n > MAX_CHANGED_LINES:
                    e(f"{name}: change.patch changes {n} lines (limit {MAX_CHANGED_LINES})")
    errors += pentest_errors(case, patch_files)
    return errors, warnings, info


def pentest_errors(case, patch_files: set[str] | None) -> list[str]:
    """Plan steps 17.1, 17.5 and 23.2: every case of `PENTEST_SPLITS` says whether it needs a manual penetration test, by
    which rule and in which files (benchmark/README.md). Other splits may carry the label; patch_files None = the patch did not parse."""
    p, name = case.pentest, case.id
    if p is None:
        return ([f"{name}: {case.split} cases need a [labels.pentest] table (plan step 17.1)"]
                if case.split in PENTEST_SPLITS else [])
    if not isinstance(p, dict):
        return [f"{name}: labels.pentest must be a table"]
    errors = []
    unknown = sorted(set(p) - {"level", "rule", "files", "note"})
    if unknown:
        errors.append(f"{name}: pentest: unknown keys {unknown}")
    level, files = p.get("level"), p.get("files", [])
    if level not in PENTEST_LEVELS:
        return errors + [f"{name}: pentest.level {level!r} not in {PENTEST_LEVELS}"]
    if "note" in p and (not isinstance(p["note"], str) or not p["note"].strip()):
        errors.append(f"{name}: pentest.note must be a non-empty string")
    if not isinstance(files, list) or not all(isinstance(f, str) for f in files):
        return errors + [f"{name}: pentest.files must be a list of strings"]
    if level == "none":
        if files or "rule" in p:
            errors.append(f"{name}: pentest level none has no rule and no files")
        return errors
    if p.get("rule") not in PENTEST_RULES[level]:
        errors.append(f"{name}: pentest.rule {p.get('rule')!r} is not a rule of level {level}: {PENTEST_RULES[level]}")
    if not files:
        errors.append(f"{name}: pentest level {level} needs at least one file")
    if len(set(files)) != len(files):
        errors.append(f"{name}: duplicate pentest.files")
    missing = sorted(set(files) - patch_files) if patch_files is not None else []
    if missing:
        errors.append(f"{name}: pentest.files not in the patch: {missing}")
    return errors


def check_split(infos: list[dict], low: float = HOLDOUT_RANGE[0], high: float = HOLDOUT_RANGE[1]) -> list[str]:
    """Holdout share overall and per kind must be within [low, high]."""
    errors = []
    # plan step 7.1's cases (live suite commits, `added_by = "7.1"`) are split by project into dev / holdout2 on their own
    # plan step 12.1's sealed holdout3 is all new projects, held out as a whole
    # plan step 17.5's sealed holdout5 is all new projects, held out as a whole; so are step 23.2's holdout6
    # and steps 27.1, 29.1 and 30.3's holdout7, holdout8 and holdout9; their dev_open and dev_open2 are practice only
    # plan step 13.2's cases are split by project into dev / sealed holdout4 on their own
    infos = [i for i in infos if i.get("split") not in (*SEALED, *PRACTICE)
             and i.get("added_by") not in ("7.1", "13.2")]
    total = len(infos)
    if not total:
        return ["no cases found"]
    hold = sum(1 for i in infos if i.get("split") == "holdout")
    if not low <= hold / total <= high:
        errors.append(f"holdout share {hold}/{total} = {hold / total:.0%} outside {low:.0%}-{high:.0%}")
    for kind in KINDS:
        items = [i for i in infos if i.get("kind") == kind]
        if len(items) < 5:
            continue
        h = sum(1 for i in items if i.get("split") == "holdout")
        if not low <= h / len(items) <= high:
            errors.append(f"{kind}: holdout share {h}/{len(items)} = {h / len(items):.0%} outside {low:.0%}-{high:.0%}")
    return errors


def validate_all(root: Path = CASES_DIR) -> tuple[list[str], list[str], list[dict]]:
    errors: list[str] = []
    warnings: list[str] = []
    infos: list[dict] = []
    known = known_test_ids()
    for d in case_dirs(root):
        e, w, info = validate_case(d, known)
        errors += e
        warnings += w
        if info:
            infos.append(info)
    dirs = {p.name for p in Path(root).iterdir() if p.is_dir()}
    missing_toml = sorted(n for n in dirs if not (Path(root) / n / "case.toml").exists())
    errors += [f"{n}: folder has no case.toml" for n in missing_toml]
    dup = [i for i, n in Counter(i.get("id") for i in infos).items() if n > 1]
    errors += [f"duplicate id {i!r}" for i in dup]
    errors += check_split(infos)
    return errors, warnings, infos


def summary(infos: list[dict]) -> str:
    kinds = Counter(i["kind"] for i in infos)
    rows = [f"{len(infos)} cases"]
    for k in KINDS:
        n = kinds.get(k, 0)
        h = sum(1 for i in infos if i["kind"] == k and i["split"] == "holdout")
        rows.append(f"  {k:<8} {n:>4}  (holdout {h})")
    lines = [i.get("changed_lines", 0) for i in infos]
    if lines:
        rows.append(f"  changed lines per patch: max {max(lines)}, median {sorted(lines)[len(lines) // 2]}")
    return "\n".join(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cases-dir", type=Path, default=CASES_DIR)
    ap.add_argument("--quiet", action="store_true", help="only print errors")
    args = ap.parse_args(argv)
    errors, warnings, infos = validate_all(args.cases_dir)
    for w in warnings:
        if not args.quiet:
            print("warning:", w)
    for e in errors:
        print("error:", e)
    if not args.quiet:
        print(summary(infos))
    print("OK" if not errors else f"{len(errors)} error(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
