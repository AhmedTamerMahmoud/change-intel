"""Check the manual QA cases (plan step 19, `benchmark/qa_cases/README.md`).

    uv run python benchmark/validate_qa.py            # every case; exit 1 on any error
    uv run python benchmark/validate_qa.py --counts   # also print the label counts per split (never the cases)

It reads labels only to check their form; it prints counts, never which case has which label, so the session that
builds the QA rules can run it without seeing the labels.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from benchlib import parse_patch  # noqa: E402

QA_DIR = Path(__file__).resolve().parent / "qa_cases"
QA_SPLITS = ("qa_dev", "qa_holdout", "qa_holdout2", "qa_holdout3")
SEALED_SPLITS = ("qa_holdout", "qa_holdout2", "qa_holdout3")   # labelled twice; scored once (19.6 / 20.5 / 25.4)
QA_LEVELS = ("none", "consider", "required")
QA_RULES = {"required": ("R1", "R2", "R3", "R4", "R5", "R6"), "consider": ("C1", "C2", "C3", "C4", "C5", "C6")}
LABEL_KEYS = {"level", "rules", "files", "journeys", "must_check", "note", "labelled_by"}
TOP_KEYS = {"id", "split", "project", "source_url", "title", "added_by", "labels", "notes"}
ID_RE = re.compile(r"^qa-[a-z0-9][a-z0-9.-]{2,95}$")
MAX_CHANGED_LINES = 400


def label_errors(name: str, lab, patch_files: set[str] | None, key: str = "qa") -> list[str]:
    if not isinstance(lab, dict):
        return [f"{name}: [labels.{key}] must be a table"]
    errors = []
    unknown = sorted(set(lab) - LABEL_KEYS)
    if unknown:
        errors.append(f"{name}: {key}: unknown keys {unknown}")
    level = lab.get("level")
    if level not in QA_LEVELS:
        return errors + [f"{name}: {key}.level {level!r} not in {QA_LEVELS}"]
    rules, files = lab.get("rules", []), lab.get("files", [])
    for k in ("rules", "files", "journeys", "must_check"):
        v = lab.get(k, [])
        if not isinstance(v, list) or not all(isinstance(x, str) and x.strip() for x in v):
            errors.append(f"{name}: {key}.{k} must be a list of non-empty strings")
            return errors
    for k in ("note", "labelled_by"):
        if k in lab and (not isinstance(lab[k], str) or not lab[k].strip()):
            errors.append(f"{name}: {key}.{k} must be a non-empty string")
    if level == "none":
        if rules or files:
            errors.append(f"{name}: {key} level none has no rules and no files")
        return errors
    bad = [r for r in rules if r not in QA_RULES[level] and r not in QA_RULES["consider"] + QA_RULES["required"]]
    if not rules:
        errors.append(f"{name}: {key} level {level} needs at least one rule")
    elif bad:
        errors.append(f"{name}: {key}.rules {bad} are not rules of this guide")
    elif not any(r in QA_RULES[level] for r in rules):
        errors.append(f"{name}: {key} level {level} needs a rule of that level, got {rules}")
    if not files:
        errors.append(f"{name}: {key} level {level} needs at least one file")
    elif patch_files is not None:
        missing = [f for f in files if f not in patch_files]
        if missing:
            errors.append(f"{name}: {key}.files not in the patch: {missing}")
    return errors


def validate_case(d: Path) -> tuple[list[str], dict]:
    name = d.name
    try:
        data = tomllib.loads((d / "case.toml").read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        return [f"{name}: case.toml: {exc}"], {}
    errors = []
    unknown = sorted(set(data) - TOP_KEYS)
    if unknown:
        errors.append(f"{name}: unknown keys {unknown}")
    for k in ("id", "split", "project", "source_url", "title"):
        if not isinstance(data.get(k), str) or not data[k].strip():
            errors.append(f"{name}: missing {k}")
    if data.get("id") != name:
        errors.append(f"{name}: id must equal the folder name")
    if not ID_RE.match(name):
        errors.append(f"{name}: id must look like qa-<project>-<what> (lower case)")
    if data.get("split") not in QA_SPLITS:
        errors.append(f"{name}: split {data.get('split')!r} not in {QA_SPLITS}")
    patch = d / "change.patch"
    patch_files = None
    if not patch.is_file():
        errors.append(f"{name}: no change.patch")
    else:
        try:
            files = parse_patch(patch.read_text(encoding="utf-8"))
            patch_files = {f.path for f in files}
            n = sum(f.added + f.removed for f in files)
            if n == 0:
                errors.append(f"{name}: change.patch changes no lines")
            elif n > MAX_CHANGED_LINES:
                errors.append(f"{name}: change.patch changes {n} lines (limit {MAX_CHANGED_LINES})")
        except Exception as exc:                                  # noqa: BLE001 (any parse failure is a case error)
            errors.append(f"{name}: change.patch does not parse: {exc}")
    labels = data.get("labels") if isinstance(data.get("labels"), dict) else {}
    if "qa" not in labels:
        errors.append(f"{name}: needs a [labels.qa] table")
    else:
        errors += label_errors(name, labels["qa"], patch_files)
    if "qa_second" in labels:
        if data.get("split") not in SEALED_SPLITS:
            errors.append(f"{name}: [labels.qa_second] is for sealed cases ({', '.join(SEALED_SPLITS)})")
        errors += label_errors(name, labels["qa_second"], patch_files, "qa_second")
    unknown_labels = sorted(set(labels) - {"qa", "qa_second"})
    if unknown_labels:
        errors.append(f"{name}: unknown label tables {unknown_labels}")
    info = {"split": data.get("split"), "project": data.get("project"),
            "level": (labels.get("qa") or {}).get("level") if isinstance(labels.get("qa"), dict) else None,
            "second": (labels.get("qa_second") or {}).get("level") if isinstance(labels.get("qa_second"), dict) else None}
    return errors, info


def validate_all(root: Path = QA_DIR) -> tuple[list[str], list[dict]]:
    errors, infos = [], []
    dirs = sorted(p for p in root.iterdir() if p.is_dir() and (p / "case.toml").exists()) if root.is_dir() else []
    for d in dirs:
        e, info = validate_case(d)
        errors += e
        infos.append(info)
    by_project: dict[str, set] = {}
    for i in infos:
        if i.get("project"):
            by_project.setdefault(i["project"], set()).add(i.get("split"))
    for proj, splits in sorted(by_project.items()):
        if len(splits) > 1:
            errors.append(f"project {proj} is in more than one split: {sorted(splits)}")
    return errors, infos


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--counts", action="store_true", help="print label counts per split")
    ap.add_argument("--root", type=Path, default=QA_DIR)
    a = ap.parse_args(argv)
    errors, infos = validate_all(a.root)
    for e in errors:
        print("ERROR", e)
    if a.counts:
        for sp in QA_SPLITS:
            c = Counter(i["level"] for i in infos if i.get("split") == sp)
            both = [i for i in infos if i.get("split") == sp and i.get("second")]
            agree = sum(1 for i in both if i["level"] == i["second"])
            extra = f"; two labels on {len(both)}, same level on {agree}" if both else ""
            print(f"{sp}: {sum(c.values())} cases, {dict(sorted(c.items()))}{extra}")
    print(f"{len(infos)} QA cases, {len(errors)} errors")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
