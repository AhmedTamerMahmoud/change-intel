"""View models for the web platform. Pure functions over stored records, the catalogue and benchmark files,
so they are easy to test without a server."""

from __future__ import annotations

import json
import re
import time
import tomllib
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from ..config import CATEGORIES, RISKS, risk_rank
from ..guard import check_invariants
from ..policy import Catalogue

# Estimated minutes per test, used for the "time saved" numbers. A `minutes = N` entry in policy/tests.toml
# overrides these. They are estimates for a typical small service, and the pages say so.
EST_MINUTES = {
    "sast_semgrep": 3, "sca_trivy": 2, "secrets_gitleaks": 1,
    "authz_two_user_tests": 6, "authn_session_tests": 4, "sast_semgrep_deep": 6, "dast_zap_baseline": 8,
    "dast_zap_full": 30, "secrets_gitleaks_history": 4, "sast_semgrep_crypto": 2, "sca_osv_scanner": 2,
    "sca_trivy_all": 4, "sca_new_packages": 2, "sast_bandit": 2, "iac_checkov": 3, "iac_trivy_config": 2,
    "container_trivy_hadolint": 2, "container_trivy_image": 6, "ci_actionlint_zizmor": 1,
}
DEFAULT_MINUTES = 3

RISK_LABEL = {r: r.capitalize() for r in RISKS}
DECISION_LABEL = {"pending": "Waiting for review", "approved": "Approved", "changes_requested": "Changes requested",
                  "not_required": "No review needed"}


def test_minutes(policy_file: Path) -> dict[str, float]:
    mins = dict(EST_MINUTES)
    try:
        data = tomllib.loads(policy_file.read_text(encoding="utf-8"))
        for tid, spec in (data.get("tests") or {}).items():
            if isinstance(spec.get("minutes"), (int, float)):
                mins[tid] = float(spec["minutes"])
    except (OSError, tomllib.TOMLDecodeError):
        pass
    return mins


def minutes_of(tests: list[str], mins: dict[str, float]) -> float:
    return sum(mins.get(t, DEFAULT_MINUTES) for t in tests)


def guard_problem(a: dict, catalogue: Catalogue) -> str | None:
    """Re-check the guard's invariants on a stored assessment. None when they hold."""
    try:
        check_invariants(a, catalogue)
    except AssertionError as exc:
        return str(exc) or "invariant failed"
    except (KeyError, TypeError) as exc:
        return f"malformed assessment ({exc})"
    return None


def path_label(a: dict) -> str:
    """fast | targeted | review: which pipeline path the agent chose."""
    if a.get("human_review"):
        return "review"
    return "targeted" if a["tests"]["added"] else "fast"


# ----------------------------------------------------------------------------- diff viewer

@dataclass
class DiffLine:
    kind: str          # ctx | add | del | hunk
    old: int | None
    new: int | None
    text: str
    marker: int | None = None


@dataclass
class DiffFile:
    path: str
    added: int = 0
    removed: int = 0
    lines: list[DiffLine] = field(default_factory=list)
    truncated: bool = False


HUNK = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$")


def parse_diff(diff: str, max_lines: int = 600) -> list[DiffFile]:
    files: list[DiffFile] = []
    cur: DiffFile | None = None
    old = new = 0
    shown = 0
    for raw in diff.splitlines():
        if raw.startswith("diff --git "):
            m = re.match(r"diff --git a/(.*?) b/(.*)$", raw)
            cur = DiffFile(m.group(2) if m else raw[11:])
            files.append(cur)
            continue
        if cur is None:
            if raw.startswith("+++ "):  # plain unified diff without the git header
                cur = DiffFile(raw[4:].removeprefix("b/").strip())
                files.append(cur)
            continue
        if raw.startswith(("--- ", "+++ ", "index ", "new file", "deleted file", "similarity", "rename ", "old mode", "new mode")):
            if raw.startswith("+++ ") and raw[4:].strip() != "/dev/null":
                cur.path = raw[4:].removeprefix("b/").strip()
            continue
        m = HUNK.match(raw)
        if m:
            old, new = int(m.group(1)), int(m.group(2))
            line = DiffLine("hunk", None, None, raw)
        elif raw.startswith("+"):
            line = DiffLine("add", None, new, raw[1:]); new += 1; cur.added += 1
        elif raw.startswith("-"):
            line = DiffLine("del", old, None, raw[1:]); old += 1; cur.removed += 1
        elif raw.startswith("\\"):
            continue
        else:
            line = DiffLine("ctx", old, new, raw[1:] if raw.startswith(" ") else raw); old += 1; new += 1
        if shown >= max_lines:
            cur.truncated = True
            continue
        cur.lines.append(line)
        shown += 1
    return files


def mark_findings(files: list[DiffFile], findings: list[dict]) -> None:
    """Put numbered markers on the diff lines the findings point at (changed lines first)."""
    by_path = {f.path: f for f in files}
    for f_ in findings:
        df = by_path.get(f_["file"])
        if not df or not f_.get("line"):
            continue
        n = f_["line"]
        best = None
        for ln in df.lines:
            if ln.kind in ("add", "del") and n in (ln.new, ln.old):
                best = ln
                if (ln.kind == "add" and ln.new == n) or (ln.kind == "del" and ln.old == n):
                    break
        if best is None:
            best = next((ln for ln in df.lines if n in (ln.new, ln.old)), None)
        if best is not None and best.marker is None:
            best.marker = f_["n"]


# ----------------------------------------------------------------------------- one change

def _first_line(lines: str) -> int | None:
    m = re.match(r"\d+", lines or "")
    return int(m.group()) if m else None


def _sentence(text: str) -> str:
    text = re.sub(r"^\[[^\]]+\]\s*", "", text or "").strip()
    return text[:1].upper() + text[1:] if text else text


def split_msg(msg: str) -> tuple[str, str]:
    """Rule messages are 'short title: detail (examples ...)'. Return (title, detail) for display."""
    text = re.sub(r"\s*\([^)]*\)", "", _sentence(msg)).strip()
    title, _, detail = text.partition(": ")
    return title.rstrip(" ."), _sentence(detail)


def top_reason(a: dict) -> str:
    """One short line: why this change got its risk."""
    firm = [s for s in a.get("signals", []) if not s.get("hint")]
    top = max(firm, key=lambda s: risk_rank(s.get("min_risk", "none")), default=None)
    if top:
        return split_msg(top["message"])[0]
    return "Security-relevant change" if a.get("security_relevant") else "No security signal"


def change_view(rec, catalogue: Catalogue, mins: dict[str, float]) -> dict:
    a = rec.assessment
    added = a["tests"]["added"]
    selected = list(a["tests"]["baseline"]) + [t["id"] for t in added]
    all_tests = list(catalogue.tests)
    skipped = [t for t in all_tests if t not in selected]

    # findings: one per signal with a location, strongest first, numbered for the diff markers
    sig = sorted(a.get("signals", []), key=lambda s: (-risk_rank(s.get("min_risk", "none")), s.get("hint", False)))
    findings, seen = [], set()
    for s in sig:
        key = (s["file"], s.get("line"), s["id"])
        if key in seen:
            continue
        seen.add(key)
        title, detail = split_msg(s["message"])
        findings.append({"n": len(findings) + 1, "file": s["file"], "line": s.get("line"), "title": title, "detail": detail,
                         "rule": f'{s["source"]} · {s["id"]}', "risk": s.get("min_risk", "none"),
                         "category": s.get("category", ""), "hint": bool(s.get("hint"))})
    # model evidence that is not a rule restatement
    model_notes = []
    for c in a.get("categories", []):
        for e in c.get("evidence", []):
            if not e.get("why", "").startswith("["):
                model_notes.append({"category": c["name"], "file": e["file"], "line": _first_line(e.get("lines", "")),
                                    "why": e["why"]})

    files = parse_diff(rec.diff)
    mark_findings(files, findings)

    def tdesc(tid: str) -> str:
        t = catalogue.tests.get(tid)
        return (t.description if t else "") or ""

    def tkind(reason: str) -> str:
        return "model" if reason.startswith("model") else "trigger" if reason.startswith("trigger") else "policy"

    if findings:
        headline = findings[0]["title"].rstrip(".")
        cats = sorted({f["category"] for f in findings if f["category"]})
        sub = f"{len(findings)} finding{'s' if len(findings) != 1 else ''} in {', '.join(cats) or 'this change'}"
    elif a["security_relevant"]:
        headline, sub = "Security-relevant change", _sentence(a["explanation"])[:160]
    else:
        headline, sub = "No security impact found", "Baseline scans only: this change keeps the fast path"

    sel_min, all_min = minutes_of(selected, mins), minutes_of(all_tests, mins)
    return {
        "rec": rec, "a": a, "headline": headline, "sub": sub, "risk": a["risk_level"], "floor": a["deterministic_floor"],
        "path": path_label(a), "findings": findings, "model_notes": model_notes, "files": files,
        "categories": a.get("categories", []), "unconfirmed": a.get("unconfirmed_areas") or [],
        "baseline": [{"id": t, "desc": tdesc(t), "min": mins.get(t, DEFAULT_MINUTES)} for t in a["tests"]["baseline"]],
        "added": [{"id": t["id"], "reason": t["reason"], "kind": tkind(t["reason"]), "desc": tdesc(t["id"]),
                   "min": mins.get(t["id"], DEFAULT_MINUTES)} for t in added],
        "skipped": skipped, "sel_min": sel_min, "all_min": all_min, "saved_min": max(0.0, all_min - sel_min),
        "guard_problem": guard_problem(a, catalogue), "guard_notes": rec.meta.get("guard") or {},
        "seconds": rec.meta.get("seconds"), "change_type": a.get("change_type"),
        "facts": a.get("facts") or {}, "errors": a.get("errors") or [],
        "additions": sum(f.added for f in files), "deletions": sum(f.removed for f in files),
    }


# ----------------------------------------------------------------------------- overview

def overview(records, catalogue: Catalogue, mins: dict[str, float], days: int = 30, now: float | None = None) -> dict:
    now = now or time.time()
    recs = [r for r in records if r.created >= now - days * 86400]
    n = len(recs)
    paths = Counter(path_label(r.assessment) for r in recs)
    all_min = minutes_of(list(catalogue.tests), mins)
    sel = [minutes_of(r.assessment["tests"]["baseline"] + [t["id"] for t in r.assessment["tests"]["added"]], mins)
           for r in recs]
    avg_sel = sum(sel) / n if n else 0.0
    saved_h = sum(all_min - s for s in sel) / 60
    violations = sum(1 for r in recs if guard_problem(r.assessment, catalogue))
    areas = Counter(c["name"] for r in recs for c in r.assessment.get("categories", []))
    # tests per path, for the flow chart labels
    def avg_tests(p):
        xs = [len(r.assessment["tests"]["baseline"]) + len(r.assessment["tests"]["added"]) for r in recs if path_label(r.assessment) == p]
        return sum(xs) / len(xs) if xs else 0.0

    def avg_min(p):
        xs = [s for r, s in zip(recs, sel) if path_label(r.assessment) == p]
        return sum(xs) / len(xs) if xs else 0.0

    # risk mix per day, last 14 days
    by_day = []
    for d in range(13, -1, -1):
        start = _day_start(now) - d * 86400
        day = [r for r in records if start <= r.created < start + 86400]
        by_day.append({"label": datetime.fromtimestamp(start, timezone.utc).strftime("%b %d"),
                       "counts": [sum(1 for r in day if r.risk == k) for k in RISKS]})
    pending = [r for r in records if r.decision == "pending"]
    return {
        "n": n, "days": days, "fast": paths["fast"], "targeted": paths["targeted"], "review": paths["review"],
        "fast_pct": 100 * paths["fast"] / n if n else 0.0, "avg_sel": avg_sel, "all_min": all_min,
        "cut_pct": 100 * (1 - avg_sel / all_min) if n and all_min else 0.0, "saved_h": saved_h,
        "violations": violations, "areas": areas.most_common(8), "pending": pending,
        "flow": [("fast", paths["fast"], avg_tests("fast"), avg_min("fast")),
                 ("targeted", paths["targeted"], avg_tests("targeted"), avg_min("targeted")),
                 ("review", paths["review"], avg_tests("review"), avg_min("review"))],
        "by_day": by_day, "recent": records[:8], "baseline_n": len(catalogue.baseline),
    }


def _day_start(ts: float) -> float:
    d = datetime.fromtimestamp(ts, timezone.utc)
    return datetime(d.year, d.month, d.day, tzinfo=timezone.utc).timestamp()


def row_view(rec) -> dict:
    a = rec.assessment
    return {"rec": rec, "a": a, "why": top_reason(a)[:110], "path": path_label(a), "n_base": len(a["tests"]["baseline"]),
            "n_added": len(a["tests"]["added"]), "cats": [c["name"] for c in a.get("categories", [])]}


# ----------------------------------------------------------------------------- test policy

def policy_view(catalogue: Catalogue, mins: dict[str, float]) -> dict:
    by_cat = {c: [] for c in CATEGORIES}
    trigger_only = []
    for t in catalogue.addable():
        for c in t.categories:
            by_cat.setdefault(c, []).append(t)
        if not t.categories:
            trigger_only.append(t)
    return {"baseline": [catalogue.tests[b] for b in catalogue.baseline], "by_cat": by_cat, "trigger_only": trigger_only,
            "all": sorted(catalogue.addable(), key=lambda t: t.id), "mins": mins, "categories": CATEGORIES, "risks": RISKS}


def simulate(catalogue: Catalogue, categories: list[str], risk: str, flags: list[str]) -> dict:
    """What would run for a change that touches these categories at this risk, with these change facts."""
    cats = [c for c in categories if c in CATEGORIES]
    risk = risk if risk in RISKS else "none"
    by_policy = catalogue.selected_for(cats, risk)
    by_trigger = catalogue.triggered_by(flags)
    added = sorted(set(by_policy) | set(by_trigger))
    return {"categories": cats, "risk": risk, "flags": flags, "baseline": list(catalogue.baseline),
            "added": [{"id": t, "why": ("policy" if t in by_policy else "trigger: " + ", ".join(by_trigger[t]))} for t in added],
            "human_review": risk_rank(risk) >= risk_rank("high")}


# ----------------------------------------------------------------------------- benchmark

TARGET_LABEL = {"detection_recall": "Detection recall", "false_alarm_rate": "False alarms", "category_f1": "Category F1",
                "risk_within_one": "Risk within one level", "test_recall": "Right tests selected",
                "guard_invariant": "Guard invariant"}


def benchmark_runs(results_dir: Path) -> list[dict]:
    out = []
    for p in sorted(results_dir.glob("*.json"), reverse=True):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(d, dict) or "metrics" not in d:
            continue
        out.append({"file": p.name, "model": d.get("model", "?"), "split": d.get("split", "?"), "cases": d.get("cases"),
                    "repeat": d.get("repeat", 1), "timestamp": d.get("timestamp", ""), "data": d})
    return out


def benchmark_view(runs: list[dict], pick: str | None = None) -> dict | None:
    if not runs:
        return None
    chosen = next((r for r in runs if r["file"] == pick), None) or \
        next((r for r in runs if r["model"] not in ("none", "builtin") and r["split"] == "dev"), runs[0])
    base = next((r for r in runs if r["model"] == "none" and r["split"] == chosen["split"]), None)
    m, t = chosen["data"]["metrics"], chosen["data"].get("targets", {})
    bm = base["data"]["metrics"] if base else {}
    tiles = []
    for k, label in TARGET_LABEL.items():
        if k not in m:
            continue
        op = (t.get(k) or {}).get("op", ">=")
        tv = (t.get(k) or {}).get("value")
        met = chosen["data"].get("targets_met", {}).get(k)
        tiles.append({"key": k, "label": label, "value": m[k], "target": tv, "op": op, "met": met, "rules": bm.get(k)})
    compare = []
    if base:
        for k, label in (("detection_recall", "Detection recall"), ("test_recall", "Right tests selected"),
                         ("risk_within_one", "Risk within one level"), ("category_f1", "Category F1")):
            if k in m and k in bm:
                compare.append((label, round(100 * bm[k], 1), round(100 * m[k], 1), round(100 * (t.get(k) or {}).get("value", 0))))
        kinds = chosen["data"].get("by_kind", {})
        bk = base["data"].get("by_kind", {})
        if "cve_fix" in kinds and "cve_fix" in bk:
            compare.insert(1, ("CVE fix commits caught", round(100 * bk["cve_fix"]["detection_recall"], 1),
                               round(100 * kinds["cve_fix"]["detection_recall"], 1), 90))
    per_cat = sorted(((k, v["f1"], v["tp"], v["fp"], v["fn"]) for k, v in (m.get("category_f1_by_name") or {}).items()),
                     key=lambda x: x[1])
    return {"runs": runs, "chosen": chosen, "base": base, "tiles": tiles, "compare": compare, "per_cat": per_cat,
            "by_kind": chosen["data"].get("by_kind", {}), "metrics": m}
