"""View models for the web platform: pure functions over stored records, the test catalogue and the
benchmark result files. Every number shown comes from the engine's output; nothing is estimated."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..config import CATEGORIES, RISKS, risk_rank
from ..guard import check_invariants
from ..policy import Catalogue

DECISION_LABEL = {"pending": "Waiting for review", "approved": "Approved", "changes_requested": "Changes requested",
                  "not_required": "No review needed"}


# ----------------------------------------------------------------------------- one assessment

def guard_problem(a: dict, catalogue: Catalogue) -> str | None:
    """Re-check the guard's invariants on a stored assessment. None when they hold."""
    try:
        check_invariants(a, catalogue)
    except AssertionError as exc:
        return str(exc) or "invariant failed"
    except (KeyError, TypeError) as exc:
        return f"malformed assessment ({exc})"
    return None


def is_routine(test: dict) -> bool:
    """Per-language SAST added because of the file types (trigger lang:*): routine, not a risk decision."""
    return test.get("reason", "").startswith("trigger: lang:")


def path_of(a: dict) -> str:
    """review: waits for a person. targeted: the agent added tests for this change's risk or facts.
    fast: baseline plus routine language checks only."""
    if a.get("human_review"):
        return "review"
    return "targeted" if any(not is_routine(t) for t in a["tests"]["added"]) else "fast"


def _clean(text: str) -> str:
    text = re.sub(r"^\[[^\]]+\]\s*", "", text or "").strip()
    return text[:1].upper() + text[1:] if text else text


def split_msg(msg: str) -> tuple[str, str]:
    """Rule messages read 'short title: detail (examples ...)'. Return (title, detail)."""
    text = re.sub(r"\s*\([^)]*\)", "", _clean(msg)).strip()
    title, _, detail = text.partition(": ")
    return title.rstrip(" ."), _clean(detail)


def top_reason(a: dict) -> str:
    """One short line: why this change got its risk."""
    firm = [s for s in a.get("signals", []) if not s.get("hint")]
    top = max(firm, key=lambda s: risk_rank(s.get("min_risk", "none")), default=None)
    if top:
        return split_msg(top["message"])[0]
    return "Security-relevant change" if a.get("security_relevant") else "No security signal"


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
SKIP = ("--- ", "index ", "new file", "deleted file", "similarity", "rename ", "old mode", "new mode")


def parse_diff(diff: str, max_lines: int = 600) -> list[DiffFile]:
    files: list[DiffFile] = []
    cur: DiffFile | None = None
    old = new = shown = 0
    for raw in diff.splitlines():
        if raw.startswith("diff --git "):
            m = re.match(r"diff --git a/(.*?) b/(.*)$", raw)
            cur = DiffFile(m.group(2) if m else raw[11:])
            files.append(cur)
            continue
        if raw.startswith("+++ "):
            path = raw[4:].strip().removeprefix("b/")
            if cur is None:            # plain unified diff without the git header
                cur = DiffFile(path)
                files.append(cur)
            elif path != "/dev/null":
                cur.path = path
            continue
        if cur is None or raw.startswith(SKIP) or raw.startswith("\\"):
            continue
        m = HUNK.match(raw)
        if m:
            old, new = int(m.group(1)), int(m.group(2))
            line = DiffLine("hunk", None, None, raw)
        elif raw.startswith("+"):
            line = DiffLine("add", None, new, raw[1:])
            new += 1
            cur.added += 1
        elif raw.startswith("-"):
            line = DiffLine("del", old, None, raw[1:])
            old += 1
            cur.removed += 1
        else:
            line = DiffLine("ctx", old, new, raw[1:] if raw.startswith(" ") else raw)
            old += 1
            new += 1
        if shown >= max_lines:
            cur.truncated = True
            continue
        cur.lines.append(line)
        shown += 1
    return files


def mark_findings(files: list[DiffFile], findings: list[dict]) -> None:
    """Number the diff lines the findings point at (a changed line with that number first)."""
    by_path = {f.path: f for f in files}
    for f_ in findings:
        df, n = by_path.get(f_["file"]), f_.get("line")
        if not df or not n:
            continue
        changed = [ln for ln in df.lines if (ln.kind == "add" and ln.new == n) or (ln.kind == "del" and ln.old == n)]
        any_ = [ln for ln in df.lines if n in (ln.new, ln.old)]
        target = (changed or any_ or [None])[0]
        if target is not None and target.marker is None:
            target.marker = f_["n"]


# ----------------------------------------------------------------------------- pages

def change_view(rec, catalogue: Catalogue) -> dict:
    a = rec.assessment
    sig = sorted(a.get("signals", []), key=lambda s: (s.get("hint", False), -risk_rank(s.get("min_risk", "none"))))
    findings, seen = [], set()
    for s in sig:
        key = (s["file"], s.get("line"), s["id"])
        if key in seen:
            continue
        seen.add(key)
        title, detail = split_msg(s["message"])
        findings.append({"n": len(findings) + 1, "file": s["file"], "line": s.get("line"), "title": title,
                         "detail": detail, "rule": s["id"], "risk": s.get("min_risk", "none"), "hint": bool(s.get("hint"))})
    # what the model wrote, when it wrote something the rules did not
    model_notes = [{"file": e["file"], "lines": e.get("lines", ""), "why": e["why"]}
                   for c in a.get("categories", []) for e in c.get("evidence", []) if not e.get("why", "").startswith("[")]
    files = parse_diff(rec.diff)
    mark_findings(files, findings)

    def desc(tid: str) -> str:
        t = catalogue.tests.get(tid)
        return t.description if t else ""

    added = a["tests"]["added"]
    selected = set(a["tests"]["baseline"]) | {t["id"] for t in added}
    return {
        "rec": rec, "a": a, "risk": a["risk_level"], "reason": top_reason(a), "path": path_of(a),
        "findings": findings, "model_notes": model_notes if rec.model != "none" else [], "files": files,
        "baseline": [{"id": t, "desc": desc(t)} for t in a["tests"]["baseline"]],
        "added": [{"id": t["id"], "desc": desc(t["id"]), "why": _reason_label(t["reason"]), "routine": is_routine(t)}
                  for t in added],
        "skipped": len([t for t in catalogue.tests if t not in selected]),
        "guard_problem": guard_problem(a, catalogue), "errors": a.get("errors") or [],
        "seconds": rec.meta.get("seconds"),
        "additions": sum(f.added for f in files), "deletions": sum(f.removed for f in files),
    }


def _reason_label(reason: str) -> str:
    if reason.startswith("policy: "):
        return reason[8:].replace(" at risk ", ", ")
    if reason.startswith("trigger: "):
        return reason[9:].split(" (")[0]
    if reason.startswith("model"):
        return "AI suggestion"
    return reason


def changes_view(records, catalogue: Catalogue) -> dict:
    rows = []
    for r in records:
        t = r.assessment["tests"]
        routine = sum(1 for x in t["added"] if is_routine(x))
        rows.append({"rec": r, "reason": top_reason(r.assessment), "path": path_of(r.assessment),
                     "n_base": len(t["baseline"]) + routine, "n_added": len(t["added"]) - routine,
                     "cats": [c["name"] for c in r.assessment.get("categories", [])]})
    return {"rows": rows, "total": len(records),
            "waiting": sum(1 for r in records if r.decision == "pending"),
            "fast": sum(1 for x in rows if x["path"] == "fast"),
            "targeted": sum(1 for x in rows if x["path"] == "targeted"),
            "guard_fail": sum(1 for r in records if guard_problem(r.assessment, catalogue))}


def filter_rows(rows: list[dict], show: str, risk: str, q: str) -> list[dict]:
    if show == "review":
        rows = [r for r in rows if r["rec"].decision == "pending"]
    elif show in ("fast", "targeted"):
        rows = [r for r in rows if r["path"] == show]
    if risk in RISKS:
        rows = [r for r in rows if r["rec"].risk == risk]
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in r["rec"].title.lower() or ql in r["rec"].project.lower()
                or any(ql in c for c in r["cats"]) or ql in r["reason"].lower()]
    return rows


def simulate(catalogue: Catalogue, categories: list[str], risk: str, flags: list[str]) -> dict:
    """What would run for a change that touches these areas at this risk, with these change facts."""
    cats = [c for c in categories if c in CATEGORIES]
    risk = risk if risk in RISKS else "none"
    by_policy = set(catalogue.selected_for(cats, risk))
    by_trigger = catalogue.triggered_by(flags)
    added = sorted(by_policy | set(by_trigger))
    return {"categories": cats, "risk": risk, "flags": flags, "baseline": list(catalogue.baseline),
            "added": [{"id": t, "why": ", ".join(sorted({c for c in cats if c in catalogue.tests[t].categories}))
                       if t in by_policy else by_trigger[t][0]} for t in added],
            "human_review": risk_rank(risk) >= risk_rank("high")}


# ----------------------------------------------------------------------------- accuracy (benchmark)

TARGETS = (("detection_recall", "Detection recall"), ("false_alarm_rate", "False alarms"), ("category_f1", "Category F1"),
           ("risk_within_one", "Risk within one level"), ("test_recall", "Right tests selected"),
           ("guard_invariant", "Guard invariant"))


def benchmark_runs(results_dir: Path) -> list[dict]:
    out = []
    for p in sorted(results_dir.glob("*.json"), reverse=True):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(d, dict) and isinstance(d.get("metrics"), dict):
            out.append({"file": p.name, "model": d.get("model", "?"), "split": d.get("split", "?"),
                        "timestamp": d.get("timestamp", ""), "data": d})
    return out


def accuracy_view(runs: list[dict], pick: str | None = None) -> dict | None:
    """The chosen run (default: newest model run on dev) and, for comparison, the newest rules-only run."""
    if not runs:
        return None
    chosen = next((r for r in runs if r["file"] == pick), None) or \
        next((r for r in runs if r["model"] not in ("none", "builtin") and r["split"] == "dev"), runs[0])
    d = chosen["data"]
    m, t = d["metrics"], d.get("targets", {})
    base = next((r for r in runs if r["model"] == "none" and r["split"] == chosen["split"]), None)
    tiles = []
    for k, label in TARGETS:
        if k in m:
            tgt = t.get(k) or {}
            tiles.append({"label": label, "value": m[k], "percent": k != "category_f1", "op": tgt.get("op", ">="),
                          "target": tgt.get("value"), "met": d.get("targets_met", {}).get(k)})
    compare = []
    if base and chosen["model"] != "none":
        bm, bk, kinds = base["data"]["metrics"], base["data"].get("by_kind", {}), d.get("by_kind", {})
        rows = [("Detection recall", bm.get("detection_recall"), m.get("detection_recall"), 0.9)]
        if "cve_fix" in kinds and "cve_fix" in bk:
            rows.append(("CVE fix commits caught", bk["cve_fix"]["detection_recall"], kinds["cve_fix"]["detection_recall"], 0.9))
        rows += [("Right tests selected", bm.get("test_recall"), m.get("test_recall"), 0.9),
                 ("Risk within one level", bm.get("risk_within_one"), m.get("risk_within_one"), 0.85),
                 ("Category F1", bm.get("category_f1"), m.get("category_f1"), 0.8)]
        compare = [(lab, round(100 * a, 1), round(100 * b, 1), round(100 * tv)) for lab, a, b, tv in rows
                   if a is not None and b is not None]
    weak = sorted(((k, v["f1"]) for k, v in (m.get("category_f1_by_name") or {}).items()), key=lambda x: x[1])
    return {"runs": runs, "chosen": chosen, "base": base, "tiles": tiles, "compare": compare, "per_cat": weak,
            "met": sum(1 for x in tiles if x["met"]), "of": len(tiles)}
