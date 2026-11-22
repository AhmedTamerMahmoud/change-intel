"""Two models on one change (plan step 9): `--model A+B`.

Both models get the same request in parallel. Their verdicts merge before the guard with adds-only rules, so the
merged verdict never asks for less than either model alone:
  risk             the higher one
  security_relevant true when either says so
  change_type      the stronger one (weakens_control > security_fix > security_neutral > not_security)
  categories       the union by name, with the higher confidence and both models' evidence
  suggested_tests  the union
  text fields      from the verdict whose change_type (then risk) won, so they agree with it
One model failing leaves the other's verdict (its error is recorded); both failing gives no verdict (rules only).
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from .config import CHANGE_TYPES, risk_rank

SEP = "+"
MAX_EVIDENCE = 6


def split(model: str) -> list[str]:
    """'a+b' -> ['a', 'b']; a single model -> [model]. Empty parts are dropped."""
    return [m.strip() for m in model.split(SEP) if m.strip()]


def _ct_rank(ct: str | None) -> int:
    """Higher is stronger; an unknown or missing type is the weakest."""
    return len(CHANGE_TYPES) - CHANGE_TYPES.index(ct) if ct in CHANGE_TYPES else 0


def merge_verdicts(verdicts: list[dict | None]) -> dict | None:
    """Adds-only merge of validated verdicts (None entries are failed models)."""
    vs = [v for v in verdicts if v]
    if not vs:
        return None
    if len(vs) == 1:
        return dict(vs[0])
    lead = max(vs, key=lambda v: (_ct_rank(v.get("change_type")), risk_rank(v["risk_level"])))
    out = dict(lead)
    out["risk_level"] = max((v["risk_level"] for v in vs), key=risk_rank)
    out["security_relevant"] = any(bool(v.get("security_relevant")) for v in vs)
    out["change_type"] = lead.get("change_type")
    cats: dict[str, dict] = {}
    for v in vs:
        for c in v.get("categories", []):
            cur = cats.get(c["name"])
            if cur is None:
                cats[c["name"]] = {**c, "evidence": list(c.get("evidence", []))[:MAX_EVIDENCE]}
            else:
                cur["confidence"] = max(cur["confidence"], c["confidence"])
                cur["evidence"] = (cur["evidence"] + list(c.get("evidence", [])))[:MAX_EVIDENCE]
    out["categories"] = list(cats.values())
    seen: dict[str, dict] = {}
    for v in vs:
        for t in v.get("suggested_tests", []):
            seen.setdefault(t["id"], t)
    out["suggested_tests"] = list(seen.values())
    # a fix label one model dropped stays recorded only when the merged verdict did not keep a fix label
    if out.get("change_type") == "security_fix":
        out.pop("fix_label_dropped", None)
    else:
        dropped = next((v["fix_label_dropped"] for v in vs if v.get("fix_label_dropped")), None)
        if dropped:
            out["fix_label_dropped"] = dropped
        else:
            out.pop("fix_label_dropped", None)
    return out


def run_parallel(jobs: list) -> list:
    """Run zero-argument callables at the same time; results in the same order."""
    if len(jobs) == 1:
        return [jobs[0]()]
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        futures = [pool.submit(j) for j in jobs]
        return [f.result() for f in futures]
