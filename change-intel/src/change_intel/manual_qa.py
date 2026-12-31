"""Manual QA hotspots (plan step 19.3): does this change need a human QA tester, why, and where.

    {"level": "none" | "consider" | "required",
     "reasons": [{"rule", "label", "level", "why"}],
     "hotspots": [{"file", "lines", "function", "journey", "why", "what_to_test": [{"scenario", "expected"}], "rule"}]}

Deterministic and advisory, like `manual_pentest` (step 17): it reads the change (and the facts already in the
assessment), never the security risk, categories or model verdict, and it changes no risk, test, review or gate. Its
evidence is computed here, not added to the change facts the model sees, so the security measures cannot move.

A rule fires only when its evidence is on changed lines (added or removed): an area alone (a path such as
`checkout.py`) never fires. The labelling rule this encodes is `benchmark/qa_cases/README.md`; the policy is
`policy/manual_qa.toml`.
"""

from __future__ import annotations

import fnmatch
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .change import Change, FilePatch
from .config import POLICY_FILE
from .facts import dependency_changes
from .pentest import _function_of

LEVELS = ("none", "consider", "required")
QA_FILE = POLICY_FILE.parent / "manual_qa.toml"
MAX_HOTSPOTS = 8
MAX_SCENARIOS = 3
_HUNK = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")

UI_EXT = {".dart", ".html", ".htm", ".jinja", ".jinja2", ".j2", ".ejs", ".hbs", ".handlebars", ".erb", ".vue", ".svelte",
          ".jsx", ".tsx", ".twig", ".cshtml", ".razor", ".liquid", ".mustache", ".pug"}
CODE_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".vue", ".svelte", ".go", ".java", ".kt", ".scala",
            ".php", ".rb", ".cs", ".rs", ".swift", ".ex", ".exs", ".dart", ".sql"}
CONFIG_EXT = {".yml", ".yaml", ".json", ".toml", ".ini", ".properties", ".env", ".cfg", ".conf"}

_I = re.IGNORECASE
# Evidence per QA fact: a pattern a changed line must match, and the kinds of file it is read in.
EVIDENCE: dict[str, tuple[re.Pattern, frozenset]] = {
    "qa.ui_interaction": (re.compile(
        r"<\s*(form|input|select|textarea|button|option|dialog|details)\b|\bon(click|submit|change|input|keydown|keyup|blur)\s*="
        r"|@(click|submit|change|input)\b|v-(model|on:)|ng-(click|submit|model)|\((click|submit|ngSubmit)\)\s*="
        r"|router\.(push|replace|navigate)|\bnavigate\(|\bhref\s*=|\btabindex\b|\baria-\w+|\brole\s*=\s*[\"']"
        r"|type\s*=\s*[\"']submit|\bdisabled\s*=|\bautofocus\b", _I), frozenset({"ui"})),
    "qa.workflow": (re.compile(                       # a status is SET or a transition runs (filtering by one is C5)
        r"\b(?!(?:http_?)?status_?code)\w*(status|state|stage|phase)\w*\s*(=(?!=)|:=)\s*\S"
        r"|\.(status|state|stage)\s*=(?!=)|\b(set_?(status|state)|transition(_to)?|advance|mark_as_\w+|to_state)\s*\("
        r"|\bnext_step\b|\bwizard\b", _I),
        frozenset({"code", "ui"})),
    "qa.calculation": (re.compile(
        r"(?=.*\b\w*(price|total|amount|tax|vat|discount|fee|balance|subtotal|cost|charge|quantity|qty|interest"
        r"|credit|refund|shipping|rebate|coupon)\w*\b)(?=.*(\s[-+*/%]\s|[-+*/]=\s|\bround\(|\bDecimal\(|\bfloor\(|\bceil\(|\bsum\())", _I),
        frozenset({"code"})),
    "qa.migration_data": (re.compile(
        r"\bUPDATE\s+\w+\s+SET\b|\bINSERT\s+INTO\b|\bDELETE\s+FROM\b|\bRunPython\b|\bbulk_update\b|\bbackfill"
        r"|ALTER\s+(TABLE\s+\w+\s+)?(ALTER\s+)?COLUMN\b.*\bTYPE\b|\bRENAME\s+COLUMN\b|\bDROP\s+COLUMN\b"
        r"|\brename_column\b|\bchange_column\b|\bremove_column\b|\bRenameField\b|\bAlterField\b|\bRemoveField\b"
        r"|\.update_all\(|\bexecute\(\s*[\"'](UPDATE|INSERT|DELETE)", _I), frozenset({"migration"})),
    "qa.validation": (re.compile(
        r"\brequired\s*[=:]|\bvalidators?\b|\bmin_?length\b|\bmax_?length\b|\bmaxlength\b|\bminlength\b|\bpattern\s*="
        r"|\bValidationError\b|\bis required\b|\bmust be\b|@(NotNull|NotBlank|NotEmpty|Size|Min|Max|Pattern|Email)\b"
        r"|\.required\(|\byup\.|\bz\.(string|number|object)\(|\bdef clean_\w+\(|\bvalidates?\s*:|\bvalidate\w*\(", _I),
        frozenset({"code", "ui"})),
    "qa.api_contract": (re.compile(
        r"\bjsonify\(|\bres\.(json|send|status)\(|\bJsonResponse\(|\bresponse_model\s*=|@(Get|Post|Put|Patch|Delete)"
        r"(Mapping)?\b|@JsonProperty\b|\bserializers\.\w+Field\(|\bfields\s*=\s*[\[(]|\bstatus_code\s*=|\bcontent_type\s*="
        r"|@app\.(get|post|put|patch|delete|route)\(|\brouter\.(get|post|put|patch|delete)\(", _I), frozenset({"code"})),
    "qa.runtime_config": (re.compile(
        r"\bfeature_?flags?\b|\bFEATURE_\w+|\bflags?\.(is_?enabled|enabled|get)\(|\bisEnabled\(|\blaunchdarkly\b"
        r"|\bunleash\b|\bgrowthbook\b|\bDEFAULT_\w+\s*[=:]|\bdefault\s*[=:]\s*\S", _I), frozenset({"code", "config"})),
    "qa.locale": (re.compile(
        r"\bstrftime\(|\bstrptime\(|\btimezone\b|\btzinfo\b|\bpytz\b|\bzoneinfo\b|\btoLocale(Date|Time)?String\(|\bIntl\.|\bmoment\("
        r"|\bdayjs\(|\bdate-fns\b|\bcurrency\b|\bi18n\b|\bgettext\(|\bngettext\(|\blocale\b|\border_by\(|\bsort_by\b"
        r"|\.sort\(|\bORDER\s+BY\b|\bpaginat\w*|\bpage_size\b|\bper_page\b|\bPAGE_SIZE\b|\bdate_?order\b|\bdate_?format\b"
        r"|\bnotIn\s*:|\bexclude\(", _I),
        frozenset({"code", "ui", "config"})),
    "qa.integration": (re.compile(
        r"\b(stripe|paypal|braintree|adyen|mollie|klarna|twilio|sendgrid|mailgun|postmark|ses|smtp|firebase|onesignal"
        r"|pusher)\b|\bsend_?(mail|email|sms|notification)\w*\(|\bnotify\w*\(|\bwebhook\w*|\bpush_notification"
        r"|@shared_task\b|\.delay\(|\.apply_async\(|\benqueue\w*\(|\bperform_later\b", _I), frozenset({"code"})),
}

# Words in a path or a changed line that place the change in a critical business journey (R1), and the journey name.
CRITICAL_AREAS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"checkout|basket|\bcart\b|_cart|cart_|order(?!_by|ing|ed\b)", _I), "Customer completes an order"),
    (re.compile(r"payment|billing|invoice|subscription|refund|\bpay\b|pricing|plan_change", _I),
     "Customer pays or is billed"),
    (re.compile(r"approv|review_request|sign_?off", _I), "An approval workflow"),
    (re.compile(r"booking|reservation|appointment|schedul", _I), "Customer books or reserves"),
    (re.compile(r"sign_?up|register|registration|onboard", _I), "A new user signs up"),
    (re.compile(r"transfer|wallet|withdraw|deposit|ledger", _I), "A user moves money"),
]

MIGRATION_PATHS = ("**/migrations/**", "**/migrate/**", "**/alembic/versions/**", "**/*.sql", "**/db/migrate/**",
                   "**/flyway/**", "**/liquibase/**")


class ManualQAPolicyError(ValueError):
    pass


@dataclass
class Rule:
    id: str
    label: str
    level: str
    why: str
    all_facts: list[str] = field(default_factory=list)
    any_facts: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)       # change facts already in the assessment (routes, openapi)
    area: str = ""                                       # "critical": also needs a critical business area
    min_evidence: int = 1
    template: str = ""


@dataclass
class Policy:
    rules: list[Rule]
    ignore: list[str]
    templates: dict[str, list[dict]]


_RULE_KEYS = {"id", "label", "level", "why", "all_facts", "any_facts", "flags", "area", "min_evidence", "template"}


def load_policy(path: Path | None = None) -> Policy | None:
    """The QA policy, or None when the file does not exist (then there is no `manual_qa`)."""
    p = path or QA_FILE
    if not p.is_file():
        return None
    data = tomllib.loads(p.read_text(encoding="utf-8"))
    if data.get("schema") != 1:
        raise ManualQAPolicyError(f"{p.name}: schema must be 1")
    unknown = set(data) - {"schema", "rule", "ignore", "template"}
    if unknown:
        raise ManualQAPolicyError(f"{p.name}: unknown keys {sorted(unknown)}")
    templates: dict[str, list[dict]] = {}
    for name, t in (data.get("template") or {}).items():
        items = (t or {}).get("what_to_test") if isinstance(t, dict) else None
        if not isinstance(items, list) or not all(isinstance(i, dict) and i.get("scenario") and i.get("expected")
                                                  for i in items):
            raise ManualQAPolicyError(f"{p.name}: template {name} needs what_to_test = [{{scenario, expected}}]")
        templates[name] = [{"scenario": str(i["scenario"]), "expected": str(i["expected"])} for i in items]
    rules, ids = [], set()
    for r in data.get("rule") or []:
        rid = str(r.get("id", ""))
        if not rid or r.get("level") not in LEVELS[1:]:
            raise ManualQAPolicyError(f"{p.name}: rule {rid or '?'} needs an id and level consider|required")
        if rid in ids:
            raise ManualQAPolicyError(f"{p.name}: rule id {rid} is used twice")
        ids.add(rid)
        bad = set(r) - _RULE_KEYS
        if bad:
            raise ManualQAPolicyError(f"{p.name}: rule {rid}: unknown keys {sorted(bad)}")
        for k in ("all_facts", "any_facts", "flags"):
            if k in r and not isinstance(r[k], list):
                raise ManualQAPolicyError(f"{p.name}: rule {rid}: {k} must be a list")
        facts = list(r.get("all_facts") or []) + list(r.get("any_facts") or [])
        if not facts and not r.get("flags"):
            raise ManualQAPolicyError(f"{p.name}: rule {rid} has no condition")
        unknown_facts = [f for f in facts if f not in EVIDENCE and f not in ("qa.dependency_major", "qa.ui_change")]
        if unknown_facts:
            raise ManualQAPolicyError(f"{p.name}: rule {rid}: unknown facts {unknown_facts}")
        if r.get("area", "") not in ("", "critical"):
            raise ManualQAPolicyError(f"{p.name}: rule {rid}: area must be \"critical\" or absent")
        tpl = str(r.get("template", ""))
        if tpl and tpl not in templates:
            raise ManualQAPolicyError(f"{p.name}: rule {rid}: unknown template {tpl}")
        rules.append(Rule(rid, str(r.get("label", "")), r["level"], str(r.get("why", "")),
                          [str(x) for x in r.get("all_facts") or []], [str(x) for x in r.get("any_facts") or []],
                          [str(x) for x in r.get("flags") or []], str(r.get("area", "")),
                          int(r.get("min_evidence", 1)), tpl))
    ign = (data.get("ignore") or {}).get("paths") or []
    if not isinstance(ign, list):
        raise ManualQAPolicyError(f"{p.name}: ignore.paths must be a list")
    return Policy(rules, [str(x).lower() for x in ign], templates)


def _glob(path: str, patterns) -> bool:
    low = path.lower()
    return any(fnmatch.fnmatchcase(low, g) or (g.startswith("**/") and fnmatch.fnmatchcase(low, g[3:]))
               for g in patterns)


def _kinds(path: str) -> set[str]:
    p = PurePosixPath(path.lower())
    ext = p.suffix
    out = set()
    if ext in UI_EXT or p.name.endswith(".blade.php"):
        out.add("ui")
    if ext in CODE_EXT:
        out.add("code")
    if ext in CONFIG_EXT or p.name.startswith(".env") or p.name.startswith("settings"):
        out.add("config")
    if _glob(path, MIGRATION_PATHS):
        out.add("migration")
    return out


def changed_lines(f: FilePatch) -> list[tuple[int, str]]:
    """(new-file line number, text) of every added and removed line; a removed line gets the new-file line it was
    removed at."""
    out, new = [], None
    for ln in f.text.split("\n"):
        m = _HUNK.match(ln)
        if m:
            new = int(m.group(2))
            continue
        if new is None or ln.startswith(("+++", "---")):
            continue
        if ln.startswith("+"):
            out.append((new, ln[1:]))
            new += 1
        elif ln.startswith("-"):
            out.append((new, ln[1:]))
        elif ln.startswith(" ") or ln == "":
            new += 1
    return out


_COMMENT = re.compile(r"^\s*(#|//|/\*|\*|<!--|--\s)")
_IMPORT = re.compile(r"^\s*(import\b|from\s+\S+\s+import\b|export\s+\*|require\(|use\s|using\s|package\s|@import\b|#include)")
_STRING = re.compile(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`")


def _code_only(text: str) -> str:
    """The line without the contents of its string literals (a word inside a string is not behaviour)."""
    return _STRING.sub('""', text)


# Facts read on the code of a line only (string contents removed); the others also look inside strings (markup,
# SQL in a migration, translation keys).
_CODE_ONLY = {"qa.workflow", "qa.calculation", "qa.validation", "qa.runtime_config"}


def evidence(change: Change, ignore: list[str] | None = None) -> list[dict]:
    """Every piece of QA evidence on the change's changed lines: {fact, file, line, text}."""
    out = []
    for f in change.files:
        path = f.path
        if not path or f.binary or (ignore and _glob(path, ignore)):
            continue
        kinds = _kinds(path)
        if not kinds:
            continue
        ui_lines = []
        for line, text in changed_lines(f):
            if not text.strip() or _COMMENT.match(text):
                continue
            code = _code_only(text)
            for fact, (pat, where) in EVIDENCE.items():
                if kinds & where and pat.search(code if fact in _CODE_ONLY else text):
                    out.append({"fact": fact, "file": path, "line": line, "text": text.strip()[:160]})
            if "ui" in kinds and not _IMPORT.match(text) and len(text.strip()) > 2:
                ui_lines.append((line, text))
        if len(ui_lines) >= 2:                                # C1: a visible screen changed (not one stray line)
            out.append({"fact": "qa.ui_change", "file": path, "line": ui_lines[0][0], "text": ui_lines[0][1].strip()[:160]})
        for d in dependency_changes(f):                       # C6: a major version change of a runtime dependency
            old, new = str(d.get("from", "")), str(d.get("version", ""))
            mo, mn = re.match(r"\D*(\d+)", old), re.match(r"\D*(\d+)", new)
            if d.get("change") in ("upgraded", "downgraded") and mo and mn and mo.group(1) != mn.group(1):
                out.append({"fact": "qa.dependency_major", "file": path, "line": None,
                            "text": f"{d['name']} {old} -> {new}"})
    return out


def _journey(path: str, texts: list[str]) -> tuple[str, bool]:
    """The journey a change touches: a critical one named from the path or changed lines, else none."""
    hay = " ".join([path] + texts)
    for pat, name in CRITICAL_AREAS:
        if pat.search(hay):
            return name, True
    return "", False


def triage(assessment: dict, change: Change, policy: Policy | None = None) -> dict | None:
    """`manual_qa` for a change (None when there is no QA policy). Reads only the change and the facts flags of the
    assessment; never its risk, categories or verdict."""
    pol = policy if policy is not None else load_policy()
    if pol is None:
        return None
    ev = evidence(change, pol.ignore)
    flags = set((assessment.get("facts") or {}).get("flags") or [])
    by_file: dict[str, list[dict]] = {}
    for e in ev:
        by_file.setdefault(e["file"], []).append(e)

    level, reasons, candidates = "none", [], []
    for rule in pol.rules:
        hits = []                                      # (file, evidence of this rule in that file)
        for path, items in by_file.items():
            mine = [e for e in items if e["fact"] in rule.all_facts + rule.any_facts]
            have = {e["fact"] for e in mine}
            if rule.all_facts and not set(rule.all_facts) <= have:
                continue
            if not mine or len(mine) < rule.min_evidence:
                continue
            journey, critical = _journey(path, [e["text"] for e in mine])
            if rule.area == "critical" and not critical:
                continue
            hits.append((path, mine, journey))
        if rule.flags and flags & set(rule.flags):      # a change fact the engine already found (routes, openapi)
            have = {h[0] for h in hits}
            hits += [(f.path, [], _journey(f.path, [])[0]) for f in change.files
                     if f.path and f.path not in have and not _glob(f.path, pol.ignore)
                     and _kinds(f.path) & {"code", "ui", "config"}][:2]
        if not hits:
            continue
        if LEVELS.index(rule.level) > LEVELS.index(level):
            level = rule.level
        reasons.append({"rule": rule.id, "label": rule.label, "level": rule.level, "why": rule.why})
        for path, mine, journey in hits:
            fp = next((x for x in change.files if x.path == path), None)
            lines = sorted({e["line"] for e in mine if e.get("line")})
            first = lines[0] if lines else None
            fn = _function_of(fp, first) if fp and first else ""
            name = journey or (f"The feature behind {fn}" if fn else f"The part of the app behind {PurePosixPath(path).name}")
            scen = [{"scenario": s["scenario"].replace("{journey}", name).replace("{where}", fn or path),
                     "expected": s["expected"].replace("{journey}", name).replace("{where}", fn or path)}
                    for s in pol.templates.get(rule.template, [])][:MAX_SCENARIOS]
            span = f"{lines[0]}-{lines[-1]}" if len(lines) > 1 and lines[-1] - lines[0] <= 40 else (str(first) if first else "")
            candidates.append((LEVELS.index(rule.level), len(mine), {
                "file": path, "lines": span, "function": fn, "journey": name, "why": rule.why,
                "what_to_test": scen, "rule": rule.id}))

    seen, hotspots = set(), []
    for _lv, _n, h in sorted(candidates, key=lambda c: (-c[0], -c[1], c[2]["file"])):   # rank first, then cap
        key = (h["file"], h["journey"])
        if key in seen:
            continue
        seen.add(key)
        hotspots.append(h)
        if len(hotspots) >= MAX_HOTSPOTS:
            break
    return {"level": level, "reasons": reasons, "hotspots": hotspots}
