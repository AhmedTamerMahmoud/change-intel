"""Render the pull request comment (Markdown) from assessment.json.

    python ci/render_comment.py --assessment assessment.json [--catalogue policy/tests.toml]
                                [--run-url URL] [--review-environment security-review]
                                [--out comment.md]

The tests shown are the ones CI will run (ci_common.select_tests: baseline ∪ policy matches ∪
engine-listed tests that exist), so the comment and the matrix always agree.

Everything inside assessment.json that came from the change or the model (explanation, evidence,
file names, reasons, signal messages, errors) is untrusted text. It is escaped so it cannot inject
HTML, links, images, @mentions, issue cross-references or break the tables, and it is shortened.
GitHub caps a comment at 65,536 characters; the output stays below MAX_CHARS.
"""

from __future__ import annotations

import argparse
import html
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import (  # noqa: E402
    Catalogue, load_assessment, load_catalogue, risk_rank, select_tests, unconfirmed_names,
)

MARKER = "<!-- change-intel:pr-comment -->"
MAX_CHARS = 60000
RISK_ICON = {"none": "⚪", "low": "🟢", "medium": "🟡", "high": "🟠", "critical": "🔴"}
ZWSP = "​"

_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+!|~>])")
_MENTION = re.compile(r"@(?=[A-Za-z0-9])")
_ISSUE_REF = re.compile(r"(?<![\w&])#(?=\d)")
_URL_SCHEME = re.compile(r"(?i)\b(https?|ftp|file|javascript|data|mailto)(:)")
_WWW = re.compile(r"(?i)\b(www)(\.)")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f‪-‮⁦-⁩]")


def esc(text: object, limit: int = 500, inline: bool = True) -> str:
    """Make untrusted text inert in GitHub Markdown.

    HTML is escaped; Markdown punctuation is backslash-escaped (no links, images, emphasis, code
    or table breaks); @mentions and #123 references get a zero-width space so nobody is pinged and
    no cross-reference is created; bare URLs are defanged (no autolink); bidi/control characters are
    removed. inline=True also folds newlines into spaces (for table cells and list items)."""
    s = "" if text is None else str(text)
    s = _CONTROL.sub("", s)
    if inline:
        s = re.sub(r"\s+", " ", s).strip()
    if len(s) > limit:
        s = s[: limit - 1].rstrip() + "…"
    s = html.escape(s, quote=False)
    s = _MD_SPECIAL.sub(r"\\\1", s)
    s = _MENTION.sub("@" + ZWSP, s)
    s = _ISSUE_REF.sub("#" + ZWSP, s)
    s = _URL_SCHEME.sub(lambda m: m.group(1) + ZWSP + m.group(2), s)
    s = _WWW.sub(lambda m: m.group(1) + ZWSP + m.group(2), s)
    return s


def esc_block(text: object, limit: int = 2000) -> str:
    """Multi-line untrusted text as a Markdown blockquote (each line escaped)."""
    s = "" if text is None else str(text)
    if len(s) > limit:
        s = s[: limit - 1].rstrip() + "…"
    lines = [esc(line, limit=limit, inline=True) for line in s.splitlines()] or [""]
    return "\n".join(f"> {line}" if line else ">" for line in lines)


def code(test_id: str) -> str:
    """Catalogue ids are trusted, but only ever printed if they match the id shape."""
    return f"`{test_id}`" if re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", test_id) else esc(test_id, 80)


def render(a: dict | None, cat: Catalogue, *, problems: list[str] | None = None, run_url: str = "",
           review_environment: str = "security-review") -> str:
    problems = list(problems or [])
    a = a if isinstance(a, dict) else {}
    sel = select_tests(cat, a)
    risk = sel.risk
    review = bool(a.get("human_review", True)) or bool(problems) or risk_rank(risk) >= risk_rank("high")
    icon = RISK_ICON.get(risk, "⚪")
    model = a.get("model") or "none"
    out: list[str] = [MARKER]

    title = f"## {icon} Security change intelligence: **{risk.upper()}** risk"
    if review:
        title += " · human review required"
    out.append(title)
    out.append("")
    if problems:
        out.append("> [!WARNING]")
        out.append("> The assessment was missing or invalid, so CI fell back to the baseline plus "
                   "policy tests and requires a human reviewer.")
        out.append("")

    relevant = a.get("security_relevant")
    out += [
        "| Risk | Deterministic floor | Security relevant | Categories | Model |",
        "|---|---|---|---|---|",
        "| {} {} | {} | {} | {} | {} |".format(
            icon, risk, esc(a.get("deterministic_floor", "none"), 20),
            "yes" if relevant else ("no" if relevant is False else "unknown"),
            ", ".join(sel.categories) or "—", esc(model, 60)),
        "",
    ]

    if a.get("explanation"):
        out += ["### What this change does to security", "", esc_block(a.get("explanation"), 2000), ""]

    cats = [c for c in a.get("categories") or [] if isinstance(c, dict)]
    if cats:
        out += ["### Categories", "", "| Category | Confidence | Evidence |", "|---|---|---|"]
        for c in cats[:15]:
            ev = []
            for e in (c.get("evidence") or [])[:4]:
                if isinstance(e, dict):
                    where = esc(e.get("file", ""), 120)
                    if e.get("lines"):
                        where += f":{esc(e.get('lines'), 20)}"
                    ev.append(f"{where} — {esc(e.get('why', ''), 200)}" if e.get("why") else where)
            conf = c.get("confidence")
            conf_s = f"{conf:.2f}" if isinstance(conf, (int, float)) and not isinstance(conf, bool) else "—"
            out.append(f"| {esc(c.get('name'), 40)} | {conf_s} | {'<br>'.join(ev) or '—'} |")
        out.append("")
    unc = unconfirmed_names(a)
    if unc:
        out += ["Also checked (unconfirmed): " + ", ".join(esc(u, 40) for u in unc)
                + " (precaution: their tests run, the area is not asserted).", ""]

    out += ["### Security tests for this change", ""]
    out.append("**Baseline (always run, cannot be removed):** " + ", ".join(code(t) for t in sel.baseline))
    out.append("")
    if sel.added:
        out += ["**Added for this change:**", "", "| Test | Tool | Why | Typical runtime |", "|---|---|---|---|"]
        for tid in sel.added:
            t = cat.tests[tid]
            out.append(f"| {code(tid)} | {esc(t.tool, 40)} | {esc(sel.reasons.get(tid, ''), 300)} | "
                       f"{esc(t.raw.get('expected_runtime', '—'), 60)} |")
        out.append("")
    else:
        out += ["No extra tests: the baseline covers this change.", ""]
    if sel.dropped:
        out.append("Ignored test ids that are not in the catalogue: " +
                   ", ".join(esc(d, 80) for d in sel.dropped[:10]))
        out.append("")

    out += ["### Human review", ""]
    if review:
        why = []
        if risk_rank(risk) >= risk_rank("high"):
            why.append(f"risk is {risk}")
        if problems or a.get("errors"):
            why.append("the model output or assessment had errors")
        if not why:
            why.append("the engine asked for it")
        out.append(f"**Required** ({'; '.join(why)}). A member of the `{esc(review_environment, 60)}` "
                   "environment's reviewers must approve the *human-review* job before the gate passes.")
    else:
        out.append("Not required: the change keeps the fast path once the tests above pass.")
    out.append("")

    signals = [s for s in a.get("signals") or [] if isinstance(s, dict)]
    if signals:
        out += [f"<details><summary>Deterministic signals ({len(signals)})</summary>", "",
                "| Source | Rule | Where | Category | Min risk | Message |", "|---|---|---|---|---|---|"]
        for s in signals[:40]:
            where = esc(s.get("file", ""), 120)
            if s.get("line") is not None:
                where += f":{esc(s.get('line'), 10)}"
            out.append(f"| {esc(s.get('source'), 20)} | {esc(s.get('id'), 60)} | {where} | "
                       f"{esc(s.get('category'), 30)} | {esc(s.get('min_risk'), 10)} | {esc(s.get('message'), 200)} |")
        if len(signals) > 40:
            out.append(f"\n…and {len(signals) - 40} more in the assessment artifact.")
        out += ["", "</details>", ""]

    errs = [*problems, *[e for e in a.get("errors") or []]]
    if errs:
        out += [f"<details><summary>Errors ({len(errs)})</summary>", ""]
        out += [f"- {esc(e, 300)}" for e in errs[:20]]
        out += ["", "</details>", ""]

    foot = ("<sub>The AI can only add tests or raise risk; baseline scans always run. "
            f"Change: {esc(a.get('change_id', '?'), 100)}")
    if run_url and re.fullmatch(r"https://[A-Za-z0-9._/-]+", run_url):
        foot += f" · [workflow run]({run_url})"
    out.append(foot + "</sub>")

    text = "\n".join(out) + "\n"
    if len(text) > MAX_CHARS:
        text = text[: MAX_CHARS - 200] + "\n\n…(truncated; see the assessment artifact)\n"
    return text


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Render the PR comment from assessment.json")
    ap.add_argument("--assessment", required=True)
    ap.add_argument("--catalogue")
    ap.add_argument("--run-url", default="")
    ap.add_argument("--review-environment", default="security-review")
    ap.add_argument("--out", help="write here instead of stdout")
    args = ap.parse_args(argv)
    cat = load_catalogue(args.catalogue)
    a, problems = load_assessment(args.assessment)
    text = render(a, cat, problems=problems, run_url=args.run_url,
                  review_environment=args.review_environment)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
