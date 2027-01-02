"""Live challenge: run the engine on a security fix published days ago, that nobody on the team has seen.

For the management demo (docs/archive/management-demo.md): management picks one advisory from a fresh list, the engine
assesses its fix commit live, then the advisory is revealed next to the verdict. Not the benchmark: nothing is tuned
on what it shows (accuracy plan, rule 3).

    uv run python demo/live_challenge.py candidates [--days 5] [--limit 12]
    uv run python demo/live_challenge.py run GHSA-xxxx-xxxx-xxxx [--model ...]
    uv run python demo/live_challenge.py run https://github.com/<owner>/<repo>/commit/<sha> [--model ...]

`candidates` lists reviewed GitHub advisories from OSV published in the last N days that link a fix commit on
github.com, from projects that appear nowhere in the benchmark, with at most --max-lines changed lines (code files).
`run` fetches the fix commit's diff and assesses it with the default CI models. **The engine gets only the diff**: no
advisory title, no commit message, no PR text, so the answer cannot be read from the text. The advisory is printed
after the verdict, for comparison. Needs network access to osv.dev, storage.googleapis.com and github.com, and
OPENROUTER_API_KEY for a model run (about $0.002 per run; --model none runs the rules only, free).
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
import time
import tomllib
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
CASES = PROJECT / "benchmark" / "cases"
ECOSYSTEMS = ("PyPI", "npm", "Go", "Maven", "crates.io", "Packagist", "NuGet", "RubyGems")
DEFAULT_MODEL = "openrouter:google/gemma-4-31b-it+openrouter:qwen/qwen3.8-27b+openrouter:qwen/qwen4-35b-a3b"
UA = {"User-Agent": "change-intel-live-challenge"}
COMMIT = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/commit/([0-9a-f]{7,40})$")
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|testdata|fixtures?)(/|$)|(_test\.go|\.test\.[jt]sx?|\.spec\.[jt]sx?"
                       r"|_spec\.rb|Test\.java|Tests?\.cs)$|(^|/)test_[^/]*\.py$", re.I)
DOC_PATH = re.compile(r"\.(md|rst|txt|adoc)$|(^|/)(CHANGELOG|CHANGES|HISTORY|NEWS)[^/]*$|(^|/)docs?/", re.I)


def get(url: str, timeout: int = 30) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
        return r.read()


def benchmark_projects() -> set[str]:
    """owner/repo of every benchmark case (all splits), lower-case."""
    seen = set()
    for f in CASES.glob("*/case.toml"):
        d = tomllib.loads(f.read_text(encoding="utf-8"))
        for v in (d.get("project", ""), d.get("source_url", "")):
            m = re.search(r"github\.com/([^/\s]+/[^/\s]+)", v) if "github.com" in v else None
            seen.add((m.group(1) if m else v).lower().removesuffix(".git"))
    return seen


def fix_commits(vuln: dict) -> list[str]:
    urls = []
    for r in vuln.get("references", []):
        u = r.get("url", "").split("#")[0].rstrip("/")
        if COMMIT.match(u) and u not in urls:
            urls.append(u)
    return urls


def code_diff(diff: str) -> tuple[str, int]:
    """The diff without test, doc and changelog files, and its number of changed lines."""
    keep, changed = [], 0
    for part in re.split(r"(?=^diff --git )", diff, flags=re.M):
        m = re.match(r"diff --git a/(\S+) b/(\S+)", part)
        if not m or TEST_PATH.search(m.group(2)) or DOC_PATH.search(m.group(2)):
            continue
        keep.append(part)
        changed += sum(1 for ln in part.splitlines()
                       if ln[:1] in ("+", "-") and not ln.startswith(("+++", "---")))
    return "".join(keep), changed


def fetch_diff(commit_url: str) -> str:
    return get(commit_url + ".diff", timeout=60).decode("utf-8", "replace")


def osv(vid: str) -> dict:
    return json.loads(get(f"https://api.osv.dev/v1/vulns/{vid}"))


# ---------------------------------------------------------------------------------------------------- candidates
def candidates(days: int, limit: int, max_lines: int) -> list[dict]:
    since = datetime.now(timezone.utc) - timedelta(days=days)
    known = benchmark_projects()
    ids: dict[str, str] = {}
    for eco in ECOSYSTEMS:
        try:
            rows = csv.reader(io.StringIO(get(
                f"https://osv-vulnerabilities.storage.googleapis.com/{eco}/modified_id.csv").decode()))
        except OSError as exc:
            print(f"  (skipped {eco}: {exc})", file=sys.stderr)
            continue
        for modified, vid in rows:                        # newest first
            stamp = datetime.strptime(modified[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
            if stamp < since:   # modified time; an advisory published in the window was modified in it too
                break
            if vid.startswith("GHSA-"):
                ids.setdefault(vid, eco)
    out, seen_repos = [], set()
    for vid, eco in ids.items():
        try:
            v = osv(vid)
        except OSError:
            continue
        pub = datetime.fromisoformat(v.get("published", "1970-01-01T00:00:00Z").replace("Z", "+00:00"))
        spec = v.get("database_specific", {})
        if pub < since or not spec.get("github_reviewed") or v.get("withdrawn"):
            continue
        commits = fix_commits(v)
        if not commits:
            continue
        owner, repo, _sha = COMMIT.match(commits[0]).groups()
        slug = f"{owner}/{repo}".lower()
        if slug in known or slug in seen_repos:
            continue
        try:
            _code, n = code_diff(fetch_diff(commits[0]))
        except OSError:
            continue
        if not 0 < n <= max_lines:
            continue
        seen_repos.add(slug)
        out.append({"id": vid, "ecosystem": eco, "published": pub.strftime("%Y-%m-%d"),
                    "severity": spec.get("severity", "?"), "project": f"{owner}/{repo}", "lines": n,
                    "commit": commits[0], "summary": v.get("summary", "")})
        if len(out) >= limit:
            break
    return sorted(out, key=lambda c: c["published"], reverse=True)


# ---------------------------------------------------------------------------------------------------- run
def run(target: str, model: str) -> int:
    advisory = None
    if target.startswith("GHSA-"):
        advisory = osv(target)
        commits = fix_commits(advisory)
        if not commits:
            print(f"{target} links no github.com fix commit", file=sys.stderr)
            return 1
        commit = commits[0]
    elif COMMIT.match(target.rstrip("/")):
        commit = target.rstrip("/")
    else:
        print("give a GHSA id or a https://github.com/<owner>/<repo>/commit/<sha> URL", file=sys.stderr)
        return 2
    diff, n = code_diff(fetch_diff(commit))
    if not diff:
        print("the commit changes only tests or docs", file=sys.stderr)
        return 1
    sys.path.insert(0, str(PROJECT / "src"))
    from change_intel import assess_with_meta   # noqa: E402

    print(f"Assessing {commit}\n  {n} changed code lines; the engine sees the diff only (no title, no message)\n")
    t0 = time.monotonic()
    a, meta = assess_with_meta({"diff_text": diff, "id": "live-challenge", "description": ""}, model=model)
    took = time.monotonic() - t0
    cats = ", ".join(c["name"] for c in a["categories"]) or "none"
    unc = ", ".join(u["name"] for u in a.get("unconfirmed_areas") or [])
    print("=" * 78)
    print(f"RISK: {a['risk_level'].upper()}   change type: {a.get('change_type', '-')}   "
          f"human review: {'yes' if a['human_review'] else 'no'}")
    print(f"Security areas: {cats}" + (f"   (also checked: {unc})" if unc else ""))
    print(f"\n{a['explanation']}\n")
    for c in a["categories"][:3]:
        for e in c.get("evidence", [])[:2]:
            print(f"  evidence: {e.get('file', '')}:{e.get('lines', '')}  {e.get('why', '')[:110]}")
    tests = [t["id"] for t in a["tests"]["added"]]
    print(f"\nTests added on top of the baseline: {', '.join(tests) or 'none'}")
    cost = (meta.get("usage") or {}).get("cost_usd") or 0
    print(f"Model: {a['model']}   time {took:.0f} s   cost ${cost:.4f}   errors: {'; '.join(a['errors']) or 'none'}")
    print("=" * 78)
    if advisory:
        spec = advisory.get("database_specific", {})
        print(f"\nTHE ADVISORY (revealed after the verdict): {advisory['id']}  severity {spec.get('severity', '?')}  "
              f"published {advisory.get('published', '')[:10]}")
        print(f"  {advisory.get('summary', '')}")
        print(f"  CWE: {', '.join(spec.get('cwe_ids', [])) or '-'}   https://github.com/advisories/{advisory['id']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("candidates", help="list fresh advisories with a fix commit, from projects not in the benchmark")
    c.add_argument("--days", type=int, default=5)
    c.add_argument("--limit", type=int, default=12)
    c.add_argument("--max-lines", type=int, default=400)
    c.add_argument("--json", action="store_true")
    r = sub.add_parser("run", help="assess one advisory's fix commit (GHSA id or commit URL)")
    r.add_argument("target")
    r.add_argument("--model", default=DEFAULT_MODEL)
    args = ap.parse_args(argv)
    if args.cmd == "run":
        return run(args.target, args.model)
    found = candidates(args.days, args.limit, args.max_lines)
    if args.json:
        print(json.dumps(found, indent=1))
        return 0
    print(f"{len(found)} fresh advisories (last {args.days} days, projects not in the benchmark):\n")
    for i, f in enumerate(found, 1):
        print(f"{i:2}. {f['id']}  {f['published']}  {f['severity']:<8} {f['ecosystem']:<9} {f['project']}  "
              f"({f['lines']} lines)\n    {f['summary'][:100]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
