"""New-package check: vet dependencies that a change ADDS (and versions it moves to) before they land.

    python ci/deps/new_packages.py --repo . --base origin/main --head HEAD [--report r.json]
    python ci/deps/new_packages.py --diff change.patch

Which packages: the engine's change facts (src/change_intel/facts.py) read from the diff: added direct
dependencies get every check; upgraded/downgraded ones get the version checks.

Checks, from the public deps.dev API (no key) and the npm registry:
  FAIL  package not found in its registry        typo, typosquat or dependency-confusion risk
  FAIL  chosen version has known advisories      (GHSA / PYSEC / OSV ids)
  FAIL  package first published < 30 days ago    brand-new packages are a common malware vector
  WARN  chosen version published < 7 days ago    hijacked releases are usually caught within days
  WARN  npm install-time scripts                 preinstall / install / postinstall run on install
  WARN  version is deprecated / no source repo / OpenSSF Scorecard below 4

Exit codes: 0 no FAIL (warnings allowed), 1 at least one FAIL, 2 error (bad input, network down).
Standard library only.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ENGINE_SRC = Path(__file__).resolve().parents[2] / "src"
DEPSDEV = "https://api.deps.dev/v3"
NPM = "https://registry.npmjs.org"
SYSTEMS = {"PYPI": "pypi", "NPM": "npm", "GO": "go", "MAVEN": "maven", "CARGO": "cargo", "RUBYGEMS": "rubygems"}
NEW_PACKAGE_DAYS = 30
NEW_VERSION_DAYS = 7
MIN_SCORECARD = 4.0


class NotFound(Exception):
    pass


def http_json(url: str, timeout: float = 20.0):
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "change-intel-new-packages"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https hosts)
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise NotFound(url) from None
        raise


def _q(s: str) -> str:
    return urllib.parse.quote(s, safe="")


def _parse_time(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def exact_version(spec: str) -> str | None:
    """'==2.1.0' / '2.1.0' / 'v1.4.2' / '^1.2.3' -> a concrete version to look up; ranges -> None."""
    s = (spec or "").strip().strip('"').strip("'")
    for op in ("===", "==", "="):
        if s.startswith(op):
            return s[len(op):].strip() or None
    if s[:1] in "^~" and s[1:2].isdigit():
        return None  # a range: check the registry's default version instead
    if s[:1].isdigit() or (s[:1] == "v" and s[1:2].isdigit()):
        return s if not any(c in s for c in "<>*, |") else None
    return None


def check_package(dep: dict, fetch=http_json, now: datetime | None = None) -> dict:
    """One dependency -> {"package", "version", "findings": [{"level", "check", "message"}], "info"}."""
    now = now or datetime.now(timezone.utc)
    eco, name = dep["ecosystem"], dep["name"]
    out = {"ecosystem": eco, "package": name, "change": dep["change"], "requested": dep.get("version", ""),
           "file": dep.get("file", ""), "version": None, "findings": [], "info": {}}

    def find(level, check, message):
        out["findings"].append({"level": level, "check": check, "message": message})

    system = SYSTEMS.get(eco)
    if system is None:
        find("info", "unsupported", f"{eco} is not covered by deps.dev; not checked")
        return out
    try:
        pkg = fetch(f"{DEPSDEV}/systems/{system}/packages/{_q(name)}")
    except NotFound:
        find("fail", "not_found", f"{name} does not exist in {eco}: typo, typosquat or dependency confusion?")
        return out
    versions = pkg.get("versions") or []
    published = [t for t in (_parse_time(v.get("publishedAt")) for v in versions) if t]
    if dep["change"] == "added" and published:
        age = (now - min(published)).days
        out["info"]["package_age_days"] = age
        if age < NEW_PACKAGE_DAYS:
            find("fail", "new_package", f"{name} was first published {age} day(s) ago")

    ver = exact_version(dep.get("version", ""))
    if ver is None:
        default = next((v for v in versions if v.get("isDefault")), versions[-1] if versions else None)
        ver = (default or {}).get("versionKey", {}).get("version")
        out["info"]["version_from"] = "registry default (range in the manifest)"
    out["version"] = ver
    if not ver:
        find("warn", "no_version", f"no version of {name} found to check")
        return out
    try:
        v = fetch(f"{DEPSDEV}/systems/{system}/packages/{_q(name)}/versions/{_q(ver)}")
    except NotFound:
        find("fail", "version_not_found", f"{name} {ver} does not exist in {eco}")
        return out

    adv = [a.get("id") for a in v.get("advisoryKeys") or [] if a.get("id")]
    if adv:
        shown = ", ".join(adv[:8]) + (f" (+{len(adv) - 8} more)" if len(adv) > 8 else "")
        find("fail", "advisories", f"{name} {ver} has {len(adv)} known advisory(ies): {shown}")
    vt = _parse_time(v.get("publishedAt"))
    if vt is not None and (now - vt).days < NEW_VERSION_DAYS:
        find("warn", "new_version", f"{name} {ver} was published {(now - vt).days} day(s) ago")
    if v.get("isDeprecated"):
        find("warn", "deprecated", f"{name} {ver} is deprecated: {v.get('deprecatedReason') or 'no reason given'}")

    if dep["change"] == "added":
        repo = next((p["projectKey"]["id"] for p in v.get("relatedProjects") or []
                     if p.get("relationType") == "SOURCE_REPO" and p.get("projectKey", {}).get("id")), None)
        if repo is None:
            find("warn", "no_source_repo", f"{name} links no source repository")
        else:
            out["info"]["source_repo"] = repo
            try:
                proj = fetch(f"{DEPSDEV}/projects/{_q(repo)}")
                score = (proj.get("scorecard") or {}).get("overallScore")
                out["info"]["scorecard"] = score
                if isinstance(score, (int, float)) and score < MIN_SCORECARD:
                    find("warn", "low_scorecard", f"{repo} OpenSSF Scorecard {score} (< {MIN_SCORECARD})")
            except NotFound:
                pass
        if eco == "NPM":
            try:
                meta = fetch(f"{NPM}/{_q(name).replace('%40', '@')}/{_q(ver)}")
                hooks = sorted(k for k in (meta.get("scripts") or {}) if k in ("preinstall", "install", "postinstall"))
                if hooks:
                    find("warn", "install_scripts", f"{name} {ver} runs {', '.join(hooks)} scripts on install")
            except NotFound:
                pass
    return out


def changed_dependencies(args) -> list[dict]:
    sys.path.insert(0, str(ENGINE_SRC))
    from change_intel.change import Change  # noqa: E402
    from change_intel.facts import extract  # noqa: E402
    if args.diff:
        change = Change.from_diff(args.diff)
    else:
        change = Change.from_git(args.repo, args.base, args.head)
    deps = extract(change)["deps"]
    return [*deps["added"], *deps["upgraded"], *deps["downgraded"], *deps["changed"]]


def render(results: list[dict]) -> str:
    if not results:
        return "new-package check: no added or changed dependencies"
    lines = []
    for r in results:
        head = f"{r['ecosystem']} {r['package']} {r['version'] or r['requested']} ({r['change']}, {r['file']})"
        lines.append(head)
        for f in r["findings"]:
            lines.append(f"  {f['level'].upper():5} {f['check']}: {f['message']}")
        if not r["findings"]:
            lines.append("  ok")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default=".")
    ap.add_argument("--base")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--diff", help="read the change from a unified diff instead of git")
    ap.add_argument("--report", help="write the JSON report here")
    args = ap.parse_args(argv)
    if not args.diff and not args.base:
        ap.error("give --base (and --head) or --diff")
    try:
        deps = changed_dependencies(args)
        results = [check_package(d) for d in deps]
    except (OSError, urllib.error.URLError, ValueError) as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    failed = sum(1 for r in results for f in r["findings"] if f["level"] == "fail")
    report = {"checked": len(results), "failed": failed,
              "warnings": sum(1 for r in results for f in r["findings"] if f["level"] == "warn"),
              "results": results}
    if args.report:
        Path(args.report).write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print(render(results))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
