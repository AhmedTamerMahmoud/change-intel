"""Run a SAST tool on the files a change touched and keep only findings on the lines it added.

    python ci/sast/changed_scan.py --repo . --base origin/main --head HEAD --include "**/*.py" \
        --report reports/bandit.sarif -- bandit -q -f sarif -o @OUT@ @FILES@

Everything after `--` is the tool command, run without a shell in --repo. Tokens (not {...}, so the
catalogue placeholder check ignores them):
  @FILES@  replaced by the changed files matching --include, as ./relative/paths (so a file called
           `-name.py` is never read as an option); at most 200 per run, in batches
  @DIRS@   replaced by the distinct folders of those files
  @OUT@    replaced by a temporary SARIF path per batch; the batches are merged into --report

Changed files: `git diff --name-only --diff-filter=ACMR base head` (deleted files are skipped).
Added lines: `git diff -U0 base head`. A SARIF result is kept only when it lies in a changed file and
its region overlaps an added line.

Limitation: a finding whose reported line was not edited is missed (for example a changed call whose
tool reports the line of the function definition above it). The whole-repo scan belongs to the
nightly job; `sast_semgrep` and `sast_semgrep_deep` use Semgrep's own baseline comparison.

Tool exit codes: 0 and 1 both mean "it ran" (bandit, semgrep and most linters exit 1 on findings); what
counts is the SARIF the tool wrote. Any other code, a missing tool or an unreadable SARIF is an error.

Exit codes: 0 no new findings (or no matching files), 1 new findings, 2 tool crash / bad input.
Standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import unquote

BATCH = 200
_REF = re.compile(r"[0-9A-Za-z._/~^][0-9A-Za-z._/~^-]{0,199}")  # never starts with "-"
_HUNK = re.compile(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "vendor"}


def glob_regex(pattern: str) -> re.Pattern:
    """Glob -> regex on POSIX relative paths (same rules as ci/run_test.py)."""
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif pattern.startswith("**", i):
            out += ".*"
            i += 2
        elif pattern[i] == "*":
            out += "[^/]*"
            i += 1
        elif pattern[i] == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(pattern[i])
            i += 1
    return re.compile(out + r"\Z")


def git(repo: str, *args: str) -> bytes:
    proc = subprocess.run(["git", "-C", repo, "-c", "core.quotepath=off", *args], capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:2])} failed: {proc.stderr.decode('utf-8', 'replace').strip()}")
    return proc.stdout


def changed_files(repo: str, base: str, head: str, includes: list[str]) -> list[str]:
    raw = git(repo, "diff", "--name-only", "-z", "--diff-filter=ACMR", base, head, "--")
    regs = [glob_regex(p) for p in includes]
    files = [p.decode("utf-8", "replace") for p in raw.split(b"\0") if p]
    return [f for f in files if any(r.match(f) for r in regs) and not (set(f.split("/")[:-1]) & SKIP_DIRS)]


def added_lines(repo: str, base: str, head: str) -> dict[str, set[int]]:
    """{path: set of line numbers added or changed in head}."""
    text = git(repo, "diff", "-U0", "--no-color", "--no-ext-diff", "--src-prefix=a/", "--dst-prefix=b/",
               base, head, "--").decode("utf-8", "replace")
    out: dict[str, set[int]] = {}
    current: str | None = None
    for line in text.splitlines():
        if line.startswith("+++ "):
            path = line[4:].split("\t")[0]
            current = path[2:] if path.startswith("b/") else None
        elif current and (m := _HUNK.match(line)):
            start, count = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
            out.setdefault(current, set()).update(range(start, start + count))
    return out


def _uri_to_rel(uri: str, repo: Path) -> str:
    u = unquote(uri)
    if u.startswith("file://"):
        u = u[len("file://"):]
        if re.match(r"^/[A-Za-z]:", u):
            u = u[1:]
    p = Path(u)
    if p.is_absolute():
        try:
            p = p.resolve().relative_to(repo.resolve())
        except ValueError:
            return u.replace("\\", "/")
    s = p.as_posix()
    return s[2:] if s.startswith("./") else s


def filter_sarif(sarif: dict, repo: Path, added: dict[str, set[int]]) -> list[dict]:
    """Runs of `sarif` with only the results on added lines."""
    runs = []
    for run in sarif.get("runs", []) or []:
        kept = []
        for res in run.get("results", []) or []:
            for loc in res.get("locations", []) or []:
                phys = loc.get("physicalLocation", {})
                uri = phys.get("artifactLocation", {}).get("uri")
                region = phys.get("region", {})
                start = region.get("startLine")
                if not uri or not isinstance(start, int):
                    continue
                end = region.get("endLine") if isinstance(region.get("endLine"), int) else start
                lines = added.get(_uri_to_rel(uri, repo), set())
                if any(start <= n <= end for n in lines):
                    kept.append(res)
                    break
        runs.append({**run, "results": kept})
    return runs


def merge_runs(all_runs: list[list[dict]]) -> dict:
    """One SARIF document; results of batches from the same tool are joined into a single run."""
    merged: dict[str, dict] = {}
    for runs in all_runs:
        for run in runs:
            name = run.get("tool", {}).get("driver", {}).get("name", "tool")
            if name in merged:
                merged[name]["results"].extend(run.get("results", []))
            else:
                merged[name] = {**run, "results": list(run.get("results", []))}
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": list(merged.values())}


def build_command(template: list[str], files: list[str], out: str) -> list[str]:
    rel = ["./" + f for f in files]
    dirs = sorted({"./" + (f.rsplit("/", 1)[0] if "/" in f else ".") for f in files})
    argv: list[str] = []
    for a in template:
        if a == "@FILES@":
            argv += rel
        elif a == "@DIRS@":
            argv += dirs
        else:
            argv.append(a.replace("@OUT@", out))
    return argv


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="SAST tool on changed files, new findings only")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--base", required=True)
    ap.add_argument("--head", required=True)
    ap.add_argument("--include", action="append", required=True, help="glob of files to scan (repeatable)")
    ap.add_argument("--report", required=True, help="merged SARIF output")
    ap.add_argument("--ok-exit", type=int, action="append", default=None,
                    help="tool exit codes that mean it ran (default 0 and 1)")
    ap.add_argument("--timeout", type=float, default=900)
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    args = ap.parse_args(argv)

    template = args.cmd[1:] if args.cmd[:1] == ["--"] else args.cmd
    if not template or "@OUT@" not in " ".join(template):
        print("error: give the tool command after `--`, with @OUT@ for its SARIF output", file=sys.stderr)
        return 2
    for ref in (args.base, args.head):
        if not _REF.fullmatch(ref):
            print(f"error: bad git ref {ref!r}", file=sys.stderr)
            return 2
    ok = set(args.ok_exit) if args.ok_exit else {0, 1}
    repo = Path(args.repo).resolve()
    try:
        files = changed_files(str(repo), args.base, args.head, args.include)
        added = added_lines(str(repo), args.base, args.head) if files else {}
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report = Path(args.report)
    report.parent.mkdir(parents=True, exist_ok=True)
    if not files:
        report.write_text(json.dumps(merge_runs([])) + "\n", encoding="utf-8")
        print(f"no changed files match {args.include}: nothing to scan")
        return 0

    all_runs, total = [], 0
    with tempfile.TemporaryDirectory() as tmp:
        for n in range(0, len(files), BATCH):
            batch = files[n:n + BATCH]
            out = str(Path(tmp) / f"batch{n // BATCH}.sarif")
            cmd = build_command(template, batch, out)
            print(f"$ {cmd[0]} ... ({len(batch)} files)", flush=True)
            try:
                proc = subprocess.run(cmd, cwd=repo, timeout=args.timeout)
            except FileNotFoundError:
                print(f"error: {cmd[0]}: not installed", file=sys.stderr)
                return 2
            except subprocess.TimeoutExpired:
                print(f"error: {cmd[0]} timed out", file=sys.stderr)
                return 2
            if proc.returncode not in ok:
                print(f"error: {cmd[0]} exited with {proc.returncode}", file=sys.stderr)
                return 2
            try:
                sarif = json.loads(Path(out).read_text(encoding="utf-8"))
                runs = filter_sarif(sarif, repo, added)
            except (OSError, ValueError, AttributeError) as exc:
                print(f"error: no usable SARIF from {cmd[0]}: {exc}", file=sys.stderr)
                return 2
            total += sum(len(r["results"]) for r in runs)
            all_runs.append(runs)
    report.write_text(json.dumps(merge_runs(all_runs), indent=1) + "\n", encoding="utf-8")
    print(f"{total} new finding(s) on added lines in {len(files)} changed file(s)")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
