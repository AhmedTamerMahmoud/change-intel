"""Create a benchmark case from a public GitHub commit.

    uv run python benchmark/new_case.py https://github.com/OWNER/REPO/commit/SHA \
        --kind cve_fix --id cve-2024-12345-short-name [--advisory GHSA-...] [--cve CVE-...] \
        [--split dev|holdout] [--reverse] [--only PATH ...] [--drop-tests]

Fetches only that commit (and its parent) with git into a temporary folder, writes
cases/<id>/change.patch and a case.toml with TODO labels for a human to fill in. --reverse stores
the reversed diff (a change that re-introduces what the commit fixed). Public repos only; never
point this at customer code.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from benchlib import CASES_DIR, ID_RE, KINDS, MAX_CHANGED_LINES, SPLITS, changed_lines, parse_patch  # noqa: E402

URL_RE = re.compile(r"^https://github\.com/([\w.-]+)/([\w.-]+)/commit/([0-9a-f]{40})$")
TEST_DOC_RE = re.compile(r"(^|/)(tests?|__tests__|spec|testdata|docs?|\.changeset)(/|$)|_test\.go$|\.test\.[jt]sx?$|"
                         r"Tests?\.java$|CHANGELOG|CHANGES|README|\.(md|rst|adoc|txt)$", re.I)


def git(cwd: Path, *args: str) -> str:
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8")
    if r.returncode:
        raise SystemExit(f"git {' '.join(args)} failed: {r.stderr.strip()}")
    return r.stdout


def toml_str(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ") + '"'


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("url", help="https://github.com/OWNER/REPO/commit/<40-char sha>")
    ap.add_argument("--id", required=True)
    ap.add_argument("--kind", required=True, choices=KINDS)
    ap.add_argument("--split", default="dev", choices=SPLITS)
    ap.add_argument("--advisory", default="")
    ap.add_argument("--cve", default="")
    ap.add_argument("--reverse", action="store_true", help="store the reversed diff (direction = introduce)")
    ap.add_argument("--only", nargs="*", default=None, help="keep only these paths")
    ap.add_argument("--drop-tests", action="store_true", help="drop test, doc and changelog files")
    ap.add_argument("--cases-dir", type=Path, default=CASES_DIR)
    args = ap.parse_args(argv)

    m = URL_RE.match(args.url)
    if not m:
        ap.error("url must look like https://github.com/OWNER/REPO/commit/<40-char sha>")
    if not ID_RE.match(args.id):
        ap.error("id: lowercase letters, digits, '-' or '.'")
    owner, repo, sha = m.groups()
    out = args.cases_dir / args.id
    if out.exists():
        ap.error(f"{out} already exists")

    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        git(d, "init", "-q")
        git(d, "remote", "add", "origin", f"https://github.com/{owner}/{repo}")
        git(d, "fetch", "-q", "--filter=blob:none", "--depth=2", "origin", sha)
        subject = git(d, "log", "-1", "--format=%s", sha).strip()
        files = [line.split("\t")[-1] for line in git(d, "diff", "--numstat", f"{sha}^1", sha).splitlines() if line]
        if args.only:
            files = [f for f in files if f in args.only]
        if args.drop_tests or args.reverse:
            files = [f for f in files if not TEST_DOC_RE.search(f)]
        if not files:
            raise SystemExit("no files left to store")
        a, b = (sha, f"{sha}^1") if args.reverse else (f"{sha}^1", sha)
        patch = git(d, "diff", "--no-color", "--no-ext-diff", a, b, "--", *files)
    if not args.reverse:
        patch = f"From {sha}\nSubject: {subject}\n\n" + patch
    n = changed_lines(parse_patch(patch))
    if n > MAX_CHANGED_LINES:
        raise SystemExit(f"{n} changed lines (limit {MAX_CHANGED_LINES}); use --only or --drop-tests")

    lines = [f"id = {toml_str(args.id)}", f"kind = {toml_str(args.kind)}", f"split = {toml_str(args.split)}",
             f"project = {toml_str(f'{owner}/{repo}')}", f"source_url = {toml_str(args.url)}",
             f"title = {toml_str('TODO neutral PR title' if args.reverse else subject)}"]
    if args.kind == "cve_fix":
        lines.append(f"direction = {toml_str('introduce' if args.reverse else 'fix')}")
    if args.advisory:
        lines.append(f"advisory = {toml_str(args.advisory)}")
    if args.cve:
        lines.append(f"cve = {toml_str(args.cve)}")
    relevant = args.kind in ("cve_fix", "planted")
    lines += ["", "[labels]", f"security_relevant = {'true' if relevant else 'false'}",
              "categories = []  # TODO", f"risk_level = {toml_str('medium' if relevant else 'none')}  # TODO",
              "required_tests = []  # TODO: catalogue rule, see README", 'notes = "TODO"', "",
              "[labels.pentest]", 'level = "TODO"  # none | consider | required, see README', ""]
    out.mkdir(parents=True)
    (out / "change.patch").write_text(patch, encoding="utf-8", newline="\n")
    (out / "case.toml").write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print(f"wrote {out} ({len(files)} files, {n} changed lines). Fill in the TODO labels, then run validate.py.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
