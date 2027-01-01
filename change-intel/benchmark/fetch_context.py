"""Fetch the code around each case's change (plan step 10): the NEW side of every changed source file, from the
case's GitHub commit, into `<case>/context/<path>`. The engine shows the model the enclosing function of each changed
block from these files (`Change.context_dir`); rule signals and Semgrep never read them.

    uv run python benchmark/fetch_context.py --split dev            # fetch what is missing
    uv run python benchmark/fetch_context.py --split dev --check    # report only

Only cases whose `source_url` is a GitHub commit. The case patch is the commit's diff (fix cases) or its reverse
(reversed fixes), so the NEW side is the commit itself or its parent: both are fetched and the one whose lines match
every added line of the patch at the hunk's position is kept. A file that matches neither is skipped (no context is
better than wrong context). Lockfiles, generated, minified, binary and very large files are skipped.
"""

from __future__ import annotations

import argparse
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from benchlib import load_cases  # noqa: E402
from change_intel.change import split_diff  # noqa: E402
from change_intel.context import CODE_EXT, SKIP_FILE, hunks_match  # noqa: E402

COMMIT = re.compile(r"^https://github\.com/([\w.-]+)/([\w.-]+)/commit/([0-9a-f]{7,40})")
MAX_BYTES = 300_000


def _get(url: str) -> bytes | None:
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=30) as r:      # noqa: S310 (fixed https host)
                return r.read(MAX_BYTES + 1)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
        except (urllib.error.URLError, TimeoutError):
            pass
        time.sleep(2 ** attempt)
    return None


def source_commit(case) -> tuple[str, str, str] | None:
    m = re.search(r'^source_url\s*=\s*"([^"]+)"', (case.dir / "case.toml").read_text(encoding="utf-8"), re.M)
    hit = COMMIT.match(m.group(1)) if m else None
    return hit.groups() if hit else None


def wanted(path: str) -> bool:
    return PurePosixPath(path).suffix.lower() in CODE_EXT and not SKIP_FILE.search(path)


def fetch_case(case, check: bool = False) -> tuple[int, int]:
    """(files with context, files tried) for one case."""
    src = source_commit(case)
    if not src:
        return 0, 0
    owner, repo, sha = src
    out = case.dir / "context"
    files = [f for f in split_diff(case.patch_text()) if f.status != "deleted" and not f.binary and wanted(f.path)]
    got = 0
    for f in files:
        dest = out / f.path
        if dest.exists():
            got += 1
            continue
        if check:
            continue
        for ref in (sha, f"{sha}~1"):
            raw = _get(f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{f.path}")
            if raw is None or len(raw) > MAX_BYTES or b"\0" in raw[:8000]:
                continue
            text = raw.decode("utf-8", "replace")
            if hunks_match(f.text, text):
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(text, encoding="utf-8", newline="")
                got += 1
                break
    return got, len(files)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--split", default="dev", choices=["dev", "holdout", "holdout2", "holdout3", "holdout4", "holdout5", "holdout6", "holdout7",
                                                              "holdout8", "holdout9", "dev_open", "dev_open2", "all"])
    ap.add_argument("--case", action="append", default=[])
    ap.add_argument("--check", action="store_true", help="report what is there, fetch nothing")
    a = ap.parse_args(argv)
    cases = load_cases(split=None if a.split == "all" else a.split, ids=a.case or None)
    with_src = with_ctx = files_got = files_tried = 0
    for c in cases:
        if not source_commit(c):
            continue
        with_src += 1
        got, tried = fetch_case(c, a.check)
        files_got += got
        files_tried += tried
        with_ctx += got > 0
        print(f"{c.id}: {got}/{tried} files", flush=True)
    print(f"{len(cases)} cases, {with_src} with a GitHub commit, {with_ctx} with context; "
          f"files {files_got}/{files_tried}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
