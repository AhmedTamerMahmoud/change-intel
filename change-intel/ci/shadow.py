"""Shadow mode of job selection (accuracy-plan step 22.4): which chosen jobs could not have found anything new?

    python ci/shadow.py --catalogue CLIENT_CATALOGUE --repo . --base BASE --head HEAD --out shadow.json

For each catalogue job whose profile has a tool contract (policy/contracts/<profile>.json, src/change_intel/tool_contracts.py)
this asks the contract about the change and writes "skip" or "run" with the reason. **By default information only:** `decide`
runs what it runs without this file and copies the answers to decision.json, and the pull request comment shows them next to
what the job really found. Only with `settings.contracts = "choose"` in the client's catalogue are such jobs not chosen (ci/decide.py),
and the gate then accepts the skip only when decide's fingerprint vouches for this file. The scripts look for `shadow.json` next to
the assessment.

A contract describes the tool's own rules in one version; a client's custom rules or plugins are not in it. The answer is "run"
whenever anything is unknown or fails, and when the check takes longer than --time-limit seconds per job: the rules are regular
expressions run over the pull request's text, so a crafted file could make one very slow. Exit 0 also then; nothing here may
fail the pipeline. Standard library only; the change is read with git and never executed.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import multiprocessing
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import safe_console  # noqa: E402
from client_catalogue import ClientCatalogue, load  # noqa: E402

NAME = "shadow.json"
MAX_FILES = 1000
MAX_BYTES = 1_000_000          # one side of one file
UNREADABLE = "\0"              # tool_contracts: "this file cannot be read", so the tool runs


def contracts_module():
    """tool_contracts.py loaded by itself: importing the engine package would need its dependencies (httpx, ...)."""
    name = "change_intel_tool_contracts"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(
            name, Path(__file__).resolve().parents[1] / "src" / "change_intel" / "tool_contracts.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module              # dataclasses look their module up there
        spec.loader.exec_module(module)
    return sys.modules[name]


def git(repo: str, *args: str, data: bytes | None = None) -> bytes:
    r = subprocess.run(["git", "-C", repo, *args], input=data, capture_output=True, timeout=60)
    if r.returncode:
        raise RuntimeError(f"git {args[0]}: " + r.stderr.decode("utf-8", "replace").strip()[-200:])
    return r.stdout


def changed_files(repo: str, base: str, head: str) -> list[tuple[str, str | None, str | None]]:
    """(path, old text, new text); None = absent on that side. A renamed file is a deleted and a new one, as in the
    measurement (benchmark/oracle), so all of its code is looked at."""
    raw = git(repo, "diff", "--raw", "-z", "--no-abbrev", "--no-renames", "--no-ext-diff", base, head, "--")
    parts = raw.decode("utf-8", "surrogateescape").split("\0")
    rows = []
    for meta, path in zip(parts[0::2], parts[1::2]):
        mode_old, mode_new, old, new = meta.lstrip(":").split(" ")[:4]
        if "160000" in (mode_old, mode_new):
            raise RuntimeError("a submodule changed")
        rows.append((path, old, new))
    if not rows:                   # wrong commits, not a change that nothing could find
        raise RuntimeError("no file differs between the two commits")
    if len(rows) > MAX_FILES:
        raise RuntimeError(f"{len(rows)} changed files (limit {MAX_FILES})")
    shas = sorted({s for _p, o, n in rows for s in (o, n) if s.strip("0")})
    sizes = {}
    for ln in git(repo, "cat-file", "--batch-check", data="\n".join(shas).encode()).decode().splitlines() if shas else []:
        f = ln.split()
        sizes[f[0]] = int(f[2]) if len(f) == 3 and f[1] == "blob" else -1
    small = [s for s in shas if 0 <= sizes.get(s, -1) <= MAX_BYTES]
    out, pos, text = git(repo, "cat-file", "--batch", data="\n".join(small).encode()) if small else b"", 0, {}
    for s in small:
        start = out.index(b"\n", pos) + 1
        text[s] = out[start:start + sizes[s]].decode("utf-8", "replace")
        pos = start + sizes[s] + 1
    side = lambda s: None if not s.strip("0") else text.get(s, UNREADABLE)  # noqa: E731
    return [(p, side(o), side(n)) for p, o, n in rows]


def _ask(conn, tool: str, folder: str | None, files: list) -> None:
    tool_contracts = contracts_module()
    a = tool_contracts.could_report(tool_contracts.load(tool, Path(folder) if folder else None), files)
    conn.send(("run" if a.run else "skip", a.reasons))


def ask(tool: str, folder: str | None, files: list, limit: float) -> tuple[str, list[str]]:
    """The contract's answer, in a process of its own that is stopped after `limit` seconds."""
    here, there = multiprocessing.Pipe(duplex=False)
    p = multiprocessing.Process(target=_ask, args=(there, tool, folder, files), daemon=True)
    p.start()
    there.close()
    try:
        if not here.poll(limit):
            return "run", [f"the check took longer than {limit:g} s"]
        return here.recv()
    except EOFError:
        return "run", ["the check failed"]
    finally:
        p.kill()
        p.join()


def shadow(cat: ClientCatalogue, repo: str, base: str, head: str, limit: float = 30, folder: str | None = None) -> dict:
    tool_contracts = contracts_module()
    jobs, files, problem = {}, None, ""
    for jid in cat.optional:                                      # the baseline always runs: nothing to ask
        tool = cat.jobs[jid].profile
        contract = tool_contracts.load(tool, Path(folder) if folder else None) if tool else None
        if contract is None:
            continue
        if files is None and not problem:
            try:
                files = changed_files(repo, base, head)
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                problem = f"the change could not be read: {exc}"[:300]
        would, reasons = ("run", [problem]) if problem else ask(tool, folder, files, limit)
        jobs[jid] = {"would": would, "reasons": [str(r)[:300] for r in reasons[:5]], "tool": contract.tool,
                     "version": contract.version}
    return {"schema": 1, "jobs": jobs}


def read(assessment_path: str | Path, handover: dict[str, str] | None = None) -> dict[str, dict]:
    """job id -> answer, from shadow.json next to the assessment; {} when it is missing, odd or, with `handover`
    (decide's fingerprints), not the file decide wrote."""
    p = Path(assessment_path).parent / NAME
    try:
        raw = p.read_bytes()
        if handover is not None and hashlib.sha256(raw).hexdigest() != handover.get(NAME):
            return {}
        jobs = json.loads(raw)["jobs"]
        return {j: {"would": a["would"], "reasons": [str(r) for r in a["reasons"]], "tool": str(a["tool"]),
                    "version": str(a["version"])}
                for j, a in jobs.items() if a["would"] in ("run", "skip")}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


def main(argv: list[str] | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Which chosen jobs could not have found anything new (information only)")
    ap.add_argument("--catalogue", required=True)
    ap.add_argument("--repo", default=".")
    ap.add_argument("--base", required=True)
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--out", required=True)
    ap.add_argument("--time-limit", type=float, default=30)
    args = ap.parse_args(argv)
    cat = load(args.catalogue)
    if cat.errors:
        print("shadow: the catalogue has problems (decide reports them); nothing written")
        return 0
    res = shadow(cat, args.repo, args.base, args.head, args.time_limit)
    Path(args.out).write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    for jid, a in res["jobs"].items():
        print(f"shadow: {jid}: would {a['would']} ({ascii('; '.join(a['reasons']))[1:-1]})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
