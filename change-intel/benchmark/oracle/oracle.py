"""Plan step 22.1: which real commits make a security tool report something new?

    uv run python benchmark/oracle/oracle.py run --tool bandit --work DIR [--project netbox] [--json OUT]
    uv run python benchmark/oracle/oracle.py whole --tool semgrep --work DIR --project healthchecks --sample 6

`run` scans every version of every changed file once (by blob), before and after each commit of selection.toml, and
subtracts: a **positive** is a commit after which a finding (rule + severity + its code, whitespace and position ignored)
occurs more often over the changed files than before. Code moved between the files of one commit is therefore not new.
A version the tool could not parse makes its commits `incomplete`: they are counted apart, never as "nothing found".

`whole` checks that this shortcut is valid: it scans the whole repository before and after a sample of commits and
compares the introduced findings. `sealed` projects need --open-sealed (22.5, once). Nothing from the projects is executed.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures as cf
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKIP = re.compile(r"(^|/)(tests?|testing|__tests__|spec|cypress|e2e|migrations|versions|node_modules|vendor|third_party|"
                  r"static/lib|dist|build)/|(^|/)(test_[^/]*|conftest)\.py$|[._-](test|spec|stories)\.[jt]sx?$|\.min\.js$|\.d\.ts$")
EXT = {"bandit": (".py",), "semgrep": (".py", ".js", ".jsx", ".mjs", ".ts", ".tsx")}
RULE_DIRS = ("python", "javascript", "typescript")
ZERO = "0" * 40
ORDER = ("LOW", "MEDIUM", "HIGH")
SEMGREP_SEVERITY = {"INFO": "LOW", "WARNING": "MEDIUM", "ERROR": "HIGH", "LOW": "LOW", "MEDIUM": "MEDIUM",
                    "HIGH": "HIGH", "CRITICAL": "HIGH"}


def git(repo: Path, *args: str, data: bytes | None = None) -> bytes:
    r = subprocess.run(["git", "-C", str(repo), *args], input=data, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)[:80]}: {r.stderr.decode(errors='replace').strip()[-300:]}")
    return r.stdout


def fetch(work: Path, p: dict, commits: int) -> Path:
    """A blobless shallow clone up to the fixed head; file contents are fetched later, only those needed."""
    repo = work / "repos" / p["repo"].split("/")[1]
    if not (repo / ".git").is_dir():
        repo.mkdir(parents=True)
        git(repo, "init", "-q")
        git(repo, "remote", "add", "origin", f"https://github.com/{p['repo']}")
        git(repo, "config", "remote.origin.promisor", "true")
        git(repo, "config", "remote.origin.partialclonefilter", "blob:none")
    if subprocess.run(["git", "-C", str(repo), "cat-file", "-e", p["head"]], capture_output=True).returncode != 0:
        git(repo, "fetch", "-q", "--no-tags", "--filter=blob:none", f"--depth={commits + 1}", "origin", p["head"])
    return repo


def parse_raw(raw: str, exts: tuple[str, ...]) -> list[dict]:
    """`git log --raw` -> [{commit, files: [(old blob, new blob, path)]}] with only the files the tool reads."""
    out: list[dict] = []
    for ln in raw.split("\n"):
        if ln.startswith("@"):
            out.append({"commit": ln[1:], "files": []})
        elif ln.startswith(":") and out:
            meta, _, path = ln.partition("\t")
            mode_old, mode_new, old, new, _status = meta[1:].split(" ")[:5]
            if path.endswith(exts) and not SKIP.search(path) and not {"120000", "160000"} & {mode_old, mode_new}:
                out[-1]["files"].append((old, new, path))
    return [c for c in out if c["files"]]


def history(repo: Path, head: str, commits: int, exts: tuple[str, ...]) -> list[dict]:
    shallow = set((repo / ".git" / "shallow").read_text().split()) if (repo / ".git" / "shallow").is_file() else set()
    raw = git(repo, "-c", "core.quotePath=false", "log", "--first-parent", "-m", "--raw", "--no-abbrev", "--no-renames",
              f"-{commits}", "--format=@%H", head).decode("utf-8", "replace")
    return [c for c in parse_raw(raw, exts) if c["commit"] not in shallow]     # a cut commit has no parent to compare


def blobs(repo: Path, shas: list[str], dest: Path, suffix: dict[str, str]) -> None:
    todo = [s for s in shas if not (dest / s[:2] / (s + suffix[s])).is_file()]
    if not todo:
        return
    for i in range(0, len(todo), 4000):        # one request for many files instead of one each
        git(repo, "-c", "fetch.negotiationAlgorithm=noop", "fetch", "-q", "--no-tags", "--no-write-fetch-head",
            "--recurse-submodules=no", "--filter=blob:none", "--stdin", "origin", data="\n".join(todo[i:i + 4000]).encode())
    data, pos = git(repo, "cat-file", "--batch", data=("\n".join(todo) + "\n").encode()), 0
    for s in todo:
        end = data.index(b"\n", pos)
        size = int(data[pos:end].split()[2])
        f = dest / s[:2] / (s + suffix[s])
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(data[end + 1:end + 1 + size])
        pos = end + 1 + size + 1


def norm(code: str) -> str:
    return re.sub(r"\s+", "", code)[:400]


def scan(tool: str, sel: dict, targets: Path, rules: Path | None, jobs: int) -> tuple[dict, set]:
    """(file stem or path -> Counter of findings, files the tool could not read)."""
    found: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    bad: set[str] = set()
    key = lambda p: str(Path(p).resolve().relative_to(targets.resolve()))  # noqa: E731

    def lines(path: str, a: int, b: int) -> str:
        text = Path(path).read_text(encoding="utf-8", errors="replace").split("\n")
        return "\n".join(text[a - 1:b])

    if tool == "bandit":
        dirs = sorted(d for d in targets.iterdir() if d.is_dir() and d.name != ".git")
        groups = [g for g in (dirs[i::jobs] for i in range(jobs)) if g]
        loose = [str(f) for f in targets.glob("*.py")]

        def one(paths: list) -> dict:
            r = subprocess.run(["uvx", "--from", f"bandit=={sel['bandit']}", "bandit", "-q", "-f", "json", "-r",
                                *map(str, paths)], capture_output=True)
            if r.returncode not in (0, 1):
                raise RuntimeError("bandit: " + r.stderr.decode(errors="replace")[-400:])
            return json.loads(r.stdout)
        with cf.ThreadPoolExecutor(jobs) as ex:
            for rep in ex.map(one, groups + ([loose] if loose else [])):
                bad |= {key(e["filename"]) for e in rep["errors"]}
                for x in rep["results"]:
                    rng = x["line_range"]
                    found[key(x["filename"])][(x["test_id"], x["issue_severity"],
                                               norm(lines(x["filename"], min(rng), max(rng))))] += 1
    else:
        out = targets.parent / f"semgrep-{targets.name}.json"
        cmd = ["uvx", "--from", f"semgrep=={sel['semgrep']}", "semgrep", "scan", "--metrics", "off",
               "--disable-version-check", "--no-git-ignore", "--quiet", "--json", "--output", str(out), "-j", str(jobs),
               "--max-target-bytes", "2000000", "--timeout", "10", "--config", str(rules), str(targets)]
        r = subprocess.run(cmd, capture_output=True, env={**os.environ, "SEMGREP_ENABLE_VERSION_CHECK": "0"})
        if r.returncode not in (0, 1) or not out.is_file():
            raise RuntimeError("semgrep: " + (r.stderr or r.stdout).decode(errors="replace")[-600:])
        rep = json.loads(out.read_text(encoding="utf-8"))
        bad |= {key(e["path"]) for e in rep.get("errors", []) if e.get("path")}
        for x in rep["results"]:
            rule = x["check_id"].rsplit(".", 1)[-1]
            found[key(x["path"])][(rule, SEMGREP_SEVERITY.get(x["extra"]["severity"], "MEDIUM"),
                                   norm(lines(x["path"], x["start"]["line"], x["end"]["line"])))] += 1
    return found, bad


def semgrep_rules(work: Path, sel: dict) -> Path:
    """The security rules of the pinned semgrep-rules commit, for the three languages (tests and other categories out)."""
    dest = work / f"rules-{sel['semgrep_rules_commit'][:10]}"
    if (dest / ".done").is_file():
        return dest
    src = work / "semgrep-rules"
    if not (src / ".git").is_dir():
        src.mkdir(parents=True, exist_ok=True)
        git(src, "init", "-q")
    git(src, "fetch", "-q", "--depth=1", sel["semgrep_rules"], sel["semgrep_rules_commit"])
    git(src, "checkout", "-q", "-f", "FETCH_HEAD")
    for d in RULE_DIRS:
        for f in (src / d).rglob("*.y*ml"):
            text = f.read_text(encoding="utf-8")
            if ".test." in f.name or not re.search(r"^\s*category:\s*security\s*$", text, re.M):
                continue
            to = dest / f.relative_to(src)
            to.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(f, to)
    (dest / ".done").touch()
    return dest


def introduced(commit: dict, found: dict, name) -> collections.Counter:
    before, after = collections.Counter(), collections.Counter()
    for old, new, path in commit["files"]:
        before += found.get(name(old, path), collections.Counter()) if old != ZERO else collections.Counter()
        after += found.get(name(new, path), collections.Counter()) if new != ZERO else collections.Counter()
    return after - before


def worst(findings) -> str:
    return max((s for _r, s, _c in findings), key=lambda s: ORDER.index(s) if s in ORDER else 1)


def upper(misses_zero_of: int) -> float | None:
    """One-sided 95% upper bound on a rate after 0 events in n (exact)."""
    return None if not misses_zero_of else round(1 - 0.05 ** (1 / misses_zero_of), 4)


def run_project(tool: str, sel: dict, p: dict, work: Path, rules: Path | None, jobs: int) -> dict:
    repo = fetch(work, p, sel["commits"])
    hist = history(repo, p["head"], sel["commits"], EXT[tool])
    suffix = {s: Path(path).suffix for c in hist for o, n, path in c["files"] for s in (o, n) if s != ZERO}
    dest = work / "blobs" / repo.name / tool
    blobs(repo, sorted(suffix), dest, suffix)
    found, bad = scan(tool, sel, dest, rules, jobs)
    name = lambda sha, _path: f"{sha[:2]}/{sha}{suffix[sha]}"  # noqa: E731
    commits = []
    for c in hist:
        new = introduced(c, found, name)
        inc = any(s != ZERO and name(s, "") in bad for o, n, _p in c["files"] for s in (o, n))
        commits.append({"commit": c["commit"], "files": len(c["files"]), "incomplete": inc,
                        "new": sorted([*k, v] for k, v in new.items())})
    return {"repo": p["repo"], "split": p["split"], "head": p["head"], "tool": tool, "commits": commits}


def summary(r: dict) -> dict:
    c = r["commits"]
    pos = [x for x in c if x["new"]]
    sev = collections.Counter(worst([tuple(n[:3]) for n in x["new"]]) for x in pos)
    return {"repo": r["repo"], "commits": len(c), "incomplete": sum(x["incomplete"] for x in c), "positives": len(pos),
            "worst_severity": {k: sev.get(k, 0) for k in ORDER},
            "top_rules": collections.Counter(n[0] for x in pos for n in x["new"]).most_common(6)}


def whole(tool: str, sel: dict, p: dict, work: Path, rules: Path | None, jobs: int, sample: int) -> dict:
    """Whole-repository scans before / after a fixed sample: half positives, half others, evenly spread over history."""
    base = run_project(tool, sel, p, work, rules, jobs)
    repo, rows = work / "repos" / p["repo"].split("/")[1], []
    pos, neg = [c for c in base["commits"] if c["new"]], [c for c in base["commits"] if not c["new"]]
    spread = lambda xs, n: [xs[i * len(xs) // n] for i in range(min(n, len(xs)))]  # noqa: E731
    for c in spread(pos, (sample + 1) // 2) + spread(neg, sample // 2):
        got = []
        for rev in (c["commit"] + "^1", c["commit"]):
            tree = work / "whole" / "tree"
            shutil.rmtree(tree, ignore_errors=True)
            tree.mkdir(parents=True)
            names = [n for n in git(repo, "-c", "core.quotePath=false", "ls-tree", "-r", rev).decode().split("\n")
                     if n and n.split("\t")[1].endswith(EXT[tool]) and not SKIP.search(n.split("\t")[1])
                     and n.startswith("100")]
            sha = {n.split("\t")[1]: n.split()[2] for n in names}
            suffix = {s: Path(f).suffix for f, s in sha.items()}
            store = work / "blobs" / repo.name / "whole"
            blobs(repo, sorted(suffix), store, suffix)
            for f, s in sha.items():
                (tree / f).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(store / s[:2] / (s + suffix[s]), tree / f)
            found, _bad = scan(tool, sel, tree, rules, jobs)
            got.append(sum(found.values(), collections.Counter()))
        new = sorted([*k, v] for k, v in (got[1] - got[0]).items())
        rows.append({"commit": c["commit"], "changed_files_run": c["new"], "whole_repository_run": new, "equal": new == c["new"]})
    return {"repo": p["repo"], "tool": tool, "sample": rows, "equal": sum(r["equal"] for r in rows), "of": len(rows)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("action", choices=["run", "whole"])
    ap.add_argument("--tool", choices=list(EXT), required=True)
    ap.add_argument("--work", type=Path, required=True, help="folder for clones and file versions (about 1 GB)")
    ap.add_argument("--split", choices=["tune", "sealed"], default="tune")
    ap.add_argument("--open-sealed", action="store_true", help="required for the sealed projects (22.5, once)")
    ap.add_argument("--project", help="only this project (repository name)")
    ap.add_argument("--sample", type=int, default=6)
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2)))
    ap.add_argument("--json", type=Path)
    a = ap.parse_args(argv)
    if a.split == "sealed" and not a.open_sealed:
        print("error: the sealed projects are run once, in step 22.5; pass --open-sealed", file=sys.stderr)
        return 2
    sel = tomllib.loads((HERE / "selection.toml").read_text(encoding="utf-8"))
    todo = [p for p in sel["projects"] if p["split"] == a.split and a.project in (None, p["repo"].split("/")[1])]
    if not todo:
        print("error: no such project in this split", file=sys.stderr)
        return 2
    rules = semgrep_rules(a.work, sel) if a.tool == "semgrep" else None
    out = []
    for p in todo:
        if a.action == "whole":
            r = whole(a.tool, sel, p, a.work, rules, a.jobs, a.sample)
            print(f"{p['repo']} {a.tool}: changed files = whole repository on {r['equal']} of {r['of']} commits", flush=True)
        else:
            r = run_project(a.tool, sel, p, a.work, rules, a.jobs)
            print(json.dumps(summary(r)), flush=True)
        out.append(r)
    if a.json:
        a.json.write_text(json.dumps(out, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
