"""Plan step 14.3: advisory replay on real history (rules fixed in README.md before any run).

    python benchmark/step14_3/run.py collect --work DIR      # PR list + clones + public check-run outcomes
    python benchmark/step14_3/run.py assess  --work DIR      # engine on every PR: rules only and the default pair
    python benchmark/step14_3/run.py report  --work DIR [--out benchmark/results/<name>.json]

Needs `gh` (public API only), git, and the engine (`change-intel`; the pair needs OPENROUTER_API_KEY or
change-intel/.env). Every step caches in DIR and can be re-run.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "ci"))

import client_catalogue  # noqa: E402
import decide  # noqa: E402

PROJECTS = {"pypi/warehouse": "pypi-warehouse.toml", "google/osv-scanner": "google-osv-scanner.toml",
            "anchore/syft": "anchore-syft.toml"}
N_PRS = 50
MODELS = {"none": "none", "pair": "openrouter:google/gemma-4-31b-it+openrouter:qwen/qwen3.8-27b"}
RESULT_APP = "github-advanced-security"
LANG_OF = {".py": "python", ".pyi": "python", ".js": "javascript", ".ts": "javascript", ".jsx": "javascript",
           ".tsx": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".go": "go"}


def sh(*args, cwd=None, check=True) -> str:
    p = subprocess.run(args, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(map(str, args))[:200]}: {p.stderr[-500:]}")
    return p.stdout


def gh_json(*args):
    return json.loads(sh("gh", *args))


def slug(repo: str) -> str:
    return repo.replace("/", "-").lower()


# ------------------------------------------------------------------------------------------------- outcomes

def alert_language(path: str) -> str | None:
    p = PurePosixPath(path)
    if ".github/workflows/" in path or p.name in ("action.yml", "action.yaml"):
        return "actions"
    return LANG_OF.get(p.suffix.lower())


def outcomes(repo: str, sha: str) -> dict:
    """{'codeql': {'ran': bool, 'alerts': [paths]}, 'zizmor': {...}, 'osv-scanner': {...}} from public check runs."""
    runs = []
    page = 1
    while True:
        d = gh_json("api", f"repos/{repo}/commits/{sha}/check-runs?per_page=100&page={page}")
        runs += d["check_runs"]
        if len(d["check_runs"]) < 100:
            break
        page += 1
    out = {t: {"ran": False, "alerts": [], "failed_job": False, "titles": []} for t in ("codeql", "zizmor", "osv-scanner")}
    for cr in runs:
        name, app = cr["name"], (cr.get("app") or {}).get("slug")
        title = (cr.get("output") or {}).get("title") or ""
        if app == RESULT_APP and name.lower() in ("codeql", "zizmor", "osv-scanner"):
            o = out[name.lower()]
            o["ran"] = True
            o["titles"].append(title)
            n = (cr.get("output") or {}).get("annotations_count") or 0
            if n or re.search(r"\b\d+ new alert", title):
                ann = gh_json("api", f"repos/{repo}/check-runs/{cr['id']}/annotations?per_page=100")
                o["alerts"] += [a.get("path", "") for a in ann] or ["<unplaced>"]
        elif app == "github-actions":
            low = name.lower()
            tool = "zizmor" if "zizmor" in low else "osv-scanner" if "osv-scan" in low else None
            if tool and cr.get("conclusion") not in (None, "skipped"):
                out[tool]["ran"] = True
                if cr.get("conclusion") == "failure":
                    out[tool]["failed_job"] = True
    return out


def job_found(jid: str, oc: dict) -> str:
    """'found' | 'clean' | 'not run' for one catalogue job (README rules)."""
    if jid.startswith("codeql-"):
        o = oc["codeql"]
        if not o["ran"]:
            return "not run"
        lang = jid.split("-", 1)[1]
        langs = [alert_language(p) for p in o["alerts"]]
        return "found" if any(lg in (lang, None) for lg in langs) else "clean"
    o = oc[jid]
    if not o["ran"]:
        return "not run"
    return "found" if o["alerts"] or o["failed_job"] else "clean"


# ------------------------------------------------------------------------------------------------- steps

def collect(work: Path) -> None:
    for repo in PROJECTS:
        d = work / slug(repo)
        d.mkdir(parents=True, exist_ok=True)
        prs_file = d / "prs.json"
        if not prs_file.exists():
            prs = gh_json("pr", "list", "-R", repo, "--state", "merged", "--limit", str(N_PRS), "--json",
                          "number,title,mergedAt,headRefOid,baseRefName,mergeCommit,author")
            prs.sort(key=lambda p: p["mergedAt"], reverse=True)
            prs_file.write_text(json.dumps(prs[:N_PRS], indent=1), encoding="utf-8")
        prs = json.loads(prs_file.read_text(encoding="utf-8"))
        clone = d / "repo"
        if not (clone / ".git").exists():
            sh("git", "clone", "-q", "--filter=blob:none", "--no-checkout", f"https://github.com/{repo}.git", str(clone))
        for pr in prs:
            n = pr["number"]
            info = d / f"pr-{n}.json"
            if info.exists():
                continue
            sh("git", "fetch", "-q", "origin", f"pull/{n}/head:refs/pr/{n}", pr["mergeCommit"]["oid"], cwd=clone)
            head = pr["headRefOid"]
            base_tip = sh("git", "rev-parse", f"{pr['mergeCommit']['oid']}^1", cwd=clone).strip()
            mb = sh("git", "merge-base", base_tip, head, cwd=clone).strip()
            info.write_text(json.dumps({"number": n, "title": pr["title"], "author": pr["author"]["login"],
                                        "head": head, "merge_base": mb, "outcomes": outcomes(repo, head)},
                                       indent=1), encoding="utf-8")
        print(f"{repo}: {len(prs)} PRs collected")


def assess(work: Path, engine: str) -> None:
    for repo in PROJECTS:
        d = work / slug(repo)
        for info_file in sorted(d.glob("pr-*.json")):
            info = json.loads(info_file.read_text(encoding="utf-8"))
            for key, model in MODELS.items():
                out = d / f"assess-{info['number']}-{key}.json"
                if out.exists():
                    continue
                p = subprocess.run([engine, "assess", "--repo", str(d / "repo"), "--base", info["merge_base"],
                                    "--head", info["head"], "--model", model, "--no-semgrep", "--out", str(out),
                                    "--meta", str(d / f"meta-{info['number']}-{key}.json")],
                                   cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
                if p.returncode != 0 or not out.exists():
                    print(f"  {repo}#{info['number']} {key}: engine failed: {p.stderr[-300:]}")
                    out.with_suffix(".err").write_text(p.stderr, encoding="utf-8")
            print(f"{repo}#{info['number']} assessed")


def report(work: Path, out_path: Path | None) -> None:
    result = {"projects": {}}
    lines = []
    for repo, cat_file in PROJECTS.items():
        d = work / slug(repo)
        cat = client_catalogue.load(HERE / cat_file)
        sif = decide.stands_in_for(cat)
        optional = [j for j in cat.jobs if j not in cat.baseline]
        proj = {"prs": 0, "models": {}}
        infos = [json.loads(f.read_text(encoding="utf-8")) for f in sorted(d.glob("pr-*.json"))]
        proj["prs"] = len(infos)
        ran_by_project = Counter()
        found_by_project = Counter()
        for info in infos:
            for j in cat.jobs:
                st = job_found(j, info["outcomes"])
                ran_by_project[j] += st != "not run"
                found_by_project[j] += st == "found"
        proj["jobs_run_by_project"] = dict(ran_by_project)
        proj["jobs_found_something"] = dict(found_by_project)
        for key in MODELS:
            m = {"assessed": 0, "engine_failures": 0, "cost_usd": 0.0, "fallbacks": 0, "risk": Counter(),
                 "chosen": Counter(), "skipped": Counter(), "skipped_found": [], "skipped_not_run": Counter(),
                 "optional_skipped_per_pr": 0.0}
            skipped_total = 0
            for info in infos:
                f = d / f"assess-{info['number']}-{key}.json"
                if not f.exists():
                    m["engine_failures"] += 1
                    continue
                a = json.loads(f.read_text(encoding="utf-8"))
                meta_f = d / f"meta-{info['number']}-{key}.json"
                meta = json.loads(meta_f.read_text(encoding="utf-8")) if meta_f.exists() else {}
                m["cost_usd"] += float((meta.get("usage") or {}).get("cost_usd") or 0)
                m["fallbacks"] += bool(key != "none" and a.get("errors"))
                m["assessed"] += 1
                m["risk"][a.get("risk_level")] += 1
                chosen = decide.choose(cat, a, sif)
                for j in cat.jobs:
                    if j in chosen:
                        m["chosen"][j] += 1
                        continue
                    m["skipped"][j] += 1
                    skipped_total += 1
                    st = job_found(j, info["outcomes"])
                    if st == "not run":
                        m["skipped_not_run"][j] += 1
                    elif st == "found":
                        m["skipped_found"].append({
                            "pr": info["number"], "title": info["title"], "job": j,
                            "alerts": (info["outcomes"]["codeql"] if j.startswith("codeql-")
                                       else info["outcomes"][j])["alerts"][:10],
                            "risk": a.get("risk_level"), "categories": [c.get("name") for c in a.get("categories", [])],
                            "flags": (a.get("facts") or {}).get("flags", [])})
            m["optional_skipped_per_pr"] = round(skipped_total / m["assessed"], 2) if m["assessed"] else None
            m["cost_usd"] = round(m["cost_usd"], 4)
            for k in ("risk", "chosen", "skipped", "skipped_not_run"):
                m[k] = dict(m[k])
            proj["models"][key] = m
            lines.append(f"== {repo} [{key}] {m['assessed']}/{len(infos)} PRs assessed, fallbacks {m['fallbacks']}, "
                         f"${m['cost_usd']}: optional jobs skipped per PR {m['optional_skipped_per_pr']} of "
                         f"{len(optional)}; skipped {m['skipped']}; skipped and the project did not run it "
                         f"{m['skipped_not_run']}; risk {m['risk']}")
            lines.append(f"   SKIPPED JOBS THAT FOUND SOMETHING: {len(m['skipped_found'])}")
            for s in m["skipped_found"]:
                lines.append(f"     #{s['pr']} {s['job']}: {s['alerts']} (risk {s['risk']}, {s['categories']}, "
                             f"flags {s['flags'][:6]}) {s['title'][:70]}")
        lines.append(f"   project ran: {dict(ran_by_project)}; found something: {dict(found_by_project)}")
        result["projects"][repo] = proj
    print("\n".join(lines))
    if out_path:
        out_path.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Plan step 14.3 advisory replay")
    ap.add_argument("step", choices=["collect", "assess", "report"])
    ap.add_argument("--work", required=True)
    ap.add_argument("--engine", default=str(ROOT / ".venv" / "Scripts" / "change-intel.exe"))
    ap.add_argument("--out")
    args = ap.parse_args(argv)
    work = Path(args.work)
    if args.step == "collect":
        collect(work)
    elif args.step == "assess":
        assess(work, args.engine)
    else:
        report(work, Path(args.out) if args.out else None)
    return 0


if __name__ == "__main__":
    sys.exit(main())
