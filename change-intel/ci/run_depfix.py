"""Nightly dependency fixes: which vulnerable dependencies to work on, and one fix attempt per package.

    python ci/run_depfix.py plan --report reach.json [--max 5] [--github-output "$GITHUB_OUTPUT"]
    python ci/run_depfix.py fix  --repo TARGET --package NAME --ecosystem pypi|npm --verdict reachable
                                 --install-command CMD --test-command CMD [--build-command CMD]
                                 [--mitigate] [--model none] [--engine-dir DIR] [--engine-cmd CMD]
                                 --out-dir fix/

plan: from `change-intel reach --all` output, the packages worth a fix (verdict reachable or unknown; reachable
first; runtime before dev dependencies), as a GitHub Actions matrix.

fix: `change-intel depfix` (smallest safe upgrade, verified by the project's own install / build / test commands);
when that does not produce a verified upgrade, the package is `reachable` and --mitigate is set with a model:
`change-intel mitigate` (patch the call sites; a mitigation, not a fix). Writes fix/result.json:
    {package, ecosystem, kind: depfix | mitigate | none, status, branch, title, body, patch (file name) | null}
The engine runs the project's commands without any key or token in their environment (proc.project_env).
Nothing is pushed here: ci/propose_fix.py (a job that runs no project code) opens the pull request.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import PROJECT_DIR, safe_console, write_github_output  # noqa: E402

NAME = re.compile(r"(@[a-z0-9][a-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]{0,100}")
FIXABLE = ("reachable", "unknown")


def plan(report: dict, limit: int) -> list[dict]:
    pk = [p for p in report.get("packages", []) if p.get("verdict") in FIXABLE and NAME.fullmatch(str(p.get("package")))
          and p.get("ecosystem") in ("pypi", "npm")
          and not p.get("transitive")]   # depfix upgrades what a manifest lists; a transitive one moves with its parent
    pk.sort(key=lambda p: (p["verdict"] != "reachable", bool(p.get("dev")), str(p["package"]).lower()))
    seen, out = set(), []
    for p in pk:
        key = (p["ecosystem"], p["package"].lower())
        if key not in seen:
            seen.add(key)
            out.append({"package": p["package"], "ecosystem": p["ecosystem"], "verdict": p["verdict"],
                        "slug": re.sub(r"[^a-z0-9_.-]+", "-", p["package"].lower()).strip("-")})
    return out[:limit]


def engine_prefix(engine_cmd: str | None, engine_dir: str | Path) -> list[str]:
    if engine_cmd:
        return shlex.split(engine_cmd)
    return ["uv", "run", "--project", str(engine_dir), "--frozen", "change-intel"]


def _run(cmd: list[str], timeout: int) -> tuple[int, str]:
    print("running: " + " ".join(shlex.quote(c) for c in cmd), flush=True)
    try:
        p = subprocess.run(cmd, timeout=timeout, capture_output=True, text=True, encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s"
    except OSError as exc:
        return 127, str(exc)
    sys.stdout.write(p.stdout[-6000:])
    sys.stderr.write(p.stderr[-3000:])
    return p.returncode, p.stdout


def _report(path: Path) -> dict | None:
    try:
        r = json.loads(path.read_text(encoding="utf-8"))
        return r if isinstance(r, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def fix(args) -> int:
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    prefix = engine_prefix(args.engine_cmd, args.engine_dir)
    stages = [f"install={args.install_command}"] if args.install_command else []
    stages += [f"build={args.build_command}"] if args.build_command else []
    stages += [f"test={args.test_command}"]
    st_args = [x for s in stages for x in ("--stage", s)]
    result = {"package": args.package, "ecosystem": args.ecosystem, "kind": "none", "status": "not_run",
              "branch": None, "title": None, "body": None, "patch": None, "notes": []}

    rc, _ = _run(prefix + ["depfix", "--repo", args.repo, "--package", args.package, "--ecosystem", args.ecosystem,
                           "--model", args.model, "--out-dir", str(out / "depfix"), *st_args], args.timeout)
    dep = _report(out / "depfix" / "depfix.json")
    result["depfix_status"] = dep.get("status") if dep else f"engine exited with {rc}"
    if dep and dep.get("status") == "verified" and (out / "depfix" / "depfix.patch").is_file():
        result.update({"kind": "depfix", "status": "verified", "branch": dep.get("branch"),
                       "title": f"Upgrade {args.package} {dep.get('current')} -> {dep.get('version')} (change-intel depfix)",
                       "body": "depfix/PR.md", "patch": "depfix/depfix.patch"})
    elif args.mitigate and args.verdict == "reachable" and args.model != "none":
        rc, _ = _run(prefix + ["mitigate", "--repo", args.repo, "--package", args.package, "--ecosystem",
                               args.ecosystem, "--model", args.model, "--out-dir", str(out / "mitigate"), *st_args],
                     args.timeout)
        mit = _report(out / "mitigate" / "mitigate.json")
        result["mitigate_status"] = mit.get("status") if mit else f"engine exited with {rc}"
        if mit and mit.get("status") in ("mitigated", "guarded") and (out / "mitigate" / "mitigate.patch").is_file():
            result.update({"kind": "mitigate", "status": mit["status"], "branch": mit.get("branch"),
                           "title": f"Mitigation (not a fix): {args.package} {mit.get('version')} call sites "
                                    f"(change-intel mitigate)",
                           "body": "mitigate/PR.md", "patch": "mitigate/mitigate.patch"})
    elif args.mitigate and args.verdict == "reachable":
        result["notes"].append("no verified upgrade; a mitigation needs a model (set an API key)")
    if result["kind"] == "none":
        result["status"] = "no_fix"
    (out / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"{args.package}: {result['kind']} {result['status']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Nightly dependency fixes")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--report", required=True)
    p.add_argument("--max", type=int, default=5)
    p.add_argument("--github-output")
    f = sub.add_parser("fix")
    f.add_argument("--repo", required=True)
    f.add_argument("--package", required=True)
    f.add_argument("--ecosystem", choices=["pypi", "npm"], required=True)
    f.add_argument("--verdict", default="unknown")
    f.add_argument("--install-command", default="")
    f.add_argument("--build-command", default="")
    f.add_argument("--test-command", required=True)
    f.add_argument("--mitigate", action="store_true")
    f.add_argument("--model", default="none", help="none | auto (Anthropic key, else OpenRouter key, else none) | a model")
    f.add_argument("--anthropic-model", default="claude-sonnet-5-5")
    # Gemma-4-31B since 22 Nov (plan step 8.3, Ahmed Tamer's decision): depfix 33/33 like GLM-4.7; mitigations
    # 13/15 vs GLM-4.7's 15/15. Pass --openrouter-model z-ai/glm-4.7 for the earlier model
    f.add_argument("--openrouter-model", default="google/gemma-4-31b-it")
    f.add_argument("--engine-dir", default=str(PROJECT_DIR))
    f.add_argument("--engine-cmd")
    f.add_argument("--timeout", type=int, default=2400)
    f.add_argument("--out-dir", required=True)
    args = ap.parse_args(argv)

    if args.cmd == "fix":
        if not NAME.fullmatch(args.package):
            print(f"error: bad package name {args.package!r}", file=sys.stderr)
            return 2
        if args.model == "auto":
            from run_assess import choose_model
            args.model, _ = choose_model("none", args.anthropic_model, openrouter_model=args.openrouter_model)
            args.model = args.model.split("+")[0]   # fixes write code: one writer (a pair names its first model)
        print(f"model: {args.model}")
        return fix(args)
    report = _report(Path(args.report)) or {}
    if report.get("status") != "ok":
        print(f"the dependency report is not usable ({report.get('status', 'missing')}): nothing to fix tonight")
    todo = plan(report, args.max) if report.get("status") == "ok" else []
    print(json.dumps(todo, indent=2))
    write_github_output({"matrix": json.dumps({"include": todo}), "has_work": "true" if todo else "false"},
                        args.github_output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
