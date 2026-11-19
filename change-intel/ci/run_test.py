"""Run one catalogue test by id and record the outcome in <reports>/result.json.

    python ci/run_test.py TEST_ID --target PATH [--reports DIR] [--base SHA --head SHA]
                          [--app-start "docker compose up -d"] [--app-url http://127.0.0.1:5000]
                          [--fail-on-findings | --no-fail-on-findings] [--allow-skipped]

The command lines come from policy/tests.toml (never from the assessment or the matrix: the matrix
only carries test ids, and an id that is not in the catalogue is refused). Commands run without a
shell, with the target checkout as working directory.

Status in result.json:
  passed          every command exited 0
  findings        a command exited with one of the test's `findings_exit` codes
  not_applicable  nothing to scan (no file matches `applies_to` / `each`)
  skipped         the test needs a running app and none was configured
  error           the tool crashed, timed out, or exited with an unexpected code
Exit code: 0 for passed/not_applicable (and findings with --no-fail-on-findings, skipped with
--allow-skipped), else 1.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import CI_DIR, PROJECT_DIR, Test, load_catalogue, safe_console  # noqa: E402

PLACEHOLDER = re.compile(r"\{(target|reports|engine|policy|base|head|file|image|app_url|spec|n)\}")
ZAP_WRK = "/zap/wrk"  # the reports folder, as the ZAP container sees it
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "dist", "build", "vendor"}
_SHA = re.compile(r"[0-9A-Za-z._/~^-]{1,200}")
# Never handed to scanners or to the app under test (it is the PR's code), unless a test lists the
# variable in `pass_env` (zizmor uses GH_TOKEN for its online audits).
SENSITIVE_ENV = {"GH_TOKEN", "GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
                 "ACTIONS_ID_TOKEN_REQUEST_URL", "ANTHROPIC_API_KEY", "ENGINE_TOKEN"}


def child_env(pass_env: list[str] | None = None, base: dict | None = None) -> dict[str, str]:
    env = dict(os.environ if base is None else base)
    keep = set(pass_env or [])
    for k in list(env):
        if (k in SENSITIVE_ENV and k not in keep) or (k in keep and not env[k]):
            del env[k]
    return env


def glob_regex(pattern: str) -> re.Pattern:
    """Glob -> regex on POSIX relative paths. `**/` = any number of folders, `*` = within one."""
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


def find_files(root: Path, patterns: list[str]) -> list[str]:
    """Relative POSIX paths under root matching any pattern (skips .git, node_modules, ...)."""
    regs = [glob_regex(p) for p in patterns]
    hits: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        for name in sorted(filenames):
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            if any(r.match(rel) for r in regs):
                hits.append(rel)
    return hits


def changed_paths(target: Path, base: str, head: str) -> list[str] | None:
    """Files changed by the change (`git diff base...head`, like the engine), as POSIX paths relative to
    `target`, deleted and renamed-away paths included. None when git cannot tell (no refs, shallow clone,
    not a repository): callers must then treat everything as changed."""
    if not base or not head:
        return None
    try:
        proc = subprocess.run(["git", "diff", "--name-only", "--no-renames", "--relative", "-z", f"{base}...{head}"],
                              cwd=target, capture_output=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return [p for p in proc.stdout.decode("utf-8", "replace").split("\0") if p]


def affected_dockerfiles(dockerfiles: list[str], changed: list[str]) -> list[str]:
    """Dockerfiles whose image the change can alter: the Dockerfile itself changed, or any file in its
    build context (the Dockerfile's folder, which is what the image runner builds from) changed."""
    out = []
    for f in dockerfiles:
        ctx = f.rpartition("/")[0]
        if f in changed or any(ctx == "" or p.startswith(ctx + "/") for p in changed):
            out.append(f)
    return out


def substitute(arg: str, values: dict[str, str]) -> str:
    def repl(m: re.Match) -> str:
        key = m.group(1)
        if key not in values or values[key] == "":
            raise ValueError(f"placeholder {{{key}}} has no value for this run")
        return values[key]
    return PLACEHOLDER.sub(repl, arg)


def count_findings(reports: Path) -> int | None:
    """Results in SARIF reports, plus `failed` checks in harness JSON reports; None if no report."""
    total, seen = 0, False
    for p in sorted(reports.rglob("*.sarif")) + sorted(reports.rglob("*.json")):
        if p.name == "result.json":
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        if p.suffix == ".sarif":
            seen = True
            for run in data.get("runs", []) or []:
                total += len(run.get("results", []) or [])
        elif isinstance(data.get("failed"), int) and isinstance(data.get("results"), list):
            seen = True
            total += data["failed"]
    return total if seen else None


class Runner:
    def __init__(self, test: Test, args, values: dict[str, str]):
        self.test, self.args, self.values = test, args, values
        self.codes: list[int] = []
        self.cmd_index: list[int] = []  # which `commands` entry produced each code (-1 = helper)
        self.notes: list[str] = []
        self.deadline = time.monotonic() + args.timeout

    def remaining(self) -> float:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise subprocess.TimeoutExpired("run_test", self.args.timeout)
        return left

    def run(self, argv: list[str], stdout_to: str | None = None, cwd: str | None = None, idx: int = -1) -> int:
        print("$ " + " ".join(shlex.quote(a) for a in argv), flush=True)
        out = open(stdout_to, "w", encoding="utf-8") if stdout_to else None
        try:
            proc = subprocess.run(argv, cwd=cwd or self.values["target"], stdout=out, timeout=self.remaining(),
                                  env=child_env(self.test.raw.get("pass_env")))
        except FileNotFoundError:
            self.notes.append(f"{argv[0]}: not installed")
            self.codes.append(127)
            self.cmd_index.append(-2)  # never a finding
            return 127
        finally:
            if out:
                out.close()
        self.codes.append(proc.returncode)
        self.cmd_index.append(idx)
        return proc.returncode

    def commands(self, extra: dict[str, str], n: int) -> None:
        vals = {**self.values, **extra, "n": str(n)}
        stdout_tpl = self.test.raw.get("stdout_to")
        for i, argv in enumerate(self.test.raw.get("commands", [])):
            vals_i = {**vals, "n": str(n if extra else i)}
            cmd = [substitute(a, vals_i) for a in argv]
            target = substitute(stdout_tpl, vals_i) if stdout_tpl else None
            self.run(cmd, stdout_to=target, idx=i)


def start_app(args) -> subprocess.Popen | None:
    if not args.app_start:
        return None
    print(f"starting app: {args.app_start}", flush=True)
    kwargs: dict = {"cwd": args.target, "shell": True, "env": child_env()}
    if os.name == "posix":
        kwargs["start_new_session"] = True
    return subprocess.Popen(args.app_start, **kwargs)  # noqa: S602 (workflow input, trusted config)


def wait_for(url: str, timeout: float, proc: subprocess.Popen | None = None) -> bool:
    """True once the URL answers (any HTTP status). False on timeout or if the app process died."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if proc is not None and proc.poll() is not None and proc.returncode != 0:
            return False  # the start command failed (a backgrounding command like `docker compose up -d` exits 0)
        try:
            with urllib.request.urlopen(url, timeout=5):  # noqa: S310 (http(s) checked by caller)
                return True
        except urllib.error.HTTPError:
            return True  # the server answered; any status is fine
        except (urllib.error.URLError, OSError):
            time.sleep(1)
    return False


def stop_app(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGTERM)  # the shell and everything it started
        else:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True)
        proc.wait(timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        if os.name == "posix":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
        proc.kill()


def execute(test: Test, args, values: dict[str, str]) -> tuple[str, str, list[int]]:
    """Run the test; returns (status, detail, exit codes)."""
    raw, target = test.raw, Path(values["target"])
    r = Runner(test, args, values)

    applies = raw.get("applies_to")
    if applies and not find_files(target, applies):
        if test.needs_app:
            # The test was selected but this repo has not set it up (e.g. no authz.toml): that is not
            # "nothing to scan", so it must not pass silently.
            return "skipped", f"not configured for this repository: add {' or '.join(applies)}", []
        return "not_applicable", f"no files match {applies}", []
    if test.runner == "zap" and raw.get("each") and not find_files(target, raw["each"]):
        # `each` lists what the scan is driven by (an API definition), not configuration the repo must add: with
        # none there is nothing to scan, so the test does not need (or wait for) the app.
        return "not_applicable", f"no files match {raw.get('each')}", []

    app = None
    try:
        if test.needs_app:
            if not args.app_url:
                return "skipped", "needs a running app: set the app-start and app-url workflow inputs", []
            if not re.fullmatch(r"https?://[^\s]+", args.app_url):
                return "error", "app-url must be an http(s) URL", []
            app = start_app(args)
            if not wait_for(args.app_url, args.app_timeout, app):
                why = (f"app start command exited with {app.returncode}" if app is not None and app.poll()
                       else f"app did not answer at {args.app_url} within {args.app_timeout:.0f}s")
                return "error", why, []

        if test.runner == "cmd":
            r.commands({}, 0)
        elif test.runner == "each":
            files = find_files(target, raw.get("each", []))
            if not files:
                return "not_applicable", f"no files match {raw.get('each')}", []
            for n, f in enumerate(files):
                r.commands({"file": f}, n)
        elif test.runner == "image":
            files = find_files(target, raw.get("each", []))
            if not files:
                return "not_applicable", f"no files match {raw.get('each')}", []
            if raw.get("scope") == "changed":
                changed = changed_paths(target, values.get("base", ""), values.get("head", ""))
                if changed is None:
                    r.notes.append("changed files unknown (no base/head or git failed): built every Dockerfile")
                else:
                    hit = affected_dockerfiles(files, changed)
                    if not hit:
                        return "not_applicable", f"no Dockerfile build context changed ({len(files)} in the repo)", []
                    if len(hit) < len(files):
                        r.notes.append(f"built {len(hit)} of {len(files)} Dockerfiles (the others' build context "
                                       f"did not change): {', '.join(hit)}")
                    files = hit
            for n, f in enumerate(files):
                tag = f"change-intel-scan:{n}"
                context = str((target / f).parent)
                if r.run(["docker", "build", "--pull", "-f", str(target / f), "-t", tag, context]) != 0:
                    return "error", f"docker build failed for {f}", r.codes
                r.commands({"image": tag, "file": f}, n)
        elif test.runner == "zap":
            image = zap_image(args.tools_lock)
            reports = Path(values["reports"])
            reports.chmod(0o777)  # the ZAP container writes as its own user
            runs = [dict(values, n="0")]
            if raw.get("each"):
                # One scan per API definition (zap-api-scan.py). The container only sees the reports folder,
                # so each definition is copied there and passed as {spec}.
                specs = find_files(target, raw["each"])
                if not specs:
                    return "not_applicable", f"no files match {raw.get('each')}", []
                runs = []
                for n, f in enumerate(specs):
                    name = f"spec-{n}{Path(f).suffix.lower()}"
                    shutil.copyfile(target / f, reports / name)
                    (reports / name).chmod(0o644)
                    runs.append(dict(values, n=str(n), file=f, spec=f"{ZAP_WRK}/{name}"))
            for vals in runs:
                zargs = [substitute(a, vals) for a in raw.get("zap_args", [])]
                r.run(["docker", "run", "--rm", "--network", "host", "-v", f"{reports.resolve()}:{ZAP_WRK}/:rw",
                       image, raw.get("zap_script", "zap-baseline.py"), *zargs])
        elif test.runner == "authz":
            aargs = [substitute(a, values) for a in raw.get("authz_args", [])]
            r.run([sys.executable, str(CI_DIR / "authz" / "two_user.py"), *aargs])
        else:
            return "error", f"unknown runner {test.runner!r}", []
    except subprocess.TimeoutExpired:
        return "error", f"timed out after {args.timeout}s", r.codes
    except ValueError as exc:
        return "error", str(exc), r.codes
    finally:
        stop_app(app)

    found, bad = False, []
    for code, idx in zip(r.codes, r.cmd_index):
        if code == 0:
            continue
        if code in findings_codes(raw, idx):
            found = True
        else:
            bad.append(code)
    if bad:
        return "error", "; ".join(r.notes) or f"unexpected exit codes {bad}", r.codes
    if found:
        return "findings", "; ".join(["the tool reported findings (see the reports)", *r.notes]), r.codes
    return "passed", "; ".join(r.notes), r.codes


def findings_codes(raw: dict, idx: int) -> set[int]:
    """Exit codes meaning "findings" for command `idx` (-1 = zap/authz/helper, -2 = never)."""
    spec = raw.get("findings_exit", [1])
    if idx == -2:
        return set()
    if spec and all(isinstance(x, list) for x in spec):
        return set(spec[idx]) if 0 <= idx < len(spec) else set()
    return set(spec)


def zap_image(lock_path: str | None) -> str:
    sys.path.insert(0, str(CI_DIR))
    from install_tools import load_lock  # local import: only the ZAP runner needs it
    return load_lock(lock_path)["zap"]["image"]


def main(argv: list[str] | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Run one catalogue test by id")
    ap.add_argument("test_id")
    ap.add_argument("--target", default=".")
    ap.add_argument("--reports")
    ap.add_argument("--catalogue")
    ap.add_argument("--tools-lock")
    ap.add_argument("--base", default="")
    ap.add_argument("--head", default="")
    ap.add_argument("--app-start", default="")
    ap.add_argument("--app-url", default="")
    ap.add_argument("--app-timeout", type=float, default=120)
    ap.add_argument("--timeout", type=float, default=3600)
    ap.add_argument("--fail-on-findings", action=argparse.BooleanOptionalAction, default=True)
    ap.add_argument("--allow-skipped", action="store_true")
    args = ap.parse_args(argv)

    cat = load_catalogue(args.catalogue)
    if args.test_id not in cat.tests:
        print(f"error: {args.test_id!r} is not in the catalogue {cat.path}", file=sys.stderr)
        return 2
    for ref in (args.base, args.head):
        if ref and not _SHA.fullmatch(ref):
            print(f"error: bad git ref {ref!r}", file=sys.stderr)
            return 2
    test = cat.tests[args.test_id]
    target = Path(args.target).resolve()
    reports = Path(args.reports or Path("reports") / test.id).resolve()
    reports.mkdir(parents=True, exist_ok=True)
    args.target = str(target)
    values = {"target": str(target), "reports": str(reports), "engine": str(PROJECT_DIR),
              "policy": str(PROJECT_DIR / "policy"), "base": args.base, "head": args.head,
              "app_url": args.app_url}

    started = time.monotonic()
    status, detail, codes = execute(test, args, values)
    result = {
        "id": test.id,
        "tool": test.tool,
        "baseline": test.id in cat.baseline,
        "status": status,
        "detail": detail,
        "exit_codes": codes,
        "findings": count_findings(reports),
        "duration_s": round(time.monotonic() - started, 1),
        "reports": sorted(p.name for p in reports.iterdir() if p.name != "result.json"),
    }
    (reports / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        icon = {"passed": "✅", "not_applicable": "➖", "findings": "⚠️", "skipped": "⏭️"}.get(status, "❌")
        with open(summary, "a", encoding="utf-8") as f:
            f.write(f"{icon} **{test.id}** ({test.tool}): {status}. {detail}\n\n")

    if status in ("passed", "not_applicable"):
        return 0
    if status == "findings" and not args.fail_on_findings:
        return 0
    if status == "skipped" and args.allow_skipped:
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
