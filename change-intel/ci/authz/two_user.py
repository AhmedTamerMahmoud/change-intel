"""Two-user access-control harness (catalogue tests authz_two_user_tests / authn_session_tests).

    python ci/authz/two_user.py --config .change-intel/authz.toml --base-url http://127.0.0.1:5000
                                [--suite authz|authn|all] [--report authz.json]

The target repo describes its users, how to log in, objects to create and the checks in a TOML
file (see ci/authz/README.md and demo/app/.change-intel/authz.toml). The harness logs in as each
user with its own cookie jar (or bearer token), creates objects as their owner, then checks that
another user and an anonymous client are DENIED, and that the owner is still ALLOWED (so a broken
app that denies everything does not pass silently).

Denied = 401, 403 or 404, or a redirect to the login page. Allowed = 2xx.
Exit: 0 all checks passed, 1 at least one check failed (an access-control finding),
2 configuration or connection problem.

Run it only against an app started for the test (CI job, local container), never a shared
environment: the checks really try to read, change and delete other users' data.
Standard library only.
"""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import re
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

DENY_STATUS = {401, 403, 404}
VAR = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
ANON = "anonymous"


class ConfigError(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401, N802
        return None  # report 3xx as-is


@dataclass
class Response:
    status: int
    headers: dict
    body: bytes
    set_cookies: list[str] = field(default_factory=list)

    def json(self):
        try:
            return json.loads(self.body.decode("utf-8", "replace"))
        except json.JSONDecodeError:
            return None


class Client:
    """One identity: its own cookie jar and optional bearer token."""

    def __init__(self, base_url: str, name: str, timeout: float = 15):
        self.base, self.name, self.timeout = base_url.rstrip("/"), name, timeout
        self.jar = http.cookiejar.CookieJar()
        self.token = ""
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), _NoRedirect())

    def request(self, method: str, path: str, *, form=None, json_body=None, headers=None) -> Response:
        if not path.startswith("/"):
            raise ConfigError(f"path must start with '/': {path!r}")
        data, hdrs = None, {"User-Agent": "change-intel-authz", **(headers or {})}
        if json_body is not None:
            data, hdrs["Content-Type"] = json.dumps(json_body).encode(), "application/json"
        elif form is not None:
            data = urllib.parse.urlencode(form).encode()
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        if self.token:
            hdrs["Authorization"] = f"Bearer {self.token}"
        # One request per connection, said explicitly (urllib also sends it): no keep-alive reuse.
        hdrs["Connection"] = "close"
        for attempt in (1, 2):
            req = urllib.request.Request(self.base + path, data=data, headers=hdrs, method=method.upper())
            try:
                with self.opener.open(req, timeout=self.timeout) as resp:
                    return Response(resp.status, dict(resp.headers), resp.read(),
                                    resp.headers.get_all("Set-Cookie") or [])
            except urllib.error.HTTPError as e:
                return Response(e.code, dict(e.headers or {}), e.read() if e.fp else b"",
                                (e.headers.get_all("Set-Cookie") if e.headers else None) or [])
            except (urllib.error.URLError, OSError) as e:
                if attempt == 1 and _connection_dropped(e):
                    continue  # retry once: see _connection_dropped
                raise ConfigError(f"cannot reach {self.base}{path}: {e}") from e
        raise AssertionError("unreachable")


def _connection_dropped(exc: BaseException) -> bool:
    """True when the server reset or aborted an established connection.

    Typical cause: the app answers early (401/302/404) without reading the request body and
    closes the socket; Windows then sends a TCP reset and drops the response we had not read yet
    (WinError 10053/10054). A server that rejects early has not acted on the request, and
    PUT/DELETE checks are confirmed by their `verify` step, so one retry cannot hide a finding.
    """
    reason = getattr(exc, "reason", exc)  # URLError wraps send errors; read errors come raw
    # (http.client.RemoteDisconnected is a ConnectionResetError)
    return isinstance(reason, (ConnectionAbortedError, ConnectionResetError, BrokenPipeError))


def fill(value, variables: dict[str, str]):
    """Replace {name} in strings (recursively in lists/dicts) with captured variables."""
    if isinstance(value, str):
        def repl(m):
            if m.group(1) not in variables:
                raise ConfigError(f"unknown variable {{{m.group(1)}}}")
            return str(variables[m.group(1)])
        return VAR.sub(repl, value)
    if isinstance(value, list):
        return [fill(v, variables) for v in value]
    if isinstance(value, dict):
        return {k: fill(v, variables) for k, v in value.items()}
    return value


def dig(data, dotted: str):
    for part in dotted.split("."):
        if isinstance(data, dict) and part in data:
            data = data[part]
        elif isinstance(data, list) and part.isdigit() and int(part) < len(data):
            data = data[int(part)]
        else:
            return None
    return data


class Harness:
    def __init__(self, cfg: dict, base_url: str):
        self.cfg, self.base = cfg, base_url
        self.vars: dict[str, str] = {}
        self.results: list[dict] = []
        self.login_path = cfg.get("login", {}).get("path", "/login")
        users = cfg.get("users") or {}
        if len(users) < 2:
            raise ConfigError("[users] needs at least two users")
        self.users = users
        self.clients: dict[str, Client] = {ANON: Client(base_url, ANON)}

    # --- identities ---------------------------------------------------------------------------
    def login(self, name: str, client: Client | None = None, password: str | None = None) -> tuple[Client, Response]:
        login = self.cfg.get("login", {})
        user = self.users.get(name)
        if user is None:
            raise ConfigError(f"unknown user {name!r}")
        c = client or Client(self.base, name)
        uv = {"username": user.get("username", name), "password": password if password is not None else user.get("password", "")}
        body = fill(login.get("json") or login.get("form") or {"username": "{username}", "password": "{password}"}, uv)
        kind = "json" if "json" in login else "form"
        resp = c.request(login.get("method", "POST"), self.login_path,
                         **({"json_body": body} if kind == "json" else {"form": body}))
        if login.get("token_json_field"):
            tok = dig(resp.json(), login["token_json_field"])
            c.token = str(tok) if tok else ""
        return c, resp

    def client(self, name: str) -> Client:
        if name not in self.clients:
            c, resp = self.login(name)
            ok = set(self.cfg.get("login", {}).get("success_status", [200, 302, 303]))
            if resp.status not in ok:
                raise ConfigError(f"login as {name!r} failed with HTTP {resp.status}")
            self.clients[name] = c
        return self.clients[name]

    # --- verdicts -----------------------------------------------------------------------------
    def denied(self, r: Response) -> bool:
        if r.status in DENY_STATUS:
            return True
        loc = r.headers.get("Location") or r.headers.get("location") or ""
        return 300 <= r.status < 400 and self.login_path in loc

    @staticmethod
    def allowed(r: Response) -> bool:
        return 200 <= r.status < 300

    def record(self, name: str, ok: bool, detail: str, suite: str) -> None:
        self.results.append({"suite": suite, "check": name, "ok": ok, "detail": detail})
        print(f"{'PASS' if ok else 'FAIL'} [{suite}] {name}: {detail}", flush=True)

    def send(self, as_user: str, step: dict) -> Response:
        step = fill(step, self.vars)
        return self.client(as_user).request(step.get("method", "GET"), step["path"],
                                            form=step.get("form"), json_body=step.get("json"))

    # --- suites -------------------------------------------------------------------------------
    def setup(self) -> None:
        for step in self.cfg.get("setup", []):
            r = self.send(step["as"], step)
            if not self.allowed(r):
                raise ConfigError(f"setup {step.get('method', 'GET')} {step['path']} as {step['as']} "
                                  f"returned HTTP {r.status}")
            for var, path in (step.get("capture") or {}).items():
                val = dig(r.json(), path)
                if val is None:
                    raise ConfigError(f"setup could not capture {var!r} from JSON field {path!r}")
                self.vars[var] = str(val)

    def run_authz(self) -> None:
        self.setup()
        for chk in self.cfg.get("checks", []):
            who = chk.get("as", [])
            who = [who] if isinstance(who, str) else who
            expect = "allowed" if chk.get("expect_allowed") else "denied"
            # Changing requests (PUT/PATCH/POST/DELETE) get fresh objects per identity, so a
            # successful attack by the first identity cannot hide the result for the next one.
            fresh = chk.get("fresh_setup", chk.get("method", "GET").upper() != "GET")
            for i, user in enumerate(who):
                if fresh and i > 0:
                    self.setup()
                r = self.send(user, chk)
                ok = self.allowed(r) if expect == "allowed" else self.denied(r)
                name = f"{chk.get('name', chk['path'])} [as {user}]"
                self.record(name, ok, f"{chk.get('method', 'GET')} {fill(chk['path'], self.vars)} -> "
                                      f"HTTP {r.status}, expected {expect}", "authz")
                if chk.get("verify"):
                    self.verify(chk, user)

    def verify(self, chk: dict, user: str) -> None:
        v = chk["verify"]
        r = self.send(v["as"], v)
        want = int(v.get("status", 200))
        ok, why = r.status == want, f"HTTP {r.status}, expected {want}"
        for key, expected in fill(v.get("expect_json") or {}, self.vars).items():
            got = dig(r.json(), key)
            if got != expected:
                ok, why = False, f"{why}; {key} is {got!r}, expected {expected!r}"
        self.record(f"{chk.get('name', chk['path'])} [after {user}: verify as {v['as']}]", ok,
                    f"{v.get('method', 'GET')} {fill(v['path'], self.vars)} -> {why} "
                    "(the object must be unchanged)", "authz")

    def run_authn(self) -> None:
        authn = self.cfg.get("authn", {})
        protected = authn.get("protected_paths", [])
        if not protected:
            raise ConfigError("[authn] protected_paths is empty")
        first = next(iter(self.users))
        anon = self.clients[ANON]
        for p in protected:
            r = anon.request("GET", fill(p, self.vars))
            self.record(f"anonymous blocked from {p}", self.denied(r), f"HTTP {r.status}", "authn")

        c, r = self.login(first, Client(self.base, "wrong-password"), password="definitely-not-the-password-123")
        followup = c.request("GET", fill(protected[0], self.vars))
        self.record("wrong password does not log in", self.denied(followup),
                    f"login HTTP {r.status}, then {protected[0]} -> HTTP {followup.status}", "authn")

        c, r = self.login(first, Client(self.base, f"{first}-session"))
        if r.status not in set(self.cfg.get("login", {}).get("success_status", [200, 302, 303])):
            raise ConfigError(f"login as {first!r} failed with HTTP {r.status}")
        before = c.request("GET", fill(protected[0], self.vars))
        self.record(f"{first} can reach {protected[0]} after login", self.allowed(before),
                    f"HTTP {before.status}", "authn")
        cookies = r.set_cookies
        name = authn.get("session_cookie", "")
        cookie = next((k for k in cookies if not name or k.split("=", 1)[0].strip() == name), "")
        if cookie:
            low = cookie.lower()
            self.record("session cookie is HttpOnly", "httponly" in low, cookie.split("=", 1)[0], "authn")
            self.record("session cookie sets SameSite", "samesite=" in low, cookie.split("=", 1)[0], "authn")
            if self.base.startswith("https://"):
                self.record("session cookie is Secure", "secure" in low, cookie.split("=", 1)[0], "authn")
        if authn.get("logout_path"):
            saved = list(c.jar)
            c.request(authn.get("logout_method", "POST"), authn["logout_path"])
            replay = Client(self.base, "replay")
            replay.token = c.token
            for ck in saved:
                replay.jar.set_cookie(ck)
            after = replay.request("GET", fill(protected[0], self.vars))
            self.record("old session is rejected after logout", self.denied(after),
                        f"replayed session -> HTTP {after.status}", "authn")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Two-user access-control harness")
    ap.add_argument("--config", required=True)
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--suite", choices=["authz", "authn", "all"], default="authz")
    ap.add_argument("--report")
    args = ap.parse_args(argv)
    if not re.fullmatch(r"https?://[^\s/]+(/[^\s]*)?", args.base_url):
        print("error: --base-url must be an http(s) URL", file=sys.stderr)
        return 2
    try:
        with open(args.config, "rb") as f:
            cfg = tomllib.load(f)
        h = Harness(cfg, args.base_url)
        if args.suite in ("authz", "all"):
            h.run_authz()
        if args.suite in ("authn", "all"):
            h.run_authn()
    except (ConfigError, OSError, tomllib.TOMLDecodeError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        if args.report:
            Path(args.report).write_text(json.dumps({"error": str(exc)}, indent=2) + "\n", encoding="utf-8")
        return 2
    failed = [r for r in h.results if not r["ok"]]
    if args.report:
        Path(args.report).write_text(json.dumps({"base_url": args.base_url, "suite": args.suite,
                                                 "passed": len(h.results) - len(failed), "failed": len(failed),
                                                 "results": h.results}, indent=2) + "\n", encoding="utf-8")
    print(f"\n{len(h.results) - len(failed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
