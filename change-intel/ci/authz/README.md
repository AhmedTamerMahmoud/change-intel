# Two-user access-control harness

`two_user.py` backs the catalogue tests `authz_two_user_tests` (suite `authz`) and
`authn_session_tests` (suite `authn`). Scanners rarely notice that a change removed a
`@login_required` or an ownership check; this harness tests the behaviour instead.

```bash
python ci/authz/two_user.py --config .change-intel/authz.toml --base-url http://127.0.0.1:5000 \
  [--suite authz|authn|all] [--report authz.json]
```

Exit code: `0` all checks passed, `1` an access-control finding, `2` configuration or connection
problem (CI reports that as `error`, which also fails the gate). Standard library only.

**Only run it against an app started for the test** (the CI job, a local container). It really
tries to read, change and delete other users' data.

## What it checks

`authz` suite:
1. `setup` steps run as their owner (e.g. alice creates a note) and capture ids from the JSON
   response (`{note_id}`).
2. Each `checks` entry is sent as each identity in `as` (`anonymous` = no session). `expect_denied`
   passes on 401, 403, 404 or a redirect to the login page; `expect_allowed` passes on 2xx (keep
   one such check so an app that denies everything does not pass silently).
3. Changing requests (`PUT`/`PATCH`/`POST`/`DELETE`) re-run `setup` before each identity, so a
   successful attack by bob cannot hide the result for anonymous.
4. `verify` re-reads the object as the owner after each attempt; `expect_json` compares fields,
   so "denied" responses that still changed the data are caught.

`authn` suite (from `[authn]`): anonymous users are blocked from `protected_paths`; a wrong
password does not log in; the owner can reach the first protected path after login; the session
cookie has `HttpOnly` and `SameSite` (and `Secure` over HTTPS); after logout the old session is
rejected when replayed.

## Config (`.change-intel/authz.toml` in the target repo)

```toml
[login]
method = "POST"
path = "/login"
json = { username = "{username}", password = "{password}" }   # or form = {...}
success_status = [200]
# token_json_field = "token"   # for bearer-token APIs: read the token from the login response

[users.alice]
username = "alice"
password = "alice-demo-pass"   # test users of the app started in CI, never real accounts
[users.bob]
username = "bob"
password = "bob-demo-pass"

[[setup]]
as = "alice"
method = "POST"
path = "/api/notes"
json = { title = "alice private" }
capture = { note_id = "id" }     # dotted path into the JSON response

[[checks]]
name = "others cannot delete alice's note"
method = "DELETE"
path = "/api/notes/{note_id}"
as = ["bob", "anonymous"]
expect_denied = true
verify = { as = "alice", method = "GET", path = "/api/notes/{note_id}", status = 200, expect_json = { title = "alice private" } }

[authn]
protected_paths = ["/api/notes"]
session_cookie = "sid"
logout_path = "/logout"
logout_method = "POST"
```

The full example for the demo app is `demo/app/.change-intel/authz.toml`. For OWASP Juice Shop
the same pattern works with `token_json_field = "authentication.token"`, users created through
`/api/Users`, and checks on `/rest/basket/{basket_id}` (basket IDOR).

Each request uses its own connection (`Connection: close`). If the app resets or aborts the
connection (WinError 10053/10054, typical when an app answers 401/302 without reading the
request body and Windows drops the unread response), the request is retried once; a second
failure is a config error (exit 2). An early rejection has not changed anything, and
PUT/DELETE checks are confirmed by their `verify` step, so the retry cannot hide a finding.
