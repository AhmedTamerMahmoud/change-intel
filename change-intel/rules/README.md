# Deterministic detection rules (workstream D)

These rules turn a code change into **signals**: small facts like "`@login_required` was removed
from `blog/views.py` line 13". Each signal carries a `category` and a `min_risk`. The highest
`min_risk` over all signals is the change's **deterministic floor**. The model can raise the risk
above the floor, but never lower it (SPEC: "the AI can only add tests or raise risk").

So a rule that fires on safe code is expensive: it forces a false alarm that nothing downstream
can undo. **These rules are tuned for precision first.** Anything a pattern can't decide safely
(business logic, data flow across files, intent) is left to the model and to the Semgrep layer.

| File | What it is |
|---|---|
| `paths.toml` | 40 path rules: *where* a change is (auth module, manifest, Terraform, workflow, ...). Mostly `low`. |
| `content.toml` | 175 regex rules on the **added** or **removed** lines of a diff (`low` / `medium` / `high`). |
| `semgrep/*.yml` | 48 Semgrep rules (mostly taint mode) for Python, JS/TS, Java, Go, PHP, Ruby, C# and GitHub Actions. Run on changed files only. |
| `check.py` | Standalone reference implementation (stdlib only): parses a unified diff, applies the path and content rules, prints signals. |
| `tools/` | Evaluation scripts: precision on real commit history, recall on intentionally vulnerable apps. |

Tests live in `change-intel/tests/rules/` (rule examples, benign corpus, end-to-end patches,
CLI, Semgrep fixtures).

## Quick start

```bash
cd change-intel
python rules/check.py tests/rules/data/cases/gha_pwn_request.patch --text
```

```text
low      ci_cd_pipeline     path-ci-github-actions                   .github/workflows/pr-check.yml  GitHub Actions workflow ...
high     ci_cd_pipeline     gha-pr-target-checkout-head              .github/workflows/pr-check.yml:12  privileged workflow ...
high     ci_cd_pipeline     gha-script-injection                     .github/workflows/pr-check.yml:14  untrusted GitHub context ...
...
deterministic floor: high (8 signals, 1 files)
```

Other ways to call it:

```bash
python rules/check.py change.patch                          # JSON: {"deterministic_floor", "signals"}
git diff main...HEAD | python rules/check.py -              # diff on stdin
python rules/check.py --repo ../some-repo --base main --head feature-x
python rules/check.py change.patch --no-path                # content rules only
```

With `--repo/--base/--head`, rules that look at the whole file (`file_contains`) read the file at
the head revision with `git show`. With only a diff, they see the diff's own lines.

Run the tests (from `change-intel/`): `uv run pytest tests/rules` (or `python -m pytest tests/rules`).
The Semgrep tests are skipped unless `semgrep` is on PATH (`uv tool install semgrep`).

## Signal format (SPEC)

```json
{"source": "content", "id": "authz-py-decorator-removed", "file": "blog/views.py", "line": 13,
 "message": "access-control decorator removed (...)", "category": "authorization", "min_risk": "high"}
```

- `source` is `path`, `content` or `semgrep`.
- `hint` (optional, only `true` when present; path signals only): the rule matched on the file's
  structural role (routes, settings, middleware dir, ORM/models, migrations), so the location alone
  does not prove the category. `min_risk` still counts toward the floor. The guard reports the
  category only when a firm signal or the model's review verdict backs it; otherwise it goes to
  `unconfirmed_areas` (its tests still run).
- `line` is the line in the **new** file for `added` rules and in the **old** file for `removed` rules.
  For path signals it is `null` (a path rule is about the whole file).
- `file` is the new path, or the old path for a deleted file.
- At most 5 content signals per (rule, file), so one big generated change can't flood the output.

## Rule format

### `paths.toml`

```toml
[vars]                      # ${CODE}, ${YAML} expand inside globs
CODE = "{py,js,ts,...}"

[defaults]
exclude = ["**/tests/**", "*.md", ...]   # applies to every rule unless use_default_excludes = false

[[rule]]
id = "path-auth-dir"               # unique, kebab-case, path rules start with "path-"
category = "authentication"        # SPEC enum
min_risk = "low"                   # none < low < medium < high < critical
message = "file in an authentication / session / identity module"
patterns = ["**/{auth,login,sso,...}/**/*.${CODE}"]
exclude = ["*author.*"]            # optional
example_hit = ["app/auth/views.py"]          # must match (tested)
example_safe = ["tests/auth/test_views.py"]  # must not match (tested)
```

**Glob rules** (`check.glob_to_regex`): matched case-insensitively against the repo-relative path
with `/` separators, for both the old and new path of a file (renames and deletions count).
`**` = any number of directories (including none), `*` and `?` stay inside one directory,
`{a,b}` = alternatives, `[abc]` = character class. A glob **without** `/` matches the file name at
any depth (`Dockerfile*` matches `svc/Dockerfile.prod`). A glob **with** `/` is anchored at the
repo root (`.github/workflows/*.yml`); write `**/x/...` to match at any depth.

### `content.toml`

```toml
[vars]       # reusable regex pieces, used as ${SRC}, ${INTERP}, ${STR}, ${IMPORT}, ${PLACEHOLDER}
[languages]  # name -> globs, e.g. python = ["*.{py,pyw}"]
[defaults]   # exclude = [...] tests, docs, vendored, generated, lockfiles, translations, examples/

[[rule]]
id = "sqli-string-built-query"
category = "data_access"
min_risk = "high"
on = "added"                       # "added" or "removed": which lines of the diff to search
languages = ["python", "javascript", ...]   # and/or paths = ["Jenkinsfile", ...] (union)
pattern = '''...'''                # Python `re`, searched in ONE line at a time
not_pattern = '''...'''            # optional: a line that also matches this is ignored
not_after = '''...'''              # optional: ignored if one of the `window` lines before it
window = 8                         #   (same side, context lines included) matches
file_contains = '''...'''          # optional: fire only if the file's new text matches
unless_file_contains = '''...'''   # optional: don't fire if the file's new text matches
skip_comments = true               # default: lines starting with #, //, /*, *, <!--, -- are ignored
net = true                         # default: see "net semantics" below
net_scope = "change"               # default "change"; "file" = count only the same file
exclude = [...]                    # optional extra excludes
use_default_excludes = true        # default
message = "SQL built by string interpolation ..."
example_hit = ['''    cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")''']
example_safe = ['''    cursor.execute("SELECT * FROM users WHERE name = %s", (name,))''']
example_path = "app/db.py"         # optional; default comes from the first language
example_context = "..."            # optional: unchanged lines placed before the example
```

Use TOML literal strings (`'''...'''`) for regexes so backslashes stay as written. Secret-shaped
examples are written with `\u` escapes in basic strings (`"ghp_..."`) so that the repo itself
doesn't contain token-shaped strings that secret scanners would flag.

**Net semantics.** A rule fires only when its pattern matches **more** lines on its side than on
the other side of the change. Lines that were only moved, re-indented, re-quoted or reformatted
appear on both sides and cancel out. A decorator moved above another decorator is not a removal,
and `eval(` moved into a helper function is not new. With the default `net_scope = "change"` the
other side is counted across all files of the change the rule applies to, so a check moved to
another module, or a scan step moved to another workflow, cancels out too. Lines that appear
unchanged on both sides are dropped before reporting, so the reported line is the one that
really changed.

### `semgrep/*.yml`

Standard Semgrep rules. Ids start with `sg-`. Every rule has inline metadata in the SPEC vocabulary:

```yaml
metadata: {category: data_access, min_risk: high, cwe: "CWE-89"}
```

The engine should run, on the changed files only (skip if `semgrep` is not installed):

```bash
semgrep scan --config rules/semgrep --json --metrics=off <changed files...>
```

and map each result to a signal: `source: "semgrep"`, `id` = last dot-separated part of `check_id`,
`file` = `path`, `line` = `start.line`, `message` = `extra.message`,
`category` / `min_risk` = `extra.metadata.category` / `extra.metadata.min_risk`.
Semgrep skips `tests/` paths by default, which is what we want here.

### `ast_twins.toml`: text rules and AST rules together (plan step 16, agreed 9 Dec)

Pairs a content rule (text) with the Semgrep rules that match the same construct in real code
(`semgrep/python-constructs.yml`, `semgrep/javascript-constructs.yml`, ids `sg-twin-*`, same category and
`min_risk` as the text rule). **Off by default** (`ast_pairing = false` in `config.toml`, team agreement 9 Dec):
it never triggered on dev, so it waits for a measurement on new code; with it off the twins are ordinary AST signals
and every text hit counts in full. With `ast_pairing = true`, for a paired text hit in a file:

| AST twin | Result |
|---|---|
| fired in the same file | confirmed: the signal gets `ast_confirmed` (the twin's id); counts as before |
| did not fire, and Semgrep parsed the file cleanly | `ast_unconfirmed` (and `hint`): keeps its tests and its area (as unconfirmed), but no longer sets the floor |
| Semgrep did not run, or reported any error for the file, or a `.py` file does not parse with Python's own parser | unchanged: the text hit counts in full |

An AST twin that fires where the text rule did not (an alias such as `from yaml import load`, a call split over
lines) is a signal of its own and counts like any other. Only `on = "added"` rules can be paired (Semgrep reads the
new file only). A twin must be at least as broad as its text rule in real code: a narrower twin would drop real
hits. Semgrep recovers from syntax errors silently in some languages (seen for Python and JavaScript), so a clean
scan is not proof of a clean parse; the Python check covers Python only.

## Design: how the rules avoid false alarms

1. **Risk calibration.**
   - Path rules are `low`: they say *where* to look. The only exception is committed key material
     (`*.pem`, `*.jks`, `id_rsa`, `*.tfstate`), which is `medium`.
   - `medium` means a risky construct that is sometimes legitimate (`shell=True`, `verify=False`,
     `csrf_exempt`, `USER root`, `0.0.0.0/0` on a non-web port).
   - `high` is for constructs that are almost always a vulnerability or a removed control:
     removed `@login_required` / `[Authorize]` / `@PreAuthorize`, SQL built from interpolated
     strings, request input reaching a sink on the same line, hardcoded secrets in real formats,
     `pull_request_target` checking out PR code, public buckets.
   - The benchmark counts a benign change raised above `low` as a false alarm, so `low` rules
     (e.g. MD5 for checksums, unpinned third-party actions) cost nothing there.
2. **Specific constructs, not keywords.** `Cipher.getInstance("AES")` (ECB by default) fires;
   `"AES/GCM/NoPadding"` doesn't. `yaml.load(f)` fires; `yaml.load(f, Loader=SafeLoader)` doesn't.
   SSRF needs request input as the *URL itself*, not as a query parameter of a fixed URL.
3. **Net semantics** (above) cancel moves, reorders and reformatting, which are the most common
   benign edits to security-looking code.
4. **Context guards**: `not_pattern` (placeholders like `changeme`, `${VAR}`, `process.env`;
   parameterized SQL helpers; sanitizers like `secure_filename`, `DOMPurify`), `not_after` (an
   `egress {` block or a `from_port = 443` just above a `0.0.0.0/0`), `file_contains` (a checkout
   of the PR head only matters if the workflow is triggered by `pull_request_target`; the
   CORS-with-credentials rule needs credentials enabled in the same file), `unless_file_contains`
   (a Java XML parser is fine if the file sets `disallow-doctype-decl`).
5. **Where code doesn't run**: tests, docs, examples, vendored and generated code, lockfiles,
   translations and `*.example` files are excluded by default. Comment lines are skipped.
6. **Imports aren't checks**: removing `from django.core.exceptions import PermissionDenied` or an
   unused `require('./auth')` doesn't count as removing an access check.
7. **Measured, not guessed** (next section). Each rule also ships an `example_safe` written as the
   closest safe look-alike of its `example_hit`.

What the rules deliberately don't try to do: business-logic flaws (a wrong ownership check, an
IDOR introduced without touching an existing check), flows across files, and intent. Those are for the model and for Semgrep taint rules.

## Measured results (Nov 4, 2026)

| Check | Result |
|---|---|
| Rule examples (`tests/rules/test_rules_format.py`) | every `example_hit` fires, every `example_safe` stays quiet (all rules) |
| Benign / decoy corpus, 67 hand-written safe changes (`data/benign_corpus.toml`) | 0 content signals; no case raised above `low` |
| End-to-end patches, 13 git-generated diffs (`data/cases/`) | all expected rule ids fire, floors as labelled |
| **Real history**: 3,399 commits of flask, express, gin, spring-petclinic, laravel, full-stack-fastapi-template, requests, fastapi, starlette, eShop (`tools/history_precision.py`) | **6 commits (0.18%) raised above `low`**: `curl \| bash` in a Dockerfile, an action pinned to `@master`, `UseHttpsRedirection()` removed (2), TLS `CERT_NONE` code in requests, Laravel 11 removing `VerifyCsrfToken` from the app kernel. All are worth a reviewer's look; none is a pattern bug. |
| **Recall, OWASP Juice Shop** (`tools/vulnapp_recall.py`): lines marked `vuln-line` | 14 of 31 challenges hit (SQLi, XSS, NoSQLi, directory listing, rate-limit bypass, metrics). The rest are logic or data issues (security questions, chatbot prompts, redirect allowlist logic). |
| **Recall, DVWA** `low.php` vs `impossible.php` | 12 of 19 `low.php` files reach `medium` or `high` (SQLi, XSS, open redirect, command exec, hardcoded credential check, CSP weakening). 16 of 19 `impossible.php` files stay at `none`/`low`; the 3 others are real findings (`display_errors` on, MD5 password hashing, `shell_exec` after manual validation). The misses (file inclusion, upload, DOM XSS, weak session ids, auth bypass) span files or are logic. |
| Semgrep fixtures (`tests/rules/semgrep_targets/`) | all 48 rules pass `semgrep --test`; the directory loads with 0 errors |
| **Real history, rerun Nov 4 (after the benchmark round below)**: last 250 commits of the same 10 repos (2,438 commits) | old rules: 4 commits raised above `low`; new rules: **5 (0.21%)**. The one new commit is a real dependency downgrade (express reverting a `supertest` bump, `dep-npm-downgrade`). |
| **Recall on Juice Shop / DVWA, rerun Nov 4** | unchanged by the round below (same 14/31 Juice Shop challenges, same DVWA table) |

These numbers are from the current rules. If you change a rule, rerun the two tools and update
this table.

## Benchmark round (Nov 4, 2026): rules-only engine (`--model none`)

Tuned only on `--split dev` of the PR #2 benchmark, scored with the PR #5 engine and the PR #3
test catalogue (`uv run python benchmark/score.py --model none --split dev`). No rule names a
case, project, file name or project-specific string: every change is a general pattern with
`example_hit` / `example_safe`, plus benign look-alikes in `data/benign_corpus.toml`.

| dev (107 cases) | before | after |
|---|---|---|
| detection recall (target ≥ 90%) | 31.9% | **75.0%** |
| false-alarm rate (target ≤ 15%, our limit 10%) | 5.7% | **0.0%** |
| category F1 (≥ 0.80) | 0.564 | **0.756** |
| risk within one (≥ 85%) | 60.8% | **85.0%** |
| test-selection recall (≥ 90%) | 46.8% | **71.6%** |
| guard invariant | 100% | 100% |
| by kind: cve_fix raised / planted raised | 5.4% / 60.0% | 51.3% / 100% |

**Holdout, scored once at the end (45 cases, never opened):**

| holdout | old rules | new rules |
|---|---|---|
| detection recall | 29.0% | **38.7%** |
| false-alarm rate | 0.0% | 0.0% |
| category F1 | 0.610 | 0.585 |
| risk within one | 60.0% | 62.2% |
| test-selection recall | 51.1% | 51.1% |
| guard invariant | 100% | 100% |

The dev → holdout gap is large: many of the new rules target specific *kinds* of change
(an edited Origin check, a path guard, a `$where` filter), and the holdout cases mostly need
other kinds. That is the honest rules-only number; the rest is the model's job.

What changed:

- **New rule options in `check.py`** (documented at the top of `content.toml`): `net_key`
  (compare *what* changed, e.g. which values are interpolated into SQL, instead of counting
  lines; this fixed an edit that adds `{term}`/`{sort}` to an existing f-string query being cancelled out
  by the old line), `key_on_other_side` (escaping removed from a value that is still output),
  `followed_by` / `only_after` (a URL added to a multi-line `permitAll()` list, a password
  argument inside a multi-line `log.warn(`), `window_scope = "changed"` (an auth decorator
  deleted together with its route decorator = endpoint deleted, not unprotected: fixes the
  "remove export endpoint" false alarm), `downgrade` (dependency version went down).
- **Introduced-risk rules**: ownership comparison removed (IDOR), new `permitAll()` path,
  JWT `none` anywhere in `algorithms`, RS+HS algorithm confusion, `credentialsRequired: false`,
  Nimbus-style `signedJWT.verify()` removed, CORS origin reflected from the request (also with
  credentials), DVWA-style `checkToken(...)` / `*_csrf*()` checks removed, input validation
  removed next to a shell command built from a variable, upload extension allow-list removed,
  HTML escaping removed, URL-scheme (`javascript:`) filters, hardcoded framework `SECRET_KEY`,
  env-var secret with a literal fallback, hardcoded express-session secret, multi-line credential
  logging, `curl | php|python|perl|node` in images, signature / encryption settings set to false,
  npm / pip / Go dependency downgrades.
- **Security-fix rules** (the benchmark labels a CVE fix commit as security-relevant; these fire
  when an existing control line is *edited*, compared exact-line so moves don't count): Origin
  check changed, path-guard call changed (`validate_path_is_safe`, `blocked_paths`, `.git`
  guards), `__proto__` guards, `$where` handling, CORS wildcard+credentials guard, TLS-disable
  code changed, verification setting that was `false` changed, hardcoded `SECRET_KEY` removed
  (message: rotate it).
- **Calibration / categories**: `cors-wildcard-origin` ignores explicit `credentials: false`
  (fixed the `/healthz` decoy false alarm); `path-middleware` is `security_config` (CORS,
  headers, CSRF and filters live there) instead of `authorization`.

**Left to the model on purpose** (a regex can't decide them without false alarms; dev cases
still below `medium` with rules only): business-logic and data-flow fixes such as a token map
keyed by user input (NodeBB API token, both directions), a null check added to an access
voter (Spring Security), lockout / tarpit logic (Zitadel), OIDC provider allow-listing
(Flask-AppBuilder), HMAC binding of an auth request (Dex), field-level access config spread
(Keystone), private-field filters (Ghost), JDBC URL building (OpenRefine), Shiro global
filters, Struts OGNL hardening, Opencast credential scoping, Airflow command path, SQLAlchemy
LIMIT coercion, Sequelize replacement parsing, jsonwebtoken key-type checks, Gogs
case-insensitive `.git` path, Flowise "custom MCP" command execution (the feature is the RCE).
Each would need either intent ("this is a security fix") or a flow across files.

Also noticed (not a rules issue): crypto_secrets cases are labelled with `sast_semgrep_deep`,
which the PR #3 catalogue only selects for `input_handling` / `data_access`, so those test
misses can't be fixed by rules.


## Adding or changing a rule

1. Pick the narrowest pattern that captures the dangerous construct. Prefer a specific API call or
   setting to a keyword.
2. Choose `min_risk` with the calibration above. When unsure, go one level lower: the model can
   raise risk, but nothing can lower the floor.
3. Add `example_hit` (one or more) and an `example_safe` that is the *closest* safe look-alike.
4. If a removal can be legitimately re-expressed (moved, renamed), keep `net = true`.
5. Run `python -m pytest tests/rules`. The precision test fails if the content rules fire more
   than 2 times in total on the benign corpus, or if any benign case is raised above `low`. If your rule fires there,
   tighten it. Don't edit the corpus to make it pass.
6. Add a benign look-alike to `tests/rules/data/benign_corpus.toml` when you found a new decoy shape.
7. For larger rules, rerun `tools/history_precision.py` on a few cloned repos and
   `tools/vulnapp_recall.py`.

For a Semgrep rule: add it to the right `semgrep/<lang>.yml` with inline `metadata`, add
`# ruleid:` / `# ok:` lines to `tests/rules/semgrep_targets/<lang>.<ext>`, and run
`semgrep --test --config rules/semgrep/<lang>.yml tests/rules/semgrep_targets/<lang>.<ext>`.
Gotchas found while writing these: `metavariable-regex` is anchored at the start (prefix `.*`);
quote YAML patterns that contain `: `; Semgrep resolves imports, so `exec` from `child_process`
also matches `child_process.exec(...)`.

## Notes for the engine (workstream A)

- Simplest path: `import` `rules/check.py` (stdlib only) and call `load_rules()`, `parse_diff()`,
  `scan(files, rules, check.git_show_reader(repo, head))`, `deterministic_floor()`. Or reimplement
  the semantics above. The tests in `tests/rules/` pin them down.
- `check.load_rules()` validates everything (unknown category/risk/language/variable, bad regex,
  duplicate id) and raises `RuleError` with the rule id.
- Path signals have `line: null`.
- `paths.toml` rules may set `hint = true` (bool, validated). See the header of `paths.toml` for the
  three classes (file type is the surface / named after the control / structural role = hint).
  Only path rules can be hints; keep them at `low`.
- Binary files are skipped by content rules. Path rules still apply.
