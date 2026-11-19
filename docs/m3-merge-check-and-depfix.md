# M3: merge logic-bug check and dependency auto-fix (first versions, 18 Nov 2026)

Both are additive: they only add findings, tests or a suggested branch. Neither lowers a risk, removes a baseline
test, or merges anything. Everything read from a repo is untrusted data. Nothing here needs a model; the model is
optional and only used by `depfix` to propose a small code patch.

## 1. Merge logic-bug check

```bash
uv run change-intel merge-check --repo ../some-repo --a feature-auth --b feature-export \
    --test-cmd "pytest -q" --out merge.json --summary merge.md --fail-on high --text
```

Takes two branches, finds their merge base, builds the merge result in memory (`git merge-tree`, nothing is
checked out or written to a branch) and looks for what git cannot see. Exit code 3 when the worst finding reaches
`--fail-on`.

| Finding | Meaning |
|---|---|
| `removed_symbol_used` | A deletes or renames a function / class / export, B's *new* code uses it (critical when the name looks security-related) |
| `signature_mismatch` | A changes a Python function's or class constructor's parameters, B's new call fits the old signature but not the new one (compatible changes, e.g. a new default argument, and calls that were already wrong are not flagged). Methods are only matched to `obj.name(...)` calls |
| `control_gap` | A puts a control (decorator) on >= 2 existing routes, B adds a route in the same area without it. The "auth moved to per-route decorators, other branch adds a route" case |
| `duplicate_definition` | both add a function with the same name to one file; the later one silently wins |
| `syntax_error` | the merged file does not parse though each branch does |
| `emergent_risk` | the engine rates the combination higher, or in a new security area, than either branch alone |
| `tests_fail_after_merge` | with `--test-cmd`: fails on the merge result (run in a throw-away worktree). It is re-run on each branch to say whether each passes alone |

Output: verdict `ok | review | block` (`review` also for a textual conflict), `risk_level`, `human_review`, and `required_tests`
(`full_test_suite_on_merge_result` whenever there is a finding; added on top of the baseline).
Textual conflicts are reported as `clean_merge: false` with the file list (git blocks those already).

Coverage: deep checks for Python (ast); removed-export check for JS/TS; the merge-result assessment and the test
run work for any language. Findings are evidence-based (file, line, text of both sides) and each one only comes
from something added by one branch that depends on something changed by the other.

Known limits: matching is by name, without types or dataflow. When the name is defined more than once in the repo
the finding is kept but downgraded to `medium` and says so. Only decorators count as "controls" (Flask / FastAPI
style `@app.route` / `@router.get` routes). With `--model`, the merge-result assessment calls the model three
times (A, B, merged).

## 2. Dependency auto-fix

```bash
uv run change-intel depfix --repo ../some-repo --package jinja2 \
    --stage install="uv sync" --stage test="uv run pytest -q" --stage scan="uv run pip-audit" \
    --model qwen3:8b --out-dir out/
```

Supported manifests: `requirements*.txt`, `pyproject.toml`, `package.json` (lockfiles may change when `install`
regenerates them). Steps, in a throw-away worktree (your checkout is never touched):

1. find the package, read its current version;
2. versions to try: `--to` (repeatable), else the registry's releases that no OSV advisory for the current version
   still covers (full OSV range semantics: a version fixed for one advisory but still inside another's range is
   skipped), smallest upgrade first (same major, then the next majors). Pre-releases, yanked (PyPI) and deprecated
   (npm) releases and versions the manifest excludes with `!=` are never chosen. Only the package name and version
   are sent (public data). A failed lookup fails closed (`no_candidates`, use `--to`);
3. **baseline must be green**: `install` / `build` / `test` stages run before any change. If they already fail,
   it stops (`baseline_broken`): nobody could tell what the upgrade broke;
4. per version: bump the manifest, run the stages in order (`scan*` stages run only after the bump). If a stage
   fails and `--model` is set, the model sees the failing output and the files named in it (as `<untrusted>`)
   and may return one unified diff, at most `--max-repairs` times;
5. `verified` only when every stage passes, at least one is a `test*` stage, and the final diff passes the guard.
   Result: local branch `change-intel/depfix/<pkg>-<version>`, `depfix.patch`, `PR.md` (what was verified, risk of the
   patch from the engine, tests to run), `depfix.json`. **Nothing is pushed or merged.** Exit code 0 only when verified, 4 otherwise.

**Guard (`depfix.check_diff`, code, not prompt):** existing tests cannot be edited, deleted or renamed (new test
files are allowed); no skip / xfail / ignore / `nosec` / `nosemgrep` markers; CI workflows, `policy/`, `rules/`,
test-runner config (`pytest.ini`, `setup.cfg`, `jest.config.*`, ...) and scanner config / ignore files cannot
change; the manifest may only change the target package and only upward; no symlinks, no binary changes outside
lockfiles; source patches are capped at 200 changed lines (bigger = a human decides). It is applied to every model
patch and again to exactly what gets committed. Only the manifests, lockfiles and the guarded repair patch are
committed: other files the stages happen to change are left out and listed in the notes.

**Version specs** keep the author's style: `==1.0` -> `==1.1`; `>=1,<2` -> `>=1.5,<2`; an upper bound the new
version breaks becomes `<next major` (never unbounded where it was bounded); `~=1.4.2` -> `>=1.4.9,<1.5`. Line
endings (CRLF / LF) are kept. Same spirit as the main hard rule: it can add code, it can never weaken the safety net.

Known limits: the verification is only as good as the project's own tests (a project without tests gets
`no_tests_configured`); transitive-only vulnerabilities (package not in a manifest) are `not_found`; the OSV
rule takes the highest first-fixed version across advisories; install commands run in your environment, so use an
isolated one (`{worktree}` in a command is replaced by the checkout path).

## Tests

`tests/engine/test_merge_check.py` (20), `tests/engine/test_depfix.py` (42), `tests/engine/test_proc.py` (3),
part of `uv run pytest`. Commands given to `--test-cmd` / `--stage` are split the same way on Linux and Windows
(quote paths with spaces). Live PyPI / npm release lookups were checked on 18 Nov; the OSV advisory API was not
reachable from the sandbox used, so its parsing is tested on recorded-format data only. Not measured on real
history yet. Suggested next: pairs of real branches / revert-pairs from open-source projects
as a benchmark, and a CI template that runs `merge-check` on pull requests.
