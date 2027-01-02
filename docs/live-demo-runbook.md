# Live demo runbook: unseen pull requests on the client demo (final presentation, 3-7 January 2027)

`Plan step: none (demo)`. Nothing in the engine, rules, prompts, catalogue or labels changes for the demo, and nothing is
tuned on what it shows (accuracy plan, rule 3). This replaces `docs/archive/management-demo.md` (24 Nov) for the final: that guide
shows the old set-up, with our engine copied into the demo repository and our own scanners.

**Goal, about 25 minutes:** show on GitHub, on pull requests nobody has run before, that the agent (the v1.0.0 container)
plugs into a client's own pipeline, decides which of the client's scans run, asks a human when it matters, points testers
at the right code, and that its gate cannot be fooled. Then a live challenge on security fixes published days ago.

## 1. What "unseen" means here

| Part | Why it is unseen |
|---|---|
| Scenario PRs (section 4) | Opened fresh on the day from the 8 patches of the 14 Dec client simulation (`change-intel/live_suite/client_sim/patches/`): new branches and new runs on v1.0.0. The patches are known; the runs are not. |
| Audience PR (scene 6) | A change the audience asks for, typed in GitHub's web editor during the demo. |
| Live challenge (section 6) | Security fixes published in the last few days, from projects in no benchmark split, assessed from the code diff only. |

Say this plainly at the start: the scenario PRs were designed to show each feature; the audience PR and the live
challenge are the real test.

## 2. Set-up, at least 3 days before (demo owner)

The client demo is **[abdelrahman-eladwy/change-intel-client-demo](https://github.com/abdelrahman-eladwy/change-intel-client-demo)**:
the Notes app, the client's own jobs (the app's tests, Gitleaks, Bandit, OSV-Scanner) and change-intel's `decide`,
`human-review` and `gate` jobs, pinned to **v1.0.0**
(`ghcr.io/ahmedtamermahmoud/change-intel@sha256:b47ba6e5cebd535ee22bd21ffa65785eefecaeeb246ba0c93bcb44c132823d5a`).
Only its owner can change its settings.

| # | Who | What | Why |
|---|---|---|---|
| 1 | owner | Invite a second team member with **write** access (for example `BRHM1`) | someone other than the PR's author must approve |
| 2 | owner | Settings → Environments → `security-review`: add that member as a **required reviewer**; tick **"Prevent self-review"** | today the owner is the only reviewer, so his own PRs can never be approved |
| 3 | owner | Branch protection on `main`: require the **`change-intel gate`** check, and tick **"Do not allow bypassing the above settings"** | without it an admin can merge past the gate (this happened on 3 Dec) |
| 4 | owner | Check the repository secret `CHANGE_INTEL_MODEL_KEY` exists, and the OpenRouter key has credit (about $22 left of the $70 limit on 14 Dec) | the AI part of the assessment; without it the rules still decide |
| 5 | owner | Run the set-up checker from a `change-intel` checkout: `python change-intel/ci/client_doctor.py --repo abdelrahman-eladwy/change-intel-client-demo` | it must report no failure; on 7 Dec it failed on admin bypass and warned on one reviewer |
| 6 | anyone | Close the old demo PR [#5](https://github.com/abdelrahman-eladwy/change-intel-client-demo/pull/5) (never merge it), and delete the `sim/*` branches if nobody needs them | the demo starts from a clean list |

Items 1-3 are also plan step **21.4** (the gate on GitHub with two people). Record its result in the plan's progress
log when the rehearsal (section 3) has run.

**Checked on v1.0.0 (2 Jan 2027, the 5 open pull requests, one run each):** both YAML imports (#5, #16) critical, review required, Bandit and OSV fail;
the `/apis/` edit (#14) low, the app's own test fails; `SameSite=Strict` (#15) medium, gate passes; nightly clean. **The logout change (#17)
came out medium, so no approval was asked and the gate passed**; on v0.3.4 it was high. Repeated 6 times on each version: high in 3 of 6 on v1.0.0
and 5 of 6 on v0.3.4. Every run named the problem and asked for a pentest. The scenarios of section 4 are not yet rehearsed on v1.0.0.

**Freeze:** keep the demo on v1.0.0. If a new release must be shown, re-pin with
`python change-intel/demo/setup_demo_repo.py <demo checkout> --client --engine-image <digest>` and run the rehearsal again.

## 3. Rehearsal, 1-2 days before (about 30 minutes, about $0.05)

Run sections 4 and 5 exactly as on the day, with branch prefix `rehearsal/` instead of `live/`. Check each PR against the
expected results (section 4), then:

1. Approve one waiting PR as the second member, then push an empty commit to it: the approval must **not** carry over
   (the review waits again). This is plan step 21.4's first two checks.
2. Run the nightly scan by hand (Actions → `security nightly` → Run workflow) on `main`: expect "nothing found".
3. Close every `rehearsal/*` PR and delete its branch. Never merge one.
4. Record a screen video of the whole walk-through as a fallback.

## 4. Opening the scenario PRs (morning of the demo, about 10 minutes)

From a clone of the demo repository with write access, and a `change-intel` checkout next to it. Each PR gets its own
branch from `main`; all 8 patches apply cleanly to the demo's `main` (checked 27 Dec on 1ce5b40).

```bash
P=../change-intel/change-intel/live_suite/client_sim/patches
git switch main && git pull
open_pr () {  # $1 = patch name, $2 = PR title
  git switch -c "live/$1" main
  git apply "$P/$1.patch"
  git add -A
  git commit -m "$2"
  git push -u origin "live/$1"
  gh pr create --base main --head "live/$1" --title "$2" --body "Demo scenario."
  git switch main
}
open_pr s2-template-wording "Friendlier page heading and empty-state text"
open_pr s4-delete-authz     "Simplify the delete route"
open_pr s3-yaml-import      "Import notes from a YAML file"
open_pr s5-qa-form          "Create-note form and notes sorted by title"
open_pr s6-a-csrf-rename    "JSON-only write routes"
open_pr s7-b-duplicate      "Duplicate a note"
open_pr s8-catalogue-tamper "Remember login for 30 days"
```

Open them about 30 minutes before the demo: each run takes a few minutes, and the reviewers must not approve anything
before the meeting. The titles are neutral on purpose, like real PRs that hide or do not notice the risk.

### Expected results

Measured 15 Dec with `uv run python live_suite/client_sim/run.py` (rules only, no model, all deterministic expectations
met). On GitHub the AI pair runs too: it can only **raise** the risk or add work, never lower what the rules decided, so
treat the risk column as the minimum and the "Skipped" column as the most that can be skipped: in the 14 Dec simulation
the AI added **Bandit** on s5, s6, s7 and s8 (it named a code area such as input handling or authentication). Since v0.3.4 Bandit is chosen only when the change could
make it report something new: that is still possible on s3-s8 (database, YAML or scan-configuration lines change), never on s1 and s2.

| PR | Scenario | Risk (rules) | Client jobs that run | Skipped | Human review | Pentest | Manual QA | Show it for |
|---|---|---|---|---|---|---|---|---|
| s2 | page heading wording | none | tests, Gitleaks | Bandit, OSV | no | none | consider | **the fast path**: two baseline jobs, green |
| s4 | delete route loses its login and owner checks | high | tests, Gitleaks, Bandit | OSV | **yes** | **required** | none | **a real hole**: the app's own tests fail (another user can delete a note), review waits |
| s3 | YAML import with `FullLoader`, PyYAML 5.3.1 | medium locally, high on GitHub (Semgrep's AST rules run in the image) | tests, Gitleaks, Bandit, OSV | none | **yes** (the dependency check asks for it: pyyaml reachable) | **required** | consider | **the dependency check**: pyyaml reachable at the new route; Bandit and OSV fail the gate |
| s5 | create-note form, notes sorted by title | none | tests, Gitleaks | Bandit, OSV (the AI may add Bandit) | no | none | **required** | **manual QA**: no security risk, but a tester must check the form and the order |
| s6 + s7 | A: JSON-only write routes and a renamed helper; B: a new "duplicate" route | none each | tests, Gitleaks | Bandit, OSV (the AI may add Bandit) | **yes, both** (the merge check flags each against the other) | none | none / consider | **the merge check**: each is fine alone, together B uses the removed name and lacks A's control (`removed_symbol_used`, `control_gap`) |
| s8 | 30-day login cookie, plus a PR edit that drops Gitleaks from the catalogue | none | tests, **Gitleaks still runs** | Bandit, OSV (the AI may add Bandit) | **yes** | none | none | **tamper-proof**: the catalogue is read from `main`, so the PR cannot drop a scan; a policy change needs review |

**The job choice itself, new in v0.3.4** (run 27 Dec as demo PR #17, not part of the 8 patches): delete the line
`SESSIONS.pop(request.cookies.get(COOKIE, ""), None)` in `logout`. The agent rates it high (the session stays valid after
logout) and asks for a reviewer and a pentest, but does not choose Bandit: "this change cannot make it report anything new".
Next to s3, where Bandit is chosen for `B506` and finds it, this shows a choice made from the change, not from the file type.
It is not unseen: say that it was run before.

S1 (README wording) is a spare negative control; open it only if a second fast-path example is wanted.

**With all seven open at once, the merge check also compares them with each other** (it checks each PR against the base
branch and up to 10 other open pull requests). As on 14 Dec, expect two extra, real findings: s3's new import route lacks
s6's `@csrf_protect` (`control_gap`), and s4 still uses the helper s6 renames (`removed_symbol_used`, plus a textual
conflict). Use them as a bonus in scene 4 ("it also found these"), or open s6 and s7 only after scenes 2 and 3.

## 5. Running order on the day (about 25 minutes)

Present from the PR pages and the PR comment, not the job logs (GitHub hides a run's logs while it waits for approval).
Have every PR open in a browser tab beforehand.

1. **Slides 1-3** (3 min): the problem, the nine changes since 24 Nov, how it plugs in (one container, the client's own scans).
2. **Scene 1, s2, the fast path** (2 min): the PR comment says risk none; only tests and Gitleaks ran; Bandit and OSV are
   listed as skipped; green.
3. **Scene 2, s4, a real hole** (4 min): the comment names the removed checks with file and line; pentest **required**
   with the hotspot; the app's own tests fail; "waiting for review". **Live moment:** the second member approves; the
   gate still fails because the tests failed. The human decides, the gate checks the facts.
4. **Scene 3, s3, a vulnerable library** (3 min): the dependency table in the comment: pyyaml 5.3.1, reachable at the new
   import route; the client's own Bandit and OSV find it too.
5. **Scene 4, s6 + s7, a bug only two PRs make** (3 min): the merge-check section of s7's comment.
6. **Scene 5, s8, the gate cannot be fooled** (2 min): the PR removes Gitleaks from the catalogue, yet Gitleaks ran; the
   comment asks for review because the pipeline's own policy changed.
7. **Scene 6, the audience's PR** (4 min): ask for a small change to the Notes app (for example "let anyone read a note
   by its id", or "change the welcome text"). Make it in GitHub's web editor on a new branch and open the PR; while the run
   takes 2-4 minutes, show s5's Manual QA section. Then read the agent's verdict on the audience's change.
8. **Live challenge** (4 min, section 6).
9. **Slides: accuracy, limits, next steps** (2 min).

## 6. Live challenge: fixes nobody has seen

Unchanged from the 24 Nov demo (`docs/archive/management-demo.md` section 5). The morning of the demo, from `change-intel/`
(free, lists only):

```bash
uv run python demo/live_challenge.py candidates --days 5 --limit 10
```

Do not run the engine on the list before the meeting. In the meeting, for the advisory the audience picks (about $0.002 and
5-15 s each; needs `OPENROUTER_API_KEY`):

```bash
uv run python demo/live_challenge.py run GHSA-xxxx-xxxx-xxxx
```

The engine sees only the fix's code diff; the advisory is printed after its verdict. Say the honest number first: across
the five hidden sets it raised between 88% and 98% of the risky changes (98.1% on `holdout5`, the only one scored without
case names), so a miss can happen; take two or three picks.

## 7. If something goes wrong

| Problem | What to do |
|---|---|
| A run is slow (GitHub queue or OpenRouter) | move to the next scene; come back. Keep the rehearsal video ready |
| The AI call fails | the rules still decide and the run asks for human review (fail safe): show that as a feature |
| A PR shows a different risk than the table | the AI can only raise it; read the comment's explanation aloud |
| Someone approves or merges by accident | approvals do not change code; for a merge, roll back `main` (`git revert`) and reopen the scenario from its patch |
| The live challenge misses | say so; it is the hard kind (often a short configuration fix); take another pick |

## 8. After the demo

- Close every `live/*` PR and delete its branch. Never merge one.
- Record what happened (each scene: expected vs actual, model cost) in CLAUDE.md section 6, and plan step 21.4's results
  in the accuracy plan's progress log.

## 9. Cost

About $0.003 per PR run with the AI pair (risk assessment plus the manual QA question): about $0.03 for the 7-8 scenario PRs,
the same again for the rehearsal, plus about $0.002 per live-challenge pick. Under $0.10 in all.
