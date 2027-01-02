# Tool improvements: what is done and what is not (6 Dec 2026)

For the team. This tracks the improvements to the client pipeline (the "decision maker" design) that need **no
accuracy-plan step**: none of them changes how the agent decides (rules, prompts, catalogue, verdicts). It sits next to
the roadmap in PR #74 (`docs/merge-and-dependency-roadmap.md`), which covers the merge check and dependency check
items that do need plan steps. The handover of 3-5 Dec (`docs/archive/handover-2026-12-05.md`) is the state before this.

## 1. At a glance

| # | Improvement | Status | PR |
|---|---|---|---|
| 1 | PR comment for the client pipeline | ✅ done, waiting for review | #86 |
| 2 | `change-intel doctor`: setup checker | ✅ done, waiting for review | #87 |
| 3 | Nightly full scan for the client pipeline | ✅ done, waiting for review | #88 |
| 4 | Advisory-mode report (evidence for 14.4) | ✅ done, waiting for review | #90 |
| 5 | The client's own model server | ✅ done, waiting for review | #89 |
| 6 | Better `change-intel init` (matrix jobs, reusable workflows, several workflows) | ⏳ not started | - |
| 7 | More result formats (Fortify `.fpr`, GitHub code scanning) | ⏳ not started | - |
| 8 | GitLab adapter (decide, gate, MR approvals as the review, MR note) | ✅ done, waiting for review (not yet run on a real GitLab) | #92 |

All six PRs say `Plan step: none` and have tests; #86-#90 passed CI (pytest on Ubuntu and Windows, image build). They were
checked (`git merge-tree`, every pair) to merge with each other and with the open PRs #74, #78 and #85 without conflicts.

```mermaid
flowchart LR
    subgraph PR["Every pull request"]
        D[decide] --> J[client's jobs]
        D --> M[merge check]
        D --> DP[dependency check]
        M --> C1["PR comment (#86)"]
        DP --> C1
        J --> G[gate]
        G --> C2["comment updated (#86)"]
    end
    subgraph Night["Every night"]
        N["all jobs, every finding (#88)"]
    end
    subgraph Setup["At setup and on demand"]
        DR["doctor (#87)"]
        AR["advisory report (#90)"]
    end
    MS["client's own model (#89)"] -.-> D
    GL["GitLab CI: same decide and gate (#92)"] -.-> G
```

## 2. What each one does

### 1. PR comment (#86)

The client pipeline wrote job summaries only, and nobody sees those unless they open the Actions run. Now one comment
on the pull request, updated in place, shows the risk and why, whether a reviewer must approve and why, the client's
jobs (and which the selection rule *would* run), the merge check and the dependency check, and after the gate its
table and result.

- `ci/client_comment.py`; jobs `change-intel-comment` (right after decide and the two checks, because the gate can
  wait hours for a reviewer) and `change-intel-comment-final` (after the gate) in `ci/github/client-pipeline-example.yml`.
- It decides nothing: the gate is still the only required check. It shows only files the gate would trust (same
  fingerprint check, now shared as `client_gate.check_handover`), and escapes everything from the change or the model.
- Same-repository PRs only: a fork PR's token cannot write comments, so fork PRs keep the job summaries.
- `change-intel init` and the demo generator wire both jobs.

### 2. `change-intel doctor` (#87)

On the client demo an administrator merged twice past a failing gate: the pipeline was right, the settings were not.
`python ci/client_doctor.py --repo OWNER/NAME` reads the repository's settings (read only) and lists what is wrong and
how to fix it: the gate is not a required check; admins can bypass it; the review environment has no reviewers or only
one; the catalogue is missing or invalid; the workflow uses `pull_request_target`, an unpinned image or a shallow
checkout; no CODEOWNERS; no model key; an old offline pack (`--pack`, shown not enforced).

Run on the client demo it found the two known problems at once: admins can merge past the gate, and there is one
reviewer (whose own PRs can never be approved).

### 3. Nightly full scan (#88)

`ci/github/client-nightly-example.yml` + `ci/client_nightly.py`: every catalogue job runs on the whole default branch
once a night and every finding counts. Once 14.4 lets the rule skip jobs on pull requests, this is the safety net that
catches whatever was skipped within a day. Until then it shows the old findings that `findings = "new"` leaves out.

### 4. Advisory-mode report (#90)

`python ci/advisory_report.py --repo OWNER/NAME --catalogue .change-intel/catalogue.toml` reads the client's past
pull request runs (read only) and reports, per job: how often the rule would have skipped it, the job-minutes saved,
and every time a job it would have skipped found something. This is the real-world evidence for the 14.4 decision
(14.3 used a replay of our benchmark).

First result on the client demo (8 runs, 5 PRs): bandit would be skipped once, osv three times, 0.6 of 5.3 job-minutes
saved, nothing missed. Too few runs to decide anything.

### 5. The client's own model server (#89)

Two settings in the client's repository: variable `CHANGE_INTEL_MODEL` (for example `ollama:qwen3:8b`, or
`openrouter:<model>` for any OpenAI-compatible server such as vLLM) and `CHANGE_INTEL_MODEL_URL`. Then the code never
leaves their network. With both unset nothing changes. **Another model is not measured**: our accuracy numbers are for
the Gemma + Qwen pair, while the rules' floor and the guard stay the same whatever the model.

### 8. GitLab adapter (#92)

`ci/gitlab/client-pipeline-example.yml` + `ci/gitlab_client.py`: the same decide and gate on GitLab CI. Decide runs in
stage `.pre`, the gate in `.post`. The gate reads the pipeline through the GitLab API: job states, each result file
from its own job's artifacts, and the merge request's approvals (someone other than the author) as the human review.
It can write one merge request note, updated in place. GitLab needs no fingerprints, because a job there cannot replace
another job's artifacts. Needs a project access token (Reporter, `read_api`; `api` for the note). **Not yet run on a
real GitLab instance**; no merge check and no `change-intel init` for GitLab yet; ships in the image from v0.2.5.

## 3. What has to happen next

| Step | Who | Why |
|---|---|---|
| ~~Review and merge #86-#92~~ done 7 Dec: reviewed, review fixes pushed to #86, #87, #90 and #92, all merged with every check green | the team | |
| ~~Tag the next engine release~~ done 7 Dec: **v0.2.5** (`main` ba28f3c, `sha256:8182fde2…`), signed, pinned in the GitHub, nightly and GitLab examples, the docs, the demo README and CLAUDE.md | team lead | |
| ~~Move the client demo to the new release; run the doctor on it~~ done 7 Dec: demo on v0.2.5; the doctor's first real run found 1 fail (admin bypass) and 4 warnings (one reviewer, self-review allowed, admins can skip the environment's reviewers, no CODEOWNERS), each checked against the GitHub API | owner of the demo repo | |
| Fix what the doctor reported in the demo: a second reviewer in `security-review`, then `enforce_admins` | owner of the demo repo | turning on `enforce_admins` first would leave no one able to approve or override |
| ~~Show the PR comment on the demo's PR #5 (do not merge #5)~~ done 7 Dec: run 47778411125, one comment updated in place (critical, review required, pyyaml reachable at `app.py:191`) | anyone | |
| ~~First GitHub run of the nightly scan~~ done 7 Dec: installed in the demo (`security-nightly.yml`), run 47823613622 passed, 3 SARIF files trusted, nothing found. The red case, a planted Bandit finding on a throwaway branch, ran too: run 47828795328 (v0.2.5, count only) and, after the demo moved to **v0.2.6** on 8 Dec, run 48009457355, whose summary lists the finding (`B307` · `nightly_probe.py:5` · message) | anyone | |
| Try #89 against one real self-hosted model in advisory mode | when a client asks | not tested against a live vLLM / LM Studio server |
| Run #92 on a GitLab.com test project in advisory mode (v0.2.5) | anyone with a GitLab account | tested only against a fake GitLab API |

## 4. Not started, and why

| # | What | Size | Why not yet |
|---|---|---|---|
| 6 | `change-intel init` for matrix jobs, reusable-workflow jobs and tool jobs spread over several workflows (today it lists them for a person to finish) | 1-2 days | Needs careful YAML editing and real client workflows to test against; worth doing when the first real client's workflow shows which case matters |
| 7 | Fortify `.fpr` reader; reading GitHub code scanning alerts for jobs that write no SARIF file | 1 day | No client has asked for Fortify yet; code scanning needs a token with `security-events: read` in the gate, a permission change to think through first |

Neither needs a plan step either; each can be its own PR.

## 5. Improvements that do need a plan step first

These make the agent smarter, so CLAUDE.md's rule applies: agree a plan step, then build. Each proposal can be its
own PR, like #78.

- the AI reviewer in the merge check (roadmap M1, M2);
- Java and C# in the merge and dependency checks (M3, D1); Django routes (M4); dependency chains (D2);
- the lighter model for fixes (F3);
- enforcing the offline pack's age (today shown only);
- a client-side equivalent of the two-user access test.
