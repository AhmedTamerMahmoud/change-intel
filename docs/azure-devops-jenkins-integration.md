# change-intel on Azure DevOps and Jenkins: integration design

**Status: proposal for Ahmed Tamer and the team, 1 Jan 2027. Nothing here is built.** `Plan step: none (design)`.
It extends [decision-maker-integration.md](decision-maker-integration.md): the agent chooses among the client's own
security jobs, and our gate judges their results. Code marked **not tested** has never run on the real platform.

## 1. Recommendation

| | Azure DevOps | Jenkins |
|---|---|---|
| **Use** | One versioned **`extends` template**. The client lists their scan jobs in it. | One **shared library**, started from a **central one-line pipeline** outside the application repository. |
| **Client adds** | About 15 lines of YAML plus the catalogue | About 6 lines of Groovy plus the catalogue |
| **Client installs** | Nothing from the Marketplace | One small plugin, *Multibranch Inline Pipeline Definition* |
| **Job choice** | A runtime `condition` on each job, added by the template | A plain `if` in the library |
| **Human review** | An approval on an Azure **environment** | The `input` step, limited to a reviewer group |
| **Required check** | Build validation branch policy | The code host's required status |
| **Main risk** | The pipeline file comes from the pull request, so a branch policy must guard it | Shared, long-lived agents: code from one build can tamper with another |

**One core, thin adapters.** All decisions stay in the Python scripts inside our signed image. An adapter only translates
names: where the base commit is, how a job ended, where a file goes. No platform gets its own copy of the rules.

**Order:** the shared core first, then Azure DevOps, then Jenkins. Change the order if the first client uses Jenkins.

## 2. How it fits together

```
                         pull request
                              |
      +-----------------------v------------------------+
      |  thin adapter: Azure template / Jenkins library |   knows the platform, decides nothing
      +-----------------------+------------------------+
                              |  base, head, author; later: job states + fingerprints
      +-----------------------v------------------------+
      |  shared core, in the signed image               |   same code on all four platforms
      |  decide.py · shadow.py · client_gate.py ·       |
      |  client_comment.py · client_nightly.py          |
      +-----------------------+------------------------+
                              |
   decide ----> client's chosen scan jobs ----> human review ----> gate ----> required check
  (model key)     (client's tools, no key)      (only if needed)   (fails closed)
```

The neutral contract already exists. `client_gate.py --needs-json` reads this, whatever produced it:

```json
{"decide":   {"result": "success", "outputs": {"handover": "assessment.json=<sha256> changes.diff=<sha256>"}},
 "gitleaks": {"result": "failure", "outputs": {"result-sha256": "<sha256>"}}}
```

Two things vary separately, so they should be separate modules:

- **Where the pipeline runs:** GitHub Actions, GitLab CI, Azure Pipelines, Jenkins.
- **Where the code lives:** GitHub, GitLab, Azure Repos, Bitbucket. Comments and required checks belong here. Jenkins with
  GitHub and Azure Pipelines with GitHub then share one GitHub module.

## 3. What the client adds

### 3.1 Azure DevOps (**not tested**)

`.change-intel/azure-pipelines.yml`, next to `.change-intel/catalogue.toml`:

```yaml
trigger: none
resources:
  repositories:
  - repository: changeintel
    type: git                                  # a copy of our small template repository, in the client's project
    name: Security/change-intel-templates
    ref: refs/tags/v0.4.0                      # example; a commit SHA is stricter
extends:
  template: azure/security.yml@changeintel
  parameters:
    jobs:                                      # the client's own jobs; names match the catalogue
    - job: gitleaks
      steps:
      - script: gitleaks dir . --report-format sarif --report-path gitleaks.sarif
    - job: snyk
      steps:
      - script: snyk test --sarif-file-output=snyk.sarif
```

The result file name comes from the catalogue, so the client does not repeat it.

Settings, once per repository (`change-intel doctor` would check them):

1. Create the pipeline from that file, and add it as a **required, automatic build validation policy** on the main branch.
2. Add an **automatically included required reviewer** (the security team) for the path `/.change-intel/*`. Also turn on
   the option that resets votes when new changes are pushed.
3. Create the environment `change-intel-review` with an approval. Turn off self-approval.
4. Put the model key in the secret variable group `change-intel`, allowed for this pipeline only.

For code on **GitHub**, add `pr: [main]` to the file. Replace steps 1 and 2 with GitHub's required check and CODEOWNERS.

### 3.2 Jenkins (**not tested**)

In the configuration of the multibranch job or organization folder, *not* in the application repository:

```groovy
@Library('change-intel@v0.4.0') _
changeIntel(
  gitleaks: { sh 'gitleaks dir . --report-format sarif --report-path gitleaks.sarif' },
  snyk:     { sh 'snyk test --sarif-file-output=snyk.sarif' }
)
```

The application repository gets only `.change-intel/catalogue.toml`. That file also serves as the plugin's marker file:
Jenkins builds only the branches that have it.

Settings, once per folder:

1. Install the plugin and add our library to the folder, pinned to a tag.
2. Give `decide` and `gate` a trusted agent label: fresh agents, or agents that never run pull request code.
3. Store the model key as a credential in this folder only.
4. Create the reviewer group.
5. Make this job's status required on the code host.

**A quicker trial:** the same call in a `Jenkinsfile` needs no plugin. But a pull request from the same repository can
then edit it, so use this only with a required owner review on that file.

## 4. Options compared

### 4.1 Azure DevOps

| Option | Setup effort | Security | Maintenance | Client installs |
|---|---|---|---|---|
| A. Copy a full YAML file, as on GitHub today | High: several hundred lines | Same as B, but easy to edit wrongly | High: each repository drifts | Nothing |
| **B. `extends` template (recommended)** | **Low: about 15 lines** | **Good: the structure is ours, and a policy guards the file** | **Low: change one tag** | **Nothing** |
| C. Marketplace extension (tasks or a decorator) | Low per repository, high per organization | A decorator affects every pipeline in the organization | High: a second product to build and publish | An extension, by an organization administrator |
| D. Pipeline file in a central repository | Medium | Best: a pull request cannot touch it | Low | Nothing |
| E. Our own service that posts a status | Low for the client | Independent of the pipeline, but the service sees the code | Highest: a service running all day | A service connection |

**Why B:** the official documentation shows a template looping over the caller's jobs, adding dependencies and wrapping
their steps [A1]. That is exactly our need. C can add steps to jobs but cannot express our four stages [A2].
**D is the likely next level.** The documentation does not say whether a build validation policy works with a pipeline
file from another repository. Test that first (section 9); if it works, the client snippet stays the same.

### 4.2 Jenkins

| Option | Setup effort | Security | Maintenance | Client installs |
|---|---|---|---|---|
| A. Copy a full `Jenkinsfile` | High | Weak: the pull request can edit it | High | Nothing |
| B. Shared library called from the repository's `Jenkinsfile` | Lowest | Medium: needs an owner review on that file | Low | Nothing |
| **C. Same library, called from a central definition (recommended)** | **Low** | **Best: the pull request cannot touch the definition** | **Low** | **One small plugin** |
| D. Our own Jenkins plugin in Java | Low for the client | A plugin bug can affect the whole controller | Highest: Java, Jenkins versions, security releases | Our plugin |
| E. Separate job started by a webhook | High | Good | Medium: webhook, token and status code for each code host | Usually a webhook plugin |

**Why C:** Jenkins' own security guide names central definitions as the case where its `Jenkinsfile` credential concerns
no longer apply [J1]. The Jenkins security team wrote this plugin for its own use, and its documentation suggests exactly
our pattern: a one-liner that calls a shared library [J2]. Its last source change was in August 2025, so check its
maintenance before the first client. The fallbacks are *Pipeline: Multibranch with defaults* and *Remote Jenkinsfile
Provider* [J3, J4].

B and C use the same library, so a client can try B and move to C without new code.

## 5. The nine questions

### 5.1 Starting a run, and the right commits

**Azure Repos.** A YAML `pr:` trigger does not work. The build validation policy starts the run, on the merge commit of
source and target [A3]. Draft pull requests do not start it.
**GitHub code on Azure Pipelines.** `pr:` works, also on the merge commit [A4].

In both cases the adapter uses `HEAD^1` (target) and `HEAD`. It must set `fetchDepth: 0`, because new pipelines can
default to a depth of 1 [A3], and must stop if `HEAD` is not a merge or `HEAD^1` is not on the target branch.

**Jenkins.** The branch source plugin finds the pull request and sets `CHANGE_ID` [J5] and `CHANGE_TARGET`. Choose the
strategy that builds the pull request merged with its target. The adapter fetches `CHANGE_TARGET` itself and computes the
base from it, because we have not confirmed the parent order for all three code hosts. GitHub, GitLab and Bitbucket use
the same library; only the branch source and the host module differ.

### 5.2 Choosing jobs while the pipeline runs

**Azure.** `decide` sets an output variable. The template gives every job this condition (**not tested**):

```yaml
# inside the template, for each ${{ job }} in parameters.jobs
condition: |
  and(not(canceled()),
      or(ne(stageDependencies.decide.decide.result, 'Succeeded'),
         contains(stageDependencies.decide.decide.outputs['pick.run'], '"${{ job.job }}"')))
```

If `decide` fails, every job runs and the gate fails. Baseline jobs are always in the list. Template `${{ }}` expressions
cannot make this choice, because they are fixed before the run starts.

**Jenkins.** The library loops over the client's closures and skips those not chosen, before it asks for an agent. We
prefer scripted code to Declarative `when`: the client writes less, and Declarative's *Restart from Stage* does not apply.
*Replay* still lets a user with that permission change the script, so restrict it.

### 5.3 Running the signed image

| Where | How |
|---|---|
| Linux agent with Docker | `docker run` with the image pinned by digest. **The default on both platforms.** |
| Azure container job | Avoid. Azure asks for an image with no `ENTRYPOINT` and a privileged user [A5]; ours has an `ENTRYPOINT` and a normal user. |
| Kubernetes agents (Jenkins) | A pod container with our digest. Replace the entrypoint with `sleep` and set `runAsUser` to match the workspace [J6]. |
| Windows agents | The client's scans can run there. `decide` and `gate` need one Linux agent, because our image is Linux only. The step that computes a fingerprint needs a PowerShell version. |
| Offline agents | Copy the image by digest to the internal registry, with its signature. Use the client's own model server or rules only, and the offline advisory pack. |

Check the signature once, when the image is mirrored or the pin changes. Checking it on every run is stronger but needs
`cosign` on the agent.

### 5.4 Results and fingerprints

Same rule as GitHub: **a file is trusted only if its SHA-256 matches a value another job could not change.**

| | Files | Trusted value | Still to prove |
|---|---|---|---|
| Azure | Pipeline artifacts; build artifacts on Azure DevOps Server [A6] | Output variable of the job that wrote the file | That a job cannot use its access token to change another job's output or result. Microsoft does not promise this in the pages we read. |
| Jenkins | `stash`, kept on the controller [J7] | A Groovy variable, held by the controller | Safe only if the agents are isolated from each other |

Extra rules for the adapters:

- **Keep pull request code out of scan jobs.** Unit tests and builds should run in a separate pipeline. This also reduces
  the unproven Azure risk above.
- **Azure: limit log commands.** Any text a step prints can set variables [A7]. Steps that print pull request or model
  text must use `target: {commands: restricted, settableVariables: none}`. The step that writes the outputs prints nothing else.
- **Azure: `SucceededWithIssues` counts as a failure.** The template sets `continueOnError` so that old findings do not fail
  the run, and a failed scan then ends in this state. Reading it as success would let a failed exit-only job pass. We
  reproduced that mistake in the local test (section 8).
- **Jenkins: no shared agents.** Jenkins warns that builds on one agent can manipulate each other's results [J8]. Never
  run builds on the controller.

### 5.5 Required check and human review

**Azure check.** The build validation policy requires the run to succeed. When the source branch changes, an automatic
policy always expires the old result [A8]. Set it to expire when the target changes too. Keep both "Bypass policies"
permissions away from everyone, administrators included.

**Azure review.** A separate stage uses the protected environment, so Azure asks for approval only when that stage's
condition is true [A9]. Three details matter:

- The approval belongs to one run. A new commit starts a new run, so an old approval never carries over.
- A timeout marks the stage skipped [A9]. The gate treats that as not approved.
- Azure can create a missing environment automatically, with no approval on it [A10]. So the review job must confirm a
  real approval and who gave it. The REST API returns the approver [A11], but we have not confirmed how to link an
  approval to a run. If it cannot confirm, it fails.

**Jenkins check.** The branch source plugin reports the build result to the code host. A failed gate fails the build.

- **GitHub:** the status is `continuous-integration/jenkins/pr-merge`. If the client already has a Jenkins job on the
  repository, both jobs write the same name, so ours needs its own label [J9].
- **GitLab:** results go to the head commit as pipeline status, but not for merge requests from forks [J10]. Those stay blocked.
- **Bitbucket:** the plugin sends a build status. On Bitbucket Cloud, *enforcing* merge checks needs the Premium plan [B1].

**Jenkins review.** The library calls `input` outside any agent, with a `submitter` group, and records who approved. It
belongs to one build, so a new commit needs a new approval. Two limits: Jenkins administrators can always approve [J11],
and Jenkins user names may differ from code host names. The client must supply a name mapping or share one login. If the
library cannot tell that the approver is not the author, it fails.

### 5.6 The pull request comment

The comment never decides anything. **Default: a run summary only**, as on GitLab today. A comment is opt-in:

- **Azure Repos:** posting needs the "Contribute to pull requests" permission, which also allows **voting** [A12]. All jobs
  of the pipeline share the same build identity. Granting it could let pull request code approve its own pull request, so
  never grant it. Use a separate identity whose token only the comment job gets.
- **Jenkins:** a separate credential for the code host, used only in the comment step.
- **Updating in place:** find our own comment by its hidden marker and author, as today. Azure's API can update a comment [A13].

### 5.7 The model key

| | Where | Kept from pull request code by |
|---|---|---|
| Azure | Secret variable group, used only by the `decide` stage | Pipeline permission for this pipeline only, a *required template* check [A9], and the reviewer on `.change-intel/` |
| Jenkins | Credential in the security job's own folder, used only around `decide` | The central definition. With a `Jenkinsfile`, anyone who can change it can use the folder's credentials [J1]. |

**The required template check is not enough alone.** A pull request could keep `extends` and still try to add the group at
the top of the file or inside a job. The template should reject that where it can; the required reviewer is the real control.
But a run starts before anyone reviews, so **a person who can push a branch may be able to read the key**. GitHub has the
same limit today. Use a key with a low spending limit, or option D.

**Forks:** Azure does not give secrets to GitHub fork builds by default [A4]. Azure Repos forks build like any other
pull request [A3], so they need the same controls as branches. In Jenkins set fork trust to "Nobody". Without a key,
`decide` uses rules only and the gate still works.

### 5.8 The nightly full scan

Same definition, different mode: every catalogue job runs, and `client_nightly.py` reports.

- **Azure:** a `schedules:` block with `always: true`. The schedule is read from the branch's own YAML file, in UTC [A14].
- **Jenkins:** the library adds a `cron` trigger on the main branch only.

### 5.9 Nothing important is read from the pull request

| | Catalogue | Pipeline definition |
|---|---|---|
| Azure | From `HEAD^1`, the target branch | The template comes from the pinned repository. **The short client file comes from the merge result**, so the required reviewer on `.change-intel/` protects it. Option D would remove this gap. |
| Jenkins | From the target branch | From the Jenkins configuration. The pull request has no say. |

If a pull request deletes a job from the Azure file, the gate still expects it from the target branch's catalogue and
fails. If it empties the whole file, only the reviewer policy stops it. That is why setting 2 in section 3.1 is not optional.

**A gap in our engine to fix later:** a change to `azure-pipelines.yml` or `Jenkinsfile` already forces a human review, but
`azure-pipelines-security.yml`, `.azuredevops/` and `Jenkinsfile.security` do not. Keeping the file in `.change-intel/`
avoids the gap today.

## 6. Making it easy: `init` and `doctor`

The client should run two commands and review one pull request.

| | Azure DevOps | Jenkins |
|---|---|---|
| **`init`** | Reads the client's pipelines, finds known tools (scripts and Marketplace tasks), and writes the catalogue and the short file | Reads the `Jenkinsfile`, writes the catalogue and a draft of the one-liner, and prints the Job DSL for the job |
| **`init` cannot** | Move jobs hidden in the client's own templates; it lists them | Understand every Groovy program; it copies simple `sh` steps and lists the rest |
| **`doctor`** | Policy required and automatic, reviewer on `.change-intel/`, vote reset, bypass permissions, environment approval, variable group access, tag exists | Plugin and versions, library pinned, controller runs no builds, trusted label exists, credential scope, fork trust, required status on the code host |

`doctor` stays read only. What it cannot read is a warning, never "fine". Start with **advisory mode** in the catalogue:
every scan runs, and the client sees what would be skipped.

## 7. Reuse and new work

**Reused unchanged:** the engine, catalogue, tool profiles, selection rule, gate rules, fingerprints, nightly report,
comment text, dependency check, signed image, advisory pack.

| New part | Size (code and tests) | Notes |
|---|---|---|
| Shared core: pipeline context, job states, file hand-over | Medium, 400-600 lines | Mostly moves code out of YAML. GitHub and GitLab keep working as they are and move over later. |
| Code host modules: comment for GitHub, Azure Repos, Bitbucket | Medium, 400-600 lines | GitLab exists in `gitlab_client.py` |
| Azure template | Medium, 300-400 lines | Includes the PowerShell fingerprint step |
| Azure review check | Small, 150-250 lines | |
| Jenkins shared library | Medium, 300-400 lines | |
| `init` for Azure | Medium, 400-500 lines | Reuses tool detection |
| `init` for Jenkins | Medium, 300-400 lines | Draft only |
| `doctor` for both | Large, 600-800 lines | Each platform has its own API |
| Merge check against other open pull requests | Medium | Needs each host's API. Leave out of the first version, as on GitLab. |
| Setup guides | Small | One page each |

The sizes are estimates, judged against `gitlab_client.py` (418 lines) and `client_doctor.py` (408 lines). The first usable
version of each platform needs only the core, the template or library, and the guide.

## 8. What we tested, and what we did not

**Run locally on 1 Jan 2027, no model, no cost.** We used a throw-away git repository with a real merge commit, and the
current `decide.py` and `client_gate.py`, unchanged:

- The pull request emptied its own catalogue. Reading `HEAD^1` still gave the target branch's catalogue, and a human
  review was required.
- We translated Azure job states into the gate's input. The gate passed the good run. It failed when: the approval was
  missing, a baseline job was skipped or removed, `decide` failed, a fingerprint was missing, a result file was swapped,
  or the assessment was replaced.
- Reading `SucceededWithIssues` as success let a failed exit-only job pass. Reading it as failure blocked it.
- The Jenkins control flow ran in plain Groovy with fake steps. It behaved correctly when `decide` failed, when the author
  approved their own change, and when the approval was rejected.

**Not tested:** any YAML on Azure DevOps, any Groovy inside Jenkins, every permission, approval, policy and API call.

## 9. Test plan

**First, short experiments that could change this design:**

1. Azure: can a build validation policy use a pipeline file from another repository? (Decides option D.)
2. Azure: does the policy accept a run that "partially succeeded"? If not, the gate must post its own status, which an
   Azure status policy can require from one named identity [A15].
3. Azure: can a job's access token change another job's outputs, result or artifacts?
4. Azure: can the review job link an approval to its own run?
5. Jenkins: do the plugin, a folder library and our calls work inside the Groovy sandbox?

**Then:**

- **Unit tests** in `ci/tests` with a fake Azure, Jenkins and Bitbucket API, as for GitLab.
- **The same cases on every platform:** one shared set of scenarios must give the same gate result on all four.
- **Real runs:** Jenkins can run in Docker on our own machine at no cost. Azure DevOps needs an organization, which the
  team must create or provide.
- **Replay** the 8 pull requests of `live_suite/client_sim/`.
- **Attack tests:** a pull request that swaps a result, empties the pipeline file, prints log commands, reads the key,
  approves itself, or reuses an old approval after a new commit.

## 10. Questions for the team

1. **Which platform does the first client use**, and where is their code? We suggest Azure DevOps first.
2. **Cloud or server?** Azure DevOps Server needs build artifacts, and some policies need version 2022.1 or later.
3. **May we ask Jenkins clients for one plugin?** If not, we use the `Jenkinsfile` version with an owner review.
4. **Where do the template and library live?** We suggest one small public repository that clients copy into their own
   system, so their pipelines never depend on ours.
5. **Who provides a test Azure DevOps organization?** This session may not create accounts.
6. **Is "summary only, comment opt-in" acceptable** as the default on both platforms?

## 11. Sources

Read on 1 Jan 2027. The Azure pages were read directly. For Jenkins, `jenkins.io` and `plugins.jenkins.io` were not
reachable, so we read the official sources of the same pages on GitHub, except where marked. Pages marked *(extract)* were
seen only as search extracts: check them before building.

Azure DevOps (`https://learn.microsoft.com/en-us/azure/devops/...`):

- [A1] [Template expressions](https://learn.microsoft.com/en-us/azure/devops/pipelines/process/template-expressions), iterative insertion; [Templates](https://learn.microsoft.com/en-us/azure/devops/pipelines/process/templates), pinning to a tag or commit
- [A2] [Pipeline decorators](https://learn.microsoft.com/en-us/azure/devops/extend/develop/add-pipeline-decorator)
- [A3] [Azure Repos Git](https://learn.microsoft.com/en-us/azure/devops/pipelines/repos/azure-repos-git)
- [A4] [GitHub repositories](https://learn.microsoft.com/en-us/azure/devops/pipelines/repos/github)
- [A5] [Container jobs](https://learn.microsoft.com/en-us/azure/devops/pipelines/process/container-phases)
- [A6] [PublishPipelineArtifact@1](https://learn.microsoft.com/en-us/azure/devops/pipelines/tasks/reference/publish-pipeline-artifact-v1)
- [A7] [Templates for security](https://learn.microsoft.com/en-us/azure/devops/pipelines/security/templates); [step target](https://learn.microsoft.com/en-us/azure/devops/pipelines/yaml-schema/target)
- [A8] [Branch policies](https://learn.microsoft.com/en-us/azure/devops/repos/git/branch-policies)
- [A9] [Approvals and checks](https://learn.microsoft.com/en-us/azure/devops/pipelines/process/approvals)
- [A10] [Environments](https://learn.microsoft.com/en-us/azure/devops/pipelines/process/environments)
- [A11] [Approvals REST API](https://learn.microsoft.com/en-us/rest/api/azure/devops/approvalsandchecks/approvals/query)
- [A12] [Permissions](https://learn.microsoft.com/en-us/azure/devops/organizations/security/permissions); [job access tokens](https://learn.microsoft.com/en-us/azure/devops/pipelines/process/access-tokens)
- [A13] [Update a pull request comment](https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-request-thread-comments/update)
- [A14] [Scheduled triggers](https://learn.microsoft.com/en-us/azure/devops/pipelines/process/scheduled-triggers)
- [A15] [Status policy](https://learn.microsoft.com/en-us/azure/devops/repos/git/pr-status-policy)
- Also used: [expressions](https://learn.microsoft.com/en-us/azure/devops/pipelines/process/expressions), [predefined variables](https://learn.microsoft.com/en-us/azure/devops/pipelines/build/variables), [variable groups](https://learn.microsoft.com/en-us/azure/devops/pipelines/library/variable-groups)

Jenkins and code hosts:

- [J1] [Securing organization folders and multibranch pipelines](https://www.jenkins.io/doc/book/security/securing-org-folders-and-multibranch-pipelines/)
- [J2] [Multibranch Inline Pipeline Definition](https://github.com/jenkinsci/inline-pipeline-plugin)
- [J3] [Pipeline: Multibranch with defaults](https://github.com/jenkinsci/pipeline-multibranch-defaults-plugin)
- [J4] [Remote Jenkinsfile Provider](https://github.com/jenkinsci/remote-file-plugin)
- [J5] [Branches and pull requests](https://www.jenkins.io/doc/book/pipeline/multibranch/)
- [J6] [Kubernetes plugin](https://github.com/jenkinsci/kubernetes-plugin)
- [J7] [Pipeline basic steps](https://www.jenkins.io/doc/pipeline/steps/workflow-basic-steps/) *(extract)*
- [J8] [Securing builds](https://www.jenkins.io/doc/book/security/securing-builds/); [controller isolation](https://www.jenkins.io/doc/book/security/controller-isolation/)
- [J9] [GitHub Branch Source](https://github.com/jenkinsci/github-branch-source-plugin); [custom notification context](https://github.com/jenkinsci/github-scm-trait-notification-context-plugin)
- [J10] [GitLab Branch Source](https://github.com/jenkinsci/gitlab-branch-source-plugin); [Bitbucket Branch Source](https://github.com/jenkinsci/bitbucket-branch-source-plugin)
- [J11] [Input step](https://plugins.jenkins.io/pipeline-input-step/) *(extract)*; [shared libraries](https://www.jenkins.io/doc/book/pipeline/shared-libraries/); [pipeline syntax](https://www.jenkins.io/doc/book/pipeline/syntax/)
- [B1] [Bitbucket Cloud merge checks](https://support.atlassian.com/bitbucket-cloud/docs/suggest-or-require-checks-before-a-merge/) *(extract)*
