# Notes: change-intel client demo

A small Flask notes app whose security pipeline is the **client's own tools**, with
[change-intel](https://github.com/AhmedTamerMahmoud/change-intel) as the decision maker. change-intel ships no scanners
here: it assesses each pull request, decides which of the client's jobs run and whether a human must approve, and its
gate is the one required check.

```
pull request
  ├─ change-intel decide      assess the change (engine image, pinned by digest), read .change-intel/catalogue.toml
  │                           from the base branch, output: jobs to run, risk, review yes / no
  ├─ the client's jobs        tests (pytest), gitleaks, bandit, osv (OSV-Scanner); each hands its result to the gate
  ├─ human-review             only when decide asks for it: someone other than the PR's author approves
  └─ change-intel gate        re-derives the decision, reads every job's result (SARIF / job state), fails closed;
                              counts only findings the PR introduced (`findings = "new"`)
```

**Job selection is on** (change-intel accuracy-plan step 14.4, from v0.3.1): the baseline (tests, Gitleaks) always runs;
Bandit and OSV-Scanner run when the change calls for them. The decision reports the jobs, the risk and the review.

Files: `.github/workflows/security.yml` (the pipeline), `.change-intel/catalogue.toml` (the client's jobs).
The app is intentionally small and used only for this demo; do not deploy it.

Demo pull requests: `demo/01-benign` (text change), `demo/03-authz-removal` (an owner check removed),
`demo/05-new-endpoint` (a new route), `demo/06-yaml-import` (YAML import with an unsafe loader and a vulnerable PyYAML).
