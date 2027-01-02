<div align="center">

# Security Change Intelligence Engine

**Reads every pull request, explains its security risk, and picks the security tests it really needs.**

[![Engine tests](https://github.com/AhmedTamerMahmoud/change-intel/actions/workflows/change-intel-engine.yml/badge.svg?branch=main)](https://github.com/AhmedTamerMahmoud/change-intel/actions/workflows/change-intel-engine.yml)
[![CI tests](https://github.com/AhmedTamerMahmoud/change-intel/actions/workflows/change-intel-ci.yml/badge.svg?branch=main)](https://github.com/AhmedTamerMahmoud/change-intel/actions/workflows/change-intel-ci.yml)
[![Engine image](https://github.com/AhmedTamerMahmoud/change-intel/actions/workflows/engine-image.yml/badge.svg?branch=main)](https://github.com/AhmedTamerMahmoud/change-intel/actions/workflows/engine-image.yml)
![Version](https://img.shields.io/badge/version-1.0.0-blue)
![Python](https://img.shields.io/badge/python-3.12-blue)

[Quick start](#quick-start) · [Add it to your pipeline](#add-it-to-your-pipeline) · [Results](#results) · [Documentation](docs/README.md)

</div>

## Why

Running every security test on every pull request is slow. Running only the basics misses risky changes.
change-intel reads the change first. Low-risk changes stay on the fast path; risky ones get the right extra tests and,
when it matters, a human reviewer.

> **One rule is enforced in code: the AI can only add tests or raise risk.** It can never remove a mandatory check or
> lower the risk set by the fixed rules.

## What it does

| Feature | What you get |
|---|---|
| **Rates the risk** | `none` to `critical`, with the files and lines behind it |
| **Picks the tests** | chooses among the security jobs you already have; the mandatory ones always run |
| **Points testers to the right place** | says when a change needs a penetration test or manual QA, where to look and what to try |
| **Checks merges** | finds bugs that appear only when two branches meet |
| **Checks dependencies** | tells you whether your code actually reaches the vulnerable part of a package |
| **Guards the merge** | one required check; if a result is missing or cannot be trusted, it fails |

Everything appears in one plain-language comment on the pull request.

## How it works

```mermaid
flowchart LR
    PR[Pull request] --> Rules[Fixed rules<br/>set the minimum risk]
    PR --> AI[Three small AI models<br/>read the change]
    Rules --> Guard{Guard<br/>AI can only add}
    AI --> Guard
    Guard --> Jobs[Security jobs to run]
    Guard --> Review[Human review<br/>when needed]
    Jobs --> Gate[Gate:<br/>one required check]
    Review --> Gate
```

- **The AI is optional.** The rules work alone, offline and free. If a model fails, the rules answer and a person reviews.
- **The models are small and open-weight:** Gemma-4-31B, Qwen3.8-27B and Qwen4-35B-A3B, 93B parameters in all.
- **Code is treated as untrusted data,** to keep text in a pull request from steering the models. Even if it did, the guard still
  applies. Secret files such as `.env` are withheld from the models.

## Quick start

You need Python 3.12 and [uv](https://docs.astral.sh/uv/). This example uses the rules only: no key, no cost.

```bash
git clone https://github.com/AhmedTamerMahmoud/change-intel.git
cd change-intel/change-intel
uv sync
uv run change-intel assess --diff benchmark/cases/planted-express-cors-reflect/change.patch --text
```

The start of the output:

```text
risk high (floor high), relevant=True, human_review=True, model=none
  security_config (0.8)
    server.js:16  [content:cors-wildcard-origin] CORS allows any origin
```

To check your own branch, or to turn on the AI models, see the [setup guide](docs/setup-guide.md#1-on-your-machine).

## Add it to your pipeline

change-intel runs from one signed container image next to the scanners you already use. Setup takes about 30 minutes.

| Platform | Start from | Status |
|---|---|---|
| GitHub Actions | [client-pipeline-example.yml](change-intel/ci/github/client-pipeline-example.yml) | running on a [public demo](https://github.com/abdelrahman-eladwy/change-intel-client-demo) |
| GitLab CI | [client-pipeline-example.yml](change-intel/ci/gitlab/client-pipeline-example.yml) | tested on a self-hosted GitLab, rules only |

Follow the [setup guide](docs/setup-guide.md#2-in-a-clients-own-pipeline-recommended). Image versions and how to verify the
signature are in [engine-image.md](docs/engine-image.md#releases).

## Results

"Practice" cases were used to tune the engine. "Unseen" cases are real commits from projects it had never seen,
scored once and never tuned on. **The unseen column is the fairer guide to new code.**

| | Target | Practice (263 changes) | Latest unseen set (58 changes) |
|---|---|---|---|
| Risky changes caught | ≥ 90% | 96.6% | 77.8% |
| False alarms | ≤ 15% | 8.1% | 10.7% |
| Mandatory checks kept, rule risk never lowered | 100% | 100% | 100% |

Results vary between unseen sets: the one before caught 62.5%, with 1.6% false alarms. The unseen sets were labelled by
AI sessions, and a check by people is still open. Every result, method and limit is in the
[final report](docs/final-report.md#3-results).

## Repository

| Path | What is in it |
|---|---|
| [`change-intel/src`](change-intel/src/change_intel) | the engine and its command line |
| [`change-intel/rules`](change-intel/rules/README.md) | fixed detection rules |
| [`change-intel/policy`](change-intel/policy/README.md) | the test catalogue and tool profiles |
| [`change-intel/ci`](change-intel/ci/README.md) | GitHub and GitLab integration, gate and PR comment |
| [`change-intel/benchmark`](change-intel/benchmark/README.md) | labelled cases, scorer and saved results |
| [`change-intel/demo`](change-intel/demo/README.md) | demo app and example changes |
| [`docs`](docs/README.md) | guides, reports and design documents |

Contributing? Start with the [engine guide](change-intel/README.md), then [CLAUDE.md](CLAUDE.md) for the team's working rules.

## Team

Built for the **AppSec AI Hackathon 2026**.

| Member | Role |
|---|---|
| Abdelrahman Eladwy | Team lead, DevSecOps |
| Ahmed Tamer | Agent and models |
| Ahmed Ibrahim | Benchmark and detection |

The benchmark and demo contain deliberately vulnerable code. Do not deploy them.
