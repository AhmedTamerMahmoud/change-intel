# Manual QA cases (plan step 19)

**Status: signed off by the team on 13 Dec 2026** (the benchmark lead and the team lead, recorded below; the sign-off was
given through Ahmed Tamer and written in by his session, which also wrote the QA rules). Management is shown this rule and
may still ask for changes; a change after labelling starts means relabelling every case it affects.

These cases measure one question, separate from every security measure of this benchmark:

> Could this change break an important user journey or business outcome that a human tester should check, and how?

A security fix can need no manual QA; a harmless checkout change can need a lot. **The security labels, risk and the
engine's security output play no part in a QA label.**

## Who labels (plan step 19)

- A separate Claude session, with no access to the QA rules (`policy/manual_qa.toml`, `src/change_intel/manual_qa.py`),
  selects the cases by the selection rule below, fixed before any candidate is listed, and labels every case blind:
  from the patch, the PR title and description and this guide only. No engine output, no security labels.
- Ahmed Ibrahim labels every `qa_holdout` case a second time, on his own, before seeing the first label. Disagreements
  are settled before any engine run; the agreement (and weighted kappa over the three levels) is reported.
- The session that builds the QA rules opens no QA case before its labels are frozen, and never opens `qa_holdout`.

## Selection rule (fixed before any candidate is listed)

- **Source:** merged pull requests (or their merge commits) of public open-source **applications** with a user interface or
  a public API (web shops, CMS, booking, project management, finance, forms), from projects used nowhere else in
  this benchmark or the live suite. Libraries and CLIs only for C3 / C6 contrasts.
- **Ordinary changes:** feature work, bug fixes, refactors, migrations, UI work, dependency updates. Security fixes are
  allowed but not sought.
- **Size:** one patch of at most 400 changed lines, code files the change needs (lockfiles and generated files may be
  left out and the case says so).
- **Split by project, never by case:** about 60 `qa_dev` and 40 `qa_holdout` cases; a project is in one split only. The
  split is decided by a fixed hash of the project name, written down before any case is labelled.
- **Mix to aim for** (a sampling goal, never a reason to change a label): about a third `required`, a quarter `consider`,
  the rest `none`, including look-alike contrasts: a checkout refactor vs a checkout behaviour change, a text edit vs a
  changed form interaction, an additive vs a converting migration, a routine vs a behaviour-changing dependency upgrade,
  internal security hardening vs a changed recovery flow.
- **Fallback** if time is short: 40 `qa_dev` + 30 `qa_holdout`, reported as preliminary.

## The labelling rule

Label the **consequence for users**, not the technology in the diff. The highest applicable level wins.

**required**: the change materially affects

| Rule | What | Examples |
|---|---|---|
| R1 | a business-critical user journey | checkout, placing orders, subscriptions, refunds, approvals, completing an application |
| R2 | a multi-step workflow or a consequential state transition | onboarding, cancellation, resuming a draft, submission and confirmation |
| R3 | business calculations or decisions with user consequences | prices, taxes, discounts, eligibility, balances, delivery charges |
| R4 | existing user data or its meaning | data migrations and conversions, changed defaults for existing records, import / export compatibility |
| R5 | substantial interaction or presentation that needs human judgement | redesigned forms, navigation, responsive layout, keyboard and accessibility-sensitive controls |
| R6 | a customer-visible integration or asynchronous flow | payment-provider UX, booking confirmations, synchronisation, notifications, recovery from an interrupted submission |

**consider**

| Rule | What |
|---|---|
| C1 | minor but visible UI or template behaviour |
| C2 | local form validation, error messages, empty states |
| C3 | public API or response-contract changes with plausible consumer impact |
| C4 | user-facing feature flags, defaults or runtime configuration |
| C5 | dates, time zones, currencies, localisation, sorting, filtering, pagination |
| C6 | runtime dependency upgrades with evidence of changed visible behaviour |

**none**: documentation, comments and test-only changes; formatting, renames and behaviour-preserving refactors; CI, build
and tooling; internal security hardening with no visible behaviour change; routine dependency and lockfile updates;
internal logging and metrics; small deterministic changes with no need for human verification.

**Conventions:**
1. Behaviour beats filenames: editing `checkout.py` is not R1 by itself.
2. The highest level wins: a mixed docs and checkout PR is labelled by the checkout part.
3. Security severity is not a QA criterion.
4. A test file in the change does not prove the journey is covered.
5. Materiality: a typo fix in a heading is `none`; changing the layout and steps of a checkout form is `required`.

**Calibration examples** (agreed with the rule; label new cases the same way):

| Change | Level |
|---|---|
| internal cryptographic library maintenance, behaviour unchanged | none |
| spelling fix in a static heading | none |
| optional internal database column added, not used yet | none |
| checkout button colour changed | consider |
| pagination default of a product list changed | consider |
| required-field error message on a profile form reworded and moved | consider |
| checkout button now opens a multi-step confirmation | required |
| a form's keyboard navigation rewritten | required |
| existing prices converted to another representation (cents to decimal) | required |
| approval workflow gains a step | required |

## case.toml

```toml
id = "qa-<project>-<short-description>"     # lower case, letters, digits, dots and dashes
split = "qa_dev"                            # qa_dev | qa_holdout | qa_holdout2 | qa_holdout3 (sealed: scored once, plan steps 19.6 / 20.5 / 25.7)
project = "owner/repo"
source_url = "https://github.com/owner/repo/pull/123"   # or .../commit/<sha>
title = "the PR title as written"
added_by = "19.2"

[labels.qa]
level = "required"                          # none | consider | required
rules = ["R1", "R3"]                        # every rule that applies; not for none
files = ["src/checkout/summary.tsx"]        # where a tester's journey starts in the patch; not for none
journeys = ["checkout"]                     # optional: short names of the affected journeys
must_check = ["discount and total agree"]   # optional: what a tester must check, in a few words each
note = "..."                                # optional: why, on a borderline case
labelled_by = "session"                     # session | ahmed-ibrahim (qa_holdout: both labels are kept, see below)
```

Next to it, `change.patch` (the PR's diff). On `qa_holdout` and `qa_holdout2` (plan step 20.1, `benchmark/qa_selection_holdout2.json`) the second label goes in `[labels.qa_second]` with the same
keys, and the settled label in `[labels.qa]` with `note` saying how a disagreement was settled.

`benchmark/validate_qa.py` checks every case: the keys, the levels, the rules of each level, that `files` are files of the
patch, that `none` has no rules or files, and that no project is in both splits.

## Metrics (plan step 19.5 / 19.6)

`required` recall and precision; `required` on cases labelled `none`; any level on `none`; three-level macro F1; a
labelled file among the first three hotspots; scenarios rated actionable by a human (a sample, rated without the
labels). Counts are reported next to every percentage, with the 3x3 confusion matrix.

## Sign-off

| Who | Role | Date | Changes asked |
|---|---|---|---|
| Ahmed Ibrahim | benchmark lead | 13 Dec 2026 | none; given through Ahmed Tamer and recorded by his Claude session at his request |
| Abdelrahman Eladwy | team lead | 13 Dec 2026 | none; given through Ahmed Tamer and recorded by his Claude session at his request |
| | management (shown the rule; optional comments) | | |
