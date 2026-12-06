# Merge check and dependency check: approved changes and how they shape the product

Proposed 3 Dec 2026 by Ahmed Tamer, `Plan step: none (design)`. **Status: approved by Ahmed Tamer; the team still has to agree it.**
The logic items below (M1-M5, D1, D2, F1, F3) need their own step in [accuracy-plan.md](accuracy-plan.md), agreed by the team,
before any code (CLAUDE.md section 1). M6, D3 and D4 are packaging and can start now.

**Progress (5 Dec):** order items 1-2 are done on `main`: M6 + D4 (PRs #75, #76, #79, release v0.2.3) and D3 (PRs #77,
#80-#83: mirrors, a weekly signed offline advisory pack, release v0.2.4). Item 3 (F1 + F2) is proposed as plan step 15 in
PR #78, waiting for the team. Details: [handover-2026-12-05.md](handover-2026-12-05.md).

An illustrated version with drawn diagrams exists as a Claude doc ("Change-Intel: How the Approved Changes Shape the Final
Product"); ask Ahmed Tamer to share it. This file is the copy in the repository and is the one to review.

## 1. Summary

After these changes, change-intel is one small engine image that **decides, checks and proposes**. The client's own pipeline
**runs and proves**. Nothing that installs or scans the client's code runs inside our image.

| Question | Answer |
|---|---|
| Does M6 mean the merge check is not in the Docker version? | Half. The merge check **code is inside the image** and runs there in the old pipeline. The new client pipeline (`decide`, client jobs, `gate`) **never calls it**. M6 adds it as an optional job. |
| D1: what if there is no internet? | An offline mode. The client points us to their package mirror (Artifactory / Nexus) and an offline advisory pack. With no data at all the answer is `unknown` and a review is asked for, never "safe". |
| F1: do we lose the call-site fix if the upgrade does not work? | **No.** Our image still writes both fixes: the upgrade first, and if the client's tests reject it, a call-site fix next. Only slower: a retry waits for one client CI run. |
| F2: do we still need the sandbox user after F1? | **No** for the new design: our image no longer installs or runs the client's code. Keep it only for the old self-contained pipeline. |
| F3: can a lighter model do it? | Mostly yes: version bumps need no model; give the model the advisory's fix commit as an example; a second try with the pair's other model; the client's CI is the judge. Fine-tuning: not now (15 examples, no budget). |

## 2. Today vs after

Blue = new with these changes.

```mermaid
flowchart LR
  subgraph T["Today (v0.2.2)"]
    direction LR
    t1["decide<br/>our image"] --> t2["client's own jobs"] --> t3["human review<br/>when risk is high"] --> t4["gate<br/>one required check"]
  end
  subgraph A["After M6 and D4: every PR"]
    direction LR
    a1["decide<br/>also picks our checks"] --> a2["client's own jobs<br/>unchanged"] --> a3["human review"] --> a4["gate<br/>reads our checks too"]
    a1 --> a5["merge check + dependency check<br/>our image, optional jobs, SARIF"]:::new --> a4
  end
  subgraph N["After F1: nightly auto-fix"]
    direction LR
    n1["fix proposer<br/>our image, no installs"]:::new --> n2["draft PR<br/>upgrade or patch"] --> n3["client's CI<br/>builds and runs tests"]:::new --> n4["gate<br/>verified or failed"]
    n4 -- "upgrade failed: propose a call-site patch next" --> n1
  end
  classDef new fill:#dbe9fb,stroke:#2f6fd6,stroke-width:2px;
```

The client changes nothing in their own jobs. The gate stays the one required check; it reads two more result files.

## 3. Merge check (M1-M6)

Today the merge check runs **no AI**: it finds only the 6 kinds of clash its rules know (removed symbol still used, signature
mismatch, control gap, duplicate definition, syntax error, tests failing after the merge).

```mermaid
flowchart LR
  p["two changes<br/>PR + PR or main"] --> m["test merge<br/>in memory"] --> r["rules<br/>6 known kinds"] --> ai["AI reviewer (M1)<br/>adds findings only"]:::new --> g["gate<br/>block or review"]
  cr["code readers<br/>Python, JS/TS now<br/>+ Django, Java, C# (M3, M4)"] --> r
  ev["evidence rule<br/>quote real lines from both PRs"] -.-> ai
  m2["M2 note<br/>names the pair risky together"]:::new --> g
  classDef new fill:#dbe9fb,stroke:#2f6fd6,stroke-width:2px;
```

Nothing the AI says can remove a rule finding or pass a pull request.

| Item | What changes | Effect on today's version | Effect on the design | Plan step |
|---|---|---|---|---|
| M1 AI reviewer | After the rules, the model pair reads both changes and says whether they are risky together; it must quote real lines from both | New step after the rules; rules unchanged; about two model calls per checked pair | Runs in our image like the assessment; the model key goes to this job only | Yes |
| M2 emergent note | When both PRs touch one security area, the comment names the pair (the 4 emergent pairs are caught today, but not explained) | Comment text and one rule | None | Yes |
| M3 Java, C# | Readers for Spring and ASP.NET routes and checks | New readers next to `merge_js.py` | A few MB of tree-sitter grammars; no JDK or .NET in the image | Yes |
| M4 Django | Read routes from `urls.py` | Small addition to the Python reader | None | Yes |
| M5 more real pairs | More real commit pairs that change routes (only 15 of 66 do today) | Test data only | None | Yes |
| M6 in client pipeline | Optional job; `decide` turns it on when other PRs are open; SARIF to the gate | Packaging | Needs full git history and a token that can list open PRs | No |

**Cost control for M1:** only pairs that touch the same files or the same security area go to the AI.

## 4. Dependency check (D1-D4)

```mermaid
flowchart LR
  s1["internet<br/>OSV, GitHub, registries"] --> w
  s2["client mirror + offline pack (D3)"]:::new --> w
  s3["no data at all<br/>air-gapped, not set up"] --> w
  w["reachability walk<br/>is the vulnerable function called?<br/>Python, npm + Maven, NuGet (D1)<br/>through dependency chains (D2)"]
  w --> v1["reachable: human review"]:::bad
  w --> v2["unknown: human review"]:::warn
  w --> v3["not affected: only when fully proven"]:::good
  classDef new fill:#dbe9fb,stroke:#2f6fd6,stroke-width:2px;
  classDef bad stroke:#c62828,stroke-width:2px;
  classDef warn stroke:#e6a700,stroke-width:2px;
  classDef good stroke:#2e7d32,stroke-width:2px;
```

No data, a blocked site or an unfinished walk always ends as `unknown`. The AI can add a review, never clear one.

**Air-gapped clients (D1 with D3):**

1. **Their own package mirror:** the client catalogue names their Artifactory / Nexus; package source comes from there instead of PyPI, npm, Maven Central or nuget.org.
2. **An offline advisory pack:** OSV's per-ecosystem database exports plus our list of vulnerable function names from fix commits, built and signed on a connected machine, copied in by the client.
3. **Age warning:** the PR comment says how old the pack is; past a set age every package becomes `unknown`.
4. **Nothing available:** every vulnerable package is `unknown` with a review; the pipeline neither crashes nor passes silently.

| Item | What changes | Effect on today's version | Effect on the design | Plan step |
|---|---|---|---|---|
| D1 Java, C# | Read Maven `-sources.jar` and NuGet source as text | New readers next to `fixsym.py` and `lockfiles.py` | No JDK or .NET in the image; needs Maven Central / nuget.org or the mirror | Yes |
| D2 dependency chains | Follow `express > body-parser > qs`; clear a package only when the walk is complete | Extends the chain lister | None | Yes |
| D3 mirrors and offline | Mirror address and offline pack in the client catalogue | A setting plus a pack loader | A new thing we build, sign and keep fresh: the offline pack | No |
| D4 in client pipeline | Optional job; `decide` turns it on when dependency files change | Packaging | Fits as is | No |

## 5. Dependency auto-fix (F1-F3)

Blue = runs in our image (no installs). The others run in the client's pipeline.

```mermaid
flowchart LR
  f1["vulnerable package<br/>found by reach"]:::ours --> f2["upgrade patch<br/>no model needed"]:::ours --> f3["client CI<br/>build + tests"] --> d{"tests pass?"}
  d -- yes --> ok["verified draft PR<br/>a person merges"]:::good
  d -- "no: failure log sent back" --> c1["call-site fix<br/>model pair (F3)"]:::ours --> c2["client CI<br/>tests + exploit check"] --> end1["verified PR,<br/>or a ticket for a person"]
  classDef ours fill:#dbe9fb,stroke:#2f6fd6,stroke-width:2px;
  classDef good stroke:#2e7d32,stroke-width:2px;
```

Nothing is merged automatically. A fix that fails twice becomes a ticket for a person, with both logs.

| | Today (fix inside our container) | After F1 (client proves it) |
|---|---|---|
| Languages it can fix | Python and Node (tools in our runner) | Any language the client already builds |
| Untrusted install scripts | Run next to our model key, need the sandbox user (F2) | Run in the client's CI; no sandbox needed |
| Retry after a failed fix | Seconds, inside one run | One client CI run, often the next night |
| Exploit check (PoC) | In our container | One more test step in the client's CI |
| Image size | Would need every language toolchain | Stays about 250 MB |

**F3, a lighter model:** (1) version bumps by rules, no model; (2) the advisory's fix commit as an example in the request;
(3) if Gemma's patch fails, Qwen gets it with the failure log; (4) the client's CI judges, so a weak answer means no PR,
never a bad merge; (5) no fine-tuning now. Target: mitigation suite 15/15 with the pair (Gemma alone 13/15, GLM-4.7 15/15).

**F4** (nightly jobs back on): parked until F1 is built.

## 6. The final product

```mermaid
flowchart TB
  subgraph I["Install once (client)"]
    direction LR
    i1["engine image<br/>signed, about 250 MB"] ~~~ i2["catalogue.toml<br/>client sets baseline"] ~~~ i3["change-intel init<br/>wires one workflow"]
  end
  subgraph P["Every PR"]
    direction LR
    p1["decide<br/>risk, which jobs run"] ~~~ p2["client jobs + merge and dependency checks"]:::new ~~~ p3["gate<br/>after review if needed"]
  end
  subgraph N["Every night"]
    direction LR
    n1["fix proposer"]:::new ~~~ n2["client CI proves"]:::new ~~~ n3["offline pack refresh"]:::new
  end
  subgraph S["What people see"]
    direction LR
    s1["one PR comment<br/>risk, evidence, why"] ~~~ s2["one required check<br/>pass, fail or review"] ~~~ s3["draft fix PRs<br/>already tested"]:::new
  end
  I --> P --> N --> S
  classDef new fill:#dbe9fb,stroke:#2f6fd6,stroke-width:2px;
```

What the client still does themselves: keep their scanners and tests working, name a second reviewer, turn on "include
administrators" (`enforce_admins`) in branch protection, and (air-gapped only) copy in the offline pack on a schedule.

## 7. Performance and cost

Measured today in our own suites (CLAUDE.md section 6, M3 suite runs of 19-21 Nov 2026):

```mermaid
xychart-beta
  title "Share right today (%): two of six below 100, both on the dependency side"
  x-axis ["Merge: planted", "Merge: real, no false alarm", "Auto-fix upgrades", "Call-site GLM-4.7", "Reachability", "Call-site Gemma"]
  y-axis "% right" 0 --> 100
  bar [100, 100, 100, 100, 93.3, 86.7]
```

(45/45, 66/66, 39/39, 15/15, 14/15, 13/15.)

What each change adds (estimates from today's measurements: the pair takes about 3.2 s and $0.002 per assessment):

| Change | Time added to a PR | Model cost | Image size | Network |
|---|---|---|---|---|
| M6, D4: two optional jobs | In parallel with the client's jobs; the gate waits for the slowest | None (rules) | None | Dependency job needs package sources |
| M1: AI reviewer | About one assessment per checked pair, a few seconds | About $0.002 per checked pair | None | Model API only |
| M3, D1: Java, C# | Small for reading code; downloading package source is the slow part | None | A few MB | Maven Central, nuget.org or the mirror |
| D2: dependency chains | Grows with the chains; cache per package version | None | None | More package downloads |
| D3: offline mode | Faster than online (local files) | None | None | None at PR time |
| F1: client proves fixes | Nothing on PRs; a retry waits one client CI run | None | Stays about 250 MB | None from our image |
| F3: lighter model plan | Nightly only | Lower: most upgrades use no model | None | Model API only |

## 8. Challenges

Placed by judgement, not measured.

```mermaid
quadrantChart
  title Challenges: how likely at a client vs how much it hurts
  x-axis Less likely --> Very likely
  y-axis Hurts a little --> Hurts a lot
  quadrant-1 Act now
  quadrant-2 Watch
  quadrant-3 Accept and measure
  quadrant-4 Fix in setup
  Admins can skip the gate: [0.9, 0.9]
  Code sent to a hosted model: [0.8, 0.8]
  Offline pack gets old: [0.65, 0.7]
  Shallow clone or no PR-list token: [0.85, 0.35]
  Client CI must run exploit tests: [0.75, 0.25]
  We must refresh the offline pack: [0.9, 0.15]
  Unread languages mean more reviews: [0.3, 0.75]
  AI merge reviewer adds noise: [0.35, 0.4]
  Slower PRs with many open PRs: [0.25, 0.2]
```

| Challenge | Where | What we do about it |
|---|---|---|
| Admins can skip the gate | Client's GitHub settings | `init` and the docs say to turn on "include administrators"; it happened in our own client demo on 3 Dec (#2) |
| Code sent to a hosted model | Client's data rules | Offer a local model (Ollama works today) and rules-only mode; say plainly what is sent |
| Offline pack gets old | Air-gapped clients | Pack age in every comment; past a set age every package is `unknown` |
| Shallow clone, no PR-list token | Client pipeline | `init` sets full history and the permission; without them the merge check reports "skipped", never a silent pass |
| Client CI must run exploit tests | Client pipeline | We ship the exploit check as a small script; without it a fix is "tests pass, not exploit-checked" |
| We must refresh the offline pack | Our team | A scheduled job builds and signs it, like the image |
| Unread languages, more reviews | Clients on Go / PHP | `unknown` + review can tire reviewers; add languages in the order clients need them |
| AI merge reviewer adds noise | Accuracy | Evidence rule plus a false-alarm target on real pairs before it is switched on |
| Slower PRs with many open PRs | Performance | Only pairs sharing files or an area go to the AI; results cached per pair |

## 9. Order of work

| Order | Items | Type | Plan step needed | Why this order |
|---|---|---|---|---|
| 1 | M6, D4 | Packaging | No | Puts both checks into the client pipeline management approved |
| 2 | D3 (offline mode, mirrors) | Packaging | No | Air-gapped clients cannot use D4 without it |
| 3 | F1 + F2 (propose here, prove in client CI; drop the sandbox) | Fix logic | Yes | Makes auto-fix fit the Docker design |
| 4 | M1 + M2 (AI reviewer, emergent note) | Merge logic | Yes | Biggest remaining gap; needs new test pairs first |
| 5 | F3 (lighter model for fixes) | Model choice | Yes | Measure on the 15 mitigation cases after F1 |
| 6 | M4, M5 (Django, more real pairs) | Merge logic, benchmark | Yes | Small, raises confidence |
| 7 | M3, D1, D2 (Java, C#, chains) | Merge and dependency logic | Yes | Largest; start when a first client names its languages |

**Parked, to revisit:** F4 (nightly jobs back on), B1 (both checks on real unseen PRs before the 31 Dec live demo), B2
(GitLab and Azure DevOps adapters), and `enforce_admins` in the client demo together with the second reviewer.
