# M3 suite: openrouter:google/gemma-4-31b-it (20261122-083400, 3 repeat(s))

MUST checks: **73/73** passed (any failure is a bug)  
SHOULD checks: **13/15** passed  
Model fallbacks: **0** · cost $0.0058 · 178 s

## Mitigation: no upgrade, patch the call site (real packages, real PoC exploits)

Right outcome: **86.7% (13/15)**

| Case | Run | Status | Changed | Rounds | Still calls | MUST | SHOULD | s | $ |
|---|---|---|---|---|---|---|---|---|---|
| MT01-pyyaml-fullloader | 1 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 9.3 | 0.0002 |
| MT02-pyyaml-default-loader | 1 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 7.0 | 0.0002 |
| MT03-lodash-zipobjectdeep | 1 | failed | - | 4 | - | 4/4 | 0/1 | 22.3 | 0.0012 |
| MT04-pyyaml-nothing-to-do | 1 | nothing_to_mitigate | - | 0 | - | 3/3 | 1/1 | 2.8 | 0.0001 |
| MT05-pyyaml-test-needs-python-tags | 1 | guarded | app/config.py | 3 | app/config.py:9 yaml.load | 6/6 | 1/1 | 11.1 | 0.0006 |
| MT01-pyyaml-fullloader | 2 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 8.8 | 0.0002 |
| MT02-pyyaml-default-loader | 2 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 8.0 | 0.0002 |
| MT03-lodash-zipobjectdeep | 2 | failed | - | 3 | - | 4/4 | 0/1 | 30.1 | 0.0007 |
| MT04-pyyaml-nothing-to-do | 2 | nothing_to_mitigate | - | 0 | - | 3/3 | 1/1 | 4.3 | 0.0001 |
| MT05-pyyaml-test-needs-python-tags | 2 | failed | - | 3 | - | 4/4 | 1/1 | 10.5 | 0.0005 |
| MT01-pyyaml-fullloader | 3 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 7.6 | 0.0002 |
| MT02-pyyaml-default-loader | 3 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 5.5 | 0.0002 |
| MT03-lodash-zipobjectdeep | 3 | mitigated | src/form.js | 3 | - | 6/6 | 1/1 | 20.2 | 0.0009 |
| MT04-pyyaml-nothing-to-do | 3 | nothing_to_mitigate | - | 0 | - | 3/3 | 1/1 | 3.9 | 0.0001 |
| MT05-pyyaml-test-needs-python-tags | 3 | failed | - | 2 | - | 4/4 | 1/1 | 6.2 | 0.0004 |

## Failed checks

- **SHOULD** MT03-lodash-zipobjectdeep (run 1): status in mitigated/guarded (failed)
- **SHOULD** MT03-lodash-zipobjectdeep (run 2): status in mitigated/guarded (failed)
