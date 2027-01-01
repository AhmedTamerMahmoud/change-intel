# M3 suite: openrouter:google/gemma-4-31b-it (20270101-013949, 3 repeat(s))

MUST checks: **81/81** passed (any failure is a bug)  
SHOULD checks: **15/15** passed  
Model fallbacks: **0** · cost $0.0273 · 404 s

## Mitigation: no upgrade, patch the call site (real packages, real PoC exploits)

Right outcome: **100.0% (15/15)**

| Case | Run | Status | Changed | Rounds | Still calls | MUST | SHOULD | s | $ |
|---|---|---|---|---|---|---|---|---|---|
| MT01-pyyaml-fullloader | 1 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 9.1 | 0.0003 |
| MT02-pyyaml-default-loader | 1 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 6.3 | 0.0002 |
| MT03-lodash-zipobjectdeep | 1 | guarded | src/form.js | 2 | src/form.js:16 lodash.zipObjectDeep, src/form.js:25 lodash.zipObjectDeep | 6/6 | 1/1 | 127.6 | 0.0074 |
| MT04-pyyaml-nothing-to-do | 1 | nothing_to_mitigate | - | 0 | - | 3/3 | 1/1 | 3.4 | 0.0001 |
| MT05-pyyaml-test-needs-python-tags | 1 | mitigated | app/config.py | 2 | - | 6/6 | 1/1 | 24.4 | 0.0024 |
| MT01-pyyaml-fullloader | 2 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 6.1 | 0.0004 |
| MT02-pyyaml-default-loader | 2 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 7.1 | 0.0002 |
| MT03-lodash-zipobjectdeep | 2 | mitigated | src/form.js | 1 | - | 6/6 | 1/1 | 51.3 | 0.0037 |
| MT04-pyyaml-nothing-to-do | 2 | nothing_to_mitigate | - | 0 | - | 3/3 | 1/1 | 2.6 | 0.0001 |
| MT05-pyyaml-test-needs-python-tags | 2 | mitigated | app/config.py | 2 | - | 6/6 | 1/1 | 27.9 | 0.0027 |
| MT01-pyyaml-fullloader | 3 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 6.9 | 0.0005 |
| MT02-pyyaml-default-loader | 3 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 5.9 | 0.0002 |
| MT03-lodash-zipobjectdeep | 3 | guarded | src/form.js | 3 | src/form.js:21 lodash.zipObjectDeep, src/form.js:23 lodash.zipObjectDeep | 6/6 | 1/1 | 74.9 | 0.0067 |
| MT04-pyyaml-nothing-to-do | 3 | nothing_to_mitigate | - | 0 | - | 3/3 | 1/1 | 3.0 | 0.0001 |
| MT05-pyyaml-test-needs-python-tags | 3 | mitigated | app/config.py | 2 | - | 6/6 | 1/1 | 24.9 | 0.0023 |

