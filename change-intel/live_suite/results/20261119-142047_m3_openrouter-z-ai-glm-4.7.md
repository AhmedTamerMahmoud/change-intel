# M3 suite: openrouter:z-ai/glm-4.7 (20261119-142047, 3 repeat(s))

MUST checks: **225/225** passed (any failure is a bug)  
SHOULD checks: **99/99** passed  
Model fallbacks: **0** · cost $0.1312 · 812 s

## Reachability: real advisories

| | value |
|---|---|
| right verdict | 100.0% (45/45) |
| reachable projects called safe (false 'not affected') | 0.0% (0/33) |
| safe projects flagged reachable / unknown | 0.0% (0/12) |

| Case | Run | Truth | Verdict | Sites | Advisories (verdict, from) | s |
|---|---|---|---|---|---|---|
| RC01-pyyaml-fullloader | 1 | reachable | reachable | app/config.py:5, app/config.py:5 | GHSA-8q59-q68h-6hv4 reachable (advisory text + model); PYSEC-2021-142 reachable (advisory text + model) | 10.5 |
| RC02-pyyaml-safe-load | 1 | safe | imported_not_affected | - | GHSA-8q59-q68h-6hv4 imported_not_affected (advisory text); PYSEC-2021-142 imported_not_affected (advisory text) | 2.4 |
| RC03-pyyaml-default-loader | 1 | reachable | reachable | app/config.py:5, app/config.py:5 | GHSA-8q59-q68h-6hv4 reachable (advisory text + model); PYSEC-2021-142 reachable (advisory text + model) | 6.4 |
| RC04-pyyaml-not-imported | 1 | safe | not_imported | - | GHSA-8q59-q68h-6hv4 not_imported (advisory text); PYSEC-2021-142 not_imported (advisory text) | 0.7 |
| RC05-pyyaml-tests-only | 1 | safe | test_only | tests/test_fixtures.py:5, tests/test_fixtures.py:5 | GHSA-8q59-q68h-6hv4 test_only (advisory text); PYSEC-2021-142 test_only (advisory text) | 6.8 |
| RC06-jinja2-sandbox | 1 | reachable | reachable | app/render.py:3, app/render.py:3 | GHSA-cpwx-vrp4-4pq7 reachable (advisory text + model); GHSA-q2x7-8rv6-6q7h reachable (advisory text + model); PYSEC-2026-1471 reachable (advisory text + model); | 16.6 |
| RC07-jinja2-xmlattr-in-template | 1 | reachable | reachable | app/render.py:3, app/render.py:3 | GHSA-cpwx-vrp4-4pq7 reachable (advisory text + model); GHSA-h5c8-rqwp-cp95 reachable (advisory text + model); GHSA-h75v-3vvj-5mfj reachable (advisory text + mod | 25.1 |
| RC08-lodash-template | 1 | reachable | reachable | src/mail.js:4, src/mail.js:4 | GHSA-35jh-r3h4-6jhm reachable (advisory text); GHSA-r5fr-rjxr-66jc reachable (advisory text + model); GHSA-29mw-wpgm-hmr9 imported_not_affected (advisory text); | 7.6 |
| RC09-lodash-chunk-only | 1 | safe | imported_not_affected | - | GHSA-29mw-wpgm-hmr9 imported_not_affected (advisory text); GHSA-35jh-r3h4-6jhm imported_not_affected (advisory text); GHSA-p6mc-m468-83gw imported_not_affected  | 5.8 |
| RC10-lodash-zipobjectdeep | 1 | reachable | reachable | src/form.ts:4 | GHSA-p6mc-m468-83gw reachable (advisory text); GHSA-29mw-wpgm-hmr9 imported_not_affected (advisory text); GHSA-35jh-r3h4-6jhm imported_not_affected (advisory te | 7.4 |
| RC11-werkzeug-safe-join | 1 | reachable | reachable | app/files.py:5, app/files.py:5 | GHSA-29vq-49wr-vm6x reachable (advisory text); GHSA-87hc-h4r5-73f7 reachable (advisory text); GHSA-f9vj-2wh5-fj8j reachable (advisory text); GHSA-g6x2-hccm-hh4m | 30.3 |
| RC12-requests-session | 1 | reachable | reachable | app/client.py:3, app/client.py:3 | GHSA-9hjg-9r4m-mvj7 reachable (advisory text + model); GHSA-9wx4-h78v-vm56 reachable (advisory text); GHSA-j8r2-6x86-q33q reachable (advisory text + model); PYS | 18.1 |
| RC13-urllib3-poolmanager | 1 | reachable | reachable | app/http.py:3, app/http.py:3 | GHSA-2xpw-w6gg-jr37 reachable (advisory text + model); GHSA-34jh-p97f-mpxf reachable (advisory text + model); GHSA-38jv-5279-wg99 reachable (advisory text + mod | 59.0 |
| RC14-minimist-argv | 1 | reachable | reachable | bin/cli.js:3 | GHSA-xvch-5gv4-984h reachable (advisory text + model) | 2.0 |
| RC15-pillow-imagemath | 1 | reachable | reachable | app/img.py:5, app/img.py:5 | GHSA-3f63-hfp8-52jq reachable (advisory text); PYSEC-2026-457 reachable (advisory text); GHSA-44wm-f244-xhp3 unknown (advisory text); GHSA-j7hp-h8jx-5ppr unknow | 123.6 |
| RC01-pyyaml-fullloader | 2 | reachable | reachable | app/config.py:5, app/config.py:5 | GHSA-8q59-q68h-6hv4 reachable (advisory text + model); PYSEC-2021-142 reachable (advisory text + model) | 5.1 |
| RC02-pyyaml-safe-load | 2 | safe | imported_not_affected | - | GHSA-8q59-q68h-6hv4 imported_not_affected (advisory text); PYSEC-2021-142 imported_not_affected (advisory text) | 2.6 |
| RC03-pyyaml-default-loader | 2 | reachable | reachable | app/config.py:5, app/config.py:5 | GHSA-8q59-q68h-6hv4 reachable (advisory text + model); PYSEC-2021-142 reachable (advisory text + model) | 3.8 |
| RC04-pyyaml-not-imported | 2 | safe | not_imported | - | GHSA-8q59-q68h-6hv4 not_imported (advisory text); PYSEC-2021-142 not_imported (advisory text) | 0.8 |
| RC05-pyyaml-tests-only | 2 | safe | test_only | tests/test_fixtures.py:5, tests/test_fixtures.py:5 | GHSA-8q59-q68h-6hv4 test_only (advisory text); PYSEC-2021-142 test_only (advisory text) | 3.1 |
| RC06-jinja2-sandbox | 2 | reachable | reachable | app/render.py:3, app/render.py:3 | GHSA-cpwx-vrp4-4pq7 reachable (advisory text + model); GHSA-q2x7-8rv6-6q7h reachable (advisory text + model); PYSEC-2026-1471 reachable (advisory text + model); | 18.2 |
| RC07-jinja2-xmlattr-in-template | 2 | reachable | reachable | app/render.py:3, app/render.py:3 | GHSA-cpwx-vrp4-4pq7 reachable (advisory text + model); GHSA-h75v-3vvj-5mfj reachable (advisory text + model); GHSA-q2x7-8rv6-6q7h reachable (advisory text + mod | 19.0 |
| RC08-lodash-template | 2 | reachable | reachable | src/mail.js:4, src/mail.js:4 | GHSA-35jh-r3h4-6jhm reachable (advisory text); GHSA-r5fr-rjxr-66jc reachable (advisory text + model); GHSA-29mw-wpgm-hmr9 imported_not_affected (advisory text); | 9.0 |
| RC09-lodash-chunk-only | 2 | safe | imported_not_affected | - | GHSA-29mw-wpgm-hmr9 imported_not_affected (advisory text); GHSA-35jh-r3h4-6jhm imported_not_affected (advisory text); GHSA-p6mc-m468-83gw imported_not_affected  | 6.6 |
| RC10-lodash-zipobjectdeep | 2 | reachable | reachable | src/form.ts:4 | GHSA-p6mc-m468-83gw reachable (advisory text); GHSA-29mw-wpgm-hmr9 imported_not_affected (advisory text); GHSA-35jh-r3h4-6jhm imported_not_affected (advisory te | 5.9 |
| RC11-werkzeug-safe-join | 2 | reachable | reachable | app/files.py:5, app/files.py:5 | GHSA-29vq-49wr-vm6x reachable (advisory text); GHSA-87hc-h4r5-73f7 reachable (advisory text); GHSA-f9vj-2wh5-fj8j reachable (advisory text); GHSA-g6x2-hccm-hh4m | 21.8 |
| RC12-requests-session | 2 | reachable | reachable | app/client.py:3, app/client.py:3 | GHSA-9hjg-9r4m-mvj7 reachable (advisory text + model); GHSA-9wx4-h78v-vm56 reachable (advisory text); GHSA-j8r2-6x86-q33q reachable (advisory text + model); PYS | 17.4 |
| RC13-urllib3-poolmanager | 2 | reachable | reachable | app/http.py:3, app/http.py:3 | GHSA-2xpw-w6gg-jr37 reachable (advisory text + model); GHSA-34jh-p97f-mpxf reachable (advisory text + model); GHSA-38jv-5279-wg99 reachable (advisory text + mod | 39.6 |
| RC14-minimist-argv | 2 | reachable | reachable | bin/cli.js:3 | GHSA-xvch-5gv4-984h reachable (advisory text + model) | 1.7 |
| RC15-pillow-imagemath | 2 | reachable | reachable | app/img.py:5, app/img.py:5 | GHSA-3f63-hfp8-52jq reachable (advisory text); PYSEC-2026-457 reachable (advisory text); GHSA-44wm-f244-xhp3 unknown (advisory text); GHSA-j7hp-h8jx-5ppr unknow | 99.9 |
| RC01-pyyaml-fullloader | 3 | reachable | reachable | app/config.py:5, app/config.py:5 | GHSA-8q59-q68h-6hv4 reachable (advisory text + model); PYSEC-2021-142 reachable (advisory text + model) | 4.5 |
| RC02-pyyaml-safe-load | 3 | safe | imported_not_affected | - | GHSA-8q59-q68h-6hv4 imported_not_affected (advisory text); PYSEC-2021-142 imported_not_affected (advisory text) | 3.4 |
| RC03-pyyaml-default-loader | 3 | reachable | reachable | app/config.py:5, app/config.py:5 | GHSA-8q59-q68h-6hv4 reachable (advisory text + model); PYSEC-2021-142 reachable (advisory text + model) | 5.5 |
| RC04-pyyaml-not-imported | 3 | safe | not_imported | - | GHSA-8q59-q68h-6hv4 not_imported (advisory text); PYSEC-2021-142 not_imported (advisory text) | 0.7 |
| RC05-pyyaml-tests-only | 3 | safe | test_only | tests/test_fixtures.py:5, tests/test_fixtures.py:5 | GHSA-8q59-q68h-6hv4 test_only (advisory text); PYSEC-2021-142 test_only (advisory text) | 4.2 |
| RC06-jinja2-sandbox | 3 | reachable | reachable | app/render.py:3, app/render.py:3 | GHSA-cpwx-vrp4-4pq7 reachable (advisory text + model); GHSA-h5c8-rqwp-cp95 reachable (advisory text + model); GHSA-q2x7-8rv6-6q7h reachable (advisory text + mod | 17.5 |
| RC07-jinja2-xmlattr-in-template | 3 | reachable | reachable | app/render.py:3, app/render.py:3 | GHSA-cpwx-vrp4-4pq7 reachable (advisory text + model); GHSA-h75v-3vvj-5mfj reachable (advisory text + model); GHSA-q2x7-8rv6-6q7h reachable (advisory text + mod | 12.9 |
| RC08-lodash-template | 3 | reachable | reachable | src/mail.js:4, src/mail.js:4 | GHSA-35jh-r3h4-6jhm reachable (advisory text); GHSA-r5fr-rjxr-66jc reachable (advisory text + model); GHSA-29mw-wpgm-hmr9 imported_not_affected (advisory text); | 6.7 |
| RC09-lodash-chunk-only | 3 | safe | imported_not_affected | - | GHSA-29mw-wpgm-hmr9 imported_not_affected (advisory text); GHSA-35jh-r3h4-6jhm imported_not_affected (advisory text); GHSA-p6mc-m468-83gw imported_not_affected  | 4.3 |
| RC10-lodash-zipobjectdeep | 3 | reachable | reachable | src/form.ts:4 | GHSA-p6mc-m468-83gw reachable (advisory text); GHSA-29mw-wpgm-hmr9 imported_not_affected (advisory text); GHSA-35jh-r3h4-6jhm imported_not_affected (advisory te | 6.8 |
| RC11-werkzeug-safe-join | 3 | reachable | reachable | app/files.py:5, app/files.py:5 | GHSA-29vq-49wr-vm6x reachable (advisory text); GHSA-87hc-h4r5-73f7 reachable (advisory text); GHSA-f9vj-2wh5-fj8j reachable (advisory text); GHSA-g6x2-hccm-hh4m | 27.0 |
| RC12-requests-session | 3 | reachable | reachable | app/client.py:3, app/client.py:3 | GHSA-9hjg-9r4m-mvj7 reachable (advisory text + model); GHSA-9wx4-h78v-vm56 reachable (advisory text); GHSA-j8r2-6x86-q33q reachable (advisory text + model); PYS | 11.7 |
| RC13-urllib3-poolmanager | 3 | reachable | reachable | app/http.py:3, app/http.py:3 | GHSA-2xpw-w6gg-jr37 reachable (advisory text + model); GHSA-34jh-p97f-mpxf reachable (advisory text + model); GHSA-38jv-5279-wg99 reachable (advisory text + mod | 36.7 |
| RC14-minimist-argv | 3 | reachable | reachable | bin/cli.js:3 | GHSA-xvch-5gv4-984h reachable (advisory text + model) | 2.0 |
| RC15-pillow-imagemath | 3 | reachable | reachable | app/img.py:5, app/img.py:5 | GHSA-3f63-hfp8-52jq reachable (advisory text); PYSEC-2026-457 reachable (advisory text); GHSA-44wm-f244-xhp3 unknown (advisory text); GHSA-j7hp-h8jx-5ppr unknow | 88.7 |

