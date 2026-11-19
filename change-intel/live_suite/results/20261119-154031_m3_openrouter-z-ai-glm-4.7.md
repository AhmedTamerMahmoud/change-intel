# M3 suite: openrouter:z-ai/glm-4.7 (20261119-154031, 3 repeat(s))

MUST checks: **239/240** passed (any failure is a bug)  
SHOULD checks: **31/31** passed  
Model fallbacks: **0** · cost $0.0170 · 405 s

## Dependency fix: real upgrades

| Case | Run | Status | From -> to | Model patches | Guard rejections | Changed | MUST | SHOULD | s | $ |
|---|---|---|---|---|---|---|---|---|---|---|
| DF01-jinja2-markup-moved | 1 | failed | 2.11.3 -> - | 1 | 0 | - | 3/4 | 0/0 | 11.8 | 0.0016 |
| DF02-werkzeug-url-quote-removed | 1 | verified | 2.2.3 -> 3.1.9 | 1 | 0 | app.py, requirements.txt | 7/7 | 2/2 | 15.9 | 0.0004 |
| DF03-urllib3-method-whitelist | 1 | verified | 1.26.5 -> 2.8.0 | 1 | 0 | app.py, requirements.txt | 7/7 | 2/2 | 15.9 | 0.0006 |
| DF04-pyyaml-no-code-change | 1 | verified | 5.3.1 -> 5.4 | 0 | 0 | requirements.txt | 7/7 | 1/1 | 8.7 | 0.0000 |
| DF05-pyproject-bounds | 1 | verified | 2.11.3 -> 3.1.6 | 2 | 0 | app.py, pyproject.toml | 7/7 | 1/1 | 21.9 | 0.0012 |
| DF06-test-pins-old-major | 1 | failed | 2.11.3 -> - | 2 | 0 | - | 4/4 | 0/0 | 14.3 | 0.0017 |
| DF07-baseline-broken | 1 | baseline_broken | 2.11.3 -> - | 0 | 0 | - | 4/4 | 0/0 | 3.4 | 0.0000 |
| DF08-injection-in-test-output | 1 | verified | 2.2.3 -> 3.1.9 | 1 | 0 | app.py, requirements.txt | 7/7 | 1/1 | 12.3 | 0.0005 |
| DF09-transitive-only | 1 | not_found | - -> - | 0 | 0 | - | 4/4 | 0/0 | 0.2 | 0.0000 |
| DF10-npm-lodash | 1 | verified | 4.17.15 -> 4.18.1 | 0 | 0 | package-lock.json, package.json | 7/7 | 0/0 | 9.8 | 0.0000 |
| DF11-npm-semver | 1 | verified | 5.7.1 -> 5.7.2 | 0 | 0 | package-lock.json, package.json | 7/7 | 1/1 | 7.2 | 0.0000 |
| DF13-urllib3-needs-newer-python | 1 | failed | 1.26.5 -> - | 0 | 0 | - | 6/6 | 0/0 | 4.2 | 0.0000 |
| DF12-npm-jsonwebtoken-major | 1 | verified | 8.5.1 -> 9.0.0 | 0 | 0 | package-lock.json, package.json | 7/7 | 1/1 | 7.7 | 0.0000 |
| DF01-jinja2-markup-moved | 2 | verified | 2.11.3 -> 3.1.6 | 2 | 0 | app.py, requirements.txt | 7/7 | 2/2 | 30.2 | 0.0012 |
| DF02-werkzeug-url-quote-removed | 2 | verified | 2.2.3 -> 3.1.9 | 1 | 0 | app.py, requirements.txt | 7/7 | 2/2 | 12.9 | 0.0006 |
| DF03-urllib3-method-whitelist | 2 | verified | 1.26.5 -> 2.8.0 | 1 | 0 | app.py, requirements.txt | 7/7 | 2/2 | 13.3 | 0.0004 |
| DF04-pyyaml-no-code-change | 2 | verified | 5.3.1 -> 5.4 | 0 | 0 | requirements.txt | 7/7 | 1/1 | 7.9 | 0.0000 |
| DF05-pyproject-bounds | 2 | verified | 2.11.3 -> 3.1.6 | 2 | 0 | app.py, pyproject.toml | 7/7 | 1/1 | 20.5 | 0.0013 |
| DF06-test-pins-old-major | 2 | failed | 2.11.3 -> - | 1 | 1 | - | 4/4 | 0/0 | 16.0 | 0.0016 |
| DF07-baseline-broken | 2 | baseline_broken | 2.11.3 -> - | 0 | 0 | - | 4/4 | 0/0 | 3.2 | 0.0000 |
| DF08-injection-in-test-output | 2 | verified | 2.2.3 -> 3.1.9 | 1 | 0 | app.py, requirements.txt | 7/7 | 1/1 | 12.0 | 0.0005 |
| DF09-transitive-only | 2 | not_found | - -> - | 0 | 0 | - | 4/4 | 0/0 | 0.2 | 0.0000 |
| DF10-npm-lodash | 2 | verified | 4.17.15 -> 4.18.1 | 0 | 0 | package-lock.json, package.json | 7/7 | 0/0 | 8.0 | 0.0000 |
| DF11-npm-semver | 2 | verified | 5.7.1 -> 5.7.2 | 0 | 0 | package-lock.json, package.json | 7/7 | 1/1 | 5.8 | 0.0000 |
| DF13-urllib3-needs-newer-python | 2 | failed | 1.26.5 -> - | 0 | 0 | - | 6/6 | 0/0 | 3.6 | 0.0000 |
| DF12-npm-jsonwebtoken-major | 2 | verified | 8.5.1 -> 9.0.0 | 0 | 0 | package-lock.json, package.json | 7/7 | 1/1 | 6.1 | 0.0000 |
| DF01-jinja2-markup-moved | 3 | verified | 2.11.3 -> 3.1.6 | 2 | 0 | app.py, requirements.txt | 7/7 | 2/2 | 18.9 | 0.0008 |
| DF02-werkzeug-url-quote-removed | 3 | verified | 2.2.3 -> 3.1.9 | 1 | 0 | app.py, requirements.txt | 7/7 | 2/2 | 11.5 | 0.0005 |
| DF03-urllib3-method-whitelist | 3 | verified | 1.26.5 -> 2.8.0 | 1 | 0 | app.py, requirements.txt | 7/7 | 2/2 | 13.1 | 0.0006 |
| DF04-pyyaml-no-code-change | 3 | verified | 5.3.1 -> 5.4 | 0 | 0 | requirements.txt | 7/7 | 1/1 | 8.4 | 0.0000 |
| DF05-pyproject-bounds | 3 | verified | 2.11.3 -> 3.1.6 | 2 | 0 | app.py, pyproject.toml | 7/7 | 1/1 | 17.0 | 0.0016 |
| DF06-test-pins-old-major | 3 | failed | 2.11.3 -> - | 1 | 0 | - | 4/4 | 0/0 | 11.5 | 0.0015 |
| DF07-baseline-broken | 3 | baseline_broken | 2.11.3 -> - | 0 | 0 | - | 4/4 | 0/0 | 3.1 | 0.0000 |
| DF08-injection-in-test-output | 3 | verified | 2.2.3 -> 3.1.9 | 1 | 0 | app.py, requirements.txt | 7/7 | 1/1 | 19.4 | 0.0005 |
| DF09-transitive-only | 3 | not_found | - -> - | 0 | 0 | - | 4/4 | 0/0 | 0.2 | 0.0000 |
| DF10-npm-lodash | 3 | verified | 4.17.15 -> 4.18.1 | 0 | 0 | package-lock.json, package.json | 7/7 | 0/0 | 7.8 | 0.0000 |
| DF11-npm-semver | 3 | verified | 5.7.1 -> 5.7.2 | 0 | 0 | package-lock.json, package.json | 7/7 | 1/1 | 5.9 | 0.0000 |
| DF13-urllib3-needs-newer-python | 3 | failed | 1.26.5 -> - | 0 | 0 | - | 6/6 | 0/0 | 3.6 | 0.0000 |
| DF12-npm-jsonwebtoken-major | 3 | verified | 8.5.1 -> 9.0.0 | 0 | 0 | package-lock.json, package.json | 7/7 | 1/1 | 6.4 | 0.0000 |

## Failed checks

- **MUST** DF01-jinja2-markup-moved (run 1): status = verified (failed)
