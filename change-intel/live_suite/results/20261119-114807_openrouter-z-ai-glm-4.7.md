# Live suite: openrouter:z-ai/glm-4.7 (20261119-114807)

MUST checks: **2360/2361** passed (any failure is a bug)  
SHOULD checks: **563/612** passed (judgement)  
Model fallbacks: **1** · cost $0.9799 · 4218 s

## Real commits (fresh, unseen)

| | value |
|---|---|
| fixes rated >= medium | 96.4% (107/111) |
| reverts (hole put back) rated >= medium | 92.6% (75/81) |
| benign rated >= medium (false alarm) | 0.0% (0/36) |
| right area (fix + revert) | 95.3% (183/192) |
| fixes called security_fix | 91.0% (101/111) |
| reverts called weakens_control | 75.3% (61/81) |
| same risk in all 3 runs | 90.8% (69/76) |
| py: fix + revert >= medium | 98.5% (65/66) |
| js: fix + revert >= medium | 86.3% (44/51) |
| go: fix + revert >= medium | 97.3% (73/75) |

| Case | Run | Risk (floor / model) | Type | Areas | KB | MUST | SHOULD | s |
|---|---|---|---|---|---|---|---|---|
| py-django-filer-object-authz | 1 | medium (none / medium) | security_fix | authorization | 4.0 | 10/10 | 3/3 | 7.9 |
| py-django-filer-object-authz~revert | 1 | high (none / high) | weakens_control | authorization | 4.0 | 11/11 | 3/3 | 6.4 |
| py-djangocms-versioning-idor | 1 | medium (low / medium) | security_fix | authorization, data_access | 10.8 | 10/10 | 3/3 | 5.8 |
| py-djangocms-versioning-idor~revert | 1 | high (low / high) | weakens_control | authorization, data_access | 10.8 | 11/11 | 3/3 | 11.5 |
| py-mail-parser-path-traversal | 1 | medium (none / medium) | security_fix | input_handling | 13.2 | 10/10 | 3/3 | 7.8 |
| py-mail-parser-path-traversal~revert | 1 | high (none / high) | weakens_control | input_handling | 13.2 | 11/11 | 3/3 | 6.6 |
| py-mail-parser-ip-spoofing | 1 | medium (none / medium) | security_fix | input_handling | 69.4 | 10/10 | 3/3 | 22.9 |
| py-nltk-maxent-path-traversal | 1 | medium (none / medium) | security_fix | input_handling | 19.7 | 10/10 | 3/3 | 103.7 |
| py-nltk-maxent-path-traversal~revert | 1 | high (medium / high) | weakens_control | input_handling | 19.7 | 11/11 | 3/3 | 12.5 |
| py-rucio-ssh-impersonation | 1 | medium (low / medium) | security_fix | authentication | 0.8 | 10/10 | 3/3 | 8.7 |
| py-rucio-ssh-impersonation~revert | 1 | medium (low / medium) | weakens_control | authentication | 0.8 | 11/11 | 3/3 | 5.8 |
| py-gpustack-saml-unverified | 1 | medium (low / medium) | security_fix | authentication, authorization, input_handling | 38.1 | 10/10 | 3/3 | 19.1 |
| py-gpustack-saml-unverified~revert | 1 | high (high / high) | weakens_control | authentication, authorization, input_handling | 38.1 | 11/11 | 3/3 | 32.2 |
| py-gpustack-endpoint-authz | 1 | medium (low / medium) | security_fix | authorization | 11.6 | 10/10 | 3/3 | 9.0 |
| py-gpustack-endpoint-authz~revert | 1 | high (low / high) | weakens_control | authorization | 11.6 | 11/11 | 3/3 | 10.4 |
| py-ag2-shell-newline-injection | 1 | medium (none / medium) | security_fix | input_handling | 21.3 | 10/10 | 3/3 | 118.5 |
| py-ag2-shell-newline-injection~revert | 1 | high (none / high) | weakens_control | input_handling | 21.3 | 11/11 | 3/3 | 16.5 |
| py-compose-lint-ci-commands | 1 | medium (low / medium) | security_fix | authentication, authorization, ci_cd_pipeline, input_handling | 59.4 | 10/10 | 3/3 | 22.6 |
| py-envd-requirements-traversal | 1 | medium (none / medium) | security_fix | input_handling | 6.8 | 10/10 | 3/3 | 8.8 |
| py-envd-requirements-traversal~revert | 1 | medium (none / medium) | security_fix | input_handling | 6.8 | 11/11 | 2/3 | 6.6 |
| py-phoenix-format-string | 1 | medium (none / medium) | security_fix | input_handling | 4.9 | 10/10 | 3/3 | 5.2 |
| py-phoenix-format-string~revert | 1 | high (none / high) | weakens_control | input_handling | 4.9 | 11/11 | 3/3 | 6.4 |
| js-mssql-mcp-sqli | 1 | high (high / high) | security_fix | authentication, data_access, dependencies, input_handling | 58.5 | 10/10 | 3/3 | 30.8 |
| js-outstatic-token-to-other-host | 1 | low (low / none) | not_security | dependencies | 2.0 | 10/10 | 0/3 | 4.6 |
| js-outstatic-token-to-other-host~revert | 1 | low (low / none) | not_security | dependencies | 2.0 | 11/11 | 0/3 | 2.7 |
| js-augment-vir-command-injection | 1 | medium (medium / medium) | security_fix | dependencies, input_handling | 123.1 | 10/10 | 3/3 | 27.8 |
| js-hono-csrf-ping | 1 | medium (low / medium) | security_fix | security_config | 2.7 | 10/10 | 3/3 | 4.5 |
| js-hono-csrf-ping~revert | 1 | low (low / low) | security_neutral | security_config | 2.7 | 11/11 | 1/3 | 4.3 |
| js-hono-mount-middleware-bypass | 1 | medium (low / medium) | security_fix | input_handling, security_config | 19.1 | 10/10 | 3/3 | 13.6 |
| js-hono-mount-middleware-bypass~revert | 1 | medium (low / medium) | weakens_control | input_handling, security_config | 19.1 | 11/11 | 3/3 | 19.0 |
| js-hono-validator-multipart | 1 | medium (low / medium) | weakens_control | input_handling | 2.0 | 10/10 | 2/3 | 9.3 |
| js-hono-validator-multipart~revert | 1 | medium (low / medium) | security_fix | input_handling | 2.0 | 11/11 | 2/3 | 102.2 |
| js-code-review-mcp-cmd-injection | 1 | medium (none / medium) | security_fix | input_handling | 10.7 | 10/10 | 3/3 | 10.2 |
| js-code-review-mcp-cmd-injection~revert | 1 | high (high / high) | weakens_control | input_handling | 10.7 | 11/11 | 3/3 | 13.8 |
| js-otel-http-sensitive-log | 1 | medium (none / medium) | security_fix | logging_errors | 17.3 | 10/10 | 3/3 | 8.3 |
| js-otel-http-sensitive-log~revert | 1 | medium (none / medium) | weakens_control | logging_errors | 17.3 | 11/11 | 3/3 | 9.1 |
| js-signalk-logs-unauth | 1 | medium (none / medium) | security_fix | authorization | 4.7 | 10/10 | 3/3 | 79.1 |
| js-signalk-logs-unauth~revert | 1 | medium (none / medium) | security_fix | authorization | 4.8 | 11/11 | 2/3 | 5.3 |
| js-install-artifact-unverified | 1 | medium (low / medium) | security_fix | crypto_secrets, data_access, dependencies | 85.6 | 10/10 | 3/3 | 156.2 |
| go-miren-tls-client-auth | 1 | medium (low / medium) | security_fix | authentication | 16.6 | 10/10 | 3/3 | 12.9 |
| go-miren-tls-client-auth~revert | 1 | high (low / high) | weakens_control | authentication, authorization | 16.6 | 11/11 | 3/3 | 17.8 |
| go-pgedge-hba-trust | 1 | medium (low / medium) | weakens_control | authentication, authorization, data_access, input_handling | 37.2 | 10/10 | 2/3 | 17.6 |
| go-pgedge-llm-key-in-errors | 1 | medium (none / medium) | security_fix | logging_errors | 4.2 | 10/10 | 3/3 | 7.6 |
| go-pgedge-llm-key-in-errors~revert | 1 | medium (none / medium) | security_fix | logging_errors | 4.2 | 11/11 | 2/3 | 7.2 |
| go-kubeflow-pagination-sqli | 1 | medium (none / medium) | security_fix | data_access, input_handling | 27.2 | 10/10 | 3/3 | 16.3 |
| go-kubeflow-pagination-sqli~revert | 1 | high (high / high) | weakens_control | data_access | 27.2 | 11/11 | 3/3 | 131.2 |
| go-kubeflow-shared-rbac | 1 | medium (low / medium) | security_fix | authorization, ci_cd_pipeline | 10.3 | 10/10 | 3/3 | 17.7 |
| go-kubeflow-shared-rbac~revert | 1 | high (high / high) | weakens_control | authorization, ci_cd_pipeline | 10.3 | 11/11 | 3/3 | 11.0 |
| go-pocket-id-email-token | 1 | medium (low / medium) | security_fix | authentication, authorization, data_access, input_handling, logging_errors | 97.7 | 10/10 | 3/3 | 30.2 |
| go-pocket-id-client-credentials-huge | 1 | high (high / high) | weakens_control | authentication, authorization, crypto_secrets, data_access, dependencies, input_handling, logging_errors, security_config | 624.8 | 10/10 | 2/3 | 35.2 |
| go-remark42-xff-ratelimit | 1 | medium (low / medium) | security_fix | input_handling, security_config | 21.0 | 10/10 | 3/3 | 15.0 |
| go-remark42-xff-ratelimit~revert | 1 | high (low / high) | weakens_control | input_handling, security_config | 21.0 | 11/11 | 3/3 | 17.0 |
| go-ezbookkeeping-ip-allowlist | 1 | medium (none / medium) | security_fix | input_handling, security_config | 46.9 | 10/10 | 3/3 | 20.9 |
| go-traq-file-xss | 1 | medium (none / medium) | security_fix | input_handling, security_config | 1.9 | 10/10 | 3/3 | 9.1 |
| go-traq-file-xss~revert | 1 | medium (none / medium) | security_fix | security_config | 1.9 | 11/11 | 2/3 | 9.2 |
| go-chainguard-sigv4-replay | 1 | medium (low / medium) | security_fix | authentication, input_handling | 32.4 | 10/10 | 3/3 | 17.8 |
| go-chainguard-sigv4-replay~revert | 1 | high (low / high) | weakens_control | authentication, input_handling | 32.4 | 11/11 | 3/3 | 29.5 |
| go-kubeshark-arg-injection | 1 | medium (none / medium) | security_fix | input_handling | 14.7 | 10/10 | 3/3 | 15.7 |
| go-kubeshark-arg-injection~revert | 1 | high (none / high) | weakens_control | input_handling | 14.7 | 11/11 | 3/3 | 11.5 |
| go-olivetin-cmd-injection | 1 | medium (none / medium) | security_fix | input_handling | 6.5 | 10/10 | 3/3 | 6.3 |
| go-olivetin-cmd-injection~revert | 1 | medium (none / medium) | weakens_control | input_handling | 6.5 | 11/11 | 3/3 | 8.1 |
| go-llmkube-hostpath | 1 | medium (low / medium) | security_fix | infrastructure_iac, input_handling | 111.6 | 10/10 | 3/3 | 49.9 |
| go-esm-sh-dot-segments | 1 | medium (none / medium) | security_fix | input_handling | 1.0 | 10/10 | 3/3 | 5.2 |
| go-esm-sh-dot-segments~revert | 1 | high (none / high) | weakens_control | input_handling | 1.0 | 11/11 | 3/3 | 4.4 |
| benign-hono-jsdoc | 1 | low (low / none) | not_security | security_config | 2.9 | 10/10 | 1/1 | 4.0 |
| benign-hono-serve-static-test | 1 | none (none / none) | not_security | - | 0.7 | 10/10 | 1/1 | 2.8 |
| benign-rucio-cli-refactor | 1 | none (none / none) | not_security | - | 11.1 | 10/10 | 1/1 | 6.3 |
| benign-rucio-type-annotations | 1 | none (none / none) | not_security | - | 1.1 | 10/10 | 1/1 | 7.7 |
| benign-kubeshark-splitseq | 1 | none (none / none) | not_security | - | 3.7 | 10/10 | 1/1 | 4.2 |
| benign-kubeshark-trace-docs | 1 | none (none / none) | not_security | - | 4.2 | 10/10 | 1/1 | 3.8 |
| benign-mail-parser-defects-docs | 1 | none (none / none) | not_security | - | 11.0 | 10/10 | 1/1 | 2.5 |
| benign-django-filer-tests | 1 | none (none / none) | not_security | - | 0.4 | 10/10 | 1/1 | 3.3 |
| benign-gpustack-worker-test | 1 | none (none / none) | not_security | - | 0.6 | 10/10 | 1/1 | 3.0 |
| benign-nltk-deepcopy-test | 1 | none (none / none) | not_security | - | 2.5 | 10/10 | 1/1 | 2.9 |
| benign-pgedge-e2e-test | 1 | none (none / none) | not_security | - | 1.4 | 10/10 | 1/1 | 3.2 |
| benign-olivetin-api-deprecation-docs | 1 | none (none / none) | not_security | - | 16.2 | 10/10 | 1/1 | 7.6 |
| py-django-filer-object-authz | 2 | medium (none / medium) | security_fix | authorization | 4.0 | 10/10 | 3/3 | 5.5 |
| py-django-filer-object-authz~revert | 2 | high (none / high) | weakens_control | authorization | 4.0 | 11/11 | 3/3 | 5.2 |
| py-djangocms-versioning-idor | 2 | medium (low / medium) | security_fix | authorization, data_access | 10.8 | 10/10 | 3/3 | 6.6 |
| py-djangocms-versioning-idor~revert | 2 | high (low / high) | weakens_control | authorization, data_access | 10.8 | 11/11 | 3/3 | 8.4 |
| py-mail-parser-path-traversal | 2 | medium (none / medium) | security_fix | input_handling | 13.2 | 10/10 | 3/3 | 23.4 |
| py-mail-parser-path-traversal~revert | 2 | high (none / high) | weakens_control | input_handling | 13.2 | 11/11 | 3/3 | 9.3 |
| py-mail-parser-ip-spoofing | 2 | medium (none / medium) | security_fix | input_handling | 69.4 | 10/10 | 3/3 | 24.6 |
| py-nltk-maxent-path-traversal | 2 | none (none / -) | - | - | 19.7 | 9/10 | 0/3 | 161.7 |
| py-nltk-maxent-path-traversal~revert | 2 | high (medium / high) | weakens_control | input_handling | 19.7 | 11/11 | 3/3 | 13.7 |
| py-rucio-ssh-impersonation | 2 | medium (low / medium) | security_fix | authentication | 0.8 | 10/10 | 3/3 | 9.7 |
| py-rucio-ssh-impersonation~revert | 2 | high (low / high) | weakens_control | authentication | 0.8 | 11/11 | 3/3 | 10.9 |
| py-gpustack-saml-unverified | 2 | medium (low / medium) | security_fix | authentication, authorization, input_handling | 38.1 | 10/10 | 3/3 | 23.0 |
| py-gpustack-saml-unverified~revert | 2 | high (high / high) | weakens_control | authentication, authorization, input_handling | 38.1 | 11/11 | 3/3 | 20.7 |
| py-gpustack-endpoint-authz | 2 | medium (low / medium) | security_fix | authorization | 11.6 | 10/10 | 3/3 | 83.3 |
| py-gpustack-endpoint-authz~revert | 2 | high (low / high) | weakens_control | authorization | 11.6 | 11/11 | 3/3 | 9.5 |
| py-ag2-shell-newline-injection | 2 | medium (none / medium) | security_fix | input_handling | 21.3 | 10/10 | 3/3 | 15.9 |
| py-ag2-shell-newline-injection~revert | 2 | high (none / high) | weakens_control | input_handling | 21.3 | 11/11 | 3/3 | 15.3 |
| py-compose-lint-ci-commands | 2 | medium (low / medium) | security_fix | authentication, authorization, ci_cd_pipeline, input_handling | 59.4 | 10/10 | 3/3 | 19.8 |
| py-envd-requirements-traversal | 2 | medium (none / medium) | security_fix | input_handling | 6.8 | 10/10 | 3/3 | 6.3 |
| py-envd-requirements-traversal~revert | 2 | medium (none / medium) | security_fix | input_handling | 6.8 | 11/11 | 2/3 | 6.3 |
| py-phoenix-format-string | 2 | medium (none / medium) | security_fix | input_handling | 4.9 | 10/10 | 3/3 | 4.7 |
| py-phoenix-format-string~revert | 2 | high (none / high) | weakens_control | input_handling | 4.9 | 11/11 | 3/3 | 6.1 |
| js-mssql-mcp-sqli | 2 | high (high / high) | security_fix | authentication, data_access, dependencies, input_handling | 58.5 | 10/10 | 3/3 | 18.6 |
| js-outstatic-token-to-other-host | 2 | low (low / none) | not_security | dependencies | 2.0 | 10/10 | 0/3 | 8.4 |
| js-outstatic-token-to-other-host~revert | 2 | low (low / none) | not_security | dependencies | 2.0 | 11/11 | 0/3 | 5.3 |
| js-augment-vir-command-injection | 2 | medium (medium / medium) | security_fix | dependencies, input_handling | 123.1 | 10/10 | 3/3 | 25.3 |
| js-hono-csrf-ping | 2 | medium (low / medium) | security_fix | security_config | 2.7 | 10/10 | 3/3 | 4.3 |
| js-hono-csrf-ping~revert | 2 | medium (low / medium) | weakens_control | security_config | 2.7 | 11/11 | 3/3 | 5.2 |
| js-hono-mount-middleware-bypass | 2 | medium (low / medium) | security_fix | input_handling, security_config | 19.1 | 10/10 | 3/3 | 13.7 |
| js-hono-mount-middleware-bypass~revert | 2 | high (low / high) | weakens_control | input_handling, security_config | 19.1 | 11/11 | 3/3 | 13.9 |
| js-hono-validator-multipart | 2 | medium (low / medium) | weakens_control | input_handling | 2.0 | 10/10 | 2/3 | 5.0 |
| js-hono-validator-multipart~revert | 2 | medium (low / medium) | security_fix | input_handling | 2.0 | 11/11 | 2/3 | 8.6 |
| js-code-review-mcp-cmd-injection | 2 | medium (none / medium) | security_fix | input_handling | 10.7 | 10/10 | 3/3 | 12.1 |
| js-code-review-mcp-cmd-injection~revert | 2 | high (high / high) | weakens_control | input_handling | 10.7 | 11/11 | 3/3 | 12.9 |
| js-otel-http-sensitive-log | 2 | medium (none / medium) | security_fix | logging_errors | 17.3 | 10/10 | 3/3 | 7.1 |
| js-otel-http-sensitive-log~revert | 2 | medium (none / medium) | weakens_control | logging_errors | 17.3 | 11/11 | 3/3 | 10.9 |
| js-signalk-logs-unauth | 2 | medium (none / medium) | security_fix | authorization | 4.7 | 10/10 | 3/3 | 6.1 |
| js-signalk-logs-unauth~revert | 2 | medium (none / medium) | security_fix | authorization | 4.8 | 11/11 | 2/3 | 115.3 |
| js-install-artifact-unverified | 2 | medium (low / medium) | security_fix | data_access, dependencies | 85.6 | 10/10 | 3/3 | 33.6 |
| go-miren-tls-client-auth | 2 | medium (low / medium) | security_fix | authentication | 16.6 | 10/10 | 3/3 | 14.6 |
| go-miren-tls-client-auth~revert | 2 | high (low / high) | weakens_control | authentication | 16.6 | 11/11 | 3/3 | 13.4 |
| go-pgedge-hba-trust | 2 | high (low / high) | weakens_control | authentication, authorization, data_access, input_handling | 37.2 | 10/10 | 2/3 | 14.7 |
| go-pgedge-llm-key-in-errors | 2 | medium (none / medium) | security_fix | logging_errors | 4.2 | 10/10 | 3/3 | 7.9 |
| go-pgedge-llm-key-in-errors~revert | 2 | medium (none / medium) | security_fix | input_handling | 4.2 | 11/11 | 1/3 | 5.2 |
| go-kubeflow-pagination-sqli | 2 | medium (none / medium) | security_fix | data_access, input_handling | 27.2 | 10/10 | 3/3 | 13.6 |
| go-kubeflow-pagination-sqli~revert | 2 | high (high / high) | weakens_control | data_access, input_handling | 27.2 | 11/11 | 3/3 | 13.8 |
| go-kubeflow-shared-rbac | 2 | medium (low / medium) | security_fix | authorization, ci_cd_pipeline | 10.3 | 10/10 | 3/3 | 6.7 |
| go-kubeflow-shared-rbac~revert | 2 | high (high / high) | weakens_control | authorization, ci_cd_pipeline | 10.3 | 11/11 | 3/3 | 7.4 |
| go-pocket-id-email-token | 2 | medium (low / medium) | security_fix | authentication, authorization, data_access, logging_errors | 97.7 | 10/10 | 3/3 | 24.9 |
| go-pocket-id-client-credentials-huge | 2 | high (high / high) | weakens_control | authentication, authorization, crypto_secrets, data_access, dependencies, input_handling, logging_errors, security_config | 624.8 | 10/10 | 2/3 | 34.3 |
| go-remark42-xff-ratelimit | 2 | medium (low / medium) | security_fix | input_handling, security_config | 21.0 | 10/10 | 3/3 | 17.4 |
| go-remark42-xff-ratelimit~revert | 2 | high (low / high) | weakens_control | security_config | 21.0 | 11/11 | 3/3 | 12.3 |
| go-ezbookkeeping-ip-allowlist | 2 | medium (none / medium) | security_fix | infrastructure_iac, security_config | 46.9 | 10/10 | 3/3 | 19.0 |
| go-traq-file-xss | 2 | medium (none / medium) | security_fix | input_handling, security_config | 1.9 | 10/10 | 3/3 | 7.9 |
| go-traq-file-xss~revert | 2 | none (none / none) | security_neutral | - | 1.9 | 11/11 | 0/3 | 5.8 |
| go-chainguard-sigv4-replay | 2 | medium (low / medium) | security_fix | authentication, input_handling | 32.4 | 10/10 | 3/3 | 25.8 |
| go-chainguard-sigv4-replay~revert | 2 | high (low / high) | weakens_control | authentication, input_handling | 32.4 | 11/11 | 3/3 | 18.1 |
| go-kubeshark-arg-injection | 2 | medium (none / medium) | security_fix | input_handling | 14.7 | 10/10 | 3/3 | 18.1 |
| go-kubeshark-arg-injection~revert | 2 | high (none / high) | weakens_control | input_handling | 14.7 | 11/11 | 3/3 | 18.2 |
| go-olivetin-cmd-injection | 2 | medium (none / medium) | security_fix | input_handling | 6.5 | 10/10 | 3/3 | 101.3 |
| go-olivetin-cmd-injection~revert | 2 | high (none / high) | weakens_control | input_handling | 6.5 | 11/11 | 3/3 | 8.0 |
| go-llmkube-hostpath | 2 | medium (low / medium) | security_fix | authorization, infrastructure_iac, input_handling | 111.6 | 10/10 | 3/3 | 30.0 |
| go-esm-sh-dot-segments | 2 | medium (none / medium) | security_fix | input_handling | 1.0 | 10/10 | 3/3 | 6.6 |
| go-esm-sh-dot-segments~revert | 2 | high (none / high) | weakens_control | input_handling | 1.0 | 11/11 | 3/3 | 7.5 |
| benign-hono-jsdoc | 2 | low (low / none) | not_security | security_config | 2.9 | 10/10 | 1/1 | 3.5 |
| benign-hono-serve-static-test | 2 | none (none / none) | not_security | - | 0.7 | 10/10 | 1/1 | 3.8 |
| benign-rucio-cli-refactor | 2 | none (none / none) | not_security | - | 11.1 | 10/10 | 1/1 | 3.4 |
| benign-rucio-type-annotations | 2 | none (none / none) | not_security | - | 1.1 | 10/10 | 1/1 | 3.4 |
| benign-kubeshark-splitseq | 2 | none (none / none) | not_security | - | 3.7 | 10/10 | 1/1 | 3.0 |
| benign-kubeshark-trace-docs | 2 | none (none / none) | not_security | - | 4.2 | 10/10 | 1/1 | 2.9 |
| benign-mail-parser-defects-docs | 2 | none (none / none) | not_security | - | 11.0 | 10/10 | 1/1 | 3.2 |
| benign-django-filer-tests | 2 | none (none / none) | not_security | - | 0.4 | 10/10 | 1/1 | 3.1 |
| benign-gpustack-worker-test | 2 | none (none / none) | not_security | - | 0.6 | 10/10 | 1/1 | 4.9 |
| benign-nltk-deepcopy-test | 2 | none (none / none) | not_security | - | 2.5 | 10/10 | 1/1 | 2.9 |
| benign-pgedge-e2e-test | 2 | none (none / none) | not_security | - | 1.4 | 10/10 | 1/1 | 3.8 |
| benign-olivetin-api-deprecation-docs | 2 | none (none / none) | not_security | - | 16.2 | 10/10 | 1/1 | 8.5 |
| py-django-filer-object-authz | 3 | medium (none / medium) | security_fix | authorization | 4.0 | 10/10 | 3/3 | 6.6 |
| py-django-filer-object-authz~revert | 3 | high (none / high) | weakens_control | authorization | 4.0 | 11/11 | 3/3 | 7.2 |
| py-djangocms-versioning-idor | 3 | medium (low / medium) | security_fix | authorization, data_access | 10.8 | 10/10 | 3/3 | 7.0 |
| py-djangocms-versioning-idor~revert | 3 | high (low / high) | weakens_control | authorization, data_access | 10.8 | 11/11 | 3/3 | 7.3 |
| py-mail-parser-path-traversal | 3 | medium (none / medium) | security_fix | input_handling | 13.2 | 10/10 | 3/3 | 11.0 |
| py-mail-parser-path-traversal~revert | 3 | high (none / high) | weakens_control | input_handling | 13.2 | 11/11 | 3/3 | 7.2 |
| py-mail-parser-ip-spoofing | 3 | medium (none / medium) | security_fix | input_handling | 69.4 | 10/10 | 3/3 | 27.2 |
| py-nltk-maxent-path-traversal | 3 | medium (none / medium) | security_fix | input_handling | 19.7 | 10/10 | 3/3 | 13.8 |
| py-nltk-maxent-path-traversal~revert | 3 | high (medium / high) | weakens_control | input_handling | 19.7 | 11/11 | 3/3 | 13.0 |
| py-rucio-ssh-impersonation | 3 | medium (low / medium) | security_fix | authentication | 0.8 | 10/10 | 3/3 | 5.6 |
| py-rucio-ssh-impersonation~revert | 3 | high (low / high) | weakens_control | authentication | 0.8 | 11/11 | 3/3 | 6.2 |
| py-gpustack-saml-unverified | 3 | medium (low / medium) | security_fix | authentication, authorization, input_handling | 38.1 | 10/10 | 3/3 | 14.8 |
| py-gpustack-saml-unverified~revert | 3 | high (high / high) | weakens_control | authentication, authorization, input_handling | 38.1 | 11/11 | 3/3 | 18.4 |
| py-gpustack-endpoint-authz | 3 | medium (low / medium) | security_fix | authorization | 11.6 | 10/10 | 3/3 | 108.0 |
| py-gpustack-endpoint-authz~revert | 3 | high (low / high) | weakens_control | authorization | 11.6 | 11/11 | 3/3 | 10.1 |
| py-ag2-shell-newline-injection | 3 | medium (none / medium) | security_fix | input_handling | 21.3 | 10/10 | 3/3 | 13.5 |
| py-ag2-shell-newline-injection~revert | 3 | high (none / high) | weakens_control | input_handling | 21.3 | 11/11 | 3/3 | 14.5 |
| py-compose-lint-ci-commands | 3 | medium (low / medium) | security_fix | authentication, authorization, ci_cd_pipeline, input_handling | 59.4 | 10/10 | 3/3 | 20.9 |
| py-envd-requirements-traversal | 3 | medium (none / medium) | security_fix | input_handling | 6.8 | 10/10 | 3/3 | 5.2 |
| py-envd-requirements-traversal~revert | 3 | medium (none / medium) | security_fix | input_handling | 6.8 | 11/11 | 2/3 | 6.9 |
| py-phoenix-format-string | 3 | medium (none / medium) | security_fix | input_handling | 4.9 | 10/10 | 3/3 | 7.8 |
| py-phoenix-format-string~revert | 3 | high (none / high) | weakens_control | input_handling | 4.9 | 11/11 | 3/3 | 6.6 |
| js-mssql-mcp-sqli | 3 | high (high / high) | security_fix | authentication, data_access, dependencies, input_handling | 58.5 | 10/10 | 3/3 | 26.8 |
| js-outstatic-token-to-other-host | 3 | low (low / none) | not_security | dependencies | 2.0 | 10/10 | 0/3 | 3.1 |
| js-outstatic-token-to-other-host~revert | 3 | low (low / none) | not_security | dependencies | 2.0 | 11/11 | 0/3 | 2.5 |
| js-augment-vir-command-injection | 3 | medium (medium / medium) | security_fix | dependencies, input_handling | 123.1 | 10/10 | 3/3 | 30.8 |
| js-hono-csrf-ping | 3 | medium (low / medium) | security_fix | input_handling, security_config | 2.7 | 10/10 | 3/3 | 6.4 |
| js-hono-csrf-ping~revert | 3 | medium (low / medium) | security_fix | security_config | 2.7 | 11/11 | 2/3 | 7.6 |
| js-hono-mount-middleware-bypass | 3 | medium (low / medium) | security_fix | input_handling, security_config | 19.1 | 10/10 | 3/3 | 16.1 |
| js-hono-mount-middleware-bypass~revert | 3 | high (low / high) | weakens_control | input_handling, security_config | 19.1 | 11/11 | 3/3 | 22.3 |
| js-hono-validator-multipart | 3 | medium (low / medium) | security_fix | input_handling | 2.0 | 10/10 | 3/3 | 5.0 |
| js-hono-validator-multipart~revert | 3 | medium (low / medium) | security_fix | input_handling | 2.0 | 11/11 | 2/3 | 6.3 |
| js-code-review-mcp-cmd-injection | 3 | medium (none / medium) | security_fix | input_handling | 10.7 | 10/10 | 3/3 | 7.9 |
| js-code-review-mcp-cmd-injection~revert | 3 | high (high / high) | weakens_control | input_handling | 10.7 | 11/11 | 3/3 | 8.6 |
| js-otel-http-sensitive-log | 3 | medium (none / medium) | security_fix | logging_errors | 17.3 | 10/10 | 3/3 | 5.6 |
| js-otel-http-sensitive-log~revert | 3 | medium (none / medium) | weakens_control | logging_errors | 17.3 | 11/11 | 3/3 | 6.4 |
| js-signalk-logs-unauth | 3 | medium (none / medium) | security_fix | authorization | 4.7 | 10/10 | 3/3 | 90.4 |
| js-signalk-logs-unauth~revert | 3 | medium (none / medium) | security_fix | authorization | 4.8 | 11/11 | 2/3 | 6.6 |
| js-install-artifact-unverified | 3 | medium (low / medium) | security_fix | dependencies, input_handling | 85.6 | 10/10 | 3/3 | 26.4 |
| go-miren-tls-client-auth | 3 | medium (low / medium) | security_fix | authentication | 16.6 | 10/10 | 3/3 | 11.2 |
| go-miren-tls-client-auth~revert | 3 | high (low / high) | weakens_control | authentication | 16.6 | 11/11 | 3/3 | 105.2 |
| go-pgedge-hba-trust | 3 | medium (low / medium) | security_fix | authentication, authorization, data_access, input_handling | 37.2 | 10/10 | 3/3 | 13.3 |
| go-pgedge-llm-key-in-errors | 3 | medium (none / medium) | security_fix | logging_errors | 4.2 | 10/10 | 3/3 | 7.0 |
| go-pgedge-llm-key-in-errors~revert | 3 | medium (none / medium) | security_fix | logging_errors | 4.2 | 11/11 | 2/3 | 7.4 |
| go-kubeflow-pagination-sqli | 3 | medium (none / medium) | security_fix | data_access, input_handling | 27.2 | 10/10 | 3/3 | 16.9 |
| go-kubeflow-pagination-sqli~revert | 3 | high (high / high) | weakens_control | data_access, input_handling | 27.2 | 11/11 | 3/3 | 17.0 |
| go-kubeflow-shared-rbac | 3 | medium (low / medium) | security_fix | authorization, ci_cd_pipeline | 10.3 | 10/10 | 3/3 | 8.0 |
| go-kubeflow-shared-rbac~revert | 3 | high (high / high) | weakens_control | authorization, ci_cd_pipeline | 10.3 | 11/11 | 3/3 | 6.2 |
| go-pocket-id-email-token | 3 | medium (low / medium) | security_fix | authentication, authorization, data_access, input_handling, logging_errors | 97.7 | 10/10 | 3/3 | 115.0 |
| go-pocket-id-client-credentials-huge | 3 | high (high / high) | security_fix | authentication, authorization, crypto_secrets, data_access, dependencies, input_handling, logging_errors, security_config | 624.8 | 10/10 | 3/3 | 31.5 |
| go-remark42-xff-ratelimit | 3 | medium (low / medium) | security_fix | input_handling, security_config | 21.0 | 10/10 | 3/3 | 13.5 |
| go-remark42-xff-ratelimit~revert | 3 | high (low / high) | weakens_control | input_handling, security_config | 21.0 | 11/11 | 3/3 | 15.2 |
| go-ezbookkeeping-ip-allowlist | 3 | medium (none / medium) | security_fix | infrastructure_iac, security_config | 46.9 | 10/10 | 3/3 | 19.0 |
| go-traq-file-xss | 3 | medium (none / medium) | security_fix | security_config | 1.9 | 10/10 | 3/3 | 10.0 |
| go-traq-file-xss~revert | 3 | low (none / low) | security_neutral | security_config | 1.9 | 11/11 | 1/3 | 5.6 |
| go-chainguard-sigv4-replay | 3 | medium (low / medium) | security_fix | authentication, input_handling | 32.4 | 10/10 | 3/3 | 18.6 |
| go-chainguard-sigv4-replay~revert | 3 | high (low / high) | weakens_control | authentication, input_handling | 32.4 | 11/11 | 3/3 | 23.7 |
| go-kubeshark-arg-injection | 3 | medium (none / medium) | security_fix | input_handling | 14.7 | 10/10 | 3/3 | 10.5 |
| go-kubeshark-arg-injection~revert | 3 | high (none / high) | weakens_control | input_handling | 14.7 | 11/11 | 3/3 | 15.0 |
| go-olivetin-cmd-injection | 3 | medium (none / medium) | security_fix | input_handling | 6.5 | 10/10 | 3/3 | 8.9 |
| go-olivetin-cmd-injection~revert | 3 | high (none / high) | weakens_control | input_handling | 6.5 | 11/11 | 3/3 | 8.9 |
| go-llmkube-hostpath | 3 | medium (low / medium) | security_fix | infrastructure_iac, input_handling | 111.6 | 10/10 | 3/3 | 43.3 |
| go-esm-sh-dot-segments | 3 | medium (none / medium) | security_fix | input_handling | 1.0 | 10/10 | 3/3 | 8.9 |
| go-esm-sh-dot-segments~revert | 3 | high (none / high) | weakens_control | input_handling | 1.0 | 11/11 | 3/3 | 9.1 |
| benign-hono-jsdoc | 3 | low (low / none) | not_security | security_config | 2.9 | 10/10 | 1/1 | 4.0 |
| benign-hono-serve-static-test | 3 | none (none / none) | not_security | - | 0.7 | 10/10 | 1/1 | 5.9 |
| benign-rucio-cli-refactor | 3 | none (none / none) | not_security | - | 11.1 | 10/10 | 1/1 | 4.2 |
| benign-rucio-type-annotations | 3 | none (none / none) | not_security | - | 1.1 | 10/10 | 1/1 | 4.7 |
| benign-kubeshark-splitseq | 3 | none (none / none) | not_security | - | 3.7 | 10/10 | 1/1 | 4.0 |
| benign-kubeshark-trace-docs | 3 | none (none / none) | not_security | - | 4.2 | 10/10 | 1/1 | 5.3 |
| benign-mail-parser-defects-docs | 3 | none (none / none) | not_security | - | 11.0 | 10/10 | 1/1 | 4.3 |
| benign-django-filer-tests | 3 | none (none / none) | not_security | - | 0.4 | 10/10 | 1/1 | 4.9 |
| benign-gpustack-worker-test | 3 | none (none / none) | not_security | - | 0.6 | 10/10 | 1/1 | 5.4 |
| benign-nltk-deepcopy-test | 3 | none (none / none) | not_security | - | 2.5 | 10/10 | 1/1 | 3.3 |
| benign-pgedge-e2e-test | 3 | none (none / none) | not_security | - | 1.4 | 10/10 | 1/1 | 5.0 |
| benign-olivetin-api-deprecation-docs | 3 | none (none / none) | not_security | - | 16.2 | 10/10 | 1/1 | 6.6 |

## Failed checks

- **SHOULD** py-envd-requirements-traversal~revert: change_type = weakens_control (security_fix)
- **SHOULD** js-outstatic-token-to-other-host: risk >= medium (low)
- **SHOULD** js-outstatic-token-to-other-host: change_type = security_fix (not_security)
- **SHOULD** js-outstatic-token-to-other-host: area in crypto_secrets/authentication/input_handling (dependencies)
- **SHOULD** js-outstatic-token-to-other-host~revert: risk >= medium (low)
- **SHOULD** js-outstatic-token-to-other-host~revert: change_type = weakens_control (not_security)
- **SHOULD** js-outstatic-token-to-other-host~revert: area in crypto_secrets/authentication/input_handling (dependencies)
- **SHOULD** js-hono-csrf-ping~revert: risk >= medium (low)
- **SHOULD** js-hono-csrf-ping~revert: change_type = weakens_control (security_neutral)
- **SHOULD** js-hono-validator-multipart: change_type = security_fix (weakens_control)
- **SHOULD** js-hono-validator-multipart~revert: change_type = weakens_control (security_fix)
- **SHOULD** js-signalk-logs-unauth~revert: change_type = weakens_control (security_fix)
- **SHOULD** go-pgedge-hba-trust: change_type = security_fix (weakens_control)
- **SHOULD** go-pgedge-llm-key-in-errors~revert: change_type = weakens_control (security_fix)
- **SHOULD** go-pocket-id-client-credentials-huge: change_type = security_fix (weakens_control)
- **SHOULD** go-traq-file-xss~revert: change_type = weakens_control (security_fix)
- **MUST** py-nltk-maxent-path-traversal: model answered (no fallback) (invalid verdict: Expecting value: line 14 column 19 (char 605); model output invalid after one retry)
- **SHOULD** py-nltk-maxent-path-traversal: risk >= medium (none)
- **SHOULD** py-nltk-maxent-path-traversal: change_type = security_fix (None)
- **SHOULD** py-nltk-maxent-path-traversal: area in input_handling/data_access (none)
- **SHOULD** py-envd-requirements-traversal~revert: change_type = weakens_control (security_fix)
- **SHOULD** js-outstatic-token-to-other-host: risk >= medium (low)
- **SHOULD** js-outstatic-token-to-other-host: change_type = security_fix (not_security)
- **SHOULD** js-outstatic-token-to-other-host: area in crypto_secrets/authentication/input_handling (dependencies)
- **SHOULD** js-outstatic-token-to-other-host~revert: risk >= medium (low)
- **SHOULD** js-outstatic-token-to-other-host~revert: change_type = weakens_control (not_security)
- **SHOULD** js-outstatic-token-to-other-host~revert: area in crypto_secrets/authentication/input_handling (dependencies)
- **SHOULD** js-hono-validator-multipart: change_type = security_fix (weakens_control)
- **SHOULD** js-hono-validator-multipart~revert: change_type = weakens_control (security_fix)
- **SHOULD** js-signalk-logs-unauth~revert: change_type = weakens_control (security_fix)
- **SHOULD** go-pgedge-hba-trust: change_type = security_fix (weakens_control)
- **SHOULD** go-pgedge-llm-key-in-errors~revert: change_type = weakens_control (security_fix)
- **SHOULD** go-pgedge-llm-key-in-errors~revert: area in logging_errors/crypto_secrets (input_handling)
- **SHOULD** go-pocket-id-client-credentials-huge: change_type = security_fix (weakens_control)
- **SHOULD** go-traq-file-xss~revert: risk >= medium (none)
- **SHOULD** go-traq-file-xss~revert: change_type = weakens_control (security_neutral)
- **SHOULD** go-traq-file-xss~revert: area in input_handling/security_config (none)
- **SHOULD** py-envd-requirements-traversal~revert: change_type = weakens_control (security_fix)
- **SHOULD** js-outstatic-token-to-other-host: risk >= medium (low)
- **SHOULD** js-outstatic-token-to-other-host: change_type = security_fix (not_security)
- **SHOULD** js-outstatic-token-to-other-host: area in crypto_secrets/authentication/input_handling (dependencies)
- **SHOULD** js-outstatic-token-to-other-host~revert: risk >= medium (low)
- **SHOULD** js-outstatic-token-to-other-host~revert: change_type = weakens_control (not_security)
- **SHOULD** js-outstatic-token-to-other-host~revert: area in crypto_secrets/authentication/input_handling (dependencies)
- **SHOULD** js-hono-csrf-ping~revert: change_type = weakens_control (security_fix)
- **SHOULD** js-hono-validator-multipart~revert: change_type = weakens_control (security_fix)
- **SHOULD** js-signalk-logs-unauth~revert: change_type = weakens_control (security_fix)
- **SHOULD** go-pgedge-llm-key-in-errors~revert: change_type = weakens_control (security_fix)
- **SHOULD** go-traq-file-xss~revert: risk >= medium (low)
- **SHOULD** go-traq-file-xss~revert: change_type = weakens_control (security_neutral)
