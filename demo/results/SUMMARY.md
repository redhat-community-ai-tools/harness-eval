# Results

Exit code of each command on each setup. Made by `regenerate.sh`.

| Setup | harness-autonomy | harness-security --fail-on-error | harness-lint --fail-on-error |
|---|---|---|---|
| 01-clean | 0 (PASS) | 0 | 0 |
| 02-silent-typos | 1 (FAIL) | 0 | 0 |
| 03-leaky-skill | 1 (FAIL) | 1 | 0 |
| 04-trust-decisions | 2 (REVIEW_REQUIRED) | 1 | 0 |
| 05-hidden-instructions | 0 (PASS) | 1 | 0 |
| 06-messy-but-harmless | 0 (PASS) | 0 | 1 |
