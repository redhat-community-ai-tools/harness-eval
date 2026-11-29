# Results

What each command reports on each example. Made by `regenerate.sh`.

| Example | Command | Result | Saved output |
|---|---|---|---|
| setups/01-clean | `harness-lint` | no issues found | [01-clean.lint.txt](01-clean.lint.txt) |
| setups/01-clean | `harness-security` | SAFE, 0 errors, 0 warnings | [01-clean.security.txt](01-clean.security.txt) |
| setups/02-silent-typos | `harness-lint --all` | 3 errors, 2 warnings (3 auto-fixable) | [02-silent-typos.lint.txt](02-silent-typos.lint.txt) |
| setups/03-messy-skills | `harness-lint` | 1 error, 5 warnings | [03-messy-skills.lint.txt](03-messy-skills.lint.txt) |
| setups/04-leaky-skill | `harness-security` | UNSAFE, 2 errors, 0 warnings | [04-leaky-skill.security.txt](04-leaky-skill.security.txt) |
| setups/05-risky-settings | `harness-security` | UNSAFE, 1 errors, 3 warnings | [05-risky-settings.security.txt](05-risky-settings.security.txt) |
| setups/06-hidden-instructions | `harness-security` | UNSAFE, 2 errors, 0 warnings | [06-hidden-instructions.security.txt](06-hidden-instructions.security.txt) |
| skills/commit-message | `harness-lint` | no issues found | [skill-commit-message.lint.txt](skill-commit-message.lint.txt) |
| skills/commit-message | `harness-security` | SAFE, 0 errors, 0 warnings | [skill-commit-message.security.txt](skill-commit-message.security.txt) |
| skills/quick-setup | `harness-lint` | 1 error, 1 warning | [skill-quick-setup.lint.txt](skill-quick-setup.lint.txt) |
| skills/quick-setup | `harness-security` | UNSAFE, 4 errors, 0 warnings | [skill-quick-setup.security.txt](skill-quick-setup.security.txt) |
