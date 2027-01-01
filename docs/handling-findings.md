# What to do with a finding

A finding is one line of the report: a rule, a file, and what is wrong. You
have a few ways to deal with it. Pick by the situation.

| Situation | What to do |
|-----------|------------|
| It is a real problem | [Fix it](#fix-it) |
| It is a risk your team accepts | [Accept it once](#accept-a-trust-decision-once) |
| The rule is wrong about this one line or file | [Suppress it in the file](#suppress-one-finding-in-the-file) |
| The project already has many findings | [Start from a baseline](#start-from-a-baseline) |
| You only care what a pull request added | [Compare with a git ref](#report-only-what-a-change-added) |
| A folder should not be scanned at all | [Exclude it](#exclude-files) |
| You want the report but not a failing job | [Report without failing](#report-without-failing) |

## Fix it

Most findings name the file and the line, and have a `Fix:` line that says
what to change. `harness-lint . --all --fix` applies the fixes that are safe
to automate, such as a misspelt key. Look at the result with `git diff`.

## Accept a trust decision once

Some findings are not bugs. They are facts a person has to agree to, such as
"permission prompts are off" or "this image uses the `latest` tag". These are
`policy` findings, and `harness-autonomy` answers `REVIEW_REQUIRED` for them.

If your team accepts one, write it down once in a policy file, with the
reason:

```yaml
# .harness-eval/autonomy-policy.yaml
accept:
  - rule: harness/image-unpinned
    file: harness/*.yaml          # optional glob, relative to the scan root
    reason: platform images float by design; tracked in SEC-42
```

```bash
harness-eval harness-autonomy . --policy .harness-eval/autonomy-policy.yaml
```

The finding is then shown as `waived`, with your reason. It is never hidden.
A defect (`block`) cannot be accepted this way; it has to be fixed.

Keep the policy file where a contributor cannot quietly edit it: outside the
scanned folder, or protected by CODEOWNERS.

## Suppress one finding in the file

Put a comment in the file the finding is in. Use the full rule id from the
report, for example `content/token-budget`.

| File type | Whole file | Next line only |
|-----------|------------|----------------|
| Markdown and most others | `<!-- evaluator-ignore: rule/id -->` | `<!-- evaluator-ignore-next-line: rule/id -->` |
| YAML and TOML (`.yaml`, `.yml`, `.toml`) | `# evaluator-ignore: rule/id` | `# evaluator-ignore-next-line: rule/id` |

Things to know:

- A `#` inside a quoted string is not read as a comment.
- If a rule was renamed, its old id still works.
- **A defect cannot be suppressed.** Comments do not work on `block` rules,
  because the file being checked should not be able to excuse its own
  defects.

### Suppressed findings are still counted

The comment lives in the file being reviewed, so a skill you downloaded could
use it to hide its own findings. For that reason `harness-security`,
`harness-lint` and `harness-autonomy` always print how many findings were
suppressed (`inline_suppressed` in JSON, `inlineSuppressed` in SARIF run
properties).

`--show-suppressed` lists them anyway. They are marked `(suppressed)` in the
terminal, `"suppressed": true` in JSON, and carry an `inSource` suppression in
SARIF. With this flag they also count toward `--fail-on-*`,
`--enforce strict` and the autonomy verdict.

`harness-security` enables `--show-suppressed` automatically when the target
is a URL or a `.zip` file (including a local `.zip`), because a downloaded
skill could suppress its own findings. A skill downloaded by hand and scanned
as a local directory still needs `--show-suppressed` to see suppressed
findings.

## Start from a baseline

When you add harness-eval to a project that already has findings, you can
record them and be told only about new ones:

```bash
harness-eval baseline . --output .harness-eval-baseline.json
harness-eval harness-lint . --baseline .harness-eval-baseline.json
```

`--baseline` works on every scanning command. `harness-autonomy` does not
hide baselined findings; it counts them in its coverage block.

Treat the baseline file like the policy file: whoever can edit it can mark a
new finding as old.

## Report only what a change added

```bash
harness-eval harness-autonomy . --since origin/main
```

`--since` works on `harness-autonomy`, `harness-gate`, `harness-security` and
`harness-lint`. The command also scans your folder as it was at that git ref,
and hides the findings that were already there. `harness-autonomy` lists them
as `pre_existing` instead of hiding them.

- The number of hidden findings is printed, and recorded as `since` in JSON
  and SARIF.
- It can be combined with `--baseline`; the baseline is applied first.
- An unknown ref, or a folder that is not in a git repository, is a usage
  error.

## Exclude files

`--exclude "vendor/**"` skips files that match the pattern. Repeat the option
for more patterns.

## Report without failing

`--enforce advisory` on `harness-lint` and `harness-security` prints the
report and exits 0.
