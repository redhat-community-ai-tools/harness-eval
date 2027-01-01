# The commands

harness-eval has four main commands. Each one answers a different question
about the same files, so you pick the command by what you want to know.

## In plain words

- **`harness-lint`: is my setup well built?** It reads everything and gives
  advice: a skill that is too long, a description that is too vague, two
  skills that say the same thing. Nothing here is an error by itself, and the
  command exits 0 unless you ask it to fail. Start with this one.
- **`harness-security`: is there something a security person should read?**
  It looks for risky patterns: a secret in a file, a hook that sends data to
  the network, text that tries to give the agent hidden instructions. Some of
  these are guesses, so read each finding before you act on it.
- **`harness-gate`: is anything broken?** It reports only defects it can
  prove from the files: a hook that runs a script that does not exist, a
  settings file with the same key twice. No guesses and no opinions. If it
  finds one, it exits 1. This is the one to put in CI when you want a check
  that never fails for a debatable reason.
- **`harness-autonomy`: can this change merge without a person looking?**
  The same proven defects as the gate, plus facts that need a human decision,
  such as "this change turns off the permission prompt". It answers `PASS`,
  `FAIL` or `REVIEW_REQUIRED`. See [auto-merge.md](auto-merge.md).

## Exactly

| Command | Asks | Runs | Exit code |
|---------|------|------|-----------|
| `harness-autonomy` | Can this change merge without a person? | `block` + `policy` rules that have passed the corpus. Never a heuristic. | 0 PASS, 1 FAIL, 2 REVIEW_REQUIRED, 64 usage error, 70 internal error |
| `harness-gate` | Is the configuration broken? | `block` rules at gating tier (`--include-provisional` adds the rest) | 1 on any error or warning |
| `harness-security` | What should a security reviewer read? | `policy` + `signal` rules, security `block` rules, YARA, optional OSV lookup, secret verification and LLM review. Suppressed findings are automatically shown for URL and zip targets. | 0 unless `--fail-on-*` |
| `harness-lint` | How healthy is the setup? | `advice` rules plus system analysis (token budget, triggers, dependencies). `--all` runs every rule. | 0 unless `--fail-on-*` |

`harness-lint --all` runs every rule instead of the advice rules only. The
words `block`, `policy`, `signal` and `advice` are the four kinds of finding;
[rule-taxonomy.md](rule-taxonomy.md) explains them.

## Other commands

| Command | What it does |
|---------|--------------|
| `harness-review` | Asks an LLM to score each component against a rubric (Gemini, Anthropic or any OpenAI-compatible endpoint). Needs an API key. |
| `rules` | Lists the rules. Filter with `--effect`, `--tier`, `--category`, `--target`. |
| `baseline` | Records the findings a project has today, so later runs report only new ones. See [handling-findings.md](handling-findings.md). |
| `doctor` | Shows which optional features are installed. |
| `schema` | Prints the JSON Schema of a command's `--format json` output. See [json-output.md](json-output.md). |

Every option of every command is listed in [INSTALL.md](INSTALL.md#cli-tool).

## A CI check that fails only on facts

`harness-gate` and `harness-autonomy`
never run a heuristic or an advice rule, so a pattern match or a style opinion
cannot block a merge. From the command line that is `harness-eval harness-gate .`
(defects only) or `harness-eval harness-autonomy .` (defects plus trust
decisions). In the GitHub Action, `mode: essential` runs those two steps and
skips the security scan, the quality lint and the SARIF upload:

```yaml
- uses: redhat-community-ai-tools/harness-eval/.github/actions/harness-eval@v8.3.0
  with:
    mode: essential
```

More on the Action in [INSTALL.md](INSTALL.md#github-action).
