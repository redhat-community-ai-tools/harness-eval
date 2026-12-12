# harness-eval

[![CI](https://github.com/redhat-community-ai-tools/harness-eval/actions/workflows/ci.yml/badge.svg)](https://github.com/redhat-community-ai-tools/harness-eval/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/harness-eval)](https://pypi.org/project/harness-eval/)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![Rules](https://img.shields.io/badge/rules-101-blue)](docs/rules-reference.md)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-green)](LICENSE)

harness-eval checks the files that steer an AI coding agent: instruction
files (`CLAUDE.md`, `AGENTS.md`), skills, commands, hooks, settings, MCP
configs, agent definitions and pipeline harnesses. It tells you what is
broken, what is risky and what could be better, before the agent runs with it.

It works with Claude Code, Cursor, Copilot, Gemini CLI, Codex, OpenCode,
Windsurf, Cline and fullsend. It finds their files by itself and runs
101 deterministic rules against them. No LLM, no network, the same answer on
every run.

## Start here

Needs Python 3.11 or newer.

```bash
pip install harness-eval          # or skip the install: uvx harness-eval harness-lint .
cd your-project                   # any repository with agent configuration in it
harness-eval harness-lint .       # a report on the whole setup; changes nothing
```

Then pick the command by the question you have:

| Your question | Run | The answer |
|---------------|-----|------------|
| How healthy is my agent setup? | `harness-eval harness-lint .` | A report per component with a `Fix:` line on each finding, plus the token budget. Add `--all` to run every rule. |
| Is this skill safe to install? | `harness-eval harness-security <folder, Git URL or zip>` | `Risk Assessment: SAFE`, `CAUTION` or `UNSAFE`, and the findings a reviewer should read. |
| Is the configuration broken? | `harness-eval harness-gate .` | Only defects that can be decided from the files. Exit 1 if there is one, so it fits a CI step. |
| Can this change merge without a person? | `harness-eval harness-autonomy . --since origin/main` | `PASS`, `FAIL` or `REVIEW_REQUIRED` (exit 0, 1, 2) with the evidence behind it. |
| What does a rule check? | `harness-eval rules` | The catalog. Each rule has an example in [`docs/rules-reference.md`](docs/rules-reference.md). |

A finding looks like this (`harness-lint` on a skill that is too long):

```
Summary: 2 warnings
Top issues:
  1. [WARNING] content/token-budget in .claude/skills/api-guide/SKILL.md:1
...
    api-guide                                2 warnings
        WARNING  token-budget: Skill body is 13739 tokens — computed budget is 5000 (25000 / 5 concurrent, ceiling 5000)
                 Fix: Split the skill into smaller focused skills, or trim low-value content.
```

- `content/token-budget` is the rule id. Look it up in the
  [rules reference](docs/rules-reference.md), and use it to
  [suppress or accept](docs/handling-findings.md) the finding.
- `SKILL.md:1` is the file and the line.
- `FAIL` is an error to fix, `WARNING` is something to review, `PASS` means
  the rule ran and found nothing.
- `Fix:` says what to change.

New to harness-eval? The [hands-on demo](demo/README.md) has example skills and
setups, some broken on purpose, to scan in five minutes.
[`demo/YOUR-PROJECT.md`](demo/YOUR-PROJECT.md) is the same walk-through on your
own files. It is also available as a [GitHub Action, Tekton Task, Claude Code
plugin, Cursor commands and pre-commit hook](docs/INSTALL.md).

## What a finding means

Every finding is one of four kinds. The kind tells you what to do with it.

| Kind | In plain words | Example |
|------|----------------|---------|
| `block` | Something is broken. Fix it. | a hook runs a script that does not exist; a settings key is misspelt, so the client ignores it; a secret file is committed |
| `policy` | Nothing is broken, but a person should agree to it. | permission prompts are switched off; `Bash` is allowed without limits |
| `signal` | It looks suspicious. The tool may be wrong, so read it. | a sentence that reads like a hidden instruction; user input that reaches `eval` |
| `advice` | It works, and it could be better. Never fails a build. | a vague description; a very long skill |

More in [`docs/rule-taxonomy.md`](docs/rule-taxonomy.md).

## Use it in CI

```yaml
# .github/workflows/harness-eval.yml
- uses: actions/checkout@v4
- uses: redhat-community-ai-tools/harness-eval/.github/actions/harness-eval@v8.3.0
  with:
    mode: essential   # fail only on proven defects and open trust decisions
```

Leave `mode` out to also run the security scan and the quality lint.
[`docs/INSTALL.md`](docs/INSTALL.md) has every option, and the Tekton Task,
pre-commit hook, Claude Code plugin and Cursor commands. For a bot that merges
pull requests without a person, see [`docs/auto-merge.md`](docs/auto-merge.md).

## When you get a finding

- **Fix it.** Most findings name the file and line and have a `Fix:` line.
- **Accept it once**, if it is a trust decision your team agrees to.
- **Suppress it** with a comment in the file, if the rule is wrong there.
- **Start from a baseline**, if the project already has many findings.

[`docs/handling-findings.md`](docs/handling-findings.md) shows how to do each.

## Is it safe to run on files I do not trust?

Yes. It only reads: nothing from the scanned folder is executed. On a local
folder it does not use the network, and anything that does (vulnerability
lookup, checking whether a leaked key is live, LLM review) is an option you
turn on. See
[`docs/how-can-you-know-its-safe-to-use-this-tool.md`](docs/how-can-you-know-its-safe-to-use-this-tool.md)
and [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

## Documentation

| You want to | Read |
|-------------|------|
| Try it on examples in five minutes | [`demo/README.md`](demo/README.md) |
| Run it on your own skills and setup | [`demo/YOUR-PROJECT.md`](demo/YOUR-PROJECT.md) |
| Know what each command does and when it fails | [`docs/commands.md`](docs/commands.md) |
| See which files it reads, for which assistant | [`docs/what-it-checks.md`](docs/what-it-checks.md) |
| Fix, accept, suppress or baseline a finding | [`docs/handling-findings.md`](docs/handling-findings.md) |
| Install it as a GitHub Action, Tekton Task, plugin, Cursor commands or pre-commit hook; see every CLI option | [`docs/INSTALL.md`](docs/INSTALL.md) |
| Let a bot merge pull requests based on the result | [`docs/auto-merge.md`](docs/auto-merge.md) |
| Look up a rule, or write your own in YAML | [`docs/rules-reference.md`](docs/rules-reference.md) |
| Understand effect, tier and scope | [`docs/rule-taxonomy.md`](docs/rule-taxonomy.md) |
| Parse the JSON output | [`docs/json-output.md`](docs/json-output.md) |
| Run it in OpenShift Pipelines | [`docs/openshift.md`](docs/openshift.md) |
| Use the Claude Code plugin for a written review | [`demo/PLUGIN.md`](demo/PLUGIN.md) |
| Check that it is safe to run | [`docs/how-can-you-know-its-safe-to-use-this-tool.md`](docs/how-can-you-know-its-safe-to-use-this-tool.md), [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) |

## Contributing

[`CONTRIBUTING.md`](CONTRIBUTING.md) covers adding a rule or an assistant.
[`CHANGELOG.md`](CHANGELOG.md) has the release history.
