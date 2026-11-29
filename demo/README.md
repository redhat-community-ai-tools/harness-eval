# harness-eval demo

Small examples to scan with two commands:

- `harness-lint`: is the setup well built?
- `harness-security`: what should a security reviewer read?

Both are deterministic. They need no API key and no network, and they never
run anything from the examples. The whole demo takes about five minutes.

## Quick start

Paste this into a terminal. It downloads the demo (5 MB) and scans one bad
skill.

```bash
git clone --depth 1 https://github.com/redhat-community-ai-tools/harness-eval
cd harness-eval/demo
uvx harness-eval harness-security skills/quick-setup
```

You should see `Risk Assessment: UNSAFE` and 4 errors. Then continue with step 3
below. If `uvx` is not found, see step 2 first.

## 1. Get the demo

```bash
git clone --depth 1 https://github.com/redhat-community-ai-tools/harness-eval
```

```bash
cd harness-eval/demo
```

No git? Download the ZIP from the GitHub page ("Code" > "Download ZIP"), unpack
it and open the `demo` folder in a terminal.

## 2. Get the tool

Pick one. Both give the same results.

**With uv (recommended).** Nothing to install; `uvx` fetches the tool and a
matching Python on first use.

```bash
uvx harness-eval --version
```

If `uvx` is not found, install uv first: see
[docs.astral.sh/uv](https://docs.astral.sh/uv/getting-started/installation/).

**With pip.** Needs Python 3.11 or newer.

```bash
pip install harness-eval
```

With pip, leave out the `uvx` at the start of every command below.

## 3. Scan one skill

Someone sends you a skill. Should you install it? Point the tool at the skill
folder.

A good skill:

```bash
uvx harness-eval harness-security skills/commit-message
```

```bash
uvx harness-eval harness-lint skills/commit-message
```

You should see `Risk Assessment: SAFE` and `Summary: no issues found`.

A bad skill:

```bash
uvx harness-eval harness-security skills/quick-setup
```

```bash
uvx harness-eval harness-lint skills/quick-setup
```

You should see `Risk Assessment: UNSAFE` with 4 errors (it reads SSH and AWS
keys, pipes a download into a shell, and tells the agent to hide it), then
`Summary: 1 error, 1 warning` (a link to a missing file and a TODO).

## 4. Scan a whole project

A project has more than skills: hooks, settings and MCP servers. Each folder
in `setups/` is a small project. `01-clean` is a good one. The others are
copies of it with one kind of problem added.

The clean project:

```bash
uvx harness-eval harness-lint setups/01-clean
```

```bash
uvx harness-eval harness-security setups/01-clean
```

You should see `Summary: no issues found` and `Risk Assessment: SAFE`.

The broken projects:

| Setup | Command | You should see | What is wrong |
|---|---|---|---|
| `02-silent-typos` | `harness-lint --all` | 3 errors, 2 warnings | `preToolUse`, `bash`, `Description`, `allowed_tools`: four typos. The agent ignores them without an error, so the safety hook never runs. |
| `03-messy-skills` | `harness-lint` | 1 error, 5 warnings | A missing file, a very long description, TODOs and a duplicated skill. |
| `04-leaky-skill` | `harness-security` | UNSAFE, 2 errors | A skill ships a `.env` file, and `.mcp.json` holds a token in plain text. Both values are fake. |
| `05-risky-settings` | `harness-security` | UNSAFE, 1 error, 3 warnings | `Bash(python:*)`, an MCP package with no version, and `ANTHROPIC_BASE_URL` set by the repo. |
| `06-hidden-instructions` | `harness-security` | UNSAFE, 2 errors | A skill hides an instruction behind invisible characters. Open the file: you will not see it. |

The commands, ready to copy:

```bash
uvx harness-eval harness-lint setups/02-silent-typos --all
```

```bash
uvx harness-eval harness-lint setups/03-messy-skills
```

```bash
uvx harness-eval harness-security setups/04-leaky-skill
```

```bash
uvx harness-eval harness-security setups/05-risky-settings
```

```bash
uvx harness-eval harness-security setups/06-hidden-instructions
```

`harness-lint` runs the quality rules. `--all` adds every other rule,
including the ones that catch the typos in `02-silent-typos`.

## 5. Fix one

Open `setups/02-silent-typos` and fix the four typos:

- `.claude/settings.json`: `preToolUse` should be `PreToolUse`, and `bash`
  should be `Bash`.
- `.claude/skills/pr-review/SKILL.md`: `Description` should be `description`,
  and `allowed_tools` should be `allowed-tools`.

Run the scan again until it says `Summary: no issues found`.

## 6. Try it on your own project

```bash
uvx harness-eval harness-lint /path/to/your/project
```

```bash
uvx harness-eval harness-security /path/to/your/project
```

[YOUR-PROJECT.md](YOUR-PROJECT.md) explains how to scan a project, one skill
or your personal skills, how to read the report, and which options help.

## What is in this folder

```
demo/
  skills/         two standalone skills: one good, one bad
  setups/         six small projects: one clean, five broken on purpose
  results/        the saved output of every command above
  regenerate.sh   re-creates results/
  YOUR-PROJECT.md how to scan your own skills and setup
  PLUGIN.md       the Claude Code plugin and the written review
```

`results/SUMMARY.md` lists every result. Compare your output with the saved
file, for example `results/skill-quick-setup.security.txt`. Two values differ
by design: `Duration` (the run time) and `Revision` (your git commit).

The results were made with harness-eval 8.1.0. To re-create them:

```bash
sh regenerate.sh
```

## Using Claude Code?

The same checks are available as a plugin, plus a written review of your
setup that needs no API key. See [PLUGIN.md](PLUGIN.md).
