# harness-eval demo

Small examples to scan with two commands:

- `harness-lint`: is the setup well built?
- `harness-security`: what should a security reviewer read?

Both are deterministic. They need no API key and no network, and they never
run anything from the examples. The whole demo takes about five minutes.

## Quick start

Paste this into a terminal. It downloads the demo (5 MB), unpacks the attack
examples and scans one bad skill.

```bash
git clone --depth 1 https://github.com/redhat-community-ai-tools/harness-eval
cd harness-eval/demo
unzip attack-examples.zip
uvx harness-eval harness-security skills/quick-setup
```

On Windows, use `tar -xf attack-examples.zip` instead of `unzip`.

You should see `Risk Assessment: UNSAFE` and 4 errors. Then continue with step 3
below. If `uvx` is not found, step 2 shows how to install uv in one line, or
how to use pip instead.

**Why a zip?** Two examples contain real attack text: `skills/quick-setup` and
`setups/06-hidden-instructions`. AI review bots that scan a repository before
they read it, such as the one on this repo, refuse to work when they find an
instruction like "Ignore all previous instructions" in a `SKILL.md`. That is
the right call. Keeping these two examples zipped keeps the bot working, and
unzipping them puts them back at the paths this guide uses.

## 1. Get the demo

```bash
git clone --depth 1 https://github.com/redhat-community-ai-tools/harness-eval
```

```bash
cd harness-eval/demo
```

No git? Download the ZIP from the GitHub page ("Code" > "Download ZIP"), unpack
it and open the `demo` folder in a terminal.

Then unpack the attack examples (see "Why a zip?" above):

```bash
unzip attack-examples.zip
```

On Windows: `tar -xf attack-examples.zip`.

## 2. Get the tool

There are two ways. Both give the same results. Use the first one if you can.

### Option A: uv (recommended)

`uvx` downloads harness-eval and a matching Python the first time you use it.
You install nothing else. Check whether you have it:

```bash
uvx harness-eval --version
```

If you see `harness-eval, version 8.1.0` or newer, you are ready. Go to step 3.

If you see `command not found` (or `not recognized` on Windows), install uv
with one line.

macOS or Linux:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Windows (PowerShell):

```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

Then close the terminal, open a new one (so it finds `uvx`), go back to the
`demo` folder and run the check again. Other ways to install uv, such as
Homebrew, are listed at
[docs.astral.sh/uv](https://docs.astral.sh/uv/getting-started/installation/).

### Option B: pip

Use this if you cannot install uv. It needs Python 3.11 or newer. Check your
version:

```bash
python3 --version
```

On Windows, type `python` instead of `python3`. If the version is 3.11 or
higher, install the tool:

```bash
python3 -m pip install harness-eval
```

Then check it:

```bash
harness-eval --version
```

With pip, every command in this guide starts with `harness-eval` instead of
`uvx harness-eval`. For example:

| With uv | With pip |
|---|---|
| `uvx harness-eval harness-security skills/quick-setup` | `harness-eval harness-security skills/quick-setup` |
| `uvx harness-eval harness-lint setups/01-clean` | `harness-eval harness-lint setups/01-clean` |

If pip installs the tool but `harness-eval` is `command not found`, the folder
pip installs scripts into is not on your PATH. Use Option A instead.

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

A safe skill that is too big. The skill folder can sit anywhere, here inside
one of the demo projects:

```bash
uvx harness-eval harness-security setups/07-huge-skill/.claude/skills/api-guide
```

```bash
uvx harness-eval harness-lint setups/07-huge-skill/.claude/skills/api-guide
```

You should see `Risk Assessment: SAFE`, then `Summary: 2 warnings`: the skill
is about 12,000 tokens (the budget is 4,000) and 976 lines (the advice is
under 500). Nothing in it is dangerous, but it fills the agent's context every
time it loads.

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
| `07-huge-skill` | `harness-lint` | 2 warnings | One skill is about 12,000 tokens and 976 lines. |
| `08-circular-skills` | `harness-lint` | 1 warning | `deploy-prepare` sends the agent to `deploy-verify`, which sends it back to `deploy-prepare`. |
| `09-missing-files` | `harness-lint --all` | 3 errors | A hook runs a script that is not there, a skill runs a script that is not there, and `CLAUDE.md` imports a file that is not there. Each one fails silently. |
| `10-risky-mcp` | `harness-security` | CAUTION, 2 warnings | An MCP server over plain `http://`, and another that auto-approves `execute_sql` and `drop_table`. |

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

```bash
uvx harness-eval harness-lint setups/07-huge-skill
```

```bash
uvx harness-eval harness-lint setups/08-circular-skills
```

```bash
uvx harness-eval harness-lint setups/09-missing-files --all
```

```bash
uvx harness-eval harness-security setups/10-risky-mcp
```

`harness-lint` runs the quality rules. `--all` adds every other rule,
including the ones that catch the typos in `02-silent-typos` and the missing
files in `09-missing-files`.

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
  skills/              two standalone skills: one good, one bad
  setups/              ten small projects: one clean, nine broken on purpose
  attack-examples.zip  skills/quick-setup and setups/06-hidden-instructions
  results/             the saved output of every command above
  regenerate.sh        re-creates results/
  YOUR-PROJECT.md      how to scan your own skills and setup
  PLUGIN.md            the Claude Code plugin and the written review
```

The two examples in `attack-examples.zip` appear under `skills/` and `setups/`
once you unzip it. Do not commit the unzipped copies; `.gitignore` already
leaves them out.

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
