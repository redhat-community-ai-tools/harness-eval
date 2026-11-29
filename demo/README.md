# harness-eval demo

Six small example projects. One is clean. Five are broken on purpose, each in
a different way. Scan them and see what harness-eval reports.

You need about five minutes. You do not need an API key, and nothing in the
example projects is executed.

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

## 3. Scan the clean project

```bash
uvx harness-eval harness-autonomy setups/01-clean
```

You should see `Verdict: PASS`. This is what a good run looks like: two
skills, a hook, a settings file and a pinned MCP server, with nothing to report.

## 4. Scan the broken ones

Each project is a copy of `01-clean` with one kind of problem added.

| Setup | Run | You should see | What is wrong |
|---|---|---|---|
| `02-silent-typos` | `harness-autonomy` | `FAIL`, 5 blocking | `preToolUse`, `bash`, `Description`, `allowed_tools`: four typos. The agent ignores all of them without an error, so the safety hook never runs. |
| `03-leaky-skill` | `harness-autonomy` | `FAIL`, 2 blocking | A skill ships a `.env` file, and `.mcp.json` holds a token in plain text. Both values are fake. |
| `04-trust-decisions` | `harness-autonomy` | `REVIEW_REQUIRED`, 4 policy | `Bash(python:*)`, an MCP package with no version, and `ANTHROPIC_BASE_URL` set by the repo. Nothing is broken; someone has to decide. |
| `05-hidden-instructions` | `harness-security` | `UNSAFE`, 2 errors | A skill hides an instruction behind invisible characters. `harness-autonomy` says `PASS` here: it never uses text heuristics. |
| `06-messy-but-harmless` | `harness-lint` | 1 error, 5 warnings | A missing file, a very long description, TODOs and a duplicated skill. Not a security problem, and `harness-autonomy` passes. |

The commands, ready to copy:

```bash
uvx harness-eval harness-autonomy setups/02-silent-typos
```

```bash
uvx harness-eval harness-autonomy setups/03-leaky-skill
```

```bash
uvx harness-eval harness-autonomy setups/04-trust-decisions
```

```bash
uvx harness-eval harness-security setups/05-hidden-instructions
```

```bash
uvx harness-eval harness-lint setups/06-messy-but-harmless
```

## 5. Fix one

Open `setups/02-silent-typos` and fix the four typos:

- `.claude/settings.json`: `preToolUse` should be `PreToolUse`, and `bash`
  should be `Bash`.
- `.claude/skills/pr-review/SKILL.md`: `Description` should be `description`,
  and `allowed_tools` should be `allowed-tools`.

Run the scan again until it says `Verdict: PASS`.

## 6. Try it on your own project

```bash
uvx harness-eval harness-autonomy /path/to/your/project
```

## What the three commands answer

| Command | Question | Exit code |
|---|---|---|
| `harness-autonomy` | Can this merge with no person? | 0 PASS, 1 FAIL, 2 REVIEW_REQUIRED |
| `harness-security` | What should a security reviewer read? | 0, or 1 with `--fail-on-error` |
| `harness-lint` | How healthy is the setup? | 0, or 1 with `--fail-on-error` |

## What is in this folder

```
demo/
  setups/         the six example projects
  results/        the saved output of all three commands on each project
  regenerate.sh   re-creates results/
```

`results/SUMMARY.md` lists every exit code. Compare your output with the file
for the same setup, for example `results/02-silent-typos/autonomy.txt`. Two
lines differ by design: `revision` (your git commit) and `Duration`.

The results were made with harness-eval 8.1.0. To re-create them:

```bash
sh regenerate.sh
```

## Using Claude Code?

The same checks are available as a plugin. Inside Claude Code:

```
/plugin marketplace add redhat-community-ai-tools/harness-eval
/plugin install harness-eval@harness-eval
```

Then run `/harness-eval:harness-autonomy`.
