# Run harness-eval on your own skills and setup

This guide shows how to scan your own work. It uses the same two commands as
the demo: `harness-lint` and `harness-security`. Both are deterministic: no
API key, no network, and nothing from your project is executed.

If you have not installed the tool yet, see step 2 of [README.md](README.md):
it explains how to get `uv`, or how to use pip instead. With pip, every
command below starts with `harness-eval` instead of `uvx harness-eval`.

## Scan a whole project

Open a terminal in the root of your project and run:

```bash
uvx harness-eval harness-lint .
```

```bash
uvx harness-eval harness-security .
```

The tool finds the agent files by itself. You do not list them. For example:

| Assistant | Files it finds |
|---|---|
| Claude Code | `CLAUDE.md`, `.claude/skills/`, `.claude/commands/`, `.claude/agents/`, `.claude/settings.json`, `.mcp.json` |
| Cursor | `AGENTS.md`, `.cursorrules`, `.cursor/rules/`, `.cursor/skills/`, `.cursor/mcp.json` |
| Copilot | `.github/copilot-instructions.md`, `.github/instructions/`, `.github/skills/` |
| Codex, Gemini CLI, OpenCode, Windsurf, Cline | their own instruction, skill and settings files |

The full list is in [docs/what-it-checks.md](../docs/what-it-checks.md).

If the report says `Components: 0`, the tool found no agent files in that
folder. Check that you are in the project root.

## Scan one skill

Point the tool at the folder that holds the `SKILL.md` file:

```bash
uvx harness-eval harness-security path/to/my-skill
```

```bash
uvx harness-eval harness-lint path/to/my-skill
```

Use this before you install a skill someone sent you, or before you publish
one of your own.

The skill does not need to be on your disk yet. Both commands also take a Git
URL or a zip file, so you can check a skill before you copy it into your
project:

```bash
uvx harness-eval harness-security https://github.com/owner/repo
```

```bash
uvx harness-eval harness-security https://github.com/owner/repo --subdir skills/my-skill
```

```bash
uvx harness-eval harness-security my-skill.zip
```

```bash
uvx harness-eval harness-security https://example.com/downloads/my-skill.zip
```

- A Git URL is cloned (only the latest commit of the default branch). Use
  `--subdir` to scan one folder inside the repository.
- A zip can be a file on your disk or an `https://` link that ends in `.zip`.
  If everything in the zip sits in one folder, that folder is scanned.
- Only `https://` links work. The tool copies the content into a temporary
  folder, scans it, and deletes it. It never runs anything it downloaded.
- The report names the URL or the zip, and file paths start at the folder
  that was scanned.

## Scan your personal skills

Your personal skills live in your home folder, not in a project. For Claude
Code:

```bash
uvx harness-eval harness-lint ~/.claude
```

```bash
uvx harness-eval harness-security ~/.claude
```

This covers the skills, commands and instruction file in `~/.claude`. It does
not read `~/.claude/settings.json`: settings are found only as
`.claude/settings.json` inside a project.

## Read the report

**`harness-security`** starts with a verdict:

- `Risk Assessment: SAFE`: no security rule matched.
- `Risk Assessment: UNSAFE`: at least one error. Read each `FAIL` line.

A finding is a reason to read the file, not proof of an attack. A skill that
documents `~/.ssh` for a good reason still matches the rule.

**`harness-lint`** starts with a summary line, for example
`Summary: 1 error, 5 warnings`, and then lists each component:

- `PASS`: the rule ran and found nothing.
- `WARNING`: a possible problem. Review it.
- `FAIL`: an error. Fix it.

Each finding has a `Fix:` line that says what to change.

## Useful options

| Option | What it does |
|---|---|
| `harness-lint . --all` | Runs every rule, not only the quality rules. This also catches silent typos in hook names and frontmatter keys. |
| `harness-lint . --all --fix` | Applies the fixes that are safe to automate, such as a misspelled key. Review the change with `git diff`. |
| `harness-lint . --watch` | Scans again each time you save a file. |
| `--fail-on-error` | Exits with code 1 when there is an error. Use it in CI or a pre-commit hook. Works on both commands. |
| `--format json` | Prints the report as JSON, for scripts. Works on both commands. |
| `--exclude "path/**"` | Skips a folder, for example test fixtures. Works on both commands. |
| `harness-security . --verify-secrets` | Asks the provider whether a key found in your files still works, and marks it `verified`, `rejected` or `unknown`. Needs network. Each key goes only to the company that issued it (GitHub, Anthropic or OpenAI); other values are not sent. |
| `--subdir path/to/skill` | With a Git URL or a zip, scans only that folder inside it. Works on both commands. |

To see every rule and what it checks:

```bash
uvx harness-eval rules
```

## A simple routine

1. Run `harness-security` on anything you did not write, before you install it.
2. Run `harness-lint . --all` after you change a skill, a hook or a settings file.
3. Fix each `FAIL`. Read each `WARNING` and decide.
4. Run the scan again until the result is what you expect.

Want a deeper, written review of your setup? See [PLUGIN.md](PLUGIN.md).
