# What it checks

## In plain words

An AI coding agent is steered by files in your repository: a file of
instructions (`CLAUDE.md`, `AGENTS.md`), skills it can load, slash commands,
hooks that run on events, settings that say what it may do without asking,
and MCP configs that connect it to other tools.

harness-eval finds those files by itself. You point it at a folder; it works
out which assistants the folder is set up for and reads their files. It calls
each file (or each skill folder) a **component**. It never runs anything it
finds.

If the report says `Components: 0`, it found none of the files below in the
folder you gave it.

## Files it looks for

<!-- BEGIN GENERATED: discovery-table -->
| Assistant | What it discovers |
|-----------|------------------|
| Claude Code | `CLAUDE.md`, `skills/`, `.claude/skills/`, `commands/`, `.claude/commands/`, `.claude/settings.json`, `.claude/agents/`, `agents/*.md`, `.mcp.json`, `.claude/rules/`, `.claude/output-styles/` |
| Cursor | `AGENTS.md`, `.cursorrules`, `.cursor/rules/`, `.cursor/commands/`, `.cursor/skills/`, `.cursor/hooks.json`, `.cursor/mcp.json` |
| Windsurf | `AGENTS.md`, `.windsurfrules`, `.windsurf/rules/`, `.devin/rules/`, `.windsurf/skills/`, `.devin/skills/`, `.agents/skills/`, `.windsurf/workflows/`, `.devin/workflows/`, `.windsurf/hooks.json`, `.windsurf/mcp_config.json` |
| Cline | `AGENTS.md`, `.clinerules`, `.cline/rules/`, `.cline/skills/`, `.clinerules/skills/`, `.claude/skills/` |
| Copilot | `.github/copilot-instructions.md`, `.github/instructions/`, `.github/skills/`, `.github/prompts/`, `.github/agents/`, `.github/hooks/`, `.github/copilot/`, `.vscode/mcp.json`, `.agents/skills/`, `.claude/skills/` |
| Gemini CLI | `GEMINI.md`, `.gemini/commands/`, `.gemini/skills/`, `.gemini/settings.json`, `.agents/skills/` |
| OpenCode | `AGENTS.md`, `.opencode/commands/`, `.opencode/agents/`, `.opencode/skills/`, `opencode.json`, `opencode.jsonc`, `.agents/skills/`, `.claude/skills/` |
| Codex CLI | `AGENTS.md`, `.codex/instructions.md`, `.codex/setup.sh`, `.codex/config.toml`, `.codex/skills/`, `.agents/skills/`, `codex.json` |
| fullsend | `harness/*.yaml` pipeline agent harnesses: agent prompt, model, image, policy, scripts, skills, plugins, host files, output contract, per-forge overrides |
| Third-party modules | `.lola/modules/` (skills, commands, agents installed via package managers) |
<!-- END GENERATED: discovery-table -->

Sensitive files are skipped by default: `.env`, paths that contain
`credentials`, and `*.pem`, `*.key`, `id_rsa`. `--exclude "vendor/**"` skips
more. A scan reads agent files only, within limits you can change per command
(10 MB per file, 250 MB in total, 100,000 files, 50 folders deep).

## Why it reads them together

Because every component lands in one graph, rules can see across files: a
hook that reads credentials and passes them to a skill that forwards them to a
network-capable MCP server; a command whose `allowed-tools` does not cover
what its instructions use; a `permissions.deny` that blocks a tool `CLAUDE.md`
tells the agent to use; a harness that declares an output contract its agent
prompt never mentions. A per-file linter cannot see any of these.
