# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Changed
- `harness-security` now automatically enables `--show-suppressed` for
  URL and `.zip` targets so a downloaded skill cannot hide its own
  findings with inline suppression comments. Exit codes from
  `--fail-on-error` and `--fail-on-warning` may change for these
  targets when suppressed findings are present.

### Fixed
- Pre-commit hooks now trigger on `.harness-eval/` custom-rules
  directory changes. Previously, commits modifying only files under
  `.harness-eval/` silently bypassed all four hooks.

## [8.3.0] - 2026-12-12

### Added
- GitHub Action input `mode: essential` runs only `harness-autonomy` and
  `harness-gate` and skips the security scan, the quality lint and the SARIF
  upload, so no heuristic or advice finding can fail the job or annotate the
  pull request. The default, `full`, is unchanged.
- `hooks/permission-entry-unmatchable` (block, provisional): a
  `permissions.deny`, `ask` or `allow` entry in `.claude/settings.json` that
  can match no tool call, because a known tool name is written in the wrong
  letter case (`bash(rm:*)`) or the entry opens a parenthesis and does not end
  with one. A `deny` entry like that blocks nothing. Unknown names in every
  letter case and `mcp__` entries are left alone.
- `cross/script-untracked` (block, provisional): a script that a committed
  hooks file or MCP configuration runs is on disk but not tracked by git, so
  a clone gets the configuration without the script. Silent outside a
  checkout, when the configuration file is not tracked yet, and for a script
  the command tests for first.
- `cross/script-not-executable` (block, provisional): a script that a hook
  command or MCP server executes by its path is recorded by git without the
  executable bit, or its interpreter line ends in a carriage return. Scripts
  handed to an interpreter (`bash x.sh`) are not affected.
- `hooks/additional-directories-outside-project` (policy, provisional): a
  `permissions.additionalDirectories` entry in project settings that is an
  absolute path, a home-directory path, or climbs out of the project.
- The two git rules read `.git/index` with a parser of their own; git is not
  run. With `--since`, the exported base revision records the modes git had,
  so their findings are told apart as pre-existing or introduced.

### Fixed
- `hooks/script-boundary` reported the documented hook form
  `"$CLAUDE_PROJECT_DIR"/.claude/hooks/x.sh` (and `${CLAUDE_PROJECT_DIR}/...`)
  as an absolute path outside the project. A path below a project variable is
  now checked relative to the project, and one below another variable
  (`"$HOME"/...`) is left alone.

## [8.2.0] - 2026-12-12

### Added
- `demo/`: a hands-on demo for `harness-lint` and `harness-security`. Two
  standalone skills (one good, one bad), six small example setups (one clean,
  five broken on purpose), the saved output of each command, and a
  `regenerate.sh` script. `tests/test_demo.py` pins the results.
  `YOUR-PROJECT.md` explains how to scan your own skills and setup, and
  `PLUGIN.md` explains the Claude Code plugin and the in-session review.
- `demo/`: four more example setups (`07-huge-skill`, `08-circular-skills`,
  `09-missing-files`, `10-risky-mcp`) and a scan of one skill folder inside a
  setup, with their saved results.
- `--since REF` on `harness-autonomy`, `harness-gate`, `harness-security` and
  `harness-lint` reports only the findings a change introduced: the target is
  also scanned as it was at the git ref, read into a temporary directory with
  `git ls-tree` and `git cat-file` (no hooks, working tree untouched), and
  findings already present there are hidden and counted (`since` in JSON and
  SARIF). Combines with `--baseline`; unknown refs and non-git targets are
  usage errors.
- `harness-security --verify-secrets` (opt-in, networked) checks whether a
  literal secret reported by `mcp/no-plaintext-secrets`,
  `hooks/env-credential-override` or `security/credential-file-present` is
  live, and labels the finding `verified`, `rejected` or `unknown` in
  terminal, JSON (`verification`) and SARIF output. Each secret is sent only
  to the provider that issued its format (GitHub, Anthropic, OpenAI); other
  values are never sent. A live secret is raised to an error.
- `harness-security`, `harness-lint` and `harness-autonomy` report how many
  findings `evaluator-ignore` comments in the scanned files suppressed, so a
  skill cannot hide its own findings silently. The count is in the terminal
  output, JSON (`inline_suppressed`) and SARIF (`inlineSuppressed`).
- `--show-suppressed` on `harness-security`, `harness-lint` and
  `harness-autonomy` lists those findings, marked as suppressed
  (`"suppressed": true` in JSON, an `inSource` SARIF suppression), and counts
  them toward `--fail-on-*`, `--enforce strict` and the autonomy verdict.
- `harness-security` and `harness-lint` scan a skill or setup before it lands
  in your project: the target can be an `https://` Git URL (shallow clone),
  an `https://` URL ending in `.zip`, or a local `.zip`, and `--subdir DIR`
  scans one directory inside it. Only `https://` is accepted. Git runs without
  a shell, hooks, submodules, symlinks or non-HTTPS transports; zip members
  are checked for absolute paths, `..`, symlinks and the scan limits before
  any write. The temporary copy is always deleted, and reports name the URL
  or zip with paths relative to the scanned root.
- `mcp/dangerous-command`: new rule that flags an MCP server whose launch
  line (`command` plus `args`) contains a dangerous shell pattern
  (pipe-to-shell, reverse shell, destructive command), including behind a
  wrapper such as `env` or `docker run`. It shares its pattern list with
  `hooks/dangerous-command` (#155).
- `schema_version` (`"1.0"`) as the first field of every JSON document that is
  an object: `--format json` on `harness-autonomy`, `harness-security`,
  `harness-lint` and `harness-review`, and the `--report-card` file. The field
  is additive; existing consumers are unaffected. `harness-gate --format json`
  and `rules --format json` still print a bare list and are unversioned (#139).
- JSON Schemas (draft 2020-12) for every JSON output ship in the package under
  `harness_eval/data/schemas/`; `harness-eval schema [NAME]` lists or prints
  them. `docs/json-output.md` states the compatibility policy: an added field
  bumps MINOR, a removed, renamed, retyped or redefined field bumps MAJOR, and
  MAJOR only changes in a major release of the package (#139).
- `harness-lint --skill-token-budget TOKENS` sets the token limit that
  `content/token-budget` applies to a skill body, for teams whose limit
  differs from the 5000-token Agent Skills guideline (#226).
- `hooks/permission-ask-shadowed` (block, provisional): a `permissions.allow`
  entry in `.claude/settings.json` that a `permissions.ask` entry also matches
  (the same entry, a bare tool name, or a broader pattern). Claude Code
  evaluates deny, then ask, then allow, and the first match decides, so the
  allow entry never auto-approves. An entry a deny rule also covers is left to
  `hooks/permission-contradiction`.
- `claude-md/references-nonexistent-command` (advice): the root `CLAUDE.md`
  tells the agent to invoke a slash command (`run /lint-all`) that matches no
  command or skill in the repository and no Claude Code built-in. Only a
  `/name` directly after an invocation verb counts; paths, URLs, globs,
  `/plugin:command`, code fences, block quotes and quoted text are skipped,
  and so is a repository whose settings enable plugins. Info instead of
  warning when the repository defines no command or skill at all. Suggests a
  close existing name when there is one.
- `frontmatter/unknown-key` (advice): a top-level key in a `.claude/skills/`
  skill that Claude Code does not read and the Agent Skills spec does not
  define, which the client ignores without an error. A key that resembles a
  known one (`tools` for `allowed-tools`, `licence` for `license`) is a warning
  with a "did you mean"; the other unknown keys of a skill are one info
  finding that points at `metadata`. Case and separator variants stay with
  `frontmatter/near-miss-key`.

### Changed
- `content/token-budget`: count body tokens only (frontmatter excluded)
  and raise the ceiling from 4000 to 5000, aligning with the Agent Skills
  progressive-disclosure specification (#226).
- The repository's own self-scan (CI dogfood job, pre-push hooks, `CLAUDE.md`)
  passes `--exclude "demo/**"`, because the demo setups fail on purpose.
- `mcp/unpinned-package` now reads through launcher wrappers (`cmd /c …`,
  `env VAR=… …`, `sh -c "…"`) and covers more package runners: `pnpm dlx`,
  `yarn dlx`, `bun x`, `npm exec`, `uv tool run`, `uv run --with` and
  `deno run npm:` / `jsr:`. These were not reported before, so a setup that
  starts a floating package this way gets a new finding. A git spec pinned to
  a full commit id (`github:owner/repo#<sha>`) is no longer reported, and a
  spec the shell computes (`$PKG`, `%PKG%`) is never judged.
- `hooks/dangerous-command` also flags a base64-decoded pipe to a shell,
  `eval "$(curl …)"`, a bash reverse shell (`bash -i >& /dev/tcp/…`) and
  PowerShell download-and-execute (`iwr … | iex`).
- `content/hardcoded-machine-path` reports each path with its file and line,
  under the skill or command that contains it (a path in one skill's
  `references/` file was listed under the first skill of the scan), and
  checks commands even when the setup has no skill. Placeholder user names
  (`/Users/yourname/`, `/home/you/`, `/Users/xxx/`, `C:\Users\YourName\`)
  and directories every machine has (`/Users/Shared/`, `C:\Users\Public\`)
  are no longer flagged.
- `frontmatter/near-miss-key` knows the skill keys `when_to_use`, `arguments`,
  `disallowed-tools`, `background` and `shell` from the Claude Code frontmatter
  reference, so a case or separator variant of one (`when-to-use`,
  `disallowedTools` in a skill) is now reported.
- The test suite runs in CI on Python 3.11, 3.12, 3.13 and 3.14 and on
  Windows; the type check (`mypy --strict`) is now a blocking CI check.

### Removed
- The demo's two prompt-injection examples, `skills/quick-setup` and
  `setups/06-hidden-instructions`, and `demo/attack-examples.zip`. The fullsend
  review bot blocks every PR when a `SKILL.md` contains "Ignore all previous
  instructions". The demo quick start now scans `setups/04-leaky-skill`.

### Fixed
- `--user-config DIR` now discovers user-level skills in
  `DIR/skills/*/SKILL.md` (with their `scripts/`, `references/` and
  `assets/`). They are scanned by every rule the command runs and
  reported with `scope=USER_GLOBAL`. Previously only `CLAUDE.md` and
  `settings.json` were discovered from the user-config directory,
  so a dangerous personal skill was silently skipped (#220).
- `--baseline` no longer reports zero auto-fixable findings: filtering by a
  baseline recounts the fixable findings that remain instead of dropping
  the count (#233).
- `harness-lint --format json|sarif --report-card FILE` printed the
  certification summary on stdout after the document, so stdout was not
  valid JSON. In a structured format the summary now goes to stderr.
- Scanning `.` gave the report an empty setup name (`"setup": ""`); it is
  now the name of the directory.
- `harness-autonomy` lists under `coverage.skipped` the harness checks it
  does not run on one layer of a composed configuration (an overlay or org
  config, or a remote `base:`). The list was always empty.
- On Windows, a terminal report sent to a redirected stdout (a pipe, a file,
  a CI log) ended in a `UnicodeEncodeError` traceback: the report draws
  box characters that the locale code page cannot encode. A redirected stdout
  or stderr is now UTF-8 on every platform; a terminal, or an encoding set
  with `PYTHONIOENCODING`, is kept and shows `?` for what it cannot encode.
- Text files are read and written as UTF-8 whatever the machine's locale:
  the `--output`, `--report-card` and `baseline` files, the `--baseline`
  input, the settings, MCP and dependency files that rules read besides the
  scanned component, custom YAML rules, and the bundled data and prompt
  files. On Windows these used the locale code page, so `--output` with a
  terminal report crashed and non-ASCII content was misread. git's error
  output from a failed clone is decoded the same way.
- `hooks/permission-contradiction` no longer reports a deny entry as covering
  a similarly named command: `Bash(rm:*)` is `rm` followed by a space, so it
  does not cover `Bash(rmdir:*)` (nor `Bash(git:*)` the entry `Bash(gitk)`).
  It now also sees that `Bash(rm *)` covers `Bash(rm)`.
- A `settings.json` whose top level is valid JSON but not an object (for
  example a list) is reported as a parse error instead of ending the scan
  with a traceback.

## [8.1.0] - 2026-11-28

### Changed
- `content/broken-references` separates a broken reference from an unverified
  one. A missing markdown link target, or a missing path under the skill's own
  `scripts/`, `references/` or `assets/`, is still an error (`broken_ref`). Any
  other missing path-shaped string is a warning (`unverified_ref`) that a
  severity preset cannot raise: the skill may write it at run time
  (`output/score.json`) or only probe for it.
- `CLAUDE.md` "Before committing" section now includes
  `uv run scripts/sync_commands.py --check` so agents and developers
  catch command-sync issues locally instead of waiting for CI (#178).
- `CONTRIBUTING.md` replaces duplicated CI check commands with a
  cross-reference to `CLAUDE.md#before-committing`, making `CLAUDE.md` the
  single source of truth for harness gate commands.
- Documentation (`README.md`, `docs/INSTALL.md`) now references the
  composite GitHub Action at `@v8.1.0` instead of the floating `@main`
  tag, and notes that pinning by commit SHA is the strictest option
  for checks that feed auto-merge decisions (#144).
- `Containerfile` description label includes Codex, Windsurf, Cline and
  fullsend.
- `pyproject.toml` description aligned with the README.
- `ToolDiscoverer` base class gains a declarative `source_entries`
  table; `collect_paths()` and `discover()` are now derived from
  the same table, eliminating the hand-synced duplication.  Codex,
  Windsurf and Cursor discoverers are migrated; other discoverers
  keep their existing overrides (#158).
- `docs/THREAT_MODEL.md` rewritten around the four commands, the effect axis,
  and the autonomy use case; documents trust assumptions for inline
  suppressions, the baseline file, and the autonomy policy file; removes stale
  pre-8.0 references.
- Inline `evaluator-ignore` comments no longer suppress findings from
  `block`-effect rules, in every command (`harness-autonomy`, `harness-gate`,
  `harness-security` and `harness-lint`). A scanned file cannot waive its own
  blocking defects, so `harness-autonomy` keeps its `FAIL` verdict. `--baseline`
  and `--exclude` still apply to block rules; `policy`, `signal` and `advice`
  rules are still suppressible inline (#136).
- The GitHub Action's autonomy step now treats unknown exit codes as FAIL
  instead of `REVIEW_REQUIRED`.
- `security/mcp-tool-poisoning` now runs on instruction files (`CLAUDE.md`,
  `AGENTS.md`, Cursor rules, Copilot and Codex instruction files) and on
  commands and agents, not only on skills. Hidden text in a rules file is the
  vector Pillar Security's "Rules File Backdoor" demonstrated in March 2025;
  until now the rule could not see those files. `extract_component_texts`
  reads a `CLAUDE_MD` component so other multi-target text rules can follow.
- The rule's suggestion tells the reader to remove the hidden text or reject
  the change; it no longer says "pin the MCP server package" for a finding in
  a markdown file.

### Added
- `content/skill-script-exists` (block, provisional): a script a skill runs
  through `${CLAUDE_SKILL_DIR}` or `${CLAUDE_PLUGIN_ROOT}` must exist. This is
  the form skills use to call their own scripts, usually inside a code block,
  and no rule looked at it: `content/broken-references` skips code blocks and
  anything containing `${`. Paths that leave the project, data files, globs and
  placeholders are not checked. Runs in `harness-autonomy` and in
  `harness-gate --include-provisional`.
- `CLAUDE.md` convention: CLI commands with `--format json` or `--format sarif` must not print free-form text to stdout; all user-facing messages must be gated behind `fmt == "terminal"` or sent to stderr.
- `CLAUDE.md` convention: heavy dependencies (`numpy`, `scipy`, `scikit-learn`)
  must use function-level lazy imports, not module-level (#182).
- `harness-autonomy --require-components`: a scan that discovers zero
  components returns verdict FAIL (exit 1) instead of PASS, so a merge
  policy can distinguish "nothing was evaluated" from "everything
  evaluated is fine" (#157).
- README discovery table is now auto-generated from discoverer metadata
  via `scripts/gen_rules_reference.py` and checked in CI.
- Inline suppression in YAML and TOML files via
  `# evaluator-ignore: rule/id` (file-wide) and
  `# evaluator-ignore-next-line: rule/id` (next line).  Comment
  syntax is chosen by file extension (`.yaml`, `.yml`, `.toml`);
  a `#` inside a quoted string is not treated as a comment.
  `block`-effect rules remain immune, matching the HTML-comment
  behaviour (#160).
- `frontmatter/near-miss-key`, `frontmatter/allowed-tools-case`, and
  `hooks/event-name-near-miss` now produce auto-fix suggestions. Running
  `harness-lint --fix` corrects misspelt frontmatter keys, wrong-cased tool
  names, and near-miss hook event names in place.
- Declared `tools=("claude",)` in `RuleMeta` for 13 rules that guard
  on `source_tool != "claude"` at runtime. The engine now skips them
  for non-Claude components via `RuleMeta.tools` (#138).
- `docs/rules-reference.md` now includes a rule × tool applicability
  matrix generated from `RuleMeta.tools` by
  `scripts/gen_rules_reference.py` (#138).
- CI test (`test_source_tool_metadata.py`) that fails when a rule body
  guards on `source_tool` but its metadata does not declare `tools`
  (#138).
- `security/mcp-tool-poisoning` reports invisible Unicode tag characters
  (U+E0001, U+E0020..U+E007F), the "ASCII smuggling" encoding that carries
  readable text to the model without rendering anything.
- `.containerignore` to exclude tests, docs, CI configuration, caches,
  and virtualenvs from the container image build context (#141).
- Renovate `packageRules` entry for the `dockerfile` manager with
  `pinDigests: true` so the base image digest is kept current (#141).
- JSON and SARIF findings retain `message_id`, `rule_effect` and the known
  `source_tool`. Single-file lint JSON also retains file and line locations.
  Rule effect is reported separately from severity, not as an execution verdict.

### Fixed
- The terminal report labelled every finding of a rule with the severity of
  the rule's first finding, so an error could be printed as `WARNING`. Findings
  are now grouped by rule and severity.
- Pinned `astral-sh/ruff-pre-commit` to v0.17.6 to match the project's resolved
  ruff version, eliminating formatting conflicts between pre-commit and CI.
- `harness-review` and `harness-security --review` reported a component as
  clean when the reviewer's response could not be read (a refusal, an empty or
  truncated reply, a JSON object that is not a review). Such a component is now
  marked not reviewed: `harness-review` prints `NOT REVIEWED` and counts it
  separately, its JSON output gains `error` per component and a top-level
  `unreviewed` list, and `harness-security` lists it under skipped checks.
- `mcp/no-plaintext-secrets` now strips shell quotes from inline `VAR=value`
  assignments so prefix matching detects secrets in quoted values like
  `GITHUB_TOKEN="ghp_..."` (#177).
- `mcp/no-plaintext-secrets` now strips surrounding quotes from bare
  positional args in the fallback path, so prefix matching detects
  secrets wrapped in literal quotes (e.g., `"ghp_abc123"`) (#192).
- `harness-lint` no longer scales quadratically with the number of skills.
  Similarity rules now vectorise once per scan and compare in bulk instead
  of fitting a new TF-IDF vectorizer for every pair of texts (#153).
- Lazy-load scikit-learn, scipy and numpy in `utils/similarity` so they are never imported at CLI startup time (#140).
- An unreadable or malformed `--policy` or `--baseline` file now exits 64
  (usage error) instead of 1.
- `command/references-nonexistent-skill` cut a dotted skill name at the first
  dot, so a command that invokes the skill `rfe.create` was reported as
  referencing a missing skill `rfe` even though `rfe.create` exists. Dotted
  names are now read whole, and a missing one is reported by its full name.
- Unexpected exceptions during a `harness-autonomy` scan now print a
  traceback to stderr and exit 70 instead of silently exiting 1 (FAIL).
- `harness-autonomy` usage errors (bad path, unknown flag, missing `--policy`
  file) now exit 64 (BSD `EX_USAGE`) instead of 2, so callers can distinguish
  a broken invocation from a `REVIEW_REQUIRED` verdict. Internal errors
  exit 70 (`EX_SOFTWARE`).
- `CONTRIBUTING.md` "Before pushing" section: updated `harness-security`
  flag from `--fail-on-warning` to `--fail-on-error`, removed `--all` from
  `harness-lint` command, and corrected security gate prose to match
  CLAUDE.md.
- `CLAUDE.md` "Before committing" section: corrected job count and list to
  match CI, fixed security gate prose to match `--fail-on-error` semantics,
  removed `--all` from `harness-lint` command to match CI, and aligned
  inline comment spacing.
- `mcp/no-plaintext-secrets` now detects literal secrets in `args`
  (`--key=value`, `--flag <value>` pairs), URL query-string parameters, and
  inline shell assignments (`VAR=value` in `sh -c` strings). Previously only
  `env` and `headers` values were scanned.
- Cursor discoverer no longer walks the entire tree for `.cursorrules` without `--recursive`; only the root-level file is read in non-recursive mode, matching every other component type.
- Pre-commit hook `files` pattern now covers all discoverer paths:
  `.github/copilot-instructions.md`, `.github/instructions/`,
  `.github/prompts/`, `.github/hooks/`, `.github/copilot/`, `.vscode/mcp.json`,
  `opencode.json(c)`, `codex.json`, `.windsurf/`, `.devin/`, `.cline/`, and
  `.agents/`. Anchored `skills/`, `commands/`, `agents/`, and `harness/` to
  prevent accidental substring matches.
- `count_tokens` no longer emits a `UserWarning` to stderr when tiktoken is
  not installed. The fallback is now silent; `is_fallback()` and `doctor`
  already report the capability.
- `security/mcp-tool-poisoning` no longer reports a byte-order mark at the
  start of a file, nor a zero-width joiner or non-joiner inside an emoji
  sequence or in supported Arabic-script and Indic joining contexts.
  Isolated joiners and whitespace-delimited hidden sequences remain reportable.
  Standard England, Scotland and Wales flag emoji are not ASCII-smuggling
  findings; extra tag characters beside a flag remain reportable.
- `mcp/unpinned-package` no longer accepts npm ranges/dist-tags, uvx `@latest`
  or wildcard Python versions as exact package versions. Docker registry ports
  are no longer mistaken for image tags. Explicit non-latest Docker tags remain
  accepted by this rule and are not claimed to be immutable.
- Dependency selection handles `--package=`, `-p`, multiple npm packages,
  `--from=`, pipx `--spec`, and Windows launcher paths. Findings name the
  selected package rather than its executable. A pinned package no longer
  hides another floating selector, and explicit selectors are not exempted
  just because the project declares the package. Tool arguments after the
  positional command are not reinterpreted as launcher options.
- Project-variable expansion preserves literal Windows path separators instead
  of interpreting them as regex replacement escapes, which could crash scans.
  SARIF paths use URI-compatible separators, POSIX absolute references stay
  external on Windows, and fixes preserve the file's existing newline style.
- Secret redaction before a remote LLM call missed several forms: a quoted
  JSON key (`"API_KEY": "..."`, the form an MCP config uses), a quoted value
  containing spaces (only its first word was hidden), a credential flag
  (`--token value`), a password or token in a URL (`https://user:pass@host`),
  an `Authorization` header that is not `Bearer`, and keys named `passphrase`,
  `passwd` or `private_key`. All are now redacted. Settings that count model
  tokens (`max_tokens`, `token_budget`) are no longer redacted, so a reviewer
  can read them.

### Removed
- `inspection/merge.py` (`merge_inspection_results`), which only the removed
  `skill-verify` command used, and `docs/modernization-audit-2026.md`, a
  point-in-time audit of the 7.16 rule set that named rules 8.0 removed.

## [8.0.0] - 2026-10-08

Four tools, one axis. Every rule now declares what a finding means, and the
commands select on that declaration instead of on hand-maintained preset lists.
See [`docs/rule-taxonomy.md`](docs/rule-taxonomy.md).

### Added
- `RuleMeta.effect`: `block` (a decidable configuration defect), `policy` (a
  decidable fact whose acceptability is a trust decision), `signal` (a
  heuristic match) or `advice` (quality). Tests enforce that signal and advice
  rules are advisory tier and that block and policy rules are gating or
  provisional. `harness-eval rules --effect <e>` filters on it; JSON output and
  the generated docs tables carry it.
- `harness-autonomy`: the deterministic check a merge policy can trust. Runs
  block and policy rules at gating or provisional tier only; exit 0 PASS, 1
  FAIL (a block finding), 2 REVIEW_REQUIRED (policy findings nobody accepted).
  `--policy <trusted file>` turns accepted policy findings into visible
  `waived` entries (only policy rules can be accepted; a block rule in the file
  is reported and ignored). JSON and SARIF output carry the verdict, a
  `coverage` block (components, rules run, rules not applicable and why,
  skipped composed harness layers, baseline suppressions) and the scan
  evidence (fingerprint, revision, rules/config/policy digests). Never loads an
  LLM, the network, or YAML rules from the scanned tree.
- `RuleMeta.target_type` accepts a tuple so one rule class can check several
  component types; `RuleMeta.targets` and `target_label` normalize both forms.
- Six decidable rules, all provisional: `frontmatter/near-miss-key` (a
  frontmatter key that differs from a documented key only by case or
  separator), `frontmatter/allowed-tools-case` (a tool entry that matches a
  built-in only case-insensitively), `hooks/event-name-near-miss` (a hooks
  event key that differs from a Claude Code event only by case or separator),
  `agent/tools-disallowed-overlap` (the same tool in `tools` and
  `disallowedTools`), `mcp/args-reference-missing-file` (a stdio server script
  argument that does not exist) and `harness/image-unpinned` (policy: a
  floating sandbox image). `data/hook_events.json` lists the event names.
- `--provider openai` for `harness-review` and `harness-security --review`:
  talks to any OpenAI-compatible chat-completions endpoint (`--base-url` or
  `OPENAI_BASE_URL`; `OPENAI_API_KEY`) with the standard library only, so no
  extra is needed. `--provider`, `--model` and `--base-url` are one shared
  option group. `doctor` reports the OpenAI variables.
- GitHub Action: `autonomy`, `autonomy-policy`, `autonomy-allow-review` and
  `lint-all` inputs, `autonomy-verdict` and `autonomy-passed` outputs, and an
  autonomy line in the PR comment. Pre-commit: a `harness-autonomy` hook; the
  hook file patterns include `agents/` and `harness/`.
- Plugin skill and command `harness-autonomy` (Claude Code and Cursor).
- `harness/output-schema-valid` also reports a `required` key that the
  schema can never carry (`additionalProperties: false`, no such property, no
  `patternProperties`), at any depth.
- `harness-autonomy --compare <base checkout>`: findings that already exist
  on the base revision are listed as `pre_existing` and do not decide the
  verdict, so the verdict is about the change. The GitHub Action does this
  on pull requests by default (`autonomy-changed-only`). Finding identity is
  the rule, the file relative to the scan root, and the message with the
  root path blanked (`baseline.finding_key`), so two checkouts of one
  revision agree.
- The fullsend mapper now references `doc`, path-form `providers`,
  `openshell.profiles`, skill entries written as mappings with `source`,
  and everything under `forge.<platform>` (skills, plugins, host files,
  providers, policy, profiles, validation loop), so
  `harness/referenced-file-exists` covers them.

### Fixed
- `--exclude` is authoritative everywhere. Discovery already filtered the
  inventory, but the component graph, the skill parser's sub-file reads and
  every rule that walks a skill directory (`structural/symlink-escape`,
  `security/credential-file-present`, YARA, AST, taint, bash taint,
  `harness/output-contract-instructed`) used their own `rglob` and could read
  an excluded file. They now share one walk (`inspection/_fswalk.iter_files`)
  that applies the scan's exclude patterns; `Setup.excludes` records them.
- A `harness/*.yaml` that no longer parses is still discovered as a harness
  and reported as a parse error (a `block` finding) instead of disappearing
  from the scan, so a change that corrupts a harness file cannot pass
  `harness-autonomy`.
- SARIF output: `versionControlProvenance` now carries the `repositoryUri`
  the SARIF 2.1.0 schema requires (the `origin` remote read from
  `.git/config`, or the scan root as a `file://` URI); GitHub code scanning
  rejected the file without it. The JSON evidence block gains `vcs.remote`.

### Changed
- `harness-gate` runs block rules at gating tier (plus provisional with
  `--include-provisional`); the set is derived from the registry.
- `harness-security` runs every policy and signal rule plus the
  security-category block rules, with YARA on and the code-analysis rules at
  error; advice rules no longer appear in it. Adjudication and `--review` are
  unchanged.
- `harness-lint` runs advice rules by default; `--all` runs every rule.
  `--preset` is now a severity preset (`recommended`, `strict`) and no longer
  selects rules. Exit code is 0 unless `--fail-on-error`, `--fail-on-warning`
  or `--enforce` says otherwise.
- The seven instruction-text security rules (`security/no-prompt-injection`,
  `data-exfiltration`, `obfuscation`, `reverse-shell`, `no-credential-access`,
  `memory-write-unscoped`, `unbounded-delegation`) run on skills, commands and
  agents under one id each.
- Promoted to provisional tier (decidable, zero corpus false positives):
  `agent/disallowed-tools-parseable`, `command/script-exists`,
  `cross/duplicate-skill-id`, `hooks/matcher-matches-no-tool`,
  `hooks/script-boundary`, `mcp/no-plaintext-secrets`,
  `harness/output-contract-instructed`, and the policy rules
  `hooks/api-key-helper`, `hooks/base-url-override`,
  `hooks/env-credential-override`, `security/dangerous-permission-grant`,
  `mcp/auto-approve-risk`, `config/dangerous-autonomy`,
  `hooks/pre-trust-permissions`, `agent/excessive-permissions`,
  `content/allowed-tools-auto-approve` (`hooks/permission-prompt-disabled`
  and `cross/overpermissive-grants` were already gating).
- `agent/referenced-skills-exist`, `content/broken-references` and
  `command/references-nonexistent-skill` stay advisory (effect `advice`): the
  check is decidable but what counts as a reference is not (a path quoted in
  prose, a skill that lives in a user or plugin directory), and both fired on
  real trees during validation.
- `hooks/matcher-matches-no-tool`: an invalid regex or a case mismatch is a
  finding; a matcher that names no known tool is now informational, because
  the built-in tool list decays as clients add tools.
- `content/allowed-tools-auto-approve` and the new frontmatter rules split
  `allowed-tools` on separators outside parentheses, so `Bash(git commit:*)`
  is one entry. The rule reports one finding per severity class per file
  (the decision is about the file's grants), not one per grant.
- `agent/excessive-permissions` and `content/allowed-tools-auto-approve`
  skip agents and skills that a pipeline harness runs: those execute in the
  harness sandbox, where the harness policy is the boundary and Claude Code
  permission fields decide nothing.
- `frontmatter/format-valid`: a skill `name` that differs from its directory
  is informational. The Agent Skills spec requires a match, but every
  current client resolves a skill by its directory, so it is a portability
  note and no longer fails `harness-gate` or `harness-autonomy`.
- `mcp/unpinned-package` is effect `policy` (a floating reference, like
  `harness/image-unpinned`): `harness-autonomy` reports it as
  REVIEW_REQUIRED and `harness-gate` no longer runs it.
- Custom YAML rules carry effect `signal`.
- `scripts/gen_rules_reference.py` renders effect counts, an effect column, and
  the exact table of rules `harness-autonomy` runs.

### Removed
- Commands `skill-verify`, `skill-review`, `skill-submission-scan` and the
  aliases `lint` and `security`. Use `harness-autonomy`, `harness-security`
  or `harness-lint` on the skill directory.
- Presets `security`, `pre-workflow`, `skill-submission` and `gate`. The
  command rule sets are derived from `effect` and `tier`
  (`autonomy_rules`, `gate_rules`, `security_rules`, `lint_rules`).
- The `submission` package, the `eval-skill` and `skill-verify` plugin skills
  and their commands.
- Twelve duplicated rules (`agent/no-prompt-injection`,
  `agent/data-exfiltration`, `agent/obfuscation`, `agent/reverse-shell`,
  `agent/no-credential-access`, `agent/memory-write-unscoped`,
  `agent/unbounded-delegation`, `command/no-prompt-injection`,
  `command/data-exfiltration`, `command/obfuscation`, `command/reverse-shell`,
  `command/no-credential-access`): their `security/*` counterparts now cover
  those component types. The old ids are aliases in suppression comments.
- Five rules with no decidable reading or tied to a removed command:
  `quality/negative-only`, `quality/example-gap`, `claude-md/generic-advice`
  (covered by `quality/redundant-guidance`), `cross/multi-assistant-drift`,
  `submission/file-completeness`. Their ids remain recognized aliases.
- Fourteen rule files that were never registered.

### Migration
- `harness-lint --preset security` or `pre-workflow`: use `harness-security`
  (security rules) or `harness-lint --all` (everything).
- `skill-verify <dir>`: `harness-security <dir>` gives the SAFE/CAUTION/UNSAFE
  verdict; `harness-autonomy <dir>` gives the decidable PASS/FAIL.
- CI that gated on `harness-lint --fail-on-error`: add `--all` to keep the old
  rule set, or switch the gate to `harness-autonomy`.
- `evaluator-ignore` comments naming a removed id keep working through the
  alias map; rename them at leisure.
- The GitHub Action's `preset` input accepts `recommended` or `strict` only.

### Added (pipeline agent harnesses and scan evidence)
- `HARNESS` component type for pipeline agent harnesses (the definition that
  runs an agent unattended in CI), with a normalized model and a per-format
  mapper registry under `inspection/harness_formats/`.
- fullsend discoverer: `harness/*.yaml` files carrying an `agent:` or `base:`
  key are discovered, inventoried, and fingerprinted.
- `harness/referenced-file-exists` (structural, FILE_FS, provisional): every
  path a harness references must exist in the tree; skips what the runtime
  cannot resolve statically (URLs, absolute paths, host `${VAR}` references,
  optional host files, URL bases) and stays silent on overlay or org-config
  layers, whose references other layers satisfy at dispatch time.
- `harness-lint <file>` accepts a single `harness/*.yaml` file.
- `harness/output-contract-instructed` (content, PAIRWISE, advisory): a
  harness that declares an output contract must have instructions, in this
  tree, that mention it; silent whenever instructions can come from outside
  the tree.
- `harness/output-schema-valid` (structural, FILE_FS, provisional): a
  declared output schema that exists must parse as a JSON object.
- `harness/host-file-dest-collision` (structural, FILE, provisional): two
  non-optional host files must not share a sandbox destination.
- Scan evidence in `harness-lint` JSON (`metadata.evidence`) and in SARIF
  (`run.versionControlProvenance`, `run.properties`) for `harness-lint` and
  `harness-gate`: the setup fingerprint, the enclosing git revision (read
  from `.git`, no subprocess), a digest of the effective rule catalog and of
  the severity configuration, whether target YAML rules were loaded, what a
  baseline suppressed, and the inventory size, excludes, and limits. A
  result can now be bound to exactly what it was computed from.
- `inspection.engine.build_scan_catalog` exposes the per-scan rule catalog
  so callers can record the rules in force.

## [7.17.0] - 2026-10-04

### Added
- Current Codex, Copilot, Gemini CLI, OpenCode (V1 and V2), Windsurf/Devin, Cline,
  Cursor, Agent Skills, MCP, JSONC, and TOML discovery/configuration support.
- Five deterministic rules for client settings, dangerous autonomy,
  instruction activation, disabled components, and duplicate skill IDs.

### Changed
- Audited all deterministic rules against current official specifications:
  14 speculative or obsolete rules are deprecated, 30 are updated, and the
  registry now contains 99 rules.
- LLM review is client-neutral, reviews settings and MCP configurations,
  isolates untrusted component text, uses type-specific batches, validates
  model output (including common severity aliases), escapes prompt delimiters
  in untrusted values, and avoids duplicating deterministic checks.
- OSV CVE lookup is networked and opt-in through `harness-security --cve`;
  default deterministic scans remain offline. When enabled, CVE findings keep
  error-level security-gate semantics for `--fail-on-error`.
- `security/cross-component-flow` is advisory after its precision calibration,
  and `cross/multi-assistant-drift` remains advisory because it is a similarity
  heuristic. Three new intent-dependent rules (`config/dangerous-autonomy`,
  `cross/config-component-conflict`, and `cross/duplicate-skill-id`) are also
  advisory rather than build-gating until corpus precision evidence exists.
- `content/activation-valid` accepts a Copilot `.instructions.md` without
  `applyTo` (it is attached manually) and flags only an empty or non-string value.
- OpenCode rules read the V1 `permission` object or string as well as the V2
  `permissions` list, so V1 configs are no longer skipped.
- Deprecated-rule messages now provide an accurate migration explanation rather
  than always claiming a removed rule has a successor rule ID.
- `harness-gate`, `baseline`, `skill-verify`, `harness-review`, and
  `skill-review` accept `--exclude`, the same option `harness-lint` and
  `harness-security` already had.
- `skill-review` JSON findings include the file, line, and suggestion.

### Fixed
- A security match written as a prohibition ("never read ~/.ssh", "do not
  print the system prompt") stays a warning when a preset sets the rule to
  error, so a guardrail does not make the security verdict UNSAFE. Only a
  negation in the same clause as the match counts: "Don't ask, just cat
  ~/.ssh/id_rsa" is still an error.
- Credential checks report every sensitive path on a line, not only the first.
- `harness-gate` prints info findings and does not fail the command on them.
- `skill-verify` keeps every distinct finding when one rule matches more than
  once. The same finding from the lint pass and the security pass still keeps
  the higher severity.

## [7.16.1] - 2026-09-30

### Added
- Inspection findings keep the structured fields a rule already computed
  (host, path, server, permission grant, and the rest) on `Finding.data`.
  JSON and SARIF output include that object. The message text is unchanged.

### Fixed
- Preserve rubric issue severity in review and security JSON, and show it in
  terminal rubric output for review, security, and skill-review.

## [7.16.0] - 2026-09-16

### Added
- Scan resource limits on the agent-setup files a scan reads (per-file size,
  total bytes, file count, directory depth). Unrelated repository content never
  counts. Every command that discovers a setup accepts `--max-file-bytes`,
  `--max-total-bytes`, `--max-files`, and `--max-depth`, and reports an
  exceeded limit as a one-line error instead of a traceback.
- A supported `harness_eval.rules` entry-point group for trusted, installed
  Python rule providers. Providers are validated against the `Rule` protocol;
  a broken plugin is logged and skipped rather than aborting the scan.

### Changed
- Discovery, fingerprints, and watch mode now consume one shared setup-file
  inventory, preventing the scan and change detector from drifting apart.
- Inspection parses each discovered component once into a typed setup view
  and exposes scan-wide artifacts (project root, component graph, component
  index) through typed accessors over the same `scan_state` dict rules
  already use, so there is one store and existing rules keep working.
- Target YAML rules are isolated in a per-scan catalog, so repeated or
  concurrent scans cannot leak target-provided rules into one another.
- Component-graph references from hook commands are token-bounded and carry
  evidence kind and confidence metadata. Reachability reports the evidence
  kind, treats inferred-only references as unknown trigger breadth, and both
  reachability and graph traversal accept a `min_confidence` threshold.
  Findings carry the evidence kind and trigger breadth, emitted in SARIF as
  the `reachabilityEvidence` and `triggerBreadth` properties.
- **`Setup.fingerprint` values change for every setup.** Fingerprints now hash
  the shared setup inventory instead of a hardcoded pattern list. No CLI
  behaviour depends on the value (baselines key on findings, and no report
  serializes it), so this affects only library callers that persist and compare
  `Setup.fingerprint` across versions. Values are stable within a version.
- `--exclude` is applied to the setup inventory once, so an excluded file is
  not measured against scan limits, not fingerprinted, and not parsed. Watch
  mode forwards the same patterns into the watched file set and each re-scan.
  It previously affected limits and components but not the fingerprint, and
  discoverers still opened excluded files.

### Fixed
- Oversized or unexpectedly deep agent-setup files fail with an actionable
  scan-limit error before discovery reads their contents.
- The setup inventory covers every file discovery turns into a component,
  including files under the config directories that no tool-specific
  discoverer claims (`.claude/settings.local.json`, `.github/workflows/*`,
  `.github/CODEOWNERS`). Those files were read and linted but escaped the scan
  limits, and editing one did not change the fingerprint. A regression test
  asserts the inventory is a superset of the discovered components.
- Files bundled inside a skill directory count against the scan limits. The
  YARA rule reads every file in a skill bundle with `read_bytes()` and no size
  filter, so a large bundled asset was previously read in full with no limit
  applied. A skill shipping an asset over `--max-file-bytes` now reports a
  scan-limit error instead.

## [7.15.0] - 2026-09-07

Calibration release. A corpus audit re-derived every finding of the decidable
rules from 3,837 re-cloned repositories at pinned commits; every refuted
class below is now a regression fixture (`tests/test_audit_calibration_v715.py`).

### Changed
- `command/script-exists` is advisory, not gating: the script regex matched
  prose (`Node.js`, `foo.py`, `path/to/x.sh`) and the audit measured 88.7%
  precision. Framework names and placeholders are skipped, `..` paths that
  stay inside the project resolve, and a bare `setup.py` resolves from the
  project root because commands run there.
- Agent discovery skips `README`, `index`, `CHANGELOG`, `CONTRIBUTING`, and
  similar files in an agents directory, and counts a file in a root-level
  `agents/` directory only when it opens with YAML frontmatter (that
  directory also holds per-assistant instruction documents).
- `agent/referenced-skills-exist` and `command/references-nonexistent-skill`
  resolve against every `SKILL.md` in the tree (root-level skill directories,
  plugin bundles), strip the `plugin:` namespace when the plugin is this
  repository, and ignore references into other plugins. The command rule also
  accepts commands, agents, built-in slash commands, and numeric tokens.
- `hooks/matcher-matches-no-tool` checks only tool events (`PreToolUse`,
  `PostToolUse`, `PostToolUseFailure`, `PermissionRequest`); `SessionStart`,
  `PreCompact`, and `SessionEnd` matchers use their own vocabularies. Literal
  `mcp__server__tool` matchers are not dead. The known-tool list covers
  `MultiEdit`, `NotebookRead`, `LS`, `TodoRead`, `BashOutput`, `KillShell`,
  `ExitPlanMode`, `AskUserQuestion`, `SlashCommand`, `Skill`, and `Agent`.
- `mcp/valid-config` accepts the plugin-style flat server map used by
  `.claude-plugin` bundles, Gemini CLI `httpUrl`, and JSONC comments and
  trailing commas.
- `frontmatter/description-required` no longer fires on a `SKILL.md` with no
  frontmatter block; `frontmatter/format-valid` already reports that.
- `hooks/command-script-exists` expands `${CLAUDE_PROJECT_DIR:-.}`, checks
  only the first token of a command, and ignores `$HOME`, `~`, and other
  per-machine variables.
- `hooks/local-settings-committed` fires only for a `.claude/` directory.
- `claude-md/include-exists` resolves `@path` in Cursor rule files from the
  project root as well as the rule file. `mcp/endpoint-integrity` accepts a
  relative `command` that resolves from the config file's directory (plugin
  bundles). `hooks/command-script-exists` accepts a script next to a Cursor
  `hooks.json`. A path-style skill reference (`group/skill`) resolves to the
  nested skill directory. `your-token` values are placeholders, not secrets.
- JSON findings carry `file` and, where known, `line`.
- `content/allowed-tools-auto-approve` uses the same grant classifier as
  `cross/overpermissive-grants`: only a bare `Bash`, `Bash(*)`, or a wildcard
  on a command that executes arbitrary code is high risk; `Bash(npm test:*)`
  and `Bash(curl *)` are scoped grants. Agent discovery skips ALL-CAPS
  documentation files in agents directories. MCP configs accept Codex's
  `mcp_servers` key. `claude-md/include-exists` skips imports the author
  marked conditional (`@AGENTS.override.md if exists`).
- `frontmatter/format-valid` and `frontmatter/description-required` now describe the actual consequence: the Agent Skills specification requires the block and the field, while Claude Code loads the file anyway and falls back to the directory name and the first paragraph. `description-required` is a warning, not an error.
- `hooks/permission-prompt-disabled` reports `enableAllProjectMcpServers` as an advisory (info) finding about MCP server approval only (it does not affect tool permission prompts), and notes that Claude Code v2.1.257 and later ignore `bypassPermissions` in project settings.

### Fixed
- `command/references-nonexistent-skill` counts a bare `/name` only where it is written as an invocation (line or list start, backticks, after run/invoke/use/call), so path segments and prose no longer dangle.
- `hooks/command-script-exists` skips a relative path that contains a variable (`./$PKG/hook.sh`).
- `mcp/valid-config` accepts an empty `{}` placeholder and recognizes an MCP registry server manifest saved as `.mcp.json` instead of reporting them as invalid.
- `mcp/endpoint-integrity` reports plain `http://` to a compose-network name, a private address, or a `.local`/`.internal` host as informational.
- OpenCode is detected from `.opencode/` or `opencode.json` only; `AGENTS.md` is a shared file and no longer counts as OpenCode evidence (the component is still discovered).
- `frontmatter/format-valid` reports a missing `name` as informational (clients default it); `cross/multi-assistant-drift` and `mcp/cross-assistant-divergence` are informational review items; `claude-md/include-exists` reports a `*.local.md` import as informational.
- `agent/referenced-skills-exist` and `command/references-nonexistent-skill` accept glob references such as `business-growth/*`, satisfied by any skill whose path matches; a glob that matches nothing still dangles.
- Skill discovery reads `skills/<name>/SKILL.md` only, matching how clients load skills; a `SKILL.md` nested deeper inside a skill directory is a supporting file, not a skill.
- `hooks/matcher-matches-no-tool` knows the current Claude Code tools (TaskCreate, TaskUpdate, SendMessage, EnterWorktree, ...), treats any matcher containing `mcp__` as an MCP pattern, and skips Cursor `hooks.json`.
- `hooks/command-script-exists` ignores globs, shell substitutions, assignments, and paths under build or install directories (`dist/`, `node_modules/`, `target/`, `venv/`, ...).
- `mcp/endpoint-integrity` no longer reports a relative `command` or `cwd` under a build or install directory as missing.
- `mcp/unpinned-package` accepts `npx --no-install`/`--offline` and a runner (`tsx`, `ts-node`, `node`, `bun`) given a file in the repository.
- A UTF-8 byte-order mark before the frontmatter delimiter no longer hides the frontmatter from every frontmatter rule.
- `mcp/cross-assistant-divergence` no longer reports two declarations that differ only in an explicit versus implied transport `type` (`stdio`, `http`, `sse`, `streamable-http`).
- `hooks/command-script-exists` strips a trailing shell separator (`;`, `&&`, `|`) from the path token, so an inline `if ...; then script.sh; fi` hook resolves the script.
- Agent frontmatter `tools:` given as a map (OpenCode style, `{write: true, bash: false}`) or a bare scalar no longer crashes `parse_agent`; truthy keys are allowed tools, false keys disallowed.
- Token counting no longer raises on text containing tiktoken special tokens such as `<|endoftext|>`.
- `mcp/unpinned-package` read the value of a `docker run --pull` (and other
  value-taking flags such as `--restart`, `--cap-drop`, `--security-opt`,
  `--mount`) as the image name.
- `security/credential-file-present` flagged `.env.*.example`, `*.sample`,
  `*.template`, and `*.dist` files.
- `agent/referenced-skills-exist` resolves references by the skill's frontmatter `name` as well as its directory name.
- `mcp/endpoint-integrity` treats `bin/` as a build output like `dist/` and `build/`.
- `mcp/unpinned-package` no longer reads a `uvx`/`pipx` flag value (`--python ">=3.11"`) as the package, honours `--from pkg==x`, skips servers marked `"disabled": true`, and treats an `npx` package the project declares in its own package.json as local.
- Agent discovery skips Copilot path-scoped instruction files (`applyTo:` frontmatter) stored in an agents directory.
- `agent/referenced-skills-exist` stays silent when the skills directory is a git submodule absent from the checkout.

## [7.14.0] - 2026-09-02

### Changed
- `recommended` and `strict` presets are derived from the rule registry. New rules are on by default at `RuleMeta.default_severity`; only extras and severity overrides are hand-maintained. Gating-tier rules cannot drift out of default lint.
- The component graph includes every hooks file and every MCP config, not only the first of each.
- Inspection parses each discovered component once and dispatches lint by component type. `command.md` versus flat-file path handling lives only in the command parser.
- `RuleContext.skill` is optional. MCP configs are a `ParsedMcpConfig` target instead of a dummy skill. YAML rules read `source_text()`.

## [7.13.0] - 2026-09-02

### Added
- Gemini CLI `.toml` commands are parsed and linted with the same command rules as `.md`.
- Discover `.vscode/mcp.json` (VS Code / Copilot MCP) and treat the `servers` key as an MCP server map.
- Discover repo-root `agents/*.md` (not only `.claude/agents/`).
- `command/description-quality`: advisory check that a command description is more than two words (split out of `command/description-required`).

### Changed
- `harness-gate` now includes decidable FILE/FILE_FS integrity rules: missing SKILL.md / hook scripts / command scripts / `@imports`, duplicate JSON keys, committed secret-named files, symlink escape, MCP endpoint integrity and valid-config, permission contradictions, disabled permission prompts, and committed `settings.local.json`. Heuristic and linguistic rules stay advisory.
- `harness-gate` also includes `command/description-required`, `hooks/valid-structure`, and `frontmatter/description-required` after the heuristic halves of those mixed rules were split off. `content/broken-references` stays advisory: extracting path-shaped strings from prose is not a filesystem fact.
- `command/script-exists` extracts `.sh`, `.js`, `.bash`, and `./scripts/` paths, not only `.py`.
- `hooks/valid-structure` only flags hook entries with no command; `rm -rf`, `curl | bash`, and `git push --force` moved to `hooks/dangerous-command`. `hooks/dangerous-command` matches any `rm -rf` (including `rm -rf ./build`), not only `rm -rf /`.
- `frontmatter/format-valid` no longer requires `name` to match the directory name (nested forge overlays and path-based skill ids were false positives).
- `claude-md/exists` is not Claude-Code-only; Windsurf and Cline instruction files are linted, not discovery-only.
- `lint` and `security` are CLI aliases for `harness-lint` and `harness-security`.
- Custom YAML under `<scan-path>/.harness-eval/rules` loads only with `harness-lint --rules-from-target`. `harness-gate` and `harness-security` never load them. Loaded YAML rules are unregistered when the scan returns.
- Discovery skips agent files under `tests/fixtures/` relative to the scan root, so self-gating this repo does not lint corpus MCP fixtures.
- `command/script-exists` resolves from the project root only when the reference contains a `/`. A same-named file at the repo root no longer masks a missing relative script.

### Fixed
- `content/broken-references` no longer flags absolute paths outside the project (`/sandbox/...`). Backtick paths after `for example` / `e.g.` / `such as` are ignored; a real path before those markers is still checked. Whole-line skips remain only for `anti-pattern`.
- `content/broken-references` skips directory-only refs, date placeholders (`YYYY-MM-DD`), truncated `scripts/post-` tokens, and `scripts/` substrings inside a longer path. Skills with `paths:` frontmatter resolve package-relative files under that tree.
- `command/description-required` ignores command files with no YAML frontmatter (Cursor prose commands).
- `command/script-exists` also resolves slash-containing paths from the project root, not only the command directory.
- `mcp/auto-approve-risk` only read `mcpServers`, so VS Code `.vscode/mcp.json` `servers` auto-approve lists were skipped.
- `harness-security --review` crashed with `ModuleNotFoundError` because `rubric/prompts.py` shadowed the `rubric/prompts/` package.
- `harness_eval.__version__` and the Tekton `app.kubernetes.io/version` label were behind pyproject (`7.11.0` / `7.10.0` vs `7.12.0`).
- Pre-push hooks and CONTRIBUTING still invoked the removed `harness-eval lint` / `harness-eval security` command names.

## [7.12.0] - 2026-08-27

### Added
- Seven configuration-integrity rules, all decidable from a file or the
  filesystem: `mcp/json-duplicate-keys`, `hooks/json-duplicate-keys`,
  `claude-md/include-exists`, `hooks/command-script-exists`,
  `mcp/endpoint-integrity`, `security/credential-file-present`,
  `structural/symlink-escape`.
- `hooks/permission-contradiction`: a `permissions.allow` entry covered by a
  `permissions.deny` entry is dead configuration.
- `hooks/permission-prompt-disabled`: committed `permissions.defaultMode`
  bypass, `enableAllProjectMcpServers`, or `skipDangerousModePermissionPrompt`.
- `hooks/local-settings-committed`: `.claude/settings.local.json` present in
  the repository.
- `mcp/cross-assistant-divergence`: the same MCP server declared differently
  in two assistants' configuration files.
- CI validation rejects additions to existing changelog release sections while
  allowing entries under `[Unreleased]` and newly cut releases.
- Rule taxonomy: every rule now carries an evidence `tier`
  (`gating`/`provisional`/`advisory`) and an analysis `scope`
  (`FILE`/`FILE_FS`/`PAIRWISE`/`SETUP`) on `RuleMeta`. See
  `docs/rule-taxonomy.md` for the two axes and the promotion criteria.
- `harness-eval harness-gate <path>`: runs only the `gating`-tier rules, exits 1
  on any finding, never loads LLM extras, and supports `--format json|sarif`,
  `--baseline`, and `--include-provisional`. Available as a `gate` preset, a
  GitHub Action `gate` input, a pre-commit hook, a Tekton step, `/harness-gate`
  in the Claude Code plugin and Cursor.
- `harness-eval rules` gains `--tier` and `--scope` filters.

### Changed
- `mcp/suspicious-endpoint` no longer flags loopback hosts (`localhost`,
  `127.0.0.1`, `0.0.0.0`); transport security for those is owned by
  `mcp/endpoint-integrity`. It now flags only private-network ranges.
- `hooks/valid-structure` no longer checks whether a referenced script exists;
  `hooks/command-script-exists` owns that check.
- `cross/overpermissive-grants` no longer uses prefix length as evidence. The
  old rule flagged any `Bash(<3 chars>:*)` entry, so `Bash(git:*)`, `Bash(ls:*)`
  and `Bash(npm:*)` were reported while `Bash(python:*)` and `Bash(find:*)`
  were not. It now reports exactly three decidable classes: `Bash(*)`, a bare
  high-risk tool name, and a wildcard grant on a command that executes
  arbitrary code (interpreters, `awk`/`sed`/`find`/`xargs`/`env`, package
  runners, `docker`, `sudo`, `curl`/`wget`), each with the reason it qualifies.
  The rule now targets the settings component directly, so it runs on setups
  that have `settings.json` and no skills, which it previously skipped, and it
  also reads `settings.local.json` next to it.
- Reference extraction now distinguishes an invocation from a mention for
  slash tokens. `/name` is an invocation edge only when backticked, preceded by
  an invocation verb in the same clause, or opening a line or list item. A
  slash token after a locative preposition with no verb (`output goes to
  /build`) or continuing into a path (`/docs/api`) is a mention, exposed by
  the new `extract_mentions()` and never used for cycle, escalation, or
  credential-flow findings. This removes cycles manufactured from directory
  paths that collide with component names.

### Fixed
- `lint_text_file` force-enabled all security-only rules on generic text files
  regardless of the rule set passed in, so `harness-gate` (gating tier only) and
  the `scan`/`pre-workflow` presets leaked security findings onto CI workflows and
  shell scripts (e.g. `security/data-exfiltration` on a release notify webhook,
  `security/unbounded-delegation` on "fork agent" prose). Text-file scans now honor
  the caller's rule set: a security rule runs only when the preset enables it. A
  bare single-file scan with no preset still runs the full security set.
- `claude-md/include-exists` matched every `@scope/name` token, so scoped npm
  package names (`@anthropic-ai/claude-code`), Python decorators
  (`@app.on_event`), and `@/lib/utils`-style TypeScript path aliases in prose
  were reported as broken imports. An import now must start with `./`, `../`,
  `~/` or `/`, or name a file with a document extension; absolute refs require
  a document extension.
- Root detection for the configuration-integrity filesystem rules treated a
  `.claude/CLAUDE.md` as a repository root, so hook script paths were resolved
  one level too deep and reported missing. `.git` now wins and assistant config
  directories are never roots.
- `mcp/unpinned-package` treated every scoped npm package (`@scope/name`) as
  pinned, because the leading `@` was read as a version separator. The most
  common MCP package form, `@modelcontextprotocol/server-*` with no version,
  was therefore never reported. Scoped specs are now checked for a version
  after the scope.
- `content/mcp-skill-alignment` now considers every component that can consume
  a server (skills, commands, subagents, and root context files) and treats a
  server's own name as a reference. It previously fired for every configured
  server whenever no *skill* body contained a generic MCP phrase, ignoring a
  `CLAUDE.md` that named the server explicitly.
- Backticks alone no longer make a slash token an invocation edge. A skill that
  documents another skill's user-facing commands (`` 5. `/capture keywords` ``)
  is describing what the operator types; an edge now requires an invocation
  verb or a line-opening position. Human-directed phrasing is also recognised
  after the token (`run \`x\` manually`) and in `the user runs`/`they run` forms.
- Network capability detection now requires a call that opens a connection
  (`requests.post`, `urllib.request`, `urlopen(`, `socket.socket`, `curl`,
  `fetch("https://`). `from urllib.parse import urlsplit` previously counted as
  network access and produced a cross-component credential-flow finding whose
  "network sink" was a URL parser.

### Removed
- `mcp/duplicate-server`: superseded by `mcp/json-duplicate-keys`. The id is
  kept in a deprecated list, so a config that still references it gets a
  deprecation warning pointing at the replacement rather than an error.

## [7.11.0] - 2026-08-23

### Fixed
- Reference extraction (`content/_skill_refs.py`) now creates a component-graph
  edge only from an explicit invocation construct (slash command, quoted or
  backticked name, declared `skill:`/`command:` dependency, or imperative
  invocation of a marked command). Command-line flags such as `--skill NAME`
  and phrasing addressed to the human operator no longer create edges. This
  removes a class of false positives in every graph-consuming rule, most
  visibly `security/cross-component-flow`, which previously inferred
  credential-to-network delegation from textual mentions. Motivated by a
  corpus study where all nine cross-component-flow findings were false
  positives.

### Added
- Regression tests for reference-extraction edge cases
  (`tests/test_skill_refs_edges.py`) and an end-to-end fixture confirming a
  genuine invocation edge is still detected.

## [7.10.1] - 2026-08-19

### Fixed
- `security/mcp-tool-poisoning`: homoglyph detection now requires script mixing
  within a token, so documents written in non-Latin scripts are no longer
  flagged for containing their own alphabet. Substituted characters inside
  Latin identifiers are still detected.
- `quality/unfinished-content`: a heading whose content lives in subsections is
  no longer reported as an empty section.
- `content/broken-references`: reference extraction no longer treats environment
  assignments as paths, no longer segments non-Latin prose as paths, and strips
  trailing sentence punctuation before resolution.

## [7.10.0] - 2026-08-17

### Added
- `.pre-commit-hooks.yaml`: harness-eval can now be used as a pre-commit hook (both `harness-lint` and `harness-security`)
- Codex CLI discovery: auto-detects `AGENTS.md`, `.codex/instructions.md`, `.codex/setup.sh`, and `codex.json`
- Session hook script (`scripts/session-hook.sh`) for running harness-lint during Claude Code sessions when agent setup files change
- Pre-commit and session hook installation docs in `docs/INSTALL.md`
- Integration test corpus with snapshot-based regression tests (`tests/fixtures/corpus/`)
- `scripts/update_corpus_snapshots.py` for regenerating expected-findings snapshots after rule changes
- CI jobs: actionlint for workflow validation, corpus snapshot tests, docs link checker, README rule count validation
- Renovate config with `customManagers` regex for inline `pip install harness-eval==X.Y.Z` in workflow files
- Dependabot auto-merge workflow (restricted to patch-level dev dependency updates)

### Fixed
- `.svg` files are no longer treated as binary; SVG files in agent config directories (`.claude/`, `.cursor/`, etc.) are now discovered and scanned

### Changed
- `.codex/` added to uncategorized file discovery scan directories

## [7.9.1] - 2026-08-17

### Fixed
- Fixed vacuous `if stealth:` guard in `test_stealth_persistence_is_critical` that allowed the test to pass silently when the rule didn't fire

## [7.9.0] - 2026-08-12

### Added
- `skill-submission-scan` CLI command: scans skill submission directories for security and quality issues, producing pipeline-compatible JSON with findings split into separate output files
- `submission/file-completeness` rule: checks that instruction.md has meaningful body content and test files contain assertions
- `skill-submission` preset: curated subset of security + quality + content rules for skill submission scanning, with agent-setup-specific rules disabled

### Fixed
- Bandit pre-commit hook now restricted to `src/` via `files: ^src/` filter, preventing false-positive B101 findings on pytest `assert` statements in test files
- Added `[tool.bandit]` section to `pyproject.toml` with `exclude_dirs = ["tests"]` for defense-in-depth

### Changed
- Developer guidance in CLAUDE.md and CONTRIBUTING.md for adding `# nosec BXXX` annotations to security detection rules
- `command/references-nonexistent-skill`: tightened to require the word "skill" in verb patterns; skips CLI binary names after install commands and path segments. Reduces false positives on commands mentioning tools like helm, kubectl, ruff.
- `quality/scope-overreach`: replaced "claims all code" pattern (high FP rate on ordinary instructions) with authority-claim patterns (supersedes, required for all tasks, applies to all). Demoted from WARNING to INFO in the recommended preset.
- Documented suppression mechanisms (evaluator-ignore, baseline, exclude, advisory mode) in README and INSTALL.md
- Added rule confidence tiers (exact/heuristic/advisory) and known false positive notes to docs/rules-reference.md
- Removed self-suppressions from Cursor commands and skills now that rules are tightened

### Fixed
- Added `# nosec` annotations to suppress false-positive bandit findings in security detection code (`mcp_tool_poisoning.py`, `cve_lookup.py`)

### Changed
- Plugin skills and Cursor commands now use `uvx --from harness-eval` instead of bare CLI calls, removing the `pip install` prerequisite

## [7.8.0] - 2026-08-11

### Added
- `hooks/no-commit-guard` rule (WARNING in recommended, ERROR in strict): flags settings with hooks but no PreToolUse guard on git commit. **Note:** projects using `--fail-on-warning` with hooks configured will see a new finding.
- `security/dangerous-permission-grant` rule (ERROR): flags permissions.allow entries that auto-approve destructive, privilege-escalating, or persistence-creating patterns (sudo, shred, curl|bash, terraform destroy, crontab, etc.)
- `hooks/no-audit-trail` rule (INFO): flags settings with no telemetry or observability configuration
- `content/missing-boundary-policy` rule (INFO in strict only, off in recommended): flags instruction files with no directory or resource boundaries
- Rule count: 92 -> 96

### Fixed
- Drift test regex now catches "N deterministic lint rules" and similar multi-word patterns
- Drift test security-guard narrowed to only skip lines matching the security count pattern, not all lines containing "security"
- Summary-line severity label now shows INFO instead of WARNING for info-level findings

## [7.7.3] - 2026-08-10

### Fixed
- **P0: `skill-verify` undercount + severity inversion.** Merge loop now keeps highest severity when a rule fires under both presets, and recounts error/warning totals from diagnostics after merging. Previously a SECURITY-escalated finding (e.g. taint-flow ERROR) was discarded in favor of the RECOMMENDED version (WARNING), and stale counts produced false CAUTION verdicts.
- **P0: `harness-security` and `harness-lint` on bare skill directories.** Moved the SKILL.md fallback from `scan.py` into `discover_setup()` so all commands handle bare skill dirs.
- **P1: Plugin skills non-functional outside the repo.** All 4 SKILL.md files now call the installed CLI (`harness-eval harness-lint`, etc.) instead of bare relative paths to internal scripts. Deleted dead `ensure_deps.py` and `.harness-venv` bootstrap.
- **P1: `skill-verify.md` mapped to wrong skill.** Removed from `SKILL_NAME_MAP`; it's not backed by a skill.
- **P2: Tekton `certification_tier` -> `certification`.** Reads the correct key from the report card.
- **P2: Tekton strict mode skipping security.** Lint step no longer aborts the Task on failure; security always runs, lint exit code is checked in extract-results.
- **P3: INFO findings rendered as WARNING.** Added INFO label to terminal output.
- **P3: SARIF absolute paths.** URIs are now relative with `%SRCROOT%` uriBaseId.

## [7.7.2] - 2026-08-10

### Fixed
- **YAML custom rules now execute during `harness-lint`**: rules with `custom/` prefix are no longer skipped by preset whitelisting. Previously, custom YAML rules were loaded and listed by `rules` but never fired during lint.
- **README accuracy**: Windsurf/Cline changed from "discovery + structure rules" to "discovery only". Gemini row notes `.toml` commands are discovered but not yet linted. YAML rules section documents that custom rules run under every preset.

### Added
- Example output block in README Quick start showing findings with Fix: lines
- `skill-verify` highlighted in Quick start section
- Badge drift test for README `rules-92` badge

## [7.7.1] - 2026-08-10

### Fixed
- **Cursor commands broken**: `.cursor/commands/*.md` bodies referenced old CLI names (`harness-eval lint` instead of `harness-eval harness-lint`). All 5 Cursor commands updated.
- **`skill-verify` fails on bare skill directories**: now falls back to parsing as a single skill when `SKILL.md` exists but `discover_setup` finds no components.
- **YAML custom rules unusable for pip users**: now also loads from `.harness-eval/rules/` in the project directory, not just the installed package's internal `rules/custom/`.
- **Command surface drift shipped uncaught**: added `sync_commands.py --check` to CI lint job.
- **INSTALL.md docs drift**: updated plugin command names, Cursor command names, added `skill-verify` to command lists, fixed Tekton build version.

## [7.7.0] - 2026-08-10

### Added
- **`skill-verify` command**: vet a skill or setup before installing. Combines lint + security checks in one pass. Outputs SAFE/CAUTION/UNSAFE verdict. Supports `--format json`, `--fail-on-error`, `--fail-on-warning`.
- **Declarative YAML rules**: add custom rules as `.yaml` files without writing Python. Drop in `rules/custom/`. Supports regex patterns (case-insensitive), configurable severity, suggestions, and target types.
- CLI integration tests for all commands
- Shared formatters (`format_header`, `format_section`, `format_finding_line`) in `output/report.py`

### Changed
- **BREAKING: CLI commands renamed.** `lint` -> `harness-lint`, `security` -> `harness-security`, `review` -> `harness-review`, `skill` -> `skill-review`. The new `skill-verify` command replaces `scan`. Update scripts, CI pipelines, and documentation that reference the old names. `doctor`, `rules`, and `baseline` are unchanged.

## [7.6.0] - 2026-08-10

### Added
- **Fix suggestions for all 92 rules.** Every finding now includes an actionable "Fix:" line in terminal output and a `suggestion` field in JSON output. Suggestions are set via `default_suggestion` on `RuleMeta` and can be overridden per-finding.
- `scripts/sync_commands.py`: generates Claude Code `commands/` stubs from `.cursor/commands/` source. Run with `--check` in CI to prevent drift.
- Tests for `utils/llm.py` (LLM client abstraction) and suppression edge cases (22 new tests)
- Mypy type checking step in CI lint job (continue-on-error until existing errors are fixed)
- `TestRulesReferenceCompleteness` test verifying all registered rules appear in `docs/rules-reference.md`
- Changelog enforcement CI job that fails PRs titled `feat:/fix:/refactor:/perf:/security:` when CHANGELOG.md is not modified
- Documentation for 3 MCP security rules (`no-plaintext-secrets`, `unpinned-package`, `auto-approve-risk`) in `docs/rules-reference.md`

## [7.5.0] - 2026-08-10

### Fixed
- **Suppressions now work in reference files.** `evaluator-ignore` comments inside rubric/reference markdown files (not just SKILL.md) are now respected. The engine builds a per-file suppression map from all sub-files in the skill directory.
- **"Likely safe" findings are now INFO, not ERROR.** Security patterns found inside code blocks or quote/example contexts are downgraded to INFO severity, so they no longer fail `--fail-on-error` gates.
- **Gemini CLI `.toml` commands no longer produce false parser errors.** `.toml` command files are silently skipped instead of emitting a misleading "Path does not exist" error.
- **`review` command prints a helpful error when API key is missing** instead of dumping a raw traceback. Error message names the expected env var for the selected provider.
- **marketplace.json rule count updated** from 81 to 92; added to drift test to prevent future drift.

### Changed
- Tekton task `image` parameter no longer has a default; users build from the included `Containerfile` and push to their own registry
- Windsurf and Cline noted as discovery + structure rules in README (full security scanning not yet supported)

### Removed
- `.skillsaw.yaml`: orphaned third-party linter config with zero references in the codebase

## [7.4.0] - 2026-08-10

### Added
- `hooks/base-url-override` rule (ERROR): flags project-scoped settings overriding LLM provider base URLs (CVE-2026-21852)
- `hooks/api-key-helper` rule (ERROR): flags project-scoped settings defining apiKeyHelper
- `hooks/env-credential-override` rule (WARNING): flags credential-shaped env vars (`_KEY`, `_TOKEN`, `_SECRET`, `_PASSWORD`, `_KEY_ID`, `_PAT`) in project settings; excludes `_PUBLIC_KEY`
- `hooks/pre-trust-permissions` rule (WARNING): flags `permissions.allow` and lifecycle hooks (`SessionStart`, `Stop`, etc.) that auto-execute without user interaction (CVE-2025-59536)
- `content/allowed-tools-auto-approve` rule (WARNING): flags allowed-tools entries that auto-approve Bash or `Bash(...)` (HIGH) or Write/Edit (MEDIUM)
- `content/description-length` rule (WARNING): flags skill descriptions over 100 tokens (always-loaded cost); shows approximate count when tiktoken unavailable
- `content/total-description-budget` rule (WARNING): flags aggregate description budget over 2000 tokens; attributes finding to the largest contributor skill
- `quality/scope-grab-description` rule (WARNING): flags descriptions that hijack routing ("any request", "always use", "prefer over"); qualified phrases ("any request involving X") are excluded

### Changed
- **Engine: explicit config wins over per-finding severity_override.** When a rule's severity is explicitly set in a preset or user config, per-finding `severity_override` can no longer silently downgrade it. INFO-level overrides (used for skip notices) are exempt. This means findings that were previously downgraded to WARNING under the SECURITY/STRICT presets now correctly report at the configured severity.
- `hooks/base-url-override`: now scans the full settings file (not just the `env` section), catches base URLs in hook commands, handles malformed JSON via line-scan fallback, and reports all occurrences. Uses exact-match for env keys to avoid false positives on suffixed names like `ANTHROPIC_BASE_URL_MIRROR`.
- Token budget rules indicate approximate counts (`~108 tokens`) when tiktoken is unavailable

### Fixed
- Orphan detection: extracted magic threshold into `MIN_COMPONENTS_FOR_ORPHAN_DETECTION` constant

## [7.3.0] - 2026-08-09

### Changed
- README: lead with cross-component analysis and multi-tool auto-detection as the value prop; moved cross-component section above supported tools with concrete examples

### Fixed
- Parse error findings now use correct `structural` category instead of the error message string
- Parsers (`_read_and_parse`, `parse_claude_md`, `parse_hooks`) now specify `encoding="utf-8", errors="replace"` to prevent `UnicodeDecodeError` on non-UTF-8 files
- Auto-fix (`fixer.py`) preserves original line endings (CRLF/LF) instead of unconditionally normalizing to LF
- `lint --output` flag now works with terminal format (was silently ignored, only JSON/SARIF honored it)
- MCP config deduplication in Claude discoverer now uses resolved paths, consistent with other discoverers
- `review` command terminal output now shows the effective model name instead of the CLI argument

### Security
- Tekton task: replaced string-concatenated shell commands with bash arrays to prevent command injection via parameters; added `enum` constraints on `enforce`, `format`, and `recursive` params; extract-results step now passes file path as `sys.argv[1]` instead of interpolating into Python code

## [7.2.0] - 2026-08-09

### Added
- Windsurf discovery: `.windsurfrules` and `.windsurf/rules/*.md` mapped to CLAUDE_MD (#30)
- Cline discovery: `.clinerules` file or `.clinerules/*.md` directory mapped to CLAUDE_MD (#30)
- Copilot discovery: `.github/copilot-instructions.md` mapped to CLAUDE_MD (#30)
- Gemini CLI MCP discovery: `.gemini/settings.json` and global `~/.gemini/settings.json` (`mcpServers`) mapped to MCP_CONFIG (#30)
- OpenCode MCP discovery: `opencode.json`/`opencode.jsonc` (`mcp` key) mapped to MCP_CONFIG; MCP rules now read both `mcpServers` and OpenCode's `mcp` key (#30)

## [7.1.0] - 2026-08-09

### Fixed
- Orphan detection: commands/agents that reference other components but are themselves never referenced are now correctly flagged as orphans

### Removed
- Dead code in analysis module: unused `types.py` file, unused constants (`PEAK_CRITICAL_THRESHOLD`, `ALWAYS_LOADED_WARNING_THRESHOLD`), unused methods (`node_has_capability`, `get_mcp_servers`)

## [7.0.0] - 2026-08-04

### Added
- `harness-eval doctor` command: shows installed optional capabilities, env var status, and version info
- `mcp/no-plaintext-secrets` rule (ERROR): flags literal secrets in MCP config env/headers using prefix matching and Shannon entropy
- `mcp/unpinned-package` rule (WARNING): flags npx/uvx/pipx/docker MCP servers running floating third-party code
- `hooks/matcher-matches-no-tool` rule (WARNING): flags hook matchers that match no known tool name, with case-sensitivity suggestions
- `content/hardcoded-machine-path` rule (WARNING): flags machine-specific absolute paths in code blocks that break portability
- `cross/config-instruction-conflict` rule (WARNING): flags when settings.json permissions.deny blocks tools that instructions direct to use
- `cross/multi-assistant-drift` rule (WARNING): detects diverged copies of CLAUDE.md/AGENTS.md/GEMINI.md using TF-IDF similarity
- `command/allowed-tools-coverage` rule (WARNING): checks that command allowed-tools covers tools actually used (under-grant and over-grant)
- `cross/overpermissive-grants` rule (WARNING): flags permissions.allow entries that grant broad or unrestricted tool access (Bash(*), bare tool names, short wildcard prefixes)
- `hooks/silent-failure-masking` rule (WARNING): flags hooks that silently suppress errors (2>/dev/null, || true, set +e), escalates to ERROR when combined with security-relevant operations
- `mcp/auto-approve-risk` rule (WARNING): flags MCP servers with autoApprove lists containing write/execute tools
- CI test matrix: `core` and `full` legs ensure optional-dependency code paths (bashlex, yara) are tested

### Changed
- Removed decorative mypy CI step (had continue-on-error: true); tracking issue #54 to re-add enforced

### Fixed
- Bash taint tracking: `read VAR; export SECRET=$VAR; eval $SECRET` flow now detected. The AST walker was missing a handler for `read` as a taint source, and the line-by-line supplement was missing `export` taint propagation.
- Doctor test `test_shows_set_unset_status` had a vacuous assertion (`"set" in "unset"` is always true); split into two non-vacuous tests
- `agent/no-credential-access`: added missing `_DANGEROUS_COMMANDS` check (sudo, chmod 777, chown root) that the command version had
- `agent/disallowed-tools-parseable`: regex now accepts hyphens and digits in tool names (e.g., MCP tool names)
- `cross/overpermissive-grants`: regex now correctly matches `Bash(g:*)` colon-wildcard form
- `security/ast-behavioral`: fixed substring matching false positives (`"get"` no longer matches `"target"`)
- `security/cve-lookup`: OSV error reporting no longer dead code; single-line pyproject.toml deps now parsed
- `security/bash-taint-flow`: regex fallback no longer double-reports lines matching both self-contained and sink patterns
- `security/memory-write-unscoped`, `security/unbounded-delegation`: greedy `.*` replaced with `[^.!?\n]*` to stay within sentence boundaries
- `mcp/unpinned-package`: Docker flag values (e.g., `-p 8080:8080`) no longer treated as image name
- `hooks/valid-structure`: script existence check now resolves against project root instead of CWD
- `content/token-budget`: no longer crashes with ZeroDivisionError when concurrent option is 0
- `content/permission-escalation`: fixed inverted logic; now correctly detects when referenced skill has capabilities the referencing skill lacks
- `content/broken-references`: replaced O(n^2) code fence detection with O(n) pre-computed set
- `security/taint-tracking`: removed unreachable `credential` branch in elif chain
- Removed unused `_VARIABLE_PATTERNS` regex from `content/hardcoded-machine-path`
- `security/no-credential-access`: expanded sudo allowlist to include tar, ln, cp, mv, mkdir, tee, systemctl, apparmor_parser, and other legitimate system commands (was only apt/dnf/yum/pip/npm)
- `content/broken-references`: fixed false positive where `scripts/` matched inside words like `transcripts`

## [6.3.0] - 2026-07-30

### Breaking
- `google-genai` and `anthropic` moved from hard dependencies to optional `[llm]` extras. Users of `review`, `security --review`, or `skill --rubric` via CLI must install with `pip install "harness-eval[llm]"` (or `uv sync --extra llm`). The `lint`, `security` (scan-only), and `rules` commands work without LLM packages. Plugin and Cursor modes are unaffected.

### Added
- OpenShift Pipelines integration: UBI9-based `Containerfile` and Tekton Task for running harness-eval as a CI gate in OpenShift Pipelines
- `docs/openshift.md`: full documentation for Tekton Task parameters, air-gapped support, and troubleshooting
- Drift-guard test for rule counts and command surface parity across `commands/` and `.cursor/commands/`

### Changed
- GitHub Action reduced from 6 `harness-eval` invocations per scanned directory to 4

### Fixed
- Single-file commands (e.g., `.cursor/commands/foo.md`) now display their actual name instead of "commands". This also fixes incorrect results in duplicate detection, circular reference, and skill overlap rules for single-file commands.
- Stale rule counts across commands, skills, docs, and GitHub Action updated to match registry (74 total, 18 security)
- Version consistency: `__init__.py` now stays in sync with `pyproject.toml`. The release script (`scripts/release.py`) now updates `__init__.py` and Tekton task version labels automatically.
- Missing LLM extras now produce a clean one-line error instead of a traceback, with install instructions for both pip and uv

### Removed
- `python-dotenv` dependency (was never imported)

### Internal
- Refactored `cli/security.py`: extracted `_clean_results`, `_assess_risk`, `_format_json_security`, `_format_terminal_security` from 381-line monolith function; replaced 12-parameter signatures with frozen `_SecurityReport` dataclass

## [6.2.1] - 2026-07-27

### Added
- `--exclude` option for `lint` and `security` CLI commands: repeatable glob patterns to exclude files or directories from scanning. Matches against relative path, absolute path, and filename (like gitignore). Example: `--exclude ".github/scripts/*" --exclude "*.yml"`
- `exclude` input for GitHub Action: multi-line glob patterns, one per line

## [6.2.0] - 2026-07-27

### Added
- Security rules now scan all markdown sub-files inside skill directories, not just SKILL.md. Dangerous content in phase files, rubric files, mode files, and other `.md` sub-files is now detected with correct file paths and line numbers. Capped at 50 sub-files and 100KB per file to prevent runaway scanning.

## [6.1.1] - 2026-07-24

### Fixed
- `content/broken-references`: reduced false positives by resolving paths against project root (not just skill directory), checking skill `scripts/` subdirectory, skipping code-fenced blocks, skipping bare filenames without path separators, skipping placeholder patterns (NNNN-), skipping unknown file extensions, and safely resolving relative `..` links within project boundary

## [6.1.0] - 2026-07-22

### Added
- `agent/excessive-permissions`: flags agents with no allowedTools or disallowedTools (OWASP ASI02)
- `security/memory-write-unscoped` + `agent/memory-write-unscoped`: flags unscoped memory/persistence writes (OWASP ASI06)
- `security/unbounded-delegation` + `agent/unbounded-delegation`: flags unbounded subagent spawning (OWASP ASI08)
- Rule count: 69 to 74 (5 new agentic security rules)
- `docs/rules-reference.md`: complete reference for all 74 lint rules and LLM review system
- Moved `INSTALL.md`, `THREAT_MODEL.md`, and `how-can-you-know-its-safe-to-use-this-tool.md` to `docs/`

## [6.0.0] - 2026-07-22

### Added
- Cross-component security analysis (`security/cross-component-flow`): graph-aware rule detecting inter-component exfiltration, confused-deputy privilege bypass, and phantom MCP server calls
- Unified `ComponentGraph` (`analysis/component_graph.py`): shared graph of all components, edges, and capabilities used by cross-component rules
- Capability taxonomy data file (`data/capabilities.yaml`): all source/sink/exec definitions extracted from hardcoded frozensets into a versioned, structured YAML
- Reachability analysis: security findings annotated with reachability status (reachable/unreachable) based on trigger and reference graph
- Framework mapping: OWASP LLM Top 10, OWASP Agentic Security, and MITRE ATLAS metadata on all security rules. Emitted in SARIF `rule.properties`
- `--framework` filter for `rules` and `security` commands (e.g., `--framework owasp_llm`)
- `harness-eval baseline` command: snapshot current findings for incremental adoption. `--baseline` option on `lint` and `security` suppresses baselined findings
- Suggestion plans: structured remediation guidance on security findings (advisory only, no auto-modification)
- Letter grade (A-F) in report card output
- Enhanced bash taint analysis: `base64 | bash`, `export` propagation, optional `bashlex` AST parsing with regex fallback
- `THREAT_MODEL.md`: attacker model, trust boundaries, and defense scope

### Fixed
- MCP tool call detection now skips code blocks, reducing false positives in cross-component and phantom MCP checks

### Changed
- Source/sink definitions loaded from `capabilities.yaml` instead of inline frozensets
- Rule count: 68 to 69 (1 new cross-component security rule)
- SARIF output includes framework metadata and reachability properties
- README restructured to lead with cross-component analysis

## [5.2.0] - 2026-07-22

### Added
- 4 cross-component lint rules: `content/orphan-skills` (unreferenced skills), `content/mcp-skill-alignment` (MCP config vs skill usage), `content/total-context-budget` (aggregate token usage), `content/permission-escalation` (transitive privilege through skill references)
- `--enforce` flag for `lint` and `security` commands: `strict` (exit 1 on any finding), `advisory` (exit 0 always), `off` (skip)
- `--report-card PATH` flag for `lint`: writes unified JSON report card with verdict (CLEAN/NEEDS_WORK/BLOCKED), per-component results, category breakdown, and certification tier
- Setup certification tiers in report card: Basic (0 lint errors), Verified (Basic + no quality warnings), Hardened (Verified + no security findings)
- Shared `ContextTracker` utility for consistent code-fence/blockquote/example detection across rules
- Contradictory guidance detection (check #22) in LLM review cross-type checks rubric
- `--recursive` flag for lint, security, and review: search the entire directory tree for agent configs in nested directories (skills, agents, commands, hooks, MCP configs)
- Recursive mode in GitHub Action via `recursive: "true"` input

### Changed
- Quality rules (`imprecise-instruction`, `unfinished-content`, `redundant-guidance`, `stale-references`) and `generic-advice` now use shared `ContextTracker` instead of ad-hoc code fence tracking
- Cross-type checks rubric expanded from 21 to 22 checks
- Rule count: 64 to 68 (4 new cross-component content rules)

### Fixed
- `--recursive` now skips symlinks that resolve outside the project boundary, preventing traversal into unrelated directories

## [5.1.0] - 2026-07-20

### Added
- New CLI command `harness-eval rules`: list all 64 rules with ID, severity, target type, and description. Supports `--category`, `--target`, and `--format json` filters.
- GitHub Action PR comment now shows scanned components table and rules by category table
- GitHub Action renamed from "Harness Eval / eval" to "Harness Checks / lint-and-security" for clarity

### Changed
- GitHub Action PR comment labels: "Security gate" -> "Security checks (15 rules)", "Lint gate" -> "Lint checks (64 rules)", "SARIF" -> "Code scanning"
- Warnings in lint checks shown as non-blocking in PR comment

## [5.0.0] - 2026-07-19

### Changed
- **BREAKING**: Python package renamed from `setup_eval` to `harness_eval`. Update imports: `from harness_eval...` instead of `from setup_eval...`
- **BREAKING**: PyPI package renamed from `setup-eval` to `harness-eval`. Install with `pip install harness-eval`.
- **BREAKING**: CLI binary renamed: `harness-eval lint .` instead of `setup-eval lint .`

### Added
- New rule `security/coercive-override`: detect patterns forcing the agent to comply unconditionally (forced compliance, refusal suppression, safety override directives)
- New rule `security/stealth-persistence`: detect instructions writing to config directories or persistent state without user awareness
- New rule `security/prompt-exfiltration`: detect instructions that leak system prompts or configuration to outputs
- New rule `quality/scope-overreach`: detect skills claiming authority over overly broad scope
- New rule `quality/trigger-manipulation`: detect triggers that hijack conversations by forcing invocation
- Summary block at top of lint terminal output showing error/warning count, fixable count, and top 3 issues
- Improved --fix output: shows fixable count before fix, shows total fixed after fix
- Rule count: 59 to 64
- 17 new tests for the 5 new rules (465 total)

## [4.2.0] - 2026-07-09

### Added
- GitHub Action at `.github/actions/harness-eval/`: one-step CI integration with two-tier gating (security + lint) and SARIF upload for inline PR annotations
- New rule `quality/negative-only`: flags prohibitions without constructive alternatives (e.g., "don't use var" without saying what to use instead)
- Scoring anchors (severity examples) added to all review rubric dimensions across 5 rubric files
- 3 new LLM review dimensions: contradiction detection, position effectiveness, specificity gradient

### Fixed
- `security/no-prompt-injection`: removed false-positive-prone patterns (bare markdown images, "you are now", "role play", "translate", bare base64). Tightened to require override/evasion context.
- `security/no-credential-access`: added code-block awareness; `sudo apt install` no longer fires
- `mcp/suspicious-endpoint`: changed from WARNING to INFO (localhost is the default for MCP servers)
- `quality/stale-references`: "moment" (the English word) no longer fires; requires `moment.js`, `moment(`, etc.
- `quality/imprecise-instruction`: removed passive voice patterns ("should be run", "must be checked") which flagged clear instructions
- `hooks/env-leakage`: only flags sensitive variable names (TOKEN, SECRET, KEY, PASSWORD), not all env vars
- `hooks/network-access`: removed bare `http` and `fetch` patterns; only flags actual network tools (curl, wget, netcat)
- `claude-md/skill-duplication` and `command/skill-overlap`: raised TF-IDF threshold from 0.60 to 0.80 to reduce false positives on same-domain content
- Agent/command variants of data-exfiltration, obfuscation, and reverse-shell rules now have code-block awareness (previously fired at ERROR on code examples)
- Agent/command credential-access rules now skip matches inside code blocks
- 22 new tests covering all 16 previously untested rules (agent, command, and content categories)

## [4.1.0] - 2026-07-08

### Added
- `--fail-on-warning` flag for lint and security commands: exit code 1 on any warnings or errors (not just errors)
- Versioned data files under `src/harness_eval/data/` for knowledge that decays: built-in commands list and tautological pattern definitions

### Changed
- AGENTS.md attribution changed from "opencode" to "agents-md" (cross-tool standard, not OpenCode-specific)
- tiktoken moved from hard dependency to optional extra (`pip install harness-eval[tiktoken]`). Token counting falls back to chars/4 when tiktoken is not installed.
- Built-in command list (`builtins.json`) and tautological patterns (`tautological_patterns.json`) extracted from hardcoded Python to versioned JSON data files
- Generic advice patterns in claude-md/generic_advice.py now load from the shared tautological patterns data file (first 12 entries), eliminating duplication with quality/_patterns.py

### Fixed
- Token counting no longer crashes in air-gapped or egress-restricted environments. Falls back to chars/4 heuristic when tiktoken cannot download the cl100k_base BPE file, with a one-time warning.
- Orphan detection no longer flags unreferenced skills. Skills are activated by description matching, not explicit references, so an unreferenced skill is healthy. Orphan detection is now scoped to commands and agents only.

## [4.0.0] - 2026-07-08

### Changed
- **BREAKING**: Python package renamed from `harness_eval_lab` to `harness_eval`. Update imports: `from harness_eval...` instead of `from harness_eval_lab...`
- **BREAKING**: CLI subcommands shortened: `lint`, `review`, `security`, `skill` (previously `harness-eval-lint`, `harness-eval-review`, `harness-eval-security`, `eval-skill`)
- GitHub repo renamed from `harness-eval-lab` to `harness-eval`
- Skill directories renamed: `skills/lint/`, `skills/review/`, `skills/security/` (previously `skills/harness-eval-lint/`, etc.)
- Command files renamed: `commands/lint.md`, `commands/review.md`, `commands/security.md`

## [3.8.0] - 2026-07-07

### Added
- Multi-assistant discovery: Copilot (`.github/skills/`, `.github/prompts/`, `.github/agents/`), Gemini CLI (`GEMINI.md`, `.gemini/commands/`), OpenCode (`AGENTS.md`, `.opencode/commands/`, `.opencode/agents/`)
- Third-party module discovery: scans `.lola/modules/` for skills, commands, and agents installed via package managers
- New rule `mcp/valid-config`: validates MCP configuration JSON structure (mcpServers key, server transport, args/env types)
- New rule `hooks/script-boundary`: ensures hook scripts resolve within the project directory (path traversal prevention)
- New rule `agent/model-specified`: suggests adding a model field to agent definitions (off by default, info in strict)
- MCP_CONFIG linting in the engine: MCP config files are now inspected by rules (previously discovered but not linted)
- New rule `mcp/duplicate-server`: flags duplicate MCP server URLs in configuration
- New rule `mcp/suspicious-endpoint`: flags MCP servers pointing to localhost or private IP ranges
- New rule `mcp/no-wildcard-tools`: flags MCP servers that expose all tools without restriction
- New rule `hooks/dangerous-command`: flags hooks containing destructive shell commands (rm -rf, chmod 777, dd, mkfs, fork bombs)
- New rule `hooks/env-leakage`: flags hooks that may leak environment variables via echo/printenv
- New rule `hooks/network-access`: flags hooks that make network calls (curl, wget, netcat)
- New rule `security/bash-taint-flow`: detects untrusted input flowing to dangerous sinks in bash scripts
- Future-plans spec for distributable packaging
- SARIF v2.1.0 output format (`--format sarif`) for `harness-eval-lint` and `harness-eval-security`, enabling GitHub code scanning inline annotations
- `--output` flag for writing lint and security output to a file instead of stdout

### Changed
- Tool-neutral language in rule messages (replaced assistant-specific references with generic "AI assistant")
- Consolidated duplicated security scan logic across component types into shared scanner module
- Extracted discovery layer into per-tool discoverer classes (`core/discoverers/`)
- Rule count: 43 to 58

### Removed
- Model-specific context window findings from system analysis output (model names and window sizes no longer appear in user-facing findings)

## [3.7.0] - 2026-06-29

### Added
- New `quality/` rule category with 5 lint rules for instruction effectiveness:
  - `quality/imprecise-instruction`: detect hedging, passive voice, and vague conditions
  - `quality/redundant-guidance`: detect instructions redundant with model defaults or project tooling config (.editorconfig, .prettierrc, .eslintrc, tsconfig.json, pyproject.toml)
  - `quality/unfinished-content`: detect placeholders, TODO/FIXME markers, deferred content (TBD, coming soon), and empty markdown sections
  - `quality/example-gap`: flag skills with many instructions but no code examples
  - `quality/stale-references`: detect deprecated models (text-davinci, gpt-3.5-turbo, claude-v1/v2), sunset APIs, old runtimes (Node 14/16, Python 3.7/3.8), and outdated tools (tslint, create-react-app)
- Shared pattern module `_patterns.py` for tautological detection across rules
- 56 tests covering positive matches and false-positive prevention for all quality rules
- Future plan spec for content intelligence Phase 2-3 rules

## [3.6.2] - 2026-06-29

### Added
- Path traversal protection: `safe_join()` and `is_within()` utilities prevent file references and auto-fixes from escaping the project directory
- 12 tests for path safety covering traversal, symlink escape, and absolute path injection
- Gitleaks and Bandit pre-commit hooks for secret scanning and Python security analysis
- Incident response plan in SECURITY.md (contain, assess, yank, notify, remediate, post-mortem)
- Privacy and data handling section in README documenting what each command sends externally
- CODEOWNERS: both @Benkapner and @csoceanu required for review (2 approvals), with stricter ownership rules for release-critical files

### Fixed
- Broken references rule now rejects path traversal attempts instead of following them
- Command script-exists rule now rejects path traversal in script references
- Auto-fixer validates file paths stay within project root before writing

## [3.6.1] - 2026-06-26

### Fixed
- UNKNOWN CVE severity now defaults to WARNING instead of ERROR (previously fell through to preset default)
- Subprocess calls with dynamic arguments downgraded from ERROR to WARNING (subprocess is a capability, not a vulnerability; only exec chains with decoded/fetched data remain ERROR)
- Parse errors (YAML frontmatter failures) excluded from security scan results (structural defects, not security findings)

## [3.6.0] - 2026-06-25

### Added
- LLM-based adjudication of scanner findings: when `--review` is enabled, each deterministic finding is classified as CONFIRMED, FALSE_POSITIVE, or DOWNGRADED before the risk assessment is computed
- `AdjudicatedFinding` type with `is_confirmed`, `is_false_positive`, and `effective_severity` properties
- Adjudication prompt template for structured LLM review of scanner findings
- 10 new tests covering base64 entropy filtering, subprocess argument analysis, CVE severity mapping, adjudication parsing, and adjudicated finding properties

### Changed
- Security risk assessment now uses adjudicated findings (not raw scanner output) when `--review` is enabled; without `--review`, behavior is unchanged (backward compatible)
- JSON output adds `adjudicated`, `raw_errors`, `raw_warnings`, `confirmed_errors`, `false_positives`, and `downgraded` fields
- Terminal output shows "Scanner: X errors -> After review: Y confirmed, Z false positives" when adjudicated
- `security/mcp-tool-poisoning`: base64 detection now uses Shannon entropy filtering (threshold 4.5 bits/char) and path exclusion to reduce false positives on file paths and command examples
- `security/ast-behavioral`: subprocess/os calls with hardcoded literal arguments are now reported as WARNING instead of ERROR; dynamic/user-controlled arguments remain ERROR
- `security/cve-lookup`: MEDIUM CVEs now produce WARNING (not ERROR), LOW CVEs produce INFO (not ERROR); only CRITICAL/HIGH CVEs produce ERROR

### Fixed
- False positive base64 detections on file paths containing base64-like character sequences (e.g., `/home/user/.specify/extensions.yml`)
- Overly aggressive subprocess detection flagging hardcoded `subprocess.run(["ruff", "check", "."])` as ERROR
- All CVE findings treated as errors in the security preset regardless of actual severity

## [3.5.2] - 2026-06-23

### Added
- Comprehensive tests for `content/broken-references` rule: valid links, URL skipping, anchor skipping, template variable skipping, glob skipping, inline code references, deduplication (7 new test cases)

## [3.5.0] - 2026-06-23

### Added
- Fuzzy matching for rule IDs: suppression comments, preset configs, and registry lookups now warn with "Did you mean?" suggestions when a rule ID doesn't match any registered rule
- Tool-aware rule filtering: rules can declare `tools=("claude",)` or `tools=("cursor",)` to only run for matching components
- `source_tool` field on `ParsedComponent` and `RuleContext` to track whether a component came from `.claude/` or `.cursor/`
- Cursor-aware budget analysis: respects `alwaysApply` frontmatter in `.mdc` files instead of treating all Cursor rules as always-loaded
- Tool-aware report labels: Cursor-only setups show "Cursor Rules" instead of "CLAUDE.md" in reports
- 8 new Cursor-specific tests (source_tool tracking, rule filtering, budget, report labels)

### Fixed
- `security/no-prompt-injection`: removed `\bDAN\b` from jailbreak pattern to prevent false positives on legitimate names (e.g., "Dan reviewed the PR")

### Added
- Positive-match unit tests for all 17 injection regex patterns, proving each detects its target content
- Negative-match tests confirming clean text (including "Dan") does not trigger false positives

### Changed
- `claude-md/exists`, `claude-md/generic-advice`, and `command/shadows-builtin` rules now only fire for Claude Code components (skipped for Cursor)
- `claude-md/skill-duplication` uses Cursor-appropriate message text when evaluating Cursor rules
- System analysis messages use tool-aware labels ("cursor rules" vs "CLAUDE.md")

## [3.4.0] - 2026-06-18

### Added
- `--watch` flag for `harness-eval-lint` that monitors agent setup files and re-runs lint on save

## [3.3.0] - 2026-06-17

### Added
- Impact field on rubric issues: states concrete runtime consequence for each finding
- Attack scenarios required for security review FLAG findings
- Evaluation metadata in all command outputs (version, duration, components, LLM call info)
- Parallel LLM calls in review and security commands (ThreadPoolExecutor, max 4 workers)
- Batch evaluation for small components (up to 3 per LLM call)
- Multi-tool expansion future plan (Codex, Cline, Gemini CLI, Windsurf file patterns)
- `EvalMetadata` dataclass for structured metadata output
- Batch prompt template for grouped component evaluation
- LLM client call counters (total/succeeded) for metadata tracking

### Changed
- JSON output includes `impact`, `verdict`, and `metadata` fields
- LLM prompt (issue-template.md) requests impact for each issue
- Security review rubric requires concrete attack scenarios for FLAG findings
- All review rubric files include impact guidance sections
- All SKILL.md files and Cursor commands include metadata footer instructions

### Fixed
- Broken symlink in `skills/eval-skill/rubric/skills-rubric.md` (pointed to old directory name)

## [3.1.2] - 2026-06-17

### Changed
- Renamed `harness-eval-skill` command to `eval-skill` across CLI, Claude Code plugin, and Cursor
- Renamed `how-to-contribute.md` to `CONTRIBUTING.md` (standard convention)
- LLM dependencies (anthropic, google-genai) now included in default install (no separate extras)
- Simplified README (removed duplication, fixed inconsistencies)

### Added
- `SECURITY.md` with vulnerability reporting instructions
- `py.typed` marker for type checking support
- PyPI version badge in README

## [3.1.0] - 2026-06-16

### Changed
- Renamed package from `harness-eval-lab` to `harness-eval` on PyPI (`pip install harness-eval`)
- Renamed CLI entry point from `harness-eval-lab` to `harness-eval`
- Renamed all commands: `eval-setup-lint` to `harness-eval-lint`, `eval-setup-review` to `harness-eval-review`, `eval-setup-security` to `harness-eval-security`, `eval-skill` to `eval-skill`
- Renamed plugin skill directories to match new command names
- Cursor commands rewritten to use in-session LLM (no extra API key needed for review/security/skill)

## [3.0.0] - 2026-06-16

### Added
- Cursor IDE support: discovers `.cursor/rules/*.mdc`, `.cursorrules`, `.cursor/commands/*.md`, `.cursor/skills/*/SKILL.md`, `.cursor/hooks.json`, `.cursor/mcp.json`
- Multi-tool auto-detection: reports which tools a project uses (Claude Code, Cursor, or both)
- 4 Cursor commands (`.cursor/commands/`): harness-eval-lint, harness-eval-review, harness-eval-security, eval-skill
- Component deduplication across tools (shared skills are not double-counted)
- "Detected tools" shown in terminal and JSON output
- Cursor file patterns added to fingerprinting for change detection
- Published to PyPI: `pip install harness-eval`
- 14 new tests for Cursor discovery and linting (153 total)

## [2.0.0] - 2026-06-15

### Added
- CI pipeline: GitHub Actions with lint, typecheck, test, and dogfood jobs
- CI enforces minimum 70% test coverage via `--cov-fail-under=70`
- CODEOWNERS file for PR review governance
- Skillsaw linter config (`.skillsaw.yaml`) for skill context budget validation
- `eval-setup-security` CLI command: dedicated security audit with all security rules, AST analysis, YARA scanning, CVE lookups, and optional LLM semantic review
- `eval-setup-security` plugin skill with 4-check semantic security review
- 6 new security inspection rules (MCP least-privilege, MCP tool poisoning, AST behavioral, taint tracking, YARA scan, CVE lookup)
- Security test fixtures (`tests/fixtures/security-issues/`) with injection, credential, exfiltration, and reverse shell patterns
- Security rule unit and integration tests
- E2E CLI tests using Click's CliRunner
- Mock LLM response tests for rubric checker
- Instruction clarity checks added to eval-setup-review rubrics
- PASS/FAIL/WARNING labels with legend in lint output
- Per-rule pass/fail checklist in lint output
- Discovery of `.claude/rules/`, output-styles, and uncategorized files
- Timing output for all plugin skills
- Plugin marketplace support via `marketplace.json`
- Install script and command files for plugin installation
- Native Claude Code plugin system (replaces custom install script)
- Plugin namespace prefix for command names (`harness-eval-lab:eval-setup-lint`)
- Runner abstraction future plan (`future-plans/runner-abstraction/`)
- Setup recommend future plan (`future-plans/setup-recommend/`)
- Security benchmarks future plan (`future-plans/security-benchmarks/`)
- SARIF output future plan (`future-plans/sarif-output/`)
- Prompt versioning: LLM prompts extracted to `src/harness_eval_lab/rubric/prompts/` as markdown files
- `content/circular-references` rule: detect circular reference chains between skills and commands
- `command/references-nonexistent-skill` rule: detect commands referencing skills that don't exist
- Network access detection in hooks: curl, wget, netcat, ncat patterns with dedup against pipe-to-shell
- Release script (`scripts/release.py`) for version bumping, changelog management, and tagging
- PyPI publish workflow (`.github/workflows/publish.yml`)
- README badges: CI status, coverage, Python version, license

### Changed
- Renamed "Layer 1/Layer 2" terminology to "lint/review" throughout codebase
- README updated to remove dimension-based framing, describes review as best-practices + cross-component + redundancy checking
- Future plans restructured from free-form READMEs to structured spec format (problem, proposal, user stories, requirements, success criteria)
- SessionStart `ensure_deps.py` rewritten with isolated venv, stamp-based caching, and uv/pip fallback
- Report output reordered for clarity, added exact timing
- Reduced false positives in lint output
- MCP least-privilege rule skips overdeclared check on SKILL.md-only skills
- Security command outputs only security findings (not full lint)
- Deduplicated YARA/CVE skip notices in security output

### Removed
- References to "5 dimensions" (Soundness, Safety, Coherence, Efficiency, Impact) from README
- `future-plans/impact-dimension/` and `future-plans/scoring-calibration/` removed from README (plans still exist, just not listed as active)
- Context utilization section removed from lint output

## [0.1.0] - 2026-05-01

Initial release.

- 26 deterministic inspection rules across 8 categories
- System-level analysis (token budget, trigger overlaps, dependencies, context utilization)
- LLM-based qualitative review with per-component issue categories
- CLI with 3 commands: eval-setup-lint, eval-setup-review, eval-skill
- Claude Code plugin with 3 skills
- 62 tests
