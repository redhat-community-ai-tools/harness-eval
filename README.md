# harness-eval

[![CI](https://github.com/redhat-community-ai-tools/harness-eval/actions/workflows/ci.yml/badge.svg)](https://github.com/redhat-community-ai-tools/harness-eval/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/harness-eval)](https://pypi.org/project/harness-eval/)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![Rules](https://img.shields.io/badge/rules-101-blue)](https://github.com/redhat-community-ai-tools/harness-eval#rules)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-green)](LICENSE)

Deterministic checks for the configuration that AI coding agents run with:
instruction files, skills, commands, hooks, MCP configs, agent definitions and
pipeline harnesses. It auto-detects the tools a repository uses (Claude Code,
Cursor, Copilot, Gemini CLI, Codex, OpenCode, Windsurf, Cline, fullsend),
builds one component graph across them, and runs 101 deterministic rules
against it. No LLM, no network, same answer every run.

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
  [suppress or accept](#handling-findings) the finding.
- `SKILL.md:1` is the file and the line.
- `FAIL` is an error to fix, `WARNING` is something to review, `PASS` means
  the rule ran and found nothing.
- `Fix:` says what to change.

More to try:

```bash
harness-eval harness-security .     # the security read
harness-eval harness-autonomy .     # the merge decision
harness-eval rules --effect block   # what counts as a defect

# check a skill before you install it: a Git URL or a zip
harness-eval harness-security https://github.com/owner/repo --subdir skills/pdf
harness-eval harness-security my-skill.zip
```

New to harness-eval? The [hands-on demo](demo/README.md) has example skills and
setups, some broken on purpose, to scan in five minutes.
[`demo/YOUR-PROJECT.md`](demo/YOUR-PROJECT.md) is the same walk-through on your
own files. It is also available as a [GitHub Action, Tekton Task, Claude Code
plugin, Cursor commands and pre-commit hook](docs/INSTALL.md).

## What a finding means

Every rule declares what a finding **means**, and that is the only thing the
commands select on:

| Effect | Meaning | Example |
|--------|---------|---------|
| `block` | A defect. The configuration cannot do what it says. | a hook runs a script that does not exist; a frontmatter key is misspelt so the client ignores it; a secret file is committed |
| `policy` | A fact that needs a trust decision. | permission prompts disabled; a wildcard `Bash` grant; a floating `image: ...:latest` |
| `signal` | A heuristic match. A claim for a reader, not a verdict. | an injection phrase in a prompt; a taint path from `$1` to `eval` |
| `advice` | Quality. Nothing gates on it. | a vague description; redundant guidance; token budget |

## Four commands

The same four commands as above, stated exactly: which rules each one runs
and what its exit code is.

| Command | Asks | Runs | Exit code |
|---------|------|------|-----------|
| `harness-autonomy` | Can this change merge without a person? | `block` + `policy` rules that have passed the corpus. Never a heuristic. | 0 PASS, 1 FAIL, 2 REVIEW_REQUIRED, 64 usage error, 70 internal error |
| `harness-gate` | Is the configuration broken? | `block` rules at gating tier (`--include-provisional` adds the rest) | 1 on any error or warning |
| `harness-security` | What should a security reviewer read? | `policy` + `signal` rules, security `block` rules, YARA, optional OSV lookup, secret verification and LLM review | 0 unless `--fail-on-*` |
| `harness-lint` | How healthy is the setup? | `advice` rules plus system analysis (token budget, triggers, dependencies). `--all` runs every rule. | 0 unless `--fail-on-*` |

Plus `harness-review` (LLM rubric review; Gemini, Anthropic or any
OpenAI-compatible endpoint), `rules` (list and filter the catalog),
`baseline`, `doctor` and `schema` (print the JSON Schema of a command's JSON
output).

**A CI check that fails only on facts.** `harness-gate` and `harness-autonomy`
never run a heuristic or an advice rule, so a pattern match or a style opinion
cannot block a merge. From the command line that is `harness-eval harness-gate .`
(defects only) or `harness-eval harness-autonomy .` (defects plus trust
decisions). In the GitHub Action, `mode: essential` runs those two steps and
skips the security scan, the quality lint and the SARIF upload:

```yaml
- uses: redhat-community-ai-tools/harness-eval/.github/actions/harness-eval@v8.2.0
  with:
    mode: essential
```

## Using it in an auto-merge policy (ADLC)

An agent-driven development lifecycle merges some changes without a human in
the loop. The policy that decides which ones needs evidence it can trust, and
a configuration check is one of three kinds of deterministic evidence it
should have:

| Evidence | Question | Who produces it |
|----------|----------|-----------------|
| Repository preconditions | Does this repo have branch protection, required checks, CODEOWNERS? | the forge, checked once |
| Facts about the change | Is CI green on this exact SHA? Does the diff touch a protected path? Is a reviewer thread still open? | the CI system, every change |
| **Configuration health** | **Does the agent configuration this change ships actually work, and did the change widen any trust boundary?** | **`harness-autonomy`, every change** |

`harness-autonomy` is built to be that third input, and nothing more. A run prints:

```
harness-autonomy: my-repo
Verdict: REVIEW_REQUIRED

Policy (needs a decision) (1):
  hooks/permission-prompt-disabled	.claude/settings.json	permissions.defaultMode is 'bypassPermissions' ...

Coverage:
  components: 1 claude_md, 2 command, 1 hooks, 1 mcp_config, 3 skill
  rules: 41 ran of 47 selected
  not applicable (no agent component in the setup): agent/description-required, ...

Evidence:
  fingerprint: 3f9c...   revision: 7b1e2d...   rules digest: a41c...
```

What it holds to:

- **Only facts.** It runs `block` and `policy` rules at gating or provisional
  tier. A pattern match, a taint path or a style judgment never enters it. The
  exact list is generated into
  [`docs/rules-reference.md`](docs/rules-reference.md#rules-harness-autonomy-runs)
  and changes only when a rule changes its own declaration.
- **About the change, not the history.** With `--since <git ref>` (or
  `--compare <checkout of the base revision>`) only findings the change
  introduced decide the verdict; the rest are listed under `pre_existing`.
  `--since` reads the base from git into a temporary directory, without
  touching the working tree or running hooks. The GitHub Action does this on
  pull requests by default.

  ```bash
  harness-eval harness-autonomy . --since origin/main
  ```

- **Three outcomes.** `PASS` (exit 0): no defect, no unaccepted policy fact.
  `FAIL` (exit 1): a defect; the change is wrong. `REVIEW_REQUIRED` (exit 2):
  the change introduces a policy fact that a person has not accepted yet.
  Usage errors (bad path, unknown flag) exit 64 and internal errors exit 70,
  so callers can distinguish a verdict from a broken invocation.
- **Require components.** With `--require-components`, a scan that discovers
  zero components is a `FAIL` (exit 1) instead of `PASS`. This catches
  misconfigured CI paths, over-broad `--exclude` patterns, and checkout steps
  that did not fetch the right files. The JSON output includes a
  `no_components` field when the flag triggers. Without the flag the behaviour
  is unchanged: an empty scan is `PASS`.
- **Accept once, not every time.** A repository records the policy facts it
  accepts in a file kept out of the scanned tree or protected by CODEOWNERS.
  Accepted findings appear as `waived` with the recorded reason; they are never
  hidden, and a `block` rule cannot be accepted.

  ```yaml
  # .harness-eval/autonomy-policy.yaml
  accept:
    - rule: harness/image-unpinned
      file: harness/*.yaml          # optional glob, relative to the scan root
      reason: platform images float by design; tracked in SEC-42
  ```

- **Bound to what was scanned.** The JSON and SARIF output carry `coverage`
  (which rules ran, which did not apply and why, skipped composed layers,
  baseline and inline-comment suppressions) and `evidence` (setup fingerprint,
  git revision, digests of the rule catalog, the severity configuration and
  the policy file).
  Two runs with the same fingerprint, revision and digests are the same
  evaluation, which is what a policy engine needs to cache or audit a verdict.
- **A versioned shape.** The JSON output starts with `schema_version` and has
  a published JSON Schema (`harness-eval schema harness-autonomy`). Fields are
  only added within a major schema version; a removed, renamed or retyped
  field bumps it. [`docs/json-output.md`](docs/json-output.md) has the policy
  and the schemas for the other commands.
- **Quiet where its facts do not apply.** An agent or skill that a pipeline
  harness runs lives in that harness's sandbox, so Claude Code permission facts
  (`tools`, `allowed-tools`) are not reported for it.

A minimal wiring, as a GitHub Actions step:

```yaml
- uses: redhat-community-ai-tools/harness-eval/.github/actions/harness-eval@v8.2.0
  with:
    autonomy-policy: .harness-eval/autonomy-policy.yaml   # optional
    autonomy-allow-review: "false"   # REVIEW_REQUIRED fails the step; set "true" to let a human gate it instead
```

For a check that feeds an auto-merge decision, pinning by commit SHA
(e.g. `@<full-sha>`) is the strictest option because a tag can be
force-pushed.

The step's `autonomy-verdict` output is `PASS`, `FAIL` or `REVIEW_REQUIRED`;
a policy engine (for example a Gemara control evaluated by ComplyTime) reads
it together with the JSON evidence block. What this check does **not** decide:
whether the PR itself is safe to merge. That is the first two rows of the
table above.

## What it checks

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

Because every component lands in one graph, rules can see across files: a
hook that reads credentials and passes them to a skill that forwards them to a
network-capable MCP server; a command whose `allowed-tools` does not cover
what its instructions use; a `permissions.deny` that blocks a tool `CLAUDE.md`
tells the agent to use; a harness that declares an output contract its agent
prompt never mentions. A per-file linter cannot see any of these.

## Rules

101 deterministic rules across 13 categories. Three axes, all recorded on
the rule itself and all generated into the docs by
`scripts/gen_rules_reference.py` (see [`docs/rule-taxonomy.md`](docs/rule-taxonomy.md)):

- **Effect** (above) is what the commands select on.
- **Tier** is the evidence class: `gating` (corpus-validated at >=97%
  precision, or a decidable integrity fact), `provisional` (no observed false
  positives, fewer than 50 findings), `advisory` (every heuristic). Signal and
  advice rules are always advisory; block and policy rules are gating or
  provisional, so the autonomy set is "decidable and corpus-passed" by
  construction.
- **Scope** is how much of the setup a rule must see: `FILE`, `FILE_FS`,
  `PAIRWISE`, `SETUP`.

<!-- BEGIN GENERATED: effect-counts -->
| Effect | Rules | Run by |
|--------|-------|--------|
| block | 39 | `harness-gate`, `harness-autonomy`, `harness-security` (security category) |
| policy | 14 | `harness-autonomy` (REVIEW_REQUIRED), `harness-security` |
| signal | 22 | `harness-security` |
| advice | 26 | `harness-lint` |
<!-- END GENERATED: effect-counts -->

<!-- BEGIN GENERATED: tier-counts -->
| Tier | Rules |
|------|-------|
| gating | 22 |
| provisional | 31 |
| advisory | 48 |
<!-- END GENERATED: tier-counts -->

<!-- BEGIN GENERATED: scope-counts -->
| Scope | Rules |
|-------|-------|
| FILE | 71 |
| FILE_FS | 15 |
| PAIRWISE | 9 |
| SETUP | 6 |
<!-- END GENERATED: scope-counts -->

Severity presets `recommended` (default) and `strict` change how loud a
finding is, never which rules run. The full catalog with examples, detection
techniques and OWASP / MITRE ATLAS mappings is in
[`docs/rules-reference.md`](docs/rules-reference.md).

## Handling findings

- **Fix it.** Most `block` findings name the file and the line.
- **Accept it once** (policy facts): the autonomy policy file above.
- **Suppress in place**: `<!-- evaluator-ignore: rule/id -->` for a file,
  `<!-- evaluator-ignore-next-line: rule/id -->` for one line.  In YAML
  and TOML files (which have no HTML comments), use the hash-comment
  form instead: `# evaluator-ignore: rule/id` (file-wide) or
  `# evaluator-ignore-next-line: rule/id` (next line). The comment
  syntax is chosen by file extension (`.yaml`, `.yml`, `.toml`).
  A `#` inside a quoted string is not treated as a comment.
  Removed rule ids keep working as aliases. **Note:** `block`-effect
  rules cannot be suppressed by inline `evaluator-ignore` comments —
  the scanned file cannot waive its own blocking defects.
- **See what the scanned files suppressed**: the comment lives in the file
  being reviewed, so a skill can hide its own findings. `harness-security`,
  `harness-lint` and `harness-autonomy` always print how many findings
  inline comments suppressed (`inline_suppressed` in JSON, `inlineSuppressed`
  in SARIF run properties). `--show-suppressed` reports them anyway, marked
  `(suppressed)` in the terminal, `"suppressed": true` in JSON and with an
  `inSource` SARIF suppression, and counts them toward `--fail-on-*`,
  `--enforce strict` and the autonomy verdict.
- **Adopt incrementally**: `harness-eval baseline . --output .harness-eval-baseline.json`,
  then `--baseline` on any command. `harness-autonomy` counts suppressed
  findings in its coverage block instead of hiding them.
- **Report only what a change added**: `--since origin/main` on
  `harness-autonomy`, `harness-gate`, `harness-security` and `harness-lint`
  also scans the target as it was at that git ref and hides findings that
  already existed there (autonomy lists them as `pre_existing`). The count is
  printed and recorded as `since` in JSON and SARIF. It combines with
  `--baseline`, which is applied first; an unknown ref or a target outside a
  git repository is a usage error.
- **Exclude files**: `--exclude "vendor/**"` (repeatable). `.env`,
  `credentials` paths and `*.pem` / `*.key` / `id_rsa` are excluded by default.
- **Report without failing**: `--enforce advisory` on lint and security.

## How it stays trustworthy

- **Offline by default.** `harness-autonomy`, `harness-gate`, `harness-lint`
  and `harness-security` make no network calls on a local target. `harness-security --cve`
  (OSV lookup) and any LLM review are opt-in, and likely secrets are redacted
  before a prompt leaves the machine. An `https://` target for
  `harness-security` or `harness-lint` is fetched into a temporary directory
  (shallow `git clone` with hooks, submodules and non-HTTPS transports off, or
  a zip checked for unsafe paths and sizes before extraction) and deleted
  after the scan; see [`docs/INSTALL.md`](docs/INSTALL.md#cli-tool).
- **Secret verification is opt-in.** `harness-security --verify-secrets`
  checks whether a literal secret found in the configuration is live, and
  labels the finding `verified`, `rejected` or `unknown`. A secret is sent
  only to the provider that issued its format, in one read-only request:
  GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `github_pat_`) to
  `api.github.com`, Anthropic keys (`sk-ant-`) to `api.anthropic.com`,
  OpenAI keys (`sk-proj-`) to `api.openai.com`. Any other value never leaves
  the machine and stays `unknown`. A live secret is raised to an error; the
  secret itself never appears in the output.
- **Nothing from the scanned tree executes.** Project YAML rules are
  declarative regexes, load only into `harness-lint --rules-from-target`, and
  carry effect `signal`, so they can never enter a gate. Python rule providers
  come only from the installed `harness_eval.rules` entry point. The two rules
  that ask what git tracks (`cross/script-untracked`,
  `cross/script-not-executable`) parse `.git/index` as a file; git itself runs
  only when you pass `--since` or scan a URL.
- **Bounded.** Scans read agent-setup files only, with limits (10 MB per file,
  250 MB total, 100,000 files, depth 50) adjustable per command.
- **One inventory.** Discovery, fingerprinting and watch mode share the same
  file inventory, so nothing is linted by one path and missed by another.

See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) and
[`docs/how-can-you-know-its-safe-to-use-this-tool.md`](docs/how-can-you-know-its-safe-to-use-this-tool.md).

## Custom YAML rules

Drop a `.yaml` file in `.harness-eval/rules/` and pass `--rules-from-target`
to `harness-lint`:

```yaml
id: custom/no-sudo
severity: error
description: Flag sudo usage in skills
suggestion: Remove sudo; skills should not require root access.
target: skill
category: security
patterns:
  - label: sudo command
    regex: '\bsudo\b'
message: "Found '{{label}}' on line {{line}}"
```

Patterns are case-insensitive. Regexes longer than 256 characters or with
nested unbounded quantifiers are skipped. For anything beyond a regex, write a
Python rule (see [`CONTRIBUTING.md`](CONTRIBUTING.md)).

## Documentation

| You want to | Read |
|-------------|------|
| Try it on examples in five minutes | [`demo/README.md`](demo/README.md) |
| Run it on your own skills and setup | [`demo/YOUR-PROJECT.md`](demo/YOUR-PROJECT.md) |
| Install it as a GitHub Action, Tekton Task, plugin, Cursor commands or pre-commit hook; see every CLI option | [`docs/INSTALL.md`](docs/INSTALL.md) |
| Run it in OpenShift Pipelines | [`docs/openshift.md`](docs/openshift.md) |
| Use the Claude Code plugin for a written review | [`demo/PLUGIN.md`](demo/PLUGIN.md) |
| Look up a rule: what it checks, an example, how it detects | [`docs/rules-reference.md`](docs/rules-reference.md) |
| Understand effect, tier and scope, and how a rule is promoted | [`docs/rule-taxonomy.md`](docs/rule-taxonomy.md) |
| Parse the JSON output from a script or a policy engine | [`docs/json-output.md`](docs/json-output.md) |
| Decide whether it is safe to run on untrusted files | [`docs/how-can-you-know-its-safe-to-use-this-tool.md`](docs/how-can-you-know-its-safe-to-use-this-tool.md), [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) |
| Add a rule or support another assistant | [`CONTRIBUTING.md`](CONTRIBUTING.md) |
| See what changed in a release | [`CHANGELOG.md`](CHANGELOG.md) |

## Contributing and history

[`CONTRIBUTING.md`](CONTRIBUTING.md) covers adding a rule (declare its effect
and tier; the commands pick it up from there), the corpus, and PRs.
[`CHANGELOG.md`](CHANGELOG.md) has the release history; 8.0 is the release that
introduced the effect axis and `harness-autonomy`, with migration notes.
