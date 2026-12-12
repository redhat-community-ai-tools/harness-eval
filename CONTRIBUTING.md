# How to Contribute

This document explains how to add things to harness-eval: new inspection rules, new future plans, and general contribution guidelines.

## Setup

```bash
cd harness-eval
uv sync --extra dev
uv run pre-commit install
```

## Before committing

```bash
uv run ruff format src/ tests/ && uv run ruff check src/ tests/ && uv run pytest tests/ -q
```

All three must pass. Commits that fail `ruff check` or `ruff format` will be rejected by pre-commit hooks.

Pre-commit also runs **gitleaks** (secret scanning) and **bandit** (Python security analysis). If gitleaks blocks your commit, you likely have a hardcoded credential or API key that needs to be moved to an environment variable.

## Before pushing

Run the CI check commands listed in [CLAUDE.md](CLAUDE.md#before-committing). All harness gates must pass.

CI runs the test suite on Python 3.11, 3.12, 3.13 and 3.14 on Linux and on Python 3.12 on Windows, then applies the coverage threshold to all of those runs combined. To try another interpreter locally: `uv run --python 3.14 --extra dev pytest tests/ -q`. Keep code and tests portable:

- Name the encoding for every text file: `read_text(encoding="utf-8")`, `write_text(..., encoding="utf-8")`, `open(..., encoding="utf-8")`. The default is the locale code page on Windows. `tests/test_text_encoding.py` enforces this for `src/`.
- Compare paths with `Path.as_posix()` or `Path.parts`, not by searching a `str(path)` for `/`.
- Skip a test on Windows (`pytest.mark.skipif(sys.platform == "win32", reason=...)`) only when what it tests does not exist there, never because it fails.

## Versioned data files

Knowledge that decays over time (built-in command lists, tautological pattern definitions) lives in `src/harness_eval/data/` as JSON files. Edit these when Claude Code adds new built-in commands or when model defaults change. No code changes needed.

## Changing JSON output

`--format json` output is a versioned contract with published JSON Schemas
in `src/harness_eval/data/schemas/`. If a change adds, removes, renames or
retypes a field, update the schema and `JSON_SCHEMA_VERSION` as described in
[`docs/json-output.md`](docs/json-output.md#for-contributors).
`tests/test_json_schema.py` fails when the output and its schema disagree.

## Adding a new inspection rule

A rule is a Python class that checks one specific thing about one component type. Each rule lives in its own file.

### 1. Create the rule file

Rules go in `src/harness_eval/inspection/rules/<category>/`. Pick the category that matches what you're checking:

| Category | What it checks | Target type |
|----------|---------------|-------------|
| `structural/` | File existence | Skill |
| `frontmatter/` | YAML metadata quality | Skill |
| `content/` | Body content (duplicates, references, budget) | Skill |
| `quality/` | Instruction effectiveness (hedging, redundancy, placeholders) | Skill |
| `security/` | Credential access, prompt injection (see note below) | Skill |
| `commands/` | Command-specific checks | Command |
| `claude_md/` | System instruction checks (CLAUDE.md, GEMINI.md, AGENTS.md, .cursorrules) | CLAUDE_MD |
| `mcp/` | MCP configuration validation | MCP_CONFIG |
| `hooks/` | Hook structure, safety, and script boundary | Hooks |
| `agents/` | Agent definition checks | Agent |
| `harness/` | Pipeline agent harness definitions (fullsend `harness/*.yaml`) | Harness |

A rule that checks the same thing on several component types takes a tuple `target_type=(ComponentType.SKILL, ComponentType.COMMAND, ComponentType.AGENT)` and reads whichever component the context holds (see `security/_shared.extract_component_texts`); do not write one class per type.

Every rule declares an **effect** on `RuleMeta` (`block`, `policy`, `signal`, `advice`; see [`docs/rule-taxonomy.md`](docs/rule-taxonomy.md)). Which commands run the rule follows from the effect and the tier, never from a hand-maintained list. A `block` or `policy` rule must be decidable from the files and start at `tier="provisional"`; a heuristic is `signal` or `advice` and stays `advisory`. `tests/test_rules_8_0.py` enforces both.

**Security rules and bandit false positives:** Rules in `security/` intentionally contain attack signatures (suspicious paths like `/tmp`, bidi control characters, `urlopen` calls to vulnerability databases, shell patterns) because that is how they detect those patterns in other codebases. Bandit will flag these lines as findings. Add inline `# nosec BXXX` annotations (with a brief explanatory comment) on any line that bandit would flag. Use the specific bandit rule ID (e.g., `# nosec B108  # detection pattern, not real /tmp usage`) rather than a bare `# nosec`. Run `bandit -r src/` locally before committing to verify no unannotated findings remain.

### 2. Follow the pattern

Every rule has the same shape. Here's the minimal template:

```python
from __future__ import annotations

from harness_eval.core.types import ComponentType
from harness_eval.inspection.types import (
    Location,
    ReportDescriptor,
    RuleCategory,
    RuleContext,
    RuleMeta,
    Severity,
)


class MyNewRule:
    meta = RuleMeta(
        id="category/rule-name",  # unique, kebab-case
        default_severity=Severity.WARNING,  # or ERROR, INFO
        fixable=False,
        description="One sentence about what this checks",
        category=RuleCategory.CONTENT,  # match the folder
        messages={
            "message_id": "What to tell the user: {{variable}}",
        },
        target_type=ComponentType.SKILL,  # what component this applies to
        tools=None,  # None = all tools; ("claude",) = Claude Code only; ("cursor",) = Cursor only
    )

    def create(self, context: RuleContext) -> None:
        # Access the component via context.skill, context.command,
        # context.claude_md, context.hooks, or context.agent
        # Use context.source_tool ("claude", "cursor", or None) for tool-specific behavior
        skill = context.skill
        if not skill.raw_content:
            return

        # Check something, report if it fails
        if some_condition:
            context.report(
                ReportDescriptor(
                    message_id="message_id",
                    data={"variable": "value"},
                    location=Location(file=skill.skill_md_path, start_line=1),
                )
            )
```

Look at existing rules for real examples. `commands/shadows_builtin.py` is a simple one. `security/no_prompt_injection.py` is a complex one.

### 3. Register the rule

Add your class to `src/harness_eval/inspection/rules/__init__.py`:

1. Add the import (alphabetical within its section)
2. Add the class to the `for rule_cls in [...]` list

`recommended` and `strict` pick the new rule up from the registry automatically
(`default_severity`, unless you add an override in `RECOMMENDED_OVERRIDES` /
`STRICT_OVERRIDES`). The command rule sets (`autonomy_rules`, `gate_rules`,
`security_rules`, `lint_rules` in `config/presets.py`) are derived from
`effect` and `tier`; there is nothing to add there.

### 4. Update the counts

Run `uv run scripts/gen_rules_reference.py` (effect, tier and scope tables, the
autonomy rule table, the tool applicability matrix, and the discovery table),
then update the rule count in all files that reference it:
- `README.md` (the badge and the intro)
- `CLAUDE.md` (the project structure line mentioning rule count)
- `skills/lint/SKILL.md` (the description field)
- `skills/review/report-format.md` (the lint description)
- `commands/harness-lint.md` (the description field)
- `.cursor/commands/harness-lint.md` (the description)
- `.claude-plugin/marketplace.json` (the plugin description)

## Custom YAML rules

Drop `.yaml` files in `.harness-eval/rules/` of a project. `harness-lint` loads them only with `--rules-from-target`. `harness-gate` and `harness-security` never load target YAML (regexes from an audited tree run in-process). Target rules are loaded into a scan-local catalog. Nested-quantifier and overlong regexes are skipped. For AST or cross-component checks, write a Python rule instead.

Installed Python packages can provide trusted third-party rules through the
`harness_eval.rules` entry-point group. The entry point may reference a Rule
instance, a Rule class (instantiated with no arguments), or a callable that
accepts a `RuleCatalog`. Anything else is rejected, and a plugin that raises
while loading is logged and skipped. Installed packages already run code in
the interpreter, which is why they are trusted; target repositories must use
YAML and are never imported as Python code.

### 5. Add tests

At minimum, add to `tests/`:
- One test where the rule fires
- One test where it doesn't fire on clean input

### 6. Cross-component state

If your rule needs to compare across components (like duplicate detection compares all skills to each other), use `context.artifacts.rule_state` instead of module-level variables:

```python
STATE_KEY = "my-rule/state"


def create(self, context: RuleContext) -> None:
    state = context.artifacts.rule_state.setdefault(STATE_KEY, {"seen": {}})
    # use state instead of module-level dicts
```

`context.artifacts` is a typed view over `context.scan_state` (the same dict): `project_root`, `component_graph`, and `component_index` are typed accessors, and `mark_once(key)` is the idiom for a setup-wide rule that must run once per scan. Rules that read `scan_state` directly keep working.

## Adding support for a new AI assistant

The discovery layer uses per-tool discoverer classes in `src/harness_eval/core/discoverers/`. To add a new assistant:

### 1. Create a discoverer class

Create `src/harness_eval/core/discoverers/my_tool.py` that subclasses `ToolDiscoverer` from `base.py`. Implement:
- `tool_name` (display name, e.g., "My Tool")
- `source_tool` (short identifier for `ParsedComponent.source_tool`, e.g., "mytool")
- `discovery_summary` (recommended; backtick-quoted paths this discoverer checks, used to auto-generate the discovery table in `docs/what-it-checks.md`; defaults to empty string if not overridden)
- `detect(root)` (return True if the tool's files exist)
- `source_entries` (preferred; a tuple of `SourceEntry` rows that
  declare the files this discoverer handles — the base class derives
  both `discover()` and `collect_paths()` from this table
  automatically)

For cases the declarative table cannot express (e.g. a file that
produces multiple component types, or user-config-dir lookups),
override the `_extra_collect_paths()` and `_extra_discover()` hooks.

If the declarative table is insufficient for the entire discoverer,
override `discover(root)` and `collect_paths(root)` directly instead.

Use `parse_file()` from `base.py` to create components. Map files to existing `ComponentType` values (SKILL, COMMAND, AGENT, CLAUDE_MD, HOOKS, MCP_CONFIG).

### 2. Register the discoverer

Add your class to `src/harness_eval/core/discoverers/registry.py` in the `DISCOVERERS` list.

### 3. Add discovery paths

Add the tool's file paths as `SourceEntry` rows in the `source_entries`
property. The declarative table drives both `discover()` and
`collect_paths()`, so the collect/discover superset invariant is
enforced by construction. Fingerprints, watch mode, and scan limits all
consume the shared inventory in `src/harness_eval/core/inventory.py`;
there is no separate fingerprint pattern list to maintain.

If the discoverer overrides `discover()` and `collect_paths()` directly
instead, `collect_paths()` must be a **superset** of the files
`discover()` returns components for. A file that discovery reads but
the inventory omits is read without counting against the scan limits,
and editing it does not change the setup fingerprint.
`test_inventory_covers_every_component` fails if the two drift apart.

### 4. Add test fixtures

Create `tests/fixtures/sample-mytool-setup/` with representative config files and write tests verifying discovery, source_tool attribution, and tool detection.

### 5. Add a corpus fixture

Add a fixture to `tests/fixtures/corpus/` and regenerate snapshots:

```bash
uv run python scripts/update_corpus_snapshots.py
```

### 6. Update docs

- Implement `discovery_summary` on the discoverer (the discovery table in `docs/what-it-checks.md` is auto-generated from it; run `uv run scripts/gen_rules_reference.py` to regenerate)
- Add an abbreviation to `docs/rules-reference.md`
- Add the tool to the intro line in `README.md`

## Proposing new features

Open a [GitHub Issue](https://github.com/redhat-community-ai-tools/harness-eval/issues) describing the problem and proposed solution. Feature discussions happen on issues, not in the codebase.

## PR guidelines

- One logical change per PR.
- Run `uv run ruff format src/ tests/ && uv run ruff check src/ tests/ && uv run pytest tests/ -q` before committing.
- PR title should describe what changed, not how (e.g., "Add shadows-builtin rule" not "Add new file and update init").
- If adding a rule, include the test in the same PR.

## Project conventions

- **Python:** 3.11+, managed with `uv`
- **Linting:** ruff (select E, F, I, UP, B, SIM)
- **Type checking:** mypy strict
- **Data classes:** frozen dataclasses for domain objects, Pydantic for config
- **CLI:** Click command groups
- **Tests:** pytest, fixtures in `tests/fixtures/`
- **Line length:** 100 characters
