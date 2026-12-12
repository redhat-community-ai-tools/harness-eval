# harness-eval

AI agent setup evaluation tool. See [`README.md`](README.md) for usage, features, and installation.

## Development

- Python 3.11+, managed with `uv`
- Run tests: `uv run pytest`
- Lint: `uv run ruff check src/ tests/`
- Format: `uv run ruff format src/ tests/`
- Format check (dry run): `uv run ruff format --check src/ tests/`
- Type check: `uv run mypy src/`
- See [`CONTRIBUTING.md`](CONTRIBUTING.md) for adding rules, plans, and PRs
- See [`CHANGELOG.md`](CHANGELOG.md) for release history

## Test matrix

CI runs tests with two dependency sets: `core` (`uv sync --extra dev`, no
tiktoken) and `full` (`uv sync --all-extras`, includes tiktoken), each on
Python 3.11, 3.12, 3.13 and 3.14 on Linux; `core` also runs on Windows
(Python 3.12). `count_tokens()`
returns `len(text) // 4` without tiktoken and actual BPE counts with
it — for simple English text, BPE typically returns fewer tokens than
chars/4. When writing tests with token-count assertions, use
multipliers that exceed thresholds under both tokenizers (2–3x margin
recommended).

## Changelog

Every PR that adds a feature, fixes a bug, or changes behavior must include
a CHANGELOG.md entry under `[Unreleased]`. Changes to CLAUDE.md conventions,
CI configuration, or other non-user-facing documentation do not need a
CHANGELOG entry. Add it in the appropriate subsection (Added, Changed, Fixed,
Removed). One line per change. Soft-wrap long entries at ~80 characters with
a 2-space continuation indent to match the existing style.

To reduce merge conflicts when multiple PRs are open, append new entries at the end of the appropriate subsection (just before the next `###` header or the next `## [version]` heading), not at the top.

To cut a release: `uv run scripts/release.py minor` (or `patch`/`major`). This moves unreleased entries to a dated version, bumps pyproject.toml, commits, and tags.

## Before committing

The CI runs 8 jobs: actionlint, lint (includes ruff + mypy), test (a matrix: Python 3.11-3.14 on Linux with the core and the full dependency set, plus Python 3.12 on Windows with the core set), coverage (combines the data of every test leg and fails under 70%), changelog, dogfood (autonomy, gate, security, lint), corpus, and docs. All must pass. Run this before committing:

```bash
uv run ruff format src/ tests/ && uv run ruff check src/ tests/ && uv run pytest tests/ -q
uv run mypy src/                                            # strict type check; blocks the lint job
uv run harness-eval harness-autonomy . --exclude "demo/**"                  # decidable rules only; exit 1 FAIL, 2 REVIEW_REQUIRED, 64 usage error, 70 internal error
uv run harness-eval harness-security . --fail-on-error --exclude "demo/**"  # security gate: errors block (warnings are informational)
uv run harness-eval harness-gate . --exclude "demo/**"                      # validated block rules; exits 1 on errors and warnings
uv run harness-eval harness-lint . --fail-on-error --exclude "demo/**"      # structural errors block, advisory findings do not
uv run scripts/sync_commands.py --check                     # verify commands/ matches .cursor/commands/ source
```

The most common CI failure is forgetting `ruff format`. `mypy` runs in strict mode and is blocking: new code needs full type annotations. The security gate blocks on errors (`--fail-on-error`); warnings are informational. `harness-autonomy` and `harness-gate` are the integrity gates. `demo/` holds deliberately broken examples, so the self-scan excludes it.

## Project structure

- `src/harness_eval/` - main package
  - `cli/` - Click CLI package (`autonomy.py`, `gate.py`, `security.py`, `lint.py`, `review.py`, `doctor.py`, `baseline.py`, `rules.py`; `_target.py` resolves a URL or zip target)
  - `config/` - severity presets (recommended/strict) and the effect-derived rule sets each command runs
  - `core/` - setup discovery, fingerprinting, component types; `remote.py` fetches URL and zip targets safely
    - `discoverers/` - per-tool discoverer classes (`ToolDiscoverer` ABC); add new assistants here
  - `inspection/` - static analysis: parsers, lint engine, 101 rules, suppression, auto-fix
    - `rules/security/_shared.py` - shared scanning logic used by security rules across component types
    - `harness_formats/` - per-format mappers (one per `source_tool`) into the normalized pipeline-harness model consumed by `rules/harness/`
  - `rubric/` - LLM-based issue detection; prompts in `rubric/prompts/`
  - `analysis/` - system-level analysis (budget, triggers, dependencies, context utilization)
  - `output/` - report generation (terminal + JSON)
  - `utils/` - token counting, TF-IDF similarity, frontmatter parsing, LLM client, path safety
  - `data/` - versioned JSON data files (builtins, tautological patterns) for knowledge that decays
- `skills/` - plugin skills with SKILL.md + rubric files + scripts
- `demo/` - hands-on demo for `harness-lint` and `harness-security`: example skills and setups (some broken on purpose) and their saved results
- `tests/` - pytest test suite with fixtures

## Conventions

- Use `uv run` for all commands
- Frozen dataclasses for domain objects, Pydantic for config
- CLI uses Click command groups
- Plugin skills call Python scripts that use the same engine as the CLI
- Cross-component state in rules uses `context.scan_state`, not module-level variables
- Tests go in `tests/` mirroring the source structure
- LLM prompts live in `src/harness_eval/rubric/prompts/` as markdown files, not inline strings
- Every rule declares `effect` (block/policy/signal/advice) and `tier`; commands select rules from those two fields (`config/presets.py`), never from hand lists. A rule that applies to several component types uses a tuple `target_type`.
- YARA and CVE rules only run in `harness-security`, never in lint, gate or autonomy
- Prefer `pathlib` (`Path`, `PurePath`) over `os.path` for path operations
  (suffix, stem, parent, joining). The `os.path` module should only appear
  in legacy code or when pathlib lacks an equivalent.
- In test assertions that check file paths, do not use `str.endswith()`
  or string comparison with hardcoded `/` separators — these fail on
  Windows, where CI also runs the tests. Compare `Path(p).parts[-N:]` or
  `Path(p).as_posix()` instead. See
  `tests/inspection/rules/claude_md/test_references_nonexistent_command.py`
  for the pattern.
- Rules that resolve file paths from user content must use `safe_join()` from `utils.paths` to prevent path traversal; never join untrusted paths with raw `/` or `Path()`
- CLI commands that support `--format json` or `--format sarif` must not print free-form text to stdout in those modes. All user-facing messages (hints, summaries, progress) go to stderr or are gated behind `fmt == "terminal"`. Structured output formats must be a single valid JSON or SARIF document parseable by `json.load()`. When adding CLI output, verify structured formats remain parseable (see `TestLintJsonOutputParseable` for the pattern).
- Security detection rules in `src/harness_eval/inspection/rules/security/` intentionally contain attack signatures (suspicious paths, bidi characters, URL calls, shell patterns) as part of their detection logic. When writing or modifying these rules, add inline `# nosec BXXX` annotations (with a brief comment) on any line bandit would flag. Use the specific rule ID (e.g., `B108`, `B310`, `B603`) rather than a bare `# nosec`. Run `bandit -r src/` locally to verify no unannotated findings remain.
- Name the encoding for every text file (`read_text(encoding="utf-8")`, `write_text(..., encoding="utf-8")`, `open(..., encoding="utf-8")`): the default is the locale code page on Windows, where CI also runs the tests. See `tests/test_text_encoding.py` for the CI gate.
- Heavy dependencies (`numpy`, `scipy`, `scikit-learn`) must NOT be imported at module level — they add ~0.8 s to CLI startup (#140). Import them inside the functions that use them. Use `TYPE_CHECKING` guards for type annotations. See `utils/similarity.py` for the pattern and `tests/test_lazy_imports.py` for the CI gate.
