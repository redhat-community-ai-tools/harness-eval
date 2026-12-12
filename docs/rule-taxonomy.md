# Rule taxonomy

Every rule is classified on three independent axes: its **effect** (what a
finding means for the person reading it), its **evidence class** (how far the
rule has been validated) and its **analysis scope** (how much of the setup the
rule must see). The axes are recorded on `RuleMeta` (`effect`, `tier` and
`scope`) and are the single source of truth; the tables in
[`rules-reference.md`](rules-reference.md) and the counts below are generated
from them by `scripts/gen_rules_reference.py`.

## In plain words

Every rule carries three labels.

**Effect: what kind of finding is it?** This is the label that matters day to
day, because it decides which command runs the rule.

- `block`: something is broken, and the tool can prove it from the files. A
  hook runs a script that does not exist. Fix it.
- `policy`: nothing is broken, but a person should agree to it. Permission
  prompts are switched off. Decide, and write the decision down.
- `signal`: something looks suspicious, and the tool may be wrong. A sentence
  reads like a hidden instruction. Read it and judge.
- `advice`: it works, and it could be better. A skill is very long. Nothing
  ever fails because of advice.

**Tier: how well tested is the rule?** `gating` rules have been checked
against many real repositories and were right at least 97% of the time, or
they report a plain fact. `provisional` rules have shown no false alarms so
far but have not been seen often enough. `advisory` is every rule that
guesses.

**Scope: how much does the rule need to read?** One file (`FILE`), one file
plus the disk (`FILE_FS`), two components side by side (`PAIRWISE`), or the
whole setup (`SETUP`).

Severity (`error`, `warning`, `info`) is a fourth, separate thing: it says how
loud a finding is. The presets `recommended` (the default) and `strict` change
severities. They never change which rules run.

## How many rules carry each label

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

## Axis 0: effect

The effect is the one axis the commands select on. It answers "what should a
reader do with this finding?" and is independent of severity.

| Effect | Meaning | Who runs it |
|--------|---------|-------------|
| `block` | A decidable defect in the configuration: a referenced file is missing, a JSON key is duplicated, a frontmatter key is misspelt so the client ignores it, a secret is committed. Nothing to argue about. | `harness-gate` (gating tier), `harness-autonomy` (gating + provisional, as FAIL), `harness-security` (security category only) |
| `policy` | A decidable fact whose acceptability is a trust decision: permission prompts disabled, a wildcard Bash grant, a floating container image. | `harness-autonomy` (as REVIEW_REQUIRED unless a trusted policy file accepts it), `harness-security` |
| `signal` | A heuristic match: a text pattern, a taint flow, an AST or YARA signature. A claim for a reader, not a verdict. | `harness-security` only |
| `advice` | Quality and style: vague descriptions, redundant guidance, token budget. | `harness-lint` |

Two invariants are tested: a `signal` or `advice` rule is always `advisory`
tier, and a `block` or `policy` rule is `gating` or `provisional`. So the
autonomy set is exactly "decidable and corpus-passed", by construction.

The effect is not the severity. A `block` rule can default to `warning`
(`hooks/valid-structure`) and a `signal` rule to `error`
(`security/reverse-shell`); severity says how loud, effect says what kind.

Machine-readable findings preserve `message_id`, `rule_effect` and, when
known, `source_tool`. `rule_effect` is the rule's classification, not proof
that a particular report blocks execution. For example, `frontmatter/format-valid`
emits INFO portability observations as well as higher-severity format findings;
the gate and autonomy commands do not block on INFO. An ERROR from a `signal`
rule is still a heuristic, not a confirmed vulnerability. Consumers should
retain both axes and the message identity rather than infer meaning from
severity or rendered message text alone. Requirements of a file-format standard
must also be distinguished from the behavior of a particular client.

`mcp/unpinned-package` inspects literal launch selectors, not installed packages,
registry metadata or execution. npm selectors must name an exact version;
Python selectors must name an exact version or a full Git commit. Docker
references with an explicit non-latest tag are accepted by this rule, but tags
can move: only a content digest identifies immutable image content. Local paths,
bare project-managed npm dependencies and offline npm invocations are outside
this rule's remote-selector warning; their omission is not evidence of a
verified installation or lockfile. A scan with no report is not a certificate
of dependency reproducibility or safety.

## Axis 1: evidence class (tier)

A rule's evidence is either **structural** or **heuristic**.

- **Structural rules** are decidable from the files themselves. "This `.mcp.json`
  pins no version", "this referenced file does not exist on disk", "these two
  `allow` grants contradict a `deny`" are facts, not opinions. A structural rule
  can be promoted to a validated tier once the corpus study shows it is right in
  practice, or placed at gating when the condition is a filesystem or parse fact
  (missing file, duplicate JSON key, committed secret-named file, broken
  `@import`) rather than a precision estimate.
- **Heuristic rules** are judgments about prose: whether a description is vague,
  whether guidance is redundant, whether an instruction hedges. There is no
  ground truth in the file, only a signal, so heuristic rules are **always
  advisory** and never gate.

Structural rules carry one of three tiers:

- **gating** — safe to block a build on. `harness-gate` runs exactly the block rules of this set.
  Two ways in: corpus-validated at **>=97% precision on >=50 re-derived
  findings** plus a consequence review, or a decidable FILE/FILE_FS integrity
  check whose finding is a fact about the tree.
- **provisional** — zero false positives observed on the corpus, but on fewer
  than 50 findings, so precision is not yet established at the gating bar. Run
  them with `harness-gate --include-provisional` when you want an early signal.
- **advisory** — everything else, including every heuristic rule. Reported, never
  gated.

The gating and provisional sets are pinned by `tests/test_rule_taxonomy.py`, so a
tier change is a deliberate, reviewed edit. The `recommended` and `strict`
presets are derived from the same registry: every rule starts at
`RuleMeta.default_severity`, then a small override map turns extras off or
changes severity. A test requires every gating-tier ID to be present and not
`"off"` in `recommended`, so those rules cannot silently drop out of default
lint.

## Axis 2: analysis scope

Scope records how much context a rule needs. It is what a per-file linter
fundamentally cannot fake.

| Scope | Needs | Example |
|-------|-------|---------|
| `FILE` | One component's text or one settings/MCP file | `mcp/unpinned-package` reads a single `.mcp.json` server spec. |
| `FILE_FS` | That file **plus** the filesystem around it | `claude-md/include-exists` resolves an `@import` and checks the target exists on disk. |
| `PAIRWISE` | **Two** components compared against each other | `content/duplicate-detection` flags two skills that are near-copies. |
| `SETUP` | The **whole** component graph or an aggregate | `cross/duplicate-skill-id` needs every skill in the setup to know an id is ambiguous. |

A per-file scanner sees one file at a time with no memory of the others, so it
can decide `FILE` and `FILE_FS` rules but is **structurally blind to `PAIRWISE`
and `SETUP` classes**: it can never notice that two skills duplicate each other,
that two skills share an id, or that a credential flows from one component to a
network sink in another, because those findings only exist in the relationships
*between* files. Building the cross-component graph is the reason harness-eval
exists.

## Promotion criteria

A structural rule that needs corpus evidence is promoted to **gating** when the
validation pipeline in the `harness-eval-experiments` repository shows both:

1. **>=97% precision on >=50 re-derived findings** — each candidate finding is
   independently re-derived at the repository's pinned commit by a check written
   without reference to the rule's implementation, and at least 50 such findings
   confirm at 97% or better.
2. **A consequence review** — the confirmed findings represent real problems
   (broken portability, a committed secret, a dead grant), not technically-true
   trivia.

Rules that clear the precision bar but on too few findings sit at **provisional**
until enough evidence accumulates. Decidable integrity checks (missing file,
duplicate JSON key, committed secret, broken import) may also sit at **gating**
without waiting on that sample size. Rules whose evidence is linguistic never
leave **advisory**.
