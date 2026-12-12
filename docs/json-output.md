# JSON output

`--format json` is the interface for scripts and policy engines. Every JSON
document that is an object starts with a `schema_version`, and every JSON
output has a published [JSON Schema](https://json-schema.org/) (draft 2020-12)
that ships inside the package.

```json
{
  "schema_version": "1.0",
  "command": "harness-autonomy",
  "verdict": "PASS",
  "exit_code": 0
}
```

(Shortened; the schema lists every field.)

## What is versioned

| Output | Shape | `schema_version` | Schema |
|--------|-------|------------------|--------|
| `harness-autonomy --format json` | object | yes | [`harness-autonomy`](../src/harness_eval/data/schemas/harness-autonomy.schema.json) |
| `harness-security --format json` | object | yes | [`harness-security`](../src/harness_eval/data/schemas/harness-security.schema.json) |
| `harness-lint --format json` (directory, URL or zip target, and single file) | object | yes | [`harness-lint`](../src/harness_eval/data/schemas/harness-lint.schema.json) |
| `harness-lint --report-card FILE` | object | yes | [`report-card`](../src/harness_eval/data/schemas/report-card.schema.json) |
| `harness-review --format json` | object | yes | [`harness-review`](../src/harness_eval/data/schemas/harness-review.schema.json) |
| `harness-gate --format json` | bare array | no | [`harness-gate`](../src/harness_eval/data/schemas/harness-gate.schema.json) |
| `rules --format json` | bare array | no | [`rules`](../src/harness_eval/data/schemas/rules.schema.json) |

`harness-lint` prints one of two objects: a directory report (`setup`,
`budget`, `inspection`, ...) or, when the target is a single file, a file
report (`results`). Its schema describes both.

Not covered:

- **SARIF** (`--format sarif`) follows the SARIF 2.1.0 schema and carries its
  own `$schema` and `version`. The `harnessEval.*` run properties are not part
  of this policy.
- **The baseline file** written by `harness-eval baseline` is an input that
  `--baseline` reads back. It has its own `version` field.
- **`harness-lint --watch --format json`** prints a report after every change,
  between status lines. It is not a single JSON document.
- **Terminal output** is for people and can change in any release.

### The two bare arrays

`harness-gate --format json` prints a list of findings and
`rules --format json` prints a list of rules. A list has no place for a
`schema_version`, and wrapping it in an object would break every script that
reads it today, so both stay as they are and are **unversioned**. Their
schemas describe the current shape of each entry, and the test suite fails if
the shape changes, but no field in the output tells a consumer which shape it
is reading.

If you need a version marker on gate results, use `harness-gate --format sarif`
(SARIF carries its own version and the harness-eval version) or
`harness-autonomy --format json`, which runs the gate's `block` rules (plus the
provisional-tier ones and the `policy` rules) and reports block findings under
`blocking`.

## Compatibility policy

`schema_version` is `MAJOR.MINOR`. One number covers every versioned document
in the table above, because they share the same finding, metadata and evidence
objects.

**MINOR** is bumped when something is added:

- a new field, at any depth;
- a new optional block (for example the output of a new flag).

A consumer must ignore fields it does not know. The schemas say so: every
object allows additional properties.

**MAJOR** is bumped when a document written for the old version could be
misread:

- a field is removed or renamed;
- a field changes type;
- a field changes meaning;
- a field that was always present becomes optional;
- a value is added to a closed set. The closed sets are the ones a schema
  lists as an `enum`: `verdict`, `exit_code`, `severity`, `rule_effect`,
  `risk_assessment`, `status` and the like.

The schema version is **independent of the package version**.
`metadata.version` is the harness-eval release that produced the document;
`schema_version` is the shape of the document. A MAJOR bump only happens in a
major release of the package. A MINOR bump can ship in any release.

Not part of the contract, and free to change without a bump:

- the wording of `message`, `reason`, `suggestion` and other sentences;
- which rules exist and which findings a setup produces (rules are added,
  retired and re-tuned between releases; see the [changelog](../CHANGELOG.md));
- the keys inside a finding's `data` object, which differ from rule to rule;
- the keys inside `evidence.inventory.limits`;
- the order of keys in an object and the order of entries in a list.

### Reading it

Check the MAJOR and ignore the MINOR:

```python
import json

doc = json.load(open("autonomy.json"))
major = int(doc.get("schema_version", "0.0").split(".")[0])
if major != 1:
    raise SystemExit(f"unsupported harness-eval JSON schema {doc.get('schema_version')}")
```

harness-eval 8.1.0 and earlier print no `schema_version`. Treat a document
without one as unversioned.

## The schemas

The schemas live in the package under `harness_eval/data/schemas/`, so an
installed copy always has the schemas that match its output:

```bash
harness-eval schema                      # list the schemas and the current schema version
harness-eval schema harness-autonomy     # print one
```

From Python: `harness_eval.output.schema.load_schema("harness-autonomy")` and
`harness_eval.output.schema.JSON_SCHEMA_VERSION`.

To validate a report (the `jsonschema` package is not a dependency of
harness-eval; install it yourself):

```bash
harness-eval schema harness-autonomy > autonomy.schema.json
harness-eval harness-autonomy . --format json --output autonomy.json
python -c "
import json, jsonschema
jsonschema.validate(json.load(open('autonomy.json')), json.load(open('autonomy.schema.json')))
"
```

How to read a schema:

- `required` lists the fields that are always present. Every other field is
  conditional, and its `description` says when it appears (for example
  `since` only with `--since REF`, `suppressed` only with
  `--show-suppressed`).
- `schema_version` is declared as any `1.x`: a schema for version 1 accepts
  every later MINOR of version 1.
- Free-form objects (`data`, `evidence.inventory.limits`) are typed as objects
  and nothing more.

## For contributors

A change to what a command prints as JSON is a change to this contract:

1. Update the schema in `src/harness_eval/data/schemas/`.
2. Bump `JSON_SCHEMA_VERSION` in `src/harness_eval/output/schema.py` by the
   rules above, and say so in the changelog entry.

`tests/test_json_schema.py` runs every command over a matrix of targets and
flags and fails in both directions: when the output has a field its schema
does not describe, and when a schema describes a field that no invocation
produces. A new flag that adds a block to the output needs a row in that
matrix.
