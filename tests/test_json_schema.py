"""`--format json` output carries `schema_version` and matches its published schema.

Every document here comes from a real CLI invocation over a matrix of targets
and flags (see `_build_matrix`). The schemas in `src/harness_eval/data/schemas/`
are checked against it in both directions:

- every document validates, and no document has a key its schema does not
  describe, so a field added to the output without a schema change fails here;
- every property a schema describes shows up in at least one document, so a
  schema cannot describe a field the commands never print.

No test touches the network or a real LLM.
"""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from jsonschema import Draft202012Validator, validators

from harness_eval.cli import cli
from harness_eval.core.types import ComponentType
from harness_eval.inspection import secret_verify
from harness_eval.output.schema import (
    JSON_SCHEMA_VERSION,
    SCHEMAS,
    load_schema,
    schema_path,
)

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / "tests" / "fixtures"
DEMO_SETUPS = sorted(p for p in (REPO / "demo" / "setups").iterdir() if p.is_dir())
SAMPLE_SETUPS = sorted(p for p in FIXTURES.iterdir() if p.is_dir() and p.name != "corpus")
SINGLE_FILES = (
    "CLAUDE.md",
    "skills/lint/SKILL.md",
    "commands/harness-lint.md",
    "demo/setups/05-risky-settings/.claude/settings.json",
    "demo/setups/10-risky-mcp/.mcp.json",
    "demo/setups/03-messy-skills/.claude/skills/onboarding/SKILL.md",
)
SCAN_COMMANDS = ("harness-lint", "harness-security", "harness-autonomy", "harness-gate")
# Commands whose JSON is an object and therefore carries `schema_version`.
VERSIONED = (
    "harness-autonomy",
    "harness-lint",
    "harness-review",
    "harness-security",
    "report-card",
)
# Commands whose JSON is a bare array: there is nowhere to put a version.
BARE_ARRAYS = ("harness-gate", "rules")
# `$defs` that several schema files repeat; they must not drift apart.
SHARED_DEFS = (
    "effect",
    "evidence",
    "metadata",
    "rubric_issue",
    "schema_version",
    "severity",
    "since",
    "tier",
    "verification",
)

# Described properties that no invocation in the matrix produces.
# `harness-autonomy` builds `coverage.skipped` from each harness component's
# parsed payload, but the components it is handed are the unparsed ones, so the
# list is always empty today. The schema describes the entries the code would
# write; when that is fixed the matrix starts producing them, the test below
# fails, and these three lines go away.
KNOWN_UNEXERCISED = {
    "harness-autonomy:/properties/coverage/properties/skipped/items/properties/component",
    "harness-autonomy:/properties/coverage/properties/skipped/items/properties/reason",
    "harness-autonomy:/properties/coverage/properties/skipped/items/properties/rules",
}

_SCHEMA_DOCS = {name: load_schema(name) for name in SCHEMAS}
_VALIDATORS = {name: Draft202012Validator(doc) for name, doc in _SCHEMA_DOCS.items()}


@dataclass(frozen=True)
class Doc:
    label: str  # the invocation, for failure messages
    schema: str
    data: Any


def _run(*args: str) -> Any:
    """Invoke the CLI and return stdout parsed as one JSON document."""
    result = CliRunner().invoke(cli, list(args))
    # 0/1/2 are verdicts (pass, findings, review required), not broken invocations.
    assert result.exit_code in (0, 1, 2), f"{' '.join(args)}\n{result.output}"
    return json.loads(result.stdout)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
            "-C",
            str(repo),
            *args,
        ],
        check=True,
        capture_output=True,
    )


def _write_mcp(root: Path, *servers: str, env: dict[str, str] | None = None) -> None:
    root.mkdir(parents=True, exist_ok=True)
    spec: dict[str, Any] = {
        name: {"command": "npx", "args": ["-y", f"{name}-mcp-server"]} for name in servers
    }
    if env:
        spec["svc"] = {"command": "node", "args": ["s.js"], "env": env}
    (root / ".mcp.json").write_text(json.dumps({"mcpServers": spec}))


class _FakeReviewer:
    """Stands in for the LLM client: answers rubric and adjudication prompts."""

    model = "fake-model"
    calls_total = 0
    calls_succeeded = 0

    def __init__(self, *, refuse: bool = False) -> None:
        self.refuse = refuse

    def generate(self, system: str, prompt: str) -> str:
        self.calls_total += 1
        self.calls_succeeded += 1
        if self.refuse:
            return "I can't help with that."
        if "finding_index" in system or "finding_index" in prompt:
            return json.dumps(
                [
                    {"finding_index": 0, "verdict": "FALSE_POSITIVE", "reasoning": "an example"},
                    {"finding_index": 1, "verdict": "DOWNGRADED", "reasoning": "low impact"},
                ]
            )
        # Categories differ per component type; the parser drops the ones
        # that do not apply to the component under review.
        categories = (
            "specificity",
            "instruction_clarity",
            "conciseness",
            "safety",
            "anti_jailbreak",
            "trust_boundary",
            "policy_intent",
        )
        issue = {
            "severity": "warning",
            "description": "Vague instruction",
            "evidence": "line 3",
            "suggestion": "Name the command",
            "impact": "The agent guesses",
        }
        return json.dumps(
            {
                "issues": [{"category": category, **issue} for category in categories],
                "verdict": "REVIEW",
                "summary": "One vague instruction",
            }
        )


def _build_matrix(tmp: Path, mp: pytest.MonkeyPatch) -> Iterator[Doc]:
    def scan(command: str, target: Path | str, *args: str, label: str | None = None) -> Doc:
        name = label or Path(target).name
        return Doc(
            f"{command} {name} {' '.join(args)}".strip(),
            command,
            _run(command, str(target), "--format", "json", *args),
        )

    # 1. Plain directory scans: every demo setup, every sample setup, the
    #    repository itself, an empty directory, and two recursive trees.
    empty = tmp / "empty"
    empty.mkdir()
    for command in SCAN_COMMANDS:
        for target in (*DEMO_SETUPS, *SAMPLE_SETUPS, empty):
            yield scan(command, target)
        yield scan(command, REPO, "--exclude", "demo/**", label="repo")
        yield scan(command, REPO / "demo", "--recursive")
        yield scan(command, FIXTURES, "--recursive")
    for target in (*DEMO_SETUPS, *SAMPLE_SETUPS):
        yield scan("harness-lint", target, "--all", "--preset", "strict")
        yield scan("harness-gate", target, "--include-provisional")

    # 2. Single-file lint (a different document shape).
    for relative in SINGLE_FILES:
        yield scan("harness-lint", REPO / relative, "--all", label=relative)

    # 3. A zip target (the scan root is relabelled).
    archive = tmp / "setup.zip"
    source = REPO / "demo" / "setups" / "03-messy-skills"
    with zipfile.ZipFile(archive, "w") as zf:
        for path in sorted(source.rglob("*")):
            if path.is_file():
                zf.write(path, path.relative_to(source).as_posix())
    yield scan("harness-lint", archive)
    yield scan("harness-security", archive)

    # 4. --baseline.
    leaky = REPO / "demo" / "setups" / "04-leaky-skill"
    baseline = tmp / "baseline.json"
    created = CliRunner().invoke(cli, ["baseline", str(leaky), "--output", str(baseline)])
    assert created.exit_code == 0, created.output
    for command in SCAN_COMMANDS:
        yield scan(command, leaky, "--baseline", str(baseline), label="04-leaky-skill baselined")

    # 5. --since: HEAD has one unpinned MCP server, the working tree adds another.
    repo = tmp / "repo"
    _write_mcp(repo, "one")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    _write_mcp(repo, "one", "two")
    mp.setenv("GIT_CEILING_DIRECTORIES", str(tmp))
    for command in SCAN_COMMANDS:
        yield scan(command, repo, "--since", "HEAD")
    yield scan("harness-lint", repo / ".mcp.json", "--all", "--since", "HEAD", label="file")

    # 6. --show-suppressed: the skill hides its own policy finding.
    suppressing = tmp / "suppressing"
    skill = suppressing / ".claude" / "skills" / "deploy"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: deploy\ndescription: Use when you need to deploy.\n"
        "allowed-tools: Bash\n---\n\n"
        "<!-- evaluator-ignore: content/allowed-tools-auto-approve -->\nDeploy the service.\n"
    )
    for command in ("harness-lint", "harness-security", "harness-autonomy"):
        args = ("--all",) if command == "harness-lint" else ()
        yield scan(command, suppressing, *args)
        yield scan(command, suppressing, "--show-suppressed", *args)
    yield scan("harness-lint", skill / "SKILL.md", "--all", "--show-suppressed", label="file")

    # 7. lint --fix (on a copy) and --report-card.
    fixable = tmp / "fixable"
    shutil.copytree(REPO / "demo" / "setups" / "02-silent-typos", fixable)
    yield scan("harness-lint", fixable, "--all", "--fix")
    shutil.copytree(REPO / "demo" / "setups" / "02-silent-typos", tmp / "fixable-file")
    one_file = tmp / "fixable-file" / ".claude" / "skills" / "pr-review" / "SKILL.md"
    yield scan("harness-lint", one_file, "--all", "--fix", label="file")
    for i, target in enumerate((*DEMO_SETUPS, empty)):
        card = tmp / f"card-{i}.json"
        written = CliRunner().invoke(
            cli, ["harness-lint", str(target), "--all", "--report-card", str(card)]
        )
        assert written.exit_code == 0, written.output
        yield Doc(f"report-card {target.name}", "report-card", json.loads(card.read_text()))

    # 8. autonomy: --policy (waived + refused entries), --compare, --require-components.
    risky = REPO / "demo" / "setups" / "05-risky-settings"
    policy = tmp / "policy.yaml"
    policy.write_text(
        "accept:\n"
        "  - rule: hooks/base-url-override\n"
        "    reason: routed through the corporate gateway\n"
        "  - rule: cross/overpermissive-grants\n"
        "    file: .claude/settings.json\n"
        "    reason: accepted for the demo\n"
        "  - rule: not-a-rule\n"
        "    reason: refused entry\n"
    )
    yield scan("harness-autonomy", risky, "--policy", str(policy), label="05 with policy")
    yield scan("harness-autonomy", risky, "--compare", str(empty), label="05 vs empty")
    yield scan("harness-autonomy", risky, "--compare", str(risky), label="05 vs itself")
    yield scan("harness-autonomy", empty, "--require-components")

    #    A pipeline harness that is one layer of a composed configuration, and
    #    one that inherits from a remote base: the two cases `coverage.skipped`
    #    is meant to list (see KNOWN_UNEXERCISED).
    org_layer = tmp / "org-layer"
    shutil.copytree(FIXTURES / "sample-fullsend-setup", org_layer)
    (org_layer / "config.yaml").write_text("org: example\n")
    yield scan("harness-autonomy", org_layer)
    remote_base = tmp / "remote-base"
    shutil.copytree(FIXTURES / "sample-fullsend-setup", remote_base)
    harness = remote_base / "harness" / "triage.yaml"
    harness.write_text(
        "base: https://example.com/harness/base.yaml\n" + harness.read_text().lstrip("-\n")
    )
    yield scan("harness-autonomy", remote_base)

    # 9. Component types the sample setups lack (rules, output styles, a tool
    #    config), and an agent that names a skill which does not exist.
    extras = tmp / "extras"
    for relative, text in {
        "CLAUDE.md": "# Project\n",
        ".claude/rules/style.md": '---\npaths: ["src/**"]\n---\nUse tabs.\n',
        ".claude/output-styles/terse.md": (
            "---\nname: terse\ndescription: Short answers\n---\nBe terse.\n"
        ),
        ".codex/config.toml": 'model = "example"\n',
        ".claude/agents/helper.md": (
            "---\nname: helper\ndescription: Helps with releases.\n"
            "skills: [release-notes]\n---\nHelp.\n"
        ),
    }.items():
        (extras / relative).parent.mkdir(parents=True, exist_ok=True)
        (extras / relative).write_text(text)
    for command in SCAN_COMMANDS:
        yield scan(command, extras)
    yield scan("harness-lint", extras, "--all")

    # 10. security --verify-secrets, off and on (HTTP replaced).
    secrets = tmp / "secrets"
    _write_mcp(
        secrets,
        env={
            "GITHUB_TOKEN": "ghp_" + "A1b2C3d4E5" * 3 + "F6g7H8",
            "ANTHROPIC_API_KEY": "sk-ant-api03-" + "Kq7Lm2Np9Rs4" * 4,
            "OTHER_TOKEN": "tok_" + "9fK2mQ7xL4pZ8vR1nB6wT3yH5jD0cG",
        },
    )
    mp.setattr(secret_verify, "_http_get", lambda url, headers: 200 if "github" in url else 401)
    yield scan("harness-security", secrets)
    yield scan("harness-security", secrets, "--verify-secrets")

    # 11. LLM paths with a fake client: a readable review and an unreadable one.
    for refuse in (False, True):
        mp.setattr(
            "harness_eval.utils.llm.create_client",
            lambda *a, refuse=refuse, **k: _FakeReviewer(refuse=refuse),
        )
        tag = "unreadable" if refuse else "reviewed"
        for target in (source, leaky, risky, REPO / "demo" / "setups" / "01-clean", empty):
            yield Doc(
                f"harness-review {target.name} ({tag})",
                "harness-review",
                _run("harness-review", str(target), "--format", "json"),
            )
            yield scan("harness-security", target, "--review", label=f"{target.name} ({tag})")

    # 12. The rule listing, whole and filtered.
    for args in ((), ("--effect", "block"), ("--category", "security"), ("--target", "hooks")):
        yield Doc(
            f"rules {' '.join(args)}".strip(), "rules", _run("rules", "--format", "json", *args)
        )


@pytest.fixture(scope="module")
def matrix(tmp_path_factory: pytest.TempPathFactory) -> list[Doc]:
    with pytest.MonkeyPatch.context() as mp:
        return list(_build_matrix(tmp_path_factory.mktemp("schema-matrix"), mp))


def _describe(errors: list[str]) -> str:
    return f"{len(errors)} problem(s):\n" + "\n".join(errors[:25])


# --- the schema files themselves -------------------------------------------------


def test_every_schema_file_is_registered_and_the_other_way_round() -> None:
    on_disk = {p.name for p in schema_path("rules").parent.glob("*.json")}
    assert on_disk == {f"{name}.schema.json" for name in SCHEMAS}
    assert set(SCHEMAS) == set(VERSIONED) | set(BARE_ARRAYS)


@pytest.mark.parametrize("name", sorted(SCHEMAS))
def test_schema_file_is_valid_draft_2020_12(name: str) -> None:
    schema = _SCHEMA_DOCS[name]
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["$id"].endswith(f"/src/harness_eval/data/schemas/{name}.schema.json")
    Draft202012Validator.check_schema(schema)


def _nodes(node: Any, path: str = "") -> Iterator[tuple[str, dict[str, Any]]]:
    """Every subschema under *node*, with its JSON pointer."""
    if not isinstance(node, dict):
        return
    yield path, node
    for key, value in node.items():
        if key in ("properties", "$defs"):  # maps of name -> subschema
            for name, child in value.items():
                yield from _nodes(child, f"{path}/{key}/{name}")
        elif isinstance(value, dict):
            yield from _nodes(value, f"{path}/{key}")
        elif isinstance(value, list):
            for i, child in enumerate(value):
                yield from _nodes(child, f"{path}/{key}/{i}")


@pytest.mark.parametrize("name", sorted(SCHEMAS))
def test_schema_never_forbids_unknown_fields(name: str) -> None:
    """Adding a field is a MINOR change, so no object may close itself."""
    for path, node in _nodes(_SCHEMA_DOCS[name]):
        assert node.get("additionalProperties", True) is not False, path
        assert "unevaluatedProperties" not in node, path
        if "properties" in node:
            # A required key the schema does not describe would be a typo.
            assert set(node.get("required", [])) <= set(node["properties"]), path


def test_shared_definitions_are_identical_across_schema_files() -> None:
    for shared in SHARED_DEFS:
        copies = {
            name: json.dumps(doc["$defs"][shared], sort_keys=True)
            for name, doc in _SCHEMA_DOCS.items()
            if shared in doc.get("$defs", {})
        }
        assert copies, f"no schema defines {shared}"
        assert len(set(copies.values())) == 1, f"{shared} differs between {sorted(copies)}"


def test_enums_match_the_code() -> None:
    from harness_eval.inspection.registry import get_all_rules
    from harness_eval.inspection.types import Severity

    rules = _SCHEMA_DOCS["rules"]
    metas = [r.meta for r in get_all_rules()]
    assert set(rules["$defs"]["severity"]["enum"]) == {s.value for s in Severity}
    assert {m.effect for m in metas} == set(rules["$defs"]["effect"]["enum"])
    assert {m.tier for m in metas} == set(rules["$defs"]["tier"]["enum"])
    assert {m.scope for m in metas} <= set(rules["items"]["properties"]["scope"]["enum"])
    lint = _SCHEMA_DOCS["harness-lint"]["$defs"]["directory_report"]["properties"]
    assert set(lint["inspection"]["properties"]) - {"summary"} <= {t.value for t in ComponentType}


@pytest.mark.parametrize("name", VERSIONED)
def test_versioned_schema_requires_the_marker_and_accepts_any_1_x(name: str) -> None:
    schema = _SCHEMA_DOCS[name]
    roots = [schema["$defs"][r["$ref"].rsplit("/", 1)[1]] for r in schema.get("anyOf", [])]
    for root in roots or [schema]:
        assert "schema_version" in root["required"]
        assert next(iter(root["properties"])) == "schema_version"
    version = Draft202012Validator(schema["$defs"]["schema_version"])
    major = JSON_SCHEMA_VERSION.split(".")[0]
    assert version.is_valid(JSON_SCHEMA_VERSION)
    assert version.is_valid(f"{major}.7")
    assert not version.is_valid(f"{int(major) + 1}.0")
    assert not version.is_valid(major)
    assert not version.is_valid(float(JSON_SCHEMA_VERSION))


def test_schema_version_is_major_dot_minor() -> None:
    major, minor = JSON_SCHEMA_VERSION.split(".")
    assert major.isdigit() and minor.isdigit()


# --- real output against the schemas ---------------------------------------------


def test_matrix_covers_every_schema(matrix: list[Doc]) -> None:
    assert {doc.schema for doc in matrix} == set(SCHEMAS)
    assert len({doc.label for doc in matrix}) == len(matrix), "labels must be unique"


def test_every_document_matches_its_schema(matrix: list[Doc]) -> None:
    errors = [
        f"{doc.label}: {'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message[:300]}"
        for doc in matrix
        for e in _VALIDATORS[doc.schema].iter_errors(doc.data)
    ]
    assert not errors, _describe(errors)


def test_every_object_document_carries_schema_version_first(matrix: list[Doc]) -> None:
    for doc in matrix:
        if doc.schema in VERSIONED:
            assert next(iter(doc.data)) == "schema_version", doc.label
            assert doc.data["schema_version"] == JSON_SCHEMA_VERSION, doc.label
        else:
            # A bare array: wrapping it in an object would break its consumers.
            assert isinstance(doc.data, list), doc.label


def _closed(schema: dict[str, Any]) -> dict[str, Any]:
    """A copy of *schema* in which every described object rejects unknown keys."""
    closed = copy.deepcopy(schema)
    # Objects without `properties` are free-form (`data`, `limits`) or maps of
    # counters, and stay open.
    described = [node for _path, node in _nodes(closed) if "properties" in node]
    for node in described:
        node["additionalProperties"] = False
    for node in described:
        for base in node.pop("allOf", []):  # an extension: fold the closed base in
            target = closed["$defs"][base["$ref"].rsplit("/", 1)[1]]
            node["properties"] = {**copy.deepcopy(target["properties"]), **node["properties"]}
            node["required"] = [*target.get("required", []), *node.get("required", [])]
    return closed


def test_no_document_has_a_field_its_schema_does_not_describe(matrix: list[Doc]) -> None:
    """A new output field must be added to the schema (and bump MINOR)."""
    strict = {name: Draft202012Validator(_closed(doc)) for name, doc in _SCHEMA_DOCS.items()}
    errors = [
        f"{doc.label}: {'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message[:300]}"
        for doc in matrix
        for e in strict[doc.schema].iter_errors(doc.data)
    ]
    assert not errors, _describe(errors)


def test_every_described_property_appears_in_real_output(matrix: list[Doc]) -> None:
    """A schema must not describe a field no command prints."""
    seen: set[tuple[int, str]] = set()
    base = Draft202012Validator.VALIDATORS["properties"]

    def recording(validator: Any, properties: Any, instance: Any, schema: Any) -> Any:
        if isinstance(instance, dict):
            seen.update((id(properties), key) for key in properties if key in instance)
        return base(validator, properties, instance, schema)

    recorder = validators.extend(Draft202012Validator, {"properties": recording})
    for doc in matrix:
        for _ in recorder(_SCHEMA_DOCS[doc.schema]).iter_errors(doc.data):
            pass

    def canonical(name: str, path: str) -> str:
        parts = path.split("/")
        # A shared definition is exercised if any schema file exercises it.
        if len(parts) > 2 and parts[1] == "$defs" and parts[2] in SHARED_DEFS:
            return path
        return f"{name}:{path}"

    declared: dict[str, bool] = {}
    for name, schema in _SCHEMA_DOCS.items():
        for path, node in _nodes(schema):
            for key in node.get("properties", {}):
                label = canonical(name, f"{path}/properties/{key}")
                hit = (id(node["properties"]), key) in seen
                declared[label] = declared.get(label, False) or hit
    assert len(declared) > 150
    never = {label for label, hit in declared.items() if not hit}
    assert not never - KNOWN_UNEXERCISED, _describe(sorted(never - KNOWN_UNEXERCISED))
    assert not KNOWN_UNEXERCISED - never, "now exercised; remove from KNOWN_UNEXERCISED"


def test_baseline_file_is_not_a_report(tmp_path: Path) -> None:
    """The baseline file is an input with its own `version`; it stays as it is."""
    baseline = tmp_path / "baseline.json"
    target = REPO / "demo" / "setups" / "04-leaky-skill"
    result = CliRunner().invoke(cli, ["baseline", str(target), "--output", str(baseline)])
    assert result.exit_code == 0, result.output
    assert set(json.loads(baseline.read_text())) == {"version", "findings"}


# --- the schemas are not vacuous -------------------------------------------------


def _pick(matrix: list[Doc], label: str) -> Any:
    (doc,) = [d for d in matrix if d.label == label]
    return copy.deepcopy(doc.data)


def test_schemas_reject_documents_that_break_the_contract(matrix: list[Doc]) -> None:
    for name in ("harness-lint", "harness-security", "harness-autonomy"):
        doc = _pick(matrix, f"{name} 05-risky-settings")
        validator = _VALIDATORS[name]

        missing = {k: v for k, v in doc.items() if k != "schema_version"}
        assert not validator.is_valid(missing), f"{name}: schema_version is not required"
        next_major = {**doc, "schema_version": "2.0"}
        assert not validator.is_valid(next_major), f"{name}: accepts another MAJOR"
        # MINOR: a later 1.x document with fields this schema has never seen.
        later = {**doc, "schema_version": "1.9", "added_in_a_later_minor": {"x": 1}}
        assert validator.is_valid(later), f"{name}: rejects an additive change"

    autonomy = _VALIDATORS["harness-autonomy"]
    doc = _pick(matrix, "harness-autonomy 05-risky-settings")
    assert doc["policy"], "the fixture no longer produces a policy finding"
    assert not autonomy.is_valid({**doc, "verdict": "MAYBE"})
    assert not autonomy.is_valid({**doc, "blocking": "none"})
    assert not autonomy.is_valid({k: v for k, v in doc.items() if k != "coverage"})
    retyped = copy.deepcopy(doc)
    retyped["policy"][0]["severity"] = "fatal"
    assert not autonomy.is_valid(retyped)
    renamed = copy.deepcopy(doc)
    renamed["policy"][0]["rule_id"] = renamed["policy"][0].pop("rule")
    assert not autonomy.is_valid(renamed)

    security = _pick(matrix, "harness-security 05-risky-settings")
    assert not _VALIDATORS["harness-security"].is_valid({**security, "risk_assessment": "FINE"})
    lint = _pick(matrix, "harness-lint 05-risky-settings")
    lint["inspection"]["summary"]["errors"] = "none"
    assert not _VALIDATORS["harness-lint"].is_valid(lint)
    assert not _VALIDATORS["harness-gate"].is_valid({"findings": []})
    assert not _VALIDATORS["rules"].is_valid([{"id": "x/y"}])


# --- `harness-eval schema` -------------------------------------------------------


@pytest.mark.parametrize("name", sorted(SCHEMAS))
def test_schema_command_prints_the_published_schema(name: str) -> None:
    result = CliRunner().invoke(cli, ["schema", name])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == _SCHEMA_DOCS[name]


def test_schema_command_lists_schemas_and_rejects_unknown_names() -> None:
    listing = CliRunner().invoke(cli, ["schema"])
    assert listing.exit_code == 0, listing.output
    assert JSON_SCHEMA_VERSION in listing.output
    for name in SCHEMAS:
        assert name in listing.output
    assert CliRunner().invoke(cli, ["schema", "no-such-command"]).exit_code == 2
