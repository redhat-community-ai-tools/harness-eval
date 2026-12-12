"""harness-eval schema: print the JSON Schema of a command's JSON output."""

from __future__ import annotations

import click

from harness_eval.cli import cli
from harness_eval.output.schema import JSON_SCHEMA_VERSION, SCHEMAS, schema_path


@cli.command("schema")
@click.argument("name", required=False, type=click.Choice(sorted(SCHEMAS)))
def print_schema(name: str | None) -> None:
    """Print the JSON Schema (draft 2020-12) of a command's --format json
    output. Without NAME, list the schemas. The compatibility policy is in
    docs/json-output.md."""
    if name is None:
        click.echo(f"JSON output schema version: {JSON_SCHEMA_VERSION}")
        for schema_name, what in SCHEMAS.items():
            click.echo(f"  {schema_name:<18} {what}")
        return
    click.echo(schema_path(name).read_text(encoding="utf-8"), nl=False)
