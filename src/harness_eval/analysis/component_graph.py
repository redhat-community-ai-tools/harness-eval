"""Unified component graph for cross-component security analysis."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from harness_eval.core.types import ComponentType
from harness_eval.data import load_capabilities

if TYPE_CHECKING:
    from harness_eval.inspection.types import (
        ParsedAgent,
        ParsedCommand,
        ParsedHooks,
        ParsedSkill,
    )


@dataclass(frozen=True)
class GraphNode:
    name: str
    component_type: ComponentType
    file_path: str
    allowed_tools: list[str] = field(default_factory=list)
    disallowed_tools: list[str] = field(default_factory=list)
    detected_capabilities: dict[str, list[str]] = field(default_factory=dict)


@dataclass(frozen=True)
class GraphEdge:
    source: str
    target: str
    edge_type: str
    evidence: str = ""
    # Explicit references are parser-backed (frontmatter, tool lists, includes).
    # Inferred references come from free-text mentions; reachability reports
    # them as weaker evidence and callers can exclude them via min_confidence.
    confidence: float = 1.0
    evidence_kind: str = "explicit"


@dataclass
class ComponentGraph:
    nodes: dict[str, GraphNode] = field(default_factory=dict)
    edges: list[GraphEdge] = field(default_factory=list)

    def edges_from(self, node_name: str, *, min_confidence: float = 0.0) -> list[GraphEdge]:
        return [e for e in self.edges if e.source == node_name and e.confidence >= min_confidence]

    def edges_to(self, node_name: str, *, min_confidence: float = 0.0) -> list[GraphEdge]:
        return [e for e in self.edges if e.target == node_name and e.confidence >= min_confidence]

    def reachable_from(self, node_name: str, *, min_confidence: float = 0.0) -> set[str]:
        """Nodes reachable from *node_name*; edges below *min_confidence* are not followed."""
        visited: set[str] = set()
        stack = [node_name]
        while stack:
            current = stack.pop()
            if current in visited:
                continue
            visited.add(current)
            for edge in self.edges_from(current, min_confidence=min_confidence):
                if edge.target not in visited:
                    stack.append(edge.target)
        visited.discard(node_name)
        return visited


def _detect_capabilities_for_dir(
    skill_dir: Path,
    *,
    excludes: tuple[str, ...] = (),
    project_root: Path | str | None = None,
) -> dict[str, list[str]]:
    from harness_eval.inspection._fswalk import iter_files

    caps = load_capabilities()
    cap_patterns = caps.capability_patterns()
    found: dict[str, list[str]] = {}

    for py_file in iter_files(skill_dir, "*.py", excludes=excludes, project_root=project_root):
        try:
            content = py_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for cap, patterns in cap_patterns.items():
            for pat in patterns:
                if pat.search(content):
                    found.setdefault(cap, []).append(py_file.name)
                    break

    for sh_file in iter_files(skill_dir, "*.sh", excludes=excludes, project_root=project_root):
        found.setdefault("shell", []).append(sh_file.name)

    return found


_MCP_TOOL_PATTERN = re.compile(r"mcp__(\w+)__(\w+)")


def _mentions_component(command: str, name: str) -> bool:
    """Match a component name as a token, not as an arbitrary substring."""
    return re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", command) is not None


def _extract_mcp_tool_calls(body: str) -> list[tuple[str, str]]:
    """Extract (server_name, tool_name) from mcp__server__tool patterns."""
    return _MCP_TOOL_PATTERN.findall(body)


def _parse_mcp_config(mcp_path: str) -> dict[str, dict[str, object]]:
    """Parse an MCP config and return {server_name: config_dict}."""
    path = Path(mcp_path)
    if not path.exists():
        return {}
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return {}
    from harness_eval.inspection.rules.mcp._shared import extract_servers, parse_config

    data, _ = parse_config(raw)
    if not isinstance(data, dict):
        return {}

    servers = extract_servers(data)
    if not isinstance(servers, dict):
        return {}
    return {name: cfg for name, cfg in servers.items() if isinstance(cfg, dict)}


def _hook_list(
    hooks: ParsedHooks | Sequence[ParsedHooks] | None,
) -> list[ParsedHooks]:
    if hooks is None:
        return []
    if isinstance(hooks, Sequence):
        return list(hooks)
    return [hooks]


def _mcp_path_list(
    mcp_config_path: str | Sequence[str] | None,
    mcp_config_paths: Sequence[str] | None,
) -> list[str]:
    paths: list[str] = []
    if isinstance(mcp_config_path, str):
        paths.append(mcp_config_path)
    elif mcp_config_path:
        paths.extend(mcp_config_path)
    if mcp_config_paths:
        paths.extend(mcp_config_paths)
    return list(dict.fromkeys(paths))


def build_component_graph(
    all_skills: list[ParsedSkill],
    all_commands: list[ParsedCommand],
    agents: list[ParsedAgent] | None = None,
    hooks: ParsedHooks | Sequence[ParsedHooks] | None = None,
    mcp_config_path: str | Sequence[str] | None = None,
    mcp_config_paths: Sequence[str] | None = None,
    excludes: tuple[str, ...] = (),
    project_root: Path | str | None = None,
) -> ComponentGraph:
    """Build a unified component graph from all discovered components."""
    from harness_eval.inspection.rules.content._skill_refs import extract_references
    from harness_eval.inspection.rules.security._shared import strip_code_blocks

    graph = ComponentGraph()
    agents = agents or []
    skill_names: set[str] = set()
    hook_list = _hook_list(hooks)
    mcp_paths = _mcp_path_list(mcp_config_path, mcp_config_paths)

    for skill in all_skills:
        name = skill.dir_name
        skill_names.add(name)
        skill_dir = Path(skill.dir_path) if skill.dir_path else None
        detected = (
            _detect_capabilities_for_dir(skill_dir, excludes=excludes, project_root=project_root)
            if skill_dir and skill_dir.is_dir()
            else {}
        )

        allowed_tools = skill.frontmatter.get("allowed-tools", [])
        if not isinstance(allowed_tools, list):
            allowed_tools = []

        graph.nodes[name] = GraphNode(
            name=name,
            component_type=ComponentType.SKILL,
            file_path=skill.skill_md_path,
            allowed_tools=allowed_tools,
            detected_capabilities=detected,
        )

    for cmd in all_commands:
        name = cmd.dir_name
        graph.nodes[f"cmd:{name}"] = GraphNode(
            name=name,
            component_type=ComponentType.COMMAND,
            file_path=cmd.command_md_path,
        )
        if cmd.body:
            for ref in extract_references(cmd.body, name):
                if ref in skill_names:
                    graph.edges.append(
                        GraphEdge(
                            source=f"cmd:{name}",
                            target=ref,
                            edge_type="references",
                            evidence=f"command body references {ref}",
                        )
                    )

    for agent in agents:
        name = agent.file_name.removesuffix(".md")
        graph.nodes[f"agent:{name}"] = GraphNode(
            name=name,
            component_type=ComponentType.AGENT,
            file_path=agent.agent_md_path,
            disallowed_tools=agent.disallowed_tools,
            allowed_tools=agent.allowed_tools,
        )

        for skill_name in agent.referenced_skills:
            if skill_name in skill_names:
                graph.edges.append(
                    GraphEdge(
                        source=f"agent:{name}",
                        target=skill_name,
                        edge_type="delegates_to",
                        evidence=f"agent frontmatter skills: {skill_name}",
                    )
                )

        if agent.body:
            for ref in extract_references(agent.body, name):
                if ref in skill_names:
                    graph.edges.append(
                        GraphEdge(
                            source=f"agent:{name}",
                            target=ref,
                            edge_type="references",
                            evidence=f"agent body references {ref}",
                        )
                    )

    for skill in all_skills:
        if skill.body:
            for ref in extract_references(skill.body, skill.dir_name):
                if ref in skill_names and ref != skill.dir_name:
                    graph.edges.append(
                        GraphEdge(
                            source=skill.dir_name,
                            target=ref,
                            edge_type="references",
                            evidence=f"skill body references {ref}",
                        )
                    )

    for parsed_hooks in hook_list:
        node_key = f"hooks:{parsed_hooks.file_path}"
        graph.nodes[node_key] = GraphNode(
            name="hooks",
            component_type=ComponentType.HOOKS,
            file_path=parsed_hooks.file_path,
        )
        for hook in parsed_hooks.hooks:
            cmd = hook.get("command", "")
            if not isinstance(cmd, str):
                continue
            for skill_name in skill_names:
                if _mentions_component(cmd, skill_name):
                    graph.edges.append(
                        GraphEdge(
                            source=node_key,
                            target=skill_name,
                            edge_type="references",
                            evidence=f"hook command mentions {skill_name}",
                            confidence=0.35,
                            evidence_kind="inferred",
                        )
                    )

    for mcp_path in mcp_paths:
        servers = _parse_mcp_config(mcp_path)
        for server_name, _config in servers.items():
            node_key = f"mcp:{server_name}"
            if node_key not in graph.nodes:
                graph.nodes[node_key] = GraphNode(
                    name=server_name,
                    component_type=ComponentType.MCP_CONFIG,
                    file_path=mcp_path,
                )

    if mcp_paths:
        for skill in all_skills:
            if not skill.body:
                continue
            mcp_calls = _extract_mcp_tool_calls(strip_code_blocks(skill.body))
            for server_name, tool_name in mcp_calls:
                server_key = f"mcp:{server_name}"
                if server_key in graph.nodes:
                    graph.edges.append(
                        GraphEdge(
                            source=skill.dir_name,
                            target=server_key,
                            edge_type="uses_mcp",
                            evidence=f"calls mcp__{server_name}__{tool_name}",
                        )
                    )

    return graph
