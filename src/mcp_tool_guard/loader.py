"""Loaders for standard MCP ``tools/list`` JSON payloads."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .models import MCPToolDefinition


def parse_tools_list_payload(
    data: Any,
    *,
    default_server: str = "default",
) -> list[MCPToolDefinition]:
    """Parse standard MCP ``tools/list`` JSON shapes into ``MCPToolDefinition`` objects.

    Supported shapes:
      1. Standard MCP result object: ``{"tools": [...]}`` (optional ``"server"`` field)
      2. JSON-RPC 2.0 response envelope: ``{"jsonrpc": "2.0", "result": {"tools": [...]}}``
      3. Bare JSON array of tool objects: ``[{"name": ...}, ...]``
      4. Multi-server bundle: ``{"servers": {"github": {"tools": [...]}, ...}}``
    """
    server = default_server.strip()
    if not server:
        raise ValueError("default_server must be non-empty")

    if isinstance(data, list):
        return [
            MCPToolDefinition.from_mcp_dict(item, server_name=server)
            for item in data
        ]

    if not isinstance(data, Mapping):
        raise ValueError("MCP tools/list JSON must be an object or array of tools")

    if "servers" in data and isinstance(data["servers"], Mapping):
        tools: list[MCPToolDefinition] = []
        for srv_name, srv_payload in data["servers"].items():
            srv_str = str(srv_name).strip()
            if not srv_str:
                raise ValueError("server name in 'servers' map must be non-empty")
            if isinstance(srv_payload, Mapping) and "tools" in srv_payload:
                raw_tools = srv_payload["tools"]
            elif isinstance(srv_payload, list):
                raw_tools = srv_payload
            else:
                raise ValueError(
                    f"server '{srv_str}' entry must be a tool array or object with 'tools'"
                )
            if not isinstance(raw_tools, list):
                raise ValueError(f"server '{srv_str}' tools field must be a list")
            for item in raw_tools:
                tools.append(MCPToolDefinition.from_mcp_dict(item, server_name=srv_str))
        return tools

    resolved_server = str(data.get("server") or data.get("server_name") or server).strip()
    if not resolved_server:
        resolved_server = server

    if "result" in data and isinstance(data["result"], Mapping):
        inner = data["result"]
        if "tools" in inner and isinstance(inner["tools"], list):
            return [
                MCPToolDefinition.from_mcp_dict(item, server_name=resolved_server)
                for item in inner["tools"]
            ]

    if "tools" in data and isinstance(data["tools"], list):
        return [
            MCPToolDefinition.from_mcp_dict(item, server_name=resolved_server)
            for item in data["tools"]
        ]

    raise ValueError(
        "Unrecognized MCP tools/list JSON format; expected {'tools': [...]}, "
        "JSON-RPC {'result': {'tools': [...]}}, {'servers': {...}}, or a tool array"
    )


def load_tools_list_file(
    path: str | Path,
    *,
    default_server: str = "default",
) -> list[MCPToolDefinition]:
    """Read and parse a JSON file containing an MCP ``tools/list`` payload."""
    raw_text = Path(path).read_text(encoding="utf-8")
    data = json.loads(raw_text)
    return parse_tools_list_payload(data, default_server=default_server)
