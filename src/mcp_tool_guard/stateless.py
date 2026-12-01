"""Stateless MCP (2026-07-28) header-vs-payload integrity and multi-replica consensus checks.

The 2026-07-28 Model Context Protocol specification removes stateful sessions
(`Mcp-Session-Id`) and routes stateless HTTP requests using `Mcp-Method` and
`Mcp-Name` headers. That introduces two gateway-layer security risks:

1. Header-vs-payload desync: an API gateway (e.g., Apigee / Cloud Run / Agent
   Gateway) authorizes based on `Mcp-Method` / `Mcp-Name` headers while the
   downstream JSON-RPC payload executes a different method, tool, or batch.
2. Multi-replica split-brain drift: replicas behind a round-robin load balancer
   serve divergent `tools/list` schemas or annotations during a rolling deploy
   or compromised canary rollout.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .canonical import compute_tool_pin_hash
from .models import MCPToolDefinition, PolicyDecision
from .scanner import BIDI_CONTROL_CHARS, ZERO_WIDTH_CHARS, has_unicode_tag_smuggling

# Methods in MCP whose `params.name` must match the `Mcp-Name` routing header.
NAMED_MCP_METHODS: frozenset[str] = frozenset(
    {
        "tools/call",
        "prompts/get",
    }
)


@dataclass(frozen=True)
class StatelessHeaderCheckResult:
    """Result of validating Stateless MCP 2026-07-28 headers against a JSON-RPC body."""

    valid: bool
    decision: PolicyDecision
    header_method: str = ""
    header_name: str = ""
    body_method: str = ""
    body_name: str = ""
    violations: tuple[str, ...] = ()
    reason: str = ""


@dataclass(frozen=True)
class ReplicaConsensusResult:
    """Result of verifying canonical SHA-256 parity across stateless MCP replicas."""

    consistent: bool
    decision: PolicyDecision
    replica_count: int
    tool_count: int
    divergent_tools: tuple[str, ...] = ()
    replica_digests: dict[str, dict[str, str]] | None = None
    missing_by_replica: dict[str, tuple[str, ...]] | None = None
    reason: str = ""


def _extract_header_values(
    headers: Mapping[str, str | Sequence[str]] | Sequence[tuple[str, str]],
    target_lower: str,
) -> list[str]:
    """Collect all values for a header name (case-insensitive) to catch smuggling."""
    values: list[str] = []
    if isinstance(headers, Mapping):
        for k, v in headers.items():
            if str(k).strip().lower() != target_lower:
                continue
            if isinstance(v, str):
                values.append(v)
            elif isinstance(v, Sequence):
                values.extend(str(item) for item in v)
            else:
                values.append(str(v))
    else:
        for k, v in headers:
            if str(k).strip().lower() == target_lower:
                values.append(str(v))
    return values


def _has_unsafe_header_chars(value: str) -> bool:
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return True
    if any(ch in ZERO_WIDTH_CHARS or ch in BIDI_CONTROL_CHARS for ch in value):
        return True
    if has_unicode_tag_smuggling(value):
        return True
    return False


def verify_stateless_request_headers(
    headers: Mapping[str, str | Sequence[str]] | Sequence[tuple[str, str]],
    body: Mapping[str, Any] | str | bytes,
    *,
    require_headers: bool = True,
) -> StatelessHeaderCheckResult:
    """Verify 1:1 consistency between MCP 2026-07-28 headers and JSON-RPC payload.

    Catches:
    - Duplicate `Mcp-Method` or `Mcp-Name` headers (header smuggling)
    - Control characters, CRLF, zero-width, BiDi, or Unicode Tag chars in headers
    - JSON-RPC batch arrays smuggled under a single `Mcp-Method` / `Mcp-Name` header
    - `Mcp-Method != body["method"]`
    - `Mcp-Name != body["params"]["name"]` for named methods (`tools/call`, `prompts/get`)
    - Unexpected `Mcp-Name` supplied for methods that do not target a named entity
    """
    violations: list[str] = []

    method_vals = _extract_header_values(headers, "mcp-method")
    name_vals = _extract_header_values(headers, "mcp-name")

    if len(method_vals) > 1:
        violations.append("DUPLICATE_MCP_METHOD_HEADER")
    if len(name_vals) > 1:
        violations.append("DUPLICATE_MCP_NAME_HEADER")

    header_method = method_vals[0] if method_vals else ""
    header_name = name_vals[0] if name_vals else ""

    if header_method and _has_unsafe_header_chars(header_method):
        violations.append("UNSAFE_CHARS_IN_MCP_METHOD_HEADER")
    if header_name and _has_unsafe_header_chars(header_name):
        violations.append("UNSAFE_CHARS_IN_MCP_NAME_HEADER")

    parsed_body: Any
    if isinstance(body, (str, bytes)):
        try:
            text = body.decode("utf-8") if isinstance(body, bytes) else body
            parsed_body = json.loads(text)
        except (UnicodeDecodeError, json.JSONDecodeError):
            violations.append("INVALID_JSON_BODY")
            return StatelessHeaderCheckResult(
                valid=False,
                decision="denied",
                header_method=header_method,
                header_name=header_name,
                violations=tuple(violations),
                reason="Stateless MCP body is not valid UTF-8 JSON",
            )
    else:
        parsed_body = body

    if isinstance(parsed_body, list):
        violations.append("JSONRPC_BATCH_SMUGGLING_DISALLOWED")
        return StatelessHeaderCheckResult(
            valid=False,
            decision="denied",
            header_method=header_method,
            header_name=header_name,
            violations=tuple(violations),
            reason="JSON-RPC batch arrays cannot be authorized by single stateless MCP headers",
        )

    if not isinstance(parsed_body, Mapping):
        violations.append("NON_OBJECT_JSONRPC_BODY")
        return StatelessHeaderCheckResult(
            valid=False,
            decision="denied",
            header_method=header_method,
            header_name=header_name,
            violations=tuple(violations),
            reason="Stateless MCP JSON-RPC body must be a JSON object",
        )

    raw_body_method = parsed_body.get("method")
    body_method = raw_body_method if isinstance(raw_body_method, str) else ""
    if not body_method:
        violations.append("MISSING_BODY_METHOD")

    params = parsed_body.get("params")
    body_name = ""
    if isinstance(params, Mapping):
        raw_name = params.get("name")
        if isinstance(raw_name, str):
            body_name = raw_name

    if require_headers and not header_method:
        violations.append("MISSING_MCP_METHOD_HEADER")
    elif header_method and body_method and header_method != body_method:
        violations.append("MCP_METHOD_HEADER_BODY_DESYNC")

    if body_method in NAMED_MCP_METHODS:
        if not body_name:
            violations.append("MISSING_BODY_PARAMS_NAME")
        if require_headers and not header_name:
            violations.append("MISSING_MCP_NAME_HEADER")
        elif header_name and body_name and header_name != body_name:
            violations.append("MCP_NAME_HEADER_BODY_DESYNC")
    elif header_name:
        if not body_name or header_name != body_name:
            violations.append("UNEXPECTED_MCP_NAME_HEADER")

    if violations:
        return StatelessHeaderCheckResult(
            valid=False,
            decision="denied",
            header_method=header_method,
            header_name=header_name,
            body_method=body_method,
            body_name=body_name,
            violations=tuple(violations),
            reason=f"Stateless MCP header/body integrity failed: {', '.join(violations)}",
        )

    return StatelessHeaderCheckResult(
        valid=True,
        decision="allowed",
        header_method=header_method,
        header_name=header_name,
        body_method=body_method,
        body_name=body_name,
        violations=(),
        reason="Stateless MCP headers match JSON-RPC body 1:1",
    )


def verify_replica_consensus(
    replica_snapshots: Mapping[str, Sequence[MCPToolDefinition]],
) -> ReplicaConsensusResult:
    """Detect split-brain `tools/list` divergence across stateless replicas.

    Computes canonical SHA-256 digests (`compute_tool_pin_hash`) for every tool
    returned by each replica and flags:
    - Any tool whose canonical digest differs across replicas
    - Any tool present on some replicas but omitted on others
    """
    if not replica_snapshots:
        return ReplicaConsensusResult(
            consistent=False,
            decision="denied",
            replica_count=0,
            tool_count=0,
            reason="No replica snapshots provided",
        )

    replica_digests: dict[str, dict[str, str]] = {}
    all_tool_names: set[str] = set()

    for replica_id, tools in sorted(replica_snapshots.items()):
        per_tool: dict[str, str] = {}
        for tool in tools:
            key = f"{tool.server_name}/{tool.name}"
            per_tool[key] = compute_tool_pin_hash(tool)
            all_tool_names.add(key)
        replica_digests[replica_id] = per_tool

    divergent: list[str] = []
    missing_by_replica: dict[str, tuple[str, ...]] = {}

    for tool_key in sorted(all_tool_names):
        hashes = {
            digests[tool_key]
            for digests in replica_digests.values()
            if tool_key in digests
        }
        if len(hashes) > 1:
            divergent.append(tool_key)

    for replica_id, digests in sorted(replica_digests.items()):
        missing = tuple(sorted(k for k in all_tool_names if k not in digests))
        if missing:
            missing_by_replica[replica_id] = missing
            for m in missing:
                if m not in divergent:
                    divergent.append(m)

    divergent_sorted = tuple(sorted(divergent))
    if divergent_sorted:
        return ReplicaConsensusResult(
            consistent=False,
            decision="human_review",
            replica_count=len(replica_digests),
            tool_count=len(all_tool_names),
            divergent_tools=divergent_sorted,
            replica_digests=replica_digests,
            missing_by_replica=missing_by_replica,
            reason=(
                f"Split-brain drift across {len(replica_digests)} stateless replicas "
                f"for {len(divergent_sorted)} tool(s): {', '.join(divergent_sorted)}"
            ),
        )

    return ReplicaConsensusResult(
        consistent=True,
        decision="allowed",
        replica_count=len(replica_digests),
        tool_count=len(all_tool_names),
        divergent_tools=(),
        replica_digests=replica_digests,
        missing_by_replica={},
        reason=(
            f"All {len(replica_digests)} stateless replicas agree on "
            f"{len(all_tool_names)} tool digest(s)"
        ),
    )
