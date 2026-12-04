"""Zero-dependency JSON-RPC 2.0 ``stdio`` MCP server for ``mcp-tool-guard`` (``v0.6.0``).

Exposes 6 strictly read-only MCP & A2A v1.0 security auditing tools over standard
Model Context Protocol ``stdio`` transport with ``0`` external runtime dependencies:

1. ``guard_scan_mcp_tools``     — 5-layer tool-poisoning, prompt-injection & typosquat scan.
2. ``guard_verify_mcp_pins``    — Canonical SHA-256 rug-pull & annotation-loosening drift check.
3. ``a2a_audit_agent_card``     — Local or SSRF-pinned HTTPS AgentCard + JWS/JWKS & v1.0 audit.
4. ``a2a_check_jcs_divergence`` — Cross-SDK RFC 8785 JCS canonicalization divergence detector.
5. ``a2a_scan_lockfiles_sca``   — 11-CVE multi-language A2A SDK & v0.3/v1.0 split-brain scanner.
6. ``guard_audit_mcp_toolbox``  — Google ``mcp-toolbox`` YAML SQL/shell exposure auditor.
"""

from __future__ import annotations

import io
import json
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, BinaryIO

from .a2a_guard import (
    SSRFBlockedError,
    _extract_primary_agent_url,
    audit_agent_card,
    check_cross_sdk_jcs_divergence,
    compute_agent_card_digest,
    derive_well_known_jwks_url,
    fetch_ssrf_safe_https_text,
    normalize_well_known_agent_card_url,
    parse_strict_agent_card_json,
)
from .a2a_sca import A2A_SDK_ADVISORIES, scan_a2a_lockfiles
from .cli import _decision_to_dict
from .guard import MCPToolGuard
from .loader import parse_tools_list_payload
from .scanner import scan_tool_definition
from .toolbox_audit import audit_mcp_toolbox_yaml
from .typosquat import check_server_typosquat

SERVER_NAME = "mcp-tool-guard"
SERVER_VERSION = "0.6.0"

SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2024-11-05"

JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603

_MAX_MESSAGE_BYTES = 8 * 1024 * 1024  # 8 MiB DoS cap per stdio frame


def _readonly_annotations(*, title: str, open_world: bool) -> dict[str, Any]:
    return {
        "title": title,
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": open_world,
    }


MCP_SECURITY_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "guard_scan_mcp_tools",
        "description": (
            "Run the 5-layer MCP tool-poisoning, stealth Unicode smuggling, and server "
            "typosquatting scanner on a local tools.json file path or inline JSON string."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Local file path to an MCP tools/list JSON payload.",
                },
                "tools_json": {
                    "type": "string",
                    "description": "Inline MCP tools/list JSON string (alternative to path).",
                },
                "server": {
                    "type": "string",
                    "description": "Default MCP server name when not embedded in payload.",
                    "default": "default",
                },
                "trusted_servers": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional trusted MCP server names for typosquat checks.",
                },
            },
            "additionalProperties": False,
        },
        "annotations": _readonly_annotations(
            title="5-Layer MCP Tool Poisoning & Typosquat Scanner",
            open_world=False,
        ),
    },
    {
        "name": "guard_verify_mcp_pins",
        "description": (
            "Verify MCP tools/list definitions against a canonical SHA-256 lockfile to detect "
            "rug-pull schema/description mutations and readOnlyHint -> destructiveHint loosening."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "lockfile_path": {
                    "type": "string",
                    "description": "Path to previously pinned mcp-pins.lock.json file.",
                },
                "path": {
                    "type": "string",
                    "description": "Path to current MCP tools/list JSON file.",
                },
                "tools_json": {
                    "type": "string",
                    "description": "Inline current MCP tools/list JSON string.",
                },
                "server": {
                    "type": "string",
                    "description": "Default MCP server name when not embedded in payload.",
                    "default": "default",
                },
                "strict_annotations": {
                    "type": "boolean",
                    "description": "Require human_review when destructiveHint=true.",
                    "default": False,
                },
            },
            "required": ["lockfile_path"],
            "additionalProperties": False,
        },
        "annotations": _readonly_annotations(
            title="MCP Canonical SHA-256 Pin & Rug-Pull Drift Verifier",
            open_world=False,
        ),
    },
    {
        "name": "a2a_audit_agent_card",
        "description": (
            "Audit a local agent-card.json path, inline JSON, or live HTTPS origin "
            "(https://<domain>) over SSRF-safe DNS-pinned sockets with optional auto-JWKS "
            "EdDSA/ES256/HS256 verification and strict A2A v1.0 conformance checks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": (
                        "Local path to agent-card.json OR live HTTPS origin/URL "
                        "(e.g. https://khoaphan.dev)."
                    ),
                },
                "card_json": {
                    "type": "string",
                    "description": "Inline AgentCard JSON string (alternative to target).",
                },
                "auto_jwks": {
                    "type": "boolean",
                    "description": "Fetch /.well-known/jwks.json from HTTPS origin safely.",
                    "default": False,
                },
                "jwks": {
                    "type": "string",
                    "description": "Optional path, HTTPS URL, or inline JSON for RFC 7517 JWKS.",
                },
                "public_key_path": {
                    "type": "string",
                    "description": "Optional local path to a PEM public key file.",
                },
                "hmac_secret_env": {
                    "type": "string",
                    "description": "Optional env var name holding HMAC key for internal HS256.",
                },
                "allow_unsigned": {
                    "type": "boolean",
                    "description": "Allow unsigned AgentCards without flagging A2A_UNSIGNED_CARD.",
                    "default": False,
                },
                "allow_unverified_signature": {
                    "type": "boolean",
                    "description": "Allow structural-only JWS inspection without key material.",
                    "default": False,
                },
                "strict_v1": {
                    "type": "boolean",
                    "description": "Enforce strict A2A v1.0 ACTS schema & reject v0.3 legacy keys.",
                    "default": True,
                },
            },
            "additionalProperties": False,
        },
        "annotations": _readonly_annotations(
            title="A2A v1.0 AgentCard JWS/JWKS & SSRF Security Auditor",
            open_world=True,
        ),
    },
    {
        "name": "a2a_check_jcs_divergence",
        "description": (
            "Detect cross-SDK RFC 8785 JCS canonicalization divergence "
            "(a2aproject/A2A#2122, a2a-js#627, a2a-go#445, S4-REJECT-005) on an AgentCard "
            "JSON file or inline JSON string."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Local file path to agent-card.json.",
                },
                "card_json": {
                    "type": "string",
                    "description": "Inline AgentCard JSON string (alternative to path).",
                },
            },
            "additionalProperties": False,
        },
        "annotations": _readonly_annotations(
            title="Cross-SDK RFC 8785 JCS Canonicalization Divergence Detector",
            open_world=False,
        ),
    },
    {
        "name": "a2a_scan_lockfiles_sca",
        "description": (
            "Scan a project directory or manifest/lockfile for all 11 OSV-verified A2A SDK CVEs "
            "(uv.lock, poetry.lock, requirements*.txt, pyproject.toml, package-lock.json, "
            "pnpm-lock.yaml, go.mod, Cargo.lock, pom.xml) plus v0.3 <-> v1.0 split-brain."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Project directory or manifest/lockfile path to scan.",
                    "default": ".",
                },
                "agent_card_path": {
                    "type": "string",
                    "description": "Optional agent-card.json path for v0.3/v1.0 split-brain check.",
                },
            },
            "additionalProperties": False,
        },
        "annotations": _readonly_annotations(
            title="11-CVE Multi-Language A2A SDK & Split-Brain SCA Scanner",
            open_world=False,
        ),
    },
    {
        "name": "guard_audit_mcp_toolbox",
        "description": (
            "Audit a Google mcp-toolbox tools.yaml file or inline YAML string for SQL template "
            "injection, unauthenticated mutating statements, prompt poisoning, and shell exposure."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Local file path to mcp-toolbox tools.yaml.",
                },
                "yaml_text": {
                    "type": "string",
                    "description": "Inline mcp-toolbox YAML content (alternative to path).",
                },
            },
            "additionalProperties": False,
        },
        "annotations": _readonly_annotations(
            title="MCP Toolbox YAML SQL/Shell Exposure Auditor",
            open_world=False,
        ),
    },
)


def _load_tools_from_args(args: Mapping[str, Any]) -> tuple[str, list[Any]]:
    path_str = str(args.get("path") or "").strip()
    inline_json = str(args.get("tools_json") or "").strip()
    server = str(args.get("server") or "default").strip() or "default"

    if bool(path_str) == bool(inline_json):
        raise ValueError("Provide exactly one of 'path' or 'tools_json'.")

    if path_str:
        p = Path(path_str)
        raw_text = p.read_text(encoding="utf-8")
        source_label = str(p)
    else:
        raw_text = inline_json
        source_label = "<inline:tools_json>"

    data = json.loads(raw_text)
    return source_label, parse_tools_list_payload(data, default_server=server)


def _handle_guard_scan_mcp_tools(args: Mapping[str, Any]) -> dict[str, Any]:
    source_label, tools = _load_tools_from_args(args)
    raw_trusted = args.get("trusted_servers") or ()
    if not isinstance(raw_trusted, Sequence) or isinstance(raw_trusted, (str, bytes)):
        raise ValueError("'trusted_servers' must be an array of server name strings.")
    trusted = tuple(str(s).strip() for s in raw_trusted if str(s).strip())

    results: list[dict[str, Any]] = []
    decision = "allowed"
    for tool in tools:
        typo = check_server_typosquat(tool.server_name, trusted) if trusted else None
        inj = scan_tool_definition(tool)
        status = "CLEAN"
        if inj.detected:
            status = "POISONED"
            decision = "denied"
        elif typo and typo.flagged:
            status = "TYPOSQUAT"
            if decision == "allowed":
                decision = "human_review"

        entry: dict[str, Any] = {
            "server": tool.server_name,
            "tool": tool.name,
            "status": status,
        }
        if inj.detected:
            entry["injection"] = {
                "layer": inj.layer,
                "method": inj.method,
                "source": inj.source,
                "pattern": inj.pattern,
                "score": inj.score,
            }
        if typo and typo.flagged:
            entry["typosquat"] = {
                "matched_trusted_server": typo.matched_trusted_server,
                "reason": typo.reason,
                "edit_distance": typo.edit_distance,
            }
        results.append(entry)

    flagged = sum(1 for r in results if r["status"] != "CLEAN")
    return {
        "tool": "guard_scan_mcp_tools",
        "source": source_label,
        "passed": flagged == 0,
        "decision": decision,
        "total_tools": len(tools),
        "flagged_count": flagged,
        "results": results,
    }


def _handle_guard_verify_mcp_pins(args: Mapping[str, Any]) -> dict[str, Any]:
    lockfile_str = str(args.get("lockfile_path") or "").strip()
    if not lockfile_str:
        raise ValueError("'lockfile_path' is required and must be non-empty.")

    strict_ann = bool(args.get("strict_annotations", False))
    source_label, tools = _load_tools_from_args(args)
    guard = MCPToolGuard.load_lockfile(lockfile_str, strict_annotations=strict_ann)

    results: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    overall = "allowed"

    for tool in tools:
        seen_keys.add((tool.server_name.strip(), tool.name.strip()))
        dec = guard.evaluate_tool(
            tool,
            actor="mcp-server-verify",
            allow_first_sight_pin=False,
        )
        results.append(_decision_to_dict(tool.server_name, tool.name, dec))
        if dec.decision == "denied":
            overall = "denied"
        elif dec.decision == "human_review" and overall == "allowed":
            overall = "human_review"

    default_srv = str(args.get("server") or "default").strip() or "default"
    evaluated_servers = {t.server_name.strip() for t in tools} or {default_srv}
    removed_tools = sorted(
        f"{srv}/{tname}"
        for (srv, tname) in guard.pins
        if srv in evaluated_servers and (srv, tname) not in seen_keys
    )

    return {
        "tool": "guard_verify_mcp_pins",
        "source": source_label,
        "lockfile": str(Path(lockfile_str)),
        "passed": overall == "allowed",
        "decision": overall,
        "total_tools": len(tools),
        "removed_tools": removed_tools,
        "audit_chain_valid": guard.audit.verify_chain()[0],
        "results": results,
    }


def _resolve_jwks_input(
    jwks_raw: str,
    *,
    auto_jwks: bool,
    resolved_source: str,
    card: Mapping[str, Any],
) -> dict[str, Any] | None:
    cleaned = jwks_raw.strip()
    if cleaned and cleaned.lower() != "auto":
        if cleaned.startswith("{"):
            parsed = json.loads(cleaned)
        elif "://" in cleaned:
            raw_jwks = fetch_ssrf_safe_https_text(
                cleaned,
                accept="application/jwk-set+json, application/json",
            )
            parsed = json.loads(raw_jwks)
        else:
            parsed = json.loads(Path(cleaned).read_text(encoding="utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("JWKS payload must be a top-level JSON object.")
        return parsed

    if auto_jwks or cleaned.lower() == "auto":
        origin_ref = (
            resolved_source
            if resolved_source.startswith("https://")
            else _extract_primary_agent_url(card)
        )
        if not origin_ref:
            raise ValueError("Cannot derive /.well-known/jwks.json URL without an HTTPS card URL.")
        jwks_url = derive_well_known_jwks_url(origin_ref)
        raw_jwks = fetch_ssrf_safe_https_text(
            jwks_url,
            accept="application/jwk-set+json, application/json",
        )
        parsed = json.loads(raw_jwks)
        if not isinstance(parsed, dict):
            raise ValueError(f"JWKS JSON at {jwks_url!r} must be a top-level object.")
        return parsed

    return None


def _handle_a2a_audit_agent_card(args: Mapping[str, Any]) -> dict[str, Any]:
    target = str(args.get("target") or "").strip()
    card_json = str(args.get("card_json") or "").strip()
    if bool(target) == bool(card_json):
        raise ValueError("Provide exactly one of 'target' or 'card_json'.")

    if target:
        if "://" in target:
            resolved_source = normalize_well_known_agent_card_url(target)
            raw_text = fetch_ssrf_safe_https_text(resolved_source)
        else:
            p = Path(target)
            resolved_source = str(p)
            raw_text = p.read_text(encoding="utf-8")
    else:
        resolved_source = "<inline:card_json>"
        raw_text = card_json

    card, parse_findings = parse_strict_agent_card_json(raw_text)

    hmac_secret: str | None = None
    hmac_env = str(args.get("hmac_secret_env") or "").strip()
    if hmac_env:
        hmac_val = os.environ.get(hmac_env, "")
        if not hmac_val:
            raise ValueError(f"Environment variable {hmac_env!r} is empty or unset.")
        hmac_secret = hmac_val

    pub_pem: str | None = None
    pub_path = str(args.get("public_key_path") or "").strip()
    if pub_path:
        pub_pem = Path(pub_path).read_text(encoding="utf-8")

    jwks_obj = _resolve_jwks_input(
        str(args.get("jwks") or ""),
        auto_jwks=bool(args.get("auto_jwks", False)),
        resolved_source=resolved_source,
        card=card,
    )

    strict_v1 = bool(args.get("strict_v1", True))
    allow_unsigned = bool(args.get("allow_unsigned", False))
    allow_unverified = bool(args.get("allow_unverified_signature", False))

    report = audit_agent_card(
        card,
        hmac_secret=hmac_secret,
        public_key_pem=pub_pem,
        jwks=jwks_obj,
        allow_unsigned=allow_unsigned,
        require_crypto_verification=not allow_unverified,
        strict_v1=strict_v1,
        check_jcs_divergence=True,
        extra_findings=parse_findings,
    )
    return {
        "tool": "a2a_audit_agent_card",
        "source": resolved_source,
        **report.to_dict(),
    }


def _handle_a2a_check_jcs_divergence(args: Mapping[str, Any]) -> dict[str, Any]:
    path_str = str(args.get("path") or "").strip()
    card_json = str(args.get("card_json") or "").strip()
    if bool(path_str) == bool(card_json):
        raise ValueError("Provide exactly one of 'path' or 'card_json'.")

    if path_str:
        p = Path(path_str)
        source_label = str(p)
        raw_text = p.read_text(encoding="utf-8")
    else:
        source_label = "<inline:card_json>"
        raw_text = card_json

    card, parse_findings = parse_strict_agent_card_json(raw_text)
    jcs_findings = check_cross_sdk_jcs_divergence(card)
    combined = list(parse_findings) + list(jcs_findings)
    digest = compute_agent_card_digest(card)

    return {
        "tool": "a2a_check_jcs_divergence",
        "source": source_label,
        "passed": len(combined) == 0,
        "jcs_divergent": len(jcs_findings) > 0 or len(parse_findings) > 0,
        "jcs_sha256": digest,
        "upstream_issue_refs": [
            "a2aproject/A2A#2122",
            "a2aproject/a2a-js#627",
            "a2aproject/a2a-go#445",
            "a2aproject/a2a-tck#261 (S4-REJECT-005)",
        ],
        "findings": [f.to_dict() for f in combined],
    }


def _handle_a2a_scan_lockfiles_sca(args: Mapping[str, Any]) -> dict[str, Any]:
    target = str(args.get("target") or ".").strip() or "."
    card_path = str(args.get("agent_card_path") or "").strip() or None
    report = scan_a2a_lockfiles(target, agent_card_path=card_path)
    return {
        "tool": "a2a_scan_lockfiles_sca",
        "target": target,
        "advisories_checked": len(A2A_SDK_ADVISORIES),
        **report.to_dict(),
    }


def _handle_guard_audit_mcp_toolbox(args: Mapping[str, Any]) -> dict[str, Any]:
    path_str = str(args.get("path") or "").strip()
    yaml_text = str(args.get("yaml_text") or "").strip()
    if bool(path_str) == bool(yaml_text):
        raise ValueError("Provide exactly one of 'path' or 'yaml_text'.")

    if path_str:
        p = Path(path_str)
        source_label = str(p)
        content = p.read_text(encoding="utf-8")
    else:
        source_label = "<inline:yaml_text>"
        content = yaml_text

    report = audit_mcp_toolbox_yaml(content)
    return {
        "tool": "guard_audit_mcp_toolbox",
        "source": source_label,
        "passed": report.passed,
        "decision": report.decision,
        "tool_count": report.tool_count,
        "findings": [
            {
                "severity": f.severity,
                "code": f.code,
                "tool_name": f.tool_name,
                "field": f.field,
                "detail": f.detail,
            }
            for f in report.findings
        ],
        "reason": report.reason,
    }


_TOOL_DISPATCH: dict[str, Callable[[Mapping[str, Any]], dict[str, Any]]] = {
    "guard_scan_mcp_tools": _handle_guard_scan_mcp_tools,
    "guard_verify_mcp_pins": _handle_guard_verify_mcp_pins,
    "a2a_audit_agent_card": _handle_a2a_audit_agent_card,
    "a2a_check_jcs_divergence": _handle_a2a_check_jcs_divergence,
    "a2a_scan_lockfiles_sca": _handle_a2a_scan_lockfiles_sca,
    "guard_audit_mcp_toolbox": _handle_guard_audit_mcp_toolbox,
}

_TOOL_SCHEMAS_BY_NAME: dict[str, dict[str, Any]] = {
    str(t["name"]): t["inputSchema"] for t in MCP_SECURITY_TOOLS
}


def _validate_tool_arguments(tool_name: str, arguments: Any) -> Mapping[str, Any]:
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, Mapping):
        raise TypeError("Tool 'arguments' must be a JSON object.")

    schema = _TOOL_SCHEMAS_BY_NAME[tool_name]
    props = schema.get("properties", {})
    allowed_keys = set(props.keys())
    unknown = sorted(set(arguments.keys()) - allowed_keys)
    if unknown:
        raise ValueError(f"Unexpected argument(s) for {tool_name}: {', '.join(unknown)}")

    for req_key in schema.get("required", ()):
        if req_key not in arguments:
            raise ValueError(f"Missing required argument {req_key!r} for {tool_name}.")

    for key, val in arguments.items():
        if val is None:
            continue
        expected_type = props[key].get("type")
        if expected_type == "string" and not isinstance(val, str):
            raise ValueError(f"Argument {key!r} must be a string.")
        if expected_type == "boolean" and not isinstance(val, bool):
            raise ValueError(f"Argument {key!r} must be a boolean.")
        if expected_type == "array" and (
            not isinstance(val, list) or not all(isinstance(x, str) for x in val)
        ):
            raise ValueError(f"Argument {key!r} must be an array of strings.")

    return arguments


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(
    req_id: Any,
    code: int,
    message: str,
    *,
    data: Any = None,
) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


class MCPStdioServer:
    """Spec-compliant zero-dependency JSON-RPC 2.0 MCP ``stdio`` server."""

    def __init__(self) -> None:
        self.negotiated_version: str = DEFAULT_PROTOCOL_VERSION
        self.initialized: bool = False

    def handle_message(self, payload: Any) -> dict[str, Any] | None:
        """Process a parsed JSON-RPC 2.0 message and return response dict (or ``None``)."""
        if not isinstance(payload, Mapping):
            return _jsonrpc_error(
                None,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: JSON-RPC message must be a JSON object.",
            )

        has_id = "id" in payload
        req_id = payload.get("id")
        if payload.get("jsonrpc") != "2.0":
            return _jsonrpc_error(
                req_id if has_id else None,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: 'jsonrpc' must be '2.0'.",
            )

        method = payload.get("method")
        if not isinstance(method, str) or not method.strip():
            return _jsonrpc_error(
                req_id if has_id else None,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: 'method' must be a non-empty string.",
            )

        # JSON-RPC 2.0 notifications omit `id` and MUST NOT emit a response frame.
        if not has_id:
            if method == "notifications/initialized":
                self.initialized = True
            return None

        params = payload.get("params")
        if params is not None and not isinstance(params, Mapping):
            return _jsonrpc_error(
                req_id,
                JSONRPC_INVALID_PARAMS,
                "Invalid params: 'params' must be an object when provided.",
            )
        params_map: Mapping[str, Any] = params or {}

        if method == "initialize":
            requested = str(params_map.get("protocolVersion") or "").strip()
            self.negotiated_version = (
                requested
                if requested in SUPPORTED_PROTOCOL_VERSIONS
                else DEFAULT_PROTOCOL_VERSION
            )
            self.initialized = True
            return _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": self.negotiated_version,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                        "prompts": {"listChanged": False},
                    },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION,
                    },
                    "instructions": (
                        "Zero-dependency MCP & A2A v1.0 security guardrails server exposing "
                        "6 strictly read-only verification tools."
                    ),
                },
            )

        if method == "ping":
            return _jsonrpc_result(req_id, {})

        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": list(MCP_SECURITY_TOOLS)})

        if method == "resources/list":
            return _jsonrpc_result(req_id, {"resources": []})

        if method == "resources/templates/list":
            return _jsonrpc_result(req_id, {"resourceTemplates": []})

        if method == "prompts/list":
            return _jsonrpc_result(req_id, {"prompts": []})

        if method == "tools/call":
            tool_name = params_map.get("name")
            if not isinstance(tool_name, str) or tool_name not in _TOOL_DISPATCH:
                return _jsonrpc_error(
                    req_id,
                    JSONRPC_INVALID_PARAMS,
                    f"Unknown MCP tool: {tool_name!r}",
                )
            try:
                validated_args = _validate_tool_arguments(tool_name, params_map.get("arguments"))
            except TypeError as exc:
                return _jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, str(exc))
            except ValueError as exc:
                return _jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(
                                    {"tool": tool_name, "error": str(exc)},
                                    indent=2,
                                    ensure_ascii=False,
                                ),
                            }
                        ],
                        "isError": True,
                    },
                )

            try:
                out = _TOOL_DISPATCH[tool_name](validated_args)
                return _jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(out, indent=2, ensure_ascii=False),
                            }
                        ],
                        "isError": False,
                    },
                )
            except (
                OSError,
                ValueError,
                TypeError,
                json.JSONDecodeError,
                SSRFBlockedError,
            ) as exc:
                return _jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(
                                    {
                                        "tool": tool_name,
                                        "error": f"{type(exc).__name__}: {exc}",
                                    },
                                    indent=2,
                                    ensure_ascii=False,
                                ),
                            }
                        ],
                        "isError": True,
                    },
                )

        return _jsonrpc_error(
            req_id,
            JSONRPC_METHOD_NOT_FOUND,
            f"Method not found: {method}",
        )

    def handle_raw_json(self, raw_bytes: bytes) -> dict[str, Any] | None:
        if len(raw_bytes) > _MAX_MESSAGE_BYTES:
            return _jsonrpc_error(
                None,
                JSONRPC_INVALID_REQUEST,
                f"JSON-RPC payload exceeds {_MAX_MESSAGE_BYTES} byte limit.",
            )
        try:
            decoded = raw_bytes.decode("utf-8")
            parsed = json.loads(decoded)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return _jsonrpc_error(
                None,
                JSONRPC_PARSE_ERROR,
                f"Parse error: {exc}",
            )
        return self.handle_message(parsed)


def _read_next_frame(stream: BinaryIO) -> tuple[bytes | None, bool]:
    """Read next newline-delimited JSON line OR ``Content-Length`` frame from ``stream``.

    Returns ``(raw_json_bytes, use_content_length_framing)`` or ``(None, False)`` on EOF.
    """
    while True:
        first_line = stream.readline(_MAX_MESSAGE_BYTES + 1)
        if not first_line:
            return None, False
        stripped = first_line.strip()
        if not stripped:
            continue

        if stripped.lower().startswith(b"content-length:"):
            parts = stripped.split(b":", 1)
            try:
                length = int(parts[1].strip())
            except ValueError:
                return first_line, False
            if length < 0 or length > _MAX_MESSAGE_BYTES:
                raise ValueError(f"Invalid Content-Length: {length}")

            # Consume remaining headers up to blank line
            while True:
                hdr_line = stream.readline(4096)
                if not hdr_line or hdr_line in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            if not body:
                return None, True
            return body, True

        return stripped, False


def _write_frame(
    stream: BinaryIO,
    response: Mapping[str, Any],
    *,
    use_content_length: bool = False,
) -> None:
    encoded = json.dumps(response, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if use_content_length:
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header)
        stream.write(encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def run_mcp_stdio_server(
    stdin: BinaryIO | None = None,
    stdout: BinaryIO | None = None,
) -> int:
    """Run the synchronous ``stdio`` JSON-RPC 2.0 event loop until EOF."""
    in_stream: BinaryIO
    if stdin is not None:
        in_stream = stdin
    elif hasattr(sys.stdin, "buffer"):
        in_stream = sys.stdin.buffer
    else:  # pragma: no cover
        in_stream = io.BytesIO(sys.stdin.read().encode("utf-8"))

    out_stream: BinaryIO
    if stdout is not None:
        out_stream = stdout
    elif hasattr(sys.stdout, "buffer"):
        out_stream = sys.stdout.buffer
    else:  # pragma: no cover
        raise RuntimeError("sys.stdout.buffer is required for binary UTF-8 MCP stdio framing")

    server = MCPStdioServer()
    while True:
        try:
            raw_frame, framed_cl = _read_next_frame(in_stream)
        except ValueError as exc:
            err_resp = _jsonrpc_error(None, JSONRPC_INVALID_REQUEST, str(exc))
            _write_frame(out_stream, err_resp, use_content_length=False)
            continue

        if raw_frame is None:
            break

        response = server.handle_raw_json(raw_frame)
        if response is not None:
            _write_frame(out_stream, response, use_content_length=framed_cl)

    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Console entrypoint for ``mcp-tool-guard-server`` and ``python -m mcp_tool_guard.mcp_server``."""
    args = list(sys.argv[1:] if argv is None else argv)
    if any(flag in args for flag in ("-V", "--version")):
        sys.stdout.write(f"{SERVER_NAME}-server {SERVER_VERSION}\n")
        sys.stdout.flush()
        return 0
    if any(flag in args for flag in ("-h", "--help")):
        sys.stdout.write(
            f"usage: {SERVER_NAME}-server [--version] [--help]\n\n"
            "Zero-dependency JSON-RPC 2.0 stdio MCP server exposing 6 read-only MCP & A2A v1.0 "
            "security auditing tools.\n"
        )
        sys.stdout.flush()
        return 0
    return run_mcp_stdio_server()


if __name__ == "__main__":
    raise SystemExit(main())
