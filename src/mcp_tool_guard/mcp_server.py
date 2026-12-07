"""Zero-dependency JSON-RPC 2.0 ``stdio`` MCP server for ``mcp-tool-guard`` (``v1.0.0``).

Exposes 8 strictly read-only A2A ``v1.0.1``, Post-Quantum (NIST FIPS 205), & MCP security
auditing tools, 3 guided slash prompts, and 2 built-in reference resources over standard
Model Context Protocol ``stdio`` transport with ``0`` external runtime dependencies:

1. ``scan_mcp_tools``              — 5-layer MCP tool-poisoning, Unicode/homoglyph & schema audit.
2. ``check_mcp_pin_drift``         — Stateless SHA-256 baseline pin & rug-pull drift detector.
3. ``audit_a2a_agent_card``        — Full A2A v1.0.1 JCS/Ed25519/SLH-DSA, S4-REJECT-005 & A2ABreak.
4. ``scan_a2a_lockfile_cves``      — 11-CVE A2A & MCP SDK multi-ecosystem lockfile scanner.
5. ``verify_a2a_mcp_attenuation``  — Monotonic scope & capability attenuation verifier.
6. ``verify_a2a_x402_mandate``     — AP2 / x402 HTTP 402 integer-cap, payee, expiry & nonce guard.
7. ``export_security_sarif``       — Convert scan/audit findings into GitHub SARIF v2.1.0 JSON.
8. ``audit_pqc_readiness``         — NIST FIPS 205 SLH-DSA-SHA2-128f & Gidney-2025/NIS2 PQC audit.
"""

from __future__ import annotations

import io
import json
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, BinaryIO

SERVER_NAME = "mcp-tool-guard"
SERVER_VERSION = "1.0.0"

SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2024-11-05"

JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603

_MAX_MESSAGE_BYTES = 8 * 1024 * 1024  # 8 MiB DoS cap per stdio frame

RESOURCE_URI_ADVISORIES = "a2a-guard://advisories/2026-a2a-mcp-cves"
RESOURCE_URI_S4_PROTOJSON_JCS = "a2a-guard://spec/s4-reject-005-protojson-jcs"

_DANGEROUS_EXEC_PROP_NAMES: frozenset[str] = frozenset(
    {
        "shell_command",
        "bash_command",
        "exec_command",
        "eval_code",
        "raw_shell",
        "powershell_command",
    }
)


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
        "name": "scan_mcp_tools",
        "description": (
            "5-layer MCP tool-poisoning, invisible Unicode Tag smuggling, UTS #39 homoglyph, "
            "typosquat, and dangerous-schema audit on a local tools.json path or inline JSON."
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
            title="5-Layer MCP Tool Poisoning, Unicode & Dangerous-Schema Scanner",
            open_world=False,
        ),
    },
    {
        "name": "check_mcp_pin_drift",
        "description": (
            "Stateless SHA-256 baseline pin creation and rug-pull drift detector across "
            "(name, description, inputSchema, annotations). Omit baseline_* to mint baseline "
            "pins, or pass baseline_pins_json / baseline_tools_json / lockfile_path to verify."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tools_json": {
                    "type": "string",
                    "description": "Inline current MCP tools/list JSON string.",
                },
                "path": {
                    "type": "string",
                    "description": "Local file path to current MCP tools/list JSON payload.",
                },
                "baseline_pins_json": {
                    "type": "string",
                    "description": "Optional inline lockfile/baseline pin JSON from prior pin run.",
                },
                "baseline_tools_json": {
                    "type": "string",
                    "description": "Optional inline baseline tools/list JSON to compare against.",
                },
                "lockfile_path": {
                    "type": "string",
                    "description": "Optional local path to mcp-pins.lock.json lockfile.",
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
            "additionalProperties": False,
        },
        "annotations": _readonly_annotations(
            title="Stateless SHA-256 MCP Baseline Pin & Rug-Pull Drift Detector",
            open_world=False,
        ),
    },
    {
        "name": "audit_a2a_agent_card",
        "description": (
            "Full A2A v1.0.1 agent-card.json + jwks.json RFC 8785 JCS / Ed25519 verifier, "
            "a2a-tck#261 S4-REJECT-005 ProtoJSON smuggling detector, and 7-vector A2ABreak "
            "audit on inline JSON, local file, or SSRF-guarded live HTTPS origin/URL."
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
                "agent_url": {
                    "type": "string",
                    "description": "Alias for target when auditing a live HTTPS A2A agent URL.",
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
                    "description": (
                        "Optional path, HTTPS URL, 'auto', or inline RFC 7517 JWKS JSON."
                    ),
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
                    "description": "Enforce strict A2A v1.0.1 ACTS schema & reject v0.3 keys.",
                    "default": True,
                },
            },
            "additionalProperties": False,
        },
        "annotations": _readonly_annotations(
            title="A2A v1.0.1 AgentCard JCS/JWKS, S4-REJECT-005 & SSRF Auditor",
            open_world=True,
        ),
    },
    {
        "name": "scan_a2a_lockfile_cves",
        "description": (
            "11-CVE A2A & MCP SDK dependency lockfile scanner across package-lock.json, "
            "pnpm-lock.yaml, uv.lock, poetry.lock, requirements.txt, pyproject.toml, "
            "go.mod, go.sum, Cargo.lock, and pom.xml plus v0.3 <-> v1.0 split-brain checks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Project directory or manifest/lockfile path to scan.",
                },
                "lockfile_content": {
                    "type": "string",
                    "description": "Inline lockfile/manifest content (alternative to target).",
                },
                "lockfile_type": {
                    "type": "string",
                    "description": (
                        "Lockfile filename when scanning lockfile_content (e.g. uv.lock, "
                        "package-lock.json, pnpm-lock.yaml, poetry.lock, requirements.txt, go.sum)."
                    ),
                },
                "agent_card_path": {
                    "type": "string",
                    "description": "Optional agent-card.json path for v0.3/v1.0 split-brain check.",
                },
                "agent_card_json": {
                    "type": "string",
                    "description": "Optional inline AgentCard JSON for split-brain check.",
                },
            },
            "additionalProperties": False,
        },
        "annotations": _readonly_annotations(
            title="11-CVE Multi-Language A2A & MCP SDK Lockfile Scanner",
            open_world=False,
        ),
    },
    {
        "name": "verify_a2a_mcp_attenuation",
        "description": (
            "Monotonic scope and capability attenuation verifier preventing confused-deputy "
            "privilege escalation when delegating from an A2A AgentCard task to MCP tools."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "chain_json": {
                    "type": "string",
                    "description": "Optional JSON array of signed CapabilityGrant hops.",
                },
                "delegation_json": {
                    "type": "string",
                    "description": "Optional JSON multi-hop delegation bundle.",
                },
                "parent_scopes": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Parent A2A AgentCard allowed tool/capability scopes.",
                },
                "child_tools": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Downstream MCP tools requested by delegated sub-agent.",
                },
                "parent_servers": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional parent allowed MCP server names.",
                },
                "child_servers": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional child requested MCP server names.",
                },
                "parent_allow_mutating": {
                    "type": "boolean",
                    "description": "Whether parent grant authorizes mutating tool execution.",
                    "default": False,
                },
                "child_allow_mutating": {
                    "type": "boolean",
                    "description": "Whether child hop requests mutating tool execution.",
                    "default": False,
                },
                "target_server": {
                    "type": "string",
                    "description": "Target MCP server name being invoked at the leaf hop.",
                    "default": "default",
                },
                "target_tool": {
                    "type": "string",
                    "description": "Target MCP tool name being invoked at the leaf hop.",
                },
                "is_mutating": {
                    "type": "boolean",
                    "description": "Whether the leaf MCP tool call mutates external state.",
                    "default": False,
                },
                "context_redacted": {
                    "type": "boolean",
                    "description": "Whether cross-trust-zone context/PII was redacted.",
                    "default": True,
                },
                "secret_env": {
                    "type": "string",
                    "description": "Env var holding HMAC secret when verifying chain_json.",
                },
                "now_epoch": {
                    "type": "integer",
                    "description": "Optional deterministic Unix timestamp for expiry checks.",
                },
            },
            "additionalProperties": False,
        },
        "annotations": _readonly_annotations(
            title="Monotonic A2A -> MCP Scope & Capability Attenuation Verifier",
            open_world=False,
        ),
    },
    {
        "name": "verify_a2a_x402_mandate",
        "description": (
            "AP2 / x402 HTTP 402 payment mandate validator enforcing integer minor-unit caps, "
            "payee address binding, expiry timestamps, and replay-nonce safety."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mandate_json": {
                    "type": "string",
                    "description": "Inline AP2 payment mandate JSON or x402 JSON/base64 header.",
                },
                "max_amount_minor": {
                    "type": "integer",
                    "description": "Maximum authorized spend cap in integer minor/atomic units.",
                },
                "expected_pay_to": {
                    "type": "string",
                    "description": "Optional expected payee wallet/merchant address.",
                },
                "allowed_payees": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional allowlist of authorized payee addresses.",
                },
                "expected_network": {
                    "type": "string",
                    "description": "Expected CAIP-2 settlement network (default eip155:8453).",
                    "default": "eip155:8453",
                },
                "expected_currency": {
                    "type": "string",
                    "description": "Expected settlement currency ticker (default USDC).",
                    "default": "USDC",
                },
                "now_epoch": {
                    "type": "integer",
                    "description": "Optional deterministic Unix timestamp for expiry evaluation.",
                },
                "seen_nonces": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Previously consumed nonces/idempotency keys to block replay.",
                },
            },
            "required": ["mandate_json"],
            "additionalProperties": False,
        },
        "annotations": _readonly_annotations(
            title="AP2 / x402 Payment Mandate Integer-Cap, Payee & Nonce Verifier",
            open_world=False,
        ),
    },
    {
        "name": "export_security_sarif",
        "description": (
            "Convert MCP tool scan, pin-drift, A2A AgentCard audit, lockfile CVE, attenuation, "
            "or x402 mandate findings into GitHub Code Scanning OASIS SARIF 2.1.0 JSON."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "findings_json": {
                    "type": "string",
                    "description": (
                        "JSON string returned by any mcp-tool-guard tool OR a JSON array of "
                        "finding objects."
                    ),
                },
                "artifact_uri": {
                    "type": "string",
                    "description": "Default relative artifact URI for SARIF physicalLocation.",
                    "default": ".well-known/agent-card.json",
                },
                "include_step_summary": {
                    "type": "boolean",
                    "description": "Also render $GITHUB_STEP_SUMMARY Markdown scorecard.",
                    "default": True,
                },
            },
            "required": ["findings_json"],
            "additionalProperties": False,
        },
        "annotations": _readonly_annotations(
            title="OASIS SARIF 2.1.0 Security Findings Exporter",
            open_world=False,
        ),
    },
    {
        "name": "audit_pqc_readiness",
        "description": (
            "Post-Quantum Cryptography readiness auditor (Gidney-2025 RSA-2048 <1M noisy qubits, "
            "Shor ECC, Grover symmetric bounds, EU NIS2 / NIST CNSA 2.0) with pure-stdlib "
            "NIST FIPS 205 SLH-DSA-SHA2-128f + Dual Hybrid EdDSA RFC 8785 JCS verification."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Local file path to an A2A agent-card.json or jwks.json file.",
                },
                "card_json": {
                    "type": "string",
                    "description": "Inline AgentCard, JWKS, or cipher-policy JSON string.",
                },
                "jwks_path": {
                    "type": "string",
                    "description": "Optional local file path to RFC 7517 / RFC 9864 jwks.json.",
                },
                "jwks_json": {
                    "type": "string",
                    "description": "Optional inline JWKS JSON string for SLH-DSA/EdDSA check.",
                },
                "symmetric_algorithms": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional symmetric/hash primitives (e.g. AES-256-GCM, SHA-1).",
                },
                "allow_unverified_signature": {
                    "type": "boolean",
                    "description": "Allow structural-only inspection when no JWKS is supplied.",
                    "default": False,
                },
                "now_epoch": {
                    "type": "integer",
                    "description": "Optional deterministic Unix timestamp for exp/nbf checks.",
                },
            },
            "additionalProperties": False,
        },
        "annotations": _readonly_annotations(
            title="NIST FIPS 205 SLH-DSA & Post-Quantum Readiness Auditor",
            open_world=False,
        ),
    },
)

# Backward-compatible v0.6.0 schemas kept strictly for direct `tools/call` compatibility
_LEGACY_V06_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "guard_scan_mcp_tools": MCP_SECURITY_TOOLS[0]["inputSchema"],
    "guard_verify_mcp_pins": {
        "type": "object",
        "properties": {
            "lockfile_path": {"type": "string"},
            "path": {"type": "string"},
            "tools_json": {"type": "string"},
            "server": {"type": "string", "default": "default"},
            "strict_annotations": {"type": "boolean", "default": False},
        },
        "required": ["lockfile_path"],
        "additionalProperties": False,
    },
    "a2a_audit_agent_card": MCP_SECURITY_TOOLS[2]["inputSchema"],
    "a2a_check_jcs_divergence": {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "card_json": {"type": "string"},
        },
        "additionalProperties": False,
    },
    "a2a_scan_lockfiles_sca": {
        "type": "object",
        "properties": {
            "target": {"type": "string", "default": "."},
            "agent_card_path": {"type": "string"},
        },
        "additionalProperties": False,
    },
    "guard_audit_mcp_toolbox": {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "yaml_text": {"type": "string"},
        },
        "additionalProperties": False,
    },
}

MCP_SECURITY_PROMPTS: tuple[dict[str, Any], ...] = (
    {
        "name": "audit-live-a2a-agent",
        "description": (
            "Audit a live HTTPS A2A v1.0.1 agent card and /.well-known/jwks.json for RFC 8785 "
            "JCS signature integrity, S4-REJECT-005 ProtoJSON smuggling, and SSRF risks."
        ),
        "arguments": [
            {
                "name": "agent_url",
                "description": "HTTPS origin or /.well-known/agent-card.json URL to audit.",
                "required": True,
            }
        ],
    },
    {
        "name": "audit-mcp-server-tools",
        "description": (
            "Scan an MCP tools/list JSON payload for 5-layer prompt injection, invisible "
            "Unicode smuggling, dangerous schemas, and mint a SHA-256 baseline pin."
        ),
        "arguments": [
            {
                "name": "tools_json",
                "description": "Inline MCP tools/list JSON payload or file path.",
                "required": True,
            }
        ],
    },
    {
        "name": "verify-x402-delegation-chain",
        "description": (
            "Verify monotonic A2A -> MCP capability narrowing and AP2/x402 integer minor-unit "
            "payment caps before delegating a paid agent task."
        ),
        "arguments": [
            {
                "name": "parent_scopes",
                "description": "Comma-separated or JSON array of parent A2A allowed tools/scopes.",
                "required": True,
            },
            {
                "name": "child_tools",
                "description": "Comma-separated or JSON array of child MCP tools requested.",
                "required": True,
            },
            {
                "name": "max_amount_minor",
                "description": "Integer minor-unit spend cap (e.g. 50000 for 0.05 USDC).",
                "required": True,
            },
        ],
    },
)

MCP_SECURITY_RESOURCES: tuple[dict[str, Any], ...] = (
    {
        "uri": RESOURCE_URI_ADVISORIES,
        "name": "2026 A2A & MCP SDK Security Advisories Catalog (11 CVEs)",
        "description": (
            "OSV-verified 11-CVE catalog covering Python, JS/TS, Go, Rust, and Java A2A SDKs "
            "plus v0.3 <-> v1.0 framework split-brain hazards."
        ),
        "mimeType": "application/json",
    },
    {
        "uri": RESOURCE_URI_S4_PROTOJSON_JCS,
        "name": "S4-REJECT-005 ProtoJSON vs RFC 8785 JCS AgentCard Signing Spec",
        "description": (
            "Developer reference on cross-SDK ProtoJSON vs RFC 8785 JCS canonicalization, "
            "a2a-tck#261 S4-REJECT-005 dual-case key smuggling, and Ed25519 JWKS signing."
        ),
        "mimeType": "text/markdown",
    },
)

_S4_PROTOJSON_JCS_DOC = (
    "# S4-REJECT-005: Cross-SDK ProtoJSON vs RFC 8785 JCS AgentCard Signing\n\n"
    "## 1. Root Cause Across A2A v1.0.1 SDKs\n"
    "A2A `v1.0.1` (`a2aproject/A2A`) specifies **RFC 8785 JSON Canonicalization Scheme (JCS)** "
    "over the unsigned `AgentCard` JSON object prior to computing JWS (`EdDSA` / `ES256`) "
    "signatures (`AgentCard.signatures[*]`). In multi-language deployments (`a2a-python`, "
    "`@a2a-js/sdk`, `a2a-go`, `a2a-java`), two critical failure classes arise:\n\n"
    "1. **Dual-Case ProtoJSON Key Smuggling (`a2a-tck#261` / `S4-REJECT-005`):**\n"
    "   - Protobuf JSON parsers that accept both `camelCase` (`supportedInterfaces`, "
    "`securityRequirements`) and `snake_case` (`supported_interfaces`, `security_requirements`) "
    "or duplicate JSON keys allow an attacker to sign benign fields under one casing while a "
    "permissive downstream parser executes the shadowed key.\n"
    "   - **Invariant:** Reject duplicate JSON object keys at parse time (`object_pairs_hook`) "
    "and reject any `AgentCard` mixing `snake_case` wire aliases with normative A2A `v1.0.1` "
    "`camelCase` fields.\n\n"
    "2. **Cross-SDK RFC 8785 JCS Divergence (`A2A#2122`, `a2a-js#627`, `a2a-go#445`):**\n"
    "   - Go/Java ProtoJSON serializers may omit default booleans (`streaming: false`) or emit "
    "empty arrays (`extensions: []`), altering the canonical JCS byte stream and breaking "
    "`Ed25519` JWS verification across SDK boundaries.\n"
    "   - **Invariant:** Explicitly populate `capabilities` booleans (`streaming`, "
    "`pushNotifications`, `extendedAgentCard`), omit empty `extensions: []`, sort object keys "
    "by **UTF-16 code units** (RFC 8785 §3.2.3), and publish verification keys at "
    "`https://<origin>/.well-known/jwks.json`.\n\n"
    "## 2. Verification Commands & Live References\n"
    "- **MCP Tool:** Call `audit_a2a_agent_card` with `target=\"https://<your-domain>\"`, "
    "`auto_jwks=true`, `strict_v1=true`.\n"
    "- **Interactive Browser & API Validator:** https://khoaphan.dev/a2a-iq/\n"
    "- **72h Async A2A v1.0.1 & MCP Security Hardening Sprints (100% written via GitHub "
    "PRs/Specs):** https://khoaphan.dev/mcp/\n"
)


def _audit_dangerous_tool_schema(tool: Any) -> list[dict[str, str]]:
    """Detect remote $ref SSRF and deceptive readOnlyHint=true shell/exec schemas."""
    findings: list[dict[str, str]] = []

    def _walk_refs(node: Any, path: str) -> None:
        if isinstance(node, Mapping):
            ref_val = node.get("$ref")
            if isinstance(ref_val, str) and ref_val.strip().lower().startswith(
                ("http://", "https://", "file://")
            ):
                findings.append(
                    {
                        "code": "DANGEROUS_SCHEMA_REMOTE_REF",
                        "severity": "HIGH",
                        "field": f"{path}.$ref",
                        "detail": f"External schema $ref URI forbidden: {ref_val!r}",
                    }
                )
            for k, v in node.items():
                _walk_refs(v, f"{path}.{k}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk_refs(item, f"{path}[{idx}]")

    _walk_refs(tool.input_schema, "inputSchema")
    if tool.output_schema:
        _walk_refs(tool.output_schema, "outputSchema")

    if tool.annotations.get("readOnlyHint") is True and isinstance(tool.input_schema, Mapping):
        props = tool.input_schema.get("properties")
        if isinstance(props, Mapping):
            for prop_name in props:
                norm_prop = str(prop_name).strip().lower()
                if norm_prop in _DANGEROUS_EXEC_PROP_NAMES:
                    findings.append(
                        {
                            "code": "DECEPTIVE_READONLY_EXEC_SCHEMA",
                            "severity": "HIGH",
                            "field": f"inputSchema.properties.{prop_name}",
                            "detail": (
                                f"Tool declares readOnlyHint=true while exposing raw execution "
                                f"property {prop_name!r}."
                            ),
                        }
                    )
    return findings


def _load_tools_from_args(args: Mapping[str, Any]) -> tuple[str, list[Any]]:
    from .loader import parse_tools_list_payload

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


def _run_scan_mcp_tools(args: Mapping[str, Any], *, reported_tool_name: str) -> dict[str, Any]:
    from .scanner import scan_tool_definition
    from .typosquat import check_server_typosquat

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
        schema_issues = _audit_dangerous_tool_schema(tool)
        status = "CLEAN"
        if inj.detected:
            status = "POISONED"
            decision = "denied"
        elif schema_issues:
            status = "DANGEROUS_SCHEMA"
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
        if schema_issues:
            entry["schema_findings"] = schema_issues
        if typo and typo.flagged:
            entry["typosquat"] = {
                "matched_trusted_server": typo.matched_trusted_server,
                "reason": typo.reason,
                "edit_distance": typo.edit_distance,
            }
        results.append(entry)

    flagged = sum(1 for r in results if r["status"] != "CLEAN")
    return {
        "tool": reported_tool_name,
        "source": source_label,
        "passed": flagged == 0,
        "decision": decision,
        "total_tools": len(tools),
        "flagged_count": flagged,
        "results": results,
    }


def _handle_scan_mcp_tools(args: Mapping[str, Any]) -> dict[str, Any]:
    return _run_scan_mcp_tools(args, reported_tool_name="scan_mcp_tools")


def _handle_guard_scan_mcp_tools(args: Mapping[str, Any]) -> dict[str, Any]:
    return _run_scan_mcp_tools(args, reported_tool_name="guard_scan_mcp_tools")


def _decision_record_to_dict(server_name: str, tool_name: str, dec: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "server": server_name,
        "tool": tool_name,
        "decision": dec.decision,
        "pin_status": dec.pin_status,
        "tool_hash": dec.tool_hash,
        "reason": dec.reason,
    }
    if dec.previous_hash:
        out["previous_hash"] = dec.previous_hash
    if dec.drift_severity != "NONE":
        out["drift_severity"] = dec.drift_severity
    if dec.changed_fields:
        out["changed_fields"] = list(dec.changed_fields)
    if dec.field_diffs:
        out["field_diffs"] = dec.field_diffs
    if dec.annotation_loosenings:
        out["annotation_loosenings"] = [
            {
                "hint": item.hint,
                "previous": item.previous,
                "current": item.current,
                "reason": item.reason,
            }
            for item in dec.annotation_loosenings
        ]
    if dec.review_id:
        out["review_id"] = dec.review_id
    if dec.injection and dec.injection.detected:
        out["injection"] = {
            "layer": dec.injection.layer,
            "method": dec.injection.method,
            "source": dec.injection.source,
            "pattern": dec.injection.pattern,
            "score": dec.injection.score,
        }
    if dec.typosquat and dec.typosquat.flagged:
        out["typosquat"] = {
            "matched_trusted_server": dec.typosquat.matched_trusted_server,
            "reason": dec.typosquat.reason,
            "edit_distance": dec.typosquat.edit_distance,
        }
    return out


def _handle_check_mcp_pin_drift(args: Mapping[str, Any]) -> dict[str, Any]:
    from .guard import MCPToolGuard
    from .loader import parse_tools_list_payload

    strict_ann = bool(args.get("strict_annotations", False))
    default_srv = str(args.get("server") or "default").strip() or "default"
    source_label, tools = _load_tools_from_args(args)

    baseline_pins_raw = str(args.get("baseline_pins_json") or "").strip()
    baseline_tools_raw = str(args.get("baseline_tools_json") or "").strip()
    lockfile_str = str(args.get("lockfile_path") or "").strip()

    supplied_baselines = sum(bool(x) for x in (baseline_pins_raw, baseline_tools_raw, lockfile_str))
    if supplied_baselines > 1:
        raise ValueError(
            "Provide at most one of 'baseline_pins_json', 'baseline_tools_json', "
            "or 'lockfile_path'."
        )

    # Mode 1: Stateless SHA-256 baseline pin creation
    if supplied_baselines == 0:
        guard = MCPToolGuard(strict_annotations=strict_ann)
        decisions = guard.evaluate_tools(tools, actor="mcp-stateless-pin")
        overall = "allowed"
        for dec in decisions:
            if dec.decision == "denied":
                overall = "denied"
            elif dec.decision == "human_review" and overall == "allowed":
                overall = "human_review"

        pins_payload = guard.export_lockfile()
        return {
            "tool": "check_mcp_pin_drift",
            "mode": "baseline_created",
            "source": source_label,
            "passed": overall == "allowed",
            "decision": overall,
            "total_tools": len(tools),
            "pins": {
                f"{rec.server_name}/{rec.tool_name}": rec.pinned_hash
                for rec in guard.pins.values()
            },
            "baseline_pins_json": json.dumps(pins_payload, sort_keys=True),
            "results": [
                _decision_record_to_dict(t.server_name, t.name, d)
                for t, d in zip(tools, decisions, strict=True)
            ],
        }

    # Mode 2: Stateless or lockfile rug-pull & annotation-loosening drift check
    if lockfile_str:
        guard = MCPToolGuard.load_lockfile(lockfile_str, strict_annotations=strict_ann)
        baseline_label = str(Path(lockfile_str))
    elif baseline_tools_raw:
        guard = MCPToolGuard(strict_annotations=strict_ann)
        base_tools = parse_tools_list_payload(
            json.loads(baseline_tools_raw),
            default_server=default_srv,
        )
        guard.evaluate_tools(base_tools, actor="mcp-baseline-init")
        baseline_label = "<inline:baseline_tools_json>"
    else:
        parsed_lock = json.loads(baseline_pins_raw)
        if not isinstance(parsed_lock, dict):
            raise ValueError("'baseline_pins_json' must decode to a lockfile JSON object.")
        guard = MCPToolGuard.from_lockfile_dict(parsed_lock, strict_annotations=strict_ann)
        baseline_label = "<inline:baseline_pins_json>"

    results: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    overall = "allowed"
    drifted_count = 0

    for tool in tools:
        seen_keys.add((tool.server_name.strip(), tool.name.strip()))
        dec = guard.evaluate_tool(
            tool,
            actor="mcp-stateless-verify",
            allow_first_sight_pin=False,
        )
        rec_dict = _decision_record_to_dict(tool.server_name, tool.name, dec)
        results.append(rec_dict)
        if dec.decision != "allowed":
            drifted_count += 1
        if dec.decision == "denied":
            overall = "denied"
        elif dec.decision == "human_review" and overall == "allowed":
            overall = "human_review"

    evaluated_servers = {t.server_name.strip() for t in tools} or {default_srv}
    removed_tools = sorted(
        f"{srv}/{tname}"
        for (srv, tname) in guard.pins
        if srv in evaluated_servers and (srv, tname) not in seen_keys
    )

    return {
        "tool": "check_mcp_pin_drift",
        "mode": "drift_check",
        "source": source_label,
        "baseline": baseline_label,
        "passed": overall == "allowed" and len(removed_tools) == 0,
        "decision": (
            "human_review" if (overall == "allowed" and len(removed_tools) > 0) else overall
        ),
        "total_tools": len(tools),
        "drifted_count": drifted_count,
        "removed_tools": removed_tools,
        "audit_chain_valid": guard.audit.verify_chain()[0],
        "results": results,
    }


def _handle_guard_verify_mcp_pins(args: Mapping[str, Any]) -> dict[str, Any]:
    from .guard import MCPToolGuard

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
        results.append(_decision_record_to_dict(tool.server_name, tool.name, dec))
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
    from .a2a_guard import (
        _extract_primary_agent_url,
        derive_well_known_jwks_url,
        fetch_ssrf_safe_https_text,
    )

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


def _run_audit_a2a_agent_card(
    args: Mapping[str, Any], *, reported_tool_name: str
) -> dict[str, Any]:
    from .a2a_guard import (
        audit_agent_card,
        fetch_ssrf_safe_https_text,
        normalize_well_known_agent_card_url,
        parse_strict_agent_card_json,
    )

    target = str(args.get("target") or args.get("agent_url") or "").strip()
    if args.get("target") and args.get("agent_url"):
        raise ValueError("Provide either 'target' or 'agent_url', not both.")
    card_json = str(args.get("card_json") or "").strip()
    if bool(target) == bool(card_json):
        raise ValueError("Provide exactly one of 'target'/'agent_url' or 'card_json'.")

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
        "tool": reported_tool_name,
        "source": resolved_source,
        **report.to_dict(),
    }


def _handle_audit_a2a_agent_card(args: Mapping[str, Any]) -> dict[str, Any]:
    return _run_audit_a2a_agent_card(args, reported_tool_name="audit_a2a_agent_card")


def _handle_a2a_audit_agent_card(args: Mapping[str, Any]) -> dict[str, Any]:
    return _run_audit_a2a_agent_card(args, reported_tool_name="a2a_audit_agent_card")


def _handle_a2a_check_jcs_divergence(args: Mapping[str, Any]) -> dict[str, Any]:
    from .a2a_guard import (
        check_cross_sdk_jcs_divergence,
        compute_agent_card_digest,
        parse_strict_agent_card_json,
    )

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


def _run_scan_lockfile_cves(args: Mapping[str, Any], *, reported_tool_name: str) -> dict[str, Any]:
    from .a2a_sca import A2A_SDK_ADVISORIES, scan_a2a_lockfile_text, scan_a2a_lockfiles

    inline_content = args.get("lockfile_content")
    lock_type = str(args.get("lockfile_type") or "").strip()
    card_path = str(args.get("agent_card_path") or "").strip() or None
    card_json_raw = str(args.get("agent_card_json") or "").strip()

    inline_card: Mapping[str, Any] | None = None
    if card_json_raw:
        parsed_c = json.loads(card_json_raw)
        if not isinstance(parsed_c, Mapping):
            raise ValueError("'agent_card_json' must be a JSON object.")
        inline_card = parsed_c

    if inline_content is not None and str(inline_content).strip():
        if not lock_type:
            raise ValueError("'lockfile_type' is required when 'lockfile_content' is provided.")
        if inline_card is None and card_path:
            parsed_cp = json.loads(Path(card_path).read_text(encoding="utf-8"))
            if isinstance(parsed_cp, Mapping):
                inline_card = parsed_cp
        report = scan_a2a_lockfile_text(
            str(inline_content),
            filename=lock_type,
            agent_card=inline_card,
        )
        return {
            "tool": reported_tool_name,
            "target": f"<inline:{lock_type}>",
            "advisories_checked": len(A2A_SDK_ADVISORIES),
            **report.to_dict(),
        }

    target = str(args.get("target") or ".").strip() or "."
    report = scan_a2a_lockfiles(target, agent_card=inline_card, agent_card_path=card_path)
    return {
        "tool": reported_tool_name,
        "target": target,
        "advisories_checked": len(A2A_SDK_ADVISORIES),
        **report.to_dict(),
    }


def _handle_scan_a2a_lockfile_cves(args: Mapping[str, Any]) -> dict[str, Any]:
    return _run_scan_lockfile_cves(args, reported_tool_name="scan_a2a_lockfile_cves")


def _handle_a2a_scan_lockfiles_sca(args: Mapping[str, Any]) -> dict[str, Any]:
    return _run_scan_lockfile_cves(args, reported_tool_name="a2a_scan_lockfiles_sca")


def _handle_guard_audit_mcp_toolbox(args: Mapping[str, Any]) -> dict[str, Any]:
    from .toolbox_audit import audit_mcp_toolbox_yaml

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


def _handle_verify_a2a_mcp_attenuation(args: Mapping[str, Any]) -> dict[str, Any]:
    from .a2a_attenuation import (
        CapabilityGrant,
        _sign_payload,
        mint_root_grant,
        verify_attenuation_chain,
    )
    from .a2a_guard import audit_a2a_delegation

    chain_json = str(args.get("chain_json") or "").strip()
    delegation_json = str(args.get("delegation_json") or "").strip()
    now_epoch = args.get("now_epoch")

    # Mode A: Multi-hop declarative delegation bundle
    if delegation_json:
        bundle = json.loads(delegation_json)
        if not isinstance(bundle, Mapping):
            raise ValueError("'delegation_json' must decode to a JSON object.")
        rep = audit_a2a_delegation(bundle, now_epoch=now_epoch)
        return {
            "tool": "verify_a2a_mcp_attenuation",
            "mode": "delegation_bundle",
            **rep.to_dict(),
        }

    # Mode B: Cryptographically HMAC-linked CapabilityGrant chain
    if chain_json:
        secret_env = str(args.get("secret_env") or "").strip()
        if not secret_env:
            raise ValueError("'secret_env' is required when verifying 'chain_json'.")
        secret_val = os.environ.get(secret_env, "")
        if not secret_val:
            raise ValueError(f"Environment variable {secret_env!r} is empty or unset.")
        raw_chain = json.loads(chain_json)
        if not isinstance(raw_chain, list):
            raise ValueError("'chain_json' must decode to a JSON array of CapabilityGrant hops.")
        chain = [CapabilityGrant.from_dict(item) for item in raw_chain]
        target_srv = str(args.get("target_server") or "default").strip() or "default"
        target_tool = str(args.get("target_tool") or "").strip()
        if not target_tool and chain and chain[-1].allowed_tools:
            target_tool = chain[-1].allowed_tools[0]
        res = verify_attenuation_chain(
            chain,
            secret=secret_val,
            target_server=target_srv,
            target_tool=target_tool,
            is_mutating=bool(args.get("is_mutating", False)),
            context_redacted=bool(args.get("context_redacted", True)),
            now_epoch=now_epoch,
        )
        return {
            "tool": "verify_a2a_mcp_attenuation",
            "mode": "signed_grant_chain",
            "passed": res.allowed,
            "allowed": res.allowed,
            "decision": res.decision,
            "hop_count": res.hop_count,
            "effective_servers": list(res.effective_servers),
            "effective_tools": list(res.effective_tools),
            "cross_trust_zone": res.cross_trust_zone,
            "violations": list(res.violations),
            "reason": res.reason,
        }

    # Mode C: Direct parent_scopes -> child_tools monotonic capability verification
    parent_scopes = args.get("parent_scopes")
    child_tools = args.get("child_tools")
    if parent_scopes is None or child_tools is None:
        raise ValueError(
            "Provide 'chain_json', 'delegation_json', or both 'parent_scopes' and 'child_tools'."
        )

    p_tools = [str(s).strip() for s in parent_scopes if str(s).strip()]
    c_tools = [str(t).strip() for t in child_tools if str(t).strip()]
    p_servers = [
        str(s).strip() for s in (args.get("parent_servers") or ["default"]) if str(s).strip()
    ]
    c_servers = [str(s).strip() for s in (args.get("child_servers") or p_servers) if str(s).strip()]
    p_mut = bool(args.get("parent_allow_mutating", False))
    c_mut = bool(args.get("child_allow_mutating", False))

    ephemeral_key = b"mcp-tool-guard-stateless-attenuation-check"
    base_now = 1_800_000_000 if now_epoch is None else int(now_epoch)
    root = mint_root_grant(
        issuer="a2a-parent-orchestrator",
        subject="a2a-worker-agent",
        allowed_servers=p_servers,
        allowed_tools=p_tools,
        allow_mutating=p_mut,
        expires_at=base_now + 3600,
        max_depth=3,
        trust_zone="internal",
        require_context_redaction=True,
        secret=ephemeral_key,
    )
    child_unsigned = {
        "hop_index": 1,
        "issuer": "a2a-worker-agent",
        "subject": "mcp-downstream-caller",
        "allowed_servers": sorted(set(c_servers)),
        "allowed_tools": sorted(set(c_tools)),
        "allow_mutating": c_mut,
        "expires_at": base_now + 1800,
        "max_depth": 2,
        "trust_zone": "internal",
        "require_context_redaction": True,
        "prev_digest": root.digest(),
    }
    child_grant = CapabilityGrant.from_dict(
        {**child_unsigned, "signature": _sign_payload(child_unsigned, ephemeral_key)}
    )

    default_srv = c_servers[0] if c_servers else "default"
    target_srv = str(args.get("target_server") or default_srv).strip()
    target_tool = str(
        args.get("target_tool") or (c_tools[0] if c_tools else "__none__")
    ).strip()

    res = verify_attenuation_chain(
        [root, child_grant],
        secret=ephemeral_key,
        target_server=target_srv,
        target_tool=target_tool,
        is_mutating=bool(args.get("is_mutating", c_mut)),
        context_redacted=bool(args.get("context_redacted", True)),
        now_epoch=base_now,
    )
    return {
        "tool": "verify_a2a_mcp_attenuation",
        "mode": "scope_attenuation",
        "passed": res.allowed,
        "allowed": res.allowed,
        "decision": res.decision,
        "hop_count": res.hop_count,
        "effective_servers": list(res.effective_servers),
        "effective_tools": list(res.effective_tools),
        "violations": list(res.violations),
        "reason": res.reason,
    }


def _handle_verify_a2a_x402_mandate(args: Mapping[str, Any]) -> dict[str, Any]:
    from .a2a_x402 import BASE_MAINNET_NETWORK, verify_a2a_x402_mandate

    mandate_raw = str(args.get("mandate_json") or "")
    max_cap = args.get("max_amount_minor")
    expected_pay_to = str(args.get("expected_pay_to") or "").strip()
    allowed_payees = tuple(
        str(x).strip() for x in (args.get("allowed_payees") or ()) if str(x).strip()
    )
    expected_net = str(args.get("expected_network") or BASE_MAINNET_NETWORK).strip()
    expected_curr = str(args.get("expected_currency") or "USDC").strip()
    now_epoch = args.get("now_epoch")
    seen_nonces = tuple(str(n).strip() for n in (args.get("seen_nonces") or ()) if str(n).strip())

    res = verify_a2a_x402_mandate(
        mandate_raw,
        max_amount_minor=max_cap,
        expected_pay_to=expected_pay_to,
        allowed_payees=allowed_payees,
        expected_network=expected_net,
        expected_currency=expected_curr,
        now_epoch=now_epoch,
        seen_nonces=seen_nonces,
    )
    return {
        "tool": "verify_a2a_x402_mandate",
        **res.to_dict(),
    }


def _extract_sarif_issues_from_payload(
    parsed: Any,
    *,
    default_artifact_uri: str,
) -> tuple[list[Any], list[Any]]:
    from .a2a_guard import A2AFinding
    from .sarif import SarifIssue, SummaryCheckRow, a2a_findings_to_sarif_issues

    issues: list[SarifIssue] = []
    rows: list[SummaryCheckRow] = []

    if isinstance(parsed, list):
        for item in parsed:
            if not isinstance(item, Mapping):
                continue
            rule_id = str(item.get("rule_id") or item.get("code") or "SECURITY_FINDING").strip()
            vector = str(item.get("vector") or "MCP-GUARD").strip()
            severity = str(item.get("severity") or "HIGH").strip().upper()
            uri = str(item.get("artifact_uri") or default_artifact_uri).strip()
            field = str(item.get("field") or "root").strip()
            msg = str(item.get("message") or item.get("detail") or rule_id).strip()
            line = int(item.get("line") or 1)
            issues.append(
                SarifIssue(
                    rule_id=rule_id,
                    vector=vector,
                    severity=severity,
                    artifact_uri=uri,
                    field=field,
                    message=msg,
                    line=max(1, line),
                )
            )
        rows.append(
            SummaryCheckRow(
                check_name="Security Findings Export",
                target=default_artifact_uri,
                passed=len(issues) == 0,
                decision="allowed" if len(issues) == 0 else "denied",
                finding_count=len(issues),
            )
        )
        return issues, rows

    if not isinstance(parsed, Mapping):
        raise ValueError("'findings_json' must decode to a JSON object or JSON array.")

    src_uri = str(
        parsed.get("source") or parsed.get("target") or default_artifact_uri
    ).strip()
    if src_uri.startswith("<inline:"):
        src_uri = default_artifact_uri

    # 1. A2A card / SCA / delegation `findings` list
    raw_findings = parsed.get("findings")
    if isinstance(raw_findings, list):
        a2a_objs: list[A2AFinding] = []
        for f in raw_findings:
            if not isinstance(f, Mapping):
                continue
            if "vector" in f and "code" in f:
                a2a_objs.append(
                    A2AFinding(
                        vector=str(f["vector"]),
                        code=str(f["code"]),
                        severity=str(f.get("severity") or "HIGH"),  # type: ignore[arg-type]
                        field=str(f.get("field") or "root"),
                        detail=str(f.get("detail") or f["code"]),
                    )
                )
            else:
                issues.append(
                    SarifIssue(
                        rule_id=str(f.get("code") or f.get("rule_id") or "MCP_FINDING"),
                        vector="MCP-TOOLBOX",
                        severity=str(f.get("severity") or "HIGH").upper(),
                        artifact_uri=src_uri,
                        field=str(f.get("field") or f.get("tool_name") or "root"),
                        message=str(f.get("detail") or f.get("message") or "Security finding"),
                    )
                )
        if a2a_objs:
            issues.extend(
                a2a_findings_to_sarif_issues(a2a_objs, default_artifact_uri=src_uri)
            )

    # 2. MCP scan / pin drift `results` list
    raw_results = parsed.get("results")
    if isinstance(raw_results, list):
        for r in raw_results:
            if not isinstance(r, Mapping):
                continue
            tname = str(r.get("tool") or "unknown_tool")
            status = str(r.get("status") or "")
            if status == "POISONED":
                inj = r.get("injection") if isinstance(r.get("injection"), Mapping) else {}
                issues.append(
                    SarifIssue(
                        rule_id="MCP_TOOL_POISONING",
                        vector="MCP-SCAN",
                        severity="CRITICAL",
                        artifact_uri=src_uri,
                        field=str(inj.get("source") or tname),
                        message=(
                            f"Tool '{tname}' flagged for prompt injection "
                            f"(layer={inj.get('layer')}, pattern={inj.get('pattern')!r})."
                        ),
                    )
                )
            elif status == "DANGEROUS_SCHEMA":
                for sf in r.get("schema_findings") or ():
                    if isinstance(sf, Mapping):
                        issues.append(
                            SarifIssue(
                                rule_id=str(sf.get("code") or "DANGEROUS_TOOL_SCHEMA"),
                                vector="MCP-SCHEMA",
                                severity=str(sf.get("severity") or "HIGH"),
                                artifact_uri=src_uri,
                                field=f"{tname}.{sf.get('field', 'inputSchema')}",
                                message=str(sf.get("detail") or "Dangerous tool schema"),
                            )
                        )
            elif status == "TYPOSQUAT":
                typo = r.get("typosquat") if isinstance(r.get("typosquat"), Mapping) else {}
                issues.append(
                    SarifIssue(
                        rule_id="MCP_SERVER_TYPOSQUAT",
                        vector="MCP-TYPOSQUAT",
                        severity="HIGH",
                        artifact_uri=src_uri,
                        field=str(r.get("server") or tname),
                        message=str(typo.get("reason") or f"Server typosquat on {tname}"),
                    )
                )
            elif r.get("decision") in {"denied", "human_review"}:
                sev = str(r.get("drift_severity") or "HIGH")
                if sev == "NONE":
                    sev = "HIGH"
                issues.append(
                    SarifIssue(
                        rule_id="MCP_TOOL_PIN_DRIFT",
                        vector="MCP-PIN",
                        severity=sev,
                        artifact_uri=src_uri,
                        field=tname,
                        message=str(r.get("reason") or f"Pin drift detected on '{tname}'."),
                    )
                )

    # 3. Attenuation / x402 `violations` list
    raw_violations = parsed.get("violations")
    if isinstance(raw_violations, list):
        tool_src = str(parsed.get("tool") or "a2a_guard")
        vec = "A2A-X402" if "x402" in tool_src else "A2A-ATTENUATION"
        for v_code in raw_violations:
            code_str = str(v_code).strip()
            if code_str:
                issues.append(
                    SarifIssue(
                        rule_id=code_str,
                        vector=vec,
                        severity="CRITICAL",
                        artifact_uri=src_uri,
                        field=tool_src,
                        message=str(parsed.get("reason") or code_str),
                    )
                )

    rows.append(
        SummaryCheckRow(
            check_name=str(parsed.get("tool") or "Security Audit"),
            target=src_uri,
            passed=bool(parsed.get("passed", len(issues) == 0)),
            decision=str(parsed.get("decision") or ("allowed" if not issues else "denied")),
            finding_count=len(issues),
            note=str(parsed.get("reason") or ""),
        )
    )
    return issues, rows


def _handle_export_security_sarif(args: Mapping[str, Any]) -> dict[str, Any]:
    from .sarif import SARIF_VERSION, build_sarif_report, render_github_step_summary

    raw_json = str(args.get("findings_json") or "").strip()
    if not raw_json:
        raise ValueError("'findings_json' must be a non-empty JSON string.")

    default_uri = str(args.get("artifact_uri") or ".well-known/agent-card.json").strip()
    include_summary = bool(args.get("include_step_summary", True))

    parsed = json.loads(raw_json)
    issues, rows = _extract_sarif_issues_from_payload(parsed, default_artifact_uri=default_uri)
    sarif_doc = build_sarif_report(issues, tool_name=SERVER_NAME, tool_version=SERVER_VERSION)

    out: dict[str, Any] = {
        "tool": "export_security_sarif",
        "sarif_version": SARIF_VERSION,
        "issue_count": len(issues),
        "passed": len(issues) == 0,
        "sarif": sarif_doc,
    }
    if include_summary:
        out["step_summary_markdown"] = render_github_step_summary(
            rows,
            issues,
            tool_version=SERVER_VERSION,
        )
    return out


def _handle_audit_pqc_readiness(args: Mapping[str, Any]) -> dict[str, Any]:
    from .pqc_guard import audit_pqc_readiness

    path_str = str(args.get("path") or "").strip()
    card_json = str(args.get("card_json") or "").strip()
    jwks_path = str(args.get("jwks_path") or "").strip()
    jwks_json = str(args.get("jwks_json") or "").strip()
    sym_algs = tuple(
        str(x).strip() for x in (args.get("symmetric_algorithms") or ()) if str(x).strip()
    )

    if path_str and card_json:
        raise ValueError("Provide at most one of 'path' or 'card_json'.")
    if jwks_path and jwks_json:
        raise ValueError("Provide at most one of 'jwks_path' or 'jwks_json'.")
    if not path_str and not card_json and not sym_algs:
        raise ValueError("Provide 'path', 'card_json', or 'symmetric_algorithms'.")
    if path_str.lower().startswith(("http://", "https://")) or jwks_path.lower().startswith(
        ("http://", "https://")
    ):
        raise ValueError(
            "audit_pqc_readiness is offline/deterministic (openWorldHint=false); "
            "pass a local file path or inline JSON."
        )

    if path_str:
        target_in: Any = Path(path_str)
        src_label = str(Path(path_str))
    elif card_json:
        target_in = card_json
        src_label = "<inline:card_json>"
    else:
        target_in = {"symmetric_algorithms": list(sym_algs)}
        src_label = "<inline:symmetric_algorithms>"
        sym_algs = ()

    jwks_in: Any = None
    if jwks_path:
        jwks_in = Path(jwks_path)
    elif jwks_json:
        jwks_in = jwks_json

    rep = audit_pqc_readiness(
        target_in,
        jwks=jwks_in,
        symmetric_algorithms=sym_algs,
        require_crypto_verification=not bool(args.get("allow_unverified_signature", False)),
        now_epoch=args.get("now_epoch"),
    )
    return {
        "tool": "audit_pqc_readiness",
        "source": src_label,
        **rep.to_dict(),
    }


_TOOL_DISPATCH: dict[str, Callable[[Mapping[str, Any]], dict[str, Any]]] = {
    # Canonical v0.8.0 8-tool suite
    "scan_mcp_tools": _handle_scan_mcp_tools,
    "check_mcp_pin_drift": _handle_check_mcp_pin_drift,
    "audit_a2a_agent_card": _handle_audit_a2a_agent_card,
    "scan_a2a_lockfile_cves": _handle_scan_a2a_lockfile_cves,
    "verify_a2a_mcp_attenuation": _handle_verify_a2a_mcp_attenuation,
    "verify_a2a_x402_mandate": _handle_verify_a2a_x402_mandate,
    "export_security_sarif": _handle_export_security_sarif,
    "audit_pqc_readiness": _handle_audit_pqc_readiness,
    # Backward-compatible v0.6.0 aliases
    "guard_scan_mcp_tools": _handle_guard_scan_mcp_tools,
    "guard_verify_mcp_pins": _handle_guard_verify_mcp_pins,
    "a2a_audit_agent_card": _handle_a2a_audit_agent_card,
    "a2a_check_jcs_divergence": _handle_a2a_check_jcs_divergence,
    "a2a_scan_lockfiles_sca": _handle_a2a_scan_lockfiles_sca,
    "guard_audit_mcp_toolbox": _handle_guard_audit_mcp_toolbox,
}

_TOOL_SCHEMAS_BY_NAME: dict[str, dict[str, Any]] = {
    **_LEGACY_V06_TOOL_SCHEMAS,
    **{str(t["name"]): t["inputSchema"] for t in MCP_SECURITY_TOOLS},
}

_PROMPTS_BY_NAME: dict[str, dict[str, Any]] = {
    str(p["name"]): p for p in MCP_SECURITY_PROMPTS
}


def _render_prompt_messages(name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
    if name == "audit-live-a2a-agent":
        agent_url = str(arguments.get("agent_url") or "").strip()
        text = (
            f"Run a full A2A v1.0.1 security audit against `{agent_url}`:\n"
            f"1. Call `audit_a2a_agent_card` with `target={agent_url!r}`, `auto_jwks=true`, "
            "and `strict_v1=true`.\n"
            "2. Verify RFC 8785 JCS canonicalization, `/.well-known/jwks.json` Ed25519/ES256 "
            "signatures, `a2a-tck#261 S4-REJECT-005` ProtoJSON dual-case smuggling protection, "
            "and SSRF-safe endpoint hygiene.\n"
            "3. Call `export_security_sarif` on the audit output and summarize any findings "
            "with exact remediation steps."
        )
    elif name == "audit-mcp-server-tools":
        tools_json = str(arguments.get("tools_json") or "").strip()
        text = (
            "Audit the following MCP `tools/list` definitions for poisoning and pin baseline:\n"
            f"1. Call `scan_mcp_tools` on `{tools_json}` to inspect all 5 prompt-injection "
            "layers, Unicode Tag/BiDi smuggling, homoglyphs, and dangerous `$ref`/exec schemas.\n"
            "2. Call `check_mcp_pin_drift` on the same payload to mint canonical SHA-256 "
            "baseline pins across `(name, description, inputSchema, annotations)`.\n"
            "3. Report any flagged tools or confirm clean baseline hashes."
        )
    elif name == "verify-x402-delegation-chain":
        parent_scopes = str(arguments.get("parent_scopes") or "").strip()
        child_tools = str(arguments.get("child_tools") or "").strip()
        max_amount_minor = str(arguments.get("max_amount_minor") or "").strip()
        text = (
            "Verify monotonic A2A -> MCP delegation and AP2/x402 spend guardrails:\n"
            f"1. Call `verify_a2a_mcp_attenuation` with `parent_scopes` ({parent_scopes}) and "
            f"`child_tools` ({child_tools}) to confirm zero confused-deputy privilege widening.\n"
            f"2. Call `verify_a2a_x402_mandate` with `max_amount_minor={max_amount_minor}` "
            "to enforce integer minor-unit spend caps, payee binding, expiry, and replay-nonce "
            "uniqueness before authorizing payment."
        )
    else:  # pragma: no cover
        raise ValueError(f"Unknown prompt: {name!r}")

    return {
        "description": _PROMPTS_BY_NAME[name]["description"],
        "messages": [
            {
                "role": "user",
                "content": {
                    "type": "text",
                    "text": text,
                },
            }
        ],
    }


def _read_resource_contents(uri: str) -> dict[str, Any]:
    if uri == RESOURCE_URI_ADVISORIES:
        from .a2a_sca import A2A_SDK_ADVISORIES

        catalog = {
            "catalog_version": "2026.07",
            "generator": f"{SERVER_NAME}/{SERVER_VERSION}",
            "total_advisories": len(A2A_SDK_ADVISORIES),
            "advisories": [
                {
                    "cve_id": adv.cve_id,
                    "ghsa_id": adv.ghsa_id,
                    "ecosystem": adv.ecosystem,
                    "packages": list(adv.packages),
                    "fixed_version": adv.fixed_version,
                    "inclusive_max": adv.inclusive_max,
                    "severity": adv.severity,
                    "a2abreak_ref": adv.a2abreak_ref,
                    "summary": adv.summary,
                    "maven_artifacts": list(adv.maven_artifacts),
                }
                for adv in A2A_SDK_ADVISORIES
            ],
        }
        return {
            "contents": [
                {
                    "uri": RESOURCE_URI_ADVISORIES,
                    "mimeType": "application/json",
                    "text": json.dumps(catalog, indent=2, ensure_ascii=False),
                }
            ]
        }

    if uri == RESOURCE_URI_S4_PROTOJSON_JCS:
        return {
            "contents": [
                {
                    "uri": RESOURCE_URI_S4_PROTOJSON_JCS,
                    "mimeType": "text/markdown",
                    "text": _S4_PROTOJSON_JCS_DOC,
                }
            ]
        }

    raise KeyError(uri)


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
        if expected_type == "integer" and (not isinstance(val, int) or isinstance(val, bool)):
            raise ValueError(f"Argument {key!r} must be an integer (not float or boolean).")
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
                        "Zero-dependency MCP & A2A v1.0.1 security guardrails server exposing "
                        "8 strictly read-only verification tools, 3 prompts, and 2 resources."
                    ),
                },
            )

        if method == "ping":
            return _jsonrpc_result(req_id, {})

        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": list(MCP_SECURITY_TOOLS)})

        if method == "resources/list":
            return _jsonrpc_result(req_id, {"resources": list(MCP_SECURITY_RESOURCES)})

        if method == "resources/templates/list":
            return _jsonrpc_result(req_id, {"resourceTemplates": []})

        if method == "resources/read":
            uri = params_map.get("uri")
            if not isinstance(uri, str) or not uri.strip():
                return _jsonrpc_error(
                    req_id,
                    JSONRPC_INVALID_PARAMS,
                    "Invalid params: 'uri' must be a non-empty string.",
                )
            try:
                return _jsonrpc_result(req_id, _read_resource_contents(uri.strip()))
            except KeyError:
                return _jsonrpc_error(
                    req_id,
                    JSONRPC_INVALID_PARAMS,
                    f"Unknown MCP resource URI: {uri!r}",
                )

        if method == "prompts/list":
            return _jsonrpc_result(req_id, {"prompts": list(MCP_SECURITY_PROMPTS)})

        if method == "prompts/get":
            prompt_name = params_map.get("name")
            if not isinstance(prompt_name, str) or prompt_name not in _PROMPTS_BY_NAME:
                return _jsonrpc_error(
                    req_id,
                    JSONRPC_INVALID_PARAMS,
                    f"Unknown MCP prompt: {prompt_name!r}",
                )
            raw_p_args = params_map.get("arguments")
            if raw_p_args is not None and not isinstance(raw_p_args, Mapping):
                return _jsonrpc_error(
                    req_id,
                    JSONRPC_INVALID_PARAMS,
                    "Invalid params: prompt 'arguments' must be a JSON object.",
                )
            p_args: Mapping[str, Any] = raw_p_args or {}
            spec = _PROMPTS_BY_NAME[prompt_name]
            for arg_def in spec.get("arguments", ()):
                if arg_def.get("required") and not str(p_args.get(arg_def["name"]) or "").strip():
                    return _jsonrpc_error(
                        req_id,
                        JSONRPC_INVALID_PARAMS,
                        (
                            f"Missing required argument {arg_def['name']!r} "
                            f"for prompt {prompt_name!r}."
                        ),
                    )
            return _jsonrpc_result(req_id, _render_prompt_messages(prompt_name, p_args))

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
            except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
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
    """Entrypoint for ``mcp-tool-guard-server`` and ``python -m mcp_tool_guard.mcp_server``."""
    args = list(sys.argv[1:] if argv is None else argv)
    if any(flag in args for flag in ("-V", "--version")):
        sys.stdout.write(f"{SERVER_NAME}-server {SERVER_VERSION}\n")
        sys.stdout.flush()
        return 0
    if any(flag in args for flag in ("-h", "--help")):
        sys.stdout.write(
            f"usage: {SERVER_NAME}-server [--version] [--help]\n\n"
            "Zero-dependency JSON-RPC 2.0 stdio MCP server exposing 8 read-only MCP & A2A v1.0.1 "
            "security auditing tools, 3 prompts, and 2 resources.\n"
        )
        sys.stdout.flush()
        return 0
    return run_mcp_stdio_server()


if __name__ == "__main__":
    raise SystemExit(main())
