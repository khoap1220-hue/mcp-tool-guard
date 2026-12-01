"""mcp-tool-guard: Zero-dependency security guardrails for MCP & A2A ecosystems."""

from __future__ import annotations

from .a2a_attenuation import (
    GENESIS_GRANT_DIGEST,
    AttenuationVerificationResult,
    CapabilityGrant,
    attenuate_grant,
    mint_root_grant,
    verify_attenuation_chain,
)
from .a2a_x402 import (
    BASE_MAINNET_NETWORK,
    BASE_MAINNET_USDC_ASSET,
    USDC_DECIMALS,
    X402PaymentCheck,
    build_agent_card,
    build_x402_payment_required,
    usdc_to_atomic_units,
    validate_x402_payment_envelope,
)
from .audit import AuditLog
from .canonical import (
    canonical_json_bytes,
    canonical_tool_payload,
    compute_tool_pin_hash,
    diff_canonical_snapshots,
    normalize_prose_whitespace,
)
from .guard import LOCKFILE_SCHEMA_VERSION, MCPToolGuard
from .loader import load_tools_list_file, parse_tools_list_payload
from .models import (
    AnnotationLoosening,
    AuditEntry,
    DriftReport,
    DriftSeverity,
    InjectionResult,
    MCPToolDefinition,
    PinRecord,
    PolicyDecision,
    ToolEvaluationDecision,
    TyposquatFinding,
)
from .policy import (
    RESTRICTIVE_ANNOTATION_HINTS,
    analyze_drift,
    apply_annotation_policy,
    detect_annotation_loosenings,
    strictest_decision,
)
from .scanner import (
    damerau_levenshtein,
    damerau_levenshtein_bounded,
    decode_unicode_tags,
    has_unicode_tag_smuggling,
    normalize_confusables,
    scan_text,
    scan_tool_definition,
)
from .stateless import (
    NAMED_MCP_METHODS,
    ReplicaConsensusResult,
    StatelessHeaderCheckResult,
    verify_replica_consensus,
    verify_stateless_request_headers,
)
from .toolbox_audit import (
    TaskHandleCheckResult,
    ToolboxAuditReport,
    ToolboxFinding,
    audit_mcp_toolbox_yaml,
    issue_task_handle_binding,
    scan_mcp_app_metadata,
    verify_task_handle_binding,
)
from .typosquat import check_server_typosquat, server_skeleton

__version__ = "0.2.0"

__all__ = [
    "BASE_MAINNET_NETWORK",
    "BASE_MAINNET_USDC_ASSET",
    "GENESIS_GRANT_DIGEST",
    "LOCKFILE_SCHEMA_VERSION",
    "NAMED_MCP_METHODS",
    "RESTRICTIVE_ANNOTATION_HINTS",
    "USDC_DECIMALS",
    "AnnotationLoosening",
    "AttenuationVerificationResult",
    "AuditEntry",
    "AuditLog",
    "CapabilityGrant",
    "DriftReport",
    "DriftSeverity",
    "InjectionResult",
    "MCPToolDefinition",
    "MCPToolGuard",
    "PinRecord",
    "PolicyDecision",
    "ReplicaConsensusResult",
    "StatelessHeaderCheckResult",
    "TaskHandleCheckResult",
    "ToolEvaluationDecision",
    "ToolboxAuditReport",
    "ToolboxFinding",
    "TyposquatFinding",
    "X402PaymentCheck",
    "__version__",
    "analyze_drift",
    "apply_annotation_policy",
    "attenuate_grant",
    "audit_mcp_toolbox_yaml",
    "build_agent_card",
    "build_x402_payment_required",
    "canonical_json_bytes",
    "canonical_tool_payload",
    "check_server_typosquat",
    "compute_tool_pin_hash",
    "damerau_levenshtein",
    "damerau_levenshtein_bounded",
    "decode_unicode_tags",
    "detect_annotation_loosenings",
    "diff_canonical_snapshots",
    "has_unicode_tag_smuggling",
    "issue_task_handle_binding",
    "load_tools_list_file",
    "mint_root_grant",
    "normalize_confusables",
    "normalize_prose_whitespace",
    "parse_tools_list_payload",
    "scan_mcp_app_metadata",
    "scan_text",
    "scan_tool_definition",
    "server_skeleton",
    "strictest_decision",
    "usdc_to_atomic_units",
    "validate_x402_payment_envelope",
    "verify_attenuation_chain",
    "verify_replica_consensus",
    "verify_stateless_request_headers",
    "verify_task_handle_binding",
]
