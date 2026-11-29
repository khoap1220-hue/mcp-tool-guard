"""mcp-tool-guard: Zero-dependency security guardrails for MCP tool definitions."""

from __future__ import annotations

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
from .typosquat import check_server_typosquat, server_skeleton

__version__ = "0.1.0"

__all__ = [
    "LOCKFILE_SCHEMA_VERSION",
    "RESTRICTIVE_ANNOTATION_HINTS",
    "AnnotationLoosening",
    "AuditEntry",
    "AuditLog",
    "DriftReport",
    "DriftSeverity",
    "InjectionResult",
    "MCPToolDefinition",
    "MCPToolGuard",
    "PinRecord",
    "PolicyDecision",
    "ToolEvaluationDecision",
    "TyposquatFinding",
    "__version__",
    "analyze_drift",
    "apply_annotation_policy",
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
    "load_tools_list_file",
    "normalize_confusables",
    "normalize_prose_whitespace",
    "parse_tools_list_payload",
    "scan_text",
    "scan_tool_definition",
    "server_skeleton",
    "strictest_decision",
]
