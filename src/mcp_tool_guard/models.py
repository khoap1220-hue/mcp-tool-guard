"""Data models for mcp-tool-guard."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

PolicyDecision = Literal["allowed", "human_review", "denied"]
DriftSeverity = Literal["NONE", "LOW", "MEDIUM", "HIGH"]

KNOWN_MCP_TOOL_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "title",
        "description",
        "inputSchema",
        "outputSchema",
        "annotations",
    }
)


@dataclass(frozen=True)
class MCPToolDefinition:
    """Canonical representation of an MCP tool surfaced by ``tools/list``.

    Covers every standard model- and policy-visible MCP field (``name``, ``title``,
    ``description``, ``inputSchema``, ``outputSchema``, ``annotations``) and
    preserves unknown/vendor extension keys in ``extra_fields`` so extension
    metadata cannot mutate silently outside the pin hash.
    """

    server_name: str
    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    annotations: dict[str, Any] = field(default_factory=dict)
    title: str = ""
    output_schema: dict[str, Any] = field(default_factory=dict)
    extra_fields: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_mcp_dict(
        cls,
        raw: Mapping[str, Any],
        *,
        server_name: str,
    ) -> MCPToolDefinition:
        """Build a tool definition from a raw MCP ``tools/list`` entry."""
        if not isinstance(raw, Mapping):
            raise TypeError("tool entry must be a JSON object")
        name = raw.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("MCP tool entry requires a non-empty string 'name'")

        title = raw.get("title", "")
        if title is None:
            title = ""
        if not isinstance(title, str):
            raise ValueError(f"tool '{name}' field 'title' must be a string")

        description = raw.get("description", "")
        if description is None:
            description = ""
        if not isinstance(description, str):
            raise ValueError(f"tool '{name}' field 'description' must be a string")

        input_schema = raw.get("inputSchema", {})
        if input_schema is None:
            input_schema = {}
        if not isinstance(input_schema, Mapping):
            raise ValueError(f"tool '{name}' field 'inputSchema' must be an object")

        output_schema = raw.get("outputSchema", {})
        if output_schema is None:
            output_schema = {}
        if not isinstance(output_schema, Mapping):
            raise ValueError(f"tool '{name}' field 'outputSchema' must be an object")

        annotations = raw.get("annotations", {})
        if annotations is None:
            annotations = {}
        if not isinstance(annotations, Mapping):
            raise ValueError(f"tool '{name}' field 'annotations' must be an object")

        extra = {
            str(k): v
            for k, v in raw.items()
            if str(k) not in KNOWN_MCP_TOOL_KEYS
        }

        return cls(
            server_name=server_name,
            name=name,
            title=title,
            description=description,
            input_schema=dict(input_schema),
            output_schema=dict(output_schema),
            annotations=dict(annotations),
            extra_fields=extra,
        )

    def to_raw_payload(self) -> dict[str, Any]:
        """Return un-normalized MCP payload preserving all standard and extra keys."""
        payload: dict[str, Any] = {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": self.input_schema,
            "outputSchema": self.output_schema,
            "annotations": self.annotations,
        }
        for key, value in sorted(self.extra_fields.items()):
            if key not in KNOWN_MCP_TOOL_KEYS:
                payload[key] = value
        return payload


@dataclass(frozen=True)
class AnnotationLoosening:
    """One detected safety-loosening change on an MCP ToolAnnotations hint."""

    hint: str
    previous: Any
    current: Any
    reason: str


@dataclass(frozen=True)
class DriftReport:
    """Structured diff & severity assessment between pinned and incoming tool snapshots."""

    drifted: bool
    severity: DriftSeverity
    previous_hash: str
    current_hash: str
    changed_fields: tuple[str, ...] = ()
    field_diffs: dict[str, dict[str, Any]] = field(default_factory=dict)
    annotation_loosenings: tuple[AnnotationLoosening, ...] = ()


@dataclass(frozen=True)
class InjectionResult:
    """Result from the 5-layer tool-poisoning and prompt-injection scanner."""

    detected: bool
    layer: int = 0
    pattern: str = ""
    source: str = ""
    method: str = ""
    score: float = 0.0


@dataclass(frozen=True)
class TyposquatFinding:
    """Result from MCP server-name typosquatting and confusable detection."""

    flagged: bool
    incoming_server: str
    matched_trusted_server: str = ""
    reason: str = ""  # "CONFUSABLE_SPOOF" | "TYPOSQUAT_EDIT_DISTANCE_1"
    edit_distance: int = 0


@dataclass(frozen=True)
class PinRecord:
    """Pinned baseline and optional pending drift state for one (server, tool) pair."""

    server_name: str
    tool_name: str
    pinned_hash: str
    canonical_snapshot: dict[str, Any]
    pinned_at: str
    accepted_by: str = "first_sight"
    pending_drift_hash: str | None = None
    pending_drift_snapshot: dict[str, Any] | None = None
    pending_review_id: str | None = None
    pending_drift_severity: DriftSeverity | None = None


@dataclass(frozen=True)
class AuditEntry:
    """Single entry in the SHA-256 hash-chained audit trail."""

    seq: int
    timestamp: str
    event_type: str
    server_name: str
    tool_name: str
    actor: str
    decision: str
    reason: str
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str


@dataclass(frozen=True)
class ToolEvaluationDecision:
    """Outcome of evaluating an MCP tool definition through MCPToolGuard."""

    decision: PolicyDecision
    allowed: bool
    requires_human_review: bool
    reason: str
    tool_hash: str
    pin_status: str
    review_id: str | None = None
    drift_severity: DriftSeverity = "NONE"
    changed_fields: tuple[str, ...] = ()
    field_diffs: dict[str, dict[str, Any]] = field(default_factory=dict)
    annotation_loosenings: tuple[AnnotationLoosening, ...] = ()
    previous_hash: str | None = None
    injection: InjectionResult | None = None
    typosquat: TyposquatFinding | None = None
