"""Security policy invariants and MCP ToolAnnotations drift analysis."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .canonical import diff_canonical_snapshots
from .models import AnnotationLoosening, DriftReport, DriftSeverity, PolicyDecision

DECISION_RANK: dict[PolicyDecision, int] = {
    "allowed": 0,
    "human_review": 1,
    "denied": 2,
}

# Standard MCP ToolAnnotations hints mapped to their restrictive/safe boolean value.
# Per the MCP specification, omitted hints default to the permissive/unsafe side
# (readOnlyHint=false, destructiveHint=true, idempotentHint=false, openWorldHint=true).
# Therefore removing a restrictive hint is equivalent to loosening it.
RESTRICTIVE_ANNOTATION_HINTS: dict[str, bool] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "openWorldHint": False,
    "idempotentHint": True,
}

_MISSING = object()


def strictest_decision(a: PolicyDecision, b: PolicyDecision) -> PolicyDecision:
    """Return the stricter of two policy decisions (monotonic lattice join)."""
    return a if DECISION_RANK[a] >= DECISION_RANK[b] else b


def apply_annotation_policy(
    base_decision: PolicyDecision,
    annotations: Mapping[str, Any],
    *,
    strict_annotations: bool = False,
) -> tuple[PolicyDecision, str | None]:
    """Apply untrusted MCP ToolAnnotations under the monotonicity invariant.

    Invariant:
      MCP ``annotations`` are untrusted server-supplied hints and MUST NEVER
      relax a policy decision (e.g., ``readOnlyHint: true`` can never turn
      ``denied`` or ``human_review`` into ``allowed``). They may only tighten
      ``allowed`` -> ``human_review`` when ``strict_annotations=True``.
    """
    if base_decision not in DECISION_RANK:
        raise ValueError(f"unsupported base_decision: {base_decision!r}")

    if base_decision != "allowed":
        return base_decision, None

    if not strict_annotations:
        return "allowed", None

    if annotations.get("destructiveHint") is True:
        return (
            strictest_decision(base_decision, "human_review"),
            "annotation destructiveHint=true tightened policy to human_review",
        )
    if annotations.get("readOnlyHint") is False:
        return (
            strictest_decision(base_decision, "human_review"),
            "annotation readOnlyHint=false tightened policy to human_review",
        )
    return "allowed", None


def detect_annotation_loosenings(
    old_annotations: Mapping[str, Any] | None,
    new_annotations: Mapping[str, Any] | None,
) -> tuple[AnnotationLoosening, ...]:
    """Detect any loosening or removal of restrictive MCP ToolAnnotations hints.

    Flags:
      - ``readOnlyHint``: ``True`` -> ``False`` / removed / non-True
      - ``destructiveHint``: ``False`` -> ``True`` / removed / non-False
      - ``openWorldHint``: ``False`` -> ``True`` / removed / non-False
      - ``idempotentHint``: ``True`` -> ``False`` / removed / non-True
    """
    old_map = old_annotations if isinstance(old_annotations, Mapping) else {}
    new_map = new_annotations if isinstance(new_annotations, Mapping) else {}

    findings: list[AnnotationLoosening] = []
    for hint, safe_value in RESTRICTIVE_ANNOTATION_HINTS.items():
        old_val = old_map.get(hint, _MISSING)
        new_val = new_map.get(hint, _MISSING)

        if old_val is safe_value and new_val is not safe_value:
            if new_val is _MISSING:
                reason = (
                    f"restrictive hint '{hint}' removed (was {safe_value!r}, "
                    f"reverts to permissive MCP default {not safe_value!r})"
                )
                current_serialized: Any = None
            else:
                reason = (
                    f"restrictive hint '{hint}' loosened from {safe_value!r} to {new_val!r}"
                )
                current_serialized = new_val
            findings.append(
                AnnotationLoosening(
                    hint=hint,
                    previous=old_val,
                    current=current_serialized,
                    reason=reason,
                )
            )

    return tuple(findings)


def _is_high_risk_field(field_path: str) -> bool:
    return (
        field_path in {"name", "description"}
        or field_path == "inputSchema"
        or field_path.startswith("inputSchema.")
        or field_path == "outputSchema"
        or field_path.startswith("outputSchema.")
    )


def analyze_drift(
    old_snapshot: Mapping[str, Any],
    new_snapshot: Mapping[str, Any],
    *,
    previous_hash: str,
    current_hash: str,
) -> DriftReport:
    """Compute field diffs, annotation loosenings, and drift severity."""
    if previous_hash == current_hash:
        return DriftReport(
            drifted=False,
            severity="NONE",
            previous_hash=previous_hash,
            current_hash=current_hash,
        )

    changed_fields, field_diffs = diff_canonical_snapshots(old_snapshot, new_snapshot)
    loosenings = detect_annotation_loosenings(
        old_snapshot.get("annotations"),
        new_snapshot.get("annotations"),
    )

    severity: DriftSeverity
    if loosenings or any(_is_high_risk_field(p) for p in changed_fields):
        severity = "HIGH"
    elif all(
        p.startswith("annotations.")
        and p.split(".", 1)[1] in RESTRICTIVE_ANNOTATION_HINTS
        for p in changed_fields
    ):
        severity = "LOW"
    else:
        severity = "MEDIUM"

    return DriftReport(
        drifted=True,
        severity=severity,
        previous_hash=previous_hash,
        current_hash=current_hash,
        changed_fields=changed_fields,
        field_diffs=field_diffs,
        annotation_loosenings=loosenings,
    )
