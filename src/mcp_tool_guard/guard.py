"""Stateful MCPToolGuard gate with pinning, drift analysis, and lockfile I/O."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .audit import AuditLog
from .canonical import (
    canonical_json_bytes,
    canonical_tool_payload,
)
from .models import (
    MCPToolDefinition,
    PinRecord,
    PolicyDecision,
    ToolEvaluationDecision,
)
from .policy import analyze_drift, apply_annotation_policy, strictest_decision
from .scanner import scan_tool_definition
from .typosquat import check_server_typosquat

LOCKFILE_SCHEMA_VERSION = 1


class MCPToolGuard:
    """Stateful MCP tool-definition security gate.

    Combines:
      - Canonical SHA-256 tool-definition pinning across all model/policy fields
      - Monotonic annotation guardrails (annotations never relax a policy decision)
      - HIGH-severity detection for MCP ToolAnnotations loosening or removal
      - 5-layer tool-poisoning and prompt-injection scanning
      - Server-name typosquatting and confusable detection
      - Tamper-evident hash-chained audit logging
    """

    def __init__(
        self,
        *,
        trusted_servers: Sequence[str] = (),
        block_on_injection: bool = True,
        strict_annotations: bool = False,
        audit_log: AuditLog | None = None,
    ) -> None:
        self._trusted_servers: set[str] = {s.strip() for s in trusted_servers if s.strip()}
        self._block_on_injection = block_on_injection
        self._strict_annotations = strict_annotations
        self.audit = audit_log if audit_log is not None else AuditLog()
        self._pins: dict[tuple[str, str], PinRecord] = {}

    @property
    def trusted_servers(self) -> frozenset[str]:
        return frozenset(self._trusted_servers)

    @property
    def pins(self) -> dict[tuple[str, str], PinRecord]:
        return dict(self._pins)

    def trust_server(self, server_name: str, *, actor: str = "operator") -> None:
        clean = server_name.strip()
        if not clean:
            raise ValueError("server_name must be non-empty")
        self._trusted_servers.add(clean)
        self.audit.record(
            event_type="mcp.server.trusted",
            server_name=clean,
            tool_name="*",
            actor=actor,
            decision="allowed",
            reason="server added to trusted allowlist",
            details={"server_name": clean},
        )

    def get_pin(self, server_name: str, tool_name: str) -> PinRecord | None:
        return self._pins.get((server_name.strip(), tool_name.strip()))

    def evaluate_tool(
        self,
        tool: MCPToolDefinition,
        *,
        actor: str = "agent",
        base_decision: PolicyDecision = "allowed",
        allow_first_sight_pin: bool = True,
    ) -> ToolEvaluationDecision:
        """Evaluate an MCP tool definition prior to admitting or executing calls."""
        server = tool.server_name.strip()
        tname = tool.name.strip()
        if not server or not tname:
            raise ValueError("tool.server_name and tool.name must be non-empty")

        snapshot = canonical_tool_payload(tool)
        tool_hash = hashlib.sha256(canonical_json_bytes(snapshot)).hexdigest()
        key = (server, tname)

        # 1. Server typosquatting / confusable check
        typo = check_server_typosquat(server, tuple(self._trusted_servers))
        if typo.flagged:
            final_dec = strictest_decision(base_decision, "human_review")
            review_id = self._deterministic_review_id("typosquat", server, tname, tool_hash)
            reason = (
                f"server '{server}' flagged as {typo.reason} against trusted server "
                f"'{typo.matched_trusted_server}' (edit_distance={typo.edit_distance})"
            )
            self.audit.record(
                event_type="mcp.server.typosquat_flagged",
                server_name=server,
                tool_name=tname,
                actor=actor,
                decision=final_dec,
                reason=reason,
                details={
                    "matched_trusted_server": typo.matched_trusted_server,
                    "typo_reason": typo.reason,
                    "edit_distance": typo.edit_distance,
                    "tool_hash": tool_hash,
                    "review_id": review_id,
                },
            )
            return ToolEvaluationDecision(
                decision=final_dec,
                allowed=False,
                requires_human_review=(final_dec == "human_review"),
                reason=reason,
                tool_hash=tool_hash,
                pin_status="UNPINNED_TYPOSQUAT",
                review_id=review_id,
                typosquat=typo,
            )

        # 2. Steady-state cryptographic pin fast path:
        # If the incoming tool's SHA-256 canonical hash matches an already-vetted pin
        # (and canonicalization preserves Unicode invisibles & all visible/policy fields),
        # we skip redundant re-scanning and directly enforce monotonic annotation policy.
        existing = self._pins.get(key)
        if existing is not None and existing.pinned_hash == tool_hash:
            final_dec, tighten_reason = apply_annotation_policy(
                base_decision,
                tool.annotations,
                strict_annotations=self._strict_annotations,
            )
            reason = tighten_reason or (
                "tool definition matches pinned hash"
                if final_dec == "allowed"
                else f"tool matches pin hash; base policy enforces {final_dec}"
            )
            return ToolEvaluationDecision(
                decision=final_dec,
                allowed=(final_dec == "allowed"),
                requires_human_review=(final_dec == "human_review"),
                reason=reason,
                tool_hash=tool_hash,
                pin_status="PIN_MATCH",
                typosquat=typo,
            )

        # 3. 5-layer tool-poisoning and prompt-injection scan (first sight & any drift)
        inj = scan_tool_definition(tool)
        if inj.detected:
            raw_dec: PolicyDecision = "denied" if self._block_on_injection else "human_review"
            final_dec = strictest_decision(base_decision, raw_dec)
            requires_review = final_dec == "human_review"
            review_id = (
                self._deterministic_review_id("injection", server, tname, tool_hash)
                if requires_review
                else None
            )
            reason = (
                f"tool poisoning/prompt injection detected in {inj.source} via layer {inj.layer} "
                f"{inj.method} (pattern='{inj.pattern}', score={inj.score})"
            )
            self.audit.record(
                event_type="mcp.tool.injection_detected",
                server_name=server,
                tool_name=tname,
                actor=actor,
                decision=final_dec,
                reason=reason,
                details={
                    "layer": inj.layer,
                    "source": inj.source,
                    "method": inj.method,
                    "pattern": inj.pattern,
                    "score": inj.score,
                    "tool_hash": tool_hash,
                },
            )
            return ToolEvaluationDecision(
                decision=final_dec,
                allowed=False,
                requires_human_review=requires_review,
                reason=reason,
                tool_hash=tool_hash,
                pin_status="REJECTED_INJECTION",
                review_id=review_id,
                injection=inj,
                typosquat=typo,
            )

        # 4. First-sight pin vs locked-verification vs rug-pull drift check
        if existing is None:
            if base_decision == "denied":
                reason = "caller policy denied tool; not pinned"
                self.audit.record(
                    event_type="mcp.tool.policy_denied",
                    server_name=server,
                    tool_name=tname,
                    actor=actor,
                    decision="denied",
                    reason=reason,
                    details={"tool_hash": tool_hash},
                )
                return ToolEvaluationDecision(
                    decision="denied",
                    allowed=False,
                    requires_human_review=False,
                    reason=reason,
                    tool_hash=tool_hash,
                    pin_status="UNPINNED_POLICY_DENIED",
                    injection=inj,
                    typosquat=typo,
                )

            if not allow_first_sight_pin:
                final_dec = strictest_decision(base_decision, "human_review")
                review_id = self._deterministic_review_id("unpinned", server, tname, tool_hash)
                reason = f"unpinned tool '{server}/{tname}' requires human review in verify mode"
                self.audit.record(
                    event_type="mcp.tool.unpinned_detected",
                    server_name=server,
                    tool_name=tname,
                    actor=actor,
                    decision=final_dec,
                    reason=reason,
                    details={"tool_hash": tool_hash, "review_id": review_id},
                )
                return ToolEvaluationDecision(
                    decision=final_dec,
                    allowed=False,
                    requires_human_review=(final_dec == "human_review"),
                    reason=reason,
                    tool_hash=tool_hash,
                    pin_status="UNPINNED_NEW_TOOL",
                    review_id=review_id,
                    injection=inj,
                    typosquat=typo,
                )

            now_iso = datetime.now(timezone.utc).isoformat()
            self._pins[key] = PinRecord(
                server_name=server,
                tool_name=tname,
                pinned_hash=tool_hash,
                canonical_snapshot=snapshot,
                pinned_at=now_iso,
            )
            self._trusted_servers.add(server)
            final_dec, tighten_reason = apply_annotation_policy(
                base_decision,
                tool.annotations,
                strict_annotations=self._strict_annotations,
            )
            reason = tighten_reason or (
                "tool definition pinned on first sight"
                if final_dec == "allowed"
                else f"tool definition pinned on first sight; policy requires {final_dec}"
            )
            self.audit.record(
                event_type="mcp.tool.pinned",
                server_name=server,
                tool_name=tname,
                actor=actor,
                decision=final_dec,
                reason=reason,
                details={"pinned_hash": tool_hash},
            )
            return ToolEvaluationDecision(
                decision=final_dec,
                allowed=(final_dec == "allowed"),
                requires_human_review=(final_dec == "human_review"),
                reason=reason,
                tool_hash=tool_hash,
                pin_status="FIRST_SIGHT_PINNED",
                injection=inj,
                typosquat=typo,
            )

        # Rug-pull / silent drift detected -> analyze severity & force human_review (never relax)
        drift = analyze_drift(
            existing.canonical_snapshot,
            snapshot,
            previous_hash=existing.pinned_hash,
            current_hash=tool_hash,
        )
        final_dec = strictest_decision(base_decision, "human_review")
        review_id = self._deterministic_review_id("drift", server, tname, tool_hash)
        self._pins[key] = PinRecord(
            server_name=existing.server_name,
            tool_name=existing.tool_name,
            pinned_hash=existing.pinned_hash,
            canonical_snapshot=existing.canonical_snapshot,
            pinned_at=existing.pinned_at,
            accepted_by=existing.accepted_by,
            pending_drift_hash=tool_hash,
            pending_drift_snapshot=snapshot,
            pending_review_id=review_id,
            pending_drift_severity=drift.severity,
        )

        loosening_details = [
            {
                "hint": item.hint,
                "previous": item.previous,
                "current": item.current,
                "reason": item.reason,
            }
            for item in drift.annotation_loosenings
        ]
        loosening_suffix = (
            f"; annotation_loosening={[item.hint for item in drift.annotation_loosenings]}"
            if drift.annotation_loosenings
            else ""
        )
        reason = (
            f"MCP tool definition drift ({drift.severity}) detected for '{server}/{tname}': "
            f"changed fields={list(drift.changed_fields)}{loosening_suffix} "
            f"(pinned={existing.pinned_hash[:12]}.. -> current={tool_hash[:12]}..)"
        )
        self.audit.record(
            event_type="mcp.tool.drift_detected",
            server_name=server,
            tool_name=tname,
            actor=actor,
            decision=final_dec,
            reason=reason,
            details={
                "drift_severity": drift.severity,
                "previous_hash": existing.pinned_hash,
                "current_hash": tool_hash,
                "changed_fields": list(drift.changed_fields),
                "field_diffs": drift.field_diffs,
                "annotation_loosenings": loosening_details,
                "review_id": review_id,
            },
        )
        return ToolEvaluationDecision(
            decision=final_dec,
            allowed=False,
            requires_human_review=(final_dec == "human_review"),
            reason=reason,
            tool_hash=tool_hash,
            pin_status="DRIFT_PENDING_REVIEW",
            review_id=review_id,
            drift_severity=drift.severity,
            changed_fields=drift.changed_fields,
            field_diffs=drift.field_diffs,
            annotation_loosenings=drift.annotation_loosenings,
            previous_hash=existing.pinned_hash,
            injection=inj,
            typosquat=typo,
        )

    def evaluate_tools(
        self,
        tools: Sequence[MCPToolDefinition],
        *,
        actor: str = "agent",
        base_decision: PolicyDecision = "allowed",
        allow_first_sight_pin: bool = True,
    ) -> list[ToolEvaluationDecision]:
        """Evaluate a batch of MCP tool definitions in order."""
        return [
            self.evaluate_tool(
                tool,
                actor=actor,
                base_decision=base_decision,
                allow_first_sight_pin=allow_first_sight_pin,
            )
            for tool in tools
        ]

    def accept_tool_drift(
        self,
        *,
        server_name: str,
        tool_name: str,
        expected_new_hash: str,
        reviewer_id: str,
        requesting_actor: str = "agent",
        note: str = "",
    ) -> PinRecord:
        """Promote a pending drifted tool definition after human approval.

        Enforces separation of duties (``reviewer_id != requesting_actor``) and
        TOCTOU hash verification (``expected_new_hash == pending_drift_hash``).
        """
        clean_reviewer = reviewer_id.strip()
        if not clean_reviewer:
            raise ValueError("reviewer_id is required to accept MCP tool drift")
        if clean_reviewer == requesting_actor.strip():
            raise PermissionError("an actor cannot resolve its own human_review drift item")

        key = (server_name.strip(), tool_name.strip())
        existing = self._pins.get(key)
        if (
            existing is None
            or not existing.pending_drift_hash
            or existing.pending_drift_snapshot is None
        ):
            raise LookupError(f"no pending tool drift review for '{server_name}/{tool_name}'")

        if existing.pending_drift_hash != expected_new_hash.strip():
            raise ValueError(
                "TOCTOU hash mismatch: pending tool definition changed again since review opened"
            )

        updated = PinRecord(
            server_name=existing.server_name,
            tool_name=existing.tool_name,
            pinned_hash=existing.pending_drift_hash,
            canonical_snapshot=existing.pending_drift_snapshot,
            pinned_at=datetime.now(timezone.utc).isoformat(),
            accepted_by=clean_reviewer,
            pending_drift_hash=None,
            pending_drift_snapshot=None,
            pending_review_id=None,
            pending_drift_severity=None,
        )
        self._pins[key] = updated
        self.audit.record(
            event_type="mcp.tool.drift_accepted",
            server_name=updated.server_name,
            tool_name=updated.tool_name,
            actor=clean_reviewer,
            decision="allowed",
            reason=f"human reviewer '{clean_reviewer}' accepted updated MCP tool pin",
            details={
                "previous_hash": existing.pinned_hash,
                "accepted_hash": updated.pinned_hash,
                "review_id": existing.pending_review_id,
                "previous_drift_severity": existing.pending_drift_severity,
                "note": note,
            },
        )
        return updated

    def export_lockfile(self) -> dict[str, Any]:
        """Serialize pinned baselines and trusted servers into a deterministic lockfile dict."""
        pins_serialized: dict[str, dict[str, Any]] = {}
        for server, tool in sorted(self._pins.keys()):
            rec = self._pins[(server, tool)]
            pins_serialized[f"{server}::{tool}"] = {
                "server_name": rec.server_name,
                "tool_name": rec.tool_name,
                "pinned_hash": rec.pinned_hash,
                "pinned_at": rec.pinned_at,
                "accepted_by": rec.accepted_by,
                "canonical_snapshot": rec.canonical_snapshot,
            }
        return {
            "schema_version": LOCKFILE_SCHEMA_VERSION,
            "trusted_servers": sorted(self._trusted_servers),
            "pins": pins_serialized,
        }

    def save_lockfile(self, path: str | Path) -> None:
        """Write deterministic JSON lockfile to disk."""
        payload = self.export_lockfile()
        Path(path).write_text(
            json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    @classmethod
    def from_lockfile_dict(
        cls,
        data: dict[str, Any],
        *,
        block_on_injection: bool = True,
        strict_annotations: bool = False,
        audit_log: AuditLog | None = None,
    ) -> MCPToolGuard:
        """Load an ``MCPToolGuard`` instance from a lockfile dictionary with hash verification."""
        version = data.get("schema_version")
        if version != LOCKFILE_SCHEMA_VERSION:
            raise ValueError(f"unsupported lockfile schema_version: {version!r}")

        trusted = data.get("trusted_servers", [])
        if not isinstance(trusted, list):
            raise ValueError("lockfile 'trusted_servers' must be a list")

        guard = cls(
            trusted_servers=[str(s) for s in trusted],
            block_on_injection=block_on_injection,
            strict_annotations=strict_annotations,
            audit_log=audit_log,
        )
        raw_pins = data.get("pins", {})
        if not isinstance(raw_pins, dict):
            raise ValueError("lockfile 'pins' must be an object")

        for pin_key, entry in raw_pins.items():
            if not isinstance(entry, dict):
                raise ValueError(f"lockfile pin entry '{pin_key}' must be an object")
            srv = str(entry["server_name"]).strip()
            tname = str(entry["tool_name"]).strip()
            pinned_hash = str(entry["pinned_hash"]).strip()
            snapshot = entry["canonical_snapshot"]
            computed = hashlib.sha256(canonical_json_bytes(snapshot)).hexdigest()
            if computed != pinned_hash:
                raise ValueError(
                    f"lockfile integrity failure for '{srv}/{tname}': "
                    f"expected {pinned_hash}, computed {computed}"
                )
            # Re-verify that loaded lockfile snapshot is free of tool poisoning.
            pinned_tool = MCPToolDefinition.from_mcp_dict(snapshot, server_name=srv)
            inj = scan_tool_definition(pinned_tool)
            if inj.detected:
                raise ValueError(
                    f"lockfile contains poisoned tool '{srv}/{tname}' "
                    f"(layer {inj.layer} {inj.method} in {inj.source})"
                )
            guard._pins[(srv, tname)] = PinRecord(
                server_name=srv,
                tool_name=tname,
                pinned_hash=pinned_hash,
                canonical_snapshot=snapshot,
                pinned_at=str(entry.get("pinned_at", "")),
                accepted_by=str(entry.get("accepted_by", "lockfile")),
            )
            guard._trusted_servers.add(srv)

        return guard

    @classmethod
    def load_lockfile(
        cls,
        path: str | Path,
        *,
        block_on_injection: bool = True,
        strict_annotations: bool = False,
        audit_log: AuditLog | None = None,
    ) -> MCPToolGuard:
        """Load and verify a lockfile from disk."""
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("lockfile root must be a JSON object")
        return cls.from_lockfile_dict(
            raw,
            block_on_injection=block_on_injection,
            strict_annotations=strict_annotations,
            audit_log=audit_log,
        )

    @staticmethod
    def _deterministic_review_id(kind: str, server: str, tool: str, digest: str) -> str:
        raw = f"{kind}:{server}:{tool}:{digest}".encode()
        return f"rev_{kind}_{hashlib.sha256(raw).hexdigest()[:16]}"
