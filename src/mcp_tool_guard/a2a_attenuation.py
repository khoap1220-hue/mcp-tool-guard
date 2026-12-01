"""Monotonic Capability Attenuation for cross-hop A2A <-> MCP agent delegation.

Bridges the tool-centric vs. interaction-centric governance disconnect when an
orchestrator (e.g., Google ADK) delegates tasks to remote A2A sub-agents that
subsequently invoke MCP tools:

- Every delegation hop MUST carry a signed `CapabilityGrant` linked by SHA-256
  to its parent (`prev_digest`).
- Capabilities can ONLY shrink monotonically (`allowed_servers`, `allowed_tools`,
  `allow_mutating`, `expires_at`, `max_depth`), preventing confused-deputy
  escalation or silent fallback to over-privileged service accounts.
- Crossing `trust_zone` boundaries enforces explicit context/PII redaction
  when required by any ancestor grant.
"""

from __future__ import annotations

import hashlib
import hmac
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .canonical import canonical_json_bytes
from .models import PolicyDecision

GENESIS_GRANT_DIGEST = "0" * 64


@dataclass(frozen=True)
class CapabilityGrant:
    """One cryptographically linked capability grant in an A2A delegation chain."""

    hop_index: int
    issuer: str
    subject: str
    allowed_servers: tuple[str, ...]
    allowed_tools: tuple[str, ...]
    allow_mutating: bool
    expires_at: int
    max_depth: int
    trust_zone: str
    require_context_redaction: bool
    prev_digest: str
    signature: str

    def unsigned_payload(self) -> dict[str, Any]:
        return {
            "hop_index": self.hop_index,
            "issuer": self.issuer,
            "subject": self.subject,
            "allowed_servers": sorted(self.allowed_servers),
            "allowed_tools": sorted(self.allowed_tools),
            "allow_mutating": self.allow_mutating,
            "expires_at": self.expires_at,
            "max_depth": self.max_depth,
            "trust_zone": self.trust_zone,
            "require_context_redaction": self.require_context_redaction,
            "prev_digest": self.prev_digest,
        }

    def digest(self) -> str:
        payload = self.unsigned_payload()
        payload["signature"] = self.signature
        return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        out = self.unsigned_payload()
        out["signature"] = self.signature
        return out

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> CapabilityGrant:
        return cls(
            hop_index=int(raw["hop_index"]),
            issuer=str(raw["issuer"]),
            subject=str(raw["subject"]),
            allowed_servers=tuple(sorted(str(s) for s in raw["allowed_servers"])),
            allowed_tools=tuple(sorted(str(t) for t in raw["allowed_tools"])),
            allow_mutating=bool(raw["allow_mutating"]),
            expires_at=int(raw["expires_at"]),
            max_depth=int(raw["max_depth"]),
            trust_zone=str(raw["trust_zone"]),
            require_context_redaction=bool(raw["require_context_redaction"]),
            prev_digest=str(raw["prev_digest"]),
            signature=str(raw["signature"]),
        )


@dataclass(frozen=True)
class AttenuationVerificationResult:
    """Outcome of verifying a full A2A -> MCP capability attenuation chain."""

    allowed: bool
    decision: PolicyDecision
    hop_count: int
    effective_servers: tuple[str, ...] = ()
    effective_tools: tuple[str, ...] = ()
    cross_trust_zone: bool = False
    violations: tuple[str, ...] = ()
    reason: str = ""


def _sign_payload(payload: Mapping[str, Any], secret: bytes | str) -> str:
    key = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if not key:
        raise ValueError("HMAC secret must be non-empty")
    return hmac.new(key, canonical_json_bytes(payload), hashlib.sha256).hexdigest()


def mint_root_grant(
    *,
    issuer: str,
    subject: str,
    allowed_servers: Sequence[str],
    allowed_tools: Sequence[str],
    allow_mutating: bool = False,
    expires_at: int,
    max_depth: int = 3,
    trust_zone: str = "internal",
    require_context_redaction: bool = True,
    secret: bytes | str,
) -> CapabilityGrant:
    """Issue hop-0 root capability grant for an orchestrator agent."""
    if max_depth < 0:
        raise ValueError("max_depth must be >= 0")
    unsigned = {
        "hop_index": 0,
        "issuer": issuer.strip(),
        "subject": subject.strip(),
        "allowed_servers": sorted({s.strip() for s in allowed_servers if s.strip()}),
        "allowed_tools": sorted({t.strip() for t in allowed_tools if t.strip()}),
        "allow_mutating": bool(allow_mutating),
        "expires_at": int(expires_at),
        "max_depth": int(max_depth),
        "trust_zone": trust_zone.strip(),
        "require_context_redaction": bool(require_context_redaction),
        "prev_digest": GENESIS_GRANT_DIGEST,
    }
    sig = _sign_payload(unsigned, secret)
    return CapabilityGrant.from_dict({**unsigned, "signature": sig})


def attenuate_grant(
    parent: CapabilityGrant,
    *,
    subject: str,
    allowed_servers: Sequence[str] | None = None,
    allowed_tools: Sequence[str] | None = None,
    allow_mutating: bool | None = None,
    expires_at: int | None = None,
    max_depth: int | None = None,
    trust_zone: str | None = None,
    require_context_redaction: bool | None = None,
    secret: bytes | str,
) -> CapabilityGrant:
    """Derive a strictly attenuated child grant for a downstream A2A hop.

    Raises `ValueError` immediately if any requested field attempts to widen
    capabilities beyond the parent grant.
    """
    next_servers = (
        tuple(sorted({s.strip() for s in allowed_servers if s.strip()}))
        if allowed_servers is not None
        else parent.allowed_servers
    )
    next_tools = (
        tuple(sorted({t.strip() for t in allowed_tools if t.strip()}))
        if allowed_tools is not None
        else parent.allowed_tools
    )
    next_mutating = parent.allow_mutating if allow_mutating is None else bool(allow_mutating)
    next_exp = parent.expires_at if expires_at is None else int(expires_at)
    next_depth = parent.max_depth if max_depth is None else int(max_depth)
    next_zone = parent.trust_zone if trust_zone is None else trust_zone.strip()
    next_redact = (
        parent.require_context_redaction
        if require_context_redaction is None
        else bool(require_context_redaction)
    )

    if not set(next_servers).issubset(parent.allowed_servers):
        raise ValueError("Cannot widen allowed_servers in attenuated grant")
    if not set(next_tools).issubset(parent.allowed_tools):
        raise ValueError("Cannot widen allowed_tools in attenuated grant")
    if next_mutating and not parent.allow_mutating:
        raise ValueError("Cannot escalate allow_mutating from False to True")
    if next_exp > parent.expires_at:
        raise ValueError("Cannot extend expires_at beyond parent grant")
    if next_depth > parent.max_depth or next_depth < 0:
        raise ValueError("Cannot widen max_depth beyond parent grant")
    if parent.require_context_redaction and not next_redact:
        raise ValueError("Cannot disable require_context_redaction inherited from parent")
    if parent.hop_index + 1 > parent.max_depth:
        raise ValueError("Delegation depth exceeds parent max_depth")

    unsigned = {
        "hop_index": parent.hop_index + 1,
        "issuer": parent.subject,
        "subject": subject.strip(),
        "allowed_servers": list(next_servers),
        "allowed_tools": list(next_tools),
        "allow_mutating": next_mutating,
        "expires_at": next_exp,
        "max_depth": next_depth,
        "trust_zone": next_zone,
        "require_context_redaction": next_redact,
        "prev_digest": parent.digest(),
    }
    sig = _sign_payload(unsigned, secret)
    return CapabilityGrant.from_dict({**unsigned, "signature": sig})


def _tool_permitted(allowed_tools: Sequence[str], server: str, tool: str) -> bool:
    allowed = set(allowed_tools)
    return tool in allowed or f"{server}/{tool}" in allowed


def verify_attenuation_chain(
    chain: Sequence[CapabilityGrant],
    *,
    secret: bytes | str,
    target_server: str,
    target_tool: str,
    is_mutating: bool = False,
    context_redacted: bool = False,
    now_epoch: int | None = None,
) -> AttenuationVerificationResult:
    """Verify cryptographic integrity and monotonic attenuation across all hops."""
    if not chain:
        return AttenuationVerificationResult(
            allowed=False,
            decision="denied",
            hop_count=0,
            violations=("EMPTY_CAPABILITY_CHAIN",),
            reason="Empty A2A capability chain",
        )

    now = int(time.time()) if now_epoch is None else int(now_epoch)
    violations: list[str] = []
    root = chain[0]

    for idx, grant in enumerate(chain):
        if grant.hop_index != idx:
            violations.append(f"HOP_{idx}_INDEX_MISMATCH")

        expected_sig = _sign_payload(grant.unsigned_payload(), secret)
        if not hmac.compare_digest(expected_sig, grant.signature):
            violations.append(f"HOP_{idx}_INVALID_SIGNATURE")

        if idx == 0:
            if grant.prev_digest != GENESIS_GRANT_DIGEST:
                violations.append("HOP_0_INVALID_GENESIS_DIGEST")
        else:
            prev = chain[idx - 1]
            if grant.prev_digest != prev.digest():
                violations.append(f"HOP_{idx}_BROKEN_HASH_LINK")
            if grant.issuer != prev.subject:
                violations.append(f"HOP_{idx}_ISSUER_SUBJECT_BREAK")
            if not set(grant.allowed_servers).issubset(prev.allowed_servers):
                violations.append(f"HOP_{idx}_SERVER_PRIVILEGE_ESCALATION")
            if not set(grant.allowed_tools).issubset(prev.allowed_tools):
                violations.append(f"HOP_{idx}_TOOL_PRIVILEGE_ESCALATION")
            if grant.allow_mutating and not prev.allow_mutating:
                violations.append(f"HOP_{idx}_MUTATING_PRIVILEGE_ESCALATION")
            if grant.expires_at > prev.expires_at:
                violations.append(f"HOP_{idx}_EXPIRY_EXTENSION")
            if grant.max_depth > prev.max_depth:
                violations.append(f"HOP_{idx}_DEPTH_LIMIT_WIDENING")
            if prev.require_context_redaction and not grant.require_context_redaction:
                violations.append(f"HOP_{idx}_REDACTION_POLICY_DROPPED")

    leaf = chain[-1]
    if len(chain) - 1 > root.max_depth or len(chain) - 1 > leaf.max_depth:
        violations.append("MAX_DELEGATION_DEPTH_EXCEEDED")
    if now > leaf.expires_at:
        violations.append("CAPABILITY_GRANT_EXPIRED")

    if target_server not in leaf.allowed_servers:
        violations.append("TARGET_SERVER_NOT_AUTHORIZED")
    if not _tool_permitted(leaf.allowed_tools, target_server, target_tool):
        violations.append("TARGET_TOOL_NOT_AUTHORIZED")
    if is_mutating and not leaf.allow_mutating:
        violations.append("MUTATING_ACTION_NOT_AUTHORIZED")

    cross_zone = any(g.trust_zone != root.trust_zone for g in chain[1:])
    needs_redaction = any(g.require_context_redaction for g in chain)
    if cross_zone and needs_redaction and not context_redacted:
        violations.append("CROSS_ZONE_CONTEXT_REDACTION_REQUIRED")

    if violations:
        return AttenuationVerificationResult(
            allowed=False,
            decision="denied",
            hop_count=len(chain),
            effective_servers=leaf.allowed_servers,
            effective_tools=leaf.allowed_tools,
            cross_trust_zone=cross_zone,
            violations=tuple(violations),
            reason=f"A2A capability attenuation check failed: {', '.join(violations)}",
        )

    return AttenuationVerificationResult(
        allowed=True,
        decision="allowed",
        hop_count=len(chain),
        effective_servers=leaf.allowed_servers,
        effective_tools=leaf.allowed_tools,
        cross_trust_zone=cross_zone,
        violations=(),
        reason=(
            f"Verified {len(chain)}-hop monotonic A2A capability chain for "
            f"'{target_server}/{target_tool}'"
        ),
    )
