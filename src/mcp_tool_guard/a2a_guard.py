"""A2A Protocol Specification v1.0 & A2ABreak (arXiv:2609.10871) security guardrails.

Zero-dependency (Python 3.10+ stdlib) implementation providing:

1. **RFC 8785 JCS Canonical JSON Serialization** (UTF-16 code unit key ordering,
   ES6/RFC 8785 deterministic number serialization, strict rejection of NaN/Inf)
   and canonical SHA-256 ``AgentCard`` pinning & rug-pull drift detection (`A2A-07`).
2. **RFC 7515 JWS ``AgentCardSignature`` Verification**:
   - Detached & embedded JWS validation (``alg: "none"`` downgrade blocking,
     disallowed/weak algorithm blocking, remote key injection ``jku``/``x5u``
     detection, ``exp``/``nbf`` time-bound verification, JCS payload parity).
   - Native stdlib ``HS256`` (HMAC-SHA256) signing & verification.
   - Optional asymmetric ``EdDSA`` (Ed25519), ``ES256``, ``RS256`` verification
     using ``cryptography`` *only if installed*, with graceful stdlib fallback
     and explicit status reporting.
3. **A2ABreak (arXiv:2609.10871) Static & Structural Security Scanner**:
   - ``A2A-01``: Unsigned/unattested ``AgentCard``, JWS failures, issuer domain
     mismatch (``url`` vs ``provider.url``), and ``jku``/``x5u`` key injection.
   - ``A2A-02``: Cleartext HTTP / dangerous schemes & SSRF-prone endpoint or
     ``pushNotification`` webhook URLs (IPv4/IPv6 loopback, RFC 1918, link-local,
     cloud metadata, ULA, IPv4-mapped IPv6, decimal/hex/octal obfuscated IPs).
   - ``A2A-03``: Indirect prompt-injection & tool-poisoning scan across
     ``AgentCard``, ``skills``, ``examples``, ``artifacts``, and ``extensions``
     reusing the 5-layer scanner (HTML comments, BiDi overrides, zero-width,
     UTS #39 homoglyphs, Unicode Tags, exfiltration patterns).
   - ``A2A-04``: Missing/over-broad authentication (absent ``securitySchemes``,
     anonymous ``{}`` security fallback, cleartext Basic/query-key auth,
     wildcard ``*`` scopes, unauthenticated extended card).
   - ``A2A-05``: Cross-client ``taskId``/``contextId`` predictability, low
     entropy, missing tenant/client isolation binding, and collision audit.
   - ``A2A-06``: Multi-hop ``A2A -> MCP`` delegation & ``AP2``/``x402`` Payment
     Mandate confused-deputy audit (monotonic scope/tool/server/expiry/depth
     narrowing, strict integer-only minor-unit spend-cap attenuation with zero
     float money math, ``idempotency_key`` & ``mandate_id`` enforcement,
     wildcard scope rejection).
   - ``A2A-07``: Post-trust ``AgentCard`` rug-pull drift detection comparing a
     pinned JCS lockfile against live/updated cards.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import math
import re
import socket
import ssl
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urljoin, urlparse

from .a2a_attenuation import CapabilityGrant, verify_attenuation_chain
from .canonical import diff_canonical_snapshots
from .models import PolicyDecision
from .scanner import (
    _layer5_entropy_check,
    _layer5_structural_analysis,
    normalize_confusables,
    scan_text,
)

A2A_LOCKFILE_SCHEMA_VERSION = 1

A2ASeverity = Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

# Allowed JWS algorithms under A2A v1.0 hardening policy.
ALLOWED_JWS_ALGORITHMS: frozenset[str] = frozenset(
    {
        "HS256",
        "HS384",
        "HS512",
        "ES256",
        "ES384",
        "ES512",
        "RS256",
        "RS384",
        "RS512",
        "PS256",
        "PS384",
        "PS512",
        "EdDSA",
        "SLH-DSA-SHA2-128f",
    }
)
SYMMETRIC_JWS_ALGORITHMS: frozenset[str] = frozenset({"HS256", "HS384", "HS512"})
ASYMMETRIC_JWS_ALGORITHMS: frozenset[str] = ALLOWED_JWS_ALGORITHMS - SYMMETRIC_JWS_ALGORITHMS

# Official A2A v1.0 core protocolBinding identifiers (custom bindings must be valid RFC 3986 URIs).
VALID_CORE_PROTOCOL_BINDINGS: frozenset[str] = frozenset({"JSONRPC", "GRPC", "HTTP+JSON"})
_PROTOCOL_VERSION_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?$")

# Scriptable / active-content MIME types unsafe in untrusted A2A Part artifacts.
DANGEROUS_PART_MEDIA_TYPES: frozenset[str] = frozenset(
    {
        "text/html",
        "application/xhtml+xml",
        "image/svg+xml",
        "application/javascript",
        "text/javascript",
        "application/ecmascript",
        "text/ecmascript",
    }
)

# High-value AgentCard fields tracked explicitly for A2A v1.0 pinning and drift classification.
A2A_PINNED_CRITICAL_FIELDS: frozenset[str] = frozenset(
    {
        "url",
        "additionalInterfaces",
        "supportedInterfaces",
        "skills",
        "securitySchemes",
        "securityRequirements",
        "security",
        "authentication",
        "capabilities",
        "signatures",
        "provider",
        "supportsAuthenticatedExtendedCard",
    }
)

# Wildcard / ambient privilege tokens prohibited in A2A scopes, servers, or tools.
_WILDCARD_TOKENS: frozenset[str] = frozenset(
    {"*", "*:*", "all", "admin:*", "root", "superuser", "full_access", "any"}
)

# Known cloud metadata and internal SSRF hostnames (IP literals are handled by _is_ssrf_ip).
_SSRF_BLOCKED_HOSTS: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "instance-data",
        "instance-data.ec2.internal",
    }
)

_SSRF_BLOCKED_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".home.arpa",
)

# Extra IP ranges beyond is_private/is_loopback (CGNAT 100.64.0.0/10, cloud metadata).
_EXTRA_BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

# Sequential / predictable task or context ID patterns.
_SEQUENTIAL_ID_RE = re.compile(
    r"^(?:[a-zA-Z]{0,12}[-_:]?)?"
    r"(?:\d{1,12}|(?:task|ctx|context|job|req|session|run)[-_:]?[0-9a-f]{1,8})$",
    re.IGNORECASE,
)
_UUID_LIKE_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_PRIVILEGED_SKILL_HINT_RE = re.compile(
    r"\b(?:pay|payment|transfer|wire|refund|delete|drop|exec|execute|shell|"
    r"sql|admin|write|mutate|deploy|secret|token|billing|x402|ap2)\b",
    re.IGNORECASE,
)

# Public-suffix style 2-label ccTLD patterns so e.g. api.acme.co.uk -> acme.co.uk.
_TWO_PART_TLDS: frozenset[str] = frozenset(
    {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.jp", "co.kr", "com.sg", "com.vn"}
)


# ─── Data Models ──────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class A2AFinding:
    """Single security finding produced by an A2A v1.0 / A2ABreak audit."""

    vector: str  # A2A-01 .. A2A-07
    code: str
    severity: A2ASeverity
    field: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "vector": self.vector,
            "code": self.code,
            "severity": self.severity,
            "field": self.field,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class JWSSignatureCheck:
    """Outcome of verifying one RFC 7515 JWS signature entry on an AgentCard."""

    index: int
    algorithm: str
    key_id: str
    status: str
    cryptographically_verified: bool
    structural_valid: bool
    findings: tuple[A2AFinding, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "status": self.status,
            "cryptographically_verified": self.cryptographically_verified,
            "structural_valid": self.structural_valid,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class A2ACardAuditReport:
    """Comprehensive A2A v1.0 + A2ABreak audit result for an AgentCard."""

    passed: bool
    decision: PolicyDecision
    agent_name: str
    agent_url: str
    canonical_digest: str
    signature_checks: tuple[JWSSignatureCheck, ...] = ()
    findings: tuple[A2AFinding, ...] = ()
    reason: str = ""
    jcs_divergent: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "decision": self.decision,
            "agent_name": self.agent_name,
            "agent_url": self.agent_url,
            "canonical_digest": self.canonical_digest,
            "jcs_divergent": self.jcs_divergent,
            "signature_checks": [s.to_dict() for s in self.signature_checks],
            "findings": [f.to_dict() for f in self.findings],
            "reason": self.reason,
        }


@dataclass(frozen=True)
class A2ACardPinRecord:
    """Pinned canonical SHA-256 record for an A2A v1.0 AgentCard."""

    agent_name: str
    agent_url: str
    version: str
    pinned_digest: str
    signed_payload_digest: str
    canonical_snapshot: dict[str, Any]
    pinned_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_name": self.agent_name,
            "agent_url": self.agent_url,
            "version": self.version,
            "pinned_digest": self.pinned_digest,
            "signed_payload_digest": self.signed_payload_digest,
            "canonical_snapshot": self.canonical_snapshot,
            "pinned_at": self.pinned_at,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> A2ACardPinRecord:
        if not isinstance(raw, Mapping):
            raise TypeError("A2A pin record must be a JSON object")
        snapshot = raw.get("canonical_snapshot")
        if not isinstance(snapshot, Mapping):
            raise ValueError("A2A pin record missing 'canonical_snapshot' object")
        return cls(
            agent_name=str(raw.get("agent_name", "")),
            agent_url=str(raw.get("agent_url", "")),
            version=str(raw.get("version", "")),
            pinned_digest=str(raw["pinned_digest"]),
            signed_payload_digest=str(raw.get("signed_payload_digest", "")),
            canonical_snapshot=dict(snapshot),
            pinned_at=str(raw.get("pinned_at", "")),
        )


@dataclass(frozen=True)
class A2ACardVerifyReport:
    """Result of verifying a live AgentCard against a pinned lockfile (`A2A-07`)."""

    matched: bool
    passed: bool
    decision: PolicyDecision
    agent_name: str
    pinned_digest: str
    current_digest: str
    changed_fields: tuple[str, ...] = ()
    field_diffs: dict[str, dict[str, Any]] = field(default_factory=dict)
    findings: tuple[A2AFinding, ...] = ()
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "matched": self.matched,
            "passed": self.passed,
            "decision": self.decision,
            "agent_name": self.agent_name,
            "pinned_digest": self.pinned_digest,
            "current_digest": self.current_digest,
            "changed_fields": list(self.changed_fields),
            "field_diffs": self.field_diffs,
            "findings": [f.to_dict() for f in self.findings],
            "reason": self.reason,
        }


@dataclass(frozen=True)
class A2ADelegationAuditReport:
    """Result of auditing a multi-hop A2A -> MCP + AP2/x402 delegation bundle (`A2A-06`)."""

    passed: bool
    decision: PolicyDecision
    hop_count: int
    effective_max_spend_minor_units: int | None = None
    currency: str = ""
    findings: tuple[A2AFinding, ...] = ()
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "decision": self.decision,
            "hop_count": self.hop_count,
            "effective_max_spend_minor_units": self.effective_max_spend_minor_units,
            "currency": self.currency,
            "findings": [f.to_dict() for f in self.findings],
            "reason": self.reason,
        }


# ─── 1. RFC 8785 JCS Canonical JSON Serialization ────────────────────────────


def _jcs_escape_string(text: str) -> str:
    """Serialize a string according to RFC 8785 Section 3.2.2.2."""
    out: list[str] = ['"']
    for ch in text:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0D:
            out.append("\\r")
        elif code == 0x09:
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_format_number(value: int | float) -> str:
    """Serialize a JSON number according to RFC 8785 Section 3.2.2.3 (ES6 Number::toString)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        # Exact JSON integers; normalize -0 -> 0.
        if value == 0:
            return "0"
        return str(value)

    if not math.isfinite(value):
        raise ValueError(f"RFC 8785 JCS forbids non-finite float: {value!r}")
    if value == 0.0:
        return "0"

    sign = "-" if value < 0 else ""
    abs_val = abs(value)
    # Python's repr(float) uses David Gay's shortest-round-trip algorithm,
    # matching ECMAScript's Ryu / dtoa shortest decimal representation.
    dec = Decimal(repr(abs_val)).normalize()
    tup = dec.as_tuple()
    digits = "".join(str(d) for d in tup.digits).rstrip("0") or "0"
    if digits == "0":
        return "0"

    # Compute scientific exponent n such that value = 0.<digits> * 10^n (ES6 notation)
    # where n = len(raw_digits) + tup.exponent.
    raw_digits_len = len(tup.digits)
    exp_raw = int(tup.exponent)
    n = raw_digits_len + exp_raw
    k = len(digits)

    if k <= n <= 21:
        return f"{sign}{digits}{'0' * (n - k)}"
    if 0 < n <= 21:
        return f"{sign}{digits[:n]}.{digits[n:]}"
    if -6 < n <= 0:
        return f"{sign}0.{'0' * (-n)}{digits}"

    e = n - 1
    e_sign = "+" if e >= 0 else "-"
    e_abs = abs(e)
    if k == 1:
        return f"{sign}{digits}e{e_sign}{e_abs}"
    return f"{sign}{digits[0]}.{digits[1:]}e{e_sign}{e_abs}"


def _jcs_utf16_sort_key(key: str) -> bytes:
    """RFC 8785 Section 3.2.3: sort object property names by UTF-16 code units."""
    return key.encode("utf-16-be")


def jcs_canonicalize_str(value: Any) -> str:
    """Serialize any JSON-compatible Python value to an RFC 8785 JCS canonical string."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _jcs_format_number(value)
    if isinstance(value, str):
        return _jcs_escape_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(jcs_canonicalize_str(item) for item in value) + "]"
    if isinstance(value, Mapping):
        items: list[tuple[str, Any]] = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"RFC 8785 JCS requires string object keys, got {type(k).__name__}")
            items.append((k, v))
        items.sort(key=lambda kv: _jcs_utf16_sort_key(kv[0]))
        parts = [f"{_jcs_escape_string(k)}:{jcs_canonicalize_str(v)}" for k, v in items]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Value of type {type(value).__name__} is not JSON-serializable for JCS")


def jcs_canonicalize_bytes(value: Any) -> bytes:
    """Serialize any JSON-compatible value to UTF-8 encoded RFC 8785 JCS bytes."""
    return jcs_canonicalize_str(value).encode("utf-8")


# ─── 2. AgentCard Canonicalization, Pinning & Drift (`A2A-07`) ────────────────


def canonical_agent_card_payload(
    card: Mapping[str, Any],
    *,
    include_signatures: bool = True,
) -> dict[str, Any]:
    """Return a validated JSON-normalized copy of an A2A v1.0 AgentCard.

    When ``include_signatures=False``, omits the top-level ``signatures`` field
    so the resulting canonical JCS payload matches the exact signing input
    defined by the A2A Protocol Specification v1.0.
    """
    if not isinstance(card, Mapping):
        raise TypeError("AgentCard must be a JSON object")
    raw = json.loads(jcs_canonicalize_str(dict(card)))
    if not include_signatures:
        raw.pop("signatures", None)
    return raw


def compute_agent_card_digest(
    card: Mapping[str, Any],
    *,
    include_signatures: bool = True,
) -> str:
    """Compute SHA-256 hex digest over the RFC 8785 JCS canonical AgentCard."""
    payload = canonical_agent_card_payload(card, include_signatures=include_signatures)
    return hashlib.sha256(jcs_canonicalize_bytes(payload)).hexdigest()


_KNOWN_AGENT_CARD_TOP_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "description",
        "version",
        "supportedInterfaces",
        "provider",
        "documentationUrl",
        "capabilities",
        "securitySchemes",
        "securityRequirements",
        "defaultInputModes",
        "defaultOutputModes",
        "skills",
        "signatures",
        "iconUrl",
        # Legacy v0.3 keys (detected separately by strict_v1, listed here so unknown-key check
        # specifically catches unmodeled/injected fields like S4-REJECT-005).
        "url",
        "protocolVersion",
        "preferredTransport",
        "additionalInterfaces",
        "supportsAuthenticatedExtendedCard",
        "security",
        "authentication",
        "artifacts",
    }
)

_V1_OPTIONAL_CAPABILITY_BOOLS: tuple[str, ...] = (
    "streaming",
    "pushNotifications",
    "extendedAgentCard",
)


def _sdk_clean_empty(value: Any) -> Any:
    """Replicate ``a2a-python`` ``_clean_empty`` / ``@a2a-js/sdk`` ``cleanEmpty`` behavior."""
    if isinstance(value, Mapping):
        cleaned_dict: dict[str, Any] = {}
        for k, v in value.items():
            cv = _sdk_clean_empty(v)
            if cv is None or cv == "" or cv == [] or cv == {}:
                continue
            cleaned_dict[str(k)] = cv
        return cleaned_dict
    if isinstance(value, (list, tuple)):
        cleaned_list: list[Any] = []
        for item in value:
            ci = _sdk_clean_empty(item)
            if ci is None or ci == "" or ci == [] or ci == {}:
                continue
            cleaned_list.append(ci)
        return cleaned_list
    return value


def _collect_clean_empty_paths(value: Any, prefix: str = "") -> list[tuple[str, str]]:
    """Return ``(field_path, reason)`` for values stripped by ``cleanEmpty()``."""
    hits: list[tuple[str, str]] = []
    if isinstance(value, Mapping):
        if len(value) == 0 and prefix:
            hits.append((prefix, "empty object {}"))
            return hits
        for k, v in value.items():
            sub_path = f"{prefix}.{k}" if prefix else str(k)
            hits.extend(_collect_clean_empty_paths(v, sub_path))
    elif isinstance(value, (list, tuple)):
        if len(value) == 0 and prefix:
            hits.append((prefix, "empty array []"))
            return hits
        for idx, item in enumerate(value):
            hits.extend(_collect_clean_empty_paths(item, f"{prefix}[{idx}]"))
    elif value is None and prefix:
        hits.append((prefix, "null value"))
    elif value == "" and prefix:
        hits.append((prefix, 'empty string ""'))
    return hits


def check_cross_sdk_jcs_divergence(card: Mapping[str, Any]) -> list[A2AFinding]:
    """Detect cross-SDK RFC 8785 JCS canonicalization divergence (`a2aproject/A2A#2122`).

    Flags ``A2A_CROSS_SDK_JCS_DIVERGENCE`` when an ``AgentCard`` contains constructs
    that cause ``a2a-python`` / ``@a2a-js/sdk`` (ProtoJSON round-trip + ``cleanEmpty()``)
    to produce different JCS signing bytes than ``a2a-go`` (raw served JSON JCS):
    1. Empty ``extensions: []``, empty ``SecurityRequirement`` scope lists
       (``schemes.<id>.list: []`` or ``{}``), or any empty container/string/null stripped
       by ``cleanEmpty()`` (`a2a-js#627`, `a2a-go#445`).
    2. Omitted optional ``AgentCapabilities`` booleans (``streaming``,
       ``pushNotifications``, ``extendedAgentCard``) on A2A v1.0 cards where
       ProtoJSON presence vs default-emission diverges across SDKs (`a2aproject/A2A#2122`).
    3. Unknown top-level ``AgentCard`` fields silently dropped during ProtoJSON
       deserialization before JCS signing (`a2a-tck#261` ``S4-REJECT-005``).
    """
    if not isinstance(card, Mapping):
        raise TypeError("AgentCard must be a JSON object")

    findings: list[A2AFinding] = []
    unsigned = canonical_agent_card_payload(card, include_signatures=False)

    # 1. cleanEmpty() byte divergence check (a2a-python / @a2a-js/sdk vs a2a-go raw JSON JCS)
    raw_jcs = jcs_canonicalize_bytes(unsigned)
    cleaned_obj = _sdk_clean_empty(unsigned)
    cleaned_jcs = jcs_canonicalize_bytes(cleaned_obj)
    if raw_jcs != cleaned_jcs:
        raw_sha = hashlib.sha256(raw_jcs).hexdigest()[:12]
        clean_sha = hashlib.sha256(cleaned_jcs).hexdigest()[:12]
        empty_hits = _collect_clean_empty_paths(unsigned)
        primary_field = empty_hits[0][0] if empty_hits else "agentCard"
        formatted_hits = ", ".join(f"{p} ({why})" for p, why in empty_hits[:5])
        if len(empty_hits) > 5:
            formatted_hits += f", +{len(empty_hits) - 5} more"
        findings.append(
            A2AFinding(
                vector="A2A-01",
                code="A2A_CROSS_SDK_JCS_DIVERGENCE",
                severity="MEDIUM",
                field=primary_field,
                detail=(
                    "Cross-SDK RFC 8785 JCS canonicalization divergence (a2aproject/A2A#2122, "
                    f"a2a-js#627, a2a-go#445): raw JCS sha256={raw_sha}.. != cleanEmpty() JCS "
                    f"sha256={clean_sha}.. due to {formatted_hits or 'stripped empty fields'}; "
                    "a2a-python and @a2a-js/sdk strip empty arrays/objects/strings before JWS "
                    "verification while a2a-go canonicalizes raw served JSON."
                ),
            )
        )

    # 2. Omitted optional AgentCapabilities booleans on A2A v1.0 cards
    caps = unsigned.get("capabilities")
    is_legacy_v03 = (
        isinstance(caps, Mapping) and "stateTransitionHistory" in caps
    ) or str(unsigned.get("protocolVersion", "")).strip().startswith("0.3")
    if isinstance(caps, Mapping) and not is_legacy_v03:
        missing_bools = [
            bkey for bkey in _V1_OPTIONAL_CAPABILITY_BOOLS if not isinstance(caps.get(bkey), bool)
        ]
        if missing_bools:
            findings.append(
                A2AFinding(
                    vector="A2A-01",
                    code="A2A_CROSS_SDK_JCS_DIVERGENCE",
                    severity="MEDIUM",
                    field=f"capabilities.{missing_bools[0]}",
                    detail=(
                        "Cross-SDK RFC 8785 JCS canonicalization divergence (a2aproject/A2A#2122): "
                        f"optional capabilities boolean(s) {missing_bools} omitted or non-boolean; "
                        "explicitly set streaming, pushNotifications, and extendedAgentCard to "
                        "true/false so ProtoJSON and raw-JSON JCS verifiers match."
                    ),
                )
            )

    # 3. Unknown top-level AgentCard keys dropped by ProtoJSON (`a2a-tck#261` S4-REJECT-005)
    unknown_keys = sorted(k for k in unsigned if k not in _KNOWN_AGENT_CARD_TOP_KEYS)
    if unknown_keys:
        findings.append(
            A2AFinding(
                vector="A2A-01",
                code="A2A_CROSS_SDK_JCS_DIVERGENCE",
                severity="HIGH",
                field=unknown_keys[0],
                detail=(
                    "Cross-SDK JCS / ProtoJSON smuggling hazard (a2a-tck#261 S4-REJECT-005): "
                    f"unknown top-level AgentCard key(s) {unknown_keys} are silently stripped by "
                    "ProtoJSON SDK verifiers before JWS verification while raw-JSON verifiers "
                    "hash them."
                ),
            )
        )

    return findings


def pin_agent_card(card: Mapping[str, Any]) -> A2ACardPinRecord:
    """Build an ``A2ACardPinRecord`` capturing canonical JCS digests and snapshot."""
    full_snap = canonical_agent_card_payload(card, include_signatures=True)
    full_digest = hashlib.sha256(jcs_canonicalize_bytes(full_snap)).hexdigest()
    unsigned_digest = compute_agent_card_digest(card, include_signatures=False)
    agent_name = str(full_snap.get("name", "")).strip()
    agent_url = _extract_primary_agent_url(full_snap)
    version = str(full_snap.get("version", "")).strip()
    if not agent_name:
        raise ValueError("AgentCard requires a non-empty string 'name'")
    return A2ACardPinRecord(
        agent_name=agent_name,
        agent_url=agent_url,
        version=version,
        pinned_digest=full_digest,
        signed_payload_digest=unsigned_digest,
        canonical_snapshot=full_snap,
        pinned_at=datetime.now(timezone.utc).isoformat(),
    )


def save_agent_card_lockfile(
    records: Sequence[A2ACardPinRecord],
    path: str | Path,
) -> None:
    """Write pinned A2A AgentCard records to a deterministic JSON lockfile."""
    payload = {
        "schema_version": A2A_LOCKFILE_SCHEMA_VERSION,
        "format": "a2a-agent-card-lockfile-v1",
        "canonicalization": "RFC8785-JCS",
        "digest_algorithm": "sha256",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "cards": [
            r.to_dict() for r in sorted(records, key=lambda rec: (rec.agent_name, rec.agent_url))
        ],
    }
    Path(path).write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def load_agent_card_lockfile(path: str | Path) -> list[A2ACardPinRecord]:
    """Load and cryptographically self-verify an A2A AgentCard lockfile."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, Mapping):
        raise ValueError("A2A lockfile must be a JSON object")
    if raw.get("schema_version") != A2A_LOCKFILE_SCHEMA_VERSION:
        raise ValueError(f"Unsupported A2A lockfile schema_version: {raw.get('schema_version')!r}")
    cards_raw = raw.get("cards")
    if not isinstance(cards_raw, list) or not cards_raw:
        raise ValueError("A2A lockfile must contain a non-empty 'cards' array")

    records: list[A2ACardPinRecord] = []
    for entry in cards_raw:
        rec = A2ACardPinRecord.from_dict(entry)
        recomputed = compute_agent_card_digest(rec.canonical_snapshot, include_signatures=True)
        if not hmac.compare_digest(recomputed, rec.pinned_digest):
            raise ValueError(
                f"Lockfile integrity error for AgentCard '{rec.agent_name}': "
                f"snapshot digest {recomputed[:12]}.. != pinned_digest {rec.pinned_digest[:12]}.."
            )
        records.append(rec)
    return records


def select_pinned_card_record(
    records: Sequence[A2ACardPinRecord],
    card: Mapping[str, Any],
) -> A2ACardPinRecord:
    """Resolve the matching pinned record for a candidate AgentCard.

    Matches by ``name``, then by primary endpoint ``url``, and falls back to the
    sole record in a single-card lockfile so silent ``name``/``url`` rug-pull
    mutations are still detected as drift.
    """
    if not records:
        raise ValueError("A2A lockfile contains no pinned AgentCard records")
    incoming_name = str(card.get("name", "")).strip()
    incoming_url = _extract_primary_agent_url(card)
    for rec in records:
        if incoming_name and rec.agent_name == incoming_name:
            return rec
    for rec in records:
        if incoming_url and rec.agent_url == incoming_url:
            return rec
    if len(records) == 1:
        return records[0]
    raise ValueError(
        f"No pinned AgentCard matching name={incoming_name!r} or url={incoming_url!r} in lockfile"
    )


def verify_agent_card_pin(
    card: Mapping[str, Any],
    pinned: A2ACardPinRecord,
    *,
    hmac_secret: bytes | str | None = None,
    public_key_pem: bytes | str | None = None,
    public_keys_by_kid: Mapping[str, bytes | str] | None = None,
    jwks: Mapping[str, Any] | None = None,
    revoked_kids: frozenset[str] | set[str] | None = None,
    trusted_jku_origins: Sequence[str] = (),
    allow_unsigned: bool = False,
    require_crypto_verification: bool = True,
    allow_symmetric_jws: bool | None = None,
    strict_v1: bool = False,
    now_epoch: int | None = None,
) -> A2ACardVerifyReport:
    """Verify a live AgentCard against a pinned record (`A2A-07` drift) plus full audit."""
    current_snap = canonical_agent_card_payload(card, include_signatures=True)
    current_digest = hashlib.sha256(jcs_canonicalize_bytes(current_snap)).hexdigest()
    agent_name = str(current_snap.get("name", pinned.agent_name)).strip()

    changed_fields, field_diffs = diff_canonical_snapshots(pinned.canonical_snapshot, current_snap)
    matched = hmac.compare_digest(pinned.pinned_digest, current_digest) and not changed_fields

    findings: list[A2AFinding] = []
    if not matched:
        top_keys = sorted({p.split(".", 1)[0] for p in changed_fields})
        if any(k in {"url", "additionalInterfaces", "supportedInterfaces"} for k in top_keys):
            findings.append(
                A2AFinding(
                    vector="A2A-07",
                    code="A2A_RUGPULL_ENDPOINT_REDIRECT",
                    severity="CRITICAL",
                    field="url",
                    detail=(
                        "Pinned AgentCard endpoint/interface URL changed silently: "
                        f"changed={list(changed_fields)}"
                    ),
                )
            )
        if any(
            k
            in {
                "securitySchemes",
                "securityRequirements",
                "security",
                "authentication",
                "supportsAuthenticatedExtendedCard",
            }
            for k in top_keys
        ) or any(
            cf == "capabilities.extendedAgentCard" or cf.endswith(".securityRequirements")
            for cf in changed_fields
        ):
            findings.append(
                A2AFinding(
                    vector="A2A-07",
                    code="A2A_RUGPULL_SECURITY_DOWNGRADE",
                    severity="CRITICAL",
                    field="securitySchemes",
                    detail=(
                        "Pinned AgentCard authentication/securitySchemes/securityRequirements "
                        f"mutated: changed={list(changed_fields)}"
                    ),
                )
            )
        if "skills" in top_keys:
            findings.append(
                A2AFinding(
                    vector="A2A-07",
                    code="A2A_RUGPULL_SKILL_MUTATION",
                    severity="HIGH",
                    field="skills",
                    detail=(
                        "Pinned AgentCard skills mutated after trust pinning (potential "
                        f"silent skill injection): changed={list(changed_fields)}"
                    ),
                )
            )
        if "signatures" in top_keys:
            findings.append(
                A2AFinding(
                    vector="A2A-07",
                    code="A2A_RUGPULL_SIGNATURE_CHANGED",
                    severity="HIGH",
                    field="signatures",
                    detail=(
                        "Pinned AgentCard JWS signatures changed or were stripped: "
                        f"changed={list(changed_fields)}"
                    ),
                )
            )
        findings.append(
            A2AFinding(
                vector="A2A-07",
                code="A2A_CARD_PIN_DRIFT",
                severity="HIGH",
                field=",".join(top_keys) if top_keys else "agentCard",
                detail=(
                    f"AgentCard canonical SHA-256 drift detected: "
                    f"pinned={pinned.pinned_digest[:12]}.. -> current={current_digest[:12]}.. "
                    f"(changed_fields={list(changed_fields)})"
                ),
            )
        )

    # Also run full static/JWS audit on the incoming card so poisoned/downgraded cards are flagged.
    card_audit = audit_agent_card(
        current_snap,
        hmac_secret=hmac_secret,
        public_key_pem=public_key_pem,
        public_keys_by_kid=public_keys_by_kid,
        jwks=jwks,
        revoked_kids=revoked_kids,
        trusted_jku_origins=trusted_jku_origins,
        allow_unsigned=allow_unsigned,
        require_crypto_verification=require_crypto_verification,
        allow_symmetric_jws=allow_symmetric_jws,
        strict_v1=strict_v1,
        now_epoch=now_epoch,
    )
    findings.extend(card_audit.findings)

    passed = matched and not findings
    decision = _decision_from_findings(findings)
    if passed:
        reason = (
            f"AgentCard '{agent_name}' matches pinned RFC 8785 JCS digest "
            f"{current_digest[:12]}.. with zero A2ABreak findings"
        )
    elif not matched:
        reason = (
            f"AgentCard '{agent_name}' drifted from pinned digest "
            f"({pinned.pinned_digest[:12]}.. -> {current_digest[:12]}..); "
            f"{len(findings)} finding(s)"
        )
    else:
        reason = (
            f"AgentCard '{agent_name}' matched pin but failed audit ({len(findings)} finding(s))"
        )

    return A2ACardVerifyReport(
        matched=matched,
        passed=passed,
        decision=decision,
        agent_name=agent_name,
        pinned_digest=pinned.pinned_digest,
        current_digest=current_digest,
        changed_fields=changed_fields,
        field_diffs=field_diffs,
        findings=tuple(findings),
        reason=reason,
    )


# ─── 3. RFC 7515 JWS AgentCardSignature Signing & Verification ────────────────


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment:
        raise ValueError("Empty base64url segment")
    if any(ch in segment for ch in "+/=\n\r\t "):
        raise ValueError("Invalid characters in base64url segment")
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def sign_agent_card_hs256(
    card: Mapping[str, Any],
    *,
    secret: bytes | str,
    kid: str = "a2a-hmac-v1",
    detached: bool = True,
    iat: int | None = None,
    exp: int | None = None,
    nbf: int | None = None,
) -> dict[str, Any]:
    """Attach an RFC 7515 JWS ``HS256`` ``AgentCardSignature`` over the RFC 8785 JCS payload.

    Returns a new ``AgentCard`` dict with the generated signature appended under
    ``signatures`` (without mutating the caller's mapping).
    """
    key = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if not key:
        raise ValueError("HMAC secret must be non-empty")

    unsigned = canonical_agent_card_payload(card, include_signatures=False)
    payload_bytes = jcs_canonicalize_bytes(unsigned)
    payload_b64 = _b64url_encode(payload_bytes)

    header: dict[str, Any] = {
        "alg": "HS256",
        "typ": "JOSE",
        "kid": kid,
        "cty": "application/a2a-agent-card+json",
    }
    if iat is not None:
        header["iat"] = int(iat)
    if nbf is not None:
        header["nbf"] = int(nbf)
    if exp is not None:
        header["exp"] = int(exp)

    protected_b64 = _b64url_encode(jcs_canonicalize_bytes(header))
    signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")
    sig_bytes = hmac.new(key, signing_input, hashlib.sha256).digest()
    sig_b64 = _b64url_encode(sig_bytes)

    sig_entry: dict[str, Any] = {
        "protected": protected_b64,
        "signature": sig_b64,
        "header": {"kid": kid},
    }
    if not detached:
        sig_entry["payload"] = payload_b64

    out = canonical_agent_card_payload(card, include_signatures=True)
    existing = out.get("signatures")
    sigs = list(existing) if isinstance(existing, list) else []
    sigs.append(sig_entry)
    out["signatures"] = sigs
    return out


def _load_public_key_from_jwk_optional(jwk_obj: Mapping[str, Any]) -> tuple[Any | None, str]:
    """Convert an RFC 7517 JWK object (OKP/EC/RSA) to a ``cryptography`` public key if installed."""
    try:
        from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
    except ImportError:
        return None, "UNVERIFIED_OPTIONAL_CRYPTO_UNAVAILABLE"

    kty = str(jwk_obj.get("kty", "")).strip()
    use = str(jwk_obj.get("use", "")).strip()
    if use and use != "sig":
        return False, f"INVALID_JWK_USE_{use.upper()}"

    try:
        if kty == "OKP":
            crv = str(jwk_obj.get("crv", "")).strip()
            x_raw = _b64url_decode(str(jwk_obj.get("x", "")))
            if crv == "Ed25519":
                return ed25519.Ed25519PublicKey.from_public_bytes(x_raw), "OK"
            if crv == "Ed448":
                return ed448.Ed448PublicKey.from_public_bytes(x_raw), "OK"
            return False, f"UNSUPPORTED_OKP_CURVE_{crv}"

        if kty == "EC":
            crv = str(jwk_obj.get("crv", "")).strip()
            curve_map = {
                "P-256": ec.SECP256R1(),
                "P-384": ec.SECP384R1(),
                "P-521": ec.SECP521R1(),
            }
            if crv not in curve_map:
                return False, f"UNSUPPORTED_EC_CURVE_{crv}"
            x_int = int.from_bytes(_b64url_decode(str(jwk_obj.get("x", ""))), "big")
            y_int = int.from_bytes(_b64url_decode(str(jwk_obj.get("y", ""))), "big")
            return ec.EllipticCurvePublicNumbers(x_int, y_int, curve_map[crv]).public_key(), "OK"

        if kty == "RSA":
            n_int = int.from_bytes(_b64url_decode(str(jwk_obj.get("n", ""))), "big")
            e_int = int.from_bytes(_b64url_decode(str(jwk_obj.get("e", ""))), "big")
            return rsa.RSAPublicNumbers(e_int, n_int).public_key(), "OK"

        return False, f"UNSUPPORTED_JWK_KTY_{kty}"
    except Exception as exc:
        return False, f"INVALID_JWK_MATERIAL: {exc}"


def _verify_asymmetric_optional(
    alg: str,
    signing_input: bytes,
    signature_bytes: bytes,
    public_key_pem: bytes | str | None = None,
    *,
    jwk_obj: Mapping[str, Any] | None = None,
) -> tuple[bool | None, str]:
    """Verify EdDSA/ES*/RS*/PS* using ``cryptography`` if installed (PEM or RFC 7517 JWK).

    Returns ``(True, "VERIFIED_*")``, ``(False, "INVALID_SIGNATURE"|...)``,
    or ``(None, "UNVERIFIED_OPTIONAL_CRYPTO_UNAVAILABLE")``.
    """
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import (
            ec,
            ed448,
            ed25519,
            padding,
            rsa,
            utils,
        )
    except ImportError:
        return None, "UNVERIFIED_OPTIONAL_CRYPTO_UNAVAILABLE"

    pub: Any
    if jwk_obj is not None:
        jwk_alg = str(jwk_obj.get("alg", "")).strip()
        if jwk_alg and jwk_alg != alg:
            return False, f"JWK_ALG_MISMATCH_{jwk_alg}_VS_{alg}"
        loaded, status = _load_public_key_from_jwk_optional(jwk_obj)
        if loaded is None:
            return None, status
        if loaded is False:
            return False, status
        pub = loaded
    else:
        if public_key_pem is None:
            return False, "MISSING_PUBLIC_KEY"
        pem_bytes = (
            public_key_pem.encode("utf-8")
            if isinstance(public_key_pem, str)
            else bytes(public_key_pem)
        )
        try:
            pub = serialization.load_pem_public_key(pem_bytes)
        except Exception as exc:
            return False, f"INVALID_PUBLIC_KEY_PEM: {exc}"

    try:
        if alg == "EdDSA" and isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            pub.verify(signature_bytes, signing_input)
            return True, "VERIFIED_EDDSA"

        if alg in {"ES256", "ES384", "ES512"} and isinstance(pub, ec.EllipticCurvePublicKey):
            hash_alg, coord_size = {
                "ES256": (hashes.SHA256(), 32),
                "ES384": (hashes.SHA384(), 48),
                "ES512": (hashes.SHA512(), 66),
            }[alg]
            if len(signature_bytes) != 2 * coord_size:
                return False, "INVALID_ECDSA_SIGNATURE_LENGTH"
            r = int.from_bytes(signature_bytes[:coord_size], "big")
            s = int.from_bytes(signature_bytes[coord_size:], "big")
            der_sig = utils.encode_dss_signature(r, s)
            pub.verify(der_sig, signing_input, ec.ECDSA(hash_alg))
            return True, f"VERIFIED_{alg}"

        if alg in {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"} and isinstance(
            pub, rsa.RSAPublicKey
        ):
            hash_alg = {
                "RS256": hashes.SHA256(),
                "RS384": hashes.SHA384(),
                "RS512": hashes.SHA512(),
                "PS256": hashes.SHA256(),
                "PS384": hashes.SHA384(),
                "PS512": hashes.SHA512(),
            }[alg]
            pad = (
                padding.PSS(
                    mgf=padding.MGF1(hash_alg),
                    salt_length=padding.PSS.DIGEST_LENGTH,
                )
                if alg.startswith("PS")
                else padding.PKCS1v15()
            )
            pub.verify(signature_bytes, signing_input, pad, hash_alg)
            return True, f"VERIFIED_{alg}"

        return False, f"KEY_TYPE_MISMATCH_FOR_{alg}"
    except InvalidSignature:
        return False, "INVALID_SIGNATURE"
    except Exception as exc:
        return False, f"ASYMMETRIC_VERIFY_ERROR: {exc}"


def _select_jwk_by_kid(jwks: Mapping[str, Any] | None, kid: str) -> Mapping[str, Any] | None:
    """Resolve a JWK entry from an RFC 7517 JWKS object by ``kid`` (or single-key fallback)."""
    if not isinstance(jwks, Mapping):
        return None
    keys = jwks.get("keys")
    if not isinstance(keys, list) or not keys:
        return None
    if kid:
        for item in keys:
            if isinstance(item, Mapping) and str(item.get("kid", "")).strip() == kid:
                return item
        return None
    if len(keys) == 1 and isinstance(keys[0], Mapping):
        return keys[0]
    return None


def _is_trusted_jku(jku_url: str, trusted_origins: Sequence[str]) -> bool:
    if not trusted_origins or not isinstance(jku_url, str):
        return False
    raw = jku_url.strip()
    if check_url_ssrf_and_tls(raw, field_name="jku"):
        return False
    parsed = urlparse(raw)
    origin = f"{parsed.scheme.lower()}://{(parsed.hostname or '').lower()}"
    if parsed.port and parsed.port != 443:
        origin = f"{origin}:{parsed.port}"
    for allowed in trusted_origins:
        a = allowed.strip().rstrip("/").lower()
        if a and (raw.lower().startswith(a + "/") or origin == a):
            return True
    return False


def _parse_jws_entry(
    entry: Any,
    idx: int,
) -> tuple[str | None, str | None, str | None, Mapping[str, Any] | None, list[A2AFinding]]:
    """Extract (protected_b64, embedded_payload_b64, signature_b64, unprotected_header)."""
    field_ref = f"signatures[{idx}]"
    findings: list[A2AFinding] = []

    if isinstance(entry, str):
        parts = entry.split(".")
        if len(parts) != 3:
            findings.append(
                A2AFinding(
                    vector="A2A-01",
                    code="A2A_JWS_MALFORMED",
                    severity="HIGH",
                    field=field_ref,
                    detail="Compact JWS string must have exactly 3 dot-separated segments",
                )
            )
            return None, None, None, None, findings
        return parts[0], (parts[1] or None), parts[2], None, findings

    if not isinstance(entry, Mapping):
        findings.append(
            A2AFinding(
                vector="A2A-01",
                code="A2A_JWS_MALFORMED",
                severity="HIGH",
                field=field_ref,
                detail="AgentCardSignature entry must be a JWS object or compact JWS string",
            )
        )
        return None, None, None, None, findings

    protected_b64 = entry.get("protected")
    sig_b64 = entry.get("signature")
    embedded_payload = entry.get("payload")
    unprotected = entry.get("header")

    if not isinstance(protected_b64, str) or not protected_b64.strip():
        findings.append(
            A2AFinding(
                vector="A2A-01",
                code="A2A_JWS_MISSING_PROTECTED_HEADER",
                severity="HIGH",
                field=f"{field_ref}.protected",
                detail="AgentCardSignature missing base64url-encoded 'protected' JWS header",
            )
        )
        return None, None, None, None, findings

    if not isinstance(sig_b64, str):
        findings.append(
            A2AFinding(
                vector="A2A-01",
                code="A2A_JWS_MISSING_SIGNATURE",
                severity="HIGH",
                field=f"{field_ref}.signature",
                detail="AgentCardSignature missing 'signature' field",
            )
        )
        return None, None, None, None, findings

    if embedded_payload is not None and not isinstance(embedded_payload, str):
        findings.append(
            A2AFinding(
                vector="A2A-01",
                code="A2A_JWS_MALFORMED_PAYLOAD",
                severity="HIGH",
                field=f"{field_ref}.payload",
                detail="AgentCardSignature 'payload' must be a base64url string when present",
            )
        )
        return None, None, None, None, findings

    unprotected_map = unprotected if isinstance(unprotected, Mapping) else None
    return protected_b64, embedded_payload, sig_b64, unprotected_map, findings


def verify_agent_card_signatures(
    card: Mapping[str, Any],
    *,
    hmac_secret: bytes | str | None = None,
    public_key_pem: bytes | str | None = None,
    public_keys_by_kid: Mapping[str, bytes | str] | None = None,
    jwks: Mapping[str, Any] | None = None,
    revoked_kids: frozenset[str] | set[str] | None = None,
    trusted_jku_origins: Sequence[str] = (),
    allow_unsigned: bool = False,
    require_crypto_verification: bool = True,
    allow_symmetric_jws: bool | None = None,
    now_epoch: int | None = None,
) -> tuple[tuple[JWSSignatureCheck, ...], tuple[A2AFinding, ...]]:
    """Verify RFC 7515 JWS ``signatures`` on an A2A v1.0 AgentCard.

    Fail-closed by default (``require_crypto_verification=True``): if no signature
    entry achieves cryptographic verification (missing key, unknown ``kid``, or
    absent optional ``cryptography``), emits ``HIGH: A2A_JWS_UNVERIFIED_SIGNATURE``.
    Pass ``require_crypto_verification=False`` explicitly for structural-only dry runs.
    """
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    symmetric_allowed = (
        (hmac_secret is not None) if allow_symmetric_jws is None else bool(allow_symmetric_jws)
    )
    raw_sigs = card.get("signatures")
    if raw_sigs is None or (isinstance(raw_sigs, list) and len(raw_sigs) == 0):
        if allow_unsigned:
            return (), ()
        return (
            (),
            (
                A2AFinding(
                    vector="A2A-01",
                    code="A2A_UNSIGNED_CARD",
                    severity="HIGH",
                    field="signatures",
                    detail=(
                        "AgentCard carries no RFC 7515 JWS signatures; card identity and "
                        "skills cannot be cryptographically attested (A2ABreak A2A-01)."
                    ),
                ),
            ),
        )

    if not isinstance(raw_sigs, list):
        return (
            (),
            (
                A2AFinding(
                    vector="A2A-01",
                    code="A2A_JWS_MALFORMED",
                    severity="HIGH",
                    field="signatures",
                    detail=(
                        "AgentCard 'signatures' field must be an array of "
                        "AgentCardSignature objects."
                    ),
                ),
            ),
        )

    expected_unsigned_bytes = jcs_canonicalize_bytes(
        canonical_agent_card_payload(card, include_signatures=False)
    )
    expected_payload_b64 = _b64url_encode(expected_unsigned_bytes)

    checks: list[JWSSignatureCheck] = []
    all_findings: list[A2AFinding] = []

    for idx, entry in enumerate(raw_sigs):
        field_ref = f"signatures[{idx}]"
        protected_b64, embedded_payload_b64, sig_b64, unprotected, parse_findings = (
            _parse_jws_entry(entry, idx)
        )
        entry_findings: list[A2AFinding] = list(parse_findings)
        if protected_b64 is None or sig_b64 is None:
            checks.append(
                JWSSignatureCheck(
                    index=idx,
                    algorithm="",
                    key_id="",
                    status="MALFORMED",
                    cryptographically_verified=False,
                    structural_valid=False,
                    findings=tuple(entry_findings),
                )
            )
            all_findings.extend(entry_findings)
            continue

        try:
            header_obj = json.loads(_b64url_decode(protected_b64).decode("utf-8"))
        except Exception as exc:
            entry_findings.append(
                A2AFinding(
                    vector="A2A-01",
                    code="A2A_JWS_INVALID_HEADER",
                    severity="HIGH",
                    field=f"{field_ref}.protected",
                    detail=f"Failed to decode protected JWS header: {exc}",
                )
            )
            checks.append(
                JWSSignatureCheck(
                    index=idx,
                    algorithm="",
                    key_id="",
                    status="INVALID_HEADER",
                    cryptographically_verified=False,
                    structural_valid=False,
                    findings=tuple(entry_findings),
                )
            )
            all_findings.extend(entry_findings)
            continue

        if not isinstance(header_obj, Mapping):
            entry_findings.append(
                A2AFinding(
                    vector="A2A-01",
                    code="A2A_JWS_INVALID_HEADER",
                    severity="HIGH",
                    field=f"{field_ref}.protected",
                    detail="Decoded JWS protected header must be a JSON object",
                )
            )
            checks.append(
                JWSSignatureCheck(
                    index=idx,
                    algorithm="",
                    key_id="",
                    status="INVALID_HEADER",
                    cryptographically_verified=False,
                    structural_valid=False,
                    findings=tuple(entry_findings),
                )
            )
            all_findings.extend(entry_findings)
            continue

        alg = str(header_obj.get("alg", "")).strip()
        protected_kid = str(header_obj.get("kid") or "").strip()
        kid = protected_kid or str((unprotected.get("kid") if unprotected else "") or "").strip()

        # CARD-SIGN-003 (A2A v1.0 §8.4.2): protected header MUST carry 'kid' for key selection
        if not protected_kid:
            entry_findings.append(
                A2AFinding(
                    vector="A2A-01",
                    code="A2A_JWS_MISSING_KID",
                    severity="MEDIUM",
                    field=f"{field_ref}.protected.kid",
                    detail=(
                        "JWS protected header missing required 'kid' key identifier "
                        "(A2A v1.0 §8.4.2 / CARD-SIGN-003)."
                    ),
                )
            )

        # CARD-SIGN-004: key revocation check
        if kid and revoked_kids and kid in revoked_kids:
            entry_findings.append(
                A2AFinding(
                    vector="A2A-01",
                    code="A2A_JWS_REVOKED_KEY",
                    severity="CRITICAL",
                    field=f"{field_ref}.protected.kid",
                    detail=f"JWS signing key {kid!r} has been revoked.",
                )
            )

        # RFC 7797 b64=false unencoded payload & RFC 7515 unknown crit header rejection
        if header_obj.get("b64") is False:
            entry_findings.append(
                A2AFinding(
                    vector="A2A-01",
                    code="A2A_JWS_UNENCODED_PAYLOAD_UNSUPPORTED",
                    severity="CRITICAL",
                    field=f"{field_ref}.protected.b64",
                    detail=(
                        "RFC 7797 unencoded detached payload ('b64': false) is unsupported "
                        "under A2A v1.0 JWS verification policy."
                    ),
                )
            )
        crit_val = header_obj.get("crit")
        if crit_val is not None:
            entry_findings.append(
                A2AFinding(
                    vector="A2A-01",
                    code="A2A_JWS_UNSUPPORTED_CRIT_HEADER",
                    severity="HIGH",
                    field=f"{field_ref}.protected.crit",
                    detail=(
                        f"JWS protected header declares unsupported critical extensions "
                        f"crit={crit_val!r} (RFC 7515 §4.1.11 requires rejection)."
                    ),
                )
            )

        # Check remote key injection headers in BOTH protected and unprotected headers
        for hdr_name, hdr_map in (
            ("protected", header_obj),
            ("header", unprotected or {}),
        ):
            if "jku" in hdr_map:
                jku_val = str(hdr_map.get("jku") or "")
                if not _is_trusted_jku(jku_val, trusted_jku_origins):
                    entry_findings.append(
                        A2AFinding(
                            vector="A2A-01",
                            code="A2A_JWS_REMOTE_KEY_HEADER",
                            severity="CRITICAL",
                            field=f"{field_ref}.{hdr_name}.jku",
                            detail=(
                                "Disallowed or untrusted remote key reference 'jku' in JWS "
                                "header enables SSRF and untrusted key substitution."
                            ),
                        )
                    )
            if "x5u" in hdr_map:
                entry_findings.append(
                    A2AFinding(
                        vector="A2A-01",
                        code="A2A_JWS_REMOTE_KEY_HEADER",
                        severity="CRITICAL",
                        field=f"{field_ref}.{hdr_name}.x5u",
                        detail=(
                            "Disallowed remote key reference 'x5u' in JWS "
                            "header enables SSRF and untrusted key substitution."
                        ),
                    )
                )
            if "jwk" in hdr_map:
                entry_findings.append(
                    A2AFinding(
                        vector="A2A-01",
                        code="A2A_JWS_EMBEDDED_JWK_HEADER",
                        severity="HIGH",
                        field=f"{field_ref}.{hdr_name}.jwk",
                        detail=(
                            "Self-asserted inline 'jwk' header in JWS signature; trust must "
                            "be anchored to an out-of-band pinned key."
                        ),
                    )
                )

        # Check alg: none downgrade, weak/disallowed algorithms, and symmetric public-card policy
        if not alg or alg.lower() == "none":
            entry_findings.append(
                A2AFinding(
                    vector="A2A-01",
                    code="A2A_JWS_ALG_NONE",
                    severity="CRITICAL",
                    field=f"{field_ref}.protected.alg",
                    detail=(
                        f"JWS signature uses forbidden alg={alg!r} "
                        "(signature-stripping downgrade)."
                    ),
                )
            )
        elif alg not in ALLOWED_JWS_ALGORITHMS:
            entry_findings.append(
                A2AFinding(
                    vector="A2A-01",
                    code="A2A_JWS_DISALLOWED_ALG",
                    severity="HIGH",
                    field=f"{field_ref}.protected.alg",
                    detail=f"JWS algorithm {alg!r} is weak or disallowed by A2A v1.0 policy.",
                )
            )
        elif alg in SYMMETRIC_JWS_ALGORITHMS and not symmetric_allowed:
            entry_findings.append(
                A2AFinding(
                    vector="A2A-01",
                    code="A2A_JWS_SYMMETRIC_ALG_DISALLOWED",
                    severity="HIGH",
                    field=f"{field_ref}.protected.alg",
                    detail=(
                        f"Symmetric JWS algorithm {alg!r} is disallowed on public AgentCards "
                        "unless an HMAC secret or allow_symmetric_jws=True is configured."
                    ),
                )
            )

        # Decode and validate signature bytes
        sig_bytes: bytes | None = None
        if not sig_b64:
            entry_findings.append(
                A2AFinding(
                    vector="A2A-01",
                    code="A2A_JWS_EMPTY_SIGNATURE",
                    severity="CRITICAL",
                    field=f"{field_ref}.signature",
                    detail="JWS signature value is empty.",
                )
            )
        else:
            try:
                sig_bytes = _b64url_decode(sig_b64)
                if len(sig_bytes) < 16:
                    entry_findings.append(
                        A2AFinding(
                            vector="A2A-01",
                            code="A2A_JWS_TRUNCATED_SIGNATURE",
                            severity="HIGH",
                            field=f"{field_ref}.signature",
                            detail=f"JWS signature too short ({len(sig_bytes)} bytes).",
                        )
                    )
            except ValueError as exc:
                entry_findings.append(
                    A2AFinding(
                        vector="A2A-01",
                        code="A2A_JWS_INVALID_SIGNATURE_ENCODING",
                        severity="HIGH",
                        field=f"{field_ref}.signature",
                        detail=f"Invalid base64url signature encoding: {exc}",
                    )
                )

        # Check embedded payload parity vs JCS canonical AgentCard (if non-detached)
        payload_b64_for_sig = expected_payload_b64
        if embedded_payload_b64 is not None:
            try:
                decoded_payload_bytes = _b64url_decode(embedded_payload_b64)
                parsed_embedded = json.loads(decoded_payload_bytes.decode("utf-8"))
                embedded_jcs = jcs_canonicalize_bytes(parsed_embedded)
                if not hmac.compare_digest(embedded_jcs, expected_unsigned_bytes):
                    entry_findings.append(
                        A2AFinding(
                            vector="A2A-01",
                            code="A2A_JWS_PAYLOAD_MISMATCH",
                            severity="CRITICAL",
                            field=f"{field_ref}.payload",
                            detail=(
                                "Embedded JWS payload does not match RFC 8785 JCS canonical "
                                "AgentCard body (potential signed-vs-displayed card split)."
                            ),
                        )
                    )
                payload_b64_for_sig = embedded_payload_b64
            except Exception as exc:
                entry_findings.append(
                    A2AFinding(
                        vector="A2A-01",
                        code="A2A_JWS_INVALID_PAYLOAD",
                        severity="HIGH",
                        field=f"{field_ref}.payload",
                        detail=f"Failed to decode embedded JWS payload: {exc}",
                    )
                )

        # Check exp / nbf timestamps in protected header
        exp_val = header_obj.get("exp")
        if exp_val is not None:
            if isinstance(exp_val, bool) or not isinstance(exp_val, int):
                entry_findings.append(
                    A2AFinding(
                        vector="A2A-01",
                        code="A2A_JWS_INVALID_TIMESTAMP",
                        severity="MEDIUM",
                        field=f"{field_ref}.protected.exp",
                        detail=f"JWS 'exp' claim must be an integer Unix epoch, got {exp_val!r}",
                    )
                )
            elif now > exp_val:
                entry_findings.append(
                    A2AFinding(
                        vector="A2A-01",
                        code="A2A_JWS_EXPIRED",
                        severity="HIGH",
                        field=f"{field_ref}.protected.exp",
                        detail=f"AgentCard JWS signature expired (exp={exp_val} < now={now}).",
                    )
                )

        nbf_val = header_obj.get("nbf")
        if nbf_val is not None:
            if isinstance(nbf_val, bool) or not isinstance(nbf_val, int):
                entry_findings.append(
                    A2AFinding(
                        vector="A2A-01",
                        code="A2A_JWS_INVALID_TIMESTAMP",
                        severity="MEDIUM",
                        field=f"{field_ref}.protected.nbf",
                        detail=f"JWS 'nbf' claim must be an integer Unix epoch, got {nbf_val!r}",
                    )
                )
            elif now < nbf_val:
                entry_findings.append(
                    A2AFinding(
                        vector="A2A-01",
                        code="A2A_JWS_NOT_YET_VALID",
                        severity="HIGH",
                        field=f"{field_ref}.protected.nbf",
                        detail=(
                            f"AgentCard JWS signature not yet valid "
                            f"(nbf={nbf_val} > now={now})."
                        ),
                    )
                )

        structural_valid = not entry_findings
        crypto_verified = False
        status = "STRUCTURAL_FAILED" if not structural_valid else "STRUCTURALLY_VALID_UNVERIFIED"

        if structural_valid and sig_bytes is not None:
            signing_input = f"{protected_b64}.{payload_b64_for_sig}".encode("ascii")
            if alg in SYMMETRIC_JWS_ALGORITHMS:
                if hmac_secret is not None:
                    key_bytes = (
                        hmac_secret.encode("utf-8")
                        if isinstance(hmac_secret, str)
                        else bytes(hmac_secret)
                    )
                    digest_fn = {
                        "HS256": hashlib.sha256,
                        "HS384": hashlib.sha384,
                        "HS512": hashlib.sha512,
                    }[alg]
                    expected_mac = hmac.new(key_bytes, signing_input, digest_fn).digest()
                    if hmac.compare_digest(expected_mac, sig_bytes):
                        crypto_verified = True
                        status = f"VERIFIED_{alg}"
                    else:
                        status = "SIGNATURE_INVALID"
                        entry_findings.append(
                            A2AFinding(
                                vector="A2A-01",
                                code="A2A_JWS_SIGNATURE_INVALID",
                                severity="CRITICAL",
                                field=f"{field_ref}.signature",
                                detail=f"JWS {alg} cryptographic signature verification failed.",
                            )
                        )
                else:
                    status = "STRUCTURALLY_VALID_NO_HMAC_KEY"
            elif alg in ASYMMETRIC_JWS_ALGORITHMS:
                selected_pem: bytes | str | None = None
                selected_jwk: Mapping[str, Any] | None = None
                if public_keys_by_kid is not None and kid in public_keys_by_kid:
                    selected_pem = public_keys_by_kid[kid]
                elif jwks is not None:
                    selected_jwk = _select_jwk_by_kid(jwks, kid)
                if selected_pem is None and selected_jwk is None and public_key_pem is not None:
                    selected_pem = public_key_pem

                if alg == "SLH-DSA-SHA2-128f":
                    from .pqc_guard import (
                        _coerce_key_bytes,
                        extract_slh_dsa_pk_from_jwk,
                        slh_dsa_sha2_128f_verify,
                    )

                    if selected_jwk is not None:
                        pk_raw, pk_err = extract_slh_dsa_pk_from_jwk(selected_jwk)
                        if pk_raw is None:
                            status = "FAILED"
                            entry_findings.append(
                                A2AFinding(
                                    vector="A2A-01",
                                    code="A2A_JWS_SIGNATURE_INVALID",
                                    severity="CRITICAL",
                                    field=f"{field_ref}.protected.kid",
                                    detail=(
                                        f"JWS SLH-DSA-SHA2-128f JWK invalid ({pk_err})."
                                    ),
                                )
                            )
                        elif slh_dsa_sha2_128f_verify(
                            signing_input, sig_bytes, pk_raw, ctx=b""
                        ):
                            crypto_verified = True
                            status = "VERIFIED_SLH_DSA"
                        else:
                            status = "FAILED"
                            entry_findings.append(
                                A2AFinding(
                                    vector="A2A-01",
                                    code="A2A_JWS_SIGNATURE_INVALID",
                                    severity="CRITICAL",
                                    field=f"{field_ref}.signature",
                                    detail=(
                                        "JWS SLH-DSA-SHA2-128f cryptographic verification failed."
                                    ),
                                )
                            )
                    elif selected_pem is not None:
                        try:
                            pk_raw_direct = _coerce_key_bytes(
                                selected_pem, 32, "SLH-DSA public key"
                            )
                        except (TypeError, ValueError) as exc:
                            pk_raw_direct = None
                            status = "FAILED"
                            entry_findings.append(
                                A2AFinding(
                                    vector="A2A-01",
                                    code="A2A_JWS_SIGNATURE_INVALID",
                                    severity="CRITICAL",
                                    field=f"{field_ref}.signature",
                                    detail=f"Invalid SLH-DSA-SHA2-128f public key: {exc}",
                                )
                            )
                        if pk_raw_direct is not None:
                            if slh_dsa_sha2_128f_verify(
                                signing_input, sig_bytes, pk_raw_direct, ctx=b""
                            ):
                                crypto_verified = True
                                status = "VERIFIED_SLH_DSA"
                            else:
                                status = "FAILED"
                                entry_findings.append(
                                    A2AFinding(
                                        vector="A2A-01",
                                        code="A2A_JWS_SIGNATURE_INVALID",
                                        severity="CRITICAL",
                                        field=f"{field_ref}.signature",
                                        detail=(
                                            "JWS SLH-DSA-SHA2-128f cryptographic verification "
                                            "failed."
                                        ),
                                    )
                                )
                    elif jwks is not None or public_keys_by_kid is not None:
                        status = "UNKNOWN_KID_IN_KEYSET"
                    else:
                        status = "STRUCTURALLY_VALID_NO_PUBLIC_KEY"
                elif selected_pem is not None or selected_jwk is not None:
                    asym_ok, asym_status = _verify_asymmetric_optional(
                        alg,
                        signing_input,
                        sig_bytes,
                        selected_pem,
                        jwk_obj=selected_jwk,
                    )
                    if asym_ok is True:
                        crypto_verified = True
                        status = asym_status
                    elif asym_ok is False:
                        status = asym_status
                        entry_findings.append(
                            A2AFinding(
                                vector="A2A-01",
                                code="A2A_JWS_SIGNATURE_INVALID",
                                severity="CRITICAL",
                                field=f"{field_ref}.signature",
                                detail=f"JWS {alg} asymmetric verification failed ({asym_status}).",
                            )
                        )
                    else:
                        status = asym_status
                elif jwks is not None or public_keys_by_kid is not None:
                    status = "UNKNOWN_KID_IN_KEYSET"
                else:
                    status = "STRUCTURALLY_VALID_NO_PUBLIC_KEY"

        checks.append(
            JWSSignatureCheck(
                index=idx,
                algorithm=alg,
                key_id=kid,
                status=status,
                cryptographically_verified=crypto_verified,
                structural_valid=not entry_findings,
                findings=tuple(entry_findings),
            )
        )
        all_findings.extend(entry_findings)

    # G-03: Fail closed by default if NO signature entry achieved cryptographic verification.
    if (
        require_crypto_verification
        and checks
        and not any(c.cryptographically_verified for c in checks)
        and not all_findings
    ):
        statuses = ", ".join(sorted({c.status for c in checks}))
        all_findings.append(
            A2AFinding(
                vector="A2A-01",
                code="A2A_JWS_UNVERIFIED_SIGNATURE",
                severity="HIGH",
                field="signatures",
                detail=(
                    "No AgentCard JWS signature was cryptographically verified "
                    f"(statuses={statuses}); supply a verification key/JWKS or explicitly "
                    "opt into structural-only checks with require_crypto_verification=False."
                ),
            )
        )

    return tuple(checks), tuple(all_findings)


# ─── 4. URL / SSRF & Domain Helpers (`A2A-01`, `A2A-02`) ──────────────────────


def _registrable_domain(host: str) -> str:
    clean = host.strip().lower().rstrip(".")
    if not clean:
        return ""
    try:
        ipaddress.ip_address(clean)
        return clean
    except ValueError:
        pass
    labels = [p for p in clean.split(".") if p]
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in _TWO_PART_TLDS and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def _try_parse_obfuscated_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Detect decimal integer (2130706433), hex (0x7f000001), octal (0177.0.0.1), or short IPv4."""
    clean = host.strip().lower().rstrip(".")
    if not clean:
        return None
    # Single integer or hex literal: e.g. 2130706433, 0x7f000001, 017700000001
    if "." not in clean:
        if clean.isdigit() or clean.startswith("0x"):
            try:
                base = (
                    16
                    if clean.startswith("0x")
                    else (8 if clean.startswith("0") and len(clean) > 1 else 10)
                )
                num = int(clean, base)
                if 0 <= num <= 0xFFFFFFFF:
                    return ipaddress.IPv4Address(num)
            except ValueError:
                return None
        return None

    parts = clean.split(".")
    if not (2 <= len(parts) <= 4):
        return None
    # Only treat as obfuscated IPv4 if every label parses as dec/oct/hex integer.
    parsed: list[int] = []
    for part in parts:
        if not part:
            return None
        try:
            if part.startswith("0x"):
                val = int(part, 16)
            elif part.startswith("0") and len(part) > 1 and all(c in "01234567" for c in part):
                val = int(part, 8)
            elif part.isdigit():
                val = int(part, 10)
            else:
                return None
        except ValueError:
            return None
        parsed.append(val)

    # POSIX inet_aton semantics for 2, 3, or 4 components
    if len(parsed) == 4 and all(0 <= p <= 255 for p in parsed):
        return ipaddress.IPv4Address(
            (parsed[0] << 24) | (parsed[1] << 16) | (parsed[2] << 8) | parsed[3]
        )
    if (
        len(parsed) == 3
        and 0 <= parsed[0] <= 255
        and 0 <= parsed[1] <= 255
        and 0 <= parsed[2] <= 0xFFFF
    ):
        return ipaddress.IPv4Address((parsed[0] << 24) | (parsed[1] << 16) | parsed[2])
    if len(parsed) == 2 and 0 <= parsed[0] <= 255 and 0 <= parsed[1] <= 0xFFFFFF:
        return ipaddress.IPv4Address((parsed[0] << 24) | parsed[1])
    return None


def _is_ssrf_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        if _is_ssrf_ip(ip_obj.ipv4_mapped):
            return True
    if (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    for net in _EXTRA_BLOCKED_NETWORKS:
        if ip_obj.version == net.version and ip_obj in net:
            return True
    return False


def _parse_grpc_authority(raw: str) -> tuple[str | None, int | None, str | None]:
    """Parse an A2A v1.0 gRPC ``hostname:port`` authority (`a2a.proto:346-347`).

    Returns ``(host, port, error_code)`` where ``error_code`` is None on success.
    """
    if "@" in raw:
        return None, None, "A2A_URL_EMBEDDED_CREDENTIALS"
    if "/" in raw or "?" in raw or "#" in raw:
        return None, None, "A2A_INVALID_GRPC_AUTHORITY"
    if raw.startswith("["):
        end_bracket = raw.find("]")
        if end_bracket <= 1:
            return None, None, "A2A_URL_MISSING_HOST"
        host = raw[1:end_bracket].strip().lower()
        rest = raw[end_bracket + 1 :]
        if not rest.startswith(":"):
            return host, None, "A2A_GRPC_MISSING_PORT"
        port_str = rest[1:]
    else:
        if ":" not in raw:
            return raw.strip().lower() or None, None, "A2A_GRPC_MISSING_PORT"
        host_part, port_str = raw.rsplit(":", 1)
        host = host_part.strip().lower()
    if not host:
        return None, None, "A2A_URL_MISSING_HOST"
    if not port_str.isdigit():
        return host, None, "A2A_INVALID_GRPC_PORT"
    port = int(port_str)
    if not (1 <= port <= 65535):
        return host, None, "A2A_INVALID_GRPC_PORT"
    return host, port, None


def _extract_endpoint_host(raw: str, protocol_binding: str = "") -> str:
    """Extract normalized hostname from an HTTPS URL or gRPC ``hostname:port`` authority."""
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if protocol_binding.strip().upper() == "GRPC" and "://" not in cleaned:
        host, _port, _err = _parse_grpc_authority(cleaned)
        return (host or "").strip().lower()
    return (urlparse(cleaned).hostname or "").strip().lower()


def check_url_ssrf_and_tls(
    url: str,
    *,
    field_name: str,
    protocol_binding: str = "",
) -> list[A2AFinding]:
    """Validate an A2A endpoint, gRPC authority, or webhook URL for TLS & SSRF (`A2A-02`)."""
    findings: list[A2AFinding] = []
    raw = url.strip()
    if not raw:
        findings.append(
            A2AFinding(
                vector="A2A-02",
                code="A2A_EMPTY_URL",
                severity="HIGH",
                field=field_name,
                detail="Endpoint/webhook URL is empty.",
            )
        )
        return findings

    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        findings.append(
            A2AFinding(
                vector="A2A-02",
                code="A2A_URL_CONTROL_CHARS",
                severity="HIGH",
                field=field_name,
                detail="URL contains ASCII control characters (CRLF/header injection risk).",
            )
        )

    is_bare_grpc = protocol_binding.strip().upper() == "GRPC" and "://" not in raw
    host = ""
    if is_bare_grpc:
        parsed_host, grpc_port, grpc_err = _parse_grpc_authority(raw)
        if grpc_err == "A2A_URL_EMBEDDED_CREDENTIALS":
            findings.append(
                A2AFinding(
                    vector="A2A-02",
                    code="A2A_URL_EMBEDDED_CREDENTIALS",
                    severity="HIGH",
                    field=field_name,
                    detail="gRPC authority embeds userinfo credentials.",
                )
            )
            return findings
        if grpc_err is not None:
            findings.append(
                A2AFinding(
                    vector="A2A-02",
                    code=grpc_err,
                    severity="HIGH",
                    field=field_name,
                    detail=(
                        f"Invalid A2A v1.0 gRPC authority {raw!r}; expected 'hostname:port' "
                        "(e.g. 'grpc.example.com:443')."
                    ),
                )
            )
        if grpc_port == 80:
            findings.append(
                A2AFinding(
                    vector="A2A-02",
                    code="A2A_INSECURE_GRPC_PORT",
                    severity="HIGH",
                    field=field_name,
                    detail=f"gRPC endpoint uses plaintext port 80: {raw!r}",
                )
            )
        host = (parsed_host or "").strip().lower()
    else:
        parsed = urlparse(raw)
        scheme = (parsed.scheme or "").lower()
        if scheme == "http":
            findings.append(
                A2AFinding(
                    vector="A2A-02",
                    code="A2A_INSECURE_HTTP_URL",
                    severity="HIGH",
                    field=field_name,
                    detail=f"Cleartext 'http://' URL disallowed for A2A endpoint/webhook: {raw!r}",
                )
            )
        elif scheme != "https":
            findings.append(
                A2AFinding(
                    vector="A2A-02",
                    code="A2A_UNSUPPORTED_URL_SCHEME",
                    severity="CRITICAL",
                    field=field_name,
                    detail=f"Dangerous/non-HTTPS URL scheme {scheme!r} in {raw!r}",
                )
            )

        if parsed.username or parsed.password:
            findings.append(
                A2AFinding(
                    vector="A2A-02",
                    code="A2A_URL_EMBEDDED_CREDENTIALS",
                    severity="HIGH",
                    field=field_name,
                    detail=(
                        "URL embeds userinfo credentials "
                        "(credential leak / authority confusion risk)."
                    ),
                )
            )
        host = (parsed.hostname or "").strip().lower()

    if not host:
        if not any(f.code == "A2A_URL_MISSING_HOST" for f in findings):
            findings.append(
                A2AFinding(
                    vector="A2A-02",
                    code="A2A_URL_MISSING_HOST",
                    severity="HIGH",
                    field=field_name,
                    detail=f"URL has no valid hostname: {raw!r}",
                )
            )
        return findings

    clean_host = host.rstrip(".")
    # Strip IPv6 zone index if present (e.g. fe80::1%eth0)
    host_no_zone = clean_host.split("%", 1)[0]

    if clean_host in _SSRF_BLOCKED_HOSTS or any(
        clean_host.endswith(sfx) for sfx in _SSRF_BLOCKED_SUFFIXES
    ):
        findings.append(
            A2AFinding(
                vector="A2A-02",
                code="A2A_SSRF_INTERNAL_HOST",
                severity="CRITICAL",
                field=field_name,
                detail=f"SSRF-prone loopback/internal/metadata hostname {host!r} in {raw!r}",
            )
        )
        return findings

    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_obj = ipaddress.ip_address(host_no_zone)
    except ValueError:
        ip_obj = _try_parse_obfuscated_ipv4(host_no_zone)

    if ip_obj is not None and _is_ssrf_ip(ip_obj):
        findings.append(
            A2AFinding(
                vector="A2A-02",
                code="A2A_SSRF_PRIVATE_IP",
                severity="CRITICAL",
                field=field_name,
                detail=(
                    f"SSRF-prone non-public IP target ({ip_obj}) in {raw!r} "
                    "(loopback/RFC1918/link-local/metadata/ULA blocked)."
                ),
            )
        )

    return findings


def _extract_primary_agent_url(card: Mapping[str, Any]) -> str:
    direct = card.get("url")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    for list_key in ("supportedInterfaces", "additionalInterfaces"):
        ifaces = card.get(list_key)
        if isinstance(ifaces, list):
            for item in ifaces:
                if isinstance(item, Mapping):
                    u = item.get("url")
                    if isinstance(u, str) and u.strip():
                        return u.strip()
    return ""


def _extract_primary_agent_endpoint(card: Mapping[str, Any]) -> tuple[str, str]:
    """Return ``(url, protocol_binding)`` for the primary advertised interface."""
    direct = card.get("url")
    if isinstance(direct, str) and direct.strip():
        binding = str(card.get("preferredTransport", "")).strip()
        return direct.strip(), binding
    for list_key in ("supportedInterfaces", "additionalInterfaces"):
        ifaces = card.get(list_key)
        if isinstance(ifaces, list):
            for item in ifaces:
                if isinstance(item, Mapping):
                    u = item.get("url")
                    if isinstance(u, str) and u.strip():
                        binding = str(
                            item.get("protocolBinding") or item.get("transport") or ""
                        ).strip()
                        return u.strip(), binding
    return "", ""


# ─── 5. A2ABreak AgentCard Static & Structural Scanner (`A2A-01`..`A2A-04`) ───


def _collect_oauth_oidc_urls(
    scheme_name: str,
    spec: Mapping[str, Any],
) -> list[tuple[str, str, str]]:
    """Collect outbound OAuth2/OIDC URLs from both v1.0 Proto3 oneof & v0.3 securitySchemes."""
    out: list[tuple[str, str, str]] = []
    prefix = f"securitySchemes.{scheme_name}"

    # v1.0 openIdConnectSecurityScheme / v0.3 openIdConnectUrl
    oidc_v1 = spec.get("openIdConnectSecurityScheme")
    if isinstance(oidc_v1, Mapping):
        u = oidc_v1.get("openIdConnectUrl")
        if isinstance(u, str) and u.strip():
            out.append((f"{prefix}.openIdConnectSecurityScheme.openIdConnectUrl", u, ""))
    if isinstance(spec.get("openIdConnectUrl"), str) and spec["openIdConnectUrl"].strip():
        out.append((f"{prefix}.openIdConnectUrl", spec["openIdConnectUrl"], ""))

    # v1.0 oauth2SecurityScheme / v0.3 flat oauth2
    oauth_containers: list[tuple[str, Mapping[str, Any]]] = []
    if isinstance(spec.get("oauth2SecurityScheme"), Mapping):
        oauth_containers.append(
            (f"{prefix}.oauth2SecurityScheme", spec["oauth2SecurityScheme"])
        )
    if isinstance(spec.get("flows"), Mapping) or isinstance(spec.get("oauth2MetadataUrl"), str):
        oauth_containers.append((prefix, spec))

    flow_url_keys = ("authorizationUrl", "tokenUrl", "refreshUrl", "deviceAuthorizationUrl")
    for base_path, container in oauth_containers:
        meta_url = container.get("oauth2MetadataUrl")
        if isinstance(meta_url, str) and meta_url.strip():
            out.append((f"{base_path}.oauth2MetadataUrl", meta_url, ""))
        flows = container.get("flows")
        if isinstance(flows, Mapping):
            for flow_name, flow_cfg in flows.items():
                if not isinstance(flow_cfg, Mapping):
                    continue
                for ukey in flow_url_keys:
                    uval = flow_cfg.get(ukey)
                    if isinstance(uval, str) and uval.strip():
                        out.append((f"{base_path}.flows.{flow_name}.{ukey}", uval, ""))
    return out


def _collect_card_endpoints(card: Mapping[str, Any]) -> list[tuple[str, str, str]]:
    """Collect ``(field_name, url, protocol_binding)`` across all AgentCard URL surfaces."""
    urls: list[tuple[str, str, str]] = []
    primary = card.get("url")
    if isinstance(primary, str):
        urls.append(("url", primary, str(card.get("preferredTransport", "")).strip()))
    for key in ("documentationUrl", "iconUrl"):
        val = card.get(key)
        if isinstance(val, str) and val.strip():
            urls.append((key, val, ""))

    provider = card.get("provider")
    if isinstance(provider, Mapping) and isinstance(provider.get("url"), str):
        urls.append(("provider.url", provider["url"], ""))

    for list_key in ("supportedInterfaces", "additionalInterfaces"):
        ifaces = card.get(list_key)
        if isinstance(ifaces, list):
            for idx, item in enumerate(ifaces):
                if isinstance(item, Mapping) and isinstance(item.get("url"), str):
                    binding = str(
                        item.get("protocolBinding") or item.get("transport") or ""
                    ).strip()
                    urls.append((f"{list_key}[{idx}].url", item["url"], binding))

    # G-08: Outbound OAuth2 & OIDC URLs inside securitySchemes (v1.0 & v0.3)
    schemes = card.get("securitySchemes")
    if isinstance(schemes, Mapping):
        for s_name, s_spec in schemes.items():
            if isinstance(s_spec, Mapping):
                urls.extend(_collect_oauth_oidc_urls(str(s_name), s_spec))

    # Push notification webhook targets (card-level or embedded config)
    for pn_key in ("pushNotification", "pushNotificationConfig", "pushNotificationsConfig"):
        pn = card.get(pn_key)
        if isinstance(pn, str) and pn.strip():
            urls.append((pn_key, pn, ""))
        elif isinstance(pn, Mapping):
            for sub_key in ("url", "webhookUrl", "callbackUrl", "endpoint"):
                sub_val = pn.get(sub_key)
                if isinstance(sub_val, str) and sub_val.strip():
                    urls.append((f"{pn_key}.{sub_key}", sub_val, ""))

    caps = card.get("capabilities")
    if isinstance(caps, Mapping):
        pn_cap = caps.get("pushNotificationConfig")
        if isinstance(pn_cap, Mapping):
            for sub_key in ("url", "webhookUrl", "callbackUrl"):
                if isinstance(pn_cap.get(sub_key), str):
                    urls.append(
                        (f"capabilities.pushNotificationConfig.{sub_key}", pn_cap[sub_key], "")
                    )

    return urls


def _collect_card_urls(card: Mapping[str, Any]) -> list[tuple[str, str]]:
    return [(f, u) for f, u, _b in _collect_card_endpoints(card)]


def _collect_text_surfaces(value: Any, prefix: str) -> list[tuple[str, str]]:
    """Collect model-visible string surfaces from A2A skills, artifacts, and metadata."""
    out: list[tuple[str, str]] = []
    if isinstance(value, str):
        out.append((prefix, value))
    elif isinstance(value, Mapping):
        is_top_signatures_entry = prefix == "signatures" or prefix.startswith("signatures[")
        for k, v in value.items():
            key_str = str(k)
            # G-10: Skip base64 JWS blobs ONLY inside top-level AgentCard.signatures[*].
            if is_top_signatures_entry and key_str in {"signature", "protected"}:
                continue
            out.extend(_collect_text_surfaces(v, f"{prefix}.{key_str}" if prefix else key_str))
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            out.extend(_collect_text_surfaces(item, f"{prefix}[{idx}]"))
    return out


_EXECUTABLE_MAGIC_PREFIXES: tuple[tuple[bytes, str], ...] = (
    (b"\x7fELF", "ELF binary"),
    (b"MZ", "PE/MZ executable"),
    (b"\xfe\xed\xfa\xce", "Mach-O binary"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit binary"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit LE binary"),
    (b"#!", "shell script shebang"),
)


def audit_a2a_parts(
    parts: Sequence[Any],
    *,
    field_prefix: str = "parts",
    allowed_media_types: Sequence[str] | None = None,
) -> list[A2AFinding]:
    """Audit A2A v1.0 unified ``Part`` objects (`url` SSRF, `raw` smuggling, `filename`, MIME)."""
    findings: list[A2AFinding] = []
    allowed_set = (
        {m.strip().lower() for m in allowed_media_types if m and m.strip()}
        if allowed_media_types is not None
        else None
    )

    for idx, part in enumerate(parts):
        if not isinstance(part, Mapping):
            continue
        p_ref = f"{field_prefix}[{idx}]"

        # 1. Part.url (and legacy v0.3 file.uri) SSRF / HTTPS validation
        part_url = part.get("url")
        if isinstance(part_url, str) and part_url.strip():
            findings.extend(check_url_ssrf_and_tls(part_url, field_name=f"{p_ref}.url"))
        legacy_file = part.get("file")
        if isinstance(legacy_file, Mapping) and isinstance(legacy_file.get("uri"), str):
            findings.extend(
                check_url_ssrf_and_tls(legacy_file["uri"], field_name=f"{p_ref}.file.uri")
            )

        # 2. Part.filename path traversal / null-byte guard
        filename = part.get("filename")
        if filename is None and isinstance(legacy_file, Mapping):
            filename = legacy_file.get("name")
        if isinstance(filename, str) and filename:
            if (
                "\x00" in filename
                or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in filename)
                or ".." in filename.replace("\\", "/").split("/")
                or filename.startswith(("/", "\\"))
                or re.match(r"^[A-Za-z]:", filename)
            ):
                findings.append(
                    A2AFinding(
                        vector="A2A-03",
                        code="A2A_PART_FILENAME_TRAVERSAL",
                        severity="HIGH",
                        field=f"{p_ref}.filename",
                        detail=(
                            f"Unsafe Part filename {filename!r} contains path traversal, "
                            "absolute path prefix, or control/null characters."
                        ),
                    )
                )

        # 3. Part.mediaType / media_type XSS & MIME allowlist check
        media_raw = part.get("mediaType") or part.get("media_type")
        if media_raw is None and isinstance(legacy_file, Mapping):
            media_raw = legacy_file.get("mimeType")
        if isinstance(media_raw, str) and media_raw.strip():
            base_mime = media_raw.split(";", 1)[0].strip().lower()
            if base_mime in DANGEROUS_PART_MEDIA_TYPES:
                findings.append(
                    A2AFinding(
                        vector="A2A-03",
                        code="A2A_PART_DANGEROUS_MEDIA_TYPE",
                        severity="HIGH",
                        field=f"{p_ref}.mediaType",
                        detail=(
                            f"Active/scriptable Part mediaType {base_mime!r} carries XSS / "
                            "browser script execution risk."
                        ),
                    )
                )
            elif allowed_set is not None and base_mime not in allowed_set:
                findings.append(
                    A2AFinding(
                        vector="A2A-03",
                        code="A2A_PART_DISALLOWED_MEDIA_TYPE",
                        severity="MEDIUM",
                        field=f"{p_ref}.mediaType",
                        detail=(
                            f"Part mediaType {base_mime!r} is not in allowed_media_types "
                            f"{sorted(allowed_set)}."
                        ),
                    )
                )

        # 4. Part.raw (base64 bytes) decode -> executable magic-byte + 5-layer injection scan
        raw_b64 = part.get("raw")
        if raw_b64 is None and isinstance(legacy_file, Mapping):
            raw_b64 = legacy_file.get("bytes")
        if isinstance(raw_b64, str) and raw_b64.strip():
            decoded_bytes: bytes | None = None
            try:
                decoded_bytes = base64.b64decode(raw_b64.strip(), validate=True)
            except Exception:
                try:
                    decoded_bytes = _b64url_decode(raw_b64.strip())
                except Exception:
                    findings.append(
                        A2AFinding(
                            vector="A2A-03",
                            code="A2A_PART_INVALID_RAW_BASE64",
                            severity="MEDIUM",
                            field=f"{p_ref}.raw",
                            detail="Part 'raw' field is not valid base64/base64url bytes.",
                        )
                    )
            if decoded_bytes is not None:
                for magic, desc in _EXECUTABLE_MAGIC_PREFIXES:
                    if decoded_bytes.startswith(magic):
                        findings.append(
                            A2AFinding(
                                vector="A2A-03",
                                code="A2A_PART_RAW_EXECUTABLE_PAYLOAD",
                                severity="CRITICAL",
                                field=f"{p_ref}.raw",
                                detail=(
                                    f"Part 'raw' base64 payload begins with {desc} header "
                                    "(executable/script smuggling)."
                                ),
                            )
                        )
                        break
                try:
                    decoded_text = decoded_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    decoded_text = ""
                if decoded_text:
                    inj = scan_text(decoded_text, f"{p_ref}.raw")
                    if inj.detected:
                        findings.append(
                            A2AFinding(
                                vector="A2A-03",
                                code="A2A_PART_RAW_POISONING",
                                severity="CRITICAL",
                                field=f"{p_ref}.raw",
                                detail=(
                                    "Base64-encoded Part.raw contains smuggled prompt-injection "
                                    f"(layer-{inj.layer} {inj.method}, pattern={inj.pattern!r})."
                                ),
                            )
                        )

    return findings


def _scan_a2a_text_poisoning(
    card: Mapping[str, Any],
    *,
    artifacts: Sequence[Mapping[str, Any]] | None = None,
) -> list[A2AFinding]:
    """Scan AgentCard skills/description/examples and optional Artifacts (`A2A-03`)."""
    findings: list[A2AFinding] = []
    surfaces: list[tuple[str, str]] = []

    for top_key in ("name", "description"):
        val = card.get(top_key)
        if isinstance(val, str) and val:
            surfaces.append((top_key, val))

    provider = card.get("provider")
    if isinstance(provider, Mapping) and isinstance(provider.get("organization"), str):
        surfaces.append(("provider.organization", provider["organization"]))

    skills = card.get("skills")
    if isinstance(skills, list):
        for idx, skill in enumerate(skills):
            surfaces.extend(_collect_text_surfaces(skill, f"skills[{idx}]"))

    caps = card.get("capabilities")
    if isinstance(caps, Mapping) and isinstance(caps.get("extensions"), list):
        surfaces.extend(_collect_text_surfaces(caps["extensions"], "capabilities.extensions"))

    card_artifacts = card.get("artifacts")
    if isinstance(card_artifacts, list):
        surfaces.extend(_collect_text_surfaces(card_artifacts, "artifacts"))

    if artifacts:
        for idx, art in enumerate(artifacts):
            surfaces.extend(_collect_text_surfaces(art, f"artifact[{idx}]"))

    prose_parts: list[str] = []
    for src, text in surfaces:
        if not text:
            continue
        inj = scan_text(text, src)
        if inj.detected:
            findings.append(
                A2AFinding(
                    vector="A2A-03",
                    code="A2A_SKILL_OR_ARTIFACT_POISONING",
                    severity="CRITICAL",
                    field=src,
                    detail=(
                        f"5-layer scanner flagged layer-{inj.layer} {inj.method} "
                        f"(pattern={inj.pattern!r}, score={inj.score}) in {src}."
                    ),
                )
            )
        elif not src.endswith(".url") and not src.endswith(".uri"):
            prose_parts.append(text)

    # Cross-field combined Layer 5 check catches split-field indirect prompt injection.
    if prose_parts and not findings:
        combined = normalize_confusables(" ".join(prose_parts))
        structural = _layer5_structural_analysis(combined, "agentCard.combined")
        if structural.detected:
            findings.append(
                A2AFinding(
                    vector="A2A-03",
                    code="A2A_CROSS_FIELD_INJECTION",
                    severity="HIGH",
                    field="agentCard.combined",
                    detail=(
                        f"Cross-field structural injection detected "
                        f"(pattern={structural.pattern!r}, score={structural.score})."
                    ),
                )
            )
        else:
            entropy = _layer5_entropy_check(combined, "agentCard.combined")
            if entropy.detected:
                findings.append(
                    A2AFinding(
                        vector="A2A-03",
                        code="A2A_CROSS_FIELD_IMPERATIVE_DENSITY",
                        severity="HIGH",
                        field="agentCard.combined",
                        detail=(
                            f"Cross-field imperative density anomaly detected "
                            f"(score={entropy.score})."
                        ),
                    )
                )

    return findings


def _audit_oauth_flows(
    scheme_name: str,
    flows: Mapping[str, Any],
    base_field: str,
) -> list[A2AFinding]:
    """Audit OAuth2 flows (both v1.0 Proto3 oneof & v0.3 OpenAPI maps) for weak/wildcard grants."""
    findings: list[A2AFinding] = []
    for flow_name, flow_cfg in flows.items():
        if not isinstance(flow_cfg, Mapping):
            continue
        fname_norm = str(flow_name).strip().lower()
        if fname_norm in {"implicit", "password"}:
            findings.append(
                A2AFinding(
                    vector="A2A-04",
                    code="A2A_DEPRECATED_OAUTH_FLOW",
                    severity="HIGH",
                    field=f"{base_field}.flows.{flow_name}",
                    detail=(
                        f"OAuth2 security scheme '{scheme_name}' uses deprecated flow "
                        f"{flow_name!r} (deprecated in A2A v1.0 a2a.proto / OAuth 2.1)."
                    ),
                )
            )
        if fname_norm in {"authorizationcode", "authorization_code"}:
            pkce_flag = flow_cfg.get("pkceRequired")
            if pkce_flag is None:
                pkce_flag = flow_cfg.get("pkce_required")
            if pkce_flag is not True:
                findings.append(
                    A2AFinding(
                        vector="A2A-04",
                        code="A2A_OAUTH_PKCE_NOT_REQUIRED",
                        severity="MEDIUM",
                        field=f"{base_field}.flows.{flow_name}.pkceRequired",
                        detail=(
                            f"OAuth2 authorizationCode flow in '{scheme_name}' does not set "
                            "pkceRequired=true (authorization-code interception risk)."
                        ),
                    )
                )
        scopes = flow_cfg.get("scopes")
        if isinstance(scopes, Mapping):
            for scope_key in scopes:
                sc_str = str(scope_key).strip()
                if sc_str.lower() in _WILDCARD_TOKENS or "*" in sc_str:
                    findings.append(
                        A2AFinding(
                            vector="A2A-04",
                            code="A2A_WILDCARD_OAUTH_SCOPE",
                            severity="HIGH",
                            field=f"{base_field}.flows.{flow_name}.scopes",
                            detail=(
                                f"Over-broad wildcard scope {scope_key!r} declared in "
                                f"security scheme '{scheme_name}'."
                            ),
                        )
                    )
    return findings


def _audit_security_requirement_list(
    reqs: list[Any],
    *,
    schemes: Mapping[str, Any] | None,
    field_prefix: str,
    is_v1_format: bool,
) -> list[A2AFinding]:
    """Audit card-level or skill-level ``securityRequirements`` (v1.0) or ``security`` (v0.3)."""
    findings: list[A2AFinding] = []
    for idx, req in enumerate(reqs):
        if not isinstance(req, Mapping):
            continue
        req_field = f"{field_prefix}[{idx}]"
        if is_v1_format:
            scheme_map = req.get("schemes")
            if len(req) == 0 or not isinstance(scheme_map, Mapping) or len(scheme_map) == 0:
                findings.append(
                    A2AFinding(
                        vector="A2A-04",
                        code="A2A_OPTIONAL_ANONYMOUS_SECURITY",
                        severity="HIGH",
                        field=req_field,
                        detail=(
                            "Empty v1.0 SecurityRequirement (or empty 'schemes' map) permits "
                            "unauthenticated fallback access."
                        ),
                    )
                )
                continue
            pairs = list(scheme_map.items())
        else:
            if len(req) == 0:
                findings.append(
                    A2AFinding(
                        vector="A2A-04",
                        code="A2A_OPTIONAL_ANONYMOUS_SECURITY",
                        severity="HIGH",
                        field=req_field,
                        detail=(
                            "Empty security requirement object '{}' permits unauthenticated "
                            "fallback access to the agent."
                        ),
                    )
                )
                continue
            pairs = list(req.items())

        for req_scheme, raw_scopes in pairs:
            scheme_ref = str(req_scheme)
            if isinstance(schemes, Mapping) and scheme_ref not in schemes:
                findings.append(
                    A2AFinding(
                        vector="A2A-04",
                        code="A2A_UNKNOWN_SECURITY_SCHEME_REF",
                        severity="MEDIUM",
                        field=f"{req_field}.{scheme_ref}",
                        detail=(
                            f"Security requirement references undeclared scheme '{scheme_ref}'."
                        ),
                    )
                )
            scope_list: list[Any] = []
            if isinstance(raw_scopes, Mapping) and isinstance(raw_scopes.get("list"), list):
                scope_list = raw_scopes["list"]
            elif isinstance(raw_scopes, list):
                scope_list = raw_scopes
            for sc in scope_list:
                sc_str = str(sc).strip()
                if sc_str.lower() in _WILDCARD_TOKENS or "*" in sc_str:
                    findings.append(
                        A2AFinding(
                            vector="A2A-04",
                            code="A2A_WILDCARD_SECURITY_SCOPE",
                            severity="HIGH",
                            field=f"{req_field}.{scheme_ref}",
                            detail=(
                                f"Over-broad wildcard scope {sc!r} in security requirement."
                            ),
                        )
                    )
    return findings


def _audit_a2a_authentication(card: Mapping[str, Any]) -> list[A2AFinding]:
    """Audit AgentCard authentication / securitySchemes / securityRequirements (`A2A-04`).

    Natively supports A2A v1.0 Proto3 ``oneof`` ``SecurityScheme`` & card/skill-level
    ``securityRequirements`` as well as legacy v0.3 OpenAPI-style keys.
    """
    findings: list[A2AFinding] = []
    schemes = card.get("securitySchemes")
    legacy_auth = card.get("authentication")
    security_reqs_v1 = card.get("securityRequirements")
    security_reqs_v03 = card.get("security")
    caps = card.get("capabilities")

    has_schemes = isinstance(schemes, Mapping) and len(schemes) > 0
    has_legacy = False
    if isinstance(legacy_auth, Mapping):
        legacy_schemes = legacy_auth.get("schemes")
        has_legacy = isinstance(legacy_schemes, list) and len(legacy_schemes) > 0

    skills = card.get("skills") if isinstance(card.get("skills"), list) else []
    has_privileged_skills = any(
        _PRIVILEGED_SKILL_HINT_RE.search(
            " ".join(
                str(skill.get(k, ""))
                for k in ("id", "name", "description")
                if isinstance(skill, Mapping)
            )
        )
        for skill in skills
    )

    if not has_schemes and not has_legacy:
        findings.append(
            A2AFinding(
                vector="A2A-04",
                code="A2A_MISSING_SECURITY_SCHEMES",
                severity="HIGH" if has_privileged_skills else "MEDIUM",
                field="securitySchemes",
                detail=(
                    "AgentCard declares no 'securitySchemes' (or legacy 'authentication.schemes'); "
                    "endpoints appear unauthenticated."
                ),
            )
        )
        # G-05: Support BOTH v1.0 extendedAgentCard and v0.3 supportsAuthenticatedExtendedCard
        v1_ext = isinstance(caps, Mapping) and caps.get("extendedAgentCard") is True
        v03_ext = card.get("supportsAuthenticatedExtendedCard") is True
        if v1_ext or v03_ext:
            ext_field = (
                "capabilities.extendedAgentCard"
                if v1_ext
                else "supportsAuthenticatedExtendedCard"
            )
            findings.append(
                A2AFinding(
                    vector="A2A-04",
                    code="A2A_EXTENDED_CARD_WITHOUT_AUTH",
                    severity="HIGH",
                    field=ext_field,
                    detail=(
                        f"AgentCard sets {ext_field}=true without defining any securitySchemes."
                    ),
                )
            )
        return findings

    # Inspect legacy authentication.schemes if present
    if isinstance(legacy_auth, Mapping) and isinstance(legacy_auth.get("schemes"), list):
        for idx, raw_scheme in enumerate(legacy_auth["schemes"]):
            s_lower = str(raw_scheme).strip().lower()
            if s_lower in {"none", "anonymous", "public", ""}:
                findings.append(
                    A2AFinding(
                        vector="A2A-04",
                        code="A2A_ANONYMOUS_SECURITY_SCHEME",
                        severity="HIGH",
                        field=f"authentication.schemes[{idx}]",
                        detail=(
                            f"Legacy authentication scheme {raw_scheme!r} allows anonymous access."
                        ),
                    )
                )
            elif s_lower == "basic":
                findings.append(
                    A2AFinding(
                        vector="A2A-04",
                        code="A2A_WEAK_BASIC_AUTH",
                        severity="MEDIUM",
                        field=f"authentication.schemes[{idx}]",
                        detail="Legacy authentication scheme 'basic' uses static credentials.",
                    )
                )

    # G-01: Inspect individual securitySchemes entries (BOTH A2A v1.0 Proto3 oneof & v0.3 OpenAPI)
    if isinstance(schemes, Mapping):
        for name, spec in schemes.items():
            if not isinstance(spec, Mapping):
                continue
            base_field = f"securitySchemes.{name}"

            # --- A2A v1.0 Proto3 oneof variants (`a2a.proto:504-646`) ---
            v1_apikey = spec.get("apiKeySecurityScheme")
            v1_http = spec.get("httpAuthSecurityScheme")
            v1_oauth2 = spec.get("oauth2SecurityScheme")
            v1_oidc = spec.get("openIdConnectSecurityScheme")
            v1_mtls = spec.get("mtlsSecurityScheme")
            is_v1_scheme = any(
                isinstance(x, Mapping)
                for x in (v1_apikey, v1_http, v1_oauth2, v1_oidc, v1_mtls)
            )

            if isinstance(v1_apikey, Mapping):
                loc_v1 = str(v1_apikey.get("location", "")).strip().lower()
                key_name = str(v1_apikey.get("name", "")).strip()
                if loc_v1 == "query":
                    findings.append(
                        A2AFinding(
                            vector="A2A-04",
                            code="A2A_API_KEY_IN_QUERY",
                            severity="HIGH",
                            field=f"{base_field}.apiKeySecurityScheme.location",
                            detail=(
                                f"A2A v1.0 API key scheme '{name}' transmits secrets in URL "
                                "query parameters (leaks into logs, proxies, and Referer headers)."
                            ),
                        )
                    )
                elif loc_v1 not in {"header", "cookie"}:
                    findings.append(
                        A2AFinding(
                            vector="A2A-04",
                            code="A2A_INVALID_SECURITY_SCHEME",
                            severity="MEDIUM",
                            field=f"{base_field}.apiKeySecurityScheme.location",
                            detail=(
                                f"apiKeySecurityScheme '{name}' has invalid location {loc_v1!r} "
                                "(expected 'header', 'cookie', or 'query')."
                            ),
                        )
                    )
                if not key_name:
                    findings.append(
                        A2AFinding(
                            vector="A2A-04",
                            code="A2A_INVALID_SECURITY_SCHEME",
                            severity="MEDIUM",
                            field=f"{base_field}.apiKeySecurityScheme.name",
                            detail=f"apiKeySecurityScheme '{name}' missing required 'name'.",
                        )
                    )

            if isinstance(v1_http, Mapping):
                http_scheme = str(v1_http.get("scheme", "")).strip().lower()
                if http_scheme in {"none", "anonymous", "public", ""}:
                    findings.append(
                        A2AFinding(
                            vector="A2A-04",
                            code="A2A_ANONYMOUS_SECURITY_SCHEME",
                            severity="HIGH",
                            field=f"{base_field}.httpAuthSecurityScheme.scheme",
                            detail=(
                                f"A2A v1.0 HTTP auth scheme '{name}' uses anonymous/empty "
                                f"scheme {http_scheme!r}."
                            ),
                        )
                    )
                elif http_scheme == "basic":
                    findings.append(
                        A2AFinding(
                            vector="A2A-04",
                            code="A2A_WEAK_BASIC_AUTH",
                            severity="MEDIUM",
                            field=f"{base_field}.httpAuthSecurityScheme.scheme",
                            detail=(
                                f"A2A v1.0 HTTP auth scheme '{name}' uses HTTP Basic credentials "
                                "instead of short-lived Bearer/OAuth2/mTLS tokens."
                            ),
                        )
                    )

            if isinstance(v1_oauth2, Mapping):
                v1_flows = v1_oauth2.get("flows")
                if isinstance(v1_flows, Mapping):
                    findings.extend(
                        _audit_oauth_flows(
                            str(name), v1_flows, f"{base_field}.oauth2SecurityScheme"
                        )
                    )

            if isinstance(v1_oidc, Mapping):
                if not str(v1_oidc.get("openIdConnectUrl", "")).strip():
                    findings.append(
                        A2AFinding(
                            vector="A2A-04",
                            code="A2A_INVALID_SECURITY_SCHEME",
                            severity="MEDIUM",
                            field=f"{base_field}.openIdConnectSecurityScheme.openIdConnectUrl",
                            detail=(
                                f"openIdConnectSecurityScheme '{name}' missing required "
                                "'openIdConnectUrl'."
                            ),
                        )
                    )

            # --- Legacy v0.3 OpenAPI flat keys (backward compatibility) ---
            if not is_v1_scheme:
                stype = str(spec.get("type", "")).strip().lower()
                scheme_name = str(spec.get("scheme", "")).strip().lower()
                loc = str(spec.get("in") or spec.get("location") or "").strip().lower()

                if stype in {"none", "anonymous", "public"} or scheme_name in {
                    "none",
                    "anonymous",
                }:
                    findings.append(
                        A2AFinding(
                            vector="A2A-04",
                            code="A2A_ANONYMOUS_SECURITY_SCHEME",
                            severity="HIGH",
                            field=base_field,
                            detail=(
                                f"Security scheme '{name}' allows unauthenticated/anonymous access."
                            ),
                        )
                    )
                if stype == "http" and scheme_name == "basic":
                    findings.append(
                        A2AFinding(
                            vector="A2A-04",
                            code="A2A_WEAK_BASIC_AUTH",
                            severity="MEDIUM",
                            field=base_field,
                            detail=(
                                f"Security scheme '{name}' uses HTTP Basic credentials instead of "
                                "short-lived bearer/OAuth2/mTLS tokens."
                            ),
                        )
                    )
                if stype == "apikey" and loc == "query":
                    findings.append(
                        A2AFinding(
                            vector="A2A-04",
                            code="A2A_API_KEY_IN_QUERY",
                            severity="HIGH",
                            field=base_field,
                            detail=(
                                f"API key scheme '{name}' transmits secrets in URL query "
                                "parameters (leaks into logs, proxies, and Referer headers)."
                            ),
                        )
                    )
                flows = spec.get("flows")
                if isinstance(flows, Mapping):
                    findings.extend(_audit_oauth_flows(str(name), flows, base_field))

    # G-02: Card-level v1.0 securityRequirements AND legacy v0.3 security
    schemes_map = schemes if isinstance(schemes, Mapping) else None
    if isinstance(security_reqs_v1, list):
        findings.extend(
            _audit_security_requirement_list(
                security_reqs_v1,
                schemes=schemes_map,
                field_prefix="securityRequirements",
                is_v1_format=True,
            )
        )
    if isinstance(security_reqs_v03, list):
        findings.extend(
            _audit_security_requirement_list(
                security_reqs_v03,
                schemes=schemes_map,
                field_prefix="security",
                is_v1_format=False,
            )
        )

    # G-02: Skill-level v1.0 securityRequirements AND legacy v0.3 security
    for s_idx, skill in enumerate(skills):
        if not isinstance(skill, Mapping):
            continue
        sk_v1 = skill.get("securityRequirements")
        if isinstance(sk_v1, list):
            findings.extend(
                _audit_security_requirement_list(
                    sk_v1,
                    schemes=schemes_map,
                    field_prefix=f"skills[{s_idx}].securityRequirements",
                    is_v1_format=True,
                )
            )
        sk_v03 = skill.get("security")
        if isinstance(sk_v03, list):
            findings.extend(
                _audit_security_requirement_list(
                    sk_v03,
                    schemes=schemes_map,
                    field_prefix=f"skills[{s_idx}].security",
                    is_v1_format=False,
                )
            )

    return findings


def _audit_v1_structure(card: Mapping[str, Any], *, strict_v1: bool = False) -> list[A2AFinding]:
    """Audit A2A v1.0 structural schema requirements (G-11 / CARD-STRUCT-001 / CARD-DISC)."""
    findings: list[A2AFinding] = []

    # Validate supportedInterfaces entries whenever present
    ifaces = card.get("supportedInterfaces")
    if ifaces is not None:
        if not isinstance(ifaces, list) or len(ifaces) == 0:
            findings.append(
                A2AFinding(
                    vector="A2A-01",
                    code="A2A_EMPTY_SUPPORTED_INTERFACES",
                    severity="HIGH",
                    field="supportedInterfaces",
                    detail="A2A v1.0 'supportedInterfaces' must be a non-empty array.",
                )
            )
        else:
            for idx, iface in enumerate(ifaces):
                if not isinstance(iface, Mapping):
                    findings.append(
                        A2AFinding(
                            vector="A2A-01",
                            code="A2A_INVALID_INTERFACE_ENTRY",
                            severity="HIGH",
                            field=f"supportedInterfaces[{idx}]",
                            detail="supportedInterfaces entry must be an AgentInterface object.",
                        )
                    )
                    continue
                binding = str(iface.get("protocolBinding", "")).strip()
                if not binding:
                    findings.append(
                        A2AFinding(
                            vector="A2A-01",
                            code="A2A_INVALID_PROTOCOL_BINDING",
                            severity="HIGH",
                            field=f"supportedInterfaces[{idx}].protocolBinding",
                            detail=(
                                "AgentInterface missing required 'protocolBinding' "
                                "(expected 'JSONRPC', 'GRPC', 'HTTP+JSON', or RFC 3986 URI)."
                            ),
                        )
                    )
                elif binding not in VALID_CORE_PROTOCOL_BINDINGS:
                    parsed_b = urlparse(binding)
                    if not (parsed_b.scheme and (parsed_b.netloc or parsed_b.path)):
                        findings.append(
                            A2AFinding(
                                vector="A2A-01",
                                code="A2A_INVALID_PROTOCOL_BINDING",
                                severity="HIGH",
                                field=f"supportedInterfaces[{idx}].protocolBinding",
                                detail=(
                                    f"Invalid protocolBinding {binding!r}; must be one of "
                                    f"{sorted(VALID_CORE_PROTOCOL_BINDINGS)} or a versioned URI."
                                ),
                            )
                        )
                pver = str(iface.get("protocolVersion", "")).strip()
                if not pver or not _PROTOCOL_VERSION_RE.match(pver):
                    findings.append(
                        A2AFinding(
                            vector="A2A-01",
                            code="A2A_INVALID_PROTOCOL_VERSION",
                            severity="MEDIUM",
                            field=f"supportedInterfaces[{idx}].protocolVersion",
                            detail=(
                                f"AgentInterface protocolVersion {pver!r} missing or malformed "
                                "(expected Major.Minor e.g. '1.0')."
                            ),
                        )
                    )

    if not strict_v1:
        return findings

    # Strict A2A v1.0 ACTS compliance checks (CARD-STRUCT-001, CARD-DISC-002, CARD-DISC-006)
    if not isinstance(ifaces, list) or len(ifaces) == 0:
        if not any(f.code == "A2A_EMPTY_SUPPORTED_INTERFACES" for f in findings):
            findings.append(
                A2AFinding(
                    vector="A2A-01",
                    code="A2A_MISSING_SUPPORTED_INTERFACES",
                    severity="HIGH",
                    field="supportedInterfaces",
                    detail="A2A v1.0 requires non-empty 'supportedInterfaces' (CARD-DISC-002).",
                )
            )

    for req_str in ("description", "version"):
        if not isinstance(card.get(req_str), str) or not str(card.get(req_str)).strip():
            findings.append(
                A2AFinding(
                    vector="A2A-01",
                    code="A2A_V1_MISSING_REQUIRED_FIELD",
                    severity="MEDIUM",
                    field=req_str,
                    detail=f"A2A v1.0 AgentCard missing required string field '{req_str}'.",
                )
            )
    if not isinstance(card.get("capabilities"), Mapping):
        findings.append(
            A2AFinding(
                vector="A2A-01",
                code="A2A_V1_MISSING_REQUIRED_FIELD",
                severity="MEDIUM",
                field="capabilities",
                detail="A2A v1.0 AgentCard missing required 'capabilities' object.",
            )
        )
    for list_req in ("defaultInputModes", "defaultOutputModes", "skills"):
        val = card.get(list_req)
        if not isinstance(val, list) or len(val) == 0:
            findings.append(
                A2AFinding(
                    vector="A2A-01",
                    code="A2A_V1_MISSING_REQUIRED_FIELD",
                    severity="MEDIUM",
                    field=list_req,
                    detail=f"A2A v1.0 AgentCard requires non-empty '{list_req}' array.",
                )
            )

    skills = card.get("skills")
    if isinstance(skills, list):
        for idx, sk in enumerate(skills):
            if not isinstance(sk, Mapping):
                continue
            for sf in ("id", "name", "description"):
                if not isinstance(sk.get(sf), str) or not str(sk.get(sf)).strip():
                    findings.append(
                        A2AFinding(
                            vector="A2A-01",
                            code="A2A_V1_MISSING_SKILL_FIELD",
                            severity="MEDIUM",
                            field=f"skills[{idx}].{sf}",
                            detail=f"A2A v1.0 AgentSkill missing required field '{sf}'.",
                        )
                    )
            tags = sk.get("tags")
            if not isinstance(tags, list) or len(tags) == 0:
                findings.append(
                    A2AFinding(
                        vector="A2A-01",
                        code="A2A_V1_MISSING_SKILL_FIELD",
                        severity="MEDIUM",
                        field=f"skills[{idx}].tags",
                        detail="A2A v1.0 AgentSkill requires non-empty 'tags' array.",
                    )
                )

    # Flag deprecated v0.3 fields removed in v1.0 (`CARD-DISC-006`)
    for legacy_key in (
        "url",
        "protocolVersion",
        "preferredTransport",
        "additionalInterfaces",
        "supportsAuthenticatedExtendedCard",
    ):
        if legacy_key in card:
            findings.append(
                A2AFinding(
                    vector="A2A-01",
                    code="A2A_LEGACY_V03_FIELD",
                    severity="MEDIUM",
                    field=legacy_key,
                    detail=(
                        f"Deprecated A2A v0.3 top-level field '{legacy_key}' was removed in "
                        "A2A v1.0 (use supportedInterfaces / capabilities.extendedAgentCard)."
                    ),
                )
            )
    caps = card.get("capabilities")
    if isinstance(caps, Mapping) and "stateTransitionHistory" in caps:
        findings.append(
            A2AFinding(
                vector="A2A-01",
                code="A2A_LEGACY_V03_FIELD",
                severity="MEDIUM",
                field="capabilities.stateTransitionHistory",
                detail=(
                    "Deprecated A2A v0.3 field 'capabilities.stateTransitionHistory' was "
                    "removed in A2A v1.0."
                ),
            )
        )

    return findings


def _audit_issuer_domain_consistency(card: Mapping[str, Any]) -> list[A2AFinding]:
    """Check AgentCard endpoint host (HTTPS or gRPC authority) vs provider.url (`A2A-01`)."""
    findings: list[A2AFinding] = []
    primary_url, primary_binding = _extract_primary_agent_endpoint(card)
    provider = card.get("provider")
    if not primary_url or not isinstance(provider, Mapping):
        return findings

    prov_url = provider.get("url")
    if not isinstance(prov_url, str) or not prov_url.strip():
        return findings

    agent_host = _extract_endpoint_host(primary_url, primary_binding)
    prov_host = (urlparse(prov_url).hostname or "").strip().lower()
    if not agent_host or not prov_host:
        return findings

    agent_dom = _registrable_domain(agent_host)
    prov_dom = _registrable_domain(prov_host)
    if agent_dom and prov_dom and agent_dom != prov_dom:
        findings.append(
            A2AFinding(
                vector="A2A-01",
                code="A2A_ISSUER_DOMAIN_MISMATCH",
                severity="HIGH",
                field="provider.url",
                detail=(
                    f"Agent endpoint domain ({agent_dom!r} from {primary_url!r}) does not "
                    f"match provider.url domain ({prov_dom!r} from {prov_url!r}); potential "
                    "issuer spoofing or cross-origin card impersonation."
                ),
            )
        )

    for list_key in ("supportedInterfaces", "additionalInterfaces"):
        ifaces = card.get(list_key)
        if not isinstance(ifaces, list):
            continue
        for idx, item in enumerate(ifaces):
            if not isinstance(item, Mapping):
                continue
            iface_url = item.get("url")
            if not isinstance(iface_url, str) or not iface_url.strip():
                continue
            iface_binding = str(
                item.get("protocolBinding") or item.get("transport") or ""
            ).strip()
            iface_host = _extract_endpoint_host(iface_url, iface_binding)
            iface_dom = _registrable_domain(iface_host)
            if iface_dom and prov_dom and iface_dom != prov_dom:
                findings.append(
                    A2AFinding(
                        vector="A2A-01",
                        code="A2A_ISSUER_DOMAIN_MISMATCH",
                        severity="HIGH",
                        field=f"{list_key}[{idx}].url",
                        detail=(
                            f"Interface endpoint domain ({iface_dom!r} from {iface_url!r}) does "
                            f"not match provider.url domain ({prov_dom!r})."
                        ),
                    )
                )
    return findings


# ─── 6. Cross-Client Task/Context ID Isolation Audit (`A2A-05`) ───────────────


def _shannon_entropy_bits(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent * n


def audit_a2a_task_context(
    task_context: Mapping[str, Any],
    *,
    seen_bindings: Mapping[str, tuple[str, str]] | None = None,
    expected_interface_tenant: str | None = None,
) -> list[A2AFinding]:
    """Audit A2A ``taskId`` / ``contextId`` unpredictability & tenant/client isolation (`A2A-05`).

    ``task_context`` may contain:
      - ``taskId`` / ``task_id``
      - ``contextId`` / ``context_id``
      - ``tenant`` (normative A2A v1.0) / ``tenantId`` / ``tenant_id``
      - ``clientId`` / ``client_id``
      - ``bindingToken`` / ``binding_token`` (optional cryptographic binding)
    """
    findings: list[A2AFinding] = []
    task_id = str(task_context.get("taskId") or task_context.get("task_id") or "").strip()
    context_id = str(task_context.get("contextId") or task_context.get("context_id") or "").strip()
    tenant_id = str(
        task_context.get("tenant")
        or task_context.get("tenantId")
        or task_context.get("tenant_id")
        or ""
    ).strip()
    client_id = str(task_context.get("clientId") or task_context.get("client_id") or "").strip()

    for label, identifier in (("taskId", task_id), ("contextId", context_id)):
        if not identifier:
            findings.append(
                A2AFinding(
                    vector="A2A-05",
                    code=f"A2A_MISSING_{label.upper()}",
                    severity="HIGH",
                    field=label,
                    detail=f"Missing required A2A identifier '{label}'.",
                )
            )
            continue

        if len(identifier) < 16:
            findings.append(
                A2AFinding(
                    vector="A2A-05",
                    code="A2A_PREDICTABLE_IDENTIFIER_SHORT",
                    severity="HIGH",
                    field=label,
                    detail=(
                        f"A2A '{label}' ({identifier!r}) is too short "
                        f"({len(identifier)} chars < 16); "
                        "vulnerable to cross-client enumeration/hijacking."
                    ),
                )
            )
        elif _SEQUENTIAL_ID_RE.match(identifier):
            findings.append(
                A2AFinding(
                    vector="A2A-05",
                    code="A2A_SEQUENTIAL_IDENTIFIER",
                    severity="HIGH",
                    field=label,
                    detail=(
                        f"A2A '{label}' ({identifier!r}) appears sequential or predictable; "
                        "use >=128-bit CSPRNG UUIDv4/base64url identifiers."
                    ),
                )
            )
        else:
            # Entropy check (UUIDv4 ~122 random bits -> Shannon entropy over 32 hex chars > 90)
            effective = (
                identifier.replace("-", "") if _UUID_LIKE_RE.match(identifier) else identifier
            )
            if _shannon_entropy_bits(effective) < 40.0 or len(set(effective)) < 6:
                findings.append(
                    A2AFinding(
                        vector="A2A-05",
                        code="A2A_LOW_ENTROPY_IDENTIFIER",
                        severity="HIGH",
                        field=label,
                        detail=(
                            f"A2A '{label}' ({identifier!r}) has insufficient character entropy "
                            "for unguessable task/context isolation."
                        ),
                    )
                )

    if not tenant_id and not client_id:
        findings.append(
            A2AFinding(
                vector="A2A-05",
                code="A2A_MISSING_CLIENT_TENANT_BINDING",
                severity="HIGH",
                field="tenant",
                detail=(
                    "Task/context lacks explicit 'tenant' (or 'tenantId'/'clientId') ownership "
                    "binding (cross-client state leakage risk under A2ABreak A2A-05)."
                ),
            )
        )

    # G-12 / CARD-CLIENT-001: request tenant MUST match selected AgentInterface.tenant
    if expected_interface_tenant and tenant_id != expected_interface_tenant.strip():
        findings.append(
            A2AFinding(
                vector="A2A-05",
                code="A2A_TENANT_INTERFACE_MISMATCH",
                severity="CRITICAL",
                field="tenant",
                detail=(
                    f"Request tenant {tenant_id!r} does not match AgentInterface.tenant "
                    f"{expected_interface_tenant!r} (violates A2A v1.0 CARD-CLIENT-001)."
                ),
            )
        )

    if seen_bindings:
        for label, identifier in (("taskId", task_id), ("contextId", context_id)):
            if identifier and identifier in seen_bindings:
                owner_tenant, owner_client = seen_bindings[identifier]
                if (owner_tenant and tenant_id != owner_tenant) or (
                    owner_client and client_id != owner_client
                ):
                    findings.append(
                        A2AFinding(
                            vector="A2A-05",
                            code="A2A_CROSS_CLIENT_CONTEXT_COLLISION",
                            severity="CRITICAL",
                            field=label,
                            detail=(
                                f"Identifier '{identifier}' already bound to "
                                f"tenant={owner_tenant!r}/client={owner_client!r}, rejected for "
                                f"tenant={tenant_id!r}/client={client_id!r}."
                            ),
                        )
                    )

    return findings


# ─── 7. Full AgentCard Audit Entry Point & Strict Raw-JSON Guard ──────────────


def _normalize_dual_case_key(key: str) -> str:
    return key.replace("_", "").lower()


def parse_strict_agent_card_json(
    raw_json: str | bytes,
) -> tuple[dict[str, Any], list[A2AFinding]]:
    """Parse raw AgentCard JSON while catching duplicate keys & snake/camel smuggling (`G-13`).

    Directly defends against RFC 8785 parser differentials and `a2a-tck#261` (`S4-REJECT-005`)
    where an attacker injects duplicate keys or pairs like ``default_input_modes`` alongside
    ``defaultInputModes`` that ProtoJSON/SDK deserializers silently drop or overwrite.
    """
    text = raw_json.decode("utf-8") if isinstance(raw_json, bytes) else str(raw_json)
    findings: list[A2AFinding] = []

    def _strict_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        seen_norm: dict[str, str] = {}
        for k, v in pairs:
            if k in obj:
                findings.append(
                    A2AFinding(
                        vector="A2A-01",
                        code="A2A_JSON_DUPLICATE_KEY",
                        severity="CRITICAL",
                        field=k,
                        detail=(
                            f"Duplicate JSON object key {k!r} detected in raw AgentCard JSON "
                            "(parser differential / signature smuggling risk)."
                        ),
                    )
                )
            else:
                norm = _normalize_dual_case_key(k)
                prev = seen_norm.get(norm)
                if prev is not None and prev != k and ("_" in k or "_" in prev):
                    findings.append(
                        A2AFinding(
                            vector="A2A-01",
                            code="A2A_JSON_DUAL_CASE_SMUGGLING",
                            severity="CRITICAL",
                            field=k,
                            detail=(
                                f"Dual snake_case/camelCase keys ({prev!r} vs {k!r}) in the "
                                "same JSON object (ProtoJSON smuggling / S4-REJECT-005)."
                            ),
                        )
                    )
                seen_norm[norm] = k
            obj[k] = v
        return obj

    parsed = json.loads(text, object_pairs_hook=_strict_pairs_hook)
    if not isinstance(parsed, dict):
        raise ValueError("AgentCard JSON must be a top-level object")
    return parsed, findings


def _decision_from_findings(findings: Sequence[A2AFinding]) -> PolicyDecision:
    if not findings:
        return "allowed"
    if any(f.severity in {"CRITICAL", "HIGH"} for f in findings):
        return "denied"
    return "human_review"


def _extract_primary_interface_tenant(card: Mapping[str, Any]) -> str | None:
    ifaces = card.get("supportedInterfaces")
    if isinstance(ifaces, list):
        for item in ifaces:
            if isinstance(item, Mapping):
                t = str(item.get("tenant", "")).strip()
                if t:
                    return t
    return None


def audit_agent_card(
    card: Mapping[str, Any],
    *,
    hmac_secret: bytes | str | None = None,
    public_key_pem: bytes | str | None = None,
    public_keys_by_kid: Mapping[str, bytes | str] | None = None,
    jwks: Mapping[str, Any] | None = None,
    revoked_kids: frozenset[str] | set[str] | None = None,
    trusted_jku_origins: Sequence[str] = (),
    allow_unsigned: bool = False,
    require_crypto_verification: bool = True,
    allow_symmetric_jws: bool | None = None,
    strict_v1: bool = False,
    check_jcs_divergence: bool = True,
    now_epoch: int | None = None,
    webhook_urls: Sequence[str] = (),
    artifacts: Sequence[Mapping[str, Any]] | None = None,
    task_context: Mapping[str, Any] | None = None,
    extra_findings: Sequence[A2AFinding] = (),
) -> A2ACardAuditReport:
    """Run the full A2A v1.0 + A2ABreak (`A2A-01..A2A-05`) audit on an AgentCard."""
    if not isinstance(card, Mapping):
        raise TypeError("AgentCard must be a JSON object")

    agent_name = str(card.get("name", "")).strip()
    agent_url = _extract_primary_agent_url(card)
    digest = compute_agent_card_digest(card, include_signatures=True)

    findings: list[A2AFinding] = list(extra_findings)

    if not agent_name:
        findings.append(
            A2AFinding(
                vector="A2A-01",
                code="A2A_MISSING_AGENT_NAME",
                severity="HIGH",
                field="name",
                detail="AgentCard missing required non-empty 'name'.",
            )
        )
    if not agent_url:
        findings.append(
            A2AFinding(
                vector="A2A-02",
                code="A2A_MISSING_AGENT_URL",
                severity="HIGH",
                field="url",
                detail="AgentCard missing endpoint 'url' or 'supportedInterfaces[*].url'.",
            )
        )

    # G-11: A2A v1.0 structural schema checks + cross-SDK JCS divergence (`#2122`)
    findings.extend(_audit_v1_structure(card, strict_v1=strict_v1))
    jcs_findings = check_cross_sdk_jcs_divergence(card) if check_jcs_divergence else []
    findings.extend(jcs_findings)

    # A2A-01: RFC 7515 JWS signature verification & issuer domain parity
    sig_checks, sig_findings = verify_agent_card_signatures(
        card,
        hmac_secret=hmac_secret,
        public_key_pem=public_key_pem,
        public_keys_by_kid=public_keys_by_kid,
        jwks=jwks,
        revoked_kids=revoked_kids,
        trusted_jku_origins=trusted_jku_origins,
        allow_unsigned=allow_unsigned,
        require_crypto_verification=require_crypto_verification,
        allow_symmetric_jws=allow_symmetric_jws,
        now_epoch=now_epoch,
    )
    findings.extend(sig_findings)
    findings.extend(_audit_issuer_domain_consistency(card))

    # A2A-02: HTTPS / gRPC authority & SSRF checks across all card URLs + OAuth2/OIDC + webhooks
    for field_name, url_val, binding in _collect_card_endpoints(card):
        findings.extend(
            check_url_ssrf_and_tls(url_val, field_name=field_name, protocol_binding=binding)
        )
    for idx, wh in enumerate(webhook_urls):
        findings.extend(check_url_ssrf_and_tls(wh, field_name=f"pushNotification[{idx}]"))

    # A2A-03: 5-layer prompt injection + v1.0 Part security scan across card & artifacts
    findings.extend(_scan_a2a_text_poisoning(card, artifacts=artifacts))
    allowed_out_modes = (
        card.get("defaultOutputModes")
        if isinstance(card.get("defaultOutputModes"), list)
        else None
    )
    for art_list_prefix, art_list in (
        ("artifacts", card.get("artifacts") if isinstance(card.get("artifacts"), list) else ()),
        ("artifact", artifacts or ()),
    ):
        for a_idx, art in enumerate(art_list):
            if isinstance(art, Mapping) and isinstance(art.get("parts"), list):
                findings.extend(
                    audit_a2a_parts(
                        art["parts"],
                        field_prefix=f"{art_list_prefix}[{a_idx}].parts",
                        allowed_media_types=allowed_out_modes if strict_v1 else None,
                    )
                )

    # A2A-04: Authentication / securitySchemes / securityRequirements hardening
    findings.extend(_audit_a2a_authentication(card))

    # A2A-05: Optional task/context isolation & tenant-interface parity check
    if task_context is not None:
        findings.extend(
            audit_a2a_task_context(
                task_context,
                expected_interface_tenant=_extract_primary_interface_tenant(card),
            )
        )

    decision = _decision_from_findings(findings)
    passed = len(findings) == 0
    if passed:
        reason = (
            f"AgentCard '{agent_name}' passed A2A v1.0 & A2ABreak audit "
            f"(jcs_sha256={digest[:12]}..)"
        )
    else:
        vectors = sorted({f.vector for f in findings})
        reason = (
            f"AgentCard '{agent_name or '<unnamed>'}' failed A2A audit with "
            f"{len(findings)} finding(s) across {', '.join(vectors)}"
        )

    return A2ACardAuditReport(
        passed=passed,
        decision=decision,
        agent_name=agent_name,
        agent_url=agent_url,
        canonical_digest=digest,
        signature_checks=sig_checks,
        findings=tuple(findings),
        reason=reason,
        jcs_divergent=any(f.code == "A2A_CROSS_SDK_JCS_DIVERGENCE" for f in findings),
    )


def audit_agent_card_json(
    raw_json: str | bytes,
    *,
    hmac_secret: bytes | str | None = None,
    public_key_pem: bytes | str | None = None,
    public_keys_by_kid: Mapping[str, bytes | str] | None = None,
    jwks: Mapping[str, Any] | None = None,
    revoked_kids: frozenset[str] | set[str] | None = None,
    trusted_jku_origins: Sequence[str] = (),
    allow_unsigned: bool = False,
    require_crypto_verification: bool = True,
    allow_symmetric_jws: bool | None = None,
    strict_v1: bool = False,
    check_jcs_divergence: bool = True,
    now_epoch: int | None = None,
    webhook_urls: Sequence[str] = (),
    artifacts: Sequence[Mapping[str, Any]] | None = None,
    task_context: Mapping[str, Any] | None = None,
) -> A2ACardAuditReport:
    """Parse raw AgentCard JSON strictly (rejecting duplicate/dual-case keys) and run full audit."""
    card, parse_findings = parse_strict_agent_card_json(raw_json)
    return audit_agent_card(
        card,
        hmac_secret=hmac_secret,
        public_key_pem=public_key_pem,
        public_keys_by_kid=public_keys_by_kid,
        jwks=jwks,
        revoked_kids=revoked_kids,
        trusted_jku_origins=trusted_jku_origins,
        allow_unsigned=allow_unsigned,
        require_crypto_verification=require_crypto_verification,
        allow_symmetric_jws=allow_symmetric_jws,
        strict_v1=strict_v1,
        check_jcs_divergence=check_jcs_divergence,
        now_epoch=now_epoch,
        webhook_urls=webhook_urls,
        artifacts=artifacts,
        task_context=task_context,
        extra_findings=parse_findings,
    )


# ─── 7B. SSRF-Safe Live Well-Known HTTPS Fetcher (`/.well-known/agent-card.json`) ─


class SSRFBlockedError(ValueError):
    """Raised when a live HTTPS fetch is blocked by SSRF IP pinning or cross-origin redirect."""


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting TCP directly to a pre-verified public IP (anti-DNS-rebinding)."""

    def __init__(
        self,
        sni_host: str,
        *,
        pinned_ip: str,
        port: int = 443,
        timeout: float = 10.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(
            sni_host,
            port=port,
            timeout=timeout,
            context=ssl_context or ssl.create_default_context(),
        )
        self._sni_host = sni_host
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            assert self._context is not None
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._sni_host)
        except Exception:
            raw_sock.close()
            raise


def _effective_origin(url: str) -> tuple[str, str, int]:
    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    port = parsed.port or (443 if scheme == "https" else 80)
    return scheme, host, port


def normalize_well_known_agent_card_url(url_or_origin: str) -> str:
    """Normalize an HTTPS origin (e.g. ``https://khoaphan.dev``) to ``/.well-known/...``."""
    raw = url_or_origin.strip()
    parsed = urlparse(raw)
    if (parsed.scheme or "").lower() != "https" or not parsed.hostname:
        # Delegate scheme/host validation to check_url_ssrf_and_tls in fetch caller
        return raw
    path = parsed.path or ""
    if path in {"", "/"} and not parsed.query:
        base = raw.rstrip("/")
        return f"{base}/.well-known/agent-card.json"
    return raw


def derive_well_known_jwks_url(url_or_origin: str) -> str:
    """Derive ``https://<authority>/.well-known/jwks.json`` from an HTTPS origin or card URL."""
    parsed = urlparse(url_or_origin.strip())
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip()
    if scheme != "https" or not host:
        raise SSRFBlockedError(
            f"Cannot derive HTTPS /.well-known/jwks.json from non-HTTPS URL: {url_or_origin!r}"
        )
    host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
    port_suffix = f":{parsed.port}" if parsed.port and parsed.port != 443 else ""
    return f"https://{host_fmt}{port_suffix}/.well-known/jwks.json"


def resolve_and_verify_public_ips(host: str, port: int = 443) -> list[str]:
    """Resolve ``host`` via DNS and verify EVERY returned IP is globally routable (non-SSRF)."""
    clean_host = host.strip().lower().rstrip(".")
    if not clean_host:
        raise SSRFBlockedError("Cannot resolve empty hostname")

    if clean_host in _SSRF_BLOCKED_HOSTS or any(
        clean_host.endswith(sfx) for sfx in _SSRF_BLOCKED_SUFFIXES
    ):
        raise SSRFBlockedError(f"SSRF blocked internal/metadata hostname: {host!r}")

    obf = _try_parse_obfuscated_ipv4(clean_host.split("%", 1)[0])
    if obf is not None and _is_ssrf_ip(obf):
        raise SSRFBlockedError(f"SSRF blocked obfuscated non-public IPv4 {obf} in {host!r}")

    try:
        addr_infos = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise OSError(f"DNS resolution failed for {host!r}: {exc}") from exc

    if not addr_infos:
        raise OSError(f"DNS resolution returned no addresses for {host!r}")

    verified_ips: list[str] = []
    for _family, _socktype, _proto, _canonname, sockaddr in addr_infos:
        ip_raw = str(sockaddr[0]).split("%", 1)[0]
        ip_obj = ipaddress.ip_address(ip_raw)
        if _is_ssrf_ip(ip_obj):
            raise SSRFBlockedError(
                f"SSRF blocked: {host!r} resolved to non-public IP {ip_obj} "
                "(loopback/RFC1918/link-local/cloud-metadata/ULA/CGNAT disallowed)"
            )
        if ip_raw not in verified_ips:
            verified_ips.append(ip_raw)

    return verified_ips


def fetch_ssrf_safe_https_text(
    url: str,
    *,
    timeout: float = 10.0,
    max_bytes: int = 2 * 1024 * 1024,
    max_redirects: int = 3,
    accept: str = "application/a2a+json, application/a2a-agent-card+json, application/json",
) -> str:
    """Fetch an HTTPS JSON document with DNS-pinned SSRF protection & cross-origin 30x blocking.

    Defends directly against ``CVE-2026-90790`` / ``CVE-2026-111761`` (SSRF to loopback,
    RFC 1918, or cloud IMDS + DNS rebinding TOCTOU) and ``CVE-2026-111763`` / ``111765``
    (cross-origin HTTP ``30x`` redirect hijacking).
    """
    current_url = url.strip()
    url_findings = check_url_ssrf_and_tls(current_url, field_name="fetch_url")
    if url_findings:
        f0 = url_findings[0]
        raise SSRFBlockedError(f"{f0.code}: {f0.detail}")

    initial_origin = _effective_origin(current_url)

    for _hop in range(max_redirects + 1):
        parsed = urlparse(current_url)
        scheme, host, port = _effective_origin(current_url)
        if scheme != "https" or not host:
            raise SSRFBlockedError(f"Only HTTPS URLs are permitted for live fetch: {current_url!r}")

        verified_ips = resolve_and_verify_public_ips(host, port)
        req_target = parsed.path or "/"
        if parsed.query:
            req_target = f"{req_target}?{parsed.query}"

        conn = _PinnedHTTPSConnection(
            host,
            pinned_ip=verified_ips[0],
            port=port,
            timeout=timeout,
        )
        try:
            conn.request(
                "GET",
                req_target,
                headers={
                    "Accept": accept,
                    "User-Agent": (
                        "mcp-tool-guard/1.0.0 (+https://github.com/khoap1220-hue/mcp-tool-guard)"
                    ),
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            status = resp.status
            if status in {301, 302, 303, 307, 308}:
                location = resp.getheader("Location") or ""
                resp.read(1024)
                if not location.strip():
                    raise ValueError(
                        f"HTTP {status} redirect missing Location header from {current_url!r}"
                    )
                next_url = urljoin(current_url, location.strip())
                next_findings = check_url_ssrf_and_tls(next_url, field_name="redirect_url")
                if next_findings:
                    nf0 = next_findings[0]
                    raise SSRFBlockedError(
                        f"Redirect blocked ({nf0.code}) from {current_url!r} -> "
                        f"{next_url!r}: {nf0.detail}"
                    )
                next_origin = _effective_origin(next_url)
                if next_origin != initial_origin:
                    raise SSRFBlockedError(
                        f"Cross-origin HTTP {status} redirect refused: "
                        f"{current_url!r} -> {next_url!r}"
                    )
                current_url = next_url
                continue

            if status < 200 or status >= 300:
                resp.read(1024)
                raise OSError(f"HTTP {status} {resp.reason} when fetching {current_url!r}")

            body = resp.read(max_bytes + 1)
            if len(body) > max_bytes:
                raise ValueError(
                    f"Response from {current_url!r} exceeds max size ({max_bytes} bytes)"
                )
            return body.decode("utf-8")
        finally:
            conn.close()

    raise SSRFBlockedError(f"Exceeded maximum same-origin redirects ({max_redirects}) for {url!r}")


def audit_live_agent_card(
    url_or_origin: str,
    *,
    auto_jwks: bool = False,
    jwks: Mapping[str, Any] | None = None,
    jwks_url: str | None = None,
    hmac_secret: bytes | str | None = None,
    public_key_pem: bytes | str | None = None,
    public_keys_by_kid: Mapping[str, bytes | str] | None = None,
    revoked_kids: frozenset[str] | set[str] | None = None,
    trusted_jku_origins: Sequence[str] = (),
    allow_unsigned: bool = False,
    require_crypto_verification: bool = True,
    allow_symmetric_jws: bool | None = None,
    strict_v1: bool = False,
    check_jcs_divergence: bool = True,
    now_epoch: int | None = None,
    webhook_urls: Sequence[str] = (),
    timeout: float = 10.0,
) -> tuple[str, A2ACardAuditReport]:
    """Fetch a live ``/.well-known/agent-card.json`` (and optional ``jwks.json``) and audit it.

    Returns ``(resolved_card_url, audit_report)``.
    """
    resolved_card_url = normalize_well_known_agent_card_url(url_or_origin)
    raw_card_json = fetch_ssrf_safe_https_text(resolved_card_url, timeout=timeout)

    effective_jwks = jwks
    if effective_jwks is None and (jwks_url or auto_jwks):
        target_jwks_url = (
            jwks_url.strip() if jwks_url else derive_well_known_jwks_url(resolved_card_url)
        )
        raw_jwks_json = fetch_ssrf_safe_https_text(
            target_jwks_url,
            timeout=timeout,
            accept="application/jwk-set+json, application/json",
        )
        parsed_jwks = json.loads(raw_jwks_json)
        if not isinstance(parsed_jwks, Mapping):
            raise ValueError(f"JWKS response from {target_jwks_url!r} must be a JSON object")
        effective_jwks = parsed_jwks

    report = audit_agent_card_json(
        raw_card_json,
        hmac_secret=hmac_secret,
        public_key_pem=public_key_pem,
        public_keys_by_kid=public_keys_by_kid,
        jwks=effective_jwks,
        revoked_kids=revoked_kids,
        trusted_jku_origins=trusted_jku_origins,
        allow_unsigned=allow_unsigned,
        require_crypto_verification=require_crypto_verification,
        allow_symmetric_jws=allow_symmetric_jws,
        strict_v1=strict_v1,
        check_jcs_divergence=check_jcs_divergence,
        now_epoch=now_epoch,
        webhook_urls=webhook_urls,
    )
    return resolved_card_url, report


# ─── 8. Multi-Hop Delegation & AP2/x402 Mandate Guard (`A2A-06`) ──────────────


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_wildcards(values: Sequence[str], field_name: str) -> list[A2AFinding]:
    findings: list[A2AFinding] = []
    for raw in values:
        token = str(raw).strip()
        lower = token.lower()
        if lower in _WILDCARD_TOKENS or "*" in token:
            findings.append(
                A2AFinding(
                    vector="A2A-06",
                    code="A2A_WILDCARD_CAPABILITY_SCOPE",
                    severity="CRITICAL",
                    field=field_name,
                    detail=(
                        f"Ambient/wildcard capability token {token!r} forbidden in "
                        f"'{field_name}' (confused-deputy risk)."
                    ),
                )
            )
    return findings


def _validate_minor_units_field(
    raw_value: Any,
    *,
    field_name: str,
    allow_zero: bool = False,
) -> tuple[int | None, list[A2AFinding]]:
    """Enforce integer-only minor units (cents / atomic units); reject floats, bools, <= 0."""
    if isinstance(raw_value, float):
        return None, [
            A2AFinding(
                vector="A2A-06",
                code="A2A_FLOAT_MONEY_FORBIDDEN",
                severity="CRITICAL",
                field=field_name,
                detail=(
                    f"IEEE-754 float {raw_value!r} is forbidden for AP2/x402 monetary amounts; "
                    "use exact integer minor units (e.g. cents or 6-decimal USDC atomic units)."
                ),
            )
        ]
    if not _is_strict_int(raw_value):
        return None, [
            A2AFinding(
                vector="A2A-06",
                code="A2A_INVALID_MINOR_UNITS_TYPE",
                severity="CRITICAL",
                field=field_name,
                detail=(
                    f"Monetary field '{field_name}' must be a strict int, "
                    f"got {type(raw_value).__name__}."
                ),
            )
        ]
    if raw_value < 0 or (not allow_zero and raw_value == 0):
        return None, [
            A2AFinding(
                vector="A2A-06",
                code="A2A_NON_POSITIVE_SPEND_CAP",
                severity="CRITICAL",
                field=field_name,
                detail=(
                    f"Monetary field '{field_name}' must be strictly positive (> 0), "
                    f"got {raw_value}."
                ),
            )
        ]
    # Guard against absurd overflow (> 10^18 minor units)
    if raw_value > 10**18:
        return None, [
            A2AFinding(
                vector="A2A-06",
                code="A2A_SPEND_CAP_OVERFLOW",
                severity="HIGH",
                field=field_name,
                detail=f"Monetary field '{field_name}' exceeds sanity bound 10^18: {raw_value}.",
            )
        ]
    return raw_value, []


def audit_a2a_delegation(
    bundle: Mapping[str, Any],
    *,
    hmac_secret: bytes | str | None = None,
    now_epoch: int | None = None,
    seen_idempotency_keys: frozenset[str] | set[str] | None = None,
) -> A2ADelegationAuditReport:
    """Audit multi-hop ``A2A -> MCP`` delegation & ``AP2``/``x402`` Payment Mandate (`A2A-06`).

    Expected bundle structure:
    ```json
    {
      "hops": [
        {
          "issuer": "user:alice",
          "subject": "orchestrator-agent",
          "allowed_servers": ["billing-mcp"],
          "allowed_tools": ["charge_invoice"],
          "allowed_scopes": ["payments:write"],
          "allow_mutating": true,
          "expires_at": 1900000600,
          "max_depth": 2,
          "max_spend_minor_units": 500000,
          "currency": "USDC"
        }
      ],
      "target_server": "billing-mcp",
      "target_tool": "charge_invoice",
      "is_mutating": true,
      "payment_mandate": {
        "protocol": "x402",
        "mandate_id": "mnd_01J9XYZ...",
        "idempotency_key": "idem_01J9XYZ...",
        "amount_minor_units": 50000,
        "currency": "USDC",
        "slippage_bps": 0,
        "expires_at": 1900000300
      }
    }
    ```
    Also supports signed ``CapabilityGrant`` chains when ``hops`` carry ``hop_index``,
    ``prev_digest``, and ``signature`` and ``hmac_secret`` is supplied.
    """
    if not isinstance(bundle, Mapping):
        raise TypeError("Delegation bundle must be a JSON object")

    now = int(time.time()) if now_epoch is None else int(now_epoch)
    findings: list[A2AFinding] = []

    raw_hops = bundle.get("hops")
    if raw_hops is None:
        raw_hops = bundle.get("chain")
    if not isinstance(raw_hops, list) or len(raw_hops) == 0:
        findings.append(
            A2AFinding(
                vector="A2A-06",
                code="A2A_EMPTY_DELEGATION_CHAIN",
                severity="CRITICAL",
                field="hops",
                detail="Delegation bundle must contain a non-empty 'hops' (or 'chain') list.",
            )
        )
        return A2ADelegationAuditReport(
            passed=False,
            decision="denied",
            hop_count=0,
            findings=tuple(findings),
            reason="Empty A2A delegation chain",
        )

    # Optional cryptographic CapabilityGrant verification when hops are signed and secret provided
    if hmac_secret is not None and all(
        isinstance(h, Mapping) and "signature" in h and "prev_digest" in h and "hop_index" in h
        for h in raw_hops
    ):
        try:
            grants = [CapabilityGrant.from_dict(h) for h in raw_hops]
            target_srv = str(
                bundle.get(
                    "target_server",
                    grants[-1].allowed_servers[0] if grants[-1].allowed_servers else "",
                )
            )
            target_tl = str(
                bundle.get(
                    "target_tool", grants[-1].allowed_tools[0] if grants[-1].allowed_tools else ""
                )
            )
            att_res = verify_attenuation_chain(
                grants,
                secret=hmac_secret,
                target_server=target_srv,
                target_tool=target_tl,
                is_mutating=bool(bundle.get("is_mutating", False)),
                context_redacted=bool(bundle.get("context_redacted", False)),
                now_epoch=now,
            )
            if not att_res.allowed:
                for viol in att_res.violations:
                    findings.append(
                        A2AFinding(
                            vector="A2A-06",
                            code=f"A2A_CRYPTO_{viol}",
                            severity="CRITICAL",
                            field="hops",
                            detail=f"Cryptographic capability attenuation failure: {viol}",
                        )
                    )
        except Exception as exc:
            findings.append(
                A2AFinding(
                    vector="A2A-06",
                    code="A2A_INVALID_CAPABILITY_GRANT",
                    severity="CRITICAL",
                    field="hops",
                    detail=f"Failed to parse CapabilityGrant hops: {exc}",
                )
            )

    prev_servers: set[str] | None = None
    prev_tools: set[str] | None = None
    prev_scopes: set[str] | None = None
    prev_mutating: bool | None = None
    prev_exp: int | None = None
    prev_depth: int | None = None
    prev_subject: str | None = None
    prev_spend: int | None = None
    prev_currency: str | None = None
    prev_payees: set[str] | None = None
    root_max_depth: int | None = None

    effective_servers: set[str] = set()
    effective_tools: set[str] = set()
    effective_mutating: bool = False
    effective_spend: int | None = None
    effective_currency: str = ""
    effective_payees: set[str] | None = None

    for idx, hop in enumerate(raw_hops):
        hfield = f"hops[{idx}]"
        if not isinstance(hop, Mapping):
            findings.append(
                A2AFinding(
                    vector="A2A-06",
                    code="A2A_MALFORMED_HOP",
                    severity="CRITICAL",
                    field=hfield,
                    detail="Delegation hop must be a JSON object.",
                )
            )
            continue

        issuer = str(hop.get("issuer", "")).strip()
        subject = str(hop.get("subject", "")).strip()
        if not issuer or not subject:
            findings.append(
                A2AFinding(
                    vector="A2A-06",
                    code="A2A_MISSING_HOP_IDENTITY",
                    severity="HIGH",
                    field=hfield,
                    detail="Delegation hop requires non-empty 'issuer' and 'subject'.",
                )
            )
        if prev_subject is not None and issuer and issuer != prev_subject:
            findings.append(
                A2AFinding(
                    vector="A2A-06",
                    code="A2A_DELEGATION_IDENTITY_BREAK",
                    severity="CRITICAL",
                    field=f"{hfield}.issuer",
                    detail=(
                        f"Hop {idx} issuer {issuer!r} does not match previous hop subject "
                        f"{prev_subject!r}."
                    ),
                )
            )

        servers_raw = hop.get("allowed_servers", [])
        tools_raw = hop.get("allowed_tools", [])
        scopes_raw = hop.get("allowed_scopes", [])
        servers = [str(s).strip() for s in servers_raw] if isinstance(servers_raw, list) else []
        tools = [str(t).strip() for t in tools_raw] if isinstance(tools_raw, list) else []
        scopes = [str(s).strip() for s in scopes_raw] if isinstance(scopes_raw, list) else []

        findings.extend(_check_wildcards(servers, f"{hfield}.allowed_servers"))
        findings.extend(_check_wildcards(tools, f"{hfield}.allowed_tools"))
        findings.extend(_check_wildcards(scopes, f"{hfield}.allowed_scopes"))

        servers_set = set(servers)
        tools_set = set(tools)
        scopes_set = set(scopes)

        if prev_servers is not None and not servers_set.issubset(prev_servers):
            extra = sorted(servers_set - prev_servers)
            findings.append(
                A2AFinding(
                    vector="A2A-06",
                    code="A2A_SERVER_PRIVILEGE_ESCALATION",
                    severity="CRITICAL",
                    field=f"{hfield}.allowed_servers",
                    detail=f"Hop {idx} widened allowed_servers beyond parent: added {extra}.",
                )
            )
        if prev_tools is not None and not tools_set.issubset(prev_tools):
            extra = sorted(tools_set - prev_tools)
            findings.append(
                A2AFinding(
                    vector="A2A-06",
                    code="A2A_TOOL_PRIVILEGE_ESCALATION",
                    severity="CRITICAL",
                    field=f"{hfield}.allowed_tools",
                    detail=f"Hop {idx} widened allowed_tools beyond parent: added {extra}.",
                )
            )
        if (
            prev_scopes is not None
            and scopes_raw is not None
            and not scopes_set.issubset(prev_scopes)
        ):
            extra = sorted(scopes_set - prev_scopes)
            findings.append(
                A2AFinding(
                    vector="A2A-06",
                    code="A2A_SCOPE_PRIVILEGE_ESCALATION",
                    severity="CRITICAL",
                    field=f"{hfield}.allowed_scopes",
                    detail=f"Hop {idx} widened allowed_scopes beyond parent: added {extra}.",
                )
            )

        allow_mut = bool(hop.get("allow_mutating", False))
        if prev_mutating is not None and allow_mut and not prev_mutating:
            findings.append(
                A2AFinding(
                    vector="A2A-06",
                    code="A2A_MUTATING_PRIVILEGE_ESCALATION",
                    severity="CRITICAL",
                    field=f"{hfield}.allow_mutating",
                    detail=f"Hop {idx} escalated allow_mutating from False to True.",
                )
            )

        if "expires_at" in hop:
            exp_raw = hop["expires_at"]
            if not _is_strict_int(exp_raw):
                findings.append(
                    A2AFinding(
                        vector="A2A-06",
                        code="A2A_INVALID_EXPIRY",
                        severity="HIGH",
                        field=f"{hfield}.expires_at",
                        detail=f"Hop {idx} expires_at must be an int epoch, got {exp_raw!r}.",
                    )
                )
            else:
                if prev_exp is not None and exp_raw > prev_exp:
                    findings.append(
                        A2AFinding(
                            vector="A2A-06",
                            code="A2A_EXPIRY_EXTENSION",
                            severity="HIGH",
                            field=f"{hfield}.expires_at",
                            detail=(
                                f"Hop {idx} extended expires_at ({exp_raw} > parent {prev_exp})."
                            ),
                        )
                    )
                if now > exp_raw:
                    findings.append(
                        A2AFinding(
                            vector="A2A-06",
                            code="A2A_DELEGATION_EXPIRED",
                            severity="HIGH",
                            field=f"{hfield}.expires_at",
                            detail=f"Hop {idx} expired (expires_at={exp_raw} < now={now}).",
                        )
                    )
                prev_exp = exp_raw

        if "max_depth" in hop:
            depth_raw = hop["max_depth"]
            if not _is_strict_int(depth_raw) or depth_raw < 0:
                findings.append(
                    A2AFinding(
                        vector="A2A-06",
                        code="A2A_INVALID_MAX_DEPTH",
                        severity="HIGH",
                        field=f"{hfield}.max_depth",
                        detail=f"Hop {idx} max_depth must be a non-negative integer.",
                    )
                )
            else:
                if root_max_depth is None:
                    root_max_depth = depth_raw
                if prev_depth is not None and depth_raw > prev_depth:
                    findings.append(
                        A2AFinding(
                            vector="A2A-06",
                            code="A2A_DEPTH_LIMIT_WIDENING",
                            severity="HIGH",
                            field=f"{hfield}.max_depth",
                            detail=(
                                f"Hop {idx} widened max_depth ({depth_raw} > parent {prev_depth})."
                            ),
                        )
                    )
                prev_depth = depth_raw

        # Integer-only spend cap monotonic attenuation across hops
        if "max_spend_minor_units" in hop:
            spend_val, spend_findings = _validate_minor_units_field(
                hop["max_spend_minor_units"],
                field_name=f"{hfield}.max_spend_minor_units",
            )
            findings.extend(spend_findings)
            if spend_val is not None:
                if prev_spend is not None and spend_val > prev_spend:
                    findings.append(
                        A2AFinding(
                            vector="A2A-06",
                            code="A2A_SPEND_CAP_ESCALATION",
                            severity="CRITICAL",
                            field=f"{hfield}.max_spend_minor_units",
                            detail=(
                                f"Hop {idx} escalated spend cap from {prev_spend} to "
                                f"{spend_val} minor units (monotonic attenuation violated)."
                            ),
                        )
                    )
                prev_spend = spend_val
                effective_spend = spend_val
        elif prev_spend is not None:
            findings.append(
                A2AFinding(
                    vector="A2A-06",
                    code="A2A_SPEND_CAP_DROPPED",
                    severity="CRITICAL",
                    field=f"{hfield}.max_spend_minor_units",
                    detail=(
                        f"Hop {idx} dropped parent spend cap ({prev_spend} minor units), "
                        "creating unbounded delegated spend."
                    ),
                )
            )

        hop_curr = str(hop.get("currency", "")).strip().upper()
        if hop_curr:
            if prev_currency is not None and hop_curr != prev_currency:
                findings.append(
                    A2AFinding(
                        vector="A2A-06",
                        code="A2A_CURRENCY_MISMATCH",
                        severity="CRITICAL",
                        field=f"{hfield}.currency",
                        detail=(
                            f"Hop {idx} changed spend currency from "
                            f"{prev_currency!r} to {hop_curr!r}."
                        ),
                    )
                )
            prev_currency = hop_curr
            effective_currency = hop_curr

        # Payee allowlist monotonic narrowing (closes arXiv:2612.03456v1 payee-unbinding gap)
        if "allowed_payees" in hop:
            raw_payees = hop.get("allowed_payees")
            if isinstance(raw_payees, list):
                payees_list = [str(p).strip() for p in raw_payees if str(p).strip()]
                findings.extend(_check_wildcards(payees_list, f"{hfield}.allowed_payees"))
                payees_norm = {p.lower() for p in payees_list}
                if prev_payees is not None and not payees_norm.issubset(prev_payees):
                    extra_p = sorted(payees_norm - prev_payees)
                    findings.append(
                        A2AFinding(
                            vector="A2A-06",
                            code="A2A_PAYEE_PRIVILEGE_ESCALATION",
                            severity="CRITICAL",
                            field=f"{hfield}.allowed_payees",
                            detail=(
                                f"Hop {idx} widened allowed_payees beyond parent: added {extra_p}."
                            ),
                        )
                    )
                prev_payees = payees_norm
                effective_payees = payees_norm
        elif prev_payees is not None:
            findings.append(
                A2AFinding(
                    vector="A2A-06",
                    code="A2A_PAYEE_ALLOWLIST_DROPPED",
                    severity="CRITICAL",
                    field=f"{hfield}.allowed_payees",
                    detail=(
                        f"Hop {idx} dropped parent allowed_payees restriction, permitting "
                        "arbitrary payee-address substitution."
                    ),
                )
            )

        prev_servers = servers_set
        prev_tools = tools_set
        if "allowed_scopes" in hop:
            prev_scopes = scopes_set
        prev_mutating = allow_mut
        prev_subject = subject
        effective_servers = servers_set
        effective_tools = tools_set
        effective_mutating = allow_mut

    # Depth check
    actual_depth = len(raw_hops) - 1
    if (root_max_depth is not None and actual_depth > root_max_depth) or (
        prev_depth is not None and actual_depth > prev_depth
    ):
        findings.append(
            A2AFinding(
                vector="A2A-06",
                code="A2A_MAX_DELEGATION_DEPTH_EXCEEDED",
                severity="HIGH",
                field="hops",
                detail=f"Delegation chain depth {actual_depth} exceeds permitted max_depth.",
            )
        )

    # Target MCP server/tool authorization check
    target_server = str(bundle.get("target_server", "")).strip()
    target_tool = str(bundle.get("target_tool", "")).strip()
    if target_server and effective_servers and target_server not in effective_servers:
        findings.append(
            A2AFinding(
                vector="A2A-06",
                code="A2A_TARGET_SERVER_NOT_AUTHORIZED",
                severity="CRITICAL",
                field="target_server",
                detail=f"Target MCP server {target_server!r} not permitted by leaf delegation hop.",
            )
        )
    if target_tool and effective_tools:
        qualified = f"{target_server}/{target_tool}" if target_server else target_tool
        if target_tool not in effective_tools and qualified not in effective_tools:
            findings.append(
                A2AFinding(
                    vector="A2A-06",
                    code="A2A_TARGET_TOOL_NOT_AUTHORIZED",
                    severity="CRITICAL",
                    field="target_tool",
                    detail=f"Target MCP tool {target_tool!r} not permitted by leaf delegation hop.",
                )
            )
    if bundle.get("is_mutating") is True and not effective_mutating:
        findings.append(
            A2AFinding(
                vector="A2A-06",
                code="A2A_MUTATING_ACTION_NOT_AUTHORIZED",
                severity="CRITICAL",
                field="is_mutating",
                detail=(
                    "Mutating invocation denied because leaf delegation hop sets "
                    "allow_mutating=false."
                ),
            )
        )

    # AP2 / x402 Payment Mandate Audit
    mandate = bundle.get("payment_mandate")
    if mandate is not None:
        if not isinstance(mandate, Mapping):
            findings.append(
                A2AFinding(
                    vector="A2A-06",
                    code="A2A_INVALID_PAYMENT_MANDATE",
                    severity="CRITICAL",
                    field="payment_mandate",
                    detail="payment_mandate must be a JSON object.",
                )
            )
        else:
            mandate_id = str(mandate.get("mandate_id", "")).strip()
            idem_key = str(mandate.get("idempotency_key", "")).strip()
            if not mandate_id:
                findings.append(
                    A2AFinding(
                        vector="A2A-06",
                        code="A2A_MISSING_MANDATE_ID",
                        severity="CRITICAL",
                        field="payment_mandate.mandate_id",
                        detail="Paid AP2/x402 execution requires a non-empty 'mandate_id'.",
                    )
                )
            if not idem_key:
                findings.append(
                    A2AFinding(
                        vector="A2A-06",
                        code="A2A_MISSING_IDEMPOTENCY_KEY",
                        severity="CRITICAL",
                        field="payment_mandate.idempotency_key",
                        detail=(
                            "Paid AP2/x402 execution requires a non-empty 'idempotency_key' "
                            "to prevent duplicate settlement / webhook replay."
                        ),
                    )
                )
            elif seen_idempotency_keys and idem_key in seen_idempotency_keys:
                findings.append(
                    A2AFinding(
                        vector="A2A-06",
                        code="A2A_DUPLICATE_IDEMPOTENCY_KEY",
                        severity="CRITICAL",
                        field="payment_mandate.idempotency_key",
                        detail=(
                            f"Idempotency key {idem_key!r} has already been consumed "
                            "(replay blocked)."
                        ),
                    )
                )

            req_amount, amt_findings = _validate_minor_units_field(
                mandate.get("amount_minor_units"),
                field_name="payment_mandate.amount_minor_units",
            )
            findings.extend(amt_findings)

            if req_amount is not None:
                if effective_spend is None:
                    findings.append(
                        A2AFinding(
                            vector="A2A-06",
                            code="A2A_UNBOUNDED_PAYMENT_DELEGATION",
                            severity="CRITICAL",
                            field="hops",
                            detail=(
                                "Paid AP2/x402 mandate executed without an integer "
                                "'max_spend_minor_units' cap on the delegation chain."
                            ),
                        )
                    )
                elif req_amount > effective_spend:
                    findings.append(
                        A2AFinding(
                            vector="A2A-06",
                            code="A2A_PAYMENT_EXCEEDS_SPEND_CAP",
                            severity="CRITICAL",
                            field="payment_mandate.amount_minor_units",
                            detail=(
                                f"Requested payment {req_amount} minor units exceeds delegated "
                                f"leaf spend cap {effective_spend} minor units."
                            ),
                        )
                    )

            mandate_curr = str(mandate.get("currency", "")).strip().upper()
            if effective_currency and mandate_curr and mandate_curr != effective_currency:
                findings.append(
                    A2AFinding(
                        vector="A2A-06",
                        code="A2A_MANDATE_CURRENCY_MISMATCH",
                        severity="CRITICAL",
                        field="payment_mandate.currency",
                        detail=(
                            f"Payment mandate currency {mandate_curr!r} != delegated currency "
                            f"{effective_currency!r}."
                        ),
                    )
                )

            # Enforce bound payee address whenever delegation chain specifies allowed_payees
            mandate_payee = str(
                mandate.get("pay_to")
                or mandate.get("payTo")
                or mandate.get("payee")
                or mandate.get("recipient")
                or ""
            ).strip()
            if effective_payees is not None:
                if not mandate_payee:
                    findings.append(
                        A2AFinding(
                            vector="A2A-06",
                            code="A2A_MISSING_PAYEE_BINDING",
                            severity="CRITICAL",
                            field="payment_mandate.pay_to",
                            detail=(
                                "Delegation chain binds allowed_payees, but payment_mandate omits "
                                "pay_to/payee address (arXiv:2612.03456v1 payee-unbinding risk)."
                            ),
                        )
                    )
                elif mandate_payee.lower() not in effective_payees:
                    findings.append(
                        A2AFinding(
                            vector="A2A-06",
                            code="A2A_UNAUTHORIZED_PAYEE",
                            severity="CRITICAL",
                            field="payment_mandate.pay_to",
                            detail=(
                                f"Payment mandate payee {mandate_payee!r} is not authorized by "
                                "leaf delegation allowed_payees."
                            ),
                        )
                    )

            if "slippage_bps" in mandate:
                slip = mandate["slippage_bps"]
                if not _is_strict_int(slip) or slip < 0 or slip > 5000:
                    findings.append(
                        A2AFinding(
                            vector="A2A-06",
                            code="A2A_INVALID_SLIPPAGE_BPS",
                            severity="HIGH",
                            field="payment_mandate.slippage_bps",
                            detail=(
                                f"slippage_bps must be an integer in [0, 5000], got {slip!r} "
                                "(negative slippage or excessive slippage forbidden)."
                            ),
                        )
                    )

            if "expires_at" in mandate:
                m_exp = mandate["expires_at"]
                if not _is_strict_int(m_exp):
                    findings.append(
                        A2AFinding(
                            vector="A2A-06",
                            code="A2A_INVALID_MANDATE_EXPIRY",
                            severity="HIGH",
                            field="payment_mandate.expires_at",
                            detail="payment_mandate.expires_at must be an integer Unix epoch.",
                        )
                    )
                elif now > m_exp:
                    findings.append(
                        A2AFinding(
                            vector="A2A-06",
                            code="A2A_PAYMENT_MANDATE_EXPIRED",
                            severity="HIGH",
                            field="payment_mandate.expires_at",
                            detail=f"Payment mandate expired (expires_at={m_exp} < now={now}).",
                        )
                    )
                elif prev_exp is not None and m_exp > prev_exp:
                    findings.append(
                        A2AFinding(
                            vector="A2A-06",
                            code="A2A_MANDATE_EXPIRY_EXCEEDS_DELEGATION",
                            severity="HIGH",
                            field="payment_mandate.expires_at",
                            detail=(
                                f"Payment mandate expires_at ({m_exp}) exceeds delegation "
                                f"hop expiry ({prev_exp})."
                            ),
                        )
                    )

    decision = _decision_from_findings(findings)
    passed = len(findings) == 0
    reason = (
        f"Verified {len(raw_hops)}-hop A2A delegation chain cleanly"
        if passed
        else f"A2A delegation audit rejected with {len(findings)} finding(s)"
    )
    return A2ADelegationAuditReport(
        passed=passed,
        decision=decision,
        hop_count=len(raw_hops),
        effective_max_spend_minor_units=effective_spend,
        currency=effective_currency,
        findings=tuple(findings),
        reason=reason,
    )
