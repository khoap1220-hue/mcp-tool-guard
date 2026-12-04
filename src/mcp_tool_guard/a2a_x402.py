"""Two-door A2A v1.0 Agent Card (`/.well-known/agent-card.json`) and `a2a-x402` (v2) helpers.

Supports:
1. Generating a spec-aligned A2A v1.0.1 Agent Card (`supportedInterfaces`, Proto3 `oneof`
   `securitySchemes`, `securityRequirements`, `capabilities.extendedAgentCard`) compatible
   with `a2aproject/A2A` (`v1.0.1`), `a2a-itk` ACTS, and enterprise A2A gateways (with
   opt-in `legacy_v03=True` for backward-compatibility testing).
2. Emitting and validating `x402Version: 2` HTTP 402 Payment Required envelopes
   (Base USDC `eip155:8453`, exact integer decimal conversion — zero IEEE-754
   floating-point rounding) compatible with `x402-foundation/x402` and Coinbase CDP Bazaar.
"""

from __future__ import annotations

import base64
import json
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any

# Canonical Base Mainnet USDC contract address (`eip155:8453`)
BASE_MAINNET_NETWORK = "eip155:8453"
BASE_MAINNET_USDC_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
USDC_DECIMALS = 6

_EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


@dataclass(frozen=True)
class X402PaymentCheck:
    """Result of structural + invariant verification on an x402 v2 payment envelope."""

    valid: bool
    network: str = ""
    pay_to: str = ""
    amount_atomic: str = ""
    violations: tuple[str, ...] = ()
    reason: str = ""


def usdc_to_atomic_units(amount_usdc: str) -> str:
    """Convert a decimal USDC string (e.g. ``'0.05'``) to 6-decimal atomic units.

    Uses exact `Decimal` arithmetic (never binary float) and rejects zero,
    negative, or sub-atomic (> 6 decimal places) values.
    """
    if not isinstance(amount_usdc, str) or not amount_usdc.strip():
        raise ValueError("amount_usdc must be a non-empty decimal string")
    try:
        dec = Decimal(amount_usdc.strip())
    except InvalidOperation as exc:
        raise ValueError(f"Invalid USDC decimal string: {amount_usdc!r}") from exc

    if not dec.is_finite() or dec <= 0:
        raise ValueError("amount_usdc must be strictly positive and finite")

    scaled = dec * (Decimal(10) ** USDC_DECIMALS)
    if scaled != int(scaled):
        raise ValueError(f"amount_usdc exceeds {USDC_DECIMALS} decimal places: {amount_usdc!r}")
    return str(int(scaled))


def build_agent_card(
    *,
    name: str = "mcp-tool-guard",
    url: str,
    description: str = (
        "Deterministic MCP & A2A security verification agent: canonical SHA-256 tool pinning, "
        "Stateless MCP 2026-07-28 header-body consistency, Google mcp-toolbox YAML auditing, "
        "and monotonic A2A capability attenuation."
    ),
    version: str = "0.7.0",
    provider_org: str = "Khoa Phan Engineering",
    provider_url: str = "https://khoaphan.dev/services/",
    protocol_binding: str = "JSONRPC",
    tenant: str = "",
    skills: Sequence[dict[str, Any]] | None = None,
    security_schemes: dict[str, Any] | None = None,
    security_requirements: list[dict[str, Any]] | None = None,
    x402_enabled: bool = False,
    pay_to: str = "",
    price_usdc: str = "0.05",
    network: str = BASE_MAINNET_NETWORK,
    legacy_v03: bool = False,
) -> dict[str, Any]:
    """Build a canonical A2A v1.0.1 `/.well-known/agent-card.json` Agent Card.

    Pass ``legacy_v03=True`` only when emitting a legacy A2A v0.3.0 card for
    backward-compatibility testing.
    """
    clean_url = url.strip().rstrip("/")
    binding_upper = protocol_binding.strip().upper()
    if binding_upper != "GRPC" and not clean_url.startswith(("https://", "http://")):
        raise ValueError("Agent Card url must start with https:// or http://")

    default_skills = list(skills) if skills is not None else [
        {
            "id": "verify-mcp-pin-drift",
            "name": "Verify MCP Tool Pin & Annotation Rug-Pull Drift",
            "description": (
                "Canonical SHA-256 verification and 5-layer tool-poisoning scan across "
                "MCP tools/list definitions and annotations."
            ),
            "tags": ["mcp", "security", "pinning", "tool-poisoning"],
            "inputModes": ["application/json"],
            "outputModes": ["application/json"],
        },
        {
            "id": "audit-stateless-and-toolbox",
            "name": "Audit Stateless MCP 2026-07-28 & Google mcp-toolbox YAML",
            "description": (
                "Verify Mcp-Method/Mcp-Name header-body integrity, multi-replica consensus, "
                "mcp-toolbox tools.yaml SQL/auth invariants, and MCP Apps UI metadata."
            ),
            "tags": ["mcp-2026-07-28", "mcp-toolbox", "stateless", "audit"],
            "inputModes": ["application/json", "text/yaml"],
            "outputModes": ["application/json"],
        },
        {
            "id": "verify-a2a-attenuation",
            "name": "Verify Monotonic A2A Capability Attenuation Chain",
            "description": (
                "Cryptographically verify cross-hop A2A -> MCP capability grants for "
                "monotonic privilege narrowing, TTL bounds, and cross-zone redaction."
            ),
            "tags": ["a2a", "authorization", "capability-attenuation", "zero-trust"],
            "inputModes": ["application/json"],
            "outputModes": ["application/json"],
        },
    ]

    extensions: list[dict[str, Any]] = []
    if x402_enabled:
        atomic = usdc_to_atomic_units(price_usdc)
        extensions.append(
            {
                "uri": "https://github.com/google-agentic-commerce/a2a-x402/blob/main/spec/v0.2",
                "description": "Supports HTTP 402 x402 v2 USDC per-call settlement.",
                "required": False,
                "params": {
                    "x402Version": 2,
                    "network": network,
                    "asset": BASE_MAINNET_USDC_ASSET if network == BASE_MAINNET_NETWORK else "",
                    "priceUsdc": price_usdc,
                    "amountAtomic": atomic,
                    "payTo": pay_to.strip(),
                },
            }
        )

    if legacy_v03:
        return {
            "name": name,
            "description": description,
            "url": clean_url,
            "version": version,
            "protocolVersion": "0.3.0",
            "provider": {
                "organization": provider_org,
                "url": provider_url,
            },
            "capabilities": {
                "streaming": False,
                "pushNotifications": False,
                "stateTransitionHistory": False,
                "extensions": extensions,
            },
            "defaultInputModes": ["application/json"],
            "defaultOutputModes": ["application/json"],
            "skills": default_skills,
        }

    interface_entry: dict[str, Any] = {
        "url": clean_url,
        "protocolBinding": protocol_binding.strip() or "JSONRPC",
        "protocolVersion": "1.0",
    }
    if tenant.strip():
        interface_entry["tenant"] = tenant.strip()

    default_schemes = (
        dict(security_schemes)
        if security_schemes is not None
        else {
            "bearerAuth": {
                "httpAuthSecurityScheme": {
                    "scheme": "Bearer",
                    "bearerFormat": "JWT",
                }
            }
        }
    )
    default_reqs = (
        list(security_requirements)
        if security_requirements is not None
        else [{"schemes": {"bearerAuth": {"list": ["a2a:invoke"]}}}]
    )

    caps_v1: dict[str, Any] = {
        "streaming": False,
        "pushNotifications": False,
        "extendedAgentCard": False,
    }
    if extensions:
        caps_v1["extensions"] = extensions

    return {
        "name": name,
        "description": description,
        "version": version,
        "supportedInterfaces": [interface_entry],
        "provider": {
            "organization": provider_org,
            "url": provider_url,
        },
        "capabilities": caps_v1,
        "securitySchemes": default_schemes,
        "securityRequirements": default_reqs,
        "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"],
        "skills": default_skills,
    }


def build_x402_payment_required(
    *,
    resource: str,
    description: str,
    pay_to: str,
    price_usdc: str = "0.05",
    network: str = BASE_MAINNET_NETWORK,
    asset: str = BASE_MAINNET_USDC_ASSET,
    max_timeout_seconds: int = 300,
) -> dict[str, Any]:
    """Build an `x402Version: 2` HTTP 402 Payment Required challenge payload."""
    clean_pay_to = pay_to.strip()
    if network.startswith("eip155:") and not _EVM_ADDRESS_RE.match(clean_pay_to):
        raise ValueError(f"Invalid EVM pay_to address for {network}: {clean_pay_to!r}")
    if max_timeout_seconds <= 0:
        raise ValueError("max_timeout_seconds must be > 0")

    atomic = usdc_to_atomic_units(price_usdc)
    return {
        "x402Version": 2,
        "resource": resource.strip(),
        "description": description.strip(),
        "accepts": [
            {
                "scheme": "exact",
                "network": network,
                "asset": asset,
                "amount": atomic,
                "payTo": clean_pay_to,
                "maxTimeoutSeconds": int(max_timeout_seconds),
                "extra": {"name": "USD Coin", "version": "2"},
            }
        ],
    }


def validate_x402_payment_envelope(
    header_value: str,
    *,
    expected_pay_to: str,
    min_amount_atomic: str,
    expected_network: str = BASE_MAINNET_NETWORK,
    expected_asset: str = BASE_MAINNET_USDC_ASSET,
) -> X402PaymentCheck:
    """Validate structure and payment invariants of an `X-PAYMENT` / `PAYMENT-SIGNATURE` header.

    Note: This validates canonical structure, version, network, asset, recipient,
    and integer minimum amount locally with zero dependencies. Production
    servers MUST also confirm on-chain settlement via their x402 facilitator.
    """
    raw = header_value.strip()
    if not raw:
        return X402PaymentCheck(
            valid=False,
            violations=("EMPTY_PAYMENT_HEADER",),
            reason="Missing x402 payment header",
        )

    decoded_text = raw
    if not raw.startswith("{"):
        try:
            padded = raw + "=" * (-len(raw) % 4)
            decoded_text = base64.b64decode(padded, validate=True).decode("utf-8")
        except Exception:
            return X402PaymentCheck(
                valid=False,
                violations=("INVALID_BASE64_ENVELOPE",),
                reason="x402 payment header is neither JSON nor valid base64",
            )

    try:
        envelope = json.loads(decoded_text)
    except json.JSONDecodeError:
        return X402PaymentCheck(
            valid=False,
            violations=("INVALID_JSON_ENVELOPE",),
            reason="x402 payment envelope is not valid JSON",
        )

    if not isinstance(envelope, dict):
        return X402PaymentCheck(
            valid=False,
            violations=("NON_OBJECT_ENVELOPE",),
            reason="x402 payment envelope must be a JSON object",
        )

    violations: list[str] = []
    if envelope.get("x402Version") != 2:
        violations.append("UNSUPPORTED_X402_VERSION")

    network = str(envelope.get("network", "")).strip()
    asset = str(envelope.get("asset", "")).strip()
    pay_to = str(envelope.get("payTo", "")).strip()
    amount_raw = str(envelope.get("amount", "")).strip()
    payload = envelope.get("payload")

    if network != expected_network:
        violations.append("NETWORK_MISMATCH")
    if expected_asset and asset.lower() != expected_asset.lower():
        violations.append("ASSET_MISMATCH")
    if pay_to.lower() != expected_pay_to.strip().lower():
        violations.append("RECIPIENT_MISMATCH")

    try:
        paid_int = int(amount_raw)
        min_int = int(min_amount_atomic)
        if paid_int < min_int or paid_int <= 0:
            violations.append("INSUFFICIENT_AMOUNT")
    except ValueError:
        violations.append("INVALID_AMOUNT_INTEGER")

    if not isinstance(payload, dict) or not str(payload.get("signature", "")).strip():
        violations.append("MISSING_PAYMENT_SIGNATURE")

    if violations:
        return X402PaymentCheck(
            valid=False,
            network=network,
            pay_to=pay_to,
            amount_atomic=amount_raw,
            violations=tuple(violations),
            reason=f"x402 payment envelope rejected: {', '.join(violations)}",
        )

    return X402PaymentCheck(
        valid=True,
        network=network,
        pay_to=pay_to,
        amount_atomic=amount_raw,
        violations=(),
        reason="x402 v2 payment envelope passed structural and amount invariants",
    )


@dataclass(frozen=True)
class X402MandateVerificationResult:
    """Result of verifying an AP2 / x402 HTTP 402 payment mandate."""

    valid: bool
    decision: str
    amount_minor: int = 0
    max_amount_minor: int | None = None
    pay_to: str = ""
    network: str = ""
    currency: str = ""
    expires_at: int | None = None
    nonce: str = ""
    violations: tuple[str, ...] = ()
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "passed": self.valid,
            "decision": self.decision,
            "amount_minor": self.amount_minor,
            "max_amount_minor": self.max_amount_minor,
            "pay_to": self.pay_to,
            "network": self.network,
            "currency": self.currency,
            "expires_at": self.expires_at,
            "nonce": self.nonce,
            "violations": list(self.violations),
            "reason": self.reason,
        }


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def verify_a2a_x402_mandate(
    mandate: str | Mapping[str, Any],
    *,
    max_amount_minor: int | None = None,
    expected_pay_to: str = "",
    allowed_payees: Sequence[str] = (),
    expected_network: str = BASE_MAINNET_NETWORK,
    expected_currency: str = "USDC",
    now_epoch: int | None = None,
    seen_nonces: Sequence[str] | set[str] | frozenset[str] = (),
) -> X402MandateVerificationResult:
    """Verify AP2 / x402 HTTP 402 payment mandate caps, payee binding, expiry & nonce safety."""
    now = int(time.time()) if now_epoch is None else int(now_epoch)

    obj: Mapping[str, Any]
    if isinstance(mandate, Mapping):
        obj = mandate
    elif isinstance(mandate, str):
        raw = mandate.strip()
        if not raw:
            return X402MandateVerificationResult(
                valid=False,
                decision="denied",
                max_amount_minor=max_amount_minor,
                violations=("EMPTY_PAYMENT_MANDATE",),
                reason="Empty AP2/x402 payment mandate payload.",
            )
        decoded_text = raw
        if not raw.startswith("{"):
            try:
                padded = raw + "=" * (-len(raw) % 4)
                decoded_text = base64.b64decode(padded, validate=True).decode("utf-8")
            except Exception:
                return X402MandateVerificationResult(
                    valid=False,
                    decision="denied",
                    max_amount_minor=max_amount_minor,
                    violations=("INVALID_BASE64_MANDATE",),
                    reason="Mandate payload is neither JSON nor valid base64.",
                )
        try:
            parsed = json.loads(decoded_text)
        except json.JSONDecodeError:
            return X402MandateVerificationResult(
                valid=False,
                decision="denied",
                max_amount_minor=max_amount_minor,
                violations=("INVALID_JSON_MANDATE",),
                reason="Mandate payload is not valid JSON.",
            )
        if not isinstance(parsed, Mapping):
            return X402MandateVerificationResult(
                valid=False,
                decision="denied",
                max_amount_minor=max_amount_minor,
                violations=("NON_OBJECT_MANDATE",),
                reason="Mandate payload must be a JSON object.",
            )
        obj = parsed
    else:
        return X402MandateVerificationResult(
            valid=False,
            decision="denied",
            max_amount_minor=max_amount_minor,
            violations=("NON_OBJECT_MANDATE",),
            reason="Mandate payload must be a JSON string or object.",
        )

    violations: list[str] = []

    if max_amount_minor is not None and (
        not _is_strict_int(max_amount_minor) or max_amount_minor <= 0
    ):
        violations.append("INVALID_MAX_AMOUNT_CAP")

    if "x402Version" in obj and obj.get("x402Version") != 2:
        violations.append("UNSUPPORTED_X402_VERSION")

    # 1. Integer minor-unit amount check (zero IEEE-754 float tolerance)
    raw_amt = obj.get("amount_minor_units") if "amount_minor_units" in obj else obj.get("amount")
    amount_minor = 0
    if raw_amt is None:
        violations.append("MISSING_AMOUNT_MINOR")
    elif isinstance(raw_amt, (float, bool)):
        violations.append("NON_INTEGER_AMOUNT_FORBIDDEN")
    elif _is_strict_int(raw_amt):
        amount_minor = int(raw_amt)
        if amount_minor <= 0:
            violations.append("NON_POSITIVE_AMOUNT")
    elif isinstance(raw_amt, str) and re.fullmatch(r"[+-]?\d+", raw_amt.strip()):
        amount_minor = int(raw_amt.strip())
        if amount_minor <= 0:
            violations.append("NON_POSITIVE_AMOUNT")
    else:
        violations.append("NON_INTEGER_AMOUNT_FORBIDDEN")

    if (
        amount_minor > 0
        and max_amount_minor is not None
        and _is_strict_int(max_amount_minor)
        and max_amount_minor > 0
        and amount_minor > max_amount_minor
    ):
        violations.append("AMOUNT_EXCEEDS_MANDATE_CAP")

    # 2. Payee binding & address validation
    pay_to = str(
        obj.get("pay_to") or obj.get("payTo") or obj.get("payee") or obj.get("recipient") or ""
    ).strip()
    network = str(obj.get("network") or expected_network or "").strip()
    currency = str(obj.get("currency") or expected_currency or "").strip().upper()

    if not pay_to:
        violations.append("MISSING_PAYEE_BINDING")
    elif "*" in pay_to:
        violations.append("WILDCARD_PAYEE_FORBIDDEN")
    else:
        if network.startswith("eip155:") and not _EVM_ADDRESS_RE.match(pay_to):
            violations.append("INVALID_EVM_PAYEE_ADDRESS")
        if expected_pay_to.strip() and pay_to.lower() != expected_pay_to.strip().lower():
            violations.append("PAYEE_MISMATCH")
        clean_allowed = {p.strip().lower() for p in allowed_payees if str(p).strip()}
        if clean_allowed and pay_to.lower() not in clean_allowed:
            violations.append("UNAUTHORIZED_PAYEE")

    if (
        "network" in obj
        and expected_network.strip()
        and str(obj["network"]).strip() != expected_network.strip()
    ):
        violations.append("NETWORK_MISMATCH")

    if "currency" in obj and expected_currency.strip():
        if str(obj["currency"]).strip().upper() != expected_currency.strip().upper():
            violations.append("CURRENCY_MISMATCH")

    if "asset" in obj and network == BASE_MAINNET_NETWORK:
        asset_str = str(obj.get("asset") or "").strip()
        if asset_str and asset_str.lower() != BASE_MAINNET_USDC_ASSET.lower():
            violations.append("ASSET_MISMATCH")

    # 3. Expiry verification
    payload_sub = obj.get("payload") if isinstance(obj.get("payload"), Mapping) else {}
    auth_sub = (
        payload_sub.get("authorization")
        if isinstance(payload_sub.get("authorization"), Mapping)
        else {}
    )
    raw_exp = (
        obj.get("expires_at")
        if "expires_at" in obj
        else (
            obj.get("validBefore")
            if "validBefore" in obj
            else auth_sub.get("validBefore")
        )
    )
    expires_at: int | None = None
    if raw_exp is None:
        violations.append("MISSING_MANDATE_EXPIRY")
    elif isinstance(raw_exp, (float, bool)):
        violations.append("INVALID_MANDATE_EXPIRY")
    elif _is_strict_int(raw_exp):
        expires_at = int(raw_exp)
    elif isinstance(raw_exp, str) and re.fullmatch(r"\d+", raw_exp.strip()):
        expires_at = int(raw_exp.strip())
    else:
        violations.append("INVALID_MANDATE_EXPIRY")

    if expires_at is not None and expires_at <= now:
        violations.append("MANDATE_EXPIRED")

    # 4. Replay-nonce / idempotency safety
    nonce = str(
        obj.get("nonce")
        or obj.get("idempotency_key")
        or auth_sub.get("nonce")
        or ""
    ).strip()
    if len(nonce) < 4:
        violations.append("MISSING_REPLAY_NONCE")
    else:
        seen_set = {str(n).strip() for n in seen_nonces if str(n).strip()}
        if nonce in seen_set:
            violations.append("REPLAYED_NONCE_DETECTED")

    if "x402Version" in obj:
        sig = (
            str(payload_sub.get("signature") or "").strip()
            if isinstance(payload_sub, Mapping)
            else ""
        )
        if not sig:
            violations.append("MISSING_PAYMENT_SIGNATURE")

    if violations:
        return X402MandateVerificationResult(
            valid=False,
            decision="denied",
            amount_minor=amount_minor,
            max_amount_minor=max_amount_minor,
            pay_to=pay_to,
            network=network,
            currency=currency,
            expires_at=expires_at,
            nonce=nonce,
            violations=tuple(violations),
            reason=f"AP2/x402 mandate rejected: {', '.join(violations)}",
        )

    return X402MandateVerificationResult(
        valid=True,
        decision="allowed",
        amount_minor=amount_minor,
        max_amount_minor=max_amount_minor,
        pay_to=pay_to,
        network=network,
        currency=currency,
        expires_at=expires_at,
        nonce=nonce,
        violations=(),
        reason=(
            f"Verified AP2/x402 mandate ({amount_minor} minor units {currency} -> {pay_to}, "
            f"nonce={nonce[:12]})"
        ),
    )
