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
from collections.abc import Sequence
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
    version: str = "0.6.0",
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
