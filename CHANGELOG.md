# Changelog

All notable changes to `mcp-tool-guard` are documented in this file.

## [0.3.0] - 2026-12-02

### Added
- **A2A Protocol Specification v1.0 & `A2ABreak` (`arXiv:2609.10871`) Guardrails (`src/mcp_tool_guard/a2a_guard.py`)**:
  - **RFC 8785 JCS Canonical JSON Serialization** (`jcs_canonicalize_str`, `jcs_canonicalize_bytes`) with UTF-16 code-unit property sorting, ES6 deterministic number formatting, and strict rejection of non-finite floats.
  - **Canonical SHA-256 `AgentCard` Pinning & Rug-Pull Drift Detection (`A2A-07`)**: `pin_agent_card`, `save_agent_card_lockfile`, `load_agent_card_lockfile` (with tamper-evident digest self-check), `select_pinned_card_record`, and `verify_agent_card_pin`.
  - **RFC 7515 JWS `AgentCardSignature` Signing & Verification**: `sign_agent_card_hs256` and `verify_agent_card_signatures` blocking missing signatures (`A2A_UNSIGNED_CARD`), `alg: "none"` downgrades, disallowed algorithms, `jku`/`x5u` remote key injection, inline `jwk`, embedded JWS payload mismatches, and expired/future `exp`/`nbf`. Verifies `HS256`/`HS384`/`HS512` natively in Python stdlib and supports optional `EdDSA` (Ed25519) / `ES256` / `RS256` verification via `cryptography` when installed, with graceful stdlib fallback.
  - **`A2ABreak` Static & Structural Scanner (`A2A-01`..`A2A-07`)**:
    - `A2A-01`: Unsigned/unattested `AgentCard`, JWS integrity, `jku`/`x5u` injection, and issuer domain parity (`url` / interfaces vs `provider.url`).
    - `A2A-02`: HTTPS enforcement and SSRF protection (`check_url_ssrf_and_tls`) across endpoints and `pushNotification` webhooks (IPv4/IPv6 loopback, RFC 1918, link-local/cloud metadata, ULA, CGNAT, IPv4-mapped IPv6, decimal/hex/octal obfuscated IPv4, `localhost`).
    - `A2A-03`: 5-layer prompt-injection & tool-poisoning scan across `AgentCard`, `skills`, `examples`, `extensions`, and `artifacts`.
    - `A2A-04`: Authentication & `securitySchemes` hardening (missing schemes, anonymous `{}` fallback, HTTP Basic / query API keys, wildcard `*` OAuth scopes).
    - `A2A-05`: Cross-client `taskId` / `contextId` unpredictability, entropy, tenant/client binding, and cross-tenant collision audit (`audit_a2a_task_context`).
    - `A2A-06`: Multi-hop `A2A -> MCP` + `AP2`/`x402` Payment Mandate delegation audit (`audit_a2a_delegation`) enforcing monotonic capability narrowing, strict integer-only minor-unit spend-cap attenuation (zero float money math), `mandate_id` & `idempotency_key` checks, negative slippage rejection, and wildcard `*` scope blocking.
- **New CLI subcommands** (`--json` + exit codes `0` clean, `1` error, `2` finding/drift):
  - `mcp-tool-guard a2a-audit`
  - `mcp-tool-guard a2a-pin`
  - `mcp-tool-guard a2a-verify`
  - `mcp-tool-guard a2a-delegation-audit`
- **Example fixtures**: `examples/agent_card_v1.json`, `examples/agent_card_v2_rugpull.json`, `examples/a2a_delegation_escalation.json`.
- **Test suite**: `tests/test_a2a_guard.py` adding 66 unit & adversarial tests covering JCS edge cases, JWS attacks, SSRF bypasses, skill/artifact poisoning, rug-pull drift, AP2/x402 delegation, and end-to-end CLI flows.

### Changed
- Bumped package version from `0.2.0` to `0.3.0` while keeping runtime `dependencies = []` (zero third-party runtime dependencies).

## [0.2.0] - 2026-07-28

### Added
- Stateless MCP (`2026-07-28`) header-vs-body verification (`Mcp-Method`/`Mcp-Name`) and multi-replica consensus checks (`stateless.py`).
- Zero-dependency Google `mcp-toolbox` (`tools.yaml`), `MCP Apps`, and stateless `Tasks` handle binding auditor (`toolbox_audit.py`).
- Monotonic cross-hop `A2A <-> MCP` capability attenuation chain (`a2a_attenuation.py`).
- A2A `/.well-known/agent.json` generator and `a2a-x402` v2 exact-`Decimal` USDC helpers (`a2a_x402.py`).

## [0.1.0] - 2026-05-01

### Added
- Initial zero-dependency MCP `tools/list` canonical SHA-256 pinning, annotation-loosening rug-pull detection, 5-layer tool-poisoning scanner, server typosquatting detection, and SHA-256 hash-chained audit trail.
