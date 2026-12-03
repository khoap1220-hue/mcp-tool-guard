# Changelog

All notable changes to `mcp-tool-guard` are documented in this file.

## [0.4.0] - 2026-12-03

### Security & A2A v1.0.1 Conformance Hardening
- **Native A2A v1.0 Proto3 `oneof` `SecurityScheme` & `securityRequirements` (`G-01`, `G-02`, `G-05`):**
  - `_audit_a2a_authentication()` now natively inspects A2A v1.0 Proto3 `oneof` security schemes (`apiKeySecurityScheme.location`, `httpAuthSecurityScheme.scheme`, `oauth2SecurityScheme.flows` including deprecated `implicit`/`password` flows and missing `pkceRequired`, `openIdConnectSecurityScheme`, `mtlsSecurityScheme`) alongside backward-compatible v0.3 OpenAPI keys.
  - Added card-level and skill-level `securityRequirements[*].schemes.<id>.list` checks plus `capabilities.extendedAgentCard` auth and rug-pull drift classification (`A2A_RUGPULL_SECURITY_DOWNGRADE`).
- **Fail-Closed JWS Signature Verification & JWKS/`kid` Support (`G-03`, `G-07`):**
  - Eliminated the fail-open forged-signature bypass: `verify_agent_card_signatures()`, `audit_agent_card()`, and `verify_agent_card_pin()` now default to `require_crypto_verification=True` (emitting `HIGH: A2A_JWS_UNVERIFIED_SIGNATURE` unless a signature cryptographically verifies or the caller explicitly passes `require_crypto_verification=False` / CLI `--allow-unverified-signature`).
  - Added `jwks` (RFC 7517 `OKP`/`EC`/`RSA` keyset selection by `kid`), `public_keys_by_kid`, `revoked_kids` (`CARD-SIGN-004`), `trusted_jku_origins`, `PS384`/`PS512`/`Ed448` support, `CARD-SIGN-003` protected-header `kid` enforcement, RFC 7797 `b64: false` and RFC 7515 `crit` rejection, and default rejection of symmetric `HS256`/`HS384`/`HS512` on public AgentCards unless explicitly enabled.
- **Normative A2A v1.0 gRPC Authority & OAuth2/OIDC SSRF Auditing (`G-04`, `G-08`):**
  - `check_url_ssrf_and_tls()` and `_audit_issuer_domain_consistency()` now accept valid A2A v1.0 gRPC `hostname:port` authorities (`a2a.proto:346-347`) with zero false positives while enforcing SSRF IP/hostname checks, plaintext port 80 blocking, and `provider.url` domain parity.
  - Added SSRF/HTTPS scanning across all outbound OAuth2 & OIDC URLs inside `securitySchemes` (`openIdConnectUrl`, `oauth2MetadataUrl`, `authorizationUrl`, `tokenUrl`, `refreshUrl`, `deviceAuthorizationUrl`).
- **A2A v1.0 `Part` Scanner, Scanner-Bypass Fix, Strict Raw-JSON & Multi-Tenancy (`G-09`..`G-13`):**
  - Added `audit_a2a_parts()` guarding `Part.url` SSRF, base64-decoded `Part.raw` prompt-injection & executable magic-byte smuggling (`ELF`/`MZ`/`Mach-O`/`#!`), `Part.filename` traversal, and active `Part.mediaType` (`text/html`, `image/svg+xml`).
  - Scoped `"signature"`/`"protected"` text-scanner exclusion strictly to top-level `AgentCard.signatures[*]` so nested artifact/extension payloads cannot evade the 5-layer scanner.
  - Added `parse_strict_agent_card_json()` and `audit_agent_card_json()` rejecting duplicate JSON object keys and snake_case/camelCase dual-key smuggling (`a2a-tck#261` `S4-REJECT-005`), wired automatically into `a2a-audit`, `a2a-pin`, and `a2a-verify`.
  - Normalized normative A2A v1.0 `tenant` in `audit_a2a_task_context()` with `AgentInterface.tenant` parity (`CARD-CLIENT-001`) and added `--strict-v1` / `strict_v1=True` ACTS schema enforcement.
- **Payee-Address Binding in `audit_a2a_delegation()` (`arXiv:2612.03456v1`):**
  - Added monotonic `allowed_payees` narrowing across delegation hops and `payment_mandate.pay_to` / `payee` authorization checks to prevent merchant payee-address dropping or substitution.
- **True A2A v1.0.1 Card Generator & Fixtures (`G-06`):**
  - Upgraded `build_agent_card()` (default `/.well-known/agent-card.json` with `supportedInterfaces`, Proto3 `oneof` `securitySchemes`, `securityRequirements`, `capabilities.extendedAgentCard`; opt-in `legacy_v03=True`) and updated `examples/agent_card_v1.json` & `examples/agent_card_v2_rugpull.json` to pass `--strict-v1`.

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
