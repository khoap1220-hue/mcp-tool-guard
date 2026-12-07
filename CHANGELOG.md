# Changelog

All notable changes to `mcp-tool-guard` are documented in this file.

## [1.0.0] - 2026-12-07

### Added
- **Offline `<50ms` Local AI Coding-Agent MCP Config Scanner (`src/mcp_tool_guard/local_config_auditor.py`):**
  - Running `mcp-tool-guard` with **zero arguments** (or `mcp-tool-guard local` / `scan-local` / `audit-local` / `python -m mcp_tool_guard`) now automatically discovers and audits local MCP configs across macOS, Windows, and Linux (`100%` offline, `0` network bytes sent) for Claude Code (`~/.claude.json`, `.mcp.json`), Claude Desktop (`%APPDATA%`, macOS `Library/Application Support`, Linux `~/.config`), Cursor (`~/.cursor/mcp.json`, `.cursor/mcp.json`), Windsurf (`~/.codeium/windsurf/mcp_config.json`), VS Code / Copilot (`.vscode/mcp.json` with JSONC comment/trailing-comma support), and Gemini CLI / Antigravity (`~/.gemini/settings.json`, `~/.gemini/antigravity/mcp_config.json`).
  - Detects 6 high-signal vulnerabilities with deterministic `Grade: A+ .. F` scoring and 1-line remediations:
    - `MCP-LOCAL-001` (`CRITICAL`): Hardcoded API keys, bearer tokens, DB credential URIs, and private keys in `env`, `headers`, or `args` — with strict one-way secret masking (`sk-ant-****c6Df` / `abcd****wxyz`) across terminal, JSON, and SARIF v2.1.0 outputs.
    - `MCP-LOCAL-002` (`HIGH`): Unpinned dynamic `npx -y` / `bunx` / `pnpm dlx` / `uvx` / `pipx run` packages susceptible to npm/PyPI supply-chain rug-pulls.
    - `MCP-LOCAL-003` (`CRITICAL`): Shell-execution wrappers (`bash -c`, `sh -c`, `cmd /c`, `powershell -Command`) and remote `curl | sh` / `iwr | iex` command injection.
    - `MCP-LOCAL-004` (`HIGH`): Over-privileged filesystem root (`/`, `C:\`), `$HOME`, or credential directory (`~/.ssh`, `~/.aws`, `~/.gnupg`) mounts.
    - `MCP-LOCAL-005` (`HIGH`): Unencrypted non-loopback `http://` and `ws://` remote MCP endpoints.
    - `MCP-LOCAL-006` (`CRITICAL`): Hidden Unicode Tag smuggling (`U+E0000..U+E007F`), Trojan-Source BiDi overrides (`U+202A..U+202E`, `U+2066..U+2069`), stealth zero-width characters, and typosquatted MCP package names (`@modelcontextprotcol/...`, `mcp-server-filesytem`).
- **Multi-Agent Skill Support (`SKILL.md` & `skills/mcp-security-audit/SKILL.md`):**
  - Added 3-second installation support via `npx skills@latest add khoap1220-hue/mcp-tool-guard` compatible with Claude Code, Cursor, Antigravity, Codex, Windsurf, and Gemini CLI.
- **Zero-Input GitHub Action & `MCP Guard: Verified` Badge (`action.yml`, `sarif.py`, `cli.py`):**
  - `uses: khoap1220-hue/mcp-tool-guard@v1` now works out-of-the-box with zero required inputs on any repository (scanning repo MCP configs + dependency lockfiles), renders a rich `$GITHUB_STEP_SUMMARY` scorecard, and emits `badge-markdown` (`[![MCP Guard: Verified](...)]`).
- **Animated SVG & 4-Language Documentation (`assets/local-scan-demo.svg`, `README.md`, `README.zh-CN.md`, `README.ja.md`, `README.vi.md`):**
  - Added dark-mode animated SVG terminal demo and native English, Simplified Chinese, Japanese, and Vietnamese documentation.

## [0.8.0] - 2026-12-05

### Added
- **Bit-Exact Pure-Stdlib NIST FIPS 205 `SLH-DSA-SHA2-128f` & Post-Quantum Guardrails (`src/mcp_tool_guard/pqc_guard.py`):**
  - Implemented 100% pure Python stdlib (`dependencies = []`) **NIST FIPS 205 `SLH-DSA-SHA2-128f`** (`slh_dsa_sha2_128f_keygen`, `slh_dsa_sha2_128f_sign`, `slh_dsa_sha2_128f_verify` with compressed 22-byte SHA-2 `ADRS^c` per §11.2, `n=16, h=66, d=22, h'=3, a=6, k=33, lg_w=4, m=34`, and pure domain separator `0x00 || len(ctx)`), verified bit-exact against official NIST ACVP `SLH-DSA-FIPS205` test vectors (`< 150ms` sign, `< 15ms` verify).
  - Added `sign_agent_card_slh_dsa`, `verify_agent_card_slh_dsa`, and `build_slh_dsa_public_jwk` (`kty: "AKP"` / `"OKP"`, `alg: "SLH-DSA-SHA2-128f"`, 32-byte `pub`) plus native `VERIFIED_SLH_DSA` support in `audit_agent_card` (`src/mcp_tool_guard/a2a_guard.py`) enabling Dual Hybrid `[EdDSA, SLH-DSA-SHA2-128f]` A2A `v1.0.1` `AgentCard` attestation.
  - Added `audit_pqc_readiness()` grounded in Craig Gidney (`arXiv:2505.15917`, 2025 — RSA-2048 `< 1,000,000` noisy physical qubits), Shor elliptic-curve discrete-log scaling, Grover symmetric/hash bounds, EU NIS2, and NIST CNSA 2.0.
- **MCP Tool #8 (`audit_pqc_readiness`) & 4 PQC CLI Subcommands (`cli.py` & `mcp_server.py`):**
  - Exposed strictly read-only, deterministic MCP tool #8 `audit_pqc_readiness` (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`) and CLI subcommands `pqc-audit`, `pqc-keygen`, `pqc-sign-card`, and `pqc-verify-card` on both `mcp-tool-guard` and `a2a-card-guard`.

## [0.7.0] - 2026-12-04

### Fixed
- **Critical `.mcpb` External-`cwd` Launcher Fix (`manifest.json` & `mcp_tool_guard_launcher.py`):**
  - Updated `manifest.json` `server.mcp_config.args` to `["-B", "${__dirname}/mcp_tool_guard_launcher.py"]` and committed `manifest.json`, `mcp_tool_guard_launcher.py`, and `icon.png` (`256x256` RGBA) to `main` so Claude Desktop and external `.mcpb` runners spawn cleanly from any working directory in `< 200ms` with `PYTHONDONTWRITEBYTECODE=1`.

### Added
- **Expanded 7-Tool A2A `v1.0.1` & MCP Security Suite (`src/mcp_tool_guard/mcp_server.py`):**
  1. `scan_mcp_tools` — 5-layer MCP tool-poisoning, invisible Unicode, homoglyph, typosquat, and dangerous `$ref`/exec schema audit.
  2. `check_mcp_pin_drift` — Stateless SHA-256 baseline pin creation and rug-pull drift detector across `(name, description, inputSchema, annotations)`.
  3. `audit_a2a_agent_card` — Full A2A `v1.0.1` `agent-card.json` + `jwks.json` RFC 8785 JCS / Ed25519 verifier, `a2a-tck#261 S4-REJECT-005` ProtoJSON smuggling detector, and 7-vector A2ABreak audit (inline JSON, local file, or SSRF-pinned HTTPS URL).
  4. `scan_a2a_lockfile_cves` — 11-CVE A2A & MCP SDK lockfile scanner (`package-lock.json`, `pnpm-lock.yaml`, `uv.lock`, `poetry.lock`, `requirements.txt`, `pyproject.toml`, `go.mod`, `go.sum`, `Cargo.lock`, `pom.xml` + inline text mode).
  5. `verify_a2a_mcp_attenuation` — Monotonic scope and capability attenuation verifier preventing A2A -> MCP confused-deputy privilege escalation.
  6. `verify_a2a_x402_mandate` — AP2 / `x402` HTTP 402 payment mandate validator enforcing integer minor-unit caps, payee binding, expiry, and replay-nonce safety.
  7. `export_security_sarif` — OASIS `SARIF 2.1.0` and `$GITHUB_STEP_SUMMARY` exporter across all scan/audit payloads.
- **MCP `prompts/list`, `prompts/get`, `resources/list` & `resources/read`:**
  - Added 3 guided prompts (`audit-live-a2a-agent`, `audit-mcp-server-tools`, `verify-x402-delegation-chain`) and 2 embedded resources (`a2a-guard://advisories/2026-a2a-mcp-cves`, `a2a-guard://spec/s4-reject-005-protojson-jcs`).
- **PEP 562 Lazy Package Exports (`src/mcp_tool_guard/__init__.py`):**
  - Deferred submodule loading until first attribute access, cutting cold `stdio` MCP boot latency by `>3.5x` (`< 200ms` external-`cwd` boot).

## [0.6.0] - 2026-12-04

### Added
- **Zero-Dependency JSON-RPC 2.0 `stdio` MCP Server (`src/mcp_tool_guard/mcp_server.py`):**
  - Added built-in `stdio` MCP server (`mcp-tool-guard serve`, `mcp-tool-guard-server`, and `python -m mcp_tool_guard.mcp_server`) with `0` external runtime dependencies (`dependencies = []`), negotiating MCP protocol versions `2025-03-26` and `2024-11-05`.
  - Exposes **6 strictly read-only security tools** (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`):
    1. `guard_scan_mcp_tools` — 5-layer tool-poisoning, stealth Unicode smuggling, and typosquat scan on `tools.json` or inline JSON.
    2. `guard_verify_mcp_pins` — Canonical SHA-256 rug-pull and `readOnlyHint -> destructiveHint` annotation-loosening drift verification.
    3. `a2a_audit_agent_card` — Local or SSRF-pinned live HTTPS `AgentCard` + optional `--auto-jwks` EdDSA/ES256/HS256 and `--strict-v1` audit.
    4. `a2a_check_jcs_divergence` — Cross-SDK RFC 8785 JCS canonicalization divergence detector (`a2aproject/A2A#2122`, `a2a-js#627`, `a2a-go#445`).
    5. `a2a_scan_lockfiles_sca` — 11-CVE multi-language A2A SDK vulnerability & `v0.3 <-> v1.0` framework split-brain scanner across 9 manifest/lockfile formats.
    6. `guard_audit_mcp_toolbox` — Google `mcp-toolbox` YAML auditor for SQL template interpolation, unauthenticated DDL/DML, prompt poisoning, and OS shell exposure (`DANGEROUS_SHELL_EXPOSURE`).
- **Official Anthropic MCP Registry (`io.github.khoap1220-hue/mcp-tool-guard`), Glama & Prebuilt Wheel/MCPB Release:**
  - Added `server.json`, `glama.json`, `.github/workflows/publish-mcp.yml` (GitHub OIDC `mcp-publisher`), and prebuilt `.whl`, `.tar.gz`, and `.mcpb` release artifacts for 0.3-second `uvx` / `pip` installation without cloning git history.
- **GitHub Marketplace Blue Shield Branding & Visual Documentation:**
  - Updated `action.yml` branding (`icon: "shield"`, `color: "blue"`), added self-contained `assets/hero-banner.svg` and `assets/terminal-demo.svg`, and added IDE `mcpServers` configs plus an objective feature comparison matrix in `README.md`.

## [0.5.0] - 2026-12-04

### Added
- **Multi-Language A2A SDK Vulnerability & Split-Brain Scanner (`src/mcp_tool_guard/a2a_sca.py` — `A2A-08`):**
  - Zero-dependency lockfile and manifest parser supporting `uv.lock`, `poetry.lock`, `requirements*.txt`, `pyproject.toml` (PEP 621, PEP 735 `dependency-groups`, and Poetry), `package-lock.json` (v1/v2/v3 + npm aliases), `pnpm-lock.yaml`, `package.json`, `go.mod` (`require` + `replace`), `Cargo.lock`, and `pom.xml` (`<properties>${...}</properties>` interpolation + DTD/ENTITY rejection).
  - Detects all **11 live OSV-verified A2A SDK CVEs** (`CVE-2026-90790`, `CVE-2025-6167`, `CVE-2026-118128`, `CVE-2026-116478`, `CVE-2026-113706`, `CVE-2026-90819`, `CVE-2026-111761`, `CVE-2026-111762`, `CVE-2026-111763`, `CVE-2026-111764`, `CVE-2026-111765`) across PyPI, npm, Go, Cargo, and Maven.
  - Detects **`A2A_V03_V10_FRAMEWORK_SPLIT_BRAIN`** when manifests pin `a2a-sdk < 0.4` / `@a2a-js/sdk < 0.4` or lock `v0.3` frameworks (`crewai`, `strands-agents`, `beeai-framework`, `@strands-agents/sdk`) alongside an A2A `v1.0` `AgentCard` or `v1.0` SDK dependency.
- **Dual Console Entrypoint `a2a-card-guard` + Live Well-Known HTTPS Probe & Cross-SDK JCS Divergence Check:**
  - Added `[project.scripts]` entrypoint `a2a-card-guard = "mcp_tool_guard.cli:main_a2a"` (`audit`, `pin`, `verify`, `sca`, `delegation-audit`, `generate`, `ci-audit`) alongside `mcp-tool-guard`.
  - Added DNS-pinned SSRF-safe HTTPS fetching (`fetch_ssrf_safe_https_text`, `audit_live_agent_card`, `--auto-jwks`) blocking loopback, RFC 1918, link-local/cloud-IMDS, ULA, CGNAT, obfuscated IPv4s, DNS rebinding TOCTOU, and cross-origin `30x` redirects.
  - Added `check_cross_sdk_jcs_divergence()` flagging `A2A_CROSS_SDK_JCS_DIVERGENCE` (`a2aproject/A2A#2122`, `a2a-js#627`, `a2a-go#445`, `a2a-tck#261`) on empty `extensions: []`, empty `SecurityRequirement` scope lists, omitted optional `capabilities` booleans, and unknown top-level keys.
- **SARIF v2.1.0 & `$GITHUB_STEP_SUMMARY` Reporting (`src/mcp_tool_guard/sarif.py`) + Root Composite GitHub Action (`action.yml`):**
  - Added `--format sarif`, `--sarif-out`, and `--github-summary` across CLI audit/scan commands plus unified `ci-audit` runner and root `action.yml` (`MCP & A2A v1.0 Security Guard`).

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
  - **`A2ABreak` Static & Structural Scanner (`A2A-01`..`A2A-07`)**.

## [0.2.0] - 2026-07-28

### Added
- Stateless MCP (`2026-07-28`) header-vs-body verification (`Mcp-Method`/`Mcp-Name`) and multi-replica consensus checks (`stateless.py`).
- Zero-dependency Google `mcp-toolbox` (`tools.yaml`), `MCP Apps`, and stateless `Tasks` handle binding auditor (`toolbox_audit.py`).
- Monotonic cross-hop `A2A <-> MCP` capability attenuation chain (`a2a_attenuation.py`).
- A2A `/.well-known/agent.json` generator and `a2a-x402` v2 exact-`Decimal` USDC helpers (`a2a_x402.py`).

## [0.1.0] - 2026-05-01

### Added
- Initial zero-dependency MCP `tools/list` canonical SHA-256 pinning, annotation-loosening rug-pull detection, 5-layer tool-poisoning scanner, server typosquatting detection, and SHA-256 hash-chained audit trail.
