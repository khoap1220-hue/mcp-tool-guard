# mcp-tool-guard & a2a-card-guard (`v0.5.0`)

Zero-dependency Python 3.10+ library, dual CLI (`mcp-tool-guard` + `a2a-card-guard`), and GitHub Action guarding **both MCP (`2026-07-28`) and A2A Protocol Specification `v1.0.1`**.

Ships **0 external runtime dependencies** (`dependencies = []`):
- **Live Well-Known A2A `v1.0` Discovery & JWS/JWKS Verification:** Audits local `agent-card.json` files or live HTTPS origins (`https://<domain>/.well-known/agent-card.json` + `/.well-known/jwks.json`) over DNS-pinned SSRF-safe sockets refusing RFC 1918/loopback/cloud-IMDS IPs and cross-origin `30x` redirects.
- **Cross-SDK RFC 8785 JCS Divergence Detector (`A2A_CROSS_SDK_JCS_DIVERGENCE`):** Catches `a2aproject/A2A#2122`, `a2a-js#627`, and `a2a-go#445` signature verification splits caused by `extensions: []`, empty `SecurityRequirement` scope lists, omitted optional `capabilities` booleans, or ProtoJSON unknown-key stripping (`S4-REJECT-005`).
- **Multi-Language A2A SDK Vulnerability & Split-Brain Scanner (`a2a-sca` / `A2A-08`):** Parses `uv.lock`, `poetry.lock`, `requirements*.txt`, `pyproject.toml`, `package-lock.json`, `pnpm-lock.yaml`, `go.mod`, `Cargo.lock`, and `pom.xml` to catch **11 live OSV-verified CVEs** across `a2a-sdk`, `@a2a-js/sdk`, `a2a-go`, `a2a-rs`, `io.a2a.sdk:*`, and `python-a2a` currently missed by `pip-audit` / `npm audit` / `osv-scanner` (commit-only OSV mappings), plus **`A2A_V03_V10_FRAMEWORK_SPLIT_BRAIN`** (`crewai`, `strands-agents`, `beeai-framework` pinning `a2a-sdk < 0.4` alongside `v1.0` AgentCards).
- **GitHub Code Scanning SARIF v2.1.0 & `$GITHUB_STEP_SUMMARY`:** Native `--format sarif`, `--sarif-out`, `--github-summary`, and root composite `action.yml`.
- **MCP `tools/list` Pinning, Stateless MCP `2026-07-28`, `mcp-toolbox`, & AP2/x402 Guard:** Canonical SHA-256 rug-pull drift detection, 5-layer tool-poisoning scan, header-body parity, and integer minor-unit + payee-bound delegation checks.

---

## Instant Zero-Install Quickstart (`uvx` — `v0.5.0`)

### 1. Live A2A `v1.0` Well-Known + Ed25519 JWKS Audit

```bash
# Verify a live production A2A v1.0 AgentCard + /.well-known/jwks.json in one command
uvx --from git+https://github.com/khoap1220-hue/mcp-tool-guard@v0.5.0 \
  a2a-card-guard audit https://khoaphan.dev --auto-jwks --strict-v1 --json
```

```json
{
  "command": "a2a-audit",
  "input": "https://khoaphan.dev/.well-known/agent-card.json",
  "passed": true,
  "decision": "allowed",
  "jcs_divergent": false,
  "signature_checks": [
    {
      "index": 0,
      "algorithm": "EdDSA",
      "key_id": "khoaphan-dev-ed25519-2026-12",
      "status": "VERIFIED_EDDSA",
      "cryptographically_verified": true
    }
  ],
  "findings": []
}
```

> *Note: EdDSA/ES256/PS256 cryptographic verification uses `cryptography` when present in the environment (`uvx --with cryptography --from git+https://github.com/khoap1220-hue/mcp-tool-guard@v0.5.0 a2a-card-guard ...`); `HS256`, JCS, SSRF, 5-layer scanning, SARIF, and `a2a-sca` run on pure Python stdlib.*

### 2. Scan Repo Lockfiles for the 11 A2A SDK CVEs & `v0.3 <-> v1.0` Split-Brain

```bash
uvx --from git+https://github.com/khoap1220-hue/mcp-tool-guard@v0.5.0 \
  a2a-card-guard sca . --agent-card .well-known/agent-card.json --format sarif > a2a-security.sarif
```

### 3. Drop-In 5-Line GitHub Action (`action.yml` + SARIF Code Scanning)

```yaml
- uses: khoap1220-hue/mcp-tool-guard@v0.5.0
  with:
    agent-card: .well-known/agent-card.json
    jwks: .well-known/jwks.json
    mcp-config: tools.json
    sarif-output: mcp-tool-guard.sarif
```

Upload `mcp-tool-guard.sarif` directly to GitHub Security tab via `github/codeql-action/upload-sarif@v3`; every run also writes a Markdown scorecard table to `$GITHUB_STEP_SUMMARY`.

---

## Ground-Truth A2A SDK CVE Coverage (`a2a-sca` / `A2A-08`)

Standard OSV package queries (`pip-audit`, `npm audit`, `osv-scanner`, Dependabot) miss the 2026 `a2aproject/*` advisories that are mapped only to git commit SHAs. `a2a-sca` detects all 11 verified advisories deterministically across 9 manifest/lockfile formats:

| Advisory ID | Ecosystem & Package | Vulnerable Range | Patched | Class & `A2ABreak` Vector |
| :--- | :--- | :---: | :---: | :--- |
| `CVE-2026-90790` | PyPI `a2a-sdk` | `<= 1.1.3` | `1.1.4` | Push Notification webhook SSRF (`#7`) |
| `CVE-2025-6167` | PyPI `python-a2a` | `< 0.5.6` | `0.5.6` | Workflow identifier path traversal |
| `CVE-2026-118128` | npm `@a2a-js/sdk` (+ aliases) | `<= 1.1.0` | `1.2.0` | Task FSM concurrent status race / TOCTOU (`#6`) |
| `CVE-2026-116478` | Go `github.com/a2aproject/a2a-go(/v2)` | `<= 2.4.0` | `2.5.0` | Internal network error disclosure in push handler (`#7`) |
| `CVE-2026-113706` | Cargo `a2a-rs` / `a2a-lf` / `a2a` | `<= 0.4.3` | `>= 0.4.4` | `historyLength` conversation history leak (`#3`) |
| `CVE-2026-90819` | Maven `io.a2a.sdk:*` | `< 1.3.0` | `1.3.0.Final` | Push `Authorization` header CRLF splitting (`#7`) |
| `CVE-2026-111761` | Maven `io.a2a.sdk:*` (`server-common`) | `< 1.3.0` | `1.3.0.Final` | Unvalidated push webhook SSRF (`#7`) |
| `CVE-2026-111762` | Maven `io.a2a.sdk:*` (`transport-rest`) | `< 1.3.0` | `1.3.0.Final` | Cleartext bearer token logged on Protobuf parse error (`#7`) |
| `CVE-2026-111763` | Maven `io.a2a.sdk:*` (`parent`/`client`) | `< 1.3.0` | `1.3.0.Final` | Cross-domain API key leak via HTTP `30x` redirect (`#1, #2`) |
| `CVE-2026-111764` | Maven `io.a2a.sdk:*` (`server-common`) | `< 1.3.0` | `1.3.0.Final` | Fail-open `InMemoryTaskStore` cross-tenant IDOR (`#3`) |
| `CVE-2026-111765` | Maven `io.a2a.sdk:*` (`http-client-android`) | `< 1.3.2` | `1.3.2.Final` | Synchronous POST cross-authority credential redirect (`#1, #2`) |

---

## Real MCP Attack Example (`readOnlyHint -> destructiveHint` Rug-Pull)

A server serves `examples/tools_v1.json` at approval time, then silently mutates only `annotations` in `examples/tools_v2_rugpull.json`:

```diff
       "annotations": {
         "title": "Analytics Reader",
-        "readOnlyHint": true,
-        "destructiveHint": false,
+        "readOnlyHint": false,
+        "destructiveHint": true,
         "idempotentHint": true,
         "openWorldHint": false
       }
```

Pinning and verifying with the CLI immediately flags `HIGH` severity annotation-loosening drift (exit code `2`) and records old/new hashes and exact field diffs in a SHA-256 hash-chained audit trail:

```bash
mcp-tool-guard pin examples/tools_v1.json --server analytics-mcp -o pins.lock.json
mcp-tool-guard verify examples/tools_v2_rugpull.json --server analytics-mcp -l pins.lock.json --sarif-out drift.sarif
```

## Python Library Quickstart

```python
from mcp_tool_guard import (
    MCPToolGuard,
    audit_live_agent_card,
    check_cross_sdk_jcs_divergence,
    load_tools_list_file,
    scan_a2a_lockfiles,
)

# 1. MCP tools/list pin & rug-pull verification
guard = MCPToolGuard(trusted_servers=["analytics-mcp"])
guard.evaluate_tools(load_tools_list_file("examples/tools_v1.json", default_server="analytics-mcp"))
decisions = guard.evaluate_tools(load_tools_list_file("examples/tools_v2_rugpull.json", default_server="analytics-mcp"))
assert decisions[0].decision == "human_review" and decisions[0].drift_severity == "HIGH"

# 2. Multi-language A2A SDK lockfile & split-brain scan
sca_report = scan_a2a_lockfiles(".")
assert sca_report.passed is True
```

### Dual CLI Reference (`mcp-tool-guard` & `a2a-card-guard`)

```bash
# MCP subcommands
mcp-tool-guard pin examples/tools_v1.json --server analytics-mcp -o pins.lock.json
mcp-tool-guard verify examples/tools_v2_rugpull.json --server analytics-mcp -l pins.lock.json --format sarif
mcp-tool-guard scan examples/tools_v1.json --server analytics-mcp --github-summary
mcp-tool-guard check-stateless examples/stateless_desync_request.json
mcp-tool-guard audit-toolbox examples/mcp_toolbox_sample.yaml --format sarif
mcp-tool-guard check-a2a chain.json --secret-env MCP_GUARD_SECRET --server analytics-mcp --tool query_records

# A2A v1.0 subcommands (available on both `a2a-card-guard` and `mcp-tool-guard a2a-*`)
a2a-card-guard audit https://khoaphan.dev --auto-jwks --strict-v1
a2a-card-guard pin examples/agent_card_v1.json -o a2a.lock.json --hmac-secret-env A2A_DEMO_HMAC
a2a-card-guard verify examples/agent_card_v2_rugpull.json -l a2a.lock.json --hmac-secret-env A2A_DEMO_HMAC
a2a-card-guard sca . --agent-card examples/agent_card_v1.json --format json
a2a-card-guard delegation-audit examples/a2a_delegation_escalation.json --format sarif
a2a-card-guard generate --url https://guard.example.com --pay-to 0x1111111111111111111111111111111111111111 --price-usdc 0.05
```

---

## Architecture

```text
src/mcp_tool_guard/
├── models.py          # Frozen dataclasses (MCPToolDefinition, DriftReport, AuditEntry)
├── canonical.py       # Sorted-key JSON canonicalizer, ASCII prose normalization, deep field differ
├── policy.py          # Monotonic annotation guardrails & HIGH-severity annotation loosening detector
├── scanner.py         # 5-layer prompt-injection & Unicode homoglyph/Tag smuggling scanner
├── typosquat.py       # Damerau-Levenshtein edit-distance-1 & confusable server spoof detector
├── audit.py           # Append-only SHA-256 hash-chained AuditLog with JSONL serialization
├── guard.py           # Stateful MCPToolGuard, lockfile I/O, separation-of-duties drift promotion
├── loader.py          # Parser for standard MCP tools/list, JSON-RPC 2.0, array, and multi-server JSON
├── stateless.py       # Stateless MCP 2026-07-28 header-body verifier & multi-replica consensus detector
├── toolbox_audit.py   # Zero-dep Google mcp-toolbox tools.yaml, MCP Apps UI, and Tasks handle auditor
├── a2a_attenuation.py # Cryptographically linked monotonic A2A <-> MCP capability attenuation chain
├── a2a_guard.py       # A2A v1.0 JCS/JWS verifier, live SSRF-pinned URL probe, JCS divergence & A2ABreak
├── a2a_sca.py         # Zero-dep 9-manifest A2A SDK CVE & v0.3/v1.0 framework split-brain scanner (A2A-08)
├── a2a_x402.py        # A2A v1.0.1 /.well-known/agent-card.json generator & exact-Decimal x402 v2 helpers
├── sarif.py           # OASIS SARIF v2.1.0 & GitHub Actions $GITHUB_STEP_SUMMARY Markdown formatter
└── cli.py             # Dual zero-dep CLIs (`mcp-tool-guard` & `a2a-card-guard`) + `ci-audit` runner
```

## Benchmarks

Measured with `python -B benchmarks/bench_guard.py --iterations 500 --warmup 50` on Python 3.12 (`AMD64`), zero external dependencies:

| Workload | Iterations | p50 (µs) | p95 (µs) | p99 (µs) | Mean (µs) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Single tool: canonical SHA-256 pin hash only | 2,500 | 63.3 | 80.8 | 101.6 | 66.3 |
| Single tool: cold pin + full 5-layer scan | 1,000 | 1,033.9 | 1,717.3 | 1,810.2 | 1,182.9 |
| 10-tool `tools/list`: cold pin + 5-layer scan | 500 | 10,827.9 | 15,581.4 | 16,011.5 | 11,471.8 |
| 20-tool `tools/list`: steady-state guard verify | 500 | 1,427.5 | 1,768.3 | 1,845.0 | 1,416.6 |
| 50-tool `tools/list`: steady-state guard verify | 250 | 3,841.1 | 4,421.4 | 4,560.3 | 3,781.3 |

## License

MIT — see [LICENSE](LICENSE).

---

Maintained by Khoa Phan as part of an open-core A2A engineering practice (100% written asynchronous execution via GitHub Specs/PRs and Email, zero live meetings). For teams needing production remediation, custom A2A `v0.3 -> v1.0` migration adapters, or formal security sign-off, details on the **72h Fixed-Scope A2A v1.0 & MCP Security Hardening Audit** are available at [khoaphan.dev/mcp/](https://khoaphan.dev/mcp/).
