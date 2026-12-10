# mcp-tool-guard

**Catch leaked API keys, unpinned `npx -y` rug-pulls, shell injection, and tool poisoning across Claude Code, Cursor, Windsurf, Antigravity, and MCP servers — 100% offline in `<50ms` with zero runtime dependencies.**

[![PyPI: argonmesh-mcp-guard v1.0.0](https://img.shields.io/pypi/v/argonmesh-mcp-guard?style=flat-square&color=2563eb)](https://pypi.org/project/argonmesh-mcp-guard/)
[![License: MIT](https://img.shields.io/badge/License-MIT-475569?style=flat-square)](LICENSE)
[![Zero Runtime Deps](https://img.shields.io/badge/Runtime_Deps-0_(Pure_Python_Stdlib)-0f766e?style=flat-square)](#architecture)
[![240+ Tests](https://img.shields.io/badge/Tests-244_Passing-16a34a?style=flat-square)](https://github.com/khoap1220-hue/mcp-tool-guard/actions/workflows/ci.yml)
[![MCP Guard: Verified](https://img.shields.io/badge/MCP_Guard-Verified-00c853?logo=shield&logoColor=white)](https://github.com/khoap1220-hue/mcp-tool-guard)
[![Sponsor](https://img.shields.io/badge/%E2%99%A5-Sponsor-ea4aaa?style=flat-square)](https://khoaphan.dev/services/)

**English** | [简体中文](README.zh-CN.md) | [日本語](README.ja.md) | [Tiếng Việt](README.vi.md)

<p align="center">
  <img src="assets/local-scan-demo.svg" alt="mcp-tool-guard v1.0.0 — 14ms offline local AI config security scan" width="900" />
</p>

## 3-Second Quickstart

```bash
# 1. Install from PyPI (exposes `argonmesh-mcp-guard`, `mcp-tool-guard`, `a2a-card-guard`, `mcp-tool-guard-server`)
pip install argonmesh-mcp-guard

# 2. Scan all local AI coding-agent MCP configs offline right now (0 bytes sent over network)
argonmesh-mcp-guard
# Or zero-install via uvx (pinned to v1.0.0 on PyPI):
uvx --from argonmesh-mcp-guard==1.0.0 mcp-tool-guard

# 3. Install the Agent Skill in Claude Code, Cursor, Antigravity, Codex, Windsurf & Gemini CLI
npx skills@latest add khoap1220-hue/mcp-tool-guard
```

- **Browser Zero-Install Scanner & Live Conformance Suite:** [https://khoaphan.dev/mcp/](https://khoaphan.dev/mcp/)
- **3-Line GitHub Action (Zero Required Inputs + Verified README Badge):**
  ```yaml
  - uses: actions/checkout@v4
  - uses: khoap1220-hue/mcp-tool-guard@v1
  ```

---

## Why Teams & Solo Builders Run `mcp-tool-guard`

| Attack / Failure Surface | ❌ Without `mcp-tool-guard` | ✅ With `mcp-tool-guard v1.0.0` |
| :--- | :--- | :--- |
| **Plaintext API keys in `mcp.json`** | `sk-ant-...`, `ghp_...`, and DB passwords sit unencrypted in `~/.cursor/mcp.json` or get committed in `.mcp.json` | Caught offline in `<15ms` (`MCP-LOCAL-001`), **strictly masked (`sk-ant-****c6Df`)** across terminal, JSON & SARIF |
| **Unpinned `npx -y` / `uvx` servers** | Every IDE restart pulls mutable `@latest` from npm/PyPI — one compromised maintainer account hijacks your workstation | Flags every unpinned `npx` / `uvx` / `pnpm dlx` package (`MCP-LOCAL-002`) with exact `@x.y.z` remediation |
| **Shell wrappers & `curl \| sh` hooks** | Copy-pasted `bash -c` / `powershell -Command` configs enable command injection via workspace paths | Detects shell wrappers & remote pipe execution (`MCP-LOCAL-003`) before any server spawns |
| **Root `/` or `~/.ssh` filesystem mounts** | `@modelcontextprotocol/server-filesystem /` exposes SSH keys, `.aws` credentials, and browser profiles to prompt injection | Flags root, `$HOME`, and credential mounts (`MCP-LOCAL-004`) while allowing scoped project folders |
| **Cleartext remote HTTP & Trojan Unicode** | Remote `http://` SSE leaks prompts/tokens; invisible Unicode Tags (`U+E0000`) & typosquats (`@modelcontextprotcol/...`) slip past code review | Flags non-loopback `http://` (`MCP-LOCAL-005`), BiDi/Tag smuggling & typosquats (`MCP-LOCAL-006`) + 5-layer tool-poisoning scan |
| **Silent post-approval tool rug-pulls** | An MCP server flips `readOnlyHint: true -> destructiveHint: true` after initial user approval | Canonical SHA-256 lockfile (`pin` / `verify`) blocks drift (exit code `2`) with field-by-field audit logs |

---

## Local AI Coding-Agent Config Scanner (`mcp-tool-guard` / `scan-local`)

Running `argonmesh-mcp-guard` or `mcp-tool-guard` with **zero arguments** (or `mcp-tool-guard local`, `mcp-tool-guard scan-local`, `python -m mcp_tool_guard`) automatically discovers and audits local MCP configs across **macOS, Windows, and Linux** with **zero network calls**:

- **Claude Code:** `~/.claude.json` (including nested `projects[*].mcpServers`), `.mcp.json`
- **Claude Desktop:** `%APPDATA%/Claude/claude_desktop_config.json`, `~/Library/Application Support/Claude/claude_desktop_config.json`, `~/.config/Claude/claude_desktop_config.json`
- **Cursor:** `~/.cursor/mcp.json`, `.cursor/mcp.json`
- **Windsurf:** `~/.codeium/windsurf/mcp_config.json`
- **VS Code / GitHub Copilot:** `.vscode/mcp.json` (full JSONC `//` comments & trailing-comma support)
- **Gemini CLI & Antigravity:** `~/.gemini/settings.json`, `~/.gemini/antigravity/mcp_config.json`

```bash
# Auto-discover and score all local MCP configs (Grade: A+ .. F)
mcp-tool-guard

# Audit a custom config file or export machine-readable JSON / GitHub SARIF v2.1.0
mcp-tool-guard scan-local --config path/to/mcp.json
mcp-tool-guard scan-local --json
mcp-tool-guard scan-local --sarif > local-mcp.sarif
```

---

## Zero-Config GitHub Action & `MCP Guard: Verified` Badge (`action.yml`)

Add `khoap1220-hue/mcp-tool-guard@v1` to any MCP server or AI agent repository with **zero required inputs**. It automatically scans repository MCP configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`), dependency lockfiles (`11` A2A/MCP SDK CVEs), and optional `tools.json` / `agent-card.json` files, writes a Markdown scorecard to `$GITHUB_STEP_SUMMARY`, and outputs your Verified Badge:

```yaml
name: MCP Security Guard
on: [push, pull_request]

jobs:
  mcp-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: khoap1220-hue/mcp-tool-guard@v1
```

Once your workflow passes, add the badge to your `README.md`:

```markdown
[![MCP Guard: Verified](https://img.shields.io/badge/MCP_Guard-Verified-00c853?logo=shield&logoColor=white)](https://github.com/khoap1220-hue/mcp-tool-guard)
```

For advanced A2A `v1.0.1` + SARIF Code Scanning pipelines:

```yaml
- uses: khoap1220-hue/mcp-tool-guard@v1
  with:
    agent-card: .well-known/agent-card.json
    jwks: .well-known/jwks.json
    mcp-config: examples/tools_v1.json
    sarif-output: mcp-tool-guard.sarif
```

---

## 1-Click `.mcpb` Desktop Bundle & 8-Tool `stdio` MCP Server

<p align="center">
  <img src="assets/hero-banner.svg" alt="mcp-tool-guard &amp; a2a-card-guard v1.0.0 architecture banner" width="900" />
</p>

Registered on the **Official Anthropic MCP Registry** (`io.github.khoap1220-hue/mcp-tool-guard`) and **Glama**:
- **Claude Desktop 1-Click `.mcpb`:** Download [`mcp-tool-guard.mcpb`](https://github.com/khoap1220-hue/mcp-tool-guard/releases/latest/download/mcp-tool-guard.mcpb) (`<200ms` zero-dep boot, `256x256` icon).
- **Pinned IDE `mcpServers` Config (`.mcp.json`, `~/.cursor/mcp.json`, `claude_desktop_config.json`):**

```json
{
  "mcpServers": {
    "mcp-tool-guard": {
      "command": "uvx",
      "args": [
        "--from",
        "argonmesh-mcp-guard==1.0.0",
        "mcp-tool-guard-server"
      ]
    }
  }
}
```

| MCP Tool | Scope | `openWorldHint` | What It Verifies |
| :--- | :--- | :---: | :--- |
| `scan_mcp_tools` | MCP `tools/list` | `false` | 5-layer prompt injection, invisible Unicode Tags, homoglyphs, typosquats & dangerous `$ref`/exec schemas |
| `check_mcp_pin_drift` | Stateless Pin / Lockfile | `false` | Stateless SHA-256 baseline pin creation & rug-pull drift across `(name, description, inputSchema, annotations)` |
| `audit_a2a_agent_card` | A2A `v1.0.1` Card | `true` | Inline JSON, local file, or SSRF-pinned HTTPS origin + `jwks.json` Ed25519/SLH-DSA/JCS, `S4-REJECT-005` & 7-vector A2ABreak |
| `scan_a2a_lockfile_cves` | 10 Lockfile Formats | `false` | 11 A2A & MCP SDK CVEs (`package-lock.json`, `pnpm-lock.yaml`, `uv.lock`, `poetry.lock`, `requirements.txt`, `go.sum`, `Cargo.lock`, `pom.xml`) |
| `verify_a2a_mcp_attenuation` | A2A -> MCP Hops | `false` | Monotonic scope & capability attenuation verifier blocking confused-deputy privilege escalation |
| `verify_a2a_x402_mandate` | AP2 / `x402` v2 | `false` | HTTP 402 payment mandate validator enforcing integer minor-unit caps, payee binding, expiry & replay-nonce safety |
| `export_security_sarif` | GitHub Code Scanning | `false` | Converts scan/audit findings into OASIS `SARIF 2.1.0` JSON + `$GITHUB_STEP_SUMMARY` Markdown |
| `audit_pqc_readiness` | Post-Quantum (FIPS 205) | `false` | Gidney-2025 RSA (`<1M` noisy qubits), Shor ECC, Grover bounds, EU NIS2 / CNSA 2.0 & pure-stdlib `SLH-DSA-SHA2-128f` Dual-Hybrid JWS |

---

## Enterprise, NIST FIPS 205 Post-Quantum & A2A `v1.0.1` Guardrails

<p align="center">
  <img src="assets/terminal-demo.svg" alt="a2a-card-guard &amp; pqc-audit live terminal demo" width="880" />
</p>

Bit-exact **NIST FIPS 205 `SLH-DSA-SHA2-128f`** (`keygen`, `sign`, `verify` — verified against official NIST ACVP vectors), RFC 8785 JCS canonicalization, cross-SDK ProtoJSON/JCS divergence checks (`a2aproject/A2A#2122`, `a2a-tck#261` `S4-REJECT-005`), SSRF-pinned HTTPS fetching, monotonic A2A -> MCP capability attenuation, and `x402` v2 integer minor-unit spend caps all run on **100% Python stdlib** (`dependencies = []`):

```bash
# MCP tools/list pinning, rug-pull drift verification & 5-layer poisoning scan
mcp-tool-guard pin examples/tools_v1.json --server analytics-mcp -o pins.lock.json
mcp-tool-guard verify examples/tools_v2_rugpull.json --server analytics-mcp -l pins.lock.json --sarif-out drift.sarif
mcp-tool-guard scan examples/tools_v1.json --server analytics-mcp
mcp-tool-guard audit-toolbox examples/mcp_toolbox_sample.yaml --sarif

# Live A2A v1.0.1 AgentCard + JWKS Ed25519 / SLH-DSA & 11-CVE Lockfile SCA
a2a-card-guard audit https://khoaphan.dev --auto-jwks --strict-v1
a2a-card-guard sca . --agent-card examples/agent_card_v1.json --json
a2a-card-guard delegation-audit examples/a2a_delegation_escalation.json --sarif

# Post-Quantum (NIST FIPS 205 SLH-DSA-SHA2-128f) Keygen, Dual-Hybrid Signing & NIS2/CNSA 2.0 Audit
mcp-tool-guard pqc-keygen --kid a2a-slh-dsa-v1 --sk-out slh.key --jwks-out jwks.json
mcp-tool-guard pqc-sign-card examples/agent_card_v1.json --sk-file slh.key --kid a2a-slh-dsa-v1 -o signed_card.json
mcp-tool-guard pqc-verify-card signed_card.json --jwks jwks.json
mcp-tool-guard pqc-audit signed_card.json --jwks jwks.json
```

### Ground-Truth A2A SDK CVE Coverage (`a2a-sca` / `A2A-08`)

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

## Architecture

```text
src/mcp_tool_guard/
├── local_config_auditor.py # Offline <50ms Claude/Cursor/Windsurf/VSCode/Antigravity MCP scanner (MCP-LOCAL-001..006)
├── scanner.py              # 5-layer prompt-injection & Unicode homoglyph/Tag smuggling scanner
├── guard.py                # Stateful MCPToolGuard, SHA-256 lockfile I/O & separation-of-duties drift review
├── policy.py               # Monotonic annotation guardrails & HIGH-severity annotation loosening detector
├── typosquat.py            # Damerau-Levenshtein edit-distance-1 & confusable server spoof detector
├── stateless.py            # Stateless MCP 2026-07-28 header-body verifier & multi-replica consensus detector
├── toolbox_audit.py        # Zero-dep Google mcp-toolbox tools.yaml, shell/SQL, MCP Apps & Tasks auditor
├── a2a_guard.py            # A2A v1.0.1 JCS/JWS verifier, SSRF-pinned URL probe, JCS divergence & A2ABreak
├── a2a_sca.py              # Zero-dep 10-manifest A2A SDK CVE & v0.3/v1.0 framework split-brain scanner
├── a2a_attenuation.py      # Cryptographically linked monotonic A2A <-> MCP capability attenuation chain
├── a2a_x402.py             # A2A v1.0.1 /.well-known/agent-card.json generator & exact-Decimal x402 v2 guard
├── pqc_guard.py            # Pure-stdlib NIST FIPS 205 SLH-DSA-SHA2-128f & Gidney-2025/NIS2 PQC auditor
├── sarif.py                # OASIS SARIF v2.1.0, Verified Badge & $GITHUB_STEP_SUMMARY Markdown formatter
├── mcp_server.py           # Zero-dep JSON-RPC 2.0 stdio MCP server (8 read-only tools, 3 prompts, 2 resources)
└── cli.py                  # Zero-dep CLIs (`argonmesh-mcp-guard`, `mcp-tool-guard`, `a2a-card-guard`, `mcp-tool-guard-server`)
```

## License

MIT — see [LICENSE](LICENSE).

---

Maintained by Khoa Phan as part of an open-core A2A engineering practice (100% written asynchronous execution via GitHub Specs/PRs and Email, zero live meetings). For teams needing production remediation, custom A2A `v0.3 -> v1.0` migration adapters, or formal security sign-off, see [khoaphan.dev/mcp/](https://khoaphan.dev/mcp/).
