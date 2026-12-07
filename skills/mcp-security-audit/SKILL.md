---
name: mcp-security-audit
description: Audit local AI coding-agent MCP configs (Claude Code, Claude Desktop, Cursor, Windsurf, VS Code, Antigravity, Gemini CLI), MCP server tools/list schemas, dependency lockfiles, and A2A v1.0.1 AgentCards offline for leaked API keys, unpinned npx/uvx rug-pulls, shell injection, over-privileged mounts, cleartext HTTP, Unicode/Trojan-Source smuggling, and prompt injection.
---

# MCP & AI Agent Security Audit (`mcp-tool-guard`)

Use this skill whenever the user asks to:
- Audit, harden, or review **MCP configurations** (`~/.cursor/mcp.json`, `.mcp.json`, `claude_desktop_config.json`, `.vscode/mcp.json`, `mcp_config.json`, `settings.json`).
- Check an **MCP server** or repository before installing, running, or publishing it.
- Detect **hardcoded API keys**, **unpinned `npx -y` / `uvx` packages**, **tool poisoning / prompt injection**, **Unicode Tag / BiDi smuggling**, or **rug-pull schema drift**.
- Verify **A2A `v1.0.1` `AgentCard`** signatures (Ed25519 / NIST FIPS 205 `SLH-DSA-SHA2-128f`), `x402` payment mandates, or SDK CVEs.

## Hard Safety Rules

1. **100% Offline Local Config Scanning:** Never upload local MCP config files or environment variables to external APIs. `mcp-tool-guard` runs locally on pure Python 3.10+ stdlib (`0` runtime dependencies, `0` bytes sent over network).
2. **Never Echo Raw Secrets:** Never print raw values from `env`, `headers`, or `args` directly with `cat` or `jq`. Always run `mcp-tool-guard` so credentials are deterministically masked (`sk-ant-****...`).

## Step 1 — Run Offline Local MCP Config Audit (`<50ms`)

Run `mcp-tool-guard` with zero installation via `uvx` (or `python -B -m mcp_tool_guard` if installed locally):

```bash
# Scan all local coding-agent MCP configs on macOS, Windows & Linux (0 network bytes)
uvx --from git+https://github.com/khoap1220-hue/mcp-tool-guard@v1.0.0 mcp-tool-guard

# Or scan a specific MCP config file and emit JSON / SARIF v2.1.0
uvx --from git+https://github.com/khoap1220-hue/mcp-tool-guard@v1.0.0 \
  mcp-tool-guard scan-local --config .mcp.json --json
```

### Interpreting & Fixing `MCP-LOCAL-001..006`

| Rule ID | Severity | Vulnerability | Exact Remediation |
| :--- | :---: | :--- | :--- |
| `MCP-LOCAL-001` | `CRITICAL` | Plaintext API key, bearer token, DB password URI, or PEM key in `env`, `headers`, or `args` | Move secret to OS keychain / shell env and reference `${ENV_VAR}` (or `${input:...}` in VS Code). |
| `MCP-LOCAL-002` | `HIGH` | Unpinned `npx -y <pkg>` or `uvx <pkg>` (or `@latest`) | Pin an exact version or digest (`npx -y @scope/pkg@1.2.3` or `uvx pkg==1.2.3`) to block supply-chain rug-pulls. |
| `MCP-LOCAL-003` | `CRITICAL` | Shell wrapper (`bash -c`, `sh -c`, `cmd /c`, `powershell -Command`) or `curl \| sh` | Invoke the binary directly in `"command"` with a discrete `"args"` array; remove shell wrappers. |
| `MCP-LOCAL-004` | `HIGH` | Over-privileged host mount (`/`, `C:\`, `$HOME`, `~/.ssh`, `~/.aws`) | Restrict `@modelcontextprotocol/server-filesystem` or Docker `-v` to a single workspace subdirectory. |
| `MCP-LOCAL-005` | `HIGH` | Unencrypted remote `http://` or `ws://` MCP endpoint (non-loopback) | Upgrade remote SSE / Streamable-HTTP transport to `https://` (or bind strictly to `127.0.0.1`). |
| `MCP-LOCAL-006` | `CRITICAL` | Hidden Unicode Tag (`U+E0000..U+E007F`), BiDi override, or typosquat package (`@modelcontextprotcol/...`) | Strip invisible characters and replace the package with the verified canonical npm/PyPI name + exact version. |

## Step 2 — Scan MCP Server Tool Schemas & Lock Baselines

When auditing an MCP server repository or `tools/list` export:

```bash
# 5-layer prompt-injection, Unicode Tag, homoglyph & typosquat scan
uvx --from git+https://github.com/khoap1220-hue/mcp-tool-guard@v1.0.0 \
  mcp-tool-guard scan tools.json --server my-mcp

# Pin canonical SHA-256 tool hashes & verify against annotation-loosening rug-pulls
uvx --from git+https://github.com/khoap1220-hue/mcp-tool-guard@v1.0.0 \
  mcp-tool-guard pin tools.json --server my-mcp -o mcp-pins.lock.json

uvx --from git+https://github.com/khoap1220-hue/mcp-tool-guard@v1.0.0 \
  mcp-tool-guard verify tools.json --server my-mcp -l mcp-pins.lock.json
```

## Step 3 — Add CI Protection & `MCP Guard: Verified` Badge

For MCP server repositories on GitHub, add zero-config CI verification in `.github/workflows/mcp-guard.yml`:

```yaml
name: MCP Guard
on: [push, pull_request]
jobs:
  mcp-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: khoap1220-hue/mcp-tool-guard@v1
```

Once CI passes with `0` findings (`Grade: A+`), add the verified badge to `README.md`:

```markdown
[![MCP Guard: Verified](https://img.shields.io/badge/MCP_Guard-Verified-00c853?logo=shield&logoColor=white)](https://github.com/khoap1220-hue/mcp-tool-guard)
```
