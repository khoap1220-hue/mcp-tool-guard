---
name: mcp-tool-guard
description: Audit local AI coding-agent MCP configs (Claude Code, Claude Desktop, Cursor, Windsurf, VS Code, Antigravity, Gemini CLI), MCP server tools/list schemas, dependency lockfiles, and A2A v1.0.1 AgentCards offline for leaked API keys, unpinned npx/uvx rug-pulls, shell injection, over-privileged mounts, cleartext HTTP, Unicode/Trojan-Source smuggling, and prompt injection.
---

# MCP Tool Guard — Multi-Agent Security Audit Skill

Install in 3 seconds across Claude Code, Cursor, Antigravity, Codex, Windsurf, and Gemini CLI:

```bash
npx skills@latest add khoap1220-hue/mcp-tool-guard
```

## When to Activate

Activate this skill whenever you need to:
1. Audit local coding-agent MCP configuration files (`~/.cursor/mcp.json`, `.mcp.json`, `claude_desktop_config.json`, `.vscode/mcp.json`, `~/.codeium/windsurf/mcp_config.json`, `~/.gemini/antigravity/mcp_config.json`).
2. Vet a third-party MCP server before adding it to an IDE or agent workflow.
3. Scan MCP `tools/list` schemas for 5-layer prompt injection, invisible Unicode Tag smuggling (`U+E0000..U+E007F`), or `readOnlyHint -> destructiveHint` rug-pulls.
4. Audit A2A `v1.0.1` `/.well-known/agent-card.json` JCS/JWKS signatures (including pure-stdlib NIST FIPS 205 `SLH-DSA-SHA2-128f`) or multi-language lockfiles for A2A/MCP SDK CVEs.

## Workflow (`100%` Offline, Zero Secret Leakage)

1. **Never print raw config files** with `cat` — run `mcp-tool-guard` so all API keys and DB passwords are automatically masked (`sk-ant-****...`):
   ```bash
   uvx --from git+https://github.com/khoap1220-hue/mcp-tool-guard@v1.0.0 mcp-tool-guard
   ```
2. **Inspect the scorecard (`Grade: A+ .. F`) and remediate any `MCP-LOCAL-001..006` findings:**
   - `MCP-LOCAL-001` (`CRITICAL`): Replace hardcoded secrets in `env`/`headers`/`args` with `${ENV_VAR}` or OS keychain references.
   - `MCP-LOCAL-002` (`HIGH`): Pin exact versions on `npx -y @scope/pkg@x.y.z` and `uvx pkg==x.y.z`.
   - `MCP-LOCAL-003` (`CRITICAL`): Remove `bash -c` / `sh -c` / `cmd /c` / `powershell -Command` wrappers and `curl | sh` pipes; invoke the binary directly.
   - `MCP-LOCAL-004` (`HIGH`): Scope filesystem mounts to a project subfolder instead of `/`, `C:\`, `$HOME`, or `~/.ssh`.
   - `MCP-LOCAL-005` (`HIGH`): Replace non-loopback `http://` / `ws://` endpoints with `https://` / `wss://`.
   - `MCP-LOCAL-006` (`CRITICAL`): Strip hidden Unicode Tag / BiDi Trojan-Source characters and fix typosquatted package names (`@modelcontextprotcol/...` -> `@modelcontextprotocol/...`).
3. **Re-run `mcp-tool-guard`** to confirm `0` findings and **`Grade: A+`**.

For full CLI subcommands (`scan`, `pin`, `verify`, `a2a-audit`, `a2a-sca`, `pqc-audit`, `serve`), see [`skills/mcp-security-audit/SKILL.md`](skills/mcp-security-audit/SKILL.md) and [`README.md`](README.md).
