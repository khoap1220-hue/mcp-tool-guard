# mcp-tool-guard

**在 `<50ms` 内 100% 离线检测 Claude Code、Cursor、Windsurf、Antigravity 与 MCP Server 中的明文 API 密钥泄露、未锁定版本的 `npx -y` 供应链投毒、Shell 命令注入与提示词投毒 —— 零运行时依赖（纯 Python 标准库）。**

[![License: MIT](https://img.shields.io/badge/License-MIT-475569?style=flat-square)](LICENSE)
[![Zero Runtime Deps](https://img.shields.io/badge/Runtime_Deps-0_(Pure_Python_Stdlib)-0f766e?style=flat-square)](#架构概览)
[![240+ Tests](https://img.shields.io/badge/Tests-244_Passing-16a34a?style=flat-square)](https://github.com/khoap1220-hue/mcp-tool-guard/actions/workflows/ci.yml)
[![MCP Guard: Verified](https://img.shields.io/badge/MCP_Guard-Verified-00c853?logo=shield&logoColor=white)](https://github.com/khoap1220-hue/mcp-tool-guard)
[![Sponsor](https://img.shields.io/badge/%E2%99%A5-Sponsor-ea4aaa?style=flat-square)](https://khoaphan.dev/services/)

[English](README.md) | **简体中文** | [日本語](README.ja.md) | [Tiếng Việt](README.vi.md)

<p align="center">
  <img src="assets/local-scan-demo.svg" alt="mcp-tool-guard v1.0.0 — 14ms 离线本地 AI 配置安全扫描演示" width="900" />
</p>

## 3 秒快速上手

```bash
# 1. 一键安装多智能体安全审计 Skill（支持 Claude Code、Cursor、Antigravity、Codex、Windsurf、Gemini CLI）
npx skills@latest add khoap1220-hue/mcp-tool-guard

# 2. 立即离线扫描本机所有 AI 编程助手的 MCP 配置文件（0 字节网络外发，密钥自动脱敏）
uvx --from https://github.com/khoap1220-hue/mcp-tool-guard/releases/latest/download/mcp_tool_guard-1.0.0-py3-none-any.whl mcp-tool-guard
# 或直接从 Git 运行：uvx --from git+https://github.com/khoap1220-hue/mcp-tool-guard mcp-tool-guard
```

- **浏览器零安装在线检测器：** [https://khoaphan.dev/mcp/](https://khoaphan.dev/mcp/)
- **3 行接入 GitHub Action（零必填参数 + 自动输出 `MCP Guard: Verified` 徽章）：**
  ```yaml
  - uses: actions/checkout@v4
  - uses: khoap1220-hue/mcp-tool-guard@v1
  ```

---

## 为什么使用 `mcp-tool-guard`？

| 真实安全风险 | ❌ 未使用 `mcp-tool-guard` | ✅ 使用 `mcp-tool-guard v1.0.0` |
| :--- | :--- | :--- |
| **`mcp.json` 中的明文密钥** | `sk-ant-...`、`ghp_...` 或数据库密码明文保存在 `~/.cursor/mcp.json` 或误提交至 `.mcp.json` | `<15ms` 离线检出（`MCP-LOCAL-001`），终端 / JSON / SARIF 全链路**强制脱敏（`sk-ant-****c6Df`）** |
| **未锁版本的 `npx -y` / `uvx`** | 每次重启 IDE 自动拉取 npm/PyPI 最新版，一旦上游包被劫持即触发供应链投毒 | 精准标记所有未固定 `@x.y.z` 或摘要的 `npx` / `uvx` 包（`MCP-LOCAL-002`）并给出单行修复命令 |
| **Shell 包装器与 `curl \| sh`** | `bash -c`、`cmd /c`、`powershell -Command` 拼接参数极易导致命令注入 | 启动前拦截高危 Shell 执行包装器与远程管道脚本（`MCP-LOCAL-003`） |
| **挂载根目录 `/` 或 `~/.ssh`** | `@modelcontextprotocol/server-filesystem /` 将 SSH 私钥与云凭证直接暴露给大模型上下文 | 拦截 `/`、`C:\`、`$HOME`、`~/.ssh`、`~/.aws` 过度授权挂载（`MCP-LOCAL-004`），放行项目子目录 |
| **明文远程 HTTP 与隐形字符投毒** | 远程 `http://` 传输泄露提示词与 Token；Unicode Tag（`U+E0000`）与仿冒包名绕过人工审查 | 检出非回环 `http://`（`MCP-LOCAL-005`）、BiDi/Unicode 隐写与仿冒包（`MCP-LOCAL-006`）及 5 层提示词注入 |
| **审批后静默篡改权限（Rug-Pull）** | MCP Server 初次审批时声明 `readOnlyHint: true`，后续静默改为 `destructiveHint: true` | 规范化 SHA-256 锁文件（`pin` / `verify`）阻断漂移并记录哈希链审计日志 |

---

## 本地 AI 编程工具配置自动发现与扫描

直接运行无参数的 `mcp-tool-guard`（或 `mcp-tool-guard local` / `mcp-tool-guard scan-local` / `python -m mcp_tool_guard`），即可在 **macOS、Windows、Linux** 上自动发现并离线审计：

- **Claude Code：** `~/.claude.json`、`.mcp.json`
- **Claude Desktop：** `%APPDATA%/Claude/claude_desktop_config.json`、`~/Library/Application Support/Claude/claude_desktop_config.json`、`~/.config/Claude/claude_desktop_config.json`
- **Cursor：** `~/.cursor/mcp.json`、`.cursor/mcp.json`
- **Windsurf：** `~/.codeium/windsurf/mcp_config.json`
- **VS Code / GitHub Copilot：** `.vscode/mcp.json`（完整支持 JSONC 注释与尾随逗号）
- **Gemini CLI / Antigravity：** `~/.gemini/settings.json`、`~/.gemini/antigravity/mcp_config.json`

```bash
# 自动扫描本机全部配置并输出 A+ .. F 安全评级与单行修复建议
mcp-tool-guard

# 指定配置文件或导出 JSON / GitHub Code Scanning SARIF v2.1.0
mcp-tool-guard scan-local --config path/to/mcp.json
mcp-tool-guard scan-local --json
mcp-tool-guard scan-local --sarif > local-mcp.sarif
```

---

## 企业级能力：NIST FIPS 205 后量子签名、A2A `v1.0.1` 与内置 MCP Server

除本地配置扫描外，`mcp-tool-guard v1.0.0` 在 **0 外部依赖** 下完整提供：
- **纯标准库 NIST FIPS 205 `SLH-DSA-SHA2-128f` 后量子签名验证**（通过 NIST ACVP 官方测试向量逐位校验）及 Gidney-2025 / EU NIS2 / CNSA 2.0 审计（`pqc-keygen`、`pqc-sign-card`、`pqc-verify-card`、`pqc-audit`）。
- **A2A `v1.0.1` `AgentCard` 安全审计（`a2a-card-guard`）：** 防 SSRF 实时拉取 `/.well-known/agent-card.json` + `jwks.json`、RFC 8785 JCS 跨语言一致性校验、`S4-REJECT-005` 双命名走私拦截、11 个多语言 SDK CVE 扫描（`a2a-sca`）及 `x402` 支付限额验证。
- **内置 8 工具只读 `stdio` MCP Server（`mcp-tool-guard serve` / `mcp-tool-guard.mcpb`）：** 已收录于 Anthropic 官方 MCP Registry（`io.github.khoap1220-hue/mcp-tool-guard`）。

### 架构概览

详见英文主文档 [Architecture](README.md#architecture) 与 [CHANGELOG.md](CHANGELOG.md)。

## 开源许可

MIT License — 详见 [LICENSE](LICENSE)。
