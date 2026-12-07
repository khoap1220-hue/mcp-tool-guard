# mcp-tool-guard

**Claude Code、Cursor、Windsurf、Antigravity および MCP サーバーに潜む API キーの平文漏洩、バージョン未固定の `npx -y` によるサプライチェーン攻撃、シェル注入、プロンプト汚染を `<50ms`・100% オフライン・外部依存ゼロで検出します。**

[![License: MIT](https://img.shields.io/badge/License-MIT-475569?style=flat-square)](LICENSE)
[![Zero Runtime Deps](https://img.shields.io/badge/Runtime_Deps-0_(Pure_Python_Stdlib)-0f766e?style=flat-square)](#アーキテクチャ)
[![240+ Tests](https://img.shields.io/badge/Tests-244_Passing-16a34a?style=flat-square)](https://github.com/khoap1220-hue/mcp-tool-guard/actions/workflows/ci.yml)
[![MCP Guard: Verified](https://img.shields.io/badge/MCP_Guard-Verified-00c853?logo=shield&logoColor=white)](https://github.com/khoap1220-hue/mcp-tool-guard)
[![Sponsor](https://img.shields.io/badge/%E2%99%A5-Sponsor-ea4aaa?style=flat-square)](https://khoaphan.dev/services/)

[English](README.md) | [简体中文](README.zh-CN.md) | **日本語** | [Tiếng Việt](README.vi.md)

<p align="center">
  <img src="assets/local-scan-demo.svg" alt="mcp-tool-guard v1.0.0 — 14ms オフライン MCP 設定セキュリティスキャン" width="900" />
</p>

## 3秒クイックスタート

```bash
# 1. Claude Code・Cursor・Antigravity・Codex・Windsurf・Gemini CLI 向け Agent Skill を追加
npx skills@latest add khoap1220-hue/mcp-tool-guard

# 2. ローカルの MCP 設定ファイルを今すぐ 100% オフライン監査（外部通信 0 バイト・秘密情報は自動マスク）
uvx --from https://github.com/khoap1220-hue/mcp-tool-guard/releases/latest/download/mcp_tool_guard-1.0.0-py3-none-any.whl mcp-tool-guard
# Git から直接実行する場合: uvx --from git+https://github.com/khoap1220-hue/mcp-tool-guard mcp-tool-guard
```

- **ブラウザ版ゼロインストール監査ツール:** [https://khoaphan.dev/mcp/](https://khoaphan.dev/mcp/)
- **3行で導入できる GitHub Action（必須入力ゼロ・`MCP Guard: Verified` バッジ出力）:**
  ```yaml
  - uses: actions/checkout@v4
  - uses: khoap1220-hue/mcp-tool-guard@v1
  ```

---

## `mcp-tool-guard` が防ぐ 6 つの実戦的リスク

| 脅威・設定ミス | ❌ `mcp-tool-guard` なし | ✅ `mcp-tool-guard v1.0.0` 導入後 |
| :--- | :--- | :--- |
| **`mcp.json` 内の平文 API キー** | `sk-ant-...` や `ghp_...`、DB 接続 URL が `~/.cursor/mcp.json` や `.mcp.json` に平文のまま残存 | `<15ms` でオフライン検出し、端末・JSON・SARIF すべてで **`sk-ant-****c6Df` に厳格マスク**（`MCP-LOCAL-001`） |
| **未固定の `npx -y` / `uvx` 実行** | IDE 再起動のたびに `@latest` を取得し、npm/PyPI パッケージ乗っ取りの被害を受ける | バージョン未固定パッケージを即座に警告し、`@x.y.z` 固定コマンドを 1 行で提示（`MCP-LOCAL-002`） |
| **シェルラッパー・`curl \| sh`** | `bash -c` / `cmd /c` / `powershell -Command` 経由の引数展開による任意コマンド実行 | 危険なシェル実行ラッパーとリモートパイプ実行を事前ブロック（`MCP-LOCAL-003`） |
| **ルート `/` や `~/.ssh` の公開** | `@modelcontextprotocol/server-filesystem /` により SSH 鍵や `.aws` 認証情報が漏洩 | `/`、`C:\`、`$HOME`、`~/.ssh` などの過剰マウントを検出し、プロジェクト配下のみ許可（`MCP-LOCAL-004`） |
| **平文 HTTP 通信・不可視 Unicode** | リモート `http://` によるトークン盗聴、Unicode Tag（`U+E0000`）やタイポスクワット（`@modelcontextprotcol/...`） | 非ループバック `http://`（`MCP-LOCAL-005`）、BiDi/Tag 密輸・偽装パッケージ（`MCP-LOCAL-006`）を検出 |
| **承認後の権限書き換え（Rug-Pull）** | 初回承認後に `readOnlyHint: true` から `destructiveHint: true` へサイレント変更 | 正規化 SHA-256 ロックファイル（`pin` / `verify`）で差分を検知し実行を阻止 |

---

## 対応ローカル AI エージェント設定ファイル（macOS / Windows / Linux）

引数なしで `mcp-tool-guard`（または `mcp-tool-guard scan-local` / `python -m mcp_tool_guard`）を実行すると、以下の設定ファイルを自動検出してオフライン監査します（ネットワーク送信 `0` バイト）：

- **Claude Code:** `~/.claude.json`、`.mcp.json`
- **Claude Desktop:** `%APPDATA%/Claude/claude_desktop_config.json`、`~/Library/Application Support/Claude/claude_desktop_config.json`、`~/.config/Claude/claude_desktop_config.json`
- **Cursor:** `~/.cursor/mcp.json`、`.cursor/mcp.json`
- **Windsurf:** `~/.codeium/windsurf/mcp_config.json`
- **VS Code / GitHub Copilot:** `.vscode/mcp.json`（JSONC コメント・末尾カンマ対応）
- **Gemini CLI / Antigravity:** `~/.gemini/settings.json`、`~/.gemini/antigravity/mcp_config.json`

```bash
# 全ローカル設定を自動スキャンし Grade (A+ .. F) と修正手順を表示
mcp-tool-guard

# 特定ファイルの監査、または JSON / GitHub SARIF v2.1.0 出力
mcp-tool-guard scan-local --config path/to/mcp.json
mcp-tool-guard scan-local --json
mcp-tool-guard scan-local --sarif > local-mcp.sarif
```

---

## エンタープライズ機能：NIST FIPS 205 耐量子暗号・A2A `v1.0.1`・内蔵 MCP サーバー

Python 3.10+ 標準ライブラリのみ（`dependencies = []`）で以下の機能もすべて利用可能です：
- **NIST FIPS 205 `SLH-DSA-SHA2-128f` 耐量子署名・検証**（NIST ACVP 公式テストベクター完全一致）および Gidney-2025 / EU NIS2 / CNSA 2.0 監査（`pqc-keygen`、`pqc-sign-card`、`pqc-verify-card`、`pqc-audit`）。
- **A2A `v1.0.1` `AgentCard` 監査（`a2a-card-guard`）:** SSRF 防御付き HTTPS 検証、RFC 8785 JCS クロス SDK 整合性検査、11 件の A2A/MCP SDK CVE ロックファイル監査（`a2a-sca`）、`x402` 支払い上限検証。
- **8 ツール内蔵 `stdio` MCP サーバー（`mcp-tool-guard serve` / `mcp-tool-guard.mcpb`）:** Anthropic 公式 MCP Registry 登録済み（`io.github.khoap1220-hue/mcp-tool-guard`）。

### アーキテクチャ

詳細は英語ドキュメント [Architecture](README.md#architecture) および [CHANGELOG.md](CHANGELOG.md) を参照してください。

## ライセンス

MIT License — [LICENSE](LICENSE) を参照してください。
