# mcp-tool-guard

**Quét phát hiện lộ API key dạng rõ, gói `npx -y` chưa khóa phiên bản, lỗi tiêm lệnh shell và độc hóa công cụ (tool poisoning) trên Claude Code, Cursor, Windsurf, Antigravity & MCP server — chạy 100% ngoại tuyến trong `<50ms` với `0` thư viện phụ thuộc.**

[![License: MIT](https://img.shields.io/badge/License-MIT-475569?style=flat-square)](LICENSE)
[![Zero Runtime Deps](https://img.shields.io/badge/Runtime_Deps-0_(Pure_Python_Stdlib)-0f766e?style=flat-square)](#kiến-trúc)
[![240+ Tests](https://img.shields.io/badge/Tests-244_Passing-16a34a?style=flat-square)](https://github.com/khoap1220-hue/mcp-tool-guard/actions/workflows/ci.yml)
[![MCP Guard: Verified](https://img.shields.io/badge/MCP_Guard-Verified-00c853?logo=shield&logoColor=white)](https://github.com/khoap1220-hue/mcp-tool-guard)
[![Sponsor](https://img.shields.io/badge/%E2%99%A5-Sponsor-ea4aaa?style=flat-square)](https://khoaphan.dev/services/)

[English](README.md) | [简体中文](README.zh-CN.md) | [日本語](README.ja.md) | **Tiếng Việt**

<p align="center">
  <img src="assets/local-scan-demo.svg" alt="mcp-tool-guard v1.0.0 — Quét bảo mật cấu hình AI cục bộ ngoại tuyến trong 14ms" width="900" />
</p>

## Khởi Động Nhanh Trong 3 Giây

```bash
# 1. Cài đặt Agent Skill cho Claude Code, Cursor, Antigravity, Codex, Windsurf & Gemini CLI
npx skills@latest add khoap1220-hue/mcp-tool-guard

# 2. Quét ngoại tuyến toàn bộ file cấu hình MCP trên máy ngay lập tức (0 byte gửi qua mạng)
uvx --from https://github.com/khoap1220-hue/mcp-tool-guard/releases/latest/download/mcp_tool_guard-1.0.0-py3-none-any.whl mcp-tool-guard
# Hoặc chạy trực tiếp từ Git: uvx --from git+https://github.com/khoap1220-hue/mcp-tool-guard mcp-tool-guard
```

- **Trình Quét Trực Tuyến Không Cần Cài Đặt:** [https://khoaphan.dev/mcp/](https://khoaphan.dev/mcp/)
- **GitHub Action 3 Dòng (Không Cần Cấu Hình Đầu Vào + Cấp Huy Hiệu `MCP Guard: Verified`):**
  ```yaml
  - uses: actions/checkout@v4
  - uses: khoap1220-hue/mcp-tool-guard@v1
  ```

---

## So Sánh Thực Tế: Khi Chưa Có vs. Khi Có `mcp-tool-guard`

| Bề Mặt Rủi Ro | ❌ Chưa dùng `mcp-tool-guard` | ✅ Dùng `mcp-tool-guard v1.0.0` |
| :--- | :--- | :--- |
| **Lộ API key dạng rõ trong `mcp.json`** | `sk-ant-...`, `ghp_...`, mật khẩu DB nằm trần trong `~/.cursor/mcp.json` hoặc bị commit nhầm vào `.mcp.json` | Phát hiện ngoại tuyến trong `<15ms` (`MCP-LOCAL-001`), **tự động che mật (`sk-ant-****c6Df`)** trên cả terminal, JSON và SARIF |
| **`npx -y` / `uvx` thả nổi phiên bản** | Mỗi lần mở lại IDE tự kéo bản `@latest` từ npm/PyPI — dễ dính tấn công chuỗi cung ứng (rug-pull) | Cảnh báo mọi gói `npx` / `uvx` chưa ghim phiên bản (`MCP-LOCAL-002`) kèm câu lệnh ghim `@x.y.z` chính xác |
| **Bọc shell `bash -c` & `curl \| sh`** | Cấu hình copy-paste dùng `sh -c`, `cmd /c`, `powershell -Command` mở đường cho command injection | Chặn sớm shell wrapper và ống lệnh tải mã từ xa (`MCP-LOCAL-003`) |
| **Mount toàn bộ ổ đĩa `/` hoặc `~/.ssh`** | `@modelcontextprotocol/server-filesystem /` phơi bày khóa SSH và `.aws` cho prompt injection đọc trộm | Gắn cờ `/`, `C:\`, `$HOME`, `~/.ssh`, `~/.aws` (`MCP-LOCAL-004`), giữ nguyên0 báo giả cho thư mục dự án con |
| **HTTP không mã hóa & Ký tự tàng hình** | Endpoint `http://` từ xa làm lộ prompt/token; ký tự Unicode Tag (`U+E0000`) & gói giả mạo (`@modelcontextprotcol/...`) vượt mặt mắt thường | Bắt `http://` ngoài loopback (`MCP-LOCAL-005`), ký tự BiDi/Tag ẩn & gói nhái tên (`MCP-LOCAL-006`) + quét 5 tầng prompt injection |
| **Đánh tráo quyền công cụ sau phê duyệt** | Server âm thầm đổi `readOnlyHint: true` sang `destructiveHint: true` ở bản cập nhật sau | Khóa băm chuẩn hóa SHA-256 (`pin` / `verify`) chặn thay đổi trái phép kèm nhật ký chuỗi băm |

---

## Tự Động Dò Tìm Cấu Hình Trên macOS, Windows & Linux

Chạy `mcp-tool-guard` **không cần tham số** (hoặc `mcp-tool-guard local` / `mcp-tool-guard scan-local` / `python -m mcp_tool_guard`) để tự động kiểm toán ngoại tuyến:

- **Claude Code:** `~/.claude.json`, `.mcp.json`
- **Claude Desktop:** `%APPDATA%/Claude/claude_desktop_config.json`, `~/Library/Application Support/Claude/claude_desktop_config.json`, `~/.config/Claude/claude_desktop_config.json`
- **Cursor:** `~/.cursor/mcp.json`, `.cursor/mcp.json`
- **Windsurf:** `~/.codeium/windsurf/mcp_config.json`
- **VS Code / GitHub Copilot:** `.vscode/mcp.json` (hỗ trợ đầy đủ JSONC có comment `//` và dấu phẩy cuối)
- **Gemini CLI & Antigravity:** `~/.gemini/settings.json`, `~/.gemini/antigravity/mcp_config.json`

```bash
# Quét toàn bộ cấu hình MCP cục bộ, chấm điểm A+ .. F kèm hướng dẫn sửa 1 dòng
mcp-tool-guard

# Quét tệp tùy chỉnh hoặc xuất báo cáo JSON / GitHub SARIF v2.1.0
mcp-tool-guard scan-local --config path/to/mcp.json
mcp-tool-guard scan-local --json
mcp-tool-guard scan-local --sarif > local-mcp.sarif
```

---

## Bảo Mật Cấp Doanh Nghiệp: Hậu Lượng Tử NIST FIPS 205, A2A `v1.0.1` & MCP Server Tích Hợp

Toàn bộ các phân hệ nâng cao đều vận hành trên **100% thư viện chuẩn Python 3.10+** (`dependencies = []`):
- **Chữ ký Hậu lượng tử NIST FIPS 205 `SLH-DSA-SHA2-128f`** (khớp từng bit với bộ vector kiểm chuẩn NIST ACVP) & kiểm toán sẵn sàng lượng tử Gidney-2025 / EU NIS2 / CNSA 2.0 (`pqc-keygen`, `pqc-sign-card`, `pqc-verify-card`, `pqc-audit`).
- **Kiểm toán A2A `v1.0.1` `AgentCard` (`a2a-card-guard`):** Xác thực JCS/JWKS chống SSRF, kiểm tra bất đồng bộ hóa RFC 8785 JCS liên ngôn ngữ, quét 11 lỗ hổng CVE trên 10 định dạng lockfile (`a2a-sca`) và kiểm soát hạn mức thanh toán `x402`.
- **MCP Server `stdio` 8 công cụ chỉ đọc (`mcp-tool-guard serve` / gói 1-click `mcp-tool-guard.mcpb`):** Đã đăng ký chính thức trên Anthropic MCP Registry (`io.github.khoap1220-hue/mcp-tool-guard`).

### Kiến Trúc

Xem chi tiết tại bản tiếng Anh [Architecture](README.md#architecture) và lịch sử phát hành [CHANGELOG.md](CHANGELOG.md).

## Giấy Phép

MIT License — xem [LICENSE](LICENSE).
