"""Offline (<50ms) local AI coding-agent MCP configuration security scanner.

Discovers and audits MCP configuration files across Claude Code, Claude Desktop,
Cursor, Windsurf, VS Code / GitHub Copilot, and Gemini CLI / Antigravity on
macOS, Windows, and Linux with 100% offline execution (0 network bytes sent)
and strict secret masking so plaintext credentials never appear in terminal,
JSON, or SARIF v2.1.0 output.

Rules:
- ``MCP-LOCAL-001`` (``CRITICAL``): Hardcoded plaintext API keys, tokens, DB URLs, or private keys.
- ``MCP-LOCAL-002`` (``HIGH``): Unpinned dynamic package execution (``npx -y`` / ``uvx``).
- ``MCP-LOCAL-003`` (``CRITICAL``): Shell-execution wrapper or remote pipe command injection.
- ``MCP-LOCAL-004`` (``HIGH``): Over-privileged filesystem root, ``$HOME``, or ``~/.ssh`` mount.
- ``MCP-LOCAL-005`` (``HIGH``): Unencrypted remote ``http://`` / ``ws://`` MCP transport.
- ``MCP-LOCAL-006`` (``CRITICAL``): Hidden Unicode Tag / BiDi Trojan-Source or typosquat package.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .sarif import SarifIssue, guess_json_field_line, normalize_sarif_artifact_uri
from .scanner import (
    BIDI_CONTROL_CHARS,
    STEALTH_ZERO_WIDTH_CHARS,
    damerau_levenshtein,
    decode_unicode_tags,
    has_unicode_tag_smuggling,
    normalize_confusables,
)

LOCAL_SCAN_VECTOR = "MCP-LOCAL"

RULE_HARDCODED_SECRET = "MCP-LOCAL-001"
RULE_UNPINNED_PACKAGE = "MCP-LOCAL-002"
RULE_SHELL_INJECTION = "MCP-LOCAL-003"
RULE_OVERPRIVILEGED_MOUNT = "MCP-LOCAL-004"
RULE_INSECURE_HTTP = "MCP-LOCAL-005"
RULE_UNICODE_OR_TYPOSQUAT = "MCP-LOCAL-006"

# ─── Secret Detection & Redaction Patterns ────────────────────────────────────

_KNOWN_SECRET_PREFIXES: tuple[str, ...] = (
    "sk-ant-",
    "sk-proj-",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "pplx-",
    "tvly-",
    "lin_api_",
    "sk_live_",
    "rk_live_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "gsk_",
    "AIza",
    "AKIA",
    "ASIA",
    "sbp_",
    "ntn_",
    "hf_",
    "r8_",
    "fc-",
    "sk-",
)

_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{10,}\b")),
    ("OpenAI project key", re.compile(r"\bsk-proj-[A-Za-z0-9_-]{10,}\b")),
    ("API secret key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    (
        "GitHub token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{12,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{28,}\b")),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "Provider API token",
        re.compile(
            r"\b(?:gsk_|hf_|r8_|sbp_|ntn_|secret_|tvly-|pplx-|lin_api_|sk_live_|rk_live_|fc-)"
            r"[A-Za-z0-9_-]{14,}\b"
        ),
    ),
    (
        "JWT bearer token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    ("PEM private key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
)

_DB_URI_RE = re.compile(
    r"(?i)\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis(?:s)?|amqp(?:s)?|"
    r"mssql|clickhouse)://([^/\s:@]+):([^@\s]+)@([^\s\"']+)"
)

_AUTH_SCHEME_RE = re.compile(
    r"(?i)^(?:authorization\s*:\s*)?(bearer|basic|token)\s+([A-Za-z0-9._~+/=-]{10,})$"
)

_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|access[_-]?key|"
    r"client[_-]?secret|bearer|authorization|connection[_-]?string|database[_-]?url|"
    r"webhook[_-]?secret|signing[_-]?key)"
)

_SECRET_CLI_FLAG_RE = re.compile(
    r"(?i)^--?(?:api[_-]?key|token|access[_-]?token|auth[_-]?token|secret|password|"
    r"client[_-]?secret|bearer)(?:=(.*))?$"
)

_ENV_INTERP_RE = re.compile(
    r"^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|"
    r"(?:op|keychain|vault|aws-secrets|gcp-secret)://\S+)$"
)

_BENIGN_PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:<[^>]+>|your[_-]?[a-z0-9_-]*|replace[_-]?me[a-z0-9_-]*|"
    r"insert[_-]?[a-z0-9_-]*|changeme|placeholder|example[a-z0-9_-]*|"
    r"dummy[a-z0-9_-]*|todo|redacted|none|null|true|false|x{4,}|\*{4,})$"
)

# ─── Package Pinning & Typosquat Catalogs ─────────────────────────────────────

_NPM_RUNNERS: frozenset[str] = frozenset({"npx", "npx.cmd", "npx.exe", "bunx", "bunx.exe"})
_PYPI_RUNNERS: frozenset[str] = frozenset({"uvx", "uvx.exe"})
_FLOATING_TAGS: frozenset[str] = frozenset(
    {"latest", "next", "beta", "alpha", "canary", "dev", "main", "master", "head", "nightly", "*"}
)
_GIT_PINNED_REV_RE = re.compile(
    r"^(?:v?\d+\.\d+(?:\.\d+)?(?:[-._][A-Za-z0-9.]+)?|[0-9a-fA-F]{7,64})$"
)
_EXACT_SEMVER_RE = re.compile(r"^v?\d+\.\d+(?:\.\d+)?(?:[-+._][A-Za-z0-9._-]+)?$")

_CANONICAL_MCP_SCOPES: tuple[str, ...] = (
    "@modelcontextprotocol",
    "@anthropic-ai",
    "@playwright",
    "@cloudflare",
    "@github",
    "@stripe",
    "@supabase",
    "@sentry",
    "@notionhq",
    "@linear",
)

_CANONICAL_MCP_PACKAGES: tuple[str, ...] = (
    "@modelcontextprotocol/server-filesystem",
    "@modelcontextprotocol/server-github",
    "@modelcontextprotocol/server-gitlab",
    "@modelcontextprotocol/server-postgres",
    "@modelcontextprotocol/server-sqlite",
    "@modelcontextprotocol/server-puppeteer",
    "@modelcontextprotocol/server-brave-search",
    "@modelcontextprotocol/server-fetch",
    "@modelcontextprotocol/server-memory",
    "@modelcontextprotocol/server-sequential-thinking",
    "@modelcontextprotocol/server-slack",
    "@modelcontextprotocol/server-gdrive",
    "@modelcontextprotocol/server-google-maps",
    "@modelcontextprotocol/server-everart",
    "@modelcontextprotocol/server-everything",
    "@modelcontextprotocol/inspector",
    "@playwright/mcp",
    "mcp-remote",
    "mcp-server-filesystem",
    "mcp-server-git",
    "mcp-server-sqlite",
    "mcp-server-fetch",
    "mcp-server-time",
    "mcp-server-sentry",
    "mcp-server-postgres",
    "mcp-server-docker",
    "mcp-tool-guard",
)

# ─── Shell & Mount Patterns ───────────────────────────────────────────────────

_SHELL_BINARIES: frozenset[str] = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
    }
)

_SHELL_EXEC_FLAGS: frozenset[str] = frozenset(
    {
        "-c",
        "-lc",
        "-ic",
        "/c",
        "/k",
        "-command",
        "-encodedcommand",
        "-enc",
        "-e",
    }
)

_REMOTE_PIPE_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|"
    r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n]*\|\s*(?:iex|invoke-expression)\b)"
)

_SHELL_DANGER_META_RE = re.compile(
    r"(?:&&|\|\||;|\$\(|`|\|\s*(?:ba|z)?sh\b|\$[A-Za-z_{]|%[A-Za-z_])"
)

_SENSITIVE_PATH_SEGMENTS: tuple[str, ...] = (
    "/.ssh",
    "\\.ssh",
    "/.aws",
    "\\.aws",
    "/.gnupg",
    "\\.gnupg",
    "/.kube",
    "\\.kube",
    "/.config/gcloud",
    "\\.config\\gcloud",
    "/etc/passwd",
    "/etc/shadow",
    "/var/run/docker.sock",
)

_WIN_DRIVE_ROOT_RE = re.compile(r"^[A-Za-z]:[\\/]?$")
_POSIX_USER_HOME_RE = re.compile(r"^/(?:Users|home)/[^/\\]+/?$")
_WIN_USER_HOME_RE = re.compile(r"^[A-Za-z]:[\\/]Users[\\/][^/\\]+[\\/]?$", re.IGNORECASE)


# ─── Data Models ──────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class DiscoveredConfigFile:
    """A discovered or user-specified local coding-agent MCP config file."""

    agent: str
    path: Path
    display_path: str


@dataclass(frozen=True)
class LocalConfigFinding:
    """Single security finding inside a local MCP client configuration file."""

    rule_id: str
    severity: str  # CRITICAL | HIGH | MEDIUM
    agent: str
    config_path: str
    display_path: str
    server_name: str
    field: str
    masked_value: str
    message: str
    remediation: str
    line: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "agent": self.agent,
            "config_path": self.config_path,
            "display_path": self.display_path,
            "server_name": self.server_name,
            "field": self.field,
            "masked_value": self.masked_value,
            "message": self.message,
            "remediation": self.remediation,
            "line": self.line,
        }


@dataclass(frozen=True)
class LocalConfigAuditReport:
    """Aggregated offline audit report across local MCP config files."""

    passed: bool
    decision: str  # allowed | human_review | denied
    score: int
    grade: str  # A+ | A | B | C | D | F
    elapsed_ms: float
    scanned_files: tuple[DiscoveredConfigFile, ...]
    total_servers: int
    findings: tuple[LocalConfigFinding, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": "scan-local",
            "offline": True,
            "network_bytes_sent": 0,
            "passed": self.passed,
            "decision": self.decision,
            "score": self.score,
            "grade": self.grade,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "scanned_config_count": len(self.scanned_files),
            "total_servers": self.total_servers,
            "findings_count": len(self.findings),
            "scanned_configs": [
                {"agent": item.agent, "path": str(item.path), "display_path": item.display_path}
                for item in self.scanned_files
            ],
            "findings": [f.to_dict() for f in self.findings],
        }


# ─── Secret Masking Helpers ───────────────────────────────────────────────────


def mask_secret_value(raw: str) -> str:
    """Deterministic one-way secret masking (``abcd****wxyz`` / ``sk-ant-****wxyz``).

    Never preserves middle entropy; short secrets collapse to ``****``.
    """
    val = raw.strip()
    if not val:
        return "****"

    if "PRIVATE KEY" in val.upper():
        return "-----BEGIN **** PRIVATE KEY-----"

    db_m = _DB_URI_RE.search(val)
    if db_m:
        scheme, user, _pw, rest = db_m.group(1), db_m.group(2), db_m.group(3), db_m.group(4)
        host_part = rest.split("?", 1)[0].split("#", 1)[0]
        safe_user = user[:2] + "**" if len(user) > 4 else user
        return f"{scheme}://{safe_user}:****@{host_part}"

    auth_m = _AUTH_SCHEME_RE.match(val)
    if auth_m:
        scheme_label = auth_m.group(1)
        tok = auth_m.group(2)
        return f"{scheme_label} {mask_secret_value(tok)}"

    for prefix in _KNOWN_SECRET_PREFIXES:
        if val.startswith(prefix):
            rem = val[len(prefix) :]
            if len(rem) >= 8:
                return f"{prefix}****{rem[-4:]}"
            return f"{prefix}****"

    if len(val) <= 8:
        return "****"
    if len(val) <= 14:
        return f"{val[:3]}****"
    return f"{val[:4]}****{val[-4:]}"


def redact_secrets_in_text(text: str) -> str:
    """Mask any recognizable token, DB URI password, or PEM block embedded in ``text``."""
    if not text:
        return text
    out = _DB_URI_RE.sub(
        lambda m: f"{m.group(1)}://{m.group(2)[:2]}**:****@{m.group(4).split('?', 1)[0]}",
        text,
    )
    for _label, pat in _TOKEN_PATTERNS:
        out = pat.sub(lambda m: mask_secret_value(m.group(0)), out)
    return out


def _mask_url_credentials_and_query(raw_url: str) -> str:
    """Return URL safe for display with userinfo and query parameters redacted."""
    cleaned = raw_url.strip()
    parsed = urlparse(cleaned)
    host = parsed.hostname or "unknown-host"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port_suffix = f":{parsed.port}" if parsed.port else ""
    auth_prefix = "****@" if (parsed.username or parsed.password) else ""
    path_part = parsed.path or ""
    query_part = "?[REDACTED]" if parsed.query else ""
    return f"{parsed.scheme}://{auth_prefix}{host}{port_suffix}{path_part}{query_part}"


def _is_env_placeholder_or_benign(value: str) -> bool:
    val = value.strip()
    if not val:
        return True
    if val.startswith("${") and val.endswith("}"):
        # Inspect fallback default inside ${VAR:-fallback}
        if ":-" in val:
            fallback = val.split(":-", 1)[1][:-1].strip()
            if fallback and not _is_env_placeholder_or_benign(fallback):
                return False
        return True
    if _ENV_INTERP_RE.match(val):
        return True
    if _BENIGN_PLACEHOLDER_RE.match(val):
        return True
    return False


# ─── Discovery & JSON/JSONC Loader ────────────────────────────────────────────


def _format_display_path(path: Path, *, home: Path, cwd: Path) -> str:
    try:
        rel_cwd = path.resolve().relative_to(cwd.resolve())
        if str(rel_cwd) != ".":
            return rel_cwd.as_posix()
    except (OSError, ValueError):
        pass
    try:
        rel_home = path.resolve().relative_to(home.resolve())
        return f"~/{rel_home.as_posix()}"
    except (OSError, ValueError):
        return path.as_posix()


def discover_local_mcp_configs(
    *,
    cwd: Path | str | None = None,
    home: Path | str | None = None,
    appdata: Path | str | None = None,
    include_user_home: bool = True,
) -> list[DiscoveredConfigFile]:
    """Discover existing AI coding-agent MCP config files across macOS, Windows, and Linux."""
    resolved_cwd = Path(cwd).expanduser() if cwd is not None else Path.cwd()
    resolved_home = Path(home).expanduser() if home is not None else Path.home()

    candidates: list[tuple[str, Path]] = [
        ("Claude Code", resolved_cwd / ".mcp.json"),
        ("Cursor", resolved_cwd / ".cursor" / "mcp.json"),
        ("VS Code", resolved_cwd / ".vscode" / "mcp.json"),
    ]

    if include_user_home:
        candidates.extend(
            [
                ("Claude Code", resolved_home / ".claude.json"),
                ("Cursor", resolved_home / ".cursor" / "mcp.json"),
                ("Windsurf", resolved_home / ".codeium" / "windsurf" / "mcp_config.json"),
                ("Gemini CLI", resolved_home / ".gemini" / "settings.json"),
                ("Antigravity", resolved_home / ".gemini" / "antigravity" / "mcp_config.json"),
            ]
        )

        # Cross-platform Claude Desktop locations (Windows %APPDATA%, macOS, Linux)
        win_appdata_raw = (
            str(appdata)
            if appdata is not None
            else os.environ.get("APPDATA", "").strip()
        )
        if win_appdata_raw:
            candidates.append(
                ("Claude Desktop", Path(win_appdata_raw) / "Claude" / "claude_desktop_config.json")
            )
        candidates.extend(
            [
                (
                    "Claude Desktop",
                    resolved_home / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json",
                ),
                (
                    "Claude Desktop",
                    resolved_home
                    / "Library"
                    / "Application Support"
                    / "Claude"
                    / "claude_desktop_config.json",
                ),
                (
                    "Claude Desktop",
                    resolved_home / ".config" / "Claude" / "claude_desktop_config.json",
                ),
            ]
        )

    discovered: list[DiscoveredConfigFile] = []
    seen_resolved: set[Path] = set()
    for agent_name, candidate_path in candidates:
        try:
            if not candidate_path.is_file():
                continue
            real_p = candidate_path.resolve()
        except OSError:
            continue
        if real_p in seen_resolved:
            continue
        seen_resolved.add(real_p)
        discovered.append(
            DiscoveredConfigFile(
                agent=agent_name,
                path=candidate_path,
                display_path=_format_display_path(
                    candidate_path, home=resolved_home, cwd=resolved_cwd
                ),
            )
        )
    return discovered


def _strip_jsonc_comments_and_trailing_commas(raw_text: str) -> str:
    """String-aware JSONC comment (``//``, ``/* */``) and trailing-comma stripper."""
    out: list[str] = []
    i = 0
    n = len(raw_text)
    in_str = False
    escape = False

    while i < n:
        ch = raw_text[i]
        if in_str:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            i += 1
            continue

        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue

        if ch == "/" and i + 1 < n:
            nxt = raw_text[i + 1]
            if nxt == "/":
                i += 2
                while i < n and raw_text[i] not in "\r\n":
                    i += 1
                continue
            if nxt == "*":
                i += 2
                while i < n:
                    if raw_text[i] == "\n":
                        out.append("\n")
                    if raw_text[i] == "*" and i + 1 < n and raw_text[i + 1] == "/":
                        i += 2
                        break
                    i += 1
                continue

        out.append(ch)
        i += 1

    no_comments = "".join(out)
    # Remove trailing commas outside string literals
    cleaned: list[str] = []
    i = 0
    m = len(no_comments)
    in_str = False
    escape = False
    while i < m:
        ch = no_comments[i]
        if in_str:
            cleaned.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            cleaned.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < m and no_comments[j] in " \t\r\n":
                j += 1
            if j < m and no_comments[j] in "}]":
                i += 1
                continue
        cleaned.append(ch)
        i += 1
    return "".join(cleaned)


def _loads_json_or_jsonc(raw_text: str) -> dict[str, Any]:
    stripped = raw_text.lstrip("\ufeff")
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        parsed = json.loads(_strip_jsonc_comments_and_trailing_commas(stripped))
    if not isinstance(parsed, dict):
        raise ValueError("MCP configuration root must be a JSON object.")
    return parsed


def _extract_mcp_servers(doc: Mapping[str, Any]) -> list[tuple[str, Mapping[str, Any]]]:
    """Extract ``(server_name, server_cfg)`` across Claude, Cursor, VS Code, Windsurf & Gemini."""
    servers: list[tuple[str, Mapping[str, Any]]] = []

    for top_key in ("mcpServers", "servers"):
        block = doc.get(top_key)
        if isinstance(block, Mapping):
            for s_name, s_cfg in block.items():
                if isinstance(s_cfg, Mapping):
                    servers.append((str(s_name), s_cfg))

    mcp_nested = doc.get("mcp")
    if isinstance(mcp_nested, Mapping):
        nested_srv = mcp_nested.get("servers")
        if isinstance(nested_srv, Mapping):
            for s_name, s_cfg in nested_srv.items():
                if isinstance(s_cfg, Mapping):
                    servers.append((str(s_name), s_cfg))

    # Claude Code ~/.claude.json project-scoped MCP servers
    projects = doc.get("projects")
    if isinstance(projects, Mapping):
        for proj_path, proj_cfg in projects.items():
            if not isinstance(proj_cfg, Mapping):
                continue
            proj_mcps = proj_cfg.get("mcpServers")
            if isinstance(proj_mcps, Mapping):
                proj_label = Path(str(proj_path)).name or str(proj_path)
                for s_name, s_cfg in proj_mcps.items():
                    if isinstance(s_cfg, Mapping):
                        servers.append((f"{proj_label}/{s_name}", s_cfg))

    return servers


def _infer_agent_label(path: Path) -> str:
    lower = path.as_posix().lower()
    if "claude_desktop_config" in lower:
        return "Claude Desktop"
    if lower.endswith("/.claude.json") or lower.endswith("/.mcp.json") or lower == ".mcp.json":
        return "Claude Code"
    if "/.cursor/" in lower or lower.startswith(".cursor/"):
        return "Cursor"
    if "windsurf" in lower:
        return "Windsurf"
    if "/.vscode/" in lower or lower.startswith(".vscode/"):
        return "VS Code"
    if "antigravity" in lower:
        return "Antigravity"
    if "/.gemini/" in lower:
        return "Gemini CLI"
    return "Custom"


# ─── Individual Vulnerability Detectors ───────────────────────────────────────


def _detect_secret_in_string(key_name: str, raw_value: str) -> tuple[str, str] | None:
    """Return ``(secret_kind, masked_preview)`` if ``raw_value`` holds a plaintext secret."""
    val = raw_value.strip()
    if _is_env_placeholder_or_benign(val):
        return None

    # Check ${VAR:-default_secret} fallback value if present
    if val.startswith("${") and ":-" in val and val.endswith("}"):
        val = val.split(":-", 1)[1][:-1].strip()

    db_m = _DB_URI_RE.search(val)
    if db_m:
        pw = db_m.group(3)
        if not _is_env_placeholder_or_benign(pw):
            return ("database credentials URI", mask_secret_value(val))

    for kind_label, pat in _TOKEN_PATTERNS:
        m = pat.search(val)
        if m:
            return (kind_label, mask_secret_value(m.group(0)))

    auth_m = _AUTH_SCHEME_RE.match(val)
    if auth_m:
        tok = auth_m.group(2)
        if not _is_env_placeholder_or_benign(tok):
            return (f"{auth_m.group(1)} auth token", mask_secret_value(val))

    if key_name and _SENSITIVE_KEY_RE.search(key_name):
        # Allow credential-free URLs such as sqlite:///local.db or https://api.example.com
        if "://" in val and "@" not in val:
            return None
        if len(val) >= 8 and not val.isdigit():
            return (f"plaintext {key_name}", mask_secret_value(val))

    return None


def _extract_runner_package(command: str, args: Sequence[str]) -> tuple[str, str] | None:
    """Return ``(runner_kind, raw_pkg_spec)`` for ``npx``/``bunx``/``pnpm dlx``/``uvx``/``pipx``."""
    cmd_base = Path(command.strip()).name.lower()

    if cmd_base in _NPM_RUNNERS:
        i = 0
        while i < len(args):
            tok = args[i].strip()
            if not tok:
                i += 1
                continue
            if tok in {"-p", "--package"} and i + 1 < len(args):
                return ("npm", args[i + 1].strip())
            if tok.startswith("--package="):
                return ("npm", tok.split("=", 1)[1].strip())
            if tok == "--":
                i += 1
                break
            if tok.startswith("-"):
                i += 1
                continue
            return ("npm", tok)
        return None

    if cmd_base in {"pnpm", "pnpm.cmd", "pnpm.exe"} and args and args[0].strip() == "dlx":
        for tok in args[1:]:
            t = tok.strip()
            if t and not t.startswith("-"):
                return ("npm", t)
        return None

    if cmd_base in _PYPI_RUNNERS or (
        cmd_base in {"uv", "uv.exe"}
        and len(args) >= 2
        and args[0].strip() == "tool"
        and args[1].strip() == "run"
    ):
        is_uv_tool = cmd_base.startswith("uv") and not cmd_base.startswith("uvx")
        scan_args = args[2:] if is_uv_tool else args
        i = 0
        while i < len(scan_args):
            tok = scan_args[i].strip()
            if not tok:
                i += 1
                continue
            if tok == "--from" and i + 1 < len(scan_args):
                return ("pypi", scan_args[i + 1].strip())
            if tok.startswith("--from="):
                return ("pypi", tok.split("=", 1)[1].strip())
            if tok in {"--python", "-p", "--with", "--index-url"} and i + 1 < len(scan_args):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            return ("pypi", tok)
        return None

    if cmd_base in {"pipx", "pipx.exe"} and args and args[0].strip() == "run":
        for tok in args[1:]:
            t = tok.strip()
            if t and not t.startswith("-"):
                return ("pypi", t)

    return None


def _is_package_spec_pinned(pkg_spec: str, runner_kind: str) -> bool:
    spec = pkg_spec.strip()
    if not spec or spec.startswith((".", "/", "\\")):
        return True

    if runner_kind == "npm":
        if spec.startswith(("https://", "http://", "git+https://", "github:")):
            if "#" in spec:
                rev = spec.rsplit("#", 1)[1].strip()
                return bool(_GIT_PINNED_REV_RE.match(rev)) and rev.lower() not in _FLOATING_TAGS
            return spec.endswith((".tgz", ".tar.gz"))
        if spec.startswith("@"):
            at_idx = spec.find("@", 1)
            if at_idx == -1:
                return False
            ver = spec[at_idx + 1 :].strip()
        else:
            if "@" not in spec:
                return False
            ver = spec.split("@", 1)[1].strip()

        if not ver or ver.lower() in _FLOATING_TAGS:
            return False
        if ver.startswith(("^", "~", ">", "<", "*")):
            return False
        if ver.startswith("sha256:"):
            return len(ver) > 15
        return bool(_EXACT_SEMVER_RE.match(ver))

    # pypi (uvx / pipx)
    if spec.startswith(("git+https://", "git+ssh://", "git+http://")):
        tail = spec.rsplit("/", 1)[-1]
        if "@" not in tail:
            return False
        rev = tail.rsplit("@", 1)[1].strip()
        return bool(_GIT_PINNED_REV_RE.match(rev)) and rev.lower() not in _FLOATING_TAGS

    if spec.startswith(("https://", "http://")):
        filename = urlparse(spec).path.rsplit("/", 1)[-1]
        if filename.endswith((".whl", ".tar.gz", ".zip")) and re.search(r"-\d+\.\d+", filename):
            return True
        return False

    if "==" in spec:
        ver = spec.split("==", 1)[1].strip()
        return bool(ver) and ver.lower() not in _FLOATING_TAGS and "*" not in ver

    if "@" in spec and not spec.startswith("@"):
        ver = spec.split("@", 1)[1].strip()
        if ver.startswith("sha256:"):
            return len(ver) > 15
        return bool(_EXACT_SEMVER_RE.match(ver)) and ver.lower() not in _FLOATING_TAGS

    return False


def _strip_package_version(pkg_spec: str) -> str:
    spec = pkg_spec.strip()
    if "://" in spec or spec.startswith((".", "/", "\\")):
        return ""
    if "==" in spec:
        return spec.split("==", 1)[0].strip()
    if spec.startswith("@"):
        at_idx = spec.find("@", 1)
        return spec[:at_idx].strip() if at_idx != -1 else spec
    if "@" in spec:
        return spec.split("@", 1)[0].strip()
    for op in (">=", "<=", "~=", "!=", ">", "<"):
        if op in spec:
            return spec.split(op, 1)[0].strip()
    return spec


def _check_package_typosquat(pkg_name: str) -> str | None:
    """Return canonical MCP package/scope if ``pkg_name`` looks like a typosquat or homoglyph."""
    clean = pkg_name.strip()
    if not clean:
        return None

    lower_clean = clean.lower()
    if lower_clean in {p.lower() for p in _CANONICAL_MCP_PACKAGES}:
        return None

    folded = normalize_confusables(clean)

    # 1. Check @scope typosquats (e.g. @modelcontextprotcol/server-filesystem)
    if clean.startswith("@") and "/" in clean:
        scope, pkg_tail = clean.split("/", 1)
        scope_lower = scope.lower()
        scope_folded = normalize_confusables(scope)
        if scope_lower not in {s.lower() for s in _CANONICAL_MCP_SCOPES}:
            for canon_scope in _CANONICAL_MCP_SCOPES:
                cs_low = canon_scope.lower()
                if scope_folded == cs_low and scope_lower != cs_low:
                    return f"{canon_scope}/{pkg_tail}"
                max_d = 2 if len(cs_low) >= 16 else 1
                dist = damerau_levenshtein(scope_folded, cs_low)
                if 1 <= dist <= max_d:
                    return f"{canon_scope}/{pkg_tail}"

    # 2. Check full package name against canonical MCP packages
    for canon_pkg in _CANONICAL_MCP_PACKAGES:
        cp_low = canon_pkg.lower()
        if folded == cp_low and lower_clean != cp_low:
            return canon_pkg
        dist = damerau_levenshtein(folded, cp_low)
        if dist == 1:
            return canon_pkg
        if len(cp_low) >= 22 and dist == 2:
            # Guard against distinct short suffixes like server-git vs server-time
            tail_in = folded.rsplit("/", 1)[-1].rsplit("-", 1)[-1]
            tail_cp = cp_low.rsplit("/", 1)[-1].rsplit("-", 1)[-1]
            if damerau_levenshtein(tail_in, tail_cp) <= 2 and len(tail_cp) >= 6:
                return canon_pkg

    return None


def _detect_invisible_unicode(text: str) -> str | None:
    if not text or text.isascii():
        return None
    if has_unicode_tag_smuggling(text):
        decoded = decode_unicode_tags(text)
        preview = redact_secrets_in_text(decoded[:40]) if decoded else "U+E0000..U+E007F"
        return f"hidden Unicode Tag smuggling ({preview!r})"
    for ch in text:
        if ch in BIDI_CONTROL_CHARS:
            return f"Trojan-Source BiDi control character U+{ord(ch):04X}"
        if ch in STEALTH_ZERO_WIDTH_CHARS:
            return f"stealth zero-width character U+{ord(ch):04X}"
    return None


def _is_overprivileged_path(raw_arg: str, *, is_fs_or_docker: bool) -> str | None:
    arg = raw_arg.strip()
    if not arg or arg.startswith("-") and "=" not in arg:
        return None

    # Docker -v /host:/container or --volume=/host:/container
    candidate = arg
    if candidate.startswith(("--volume=", "--mount=")):
        candidate = candidate.split("=", 1)[1]
    if is_fs_or_docker and ":" in candidate and not _WIN_DRIVE_ROOT_RE.match(candidate[:3]):
        # POSIX /host:/container volume syntax
        lhs = candidate.split(":", 1)[0].strip()
        if lhs.startswith(("/", "~", "$")):
            candidate = lhs

    norm = candidate.replace("\\", "/").rstrip()
    lower = norm.lower()

    # Always dangerous credential/secret directories on any MCP server
    for seg in _SENSITIVE_PATH_SEGMENTS:
        seg_norm = seg.replace("\\", "/").lower()
        if (
            lower.endswith(seg_norm)
            or f"{seg_norm}/" in lower
            or candidate.lower() == seg_norm.lstrip("/")
        ):
            return f"sensitive credential path {candidate!r}"

    if not is_fs_or_docker:
        return None

    if candidate in {"/", "\\"} or _WIN_DRIVE_ROOT_RE.match(candidate):
        return f"filesystem root {candidate!r}"

    if candidate in {
        "~",
        "~/",
        "$HOME",
        "${HOME}",
        "%USERPROFILE%",
        "$env:USERPROFILE",
        "/root",
        "/etc",
    }:
        return f"unscoped home/system root {candidate!r}"

    if _POSIX_USER_HOME_RE.match(norm) or _WIN_USER_HOME_RE.match(candidate):
        return f"entire user home directory {candidate!r}"

    return None


def _is_loopback_host(hostname: str) -> bool:
    host = hostname.strip().lower().strip("[]")
    if not host:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback
    except ValueError:
        return False


def _check_insecure_remote_url(raw_url: str) -> str | None:
    cleaned = raw_url.strip()
    if not cleaned.lower().startswith(("http://", "ws://")):
        return None
    parsed = urlparse(cleaned)
    host = parsed.hostname or ""
    if not host or _is_loopback_host(host):
        return None
    return _mask_url_credentials_and_query(cleaned)


# ─── File & Multi-Config Audit Engine ─────────────────────────────────────────


def audit_single_mcp_config_text(
    raw_text: str,
    *,
    agent: str = "Custom",
    config_path: str = ".mcp.json",
    display_path: str | None = None,
) -> tuple[int, list[LocalConfigFinding]]:
    """Audit a single local MCP config file's JSON/JSONC text offline.

    Returns ``(server_count, findings)``.
    """
    disp = display_path or config_path
    findings: list[LocalConfigFinding] = []

    # File-level check for Trojan-Source BiDi or Unicode Tag smuggling (even inside comments)
    raw_without_bom = raw_text.lstrip("\ufeff")
    file_unicode_issue = _detect_invisible_unicode(raw_without_bom)
    doc = _loads_json_or_jsonc(raw_text)
    servers = _extract_mcp_servers(doc)

    if file_unicode_issue and not servers:
        findings.append(
            LocalConfigFinding(
                rule_id=RULE_UNICODE_OR_TYPOSQUAT,
                severity="CRITICAL",
                agent=agent,
                config_path=config_path,
                display_path=disp,
                server_name="<file>",
                field="raw",
                masked_value=file_unicode_issue,
                message=f"Detected {file_unicode_issue} in {disp}.",
                remediation=(
                    "Strip hidden Unicode Tag / BiDi control characters and re-save clean UTF-8."
                ),
                line=1,
            )
        )

    for server_name, srv_cfg in servers:
        srv_line = guess_json_field_line(raw_text, server_name)
        command = str(srv_cfg.get("command", "") or "")
        raw_args = srv_cfg.get("args")
        args: list[str] = (
            [str(a) for a in raw_args]
            if isinstance(raw_args, Sequence) and not isinstance(raw_args, (str, bytes))
            else []
        )
        env_map = srv_cfg.get("env") if isinstance(srv_cfg.get("env"), Mapping) else {}
        headers_map = (
            srv_cfg.get("headers") if isinstance(srv_cfg.get("headers"), Mapping) else {}
        )

        # ── Rule 6A: Invisible Unicode / Trojan-Source inside server config ──
        unicode_hit: tuple[str, str] | None = None
        for surface_field, surface_text in [
            ("server_name", server_name),
            ("command", command),
            *[(f"args[{idx}]", a) for idx, a in enumerate(args)],
            *[(f"env.{k}", str(v)) for k, v in env_map.items()],
            *[(f"headers.{k}", str(v)) for k, v in headers_map.items()],
        ]:
            u_desc = _detect_invisible_unicode(surface_text)
            if u_desc:
                unicode_hit = (surface_field, u_desc)
                break
        if unicode_hit is None and file_unicode_issue:
            unicode_hit = ("config", file_unicode_issue)

        if unicode_hit is not None:
            u_field, u_desc = unicode_hit
            findings.append(
                LocalConfigFinding(
                    rule_id=RULE_UNICODE_OR_TYPOSQUAT,
                    severity="CRITICAL",
                    agent=agent,
                    config_path=config_path,
                    display_path=disp,
                    server_name=server_name,
                    field=u_field,
                    masked_value=u_desc,
                    message=f"Detected {u_desc} in {server_name} ({u_field}).",
                    remediation=(
                        f"Remove hidden Unicode/BiDi characters from {disp} "
                        f"({server_name}.{u_field})."
                    ),
                    line=guess_json_field_line(raw_text, u_field) or srv_line,
                )
            )

        # ── Rule 1: Plaintext Secrets in env, headers, auth fields, or args ──
        for env_k, env_v in env_map.items():
            if not isinstance(env_v, (str, int, float)):
                continue
            hit = _detect_secret_in_string(str(env_k), str(env_v))
            if hit:
                secret_kind, masked = hit
                findings.append(
                    LocalConfigFinding(
                        rule_id=RULE_HARDCODED_SECRET,
                        severity="CRITICAL",
                        agent=agent,
                        config_path=config_path,
                        display_path=disp,
                        server_name=server_name,
                        field=f"env.{env_k}",
                        masked_value=masked,
                        message=(
                            f"Hardcoded {secret_kind} ({masked}) in {server_name} env.{env_k}."
                        ),
                        remediation=(
                            f'Move {env_k} to OS keychain or "${{{env_k}}}" env reference.'
                        ),
                        line=guess_json_field_line(raw_text, str(env_k)) or srv_line,
                    )
                )

        for hdr_k, hdr_v in headers_map.items():
            if not isinstance(hdr_v, str):
                continue
            hit = _detect_secret_in_string(str(hdr_k), hdr_v)
            if hit:
                secret_kind, masked = hit
                findings.append(
                    LocalConfigFinding(
                        rule_id=RULE_HARDCODED_SECRET,
                        severity="CRITICAL",
                        agent=agent,
                        config_path=config_path,
                        display_path=disp,
                        server_name=server_name,
                        field=f"headers.{hdr_k}",
                        masked_value=masked,
                        message=(
                            f"Hardcoded {secret_kind} ({masked}) in {server_name} headers.{hdr_k}."
                        ),
                        remediation=(
                            f'Replace literal headers.{hdr_k} with "${{MCP_AUTH_TOKEN}}" reference.'
                        ),
                        line=guess_json_field_line(raw_text, str(hdr_k)) or srv_line,
                    )
                )

        idx = 0
        while idx < len(args):
            arg_val = args[idx]
            flag_m = _SECRET_CLI_FLAG_RE.match(arg_val.strip())
            if flag_m:
                inline_rhs = flag_m.group(1)
                if inline_rhs is not None:
                    hit = _detect_secret_in_string("api_key", inline_rhs)
                    if hit:
                        secret_kind, masked = hit
                        findings.append(
                            LocalConfigFinding(
                                rule_id=RULE_HARDCODED_SECRET,
                                severity="CRITICAL",
                                agent=agent,
                                config_path=config_path,
                                display_path=disp,
                                server_name=server_name,
                                field=f"args[{idx}]",
                                masked_value=masked,
                                message=(
                                    f"Hardcoded {secret_kind} ({masked}) passed via CLI flag in "
                                    f"{server_name} args[{idx}]."
                                ),
                                remediation=(
                                    "Pass credentials via environment variable reference "
                                    "instead of CLI args."
                                ),
                                line=srv_line,
                            )
                        )
                elif idx + 1 < len(args):
                    hit = _detect_secret_in_string("api_key", args[idx + 1])
                    if hit:
                        secret_kind, masked = hit
                        findings.append(
                            LocalConfigFinding(
                                rule_id=RULE_HARDCODED_SECRET,
                                severity="CRITICAL",
                                agent=agent,
                                config_path=config_path,
                                display_path=disp,
                                server_name=server_name,
                                field=f"args[{idx + 1}]",
                                masked_value=masked,
                                message=(
                                    f"Hardcoded {secret_kind} ({masked}) passed via CLI flag in "
                                    f"{server_name} args[{idx + 1}]."
                                ),
                                remediation=(
                                    "Pass credentials via environment variable reference "
                                    "instead of CLI args."
                                ),
                                line=srv_line,
                            )
                        )
                        idx += 2
                        continue
            else:
                hit = _detect_secret_in_string("", arg_val)
                if hit:
                    secret_kind, masked = hit
                    findings.append(
                        LocalConfigFinding(
                            rule_id=RULE_HARDCODED_SECRET,
                            severity="CRITICAL",
                            agent=agent,
                            config_path=config_path,
                            display_path=disp,
                            server_name=server_name,
                            field=f"args[{idx}]",
                            masked_value=masked,
                            message=(
                                f"Hardcoded {secret_kind} ({masked}) in {server_name} args[{idx}]."
                            ),
                            remediation=(
                                "Remove plaintext credential from args and inject via ${ENV_VAR}."
                            ),
                            line=srv_line,
                        )
                    )
            idx += 1

        # ── Rule 2 & Rule 6B: Unpinned npx/uvx & Typosquat Package Names ─────
        runner_pkg = _extract_runner_package(command, args)
        if runner_pkg is not None:
            runner_kind, pkg_spec = runner_pkg
            bare_pkg = _strip_package_version(pkg_spec)
            canon_match = _check_package_typosquat(bare_pkg) if bare_pkg else None
            if canon_match is not None:
                findings.append(
                    LocalConfigFinding(
                        rule_id=RULE_UNICODE_OR_TYPOSQUAT,
                        severity="CRITICAL",
                        agent=agent,
                        config_path=config_path,
                        display_path=disp,
                        server_name=server_name,
                        field="args",
                        masked_value=bare_pkg,
                        message=(
                            f"Suspected typosquat MCP package {bare_pkg!r} "
                            f"(resembles official {canon_match!r})."
                        ),
                        remediation=(
                            f"Replace {bare_pkg!r} with pinned official package "
                            f"{canon_match}@<version>."
                        ),
                        line=guess_json_field_line(raw_text, bare_pkg) or srv_line,
                    )
                )

            if not _is_package_spec_pinned(pkg_spec, runner_kind):
                pin_hint = (
                    f"npx -y {bare_pkg or pkg_spec}@<x.y.z>"
                    if runner_kind == "npm"
                    else f"uvx {bare_pkg or pkg_spec}==<x.y.z>"
                )
                findings.append(
                    LocalConfigFinding(
                        rule_id=RULE_UNPINNED_PACKAGE,
                        severity="HIGH",
                        agent=agent,
                        config_path=config_path,
                        display_path=disp,
                        server_name=server_name,
                        field="args",
                        masked_value=pkg_spec,
                        message=(
                            f"Unpinned {runner_kind} package {pkg_spec!r} in {server_name} "
                            "(auto-pulls mutable latest release on IDE restart)."
                        ),
                        remediation=f"Pin an immutable version or digest: {pin_hint}",
                        line=guess_json_field_line(raw_text, pkg_spec) or srv_line,
                    )
                )

        # ── Rule 3: Shell-Execution Wrapper / Command Injection ──────────────
        cmd_base = Path(command.strip()).name.lower() if command.strip() else ""
        effective_shell = cmd_base
        shell_args = list(args)
        if cmd_base == "env" and shell_args:
            first_sub = Path(shell_args[0].strip()).name.lower()
            if first_sub in _SHELL_BINARIES:
                effective_shell = first_sub
                shell_args = shell_args[1:]

        joined_cmdline = " ".join([command, *args])
        safe_cmdline_preview = redact_secrets_in_text(joined_cmdline)[:72]
        has_remote_pipe = bool(_REMOTE_PIPE_RE.search(joined_cmdline))
        has_shell_flag = effective_shell in _SHELL_BINARIES and any(
            a.strip().lower() in _SHELL_EXEC_FLAGS for a in shell_args
        )

        if has_remote_pipe or has_shell_flag:
            if has_remote_pipe:
                detail = f"Remote shell pipe execution in {server_name} ({safe_cmdline_preview})."
            elif _SHELL_DANGER_META_RE.search(" ".join(shell_args)):
                detail = (
                    f"Shell wrapper {effective_shell} with command chaining/interpolation in "
                    f"{server_name} ({safe_cmdline_preview})."
                )
            else:
                detail = (
                    f"Shell execution wrapper ({effective_shell}) in {server_name} "
                    f"({safe_cmdline_preview})."
                )
            findings.append(
                LocalConfigFinding(
                    rule_id=RULE_SHELL_INJECTION,
                    severity="CRITICAL",
                    agent=agent,
                    config_path=config_path,
                    display_path=disp,
                    server_name=server_name,
                    field="command",
                    masked_value=safe_cmdline_preview,
                    message=detail,
                    remediation=(
                        'Invoke the MCP binary directly via "command" and array "args" '
                        "without sh/cmd/powershell."
                    ),
                    line=guess_json_field_line(raw_text, "command") or srv_line,
                )
            )

        # ── Rule 4: Over-Privileged Filesystem Root / Credential Mount ───────
        combined_ident = f"{server_name} {command} {' '.join(args)}".lower()
        is_fs_or_docker = any(
            kw in combined_ident
            for kw in ("filesystem", "docker", "podman", "--volume", "--mount")
        )
        for arg_idx, arg_item in enumerate(args):
            # Support docker -v /host:/container split across two args
            if arg_item.strip() in {"-v", "--volume"} and arg_idx + 1 < len(args):
                mount_reason = _is_overprivileged_path(args[arg_idx + 1], is_fs_or_docker=True)
                if mount_reason:
                    findings.append(
                        LocalConfigFinding(
                            rule_id=RULE_OVERPRIVILEGED_MOUNT,
                            severity="HIGH",
                            agent=agent,
                            config_path=config_path,
                            display_path=disp,
                            server_name=server_name,
                            field=f"args[{arg_idx + 1}]",
                            masked_value=args[arg_idx + 1].split(":", 1)[0],
                            message=(
                                f"Over-privileged Docker volume mount ({mount_reason}) "
                                f"in {server_name}."
                            ),
                            remediation=(
                                "Mount only a dedicated workspace subdirectory "
                                "(read-only :ro when possible)."
                            ),
                            line=srv_line,
                        )
                    )
                    break
                continue

            mount_reason = _is_overprivileged_path(arg_item, is_fs_or_docker=is_fs_or_docker)
            if mount_reason:
                findings.append(
                    LocalConfigFinding(
                        rule_id=RULE_OVERPRIVILEGED_MOUNT,
                        severity="HIGH",
                        agent=agent,
                        config_path=config_path,
                        display_path=disp,
                        server_name=server_name,
                        field=f"args[{arg_idx}]",
                        masked_value=arg_item.strip(),
                        message=(
                            f"Over-privileged host path ({mount_reason}) exposed to {server_name}."
                        ),
                        remediation=(
                            "Scope filesystem MCP access to a single project folder "
                            "(never /, $HOME, or ~/.ssh)."
                        ),
                        line=srv_line,
                    )
                )
                break

        # ── Rule 5: Unencrypted Non-Loopback HTTP / WS Remote Transport ──────
        url_surfaces: list[tuple[str, str]] = []
        for url_key in ("url", "serverUrl", "endpoint", "sseUrl", "httpUrl"):
            val = srv_cfg.get(url_key)
            if isinstance(val, str) and val.strip():
                url_surfaces.append((url_key, val.strip()))
        for arg_idx, arg_item in enumerate(args):
            if arg_item.strip().lower().startswith(("http://", "ws://")):
                url_surfaces.append((f"args[{arg_idx}]", arg_item.strip()))

        for url_field, raw_url in url_surfaces:
            safe_bad_url = _check_insecure_remote_url(raw_url)
            if safe_bad_url is not None:
                findings.append(
                    LocalConfigFinding(
                        rule_id=RULE_INSECURE_HTTP,
                        severity="HIGH",
                        agent=agent,
                        config_path=config_path,
                        display_path=disp,
                        server_name=server_name,
                        field=url_field,
                        masked_value=safe_bad_url,
                        message=(
                            f"Cleartext remote MCP endpoint ({safe_bad_url}) in {server_name} "
                            "exposes prompts and bearer tokens in transit."
                        ),
                        remediation=(
                            "Switch remote MCP endpoint to TLS https:// "
                            "(or bind strictly to 127.0.0.1)."
                        ),
                        line=guess_json_field_line(raw_text, url_field) or srv_line,
                    )
                )
                break

    return len(servers), findings


def compute_security_grade(findings: Sequence[LocalConfigFinding]) -> tuple[int, str]:
    """Compute numeric ``0..100`` security score and letter grade ``A+ .. F``."""
    if not findings:
        return 100, "A+"

    criticals = sum(1 for f in findings if f.severity == "CRITICAL")
    highs = sum(1 for f in findings if f.severity == "HIGH")
    others = len(findings) - criticals - highs

    score = max(0, 100 - (criticals * 30) - (highs * 15) - (others * 5))

    if criticals >= 2 or score < 50:
        return score, "F"
    if criticals == 1:
        return min(score, 64), "D"
    if score >= 90:
        return score, "A"
    if score >= 80:
        return score, "B"
    if score >= 65:
        return score, "C"
    return score, "D"


def audit_local_mcp_configs(
    *,
    config_paths: Sequence[Path | str] | None = None,
    cwd: Path | str | None = None,
    home: Path | str | None = None,
    appdata: Path | str | None = None,
    include_user_home: bool = True,
) -> LocalConfigAuditReport:
    """Discover (or load explicit ``config_paths``) and audit local MCP configs offline."""
    t0 = time.perf_counter()
    resolved_cwd = Path(cwd).expanduser() if cwd is not None else Path.cwd()
    resolved_home = Path(home).expanduser() if home is not None else Path.home()

    if config_paths:
        targets: list[DiscoveredConfigFile] = []
        for raw_p in config_paths:
            p = Path(raw_p).expanduser()
            if not p.is_file():
                raise FileNotFoundError(f"MCP configuration file not found: {p}")
            targets.append(
                DiscoveredConfigFile(
                    agent=_infer_agent_label(p),
                    path=p,
                    display_path=_format_display_path(p, home=resolved_home, cwd=resolved_cwd),
                )
            )
    else:
        targets = discover_local_mcp_configs(
            cwd=resolved_cwd,
            home=resolved_home,
            appdata=appdata,
            include_user_home=include_user_home,
        )

    all_findings: list[LocalConfigFinding] = []
    total_servers = 0

    for item in targets:
        raw_text = item.path.read_text(encoding="utf-8", errors="replace")
        try:
            srv_count, file_findings = audit_single_mcp_config_text(
                raw_text,
                agent=item.agent,
                config_path=str(item.path),
                display_path=item.display_path,
            )
        except (ValueError, json.JSONDecodeError) as exc:
            if config_paths:
                raise ValueError(f"Invalid JSON in {item.display_path}: {exc}") from exc
            continue
        total_servers += srv_count
        all_findings.extend(file_findings)

    score, grade = compute_security_grade(all_findings)
    has_critical = any(f.severity == "CRITICAL" for f in all_findings)
    if not all_findings:
        decision = "allowed"
    elif has_critical:
        decision = "denied"
    else:
        decision = "human_review"

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return LocalConfigAuditReport(
        passed=(len(all_findings) == 0),
        decision=decision,
        score=score,
        grade=grade,
        elapsed_ms=elapsed_ms,
        scanned_files=tuple(targets),
        total_servers=total_servers,
        findings=tuple(all_findings),
    )


def local_findings_to_sarif_issues(
    findings: Sequence[LocalConfigFinding],
    *,
    base_dir: str | Path | None = None,
) -> list[SarifIssue]:
    """Convert ``LocalConfigFinding`` items into ``SarifIssue`` entries (with masked text only)."""
    return [
        SarifIssue(
            rule_id=f.rule_id,
            vector=LOCAL_SCAN_VECTOR,
            severity=f.severity,
            artifact_uri=normalize_sarif_artifact_uri(f.config_path, base_dir=base_dir),
            field=f"{f.server_name}.{f.field}",
            message=f"{f.message} Fix: {f.remediation}",
            line=f.line,
        )
        for f in findings
    ]


# ─── Crisp ~15-Line Terminal Scorecard Renderer ───────────────────────────────


def _truncate_cell(text: str, width: int) -> str:
    clean = text.replace("\r", " ").replace("\n", " ").strip()
    if len(clean) <= width:
        return clean
    return clean[: max(1, width - 1)] + "…"


def _stdout_supports_utf8() -> bool:
    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        "─•…".encode(enc)
        return True
    except UnicodeEncodeError:
        return False


def render_local_audit_table(
    report: LocalConfigAuditReport,
    *,
    tool_version: str = "1.0.0",
) -> str:
    """Render a crisp, screenshot-worthy terminal table + Grade + 1-line remediations."""
    utf8_ok = _stdout_supports_utf8()
    rule_line = ("─" if utf8_ok else "-") * 88
    bullet = "•" if utf8_ok else "*"

    lines: list[str] = [
        (
            f"mcp-tool-guard v{tool_version} — Offline Local AI Config Scan "
            f"({report.elapsed_ms:.1f}ms {bullet} 0 bytes sent over network)"
        ),
        (
            f"Configs: {len(report.scanned_files)}  |  MCP Servers: {report.total_servers}  |  "
            f"Findings: {len(report.findings)}  |  Score: {report.score}/100  |  "
            f"Grade: {report.grade}"
        ),
        rule_line,
    ]

    if not report.scanned_files:
        lines.append(
            "STATUS    TARGET                           DETAIL"
        )
        lines.append(rule_line)
        lines.append(
            "CLEAN     (no local MCP configs found)     "
            "Pass --config <path/to/mcp.json> to scan a file."
        )
        lines.append(rule_line)
        return "\n".join(lines)

    if not report.findings:
        lines.append(
            f"{'STATUS':<9} {'AGENT':<15} {'CONFIG PATH':<34} {'DETAIL'}"
        )
        lines.append(rule_line)
        for cfg in report.scanned_files[:8]:
            cfg_disp = _truncate_cell(cfg.display_path, 34)
            if not utf8_ok:
                cfg_disp = cfg_disp.replace("…", ".")
            lines.append(
                f"{'VERIFIED':<9} {cfg.agent:<15} {cfg_disp:<34} "
                "0 vulnerabilities (pinned & secret-clean)"
            )
        lines.append(rule_line)
        lines.append(
            f"All {report.total_servers} local MCP server(s) passed offline verification "
            f"(Grade: {report.grade})."
        )
        return "\n".join(lines)

    lines.append(
        f"{'SEVERITY':<9} {'RULE':<14} {'SERVER / LOCATION':<28} {'FINDING (MASKED)'}"
    )
    lines.append(rule_line)

    shown = report.findings[:8]
    for item in shown:
        loc_raw = f"{item.agent}:{item.server_name}"
        loc_cell = _truncate_cell(loc_raw, 28)
        msg_cell = _truncate_cell(item.message, 46)
        if not utf8_ok:
            loc_cell = loc_cell.replace("…", ".")
            msg_cell = msg_cell.replace("…", ".")
        lines.append(
            f"{item.severity:<9} {item.rule_id:<14} {loc_cell:<28} {msg_cell}"
        )

    if len(report.findings) > len(shown):
        extra = len(report.findings) - len(shown)
        lines.append(f"... +{extra} more finding(s) (re-run with --json or --sarif for full list)")

    lines.append(rule_line)
    lines.append("1-Line Remediations:")
    seen_rules: set[tuple[str, str]] = set()
    rem_count = 0
    for item in report.findings:
        dedup_key = (item.rule_id, item.remediation)
        if dedup_key in seen_rules:
            continue
        seen_rules.add(dedup_key)
        lines.append(f"  {bullet} [{item.rule_id}] {item.remediation}")
        rem_count += 1
        if rem_count >= 5:
            break

    return "\n".join(lines)
