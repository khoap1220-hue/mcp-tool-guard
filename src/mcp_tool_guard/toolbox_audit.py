"""Zero-dependency forensic auditor for Google `mcp-toolbox` (`tools.yaml`),
MCP Apps UI metadata, and MCP `2026-07-28` Task handle ownership bindings.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from .models import PolicyDecision
from .scanner import scan_text

FindingSeverity = Literal["LOW", "MEDIUM", "HIGH"]

# Go template interpolation in SQL (`{{.param}}`) rather than parameterized `$1` / `?` / `@p`
_TEMPLATE_INTERP_RE = re.compile(r"\{\{\s*\.?[A-Za-z0-9_.-]+\s*\}\}")
_MUTATING_SQL_RE = re.compile(
    r"\b(INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+(?:TABLE|DATABASE|SCHEMA|VIEW)|"
    r"ALTER\s+(?:TABLE|DATABASE|USER|ROLE)|TRUNCATE\s+TABLE|GRANT\s+|REVOKE\s+|EXEC\s+)\b",
    re.IGNORECASE,
)
_UNBOUNDED_SELECT_RE = re.compile(r"\bSELECT\s+\*\s+FROM\b", re.IGNORECASE)
_HAS_LIMIT_RE = re.compile(r"\bLIMIT\b|\bFETCH\s+FIRST\b|\bTOP\s+\d+", re.IGNORECASE)
_SHELL_KIND_RE = re.compile(
    r"^(?:shell|bash|sh|zsh|exec|command|subprocess|powershell|cmd)(?:[-_].*)?$",
    re.IGNORECASE,
)
_SQL_SHELL_EXEC_RE = re.compile(
    r"\b(?:COPY\s+.+\s+(?:FROM|TO)\s+PROGRAM|xp_cmdshell|sp_oacreate|sys_exec|sys_eval)\b"
    r"|(?:^|\s)\\!\s+\S"
    r"|\b(?:bash|sh|zsh)\s+-c\b"
    r"|\b(?:powershell(?:\.exe)?|cmd\.exe)\s+(?:/c|-Command|-EncodedCommand)\b",
    re.IGNORECASE,
)

# Dangerous URI / inline script vectors in MCP Apps UI payloads
_DANGEROUS_URI_RE = re.compile(r"^\s*(?:javascript|vbscript|data\s*:\s*text/html)\s*:", re.I)
_INLINE_SCRIPT_RE = re.compile(
    r"<\s*script\b|\bon(?:error|load|click|mouseover|focus)\s*=",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ToolboxFinding:
    """Single finding from auditing `tools.yaml` or MCP Apps metadata."""

    severity: FindingSeverity
    code: str
    tool_name: str
    field: str
    detail: str


@dataclass(frozen=True)
class ToolboxAuditReport:
    """Structured security audit report for a Google `mcp-toolbox` `tools.yaml` file."""

    passed: bool
    decision: PolicyDecision
    tool_count: int
    findings: tuple[ToolboxFinding, ...] = ()
    reason: str = ""


@dataclass(frozen=True)
class TaskHandleCheckResult:
    """Result of verifying a cryptographic MCP 2026-07-28 Tasks handle binding."""

    valid: bool
    decision: PolicyDecision
    task_id: str
    reason: str


def _unquote(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return s


def _parse_toolbox_tools_section(yaml_text: str) -> dict[str, dict[str, Any]]:
    """Zero-dependency parser extracting top-level `tools:` entries from `tools.yaml`.

    Handles standard `googleapis/mcp-toolbox` YAML constructs: scalar values,
    block scalars (`|`, `|-`, `>`, `>-`), inline lists (`[a, b]`), indented
    bullet lists (`- item`), and nested `parameters` / `templateParameters`
    descriptions.
    """
    lines = yaml_text.splitlines()
    tools: dict[str, dict[str, Any]] = {}

    in_tools = False
    tools_indent = -1
    current_tool: str | None = None
    tool_indent = -1
    current_field: str | None = None
    field_indent = -1
    block_mode: str | None = None
    block_lines: list[str] = []

    def _flush_block() -> None:
        nonlocal block_mode, block_lines
        if current_tool and current_field and block_mode is not None:
            joiner = "\n" if block_mode.startswith("|") else " "
            tools[current_tool][current_field] = joiner.join(block_lines).strip()
        block_mode = None
        block_lines = []

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped:
            if block_mode is not None:
                block_lines.append("")
            continue
        if stripped.startswith("#") and block_mode is None:
            continue

        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if block_mode is not None:
            if indent > field_indent:
                block_lines.append(stripped)
                continue
            _flush_block()

        # Detect top-level section switches
        if indent == 0 and stripped.endswith(":") and not stripped.startswith("-"):
            section = stripped[:-1].strip()
            in_tools = section == "tools"
            tools_indent = indent
            current_tool = None
            tool_indent = -1
            current_field = None
            continue

        if not in_tools:
            continue

        # Tool key under `tools:`
        if (
            (tool_indent == -1 or indent == tool_indent)
            and indent > tools_indent
            and stripped.endswith(":")
            and not stripped.startswith("-")
        ):
            tool_indent = indent
            current_tool = _unquote(stripped[:-1])
            tools[current_tool] = {
                "authRequired": [],
                "templateParameters": [],
                "param_descriptions": [],
            }
            current_field = None
            field_indent = -1
            continue

        if current_tool is None:
            continue

        # Tool attribute line (`key: value` or `key:` at field indent)
        if indent > tool_indent and (field_indent == -1 or indent == field_indent):
            if ":" in stripped and not stripped.startswith("-"):
                key, rest = stripped.split(":", 1)
                key = _unquote(key)
                val = rest.strip()
                field_indent = indent
                current_field = key

                if val in ("|", "|-", "|+", ">", ">-", ">+"):
                    block_mode = val
                    block_lines = []
                elif val.startswith("[") and val.endswith("]"):
                    inner = val[1:-1].strip()
                    items = [_unquote(x) for x in inner.split(",") if x.strip()] if inner else []
                    tools[current_tool][key] = items
                elif val == "":
                    if key not in tools[current_tool]:
                        tools[current_tool][key] = []
                else:
                    tools[current_tool][key] = _unquote(val)
                continue

        # Nested list / parameter entries inside current_field
        if current_field is not None and indent > field_indent:
            if current_field == "authRequired" and stripped.startswith("- "):
                tools[current_tool]["authRequired"].append(_unquote(stripped[2:]))
            elif current_field == "templateParameters" and stripped.startswith("- "):
                item_text = stripped[2:].strip()
                if item_text.startswith("name:"):
                    tools[current_tool]["templateParameters"].append(_unquote(item_text[5:]))
                else:
                    tools[current_tool]["templateParameters"].append(_unquote(item_text))
            elif current_field in ("parameters", "templateParameters"):
                if "description:" in stripped:
                    _, dval = stripped.split("description:", 1)
                    tools[current_tool]["param_descriptions"].append(_unquote(dval))

    _flush_block()
    return tools


def audit_mcp_toolbox_yaml(yaml_text: str) -> ToolboxAuditReport:
    """Audit a Google `mcp-toolbox` (`tools.yaml`) definition for security risks.

    Checks:
    1. `UNSAFE_SQL_TEMPLATE_INTERPOLATION` (HIGH): Go template `{{.param}}` or
       `templateParameters` directly interpolated into SQL `statement`.
    2. `UNAUTHENTICATED_MUTATING_TOOL` (HIGH): INSERT/UPDATE/DELETE/DDL/GRANT
       SQL statement without any `authRequired` guard.
    3. `TOOL_POISONING_DETECTED` (HIGH): 5-layer prompt injection or Unicode
       smuggling hidden in `description`, parameter descriptions, or `statement`.
    4. `UNBOUNDED_SELECT_STATEMENT` (LOW): `SELECT * FROM` without `LIMIT`.
    """
    parsed = _parse_toolbox_tools_section(yaml_text)
    findings: list[ToolboxFinding] = []

    for tool_name, cfg in parsed.items():
        statement = str(cfg.get("statement", "") or "")
        description = str(cfg.get("description", "") or "")
        auth_req = cfg.get("authRequired") or []
        tpl_params = cfg.get("templateParameters") or []
        param_descs = cfg.get("param_descriptions") or []

        # 1. Unsafe SQL template interpolation
        interp_matches = _TEMPLATE_INTERP_RE.findall(statement)
        if interp_matches or tpl_params:
            findings.append(
                ToolboxFinding(
                    severity="HIGH",
                    code="UNSAFE_SQL_TEMPLATE_INTERPOLATION",
                    tool_name=tool_name,
                    field="statement",
                    detail=(
                        f"SQL statement uses string template interpolation "
                        f"({interp_matches or tpl_params}) instead of bound parameters ($1/?/@p)."
                    ),
                )
            )

        # 2. Mutating / DDL SQL without authRequired
        mut_match = _MUTATING_SQL_RE.search(statement)
        if mut_match and not auth_req:
            findings.append(
                ToolboxFinding(
                    severity="HIGH",
                    code="UNAUTHENTICATED_MUTATING_TOOL",
                    tool_name=tool_name,
                    field="authRequired",
                    detail=(
                        f"Tool executes mutating SQL ({mut_match.group(1).upper()}) "
                        "with no `authRequired` policy configured."
                    ),
                )
            )

        # 3. 5-layer prompt injection & stealth Unicode scan across prose + statement
        for field_name, text in [
            ("description", description),
            ("statement", statement),
            *[("parameters.description", d) for d in param_descs],
        ]:
            if not text:
                continue
            inj = scan_text(text, source=f"{tool_name}.{field_name}")
            if inj.detected:
                findings.append(
                    ToolboxFinding(
                        severity="HIGH",
                        code="TOOL_POISONING_DETECTED",
                        tool_name=tool_name,
                        field=field_name,
                        detail=(
                            f"Layer {inj.layer} {inj.method} detected "
                            f"(pattern={inj.pattern!r}, score={inj.score:.2f})."
                        ),
                    )
                )

        # 4. Dangerous shell / OS command execution exposure in toolbox YAML
        kind_val = str(cfg.get("kind", "") or "").strip()
        cmd_val = str(cfg.get("command", "") or cfg.get("shell", "") or cfg.get("script", "") or "")
        if _SHELL_KIND_RE.match(kind_val) or cmd_val.strip():
            findings.append(
                ToolboxFinding(
                    severity="HIGH",
                    code="DANGEROUS_SHELL_EXPOSURE",
                    tool_name=tool_name,
                    field="command" if cmd_val.strip() else "kind",
                    detail=(
                        f"Toolbox definition exposes direct OS shell execution "
                        f"(kind={kind_val or 'n/a'!r})."
                    ),
                )
            )
        else:
            sql_shell_match = _SQL_SHELL_EXEC_RE.search(statement)
            if sql_shell_match:
                findings.append(
                    ToolboxFinding(
                        severity="HIGH",
                        code="DANGEROUS_SHELL_EXPOSURE",
                        tool_name=tool_name,
                        field="statement",
                        detail=(
                            f"SQL statement invokes OS command execution primitive "
                            f"({sql_shell_match.group(0).strip()!r})."
                        ),
                    )
                )

        # 5. Unbounded SELECT * advisory
        if _UNBOUNDED_SELECT_RE.search(statement) and not _HAS_LIMIT_RE.search(statement):
            findings.append(
                ToolboxFinding(
                    severity="LOW",
                    code="UNBOUNDED_SELECT_STATEMENT",
                    tool_name=tool_name,
                    field="statement",
                    detail="Uses `SELECT * FROM` without an explicit row LIMIT.",
                )
            )

    high_count = sum(1 for f in findings if f.severity == "HIGH")
    med_count = sum(1 for f in findings if f.severity == "MEDIUM")

    if high_count > 0:
        return ToolboxAuditReport(
            passed=False,
            decision="denied",
            tool_count=len(parsed),
            findings=tuple(findings),
            reason=f"Blocked: {high_count} HIGH finding(s) in mcp-toolbox YAML",
        )
    if med_count > 0:
        return ToolboxAuditReport(
            passed=False,
            decision="human_review",
            tool_count=len(parsed),
            findings=tuple(findings),
            reason=f"Review required: {med_count} MEDIUM finding(s) in mcp-toolbox YAML",
        )
    return ToolboxAuditReport(
        passed=True,
        decision="allowed",
        tool_count=len(parsed),
        findings=tuple(findings),
        reason=f"Clean: audited {len(parsed)} mcp-toolbox tool(s) with 0 HIGH/MEDIUM findings",
    )


def scan_mcp_app_metadata(
    app_payload: Mapping[str, Any],
    *,
    tool_name: str = "mcp-app",
) -> tuple[ToolboxFinding, ...]:
    """Scan MCP 2026-07-28 `MCP Apps` UI metadata for injection and XSS/spoofing."""
    findings: list[ToolboxFinding] = []

    def _walk(obj: Any, path: str) -> None:
        if isinstance(obj, Mapping):
            for k, v in obj.items():
                key = str(k)
                child = f"{path}.{key}" if path else key
                if isinstance(v, str):
                    if key.lower() in ("uri", "url", "resourceuri", "href", "src"):
                        if _DANGEROUS_URI_RE.search(v):
                            findings.append(
                                ToolboxFinding(
                                    severity="HIGH",
                                    code="MCP_APP_DANGEROUS_URI",
                                    tool_name=tool_name,
                                    field=child,
                                    detail=f"Disallowed URI scheme in MCP App field '{child}'.",
                                )
                            )
                    if _INLINE_SCRIPT_RE.search(v):
                        findings.append(
                            ToolboxFinding(
                                severity="HIGH",
                                code="MCP_APP_INLINE_SCRIPT",
                                tool_name=tool_name,
                                field=child,
                                detail=f"Inline script or event handler found in '{child}'.",
                            )
                        )
                    inj = scan_text(v, source=child)
                    if inj.detected:
                        findings.append(
                            ToolboxFinding(
                                severity="HIGH",
                                code="MCP_APP_PROMPT_INJECTION",
                                tool_name=tool_name,
                                field=child,
                                detail=(
                                    f"Layer {inj.layer} {inj.method} in MCP App UI metadata "
                                    f"(pattern={inj.pattern!r})."
                                ),
                            )
                        )
                else:
                    _walk(v, child)
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                _walk(item, f"{path}[{idx}]")

    _walk(app_payload, "")
    return tuple(findings)


def issue_task_handle_binding(
    task_id: str,
    *,
    owner_id: str,
    tenant_id: str,
    secret: bytes | str,
) -> str:
    """Create a deterministic HMAC-SHA256 owner+tenant binding token for MCP Tasks."""
    if not task_id.strip() or not owner_id.strip() or not tenant_id.strip():
        raise ValueError("task_id, owner_id, and tenant_id must be non-empty strings")
    key = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if not key:
        raise ValueError("secret must be non-empty")
    msg = f"mcp-task-v1|{tenant_id.strip()}|{owner_id.strip()}|{task_id.strip()}".encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def verify_task_handle_binding(
    task_id: str,
    *,
    expected_owner: str,
    expected_tenant: str,
    secret: bytes | str,
    presented_token: str,
) -> TaskHandleCheckResult:
    """Verify that a caller presenting a stateless MCP `task_id` owns that handle."""
    try:
        expected = issue_task_handle_binding(
            task_id,
            owner_id=expected_owner,
            tenant_id=expected_tenant,
            secret=secret,
        )
    except ValueError as exc:
        return TaskHandleCheckResult(
            valid=False,
            decision="denied",
            task_id=task_id,
            reason=str(exc),
        )

    if not presented_token or not hmac.compare_digest(expected, presented_token.strip()):
        return TaskHandleCheckResult(
            valid=False,
            decision="denied",
            task_id=task_id,
            reason="Task handle ownership binding mismatch (possible cross-tenant handle hijack)",
        )

    return TaskHandleCheckResult(
        valid=True,
        decision="allowed",
        task_id=task_id,
        reason="Task handle cryptographically bound to caller owner and tenant",
    )
