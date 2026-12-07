"""SARIF v2.1.0 & GitHub Actions ``$GITHUB_STEP_SUMMARY`` formatter for mcp-tool-guard."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .a2a_guard import A2AFinding

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
DEFAULT_HELP_URI = "https://khoaphan.dev/mcp/"
REPO_INFORMATION_URI = "https://github.com/khoap1220-hue/mcp-tool-guard"
VERIFIED_BADGE_MARKDOWN = (
    "[![MCP Guard: Verified]"
    "(https://img.shields.io/badge/MCP_Guard-Verified-00c853?logo=shield&logoColor=white)]"
    "(https://github.com/khoap1220-hue/mcp-tool-guard)"
)


@dataclass(frozen=True)
class SarifIssue:
    """Normalized finding across MCP tool scanning, A2A AgentCard auditing, and A2A SCA."""

    rule_id: str
    vector: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW | INFO
    artifact_uri: str
    field: str
    message: str
    line: int = 1


@dataclass(frozen=True)
class SummaryCheckRow:
    """One check row rendered into ``$GITHUB_STEP_SUMMARY`` Markdown scorecard."""

    check_name: str
    target: str
    passed: bool
    decision: str
    finding_count: int
    note: str = ""


def _sarif_level(severity: str) -> str:
    sev = severity.strip().upper()
    if sev in {"CRITICAL", "HIGH"}:
        return "error"
    if sev == "MEDIUM":
        return "warning"
    return "note"


def _security_severity_score(severity: str) -> str:
    sev = severity.strip().upper()
    if sev == "CRITICAL":
        return "9.2"
    if sev == "HIGH":
        return "7.8"
    if sev == "MEDIUM":
        return "5.5"
    if sev == "LOW":
        return "3.1"
    return "1.0"


def _rule_display_name(rule_id: str) -> str:
    tokens = [t for t in re.split(r"[^A-Za-z0-9]+", rule_id) if t]
    if not tokens:
        return "SecurityGuardFinding"
    return "".join(t[:1].upper() + t[1:].lower() if t.isupper() else t for t in tokens)


def normalize_sarif_artifact_uri(raw_target: str, *, base_dir: str | Path | None = None) -> str:
    """Convert a local path or HTTPS URL into a valid SARIF v2.1.0 relative artifact URI."""
    cleaned = raw_target.strip()
    if not cleaned:
        return ".well-known/agent-card.json"

    if cleaned.startswith(("https://", "http://")):
        parsed = urlparse(cleaned)
        rel_path = (parsed.path or "").lstrip("/")
        return rel_path or ".well-known/agent-card.json"

    p = Path(cleaned)
    if base_dir is not None:
        try:
            return p.resolve().relative_to(Path(base_dir).resolve()).as_posix()
        except ValueError:
            pass
    if p.is_absolute():
        try:
            return p.resolve().relative_to(Path.cwd().resolve()).as_posix()
        except ValueError:
            return p.name
    return cleaned.replace("\\", "/").lstrip("./") or p.name


def guess_json_field_line(raw_text: str, field_path: str) -> int:
    """Best-effort 1-based line lookup for a JSON/YAML field path in ``raw_text``."""
    if not raw_text or not field_path:
        return 1
    leaf = field_path.split(".")[-1].split("[")[0].strip()
    top = field_path.split(".")[0].split("[")[0].strip()
    for candidate in (f'"{leaf}"', f'"{top}"', leaf):
        if not candidate:
            continue
        for idx, line in enumerate(raw_text.splitlines(), start=1):
            if candidate in line:
                return idx
    return 1


def a2a_findings_to_sarif_issues(
    findings: Sequence[A2AFinding],
    *,
    default_artifact_uri: str,
    raw_text: str = "",
    line_overrides: Mapping[int, int] | None = None,
) -> list[SarifIssue]:
    """Convert ``A2AFinding`` items (card audit, verify, delegation, or SCA) to ``SarifIssue``s."""
    issues: list[SarifIssue] = []
    for idx, f in enumerate(findings):
        artifact_uri = default_artifact_uri
        field_label = f.field
        # For SCA findings, f.field has the form "<manifest_path>:<package_name>"
        if f.vector == "A2A-08" and ":" in f.field and not f.field.startswith(("http:", "https:")):
            lhs, rhs = f.field.split(":", 1)
            if any(
                lhs.endswith(ext)
                for ext in (".lock", ".toml", ".txt", ".json", ".yaml", ".mod", ".xml")
            ):
                artifact_uri = normalize_sarif_artifact_uri(lhs)
                field_label = rhs

        if line_overrides and idx in line_overrides:
            line_no = max(1, int(line_overrides[idx]))
        elif raw_text:
            line_no = guess_json_field_line(raw_text, field_label)
        else:
            line_no = 1

        issues.append(
            SarifIssue(
                rule_id=f.code,
                vector=f.vector,
                severity=f.severity,
                artifact_uri=artifact_uri,
                field=field_label,
                message=f"[{f.vector}] ({f.field}) {f.detail}",
                line=line_no,
            )
        )
    return issues


def build_sarif_report(
    issues: Sequence[SarifIssue],
    *,
    tool_name: str = "mcp-tool-guard",
    tool_version: str = "1.0.0",
    help_uri: str = DEFAULT_HELP_URI,
) -> dict[str, Any]:
    """Construct a valid OASIS / GitHub Code Scanning SARIF v2.1.0 JSON document."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    for issue in issues:
        if issue.rule_id in rules_by_id:
            continue
        tags = ["security", "ai-agents"]
        if issue.vector.startswith("A2A"):
            tags.append("a2a")
        if issue.vector.startswith("MCP"):
            tags.append("mcp")
        if issue.rule_id.startswith("CVE-"):
            tags.append("cve")
            tags.append("supply-chain")

        short_desc = f"{issue.vector}: {issue.rule_id}"
        rules_by_id[issue.rule_id] = {
            "id": issue.rule_id,
            "name": _rule_display_name(issue.rule_id),
            "shortDescription": {"text": short_desc},
            "fullDescription": {
                "text": (
                    f"{issue.rule_id} ({issue.vector}) detected by {tool_name} v{tool_version}."
                )
            },
            "helpUri": help_uri,
            "help": {
                "text": (
                    f"Rule {issue.rule_id} ({issue.vector}). Remediation reference and "
                    f"A2A v1.0 / MCP hardening documentation: {help_uri}"
                ),
                "markdown": (
                    f"**{issue.rule_id}** (`{issue.vector}`) — see "
                    f"[A2A v1.0 & MCP Security Hardening Reference]({help_uri})."
                ),
            },
            "defaultConfiguration": {"level": _sarif_level(issue.severity)},
            "properties": {
                "tags": tags,
                "security-severity": _security_severity_score(issue.severity),
            },
        }

    ordered_rule_ids = sorted(rules_by_id)
    rule_index_map = {rid: idx for idx, rid in enumerate(ordered_rule_ids)}
    rules_list = [rules_by_id[rid] for rid in ordered_rule_ids]

    results_list: list[dict[str, Any]] = []
    for issue in issues:
        fp_seed = f"{issue.rule_id}|{issue.artifact_uri}|{issue.field}|{issue.line}|{issue.message}"
        fp_hex = hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()[:32]
        uri_clean = normalize_sarif_artifact_uri(issue.artifact_uri)
        results_list.append(
            {
                "ruleId": issue.rule_id,
                "ruleIndex": rule_index_map[issue.rule_id],
                "level": _sarif_level(issue.severity),
                "message": {"text": issue.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri_clean},
                            "region": {
                                "startLine": max(1, int(issue.line)),
                                "startColumn": 1,
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": fp_hex,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "informationUri": REPO_INFORMATION_URI,
                        "rules": rules_list,
                    }
                },
                "results": results_list,
            }
        ],
    }


def _escape_md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def render_github_step_summary(
    checks: Sequence[SummaryCheckRow],
    issues: Sequence[SarifIssue],
    *,
    tool_version: str = "1.0.0",
    help_uri: str = DEFAULT_HELP_URI,
) -> str:
    """Render a concise GitHub Actions ``$GITHUB_STEP_SUMMARY`` Markdown scorecard."""
    all_passed = all(c.passed for c in checks) and len(issues) == 0
    overall_badge = (
        "PASSED (0 findings)" if all_passed else f"ACTION REQUIRED ({len(issues)} finding(s))"
    )

    lines: list[str] = [
        f"## MCP & A2A v1.0 Security Guard (`v{tool_version}`) — {overall_badge}",
        "",
    ]
    if all_passed:
        lines.extend([VERIFIED_BADGE_MARKDOWN, ""])
    lines.extend(
        [
            "| Check | Target | Status | Findings | Details |",
            "| :--- | :--- | :---: | ---: | :--- |",
        ]
    )

    for row in checks:
        status_txt = "PASS" if row.passed else row.decision.upper()
        lines.append(
            f"| {_escape_md_cell(row.check_name)} "
            f"| `{_escape_md_cell(row.target)}` "
            f"| **{status_txt}** "
            f"| {row.finding_count} "
            f"| {_escape_md_cell(row.note)} |"
        )

    if issues:
        lines.extend(
            [
                "",
                "### Detected Security Findings",
                "",
                "| Severity | Vector | Rule / CVE | Location | Detail |",
                "| :---: | :---: | :--- | :--- | :--- |",
            ]
        )
        for item in issues[:50]:
            loc = f"{item.artifact_uri}:{item.line}" if item.line > 1 else item.artifact_uri
            if item.field and item.field not in loc:
                loc = f"{loc} ({item.field})"
            lines.append(
                f"| **{item.severity}** "
                f"| `{_escape_md_cell(item.vector)}` "
                f"| `{_escape_md_cell(item.rule_id)}` "
                f"| `{_escape_md_cell(loc)}` "
                f"| {_escape_md_cell(item.message)} |"
            )
        if len(issues) > 50:
            extra = len(issues) - 50
            lines.append(f"| INFO | - | - | - | +{extra} additional finding(s) in SARIF |")
        lines.extend(
            [
                "",
                "### Unlock `MCP Guard: Verified` README Badge",
                "",
                "Resolve the findings above so CI turns green, then add this badge to `README.md`:",
                "",
                "```markdown",
                VERIFIED_BADGE_MARKDOWN,
                "```",
            ]
        )
    else:
        lines.extend(
            [
                "",
                "### Add Verified Badge to `README.md`",
                "",
                "Copy-paste into your repository `README.md`:",
                "",
                "```markdown",
                VERIFIED_BADGE_MARKDOWN,
                "```",
            ]
        )

    lines.extend(
        [
            "",
            "---",
            (
                f"*Generated by [mcp-tool-guard v{tool_version}]({REPO_INFORMATION_URI}) "
                "(zero external runtime dependencies). Need production remediation or architecture "
                f"sign-off? [72h Fixed-Scope A2A v1.0 & MCP Security Hardening Audit]({help_uri}) "
                "(100% written async delivery via GitHub PRs).*"
            ),
            "",
        ]
    )
    return "\n".join(lines)


def write_github_step_summary(
    markdown: str,
    summary_target: str | Path | None = None,
) -> Path | None:
    """Append Markdown scorecard to ``summary_target`` or ``$GITHUB_STEP_SUMMARY`` if set."""
    target_str = ""
    if summary_target is not None:
        raw = str(summary_target).strip()
        if raw and raw.lower() not in {"auto", "true", "1"}:
            target_str = raw
        else:
            target_str = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    else:
        target_str = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()

    if not target_str:
        return None

    dest = Path(target_str)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("a", encoding="utf-8") as fh:
        fh.write(markdown)
        if not markdown.endswith("\n"):
            fh.write("\n")
    return dest


def write_sarif_file(sarif_doc: Mapping[str, Any], path: str | Path) -> Path:
    """Write a SARIF v2.1.0 document deterministically to ``path``."""
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(
        json.dumps(sarif_doc, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return dest
