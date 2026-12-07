"""Command-line interfaces for ``mcp-tool-guard`` and ``a2a-card-guard``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .a2a_attenuation import CapabilityGrant, verify_attenuation_chain
from .a2a_guard import (
    A2ACardVerifyReport,
    _decision_from_findings,
    _extract_primary_agent_url,
    audit_a2a_delegation,
    audit_agent_card,
    derive_well_known_jwks_url,
    fetch_ssrf_safe_https_text,
    load_agent_card_lockfile,
    normalize_well_known_agent_card_url,
    parse_strict_agent_card_json,
    pin_agent_card,
    save_agent_card_lockfile,
    select_pinned_card_record,
    verify_agent_card_pin,
)
from .a2a_sca import scan_a2a_lockfiles
from .a2a_x402 import BASE_MAINNET_NETWORK, build_agent_card
from .guard import MCPToolGuard
from .loader import load_tools_list_file
from .local_config_auditor import (
    audit_local_mcp_configs,
    local_findings_to_sarif_issues,
    render_local_audit_table,
)
from .models import ToolEvaluationDecision
from .sarif import (
    VERIFIED_BADGE_MARKDOWN,
    SarifIssue,
    SummaryCheckRow,
    a2a_findings_to_sarif_issues,
    build_sarif_report,
    guess_json_field_line,
    normalize_sarif_artifact_uri,
    render_github_step_summary,
    write_github_step_summary,
    write_sarif_file,
)
from .scanner import scan_tool_definition
from .stateless import verify_stateless_request_headers
from .toolbox_audit import audit_mcp_toolbox_yaml
from .typosquat import check_server_typosquat

CLI_VERSION = "1.0.0"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_REVIEW_REQUIRED = 2
EXIT_A2A_FINDING = 2
EXIT_DENIED = 3


def _effective_output_format(args: argparse.Namespace) -> str:
    if getattr(args, "sarif", False):
        return "sarif"
    fmt = str(getattr(args, "format", "") or "").strip().lower()
    if fmt in {"json", "sarif", "text"}:
        if getattr(args, "json", False) and fmt == "text":
            return "json"
        return fmt
    return "json" if getattr(args, "json", False) else "text"


def _add_reporting_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    p.add_argument(
        "--sarif",
        action="store_true",
        help="Emit OASIS SARIF v2.1.0 JSON output on stdout (shortcut for --format sarif).",
    )
    p.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format on stdout: text (default), json, or sarif (SARIF v2.1.0).",
    )
    p.add_argument(
        "--sarif-out",
        default="",
        help="Optional file path to write SARIF v2.1.0 report alongside stdout output.",
    )
    p.add_argument(
        "--github-summary",
        nargs="?",
        const="auto",
        default=None,
        help="Append Markdown scorecard to $GITHUB_STEP_SUMMARY (or explicit file path).",
    )


def _emit_optional_sarif_and_summary(
    args: argparse.Namespace,
    *,
    checks: Sequence[SummaryCheckRow],
    issues: Sequence[SarifIssue],
    tool_name: str = "mcp-tool-guard",
) -> dict[str, Any] | None:
    fmt = _effective_output_format(args)
    sarif_out = str(getattr(args, "sarif_out", "") or "").strip()
    gh_sum = getattr(args, "github_summary", None)

    sarif_doc: dict[str, Any] | None = None
    if fmt == "sarif" or sarif_out:
        sarif_doc = build_sarif_report(issues, tool_name=tool_name, tool_version=CLI_VERSION)
        if sarif_out:
            write_sarif_file(sarif_doc, sarif_out)

    if gh_sum is not None:
        md = render_github_step_summary(checks, issues, tool_version=CLI_VERSION)
        write_github_step_summary(md, gh_sum)

    return sarif_doc


def _is_remote_url_input(value: str) -> bool:
    return "://" in value.strip()


def _load_agent_card_input(target: str) -> tuple[str, str]:
    """Return ``(resolved_display_source, raw_json_text)`` from a file path or HTTPS URL."""
    cleaned = target.strip()
    if _is_remote_url_input(cleaned):
        resolved_url = normalize_well_known_agent_card_url(cleaned)
        raw_text = fetch_ssrf_safe_https_text(resolved_url)
        return resolved_url, raw_text
    p = Path(cleaned)
    return str(p), p.read_text(encoding="utf-8")


def _decision_to_dict(server: str, tool_name: str, dec: ToolEvaluationDecision) -> dict[str, Any]:
    out: dict[str, Any] = {
        "server": server,
        "tool": tool_name,
        "decision": dec.decision,
        "pin_status": dec.pin_status,
        "tool_hash": dec.tool_hash,
        "reason": dec.reason,
    }
    if dec.previous_hash:
        out["previous_hash"] = dec.previous_hash
    if dec.drift_severity != "NONE":
        out["drift_severity"] = dec.drift_severity
    if dec.changed_fields:
        out["changed_fields"] = list(dec.changed_fields)
    if dec.field_diffs:
        out["field_diffs"] = dec.field_diffs
    if dec.annotation_loosenings:
        out["annotation_loosenings"] = [
            {
                "hint": item.hint,
                "previous": item.previous,
                "current": item.current,
                "reason": item.reason,
            }
            for item in dec.annotation_loosenings
        ]
    if dec.review_id:
        out["review_id"] = dec.review_id
    if dec.injection and dec.injection.detected:
        out["injection"] = {
            "layer": dec.injection.layer,
            "method": dec.injection.method,
            "source": dec.injection.source,
            "pattern": dec.injection.pattern,
            "score": dec.injection.score,
        }
    if dec.typosquat and dec.typosquat.flagged:
        out["typosquat"] = {
            "matched_trusted_server": dec.typosquat.matched_trusted_server,
            "reason": dec.typosquat.reason,
            "edit_distance": dec.typosquat.edit_distance,
        }
    return out


def _cmd_pin(args: argparse.Namespace) -> int:
    tools = load_tools_list_file(args.input, default_server=args.server)
    guard = MCPToolGuard(
        trusted_servers=args.trusted_server or (),
        block_on_injection=not args.allow_poisoned,
    )

    results: list[dict[str, Any]] = []
    exit_code = EXIT_OK
    for tool in tools:
        dec = guard.evaluate_tool(tool, actor="cli-pin")
        results.append(_decision_to_dict(tool.server_name, tool.name, dec))
        if dec.decision == "denied":
            exit_code = EXIT_DENIED
        elif dec.decision == "human_review" and exit_code < EXIT_REVIEW_REQUIRED:
            exit_code = EXIT_REVIEW_REQUIRED

    if exit_code == EXIT_OK or args.force_write:
        guard.save_lockfile(args.output)

    payload = {
        "command": "pin",
        "input": str(Path(args.input)),
        "lockfile": str(Path(args.output)),
        "pinned_count": len(guard.pins),
        "total_tools": len(tools),
        "lockfile_written": (exit_code == EXIT_OK or bool(args.force_write)),
        "results": results,
    }
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for item in results:
            tag = item["decision"].upper()
            print(
                f"[{tag}] {item['server']}/{item['tool']} "
                f"({item['pin_status']}) {item['tool_hash'][:12]} — {item['reason']}"
            )
        if payload["lockfile_written"]:
            print(f"Wrote {payload['pinned_count']} pin(s) to {args.output}")
        else:
            print("Lockfile NOT written due to findings (pass --force-write to override).")
    return exit_code


def _cmd_verify(args: argparse.Namespace) -> int:
    guard = MCPToolGuard.load_lockfile(
        args.lockfile,
        strict_annotations=args.strict_annotations,
    )
    raw_text = Path(args.input).read_text(encoding="utf-8")
    tools = load_tools_list_file(args.input, default_server=args.server)
    artifact_uri = normalize_sarif_artifact_uri(str(args.input))

    results: list[dict[str, Any]] = []
    sarif_issues: list[SarifIssue] = []
    seen_keys: set[tuple[str, str]] = set()
    exit_code = EXIT_OK

    for tool in tools:
        seen_keys.add((tool.server_name.strip(), tool.name.strip()))
        dec = guard.evaluate_tool(
            tool,
            actor="cli-verify",
            allow_first_sight_pin=False,
        )
        results.append(_decision_to_dict(tool.server_name, tool.name, dec))
        if dec.decision != "allowed":
            sev = "CRITICAL" if dec.decision == "denied" else (
                dec.drift_severity if dec.drift_severity != "NONE" else "HIGH"
            )
            rule_code = (
                "MCP_TOOL_POISONING"
                if (dec.injection and dec.injection.detected)
                else f"MCP_{dec.pin_status}"
            )
            sarif_issues.append(
                SarifIssue(
                    rule_id=rule_code,
                    vector="MCP-VERIFY",
                    severity=sev,
                    artifact_uri=artifact_uri,
                    field=f"{tool.server_name}/{tool.name}",
                    message=dec.reason,
                    line=guess_json_field_line(raw_text, tool.name),
                )
            )
        if dec.decision == "denied":
            exit_code = EXIT_DENIED
        elif dec.decision == "human_review" and exit_code < EXIT_REVIEW_REQUIRED:
            exit_code = EXIT_REVIEW_REQUIRED

    evaluated_servers = {t.server_name.strip() for t in tools} or {args.server.strip()}
    removed_tools = sorted(
        f"{srv}/{tname}"
        for (srv, tname) in guard.pins
        if srv in evaluated_servers and (srv, tname) not in seen_keys
    )

    if args.audit_out:
        guard.audit.write_jsonl(args.audit_out)

    sarif_doc = _emit_optional_sarif_and_summary(
        args,
        checks=[
            SummaryCheckRow(
                check_name="MCP Pin & Drift Verification",
                target=artifact_uri,
                passed=(exit_code == EXIT_OK),
                decision=(
                    "allowed"
                    if exit_code == EXIT_OK
                    else ("denied" if exit_code == EXIT_DENIED else "human_review")
                ),
                finding_count=len(sarif_issues),
                note=f"Evaluated {len(tools)} tool(s) against {Path(args.lockfile).name}",
            )
        ],
        issues=sarif_issues,
    )

    payload = {
        "command": "verify",
        "input": str(Path(args.input)),
        "lockfile": str(Path(args.lockfile)),
        "total_tools": len(tools),
        "removed_tools": removed_tools,
        "audit_chain_valid": guard.audit.verify_chain()[0],
        "results": results,
    }
    fmt = _effective_output_format(args)
    if fmt == "sarif":
        assert sarif_doc is not None
        print(json.dumps(sarif_doc, indent=2, ensure_ascii=False))
    elif fmt == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for item in results:
            tag = item["decision"].upper()
            sev = f" [{item['drift_severity']}]" if "drift_severity" in item else ""
            print(
                f"[{tag}]{sev} {item['server']}/{item['tool']} "
                f"({item['pin_status']}) — {item['reason']}"
            )
        if removed_tools:
            print(f"[INFO] Removed pinned tools not in input: {', '.join(removed_tools)}")
    return exit_code


def _cmd_scan(args: argparse.Namespace) -> int:
    raw_text = Path(args.input).read_text(encoding="utf-8")
    tools = load_tools_list_file(args.input, default_server=args.server)
    trusted = tuple(args.trusted_server or ())
    artifact_uri = normalize_sarif_artifact_uri(str(args.input))

    results: list[dict[str, Any]] = []
    sarif_issues: list[SarifIssue] = []
    exit_code = EXIT_OK

    for tool in tools:
        typo = check_server_typosquat(tool.server_name, trusted) if trusted else None
        inj = scan_tool_definition(tool)
        status = "CLEAN"
        if inj.detected:
            status = "POISONED"
            exit_code = EXIT_DENIED
            sarif_issues.append(
                SarifIssue(
                    rule_id="MCP_TOOL_POISONING",
                    vector="MCP-SCAN",
                    severity="CRITICAL",
                    artifact_uri=artifact_uri,
                    field=f"{tool.server_name}/{tool.name}.{inj.source}",
                    message=(
                        f"5-layer scanner flagged layer-{inj.layer} {inj.method} in "
                        f"{tool.server_name}/{tool.name}.{inj.source} ({inj.pattern!r})"
                    ),
                    line=guess_json_field_line(raw_text, tool.name),
                )
            )
        elif typo and typo.flagged:
            status = "TYPOSQUAT"
            if exit_code < EXIT_REVIEW_REQUIRED:
                exit_code = EXIT_REVIEW_REQUIRED
            sarif_issues.append(
                SarifIssue(
                    rule_id="MCP_SERVER_TYPOSQUAT",
                    vector="MCP-SCAN",
                    severity="MEDIUM",
                    artifact_uri=artifact_uri,
                    field=tool.server_name,
                    message=(
                        f"Server {tool.server_name!r} flagged as {typo.reason} vs "
                        f"trusted server {typo.matched_trusted_server!r}"
                    ),
                    line=1,
                )
            )

        entry: dict[str, Any] = {
            "server": tool.server_name,
            "tool": tool.name,
            "status": status,
        }
        if inj.detected:
            entry["injection"] = {
                "layer": inj.layer,
                "method": inj.method,
                "source": inj.source,
                "pattern": inj.pattern,
                "score": inj.score,
            }
        if typo and typo.flagged:
            entry["typosquat"] = {
                "matched_trusted_server": typo.matched_trusted_server,
                "reason": typo.reason,
                "edit_distance": typo.edit_distance,
            }
        results.append(entry)

    sarif_doc = _emit_optional_sarif_and_summary(
        args,
        checks=[
            SummaryCheckRow(
                check_name="MCP 5-Layer Tool Poisoning Scan",
                target=artifact_uri,
                passed=(exit_code == EXIT_OK),
                decision=(
                    "allowed"
                    if exit_code == EXIT_OK
                    else ("denied" if exit_code == EXIT_DENIED else "human_review")
                ),
                finding_count=len(sarif_issues),
                note=f"Scanned {len(tools)} MCP tool definition(s)",
            )
        ],
        issues=sarif_issues,
    )

    payload = {
        "command": "scan",
        "input": str(Path(args.input)),
        "total_tools": len(tools),
        "flagged_count": sum(1 for r in results if r["status"] != "CLEAN"),
        "results": results,
    }
    fmt = _effective_output_format(args)
    if fmt == "sarif":
        assert sarif_doc is not None
        print(json.dumps(sarif_doc, indent=2, ensure_ascii=False))
    elif fmt == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for item in results:
            detail = ""
            if "injection" in item:
                inj_info = item["injection"]
                detail = (
                    f" — layer {inj_info['layer']} {inj_info['method']} in "
                    f"{inj_info['source']} ({inj_info['pattern']!r})"
                )
            elif "typosquat" in item:
                t_info = item["typosquat"]
                detail = (
                    f" — {t_info['reason']} vs '{t_info['matched_trusted_server']}' "
                    f"(edit_distance={t_info['edit_distance']})"
                )
            print(f"[{item['status']}] {item['server']}/{item['tool']}{detail}")
    return exit_code


def _add_a2a_key_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--hmac-secret-env",
        default="",
        help="Optional env var name holding HMAC secret for HS256/HS384/HS512 JWS verification.",
    )
    p.add_argument(
        "--public-key",
        default="",
        help="Optional path to PEM public key for asymmetric JWS verification (if installed).",
    )
    p.add_argument(
        "--jwks",
        default="",
        help="Optional file path or HTTPS URL to RFC 7517 JWKS JSON for kid-based verification.",
    )
    p.add_argument(
        "--auto-jwks",
        action="store_true",
        help="Fetch /.well-known/jwks.json from the card's HTTPS origin over SSRF-safe socket.",
    )
    p.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="Allow unsigned AgentCards without flagging A2A_UNSIGNED_CARD.",
    )
    p.add_argument(
        "--allow-unverified-signature",
        action="store_true",
        help="Opt into structural-only JWS checks when no verification key is supplied.",
    )
    p.add_argument(
        "--strict-v1",
        action="store_true",
        help="Enforce strict A2A v1.0 ACTS required fields and reject deprecated v0.3 fields.",
    )
    p.add_argument(
        "--no-jcs-divergence-check",
        action="store_true",
        help="Disable cross-SDK RFC 8785 JCS divergence check (a2aproject/A2A#2122).",
    )
    p.add_argument(
        "--now",
        type=int,
        default=None,
        help="Optional integer Unix epoch override for deterministic exp/nbf evaluation.",
    )


def _register_a2a_audit_parser(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
    name: str,
    *,
    aliases: Sequence[str] = (),
) -> None:
    p_a2a_audit = sub.add_parser(
        name,
        aliases=list(aliases),
        help="Run A2A v1.0 & A2ABreak + JWS/JCS audit on a local AgentCard or live HTTPS origin.",
    )
    p_a2a_audit.add_argument(
        "input",
        help="Path to AgentCard JSON file OR live HTTPS origin/URL (e.g. https://khoaphan.dev).",
    )
    _add_a2a_key_args(p_a2a_audit)
    p_a2a_audit.add_argument(
        "--webhook-url",
        action="append",
        help="Optional pushNotification webhook URL to check for HTTPS/SSRF (repeatable).",
    )
    p_a2a_audit.add_argument(
        "--task-context",
        default="",
        help="Optional path to JSON file with taskId/contextId/tenant/clientId for A2A-05.",
    )
    _add_reporting_args(p_a2a_audit)
    p_a2a_audit.set_defaults(func=_cmd_a2a_audit)


def _register_a2a_pin_parser(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
    name: str,
    *,
    aliases: Sequence[str] = (),
) -> None:
    p_a2a_pin = sub.add_parser(
        name,
        aliases=list(aliases),
        help="Audit and pin an A2A v1.0 AgentCard (file or live HTTPS origin) into a JCS lockfile.",
    )
    p_a2a_pin.add_argument("input", help="Path to AgentCard JSON file or live HTTPS origin/URL.")
    p_a2a_pin.add_argument(
        "-o",
        "--output",
        default="a2a-card.lock.json",
        help="Destination lockfile path (default: a2a-card.lock.json).",
    )
    _add_a2a_key_args(p_a2a_pin)
    p_a2a_pin.add_argument(
        "--force-write",
        action="store_true",
        help="Write lockfile even if A2ABreak audit reports findings.",
    )
    p_a2a_pin.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_a2a_pin.set_defaults(func=_cmd_a2a_pin)


def _register_a2a_verify_parser(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
    name: str,
    *,
    aliases: Sequence[str] = (),
) -> None:
    p_a2a_ver = sub.add_parser(
        name,
        aliases=list(aliases),
        help="Verify a local or live HTTPS AgentCard against a pinned JCS lockfile.",
    )
    p_a2a_ver.add_argument("input", help="Path to AgentCard JSON file or live HTTPS origin/URL.")
    p_a2a_ver.add_argument(
        "-l",
        "--lockfile",
        required=True,
        help="Path to previously generated A2A AgentCard lockfile JSON.",
    )
    _add_a2a_key_args(p_a2a_ver)
    _add_reporting_args(p_a2a_ver)
    p_a2a_ver.set_defaults(func=_cmd_a2a_verify)


def _register_a2a_delegation_parser(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
    name: str,
    *,
    aliases: Sequence[str] = (),
) -> None:
    p_a2a_del = sub.add_parser(
        name,
        aliases=list(aliases),
        help="Audit multi-hop A2A -> MCP delegation and AP2/x402 payment mandates (A2A-06).",
    )
    p_a2a_del.add_argument("input", help="Path to A2A delegation + payment mandate JSON file.")
    p_a2a_del.add_argument(
        "--secret-env",
        default="",
        help="Optional env var name holding HMAC secret for signed CapabilityGrant chains.",
    )
    p_a2a_del.add_argument(
        "--now",
        type=int,
        default=None,
        help="Optional integer Unix epoch override for expiry checks.",
    )
    _add_reporting_args(p_a2a_del)
    p_a2a_del.set_defaults(func=_cmd_a2a_delegation_audit)


def _register_a2a_sca_parser(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
    name: str,
    *,
    aliases: Sequence[str] = (),
) -> None:
    p_sca = sub.add_parser(
        name,
        aliases=list(aliases),
        help="Scan lockfiles/manifests for 11 A2A SDK CVEs & v0.3/v1.0 split-brain (A2A-08).",
    )
    p_sca.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Directory or manifest/lockfile path to scan (default: current directory).",
    )
    p_sca.add_argument(
        "--agent-card",
        default="",
        help="Optional path to agent-card.json for v0.3 <-> v1.0 split-brain verification.",
    )
    _add_reporting_args(p_sca)
    p_sca.set_defaults(func=_cmd_a2a_sca)


def _register_agent_card_gen_parser(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
    name: str,
    *,
    aliases: Sequence[str] = (),
) -> None:
    p_card = sub.add_parser(
        name,
        aliases=list(aliases),
        help="Emit a canonical A2A v1.0 /.well-known/agent-card.json (with optional a2a-x402).",
    )
    p_card.add_argument("--url", required=True, help="Public HTTPS base URL (or gRPC host:port).")
    p_card.add_argument("--name", default="mcp-tool-guard", help="Agent name.")
    p_card.add_argument("--pay-to", default="", help="Optional EVM payTo address for a2a-x402.")
    p_card.add_argument("--price-usdc", default="0.05", help="Per-call USDC price (default: 0.05).")
    p_card.add_argument(
        "--network",
        default=BASE_MAINNET_NETWORK,
        help=f"x402 settlement network (default: {BASE_MAINNET_NETWORK}).",
    )
    p_card.add_argument(
        "--legacy-v03",
        action="store_true",
        help="Emit legacy A2A v0.3 schema instead of normative A2A v1.0.",
    )
    p_card.set_defaults(func=_cmd_agent_card)


def _register_ci_audit_parser(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    p_ci = sub.add_parser(
        "ci-audit",
        help="Composite CI/GitHub Action runner combining A2A card, SCA, and MCP config audits.",
    )
    p_ci.add_argument("--agent-card", default="", help="AgentCard path or live HTTPS URL/origin.")
    p_ci.add_argument("--jwks", default="", help="JWKS file path, HTTPS URL, or 'auto'.")
    p_ci.add_argument("--auto-jwks", action="store_true", help="Auto-fetch /.well-known/jwks.json.")
    p_ci.add_argument("--allow-unsigned", action="store_true", help="Allow unsigned AgentCards.")
    p_ci.add_argument("--strict-v1", action="store_true", help="Enforce strict A2A v1.0 checks.")
    p_ci.add_argument(
        "--mcp-config", default="", help="Optional MCP tools/list JSON or tools.yaml."
    )
    p_ci.add_argument(
        "--scan-lockfiles",
        default="",
        help="Directory/file path (or 'true'/'.') to run A2A SDK SCA lockfile scan.",
    )
    p_ci.add_argument("--sarif-out", default="", help="Write unified SARIF v2.1.0 output file.")
    p_ci.add_argument(
        "--github-summary",
        nargs="?",
        const="auto",
        default=None,
        help="Write unified Markdown scorecard to $GITHUB_STEP_SUMMARY (or path).",
    )
    p_ci.add_argument(
        "--no-fail-on-findings",
        action="store_true",
        help="Return exit code 0 even when findings are present (report-only mode).",
    )
    p_ci.add_argument("--json", action="store_true", help="Emit JSON summary on stdout.")
    p_ci.set_defaults(func=_cmd_ci_audit)


def _register_pqc_parsers(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    p_pqc_aud = sub.add_parser(
        "pqc-audit",
        help=(
            "Audit Post-Quantum readiness (NIST FIPS 205 SLH-DSA-SHA2-128f, Gidney-2025 RSA, "
            "EU NIS2 / CNSA 2.0) on an AgentCard, JWKS, or inline JSON."
        ),
    )
    p_pqc_aud.add_argument(
        "input",
        help="Path to AgentCard/JWKS JSON file, inline JSON object, or live HTTPS URL.",
    )
    p_pqc_aud.add_argument(
        "--jwks",
        default="",
        help="Optional path, HTTPS URL, 'auto', or inline JWKS JSON for signature verification.",
    )
    p_pqc_aud.add_argument(
        "--auto-jwks",
        action="store_true",
        help="Fetch /.well-known/jwks.json from HTTPS origin over SSRF-safe socket.",
    )
    p_pqc_aud.add_argument(
        "--symmetric-alg",
        action="append",
        help="Optional symmetric/hash primitive to audit alongside (repeatable, e.g. AES-256-GCM).",
    )
    p_pqc_aud.add_argument(
        "--allow-unverified-signature",
        action="store_true",
        help="Allow structural-only inspection when no JWKS is supplied.",
    )
    p_pqc_aud.add_argument(
        "--now",
        type=int,
        default=None,
        help="Optional integer Unix epoch override for deterministic exp/nbf evaluation.",
    )
    _add_reporting_args(p_pqc_aud)
    p_pqc_aud.set_defaults(func=_cmd_pqc_audit)

    p_pqc_kg = sub.add_parser(
        "pqc-keygen",
        help="Generate a pure-stdlib NIST FIPS 205 SLH-DSA-SHA2-128f keypair and public JWK/JWKS.",
    )
    p_pqc_kg.add_argument(
        "--kid",
        default="a2a-slh-dsa-sha2-128f-v1",
        help="JWK key identifier (default: a2a-slh-dsa-sha2-128f-v1).",
    )
    p_pqc_kg.add_argument(
        "--kty",
        choices=("AKP", "OKP"),
        default="AKP",
        help="Public JWK key type (default: AKP per RFC 9864).",
    )
    p_pqc_kg.add_argument(
        "--seed-hex",
        default="",
        help="Optional 96-hex-char (48-byte) deterministic FIPS 205 seed.",
    )
    p_pqc_kg.add_argument(
        "-s",
        "--sk-out",
        default="",
        help="Optional path to write the 64-byte secret key (hex-encoded).",
    )
    p_pqc_kg.add_argument(
        "--pk-out",
        default="",
        help="Optional path to write the 32-byte public key (hex-encoded).",
    )
    p_pqc_kg.add_argument(
        "--jwk-out",
        default="",
        help="Optional path to write the public JWK JSON object.",
    )
    p_pqc_kg.add_argument(
        "-j",
        "--jwks-out",
        default="",
        help="Optional path to write (or update with --append-jwks) an RFC 7517 JWKS JSON file.",
    )
    p_pqc_kg.add_argument(
        "--append-jwks",
        action="store_true",
        help="Merge generated JWK into existing --jwks-out file (replacing matching kid).",
    )
    p_pqc_kg.add_argument("--json", action="store_true", help="Emit JSON output on stdout.")
    p_pqc_kg.set_defaults(func=_cmd_pqc_keygen)

    p_pqc_sign = sub.add_parser(
        "pqc-sign-card",
        help="Attach a pure-stdlib NIST FIPS 205 SLH-DSA-SHA2-128f JWS signature to an AgentCard.",
    )
    p_pqc_sign.add_argument("input", help="Path to AgentCard JSON file or inline JSON string.")
    p_pqc_sign.add_argument(
        "--sk-file",
        default="",
        help="Path to file containing 64-byte SLH-DSA-SHA2-128f secret key (hex, b64url, or raw).",
    )
    p_pqc_sign.add_argument(
        "--sk-env",
        default="",
        help="Environment variable holding 64-byte SLH-DSA-SHA2-128f secret key (hex or b64url).",
    )
    p_pqc_sign.add_argument(
        "--sk",
        default="",
        help="Inline hex or base64url 64-byte SLH-DSA-SHA2-128f secret key.",
    )
    p_pqc_sign.add_argument(
        "--kid",
        default="a2a-slh-dsa-sha2-128f-v1",
        help="Key ID for JWS protected header (default: a2a-slh-dsa-sha2-128f-v1).",
    )
    p_pqc_sign.add_argument(
        "--deterministic",
        action="store_true",
        help="Use deterministic FIPS 205 signing (opt_rand = PK.seed).",
    )
    p_pqc_sign.add_argument(
        "--embed-payload",
        action="store_true",
        help="Embed base64url JCS payload in signature entry instead of detached JWS.",
    )
    p_pqc_sign.add_argument(
        "-o",
        "--output",
        default="",
        help="Optional output file path for signed AgentCard JSON (prints to stdout if omitted).",
    )
    p_pqc_sign.add_argument("--json", action="store_true", help="Emit JSON output on stdout.")
    p_pqc_sign.set_defaults(func=_cmd_pqc_sign_card)

    p_pqc_ver = sub.add_parser(
        "pqc-verify-card",
        help="Verify NIST FIPS 205 SLH-DSA-SHA2-128f JWS signature(s) on an A2A AgentCard.",
    )
    p_pqc_ver.add_argument(
        "input",
        help="Path to signed AgentCard JSON file, inline JSON string, or HTTPS URL.",
    )
    p_pqc_ver.add_argument(
        "--jwks",
        default="",
        help="Path, HTTPS URL, 'auto', or inline JWKS/JWK JSON containing SLH-DSA public key.",
    )
    p_pqc_ver.add_argument(
        "--auto-jwks",
        action="store_true",
        help="Fetch /.well-known/jwks.json from HTTPS origin over SSRF-safe socket.",
    )
    p_pqc_ver.add_argument(
        "--now",
        type=int,
        default=None,
        help="Optional integer Unix epoch override for deterministic exp/nbf evaluation.",
    )
    p_pqc_ver.add_argument("--json", action="store_true", help="Emit JSON output on stdout.")
    p_pqc_ver.set_defaults(func=_cmd_pqc_verify_card)


def _register_local_scan_parser(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    p_local = sub.add_parser(
        "scan-local",
        aliases=["local", "audit-local"],
        help=(
            "Offline (<50ms) audit of local Claude Code, Claude Desktop, Cursor, Windsurf, "
            "VS Code & Antigravity MCP config files (default when run with zero arguments)."
        ),
    )
    p_local.add_argument(
        "targets",
        nargs="*",
        help="Optional explicit MCP config file path(s) to scan.",
    )
    p_local.add_argument(
        "-c",
        "--config",
        action="append",
        help="Explicit path to an MCP configuration file (repeatable).",
    )
    p_local.add_argument(
        "--cwd",
        default="",
        help="Workspace directory override for .mcp.json / .cursor/mcp.json / .vscode/mcp.json.",
    )
    p_local.add_argument(
        "--home",
        default="",
        help="Home directory override for ~/.cursor/mcp.json / ~/.claude.json discovery.",
    )
    p_local.add_argument(
        "--no-user-home",
        action="store_true",
        help="Scan only workspace MCP config files (skip user home directory discovery).",
    )
    p_local.add_argument(
        "--no-fail-on-findings",
        action="store_true",
        help="Return exit code 0 even when vulnerabilities are detected.",
    )
    _add_reporting_args(p_local)
    p_local.set_defaults(func=_cmd_scan_local)


def _cmd_scan_local(args: argparse.Namespace) -> int:
    explicit_paths: list[str] = []
    for t in getattr(args, "targets", None) or ():
        if str(t).strip():
            explicit_paths.append(str(t).strip())
    for c in getattr(args, "config", None) or ():
        if str(c).strip():
            explicit_paths.append(str(c).strip())

    cwd_arg = str(getattr(args, "cwd", "") or "").strip() or None
    home_arg = str(getattr(args, "home", "") or "").strip() or None

    report = audit_local_mcp_configs(
        config_paths=explicit_paths or None,
        cwd=cwd_arg,
        home=home_arg,
        include_user_home=not bool(getattr(args, "no_user_home", False)),
    )

    sarif_issues = local_findings_to_sarif_issues(report.findings, base_dir=cwd_arg)
    target_label = (
        ", ".join(cfg.display_path for cfg in report.scanned_files[:3])
        if report.scanned_files
        else "local-mcp-configs"
    )
    sarif_doc = _emit_optional_sarif_and_summary(
        args,
        checks=[
            SummaryCheckRow(
                check_name="Local AI Agent MCP Config Audit",
                target=target_label,
                passed=report.passed,
                decision=report.decision,
                finding_count=len(report.findings),
                note=(
                    f"Audited {report.total_servers} server(s) across "
                    f"{len(report.scanned_files)} config(s) — Grade {report.grade}"
                ),
            )
        ],
        issues=sarif_issues,
    )

    fmt = _effective_output_format(args)
    if fmt == "sarif":
        assert sarif_doc is not None
        print(json.dumps(sarif_doc, indent=2, ensure_ascii=False))
    elif fmt == "json":
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(render_local_audit_table(report, tool_version=CLI_VERSION))

    if report.passed or bool(getattr(args, "no_fail_on_findings", False)):
        return EXIT_OK
    return EXIT_DENIED if report.decision == "denied" else EXIT_REVIEW_REQUIRED


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-tool-guard",
        description=(
            "Zero-dependency security scanner for Claude Code, Cursor, MCP servers & A2A v1.0. "
            "Run with no arguments to audit local AI coding-agent MCP configs offline."
        ),
    )
    parser.add_argument(
        "-V", "--version", action="version", version=f"%(prog)s {CLI_VERSION}"
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    _register_local_scan_parser(sub)

    p_pin = sub.add_parser("pin", help="Scan and pin an MCP tools/list JSON file into a lockfile.")
    p_pin.add_argument("input", help="Path to MCP tools/list JSON file.")
    p_pin.add_argument("--server", default="default", help="Default MCP server name.")
    p_pin.add_argument(
        "-o",
        "--output",
        default="mcp-pins.lock.json",
        help="Destination lockfile path (default: mcp-pins.lock.json).",
    )
    p_pin.add_argument(
        "--trusted-server",
        action="append",
        help="Known trusted server name for typosquatting checks (repeatable).",
    )
    p_pin.add_argument(
        "--allow-poisoned",
        action="store_true",
        help="Downgrade injection findings to human_review instead of denied.",
    )
    p_pin.add_argument(
        "--force-write",
        action="store_true",
        help="Write lockfile for clean tools even if other tools were flagged.",
    )
    p_pin.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    p_pin.set_defaults(func=_cmd_pin)

    p_ver = sub.add_parser(
        "verify",
        help="Verify an MCP tools/list JSON file against a pinned lockfile.",
    )
    p_ver.add_argument("input", help="Path to current MCP tools/list JSON file.")
    p_ver.add_argument(
        "-l",
        "--lockfile",
        required=True,
        help="Path to previously generated lockfile JSON.",
    )
    p_ver.add_argument("--server", default="default", help="Default MCP server name.")
    p_ver.add_argument(
        "--strict-annotations",
        action="store_true",
        help=(
            "Tighten allowed tools with destructiveHint=true or "
            "readOnlyHint=false to human_review."
        ),
    )
    p_ver.add_argument(
        "--audit-out",
        help="Optional path to write the SHA-256 hash-chained audit trail as JSONL.",
    )
    _add_reporting_args(p_ver)
    p_ver.set_defaults(func=_cmd_verify)

    p_scan = sub.add_parser(
        "scan",
        help="Run the 5-layer poisoning scanner and typosquat check on tools/list JSON.",
    )
    p_scan.add_argument("input", help="Path to MCP tools/list JSON file.")
    p_scan.add_argument("--server", default="default", help="Default MCP server name.")
    p_scan.add_argument(
        "--trusted-server",
        action="append",
        help="Known trusted server name for typosquatting checks (repeatable).",
    )
    _add_reporting_args(p_scan)
    p_scan.set_defaults(func=_cmd_scan)

    p_stateless = sub.add_parser(
        "check-stateless",
        help="Verify Stateless MCP 2026-07-28 headers (Mcp-Method, Mcp-Name) vs JSON-RPC body.",
    )
    p_stateless.add_argument(
        "input",
        help="Path to JSON file with {'headers': {...}, 'body': {...}}.",
    )
    p_stateless.add_argument(
        "--allow-missing-headers",
        action="store_true",
        help="Only check consistency if Mcp-* headers are present.",
    )
    p_stateless.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_stateless.set_defaults(func=_cmd_check_stateless)

    p_tb = sub.add_parser(
        "audit-toolbox",
        help="Audit a Google mcp-toolbox tools.yaml file for SQL interpolation & auth gaps.",
    )
    p_tb.add_argument("input", help="Path to tools.yaml file.")
    _add_reporting_args(p_tb)
    p_tb.set_defaults(func=_cmd_audit_toolbox)

    p_a2a = sub.add_parser(
        "check-a2a",
        help="Verify a monotonic A2A -> MCP capability attenuation chain JSON file.",
    )
    p_a2a.add_argument("input", help="Path to JSON file containing a list of CapabilityGrant hops.")
    p_a2a.add_argument(
        "--secret-env",
        required=True,
        help="Environment variable name holding the HMAC-SHA256 verification secret.",
    )
    p_a2a.add_argument("--server", required=True, help="Target MCP server name.")
    p_a2a.add_argument("--tool", required=True, help="Target MCP tool name.")
    p_a2a.add_argument(
        "--mutating",
        action="store_true",
        help="Mark target tool invocation as mutating/destructive.",
    )
    p_a2a.add_argument(
        "--context-redacted",
        action="store_true",
        help="Confirm cross-trust-zone context/PII redaction has been applied.",
    )
    p_a2a.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_a2a.set_defaults(func=_cmd_check_a2a)

    _register_agent_card_gen_parser(sub, "agent-card")
    _register_a2a_audit_parser(sub, "a2a-audit")
    _register_a2a_pin_parser(sub, "a2a-pin")
    _register_a2a_verify_parser(sub, "a2a-verify")
    _register_a2a_delegation_parser(sub, "a2a-delegation-audit")
    _register_a2a_sca_parser(sub, "a2a-sca")
    _register_ci_audit_parser(sub)
    _register_pqc_parsers(sub)

    p_serve = sub.add_parser(
        "serve",
        help="Run the zero-dependency JSON-RPC 2.0 stdio MCP security server (8 read-only tools).",
    )
    p_serve.set_defaults(func=_cmd_serve)

    return parser


def build_a2a_parser() -> argparse.ArgumentParser:
    """Build dedicated ``a2a-card-guard`` CLI parser for A2A v1.0 discovery, JWS, JCS & SCA."""
    parser = argparse.ArgumentParser(
        prog="a2a-card-guard",
        description=(
            "Zero-dependency A2A v1.0 AgentCard JWS/JCS/SLH-DSA verifier, live Well-Known URL "
            "auditor, and multi-language A2A SDK vulnerability scanner."
        ),
    )
    parser.add_argument(
        "-V", "--version", action="version", version=f"%(prog)s {CLI_VERSION}"
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    _register_a2a_audit_parser(sub, "audit", aliases=("a2a-audit",))
    _register_a2a_pin_parser(sub, "pin", aliases=("a2a-pin",))
    _register_a2a_verify_parser(sub, "verify", aliases=("a2a-verify",))
    _register_a2a_sca_parser(sub, "sca", aliases=("a2a-sca",))
    _register_a2a_delegation_parser(sub, "delegation-audit", aliases=("a2a-delegation-audit",))
    _register_agent_card_gen_parser(sub, "generate", aliases=("agent-card",))
    _register_ci_audit_parser(sub)
    _register_pqc_parsers(sub)

    return parser


def _cmd_check_stateless(args: argparse.Namespace) -> int:
    raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or "headers" not in raw or "body" not in raw:
        raise ValueError("Input JSON must be an object containing 'headers' and 'body'")
    res = verify_stateless_request_headers(
        raw["headers"],
        raw["body"],
        require_headers=not args.allow_missing_headers,
    )
    payload = {
        "command": "check-stateless",
        "valid": res.valid,
        "decision": res.decision,
        "header_method": res.header_method,
        "header_name": res.header_name,
        "body_method": res.body_method,
        "body_name": res.body_name,
        "violations": list(res.violations),
        "reason": res.reason,
    }
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"[{res.decision.upper()}] {res.reason}")
    return EXIT_OK if res.valid else EXIT_DENIED


def _cmd_audit_toolbox(args: argparse.Namespace) -> int:
    text = Path(args.input).read_text(encoding="utf-8")
    report = audit_mcp_toolbox_yaml(text)
    artifact_uri = normalize_sarif_artifact_uri(str(args.input))
    sarif_issues = [
        SarifIssue(
            rule_id=f.code,
            vector="MCP-TOOLBOX",
            severity=f.severity,
            artifact_uri=artifact_uri,
            field=f"{f.tool_name}.{f.field}",
            message=f"{f.tool_name}.{f.field}: {f.detail}",
            line=guess_json_field_line(text, f.tool_name),
        )
        for f in report.findings
    ]
    sarif_doc = _emit_optional_sarif_and_summary(
        args,
        checks=[
            SummaryCheckRow(
                check_name="Google mcp-toolbox YAML Audit",
                target=artifact_uri,
                passed=report.passed,
                decision=report.decision,
                finding_count=len(report.findings),
                note=report.reason,
            )
        ],
        issues=sarif_issues,
    )
    payload = {
        "command": "audit-toolbox",
        "input": str(Path(args.input)),
        "passed": report.passed,
        "decision": report.decision,
        "tool_count": report.tool_count,
        "findings": [
            {
                "severity": f.severity,
                "code": f.code,
                "tool_name": f.tool_name,
                "field": f.field,
                "detail": f.detail,
            }
            for f in report.findings
        ],
        "reason": report.reason,
    }
    fmt = _effective_output_format(args)
    if fmt == "sarif":
        assert sarif_doc is not None
        print(json.dumps(sarif_doc, indent=2, ensure_ascii=False))
    elif fmt == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"[{report.decision.upper()}] {report.reason}")
        for f in report.findings:
            print(f"  - [{f.severity}] {f.tool_name}.{f.field} ({f.code}): {f.detail}")
    if report.decision == "denied":
        return EXIT_DENIED
    if report.decision == "human_review":
        return EXIT_REVIEW_REQUIRED
    return EXIT_OK


def _cmd_check_a2a(args: argparse.Namespace) -> int:
    secret = os.environ.get(args.secret_env, "")
    if not secret:
        raise ValueError(f"Environment variable '{args.secret_env}' is empty or unset")
    raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
    hops_raw = raw["chain"] if isinstance(raw, dict) and "chain" in raw else raw
    if not isinstance(hops_raw, list):
        raise ValueError("Input JSON must be a list of CapabilityGrant dicts or {'chain': [...]}")
    chain = [CapabilityGrant.from_dict(item) for item in hops_raw]
    res = verify_attenuation_chain(
        chain,
        secret=secret,
        target_server=args.server,
        target_tool=args.tool,
        is_mutating=bool(args.mutating),
        context_redacted=bool(args.context_redacted),
    )
    payload = {
        "command": "check-a2a",
        "allowed": res.allowed,
        "decision": res.decision,
        "hop_count": res.hop_count,
        "cross_trust_zone": res.cross_trust_zone,
        "violations": list(res.violations),
        "reason": res.reason,
    }
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"[{res.decision.upper()}] {res.reason}")
    return EXIT_OK if res.allowed else EXIT_DENIED


def _cmd_agent_card(args: argparse.Namespace) -> int:
    card = build_agent_card(
        name=args.name,
        url=args.url,
        x402_enabled=bool(args.pay_to.strip()),
        pay_to=args.pay_to,
        price_usdc=args.price_usdc,
        network=args.network,
        legacy_v03=bool(getattr(args, "legacy_v03", False)),
    )
    print(json.dumps(card, indent=2, ensure_ascii=False))
    return EXIT_OK


def _resolve_optional_a2a_keys(
    args: argparse.Namespace,
    *,
    resolved_source: str = "",
    card: dict[str, Any] | None = None,
) -> tuple[str | None, str | None, dict[str, Any] | None]:
    hmac_secret: str | None = None
    if getattr(args, "hmac_secret_env", ""):
        env_name = str(args.hmac_secret_env).strip()
        val = os.environ.get(env_name, "")
        if not val:
            raise ValueError(f"Environment variable '{env_name}' is empty or unset")
        hmac_secret = val
    pub_pem: str | None = None
    if getattr(args, "public_key", ""):
        pub_pem = Path(str(args.public_key)).read_text(encoding="utf-8")

    jwks_arg = str(getattr(args, "jwks", "") or "").strip()
    auto_jwks = bool(getattr(args, "auto_jwks", False)) or jwks_arg.lower() == "auto"

    jwks_obj: dict[str, Any] | None = None
    if jwks_arg and jwks_arg.lower() != "auto":
        if _is_remote_url_input(jwks_arg):
            raw_jwks = fetch_ssrf_safe_https_text(
                jwks_arg,
                accept="application/jwk-set+json, application/json",
            )
            parsed = json.loads(raw_jwks)
            if not isinstance(parsed, dict):
                raise ValueError("JWKS JSON must be a top-level object")
            jwks_obj = parsed
        else:
            jwks_obj = _load_json_object(jwks_arg, "JWKS")
    elif auto_jwks:
        origin_ref = (
            resolved_source
            if resolved_source.startswith("https://")
            else (_extract_primary_agent_url(card) if card is not None else "")
        )
        jwks_url = derive_well_known_jwks_url(origin_ref)
        raw_jwks = fetch_ssrf_safe_https_text(
            jwks_url,
            accept="application/jwk-set+json, application/json",
        )
        parsed = json.loads(raw_jwks)
        if not isinstance(parsed, dict):
            raise ValueError(f"JWKS JSON at {jwks_url!r} must be a top-level object")
        jwks_obj = parsed

    return hmac_secret, pub_pem, jwks_obj


def _load_json_object(path_str: str, label: str) -> dict[str, Any]:
    raw = json.loads(Path(path_str).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{label} JSON must be a top-level object")
    return raw


def _cmd_a2a_audit(args: argparse.Namespace) -> int:
    resolved_src, raw_text = _load_agent_card_input(args.input)
    card, parse_findings = parse_strict_agent_card_json(raw_text)
    hmac_secret, pub_pem, jwks_obj = _resolve_optional_a2a_keys(
        args, resolved_source=resolved_src, card=card
    )
    task_ctx = (
        _load_json_object(args.task_context, "TaskContext") if args.task_context else None
    )
    report = audit_agent_card(
        card,
        hmac_secret=hmac_secret,
        public_key_pem=pub_pem,
        jwks=jwks_obj,
        allow_unsigned=bool(args.allow_unsigned),
        require_crypto_verification=not bool(args.allow_unverified_signature),
        strict_v1=bool(args.strict_v1),
        check_jcs_divergence=not bool(getattr(args, "no_jcs_divergence_check", False)),
        now_epoch=args.now,
        webhook_urls=tuple(args.webhook_url or ()),
        task_context=task_ctx,
        extra_findings=parse_findings,
    )

    artifact_uri = normalize_sarif_artifact_uri(resolved_src)
    sarif_issues = a2a_findings_to_sarif_issues(
        report.findings,
        default_artifact_uri=artifact_uri,
        raw_text=raw_text,
    )
    sarif_doc = _emit_optional_sarif_and_summary(
        args,
        checks=[
            SummaryCheckRow(
                check_name="A2A v1.0 AgentCard JWS/JCS & A2ABreak Audit",
                target=resolved_src,
                passed=report.passed,
                decision=report.decision,
                finding_count=len(report.findings),
                note=report.reason,
            )
        ],
        issues=sarif_issues,
    )

    payload = {
        "command": "a2a-audit",
        "input": resolved_src,
        **report.to_dict(),
    }
    fmt = _effective_output_format(args)
    if fmt == "sarif":
        assert sarif_doc is not None
        print(json.dumps(sarif_doc, indent=2, ensure_ascii=False))
    elif fmt == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"[{report.decision.upper()}] {report.reason}")
        for sc in report.signature_checks:
            print(
                f"  sig[{sc.index}] alg={sc.algorithm or '?'} kid={sc.key_id or '-'} "
                f"status={sc.status} verified={sc.cryptographically_verified}"
            )
        for f in report.findings:
            print(f"  - [{f.severity}] ({f.vector}/{f.code}) {f.field}: {f.detail}")
    return EXIT_OK if report.passed else EXIT_A2A_FINDING


def _cmd_a2a_pin(args: argparse.Namespace) -> int:
    resolved_src, raw_text = _load_agent_card_input(args.input)
    card, parse_findings = parse_strict_agent_card_json(raw_text)
    hmac_secret, pub_pem, jwks_obj = _resolve_optional_a2a_keys(
        args, resolved_source=resolved_src, card=card
    )
    audit_rep = audit_agent_card(
        card,
        hmac_secret=hmac_secret,
        public_key_pem=pub_pem,
        jwks=jwks_obj,
        allow_unsigned=bool(args.allow_unsigned),
        require_crypto_verification=not bool(args.allow_unverified_signature),
        strict_v1=bool(args.strict_v1),
        check_jcs_divergence=not bool(getattr(args, "no_jcs_divergence_check", False)),
        now_epoch=args.now,
        extra_findings=parse_findings,
    )
    rec = pin_agent_card(card)
    write_lockfile = audit_rep.passed or bool(args.force_write)
    if write_lockfile:
        save_agent_card_lockfile([rec], args.output)

    payload = {
        "command": "a2a-pin",
        "input": resolved_src,
        "lockfile": str(Path(args.output)),
        "lockfile_written": write_lockfile,
        "agent_name": rec.agent_name,
        "agent_url": rec.agent_url,
        "pinned_digest": rec.pinned_digest,
        "signed_payload_digest": rec.signed_payload_digest,
        "passed": audit_rep.passed,
        "decision": audit_rep.decision,
        "findings": [f.to_dict() for f in audit_rep.findings],
        "reason": audit_rep.reason,
    }
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(
            f"[{audit_rep.decision.upper()}] {rec.agent_name} "
            f"jcs_sha256={rec.pinned_digest[:12]}.. — {audit_rep.reason}"
        )
        for f in audit_rep.findings:
            print(f"  - [{f.severity}] ({f.vector}/{f.code}) {f.field}: {f.detail}")
        if write_lockfile:
            print(f"Wrote A2A AgentCard lockfile to {args.output}")
        else:
            print("Lockfile NOT written due to findings (pass --force-write to override).")
    return EXIT_OK if audit_rep.passed else EXIT_A2A_FINDING


def _cmd_a2a_verify(args: argparse.Namespace) -> int:
    resolved_src, raw_text = _load_agent_card_input(args.input)
    card, parse_findings = parse_strict_agent_card_json(raw_text)
    records = load_agent_card_lockfile(args.lockfile)
    pinned = select_pinned_card_record(records, card)
    hmac_secret, pub_pem, jwks_obj = _resolve_optional_a2a_keys(
        args, resolved_source=resolved_src, card=card
    )
    report = verify_agent_card_pin(
        card,
        pinned,
        hmac_secret=hmac_secret,
        public_key_pem=pub_pem,
        jwks=jwks_obj,
        allow_unsigned=bool(args.allow_unsigned),
        require_crypto_verification=not bool(args.allow_unverified_signature),
        strict_v1=bool(args.strict_v1),
        now_epoch=args.now,
    )
    if parse_findings:
        combined = tuple(parse_findings) + report.findings
        report = A2ACardVerifyReport(
            matched=report.matched,
            passed=False,
            decision=_decision_from_findings(combined),
            agent_name=report.agent_name,
            pinned_digest=report.pinned_digest,
            current_digest=report.current_digest,
            changed_fields=report.changed_fields,
            field_diffs=report.field_diffs,
            findings=combined,
            reason=f"{report.reason}; raw JSON smuggling finding(s) detected",
        )

    artifact_uri = normalize_sarif_artifact_uri(resolved_src)
    sarif_issues = a2a_findings_to_sarif_issues(
        report.findings,
        default_artifact_uri=artifact_uri,
        raw_text=raw_text,
    )
    sarif_doc = _emit_optional_sarif_and_summary(
        args,
        checks=[
            SummaryCheckRow(
                check_name="A2A v1.0 AgentCard Pin Drift Verification",
                target=resolved_src,
                passed=report.passed,
                decision=report.decision,
                finding_count=len(report.findings),
                note=report.reason,
            )
        ],
        issues=sarif_issues,
    )

    payload = {
        "command": "a2a-verify",
        "input": resolved_src,
        "lockfile": str(Path(args.lockfile)),
        **report.to_dict(),
    }
    fmt = _effective_output_format(args)
    if fmt == "sarif":
        assert sarif_doc is not None
        print(json.dumps(sarif_doc, indent=2, ensure_ascii=False))
    elif fmt == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"[{report.decision.upper()}] {report.reason}")
        if report.changed_fields:
            print(f"  changed_fields: {', '.join(report.changed_fields)}")
        for f in report.findings:
            print(f"  - [{f.severity}] ({f.vector}/{f.code}) {f.field}: {f.detail}")
    return EXIT_OK if report.passed else EXIT_A2A_FINDING


def _cmd_a2a_delegation_audit(args: argparse.Namespace) -> int:
    raw_text = Path(args.input).read_text(encoding="utf-8")
    bundle = _load_json_object(args.input, "DelegationBundle")
    secret: str | None = None
    if args.secret_env:
        env_name = str(args.secret_env).strip()
        val = os.environ.get(env_name, "")
        if not val:
            raise ValueError(f"Environment variable '{env_name}' is empty or unset")
        secret = val
    report = audit_a2a_delegation(
        bundle,
        hmac_secret=secret,
        now_epoch=args.now,
    )

    artifact_uri = normalize_sarif_artifact_uri(str(args.input))
    sarif_issues = a2a_findings_to_sarif_issues(
        report.findings,
        default_artifact_uri=artifact_uri,
        raw_text=raw_text,
    )
    sarif_doc = _emit_optional_sarif_and_summary(
        args,
        checks=[
            SummaryCheckRow(
                check_name="A2A -> MCP & AP2/x402 Delegation Audit",
                target=artifact_uri,
                passed=report.passed,
                decision=report.decision,
                finding_count=len(report.findings),
                note=report.reason,
            )
        ],
        issues=sarif_issues,
    )

    payload = {
        "command": "a2a-delegation-audit",
        "input": str(Path(args.input)),
        **report.to_dict(),
    }
    fmt = _effective_output_format(args)
    if fmt == "sarif":
        assert sarif_doc is not None
        print(json.dumps(sarif_doc, indent=2, ensure_ascii=False))
    elif fmt == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"[{report.decision.upper()}] {report.reason}")
        for f in report.findings:
            print(f"  - [{f.severity}] ({f.vector}/{f.code}) {f.field}: {f.detail}")
    return EXIT_OK if report.passed else EXIT_A2A_FINDING


def _cmd_a2a_sca(args: argparse.Namespace) -> int:
    card_path = str(getattr(args, "agent_card", "") or "").strip() or None
    card_obj: dict[str, Any] | None = None
    if card_path and _is_remote_url_input(card_path):
        _url, raw_card = _load_agent_card_input(card_path)
        card_obj, _pf = parse_strict_agent_card_json(raw_card)
        card_path = None

    report = scan_a2a_lockfiles(
        args.target,
        agent_card=card_obj,
        agent_card_path=card_path,
    )
    default_uri = normalize_sarif_artifact_uri(str(args.target))
    sarif_issues = a2a_findings_to_sarif_issues(
        report.findings,
        default_artifact_uri=default_uri,
        line_overrides=report.line_map,
    )
    sarif_doc = _emit_optional_sarif_and_summary(
        args,
        checks=[
            SummaryCheckRow(
                check_name="A2A Multi-Language SDK Lockfile & Split-Brain SCA",
                target=str(args.target),
                passed=report.passed,
                decision=report.decision,
                finding_count=len(report.findings),
                note=report.reason,
            )
        ],
        issues=sarif_issues,
    )

    payload = {
        "command": "a2a-sca",
        "target": str(args.target),
        **report.to_dict(),
    }
    fmt = _effective_output_format(args)
    if fmt == "sarif":
        assert sarif_doc is not None
        print(json.dumps(sarif_doc, indent=2, ensure_ascii=False))
    elif fmt == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"[{report.decision.upper()}] {report.reason}")
        for f in report.findings:
            print(f"  - [{f.severity}] ({f.vector}/{f.code}) {f.field}: {f.detail}")
    return EXIT_OK if report.passed else EXIT_A2A_FINDING


def _write_github_output(values: dict[str, str]) -> None:
    gh_out = os.environ.get("GITHUB_OUTPUT", "").strip()
    if not gh_out:
        return
    out_path = Path(gh_out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("a", encoding="utf-8") as fh:
        for k, v in values.items():
            fh.write(f"{k}={v}\n")


def _cmd_ci_audit(args: argparse.Namespace) -> int:
    """Run unified CI / GitHub Action checks safely without shell-interpolated inputs."""
    agent_card_in = (
        str(args.agent_card or os.environ.get("INPUT_AGENT_CARD", "")).strip()
    )
    jwks_in = str(args.jwks or os.environ.get("INPUT_JWKS", "")).strip()
    auto_jwks = bool(args.auto_jwks) or (
        os.environ.get("INPUT_AUTO_JWKS", "").strip().lower() == "true"
    )
    allow_unsigned = bool(args.allow_unsigned) or (
        os.environ.get("INPUT_ALLOW_UNSIGNED", "").strip().lower() == "true"
    )
    strict_v1_env = os.environ.get("INPUT_STRICT_V1", "").strip().lower()
    strict_v1 = bool(args.strict_v1) or strict_v1_env == "true"
    mcp_cfg_in = str(args.mcp_config or os.environ.get("INPUT_MCP_CONFIG", "")).strip()
    sca_in = str(args.scan_lockfiles or os.environ.get("INPUT_SCAN_LOCKFILES", "")).strip()
    sarif_out = str(args.sarif_out or os.environ.get("INPUT_SARIF_OUTPUT", "")).strip()
    fail_env = os.environ.get("INPUT_FAIL_ON_FINDINGS", "true").strip().lower()
    fail_on_findings = (not bool(args.no_fail_on_findings)) and (fail_env != "false")

    check_rows: list[SummaryCheckRow] = []
    all_issues: list[SarifIssue] = []
    exit_code = EXIT_OK
    loaded_card_obj: dict[str, Any] | None = None

    # 1. Optional A2A AgentCard Audit (local path or live HTTPS URL/origin)
    if agent_card_in:
        resolved_src, raw_card_text = _load_agent_card_input(agent_card_in)
        loaded_card_obj, parse_findings = parse_strict_agent_card_json(raw_card_text)
        ns = argparse.Namespace(
            hmac_secret_env=os.environ.get("INPUT_HMAC_SECRET_ENV", ""),
            public_key=os.environ.get("INPUT_PUBLIC_KEY", ""),
            jwks=jwks_in,
            auto_jwks=auto_jwks,
        )
        hmac_sec, pub_pem, jwks_obj = _resolve_optional_a2a_keys(
            ns, resolved_source=resolved_src, card=loaded_card_obj
        )
        card_rep = audit_agent_card(
            loaded_card_obj,
            hmac_secret=hmac_sec,
            public_key_pem=pub_pem,
            jwks=jwks_obj,
            allow_unsigned=allow_unsigned,
            strict_v1=strict_v1,
            extra_findings=parse_findings,
        )
        card_uri = normalize_sarif_artifact_uri(resolved_src)
        all_issues.extend(
            a2a_findings_to_sarif_issues(
                card_rep.findings, default_artifact_uri=card_uri, raw_text=raw_card_text
            )
        )
        check_rows.append(
            SummaryCheckRow(
                check_name="A2A v1.0 AgentCard Audit",
                target=resolved_src,
                passed=card_rep.passed,
                decision=card_rep.decision,
                finding_count=len(card_rep.findings),
                note=card_rep.reason,
            )
        )
        if not card_rep.passed and exit_code < EXIT_A2A_FINDING:
            exit_code = EXIT_A2A_FINDING

    # 2. Optional MCP tools/list JSON or mcp-toolbox YAML scan
    if mcp_cfg_in:
        cfg_path = Path(mcp_cfg_in)
        cfg_text = cfg_path.read_text(encoding="utf-8")
        cfg_uri = normalize_sarif_artifact_uri(mcp_cfg_in)
        if cfg_path.suffix.lower() in {".yaml", ".yml"}:
            tb_rep = audit_mcp_toolbox_yaml(cfg_text)
            for tf in tb_rep.findings:
                all_issues.append(
                    SarifIssue(
                        rule_id=tf.code,
                        vector="MCP-TOOLBOX",
                        severity=tf.severity,
                        artifact_uri=cfg_uri,
                        field=f"{tf.tool_name}.{tf.field}",
                        message=f"{tf.tool_name}.{tf.field}: {tf.detail}",
                        line=guess_json_field_line(cfg_text, tf.tool_name),
                    )
                )
            check_rows.append(
                SummaryCheckRow(
                    check_name="MCP Toolbox YAML Audit",
                    target=cfg_uri,
                    passed=tb_rep.passed,
                    decision=tb_rep.decision,
                    finding_count=len(tb_rep.findings),
                    note=tb_rep.reason,
                )
            )
            if tb_rep.decision == "denied":
                exit_code = EXIT_DENIED
            elif tb_rep.decision == "human_review" and exit_code < EXIT_REVIEW_REQUIRED:
                exit_code = EXIT_REVIEW_REQUIRED
        else:
            mcp_tools = load_tools_list_file(cfg_path, default_server="default")
            mcp_flagged = 0
            for tl in mcp_tools:
                inj = scan_tool_definition(tl)
                if inj.detected:
                    mcp_flagged += 1
                    exit_code = EXIT_DENIED
                    all_issues.append(
                        SarifIssue(
                            rule_id="MCP_TOOL_POISONING",
                            vector="MCP-SCAN",
                            severity="CRITICAL",
                            artifact_uri=cfg_uri,
                            field=f"{tl.server_name}/{tl.name}.{inj.source}",
                            message=(
                                f"5-layer scanner flagged layer-{inj.layer} {inj.method} "
                                f"({inj.pattern!r})"
                            ),
                            line=guess_json_field_line(cfg_text, tl.name),
                        )
                    )
            check_rows.append(
                SummaryCheckRow(
                    check_name="MCP 5-Layer Tool Scan",
                    target=cfg_uri,
                    passed=(mcp_flagged == 0),
                    decision="allowed" if mcp_flagged == 0 else "denied",
                    finding_count=mcp_flagged,
                    note=f"Scanned {len(mcp_tools)} MCP tool(s)",
                )
            )

    # 3. Optional Repo MCP Configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`)
    scan_local_env = os.environ.get("INPUT_SCAN_LOCAL_CONFIGS", "true").strip().lower()
    if scan_local_env not in {"false", "0", "no", "off"}:
        repo_root = (
            Path(sca_in)
            if sca_in and sca_in.lower() not in {"true", "1", "yes", "false", "0", "no", "off"}
            and Path(sca_in).is_dir()
            else Path.cwd()
        )
        repo_cfg_candidates = [
            p
            for p in (
                repo_root / ".mcp.json",
                repo_root / ".cursor" / "mcp.json",
                repo_root / ".vscode" / "mcp.json",
                repo_root / "mcp.json",
                repo_root / "mcp_config.json",
                repo_root / "claude_desktop_config.json",
            )
            if p.is_file()
        ]
        if repo_cfg_candidates:
            local_rep = audit_local_mcp_configs(
                config_paths=repo_cfg_candidates,
                cwd=repo_root,
                include_user_home=False,
            )
            all_issues.extend(
                local_findings_to_sarif_issues(local_rep.findings, base_dir=repo_root)
            )
            check_rows.append(
                SummaryCheckRow(
                    check_name="Repo MCP Config Security Audit",
                    target=", ".join(c.display_path for c in local_rep.scanned_files),
                    passed=local_rep.passed,
                    decision=local_rep.decision,
                    finding_count=len(local_rep.findings),
                    note=(
                        f"Audited {local_rep.total_servers} MCP server(s) "
                        f"(Grade {local_rep.grade})"
                    ),
                )
            )
            if not local_rep.passed:
                if local_rep.decision == "denied":
                    exit_code = EXIT_DENIED
                elif exit_code < EXIT_REVIEW_REQUIRED:
                    exit_code = EXIT_REVIEW_REQUIRED

    # 4. Optional A2A & MCP Multi-Language Lockfile / Manifest SCA (`A2A-08`)
    effective_sca_in = sca_in if (sca_in or check_rows) else "."
    if effective_sca_in and effective_sca_in.lower() not in {"false", "0", "no", "off"}:
        sca_target = (
            "." if effective_sca_in.lower() in {"true", "1", "yes"} else effective_sca_in
        )
        sca_rep = scan_a2a_lockfiles(sca_target, agent_card=loaded_card_obj)
        all_issues.extend(
            a2a_findings_to_sarif_issues(
                sca_rep.findings,
                default_artifact_uri=normalize_sarif_artifact_uri(sca_target),
                line_overrides=sca_rep.line_map,
            )
        )
        check_rows.append(
            SummaryCheckRow(
                check_name="A2A Multi-Language SDK SCA",
                target=sca_target,
                passed=sca_rep.passed,
                decision=sca_rep.decision,
                finding_count=len(sca_rep.findings),
                note=sca_rep.reason,
            )
        )
        if not sca_rep.passed and exit_code < EXIT_A2A_FINDING:
            exit_code = EXIT_A2A_FINDING

    if sarif_out:
        sarif_doc = build_sarif_report(all_issues, tool_version=CLI_VERSION)
        write_sarif_file(sarif_doc, sarif_out)

    gh_sum = args.github_summary
    if gh_sum is not None or os.environ.get("GITHUB_STEP_SUMMARY", "").strip():
        md = render_github_step_summary(check_rows, all_issues, tool_version=CLI_VERSION)
        write_github_step_summary(md, gh_sum)

    overall_passed = exit_code == EXIT_OK
    ci_grade = "A+" if overall_passed else ("F" if exit_code == EXIT_DENIED else "C")
    _write_github_output(
        {
            "passed": "true" if overall_passed else "false",
            "findings-count": str(len(all_issues)),
            "sarif-file": sarif_out,
            "grade": ci_grade,
            "badge-markdown": VERIFIED_BADGE_MARKDOWN,
        }
    )

    summary_payload = {
        "command": "ci-audit",
        "passed": overall_passed,
        "grade": ci_grade,
        "findings_count": len(all_issues),
        "sarif_file": sarif_out,
        "badge_markdown": VERIFIED_BADGE_MARKDOWN,
        "checks": [
            {
                "check": r.check_name,
                "target": r.target,
                "passed": r.passed,
                "decision": r.decision,
                "finding_count": r.finding_count,
                "note": r.note,
            }
            for r in check_rows
        ],
    }
    if args.json:
        print(json.dumps(summary_payload, indent=2, ensure_ascii=False))
    else:
        for r in check_rows:
            status = "PASS" if r.passed else r.decision.upper()
            print(f"[{status}] {r.check_name} ({r.target}): {r.note}")
        if all_issues:
            for item in all_issues:
                print(
                    f"  - [{item.severity}] ({item.vector}/{item.rule_id}) "
                    f"{item.artifact_uri}:{item.line}: {item.message}"
                )
        else:
            print(f"Verified Badge Markdown: {VERIFIED_BADGE_MARKDOWN}")

    return EXIT_OK if (overall_passed or not fail_on_findings) else exit_code


def _cmd_pqc_audit(args: argparse.Namespace) -> int:
    from .pqc_guard import audit_pqc_readiness

    jwks_arg = str(getattr(args, "jwks", "") or "").strip()
    if bool(getattr(args, "auto_jwks", False)) and not jwks_arg:
        jwks_arg = "auto"

    report = audit_pqc_readiness(
        args.input,
        jwks=jwks_arg or None,
        symmetric_algorithms=tuple(getattr(args, "symmetric_alg", None) or ()),
        require_crypto_verification=not bool(getattr(args, "allow_unverified_signature", False)),
        now_epoch=getattr(args, "now", None),
    )

    raw_src = str(args.input).strip()
    artifact_uri = (
        ".well-known/agent-card.json"
        if raw_src.startswith("{")
        else normalize_sarif_artifact_uri(raw_src)
    )
    sarif_issues = a2a_findings_to_sarif_issues(
        report.findings,
        default_artifact_uri=artifact_uri,
    )
    sarif_doc = _emit_optional_sarif_and_summary(
        args,
        checks=[
            SummaryCheckRow(
                check_name="NIST FIPS 205 & Post-Quantum Readiness Audit",
                target=artifact_uri,
                passed=report.passed,
                decision=report.decision,
                finding_count=len(report.findings),
                note=f"{report.pqc_posture} — {report.compliance_badge}",
            )
        ],
        issues=sarif_issues,
    )

    payload = {
        "command": "pqc-audit",
        "input": "<inline>" if raw_src.startswith("{") else raw_src,
        **report.to_dict(),
    }
    fmt = _effective_output_format(args)
    if fmt == "sarif":
        assert sarif_doc is not None
        print(json.dumps(sarif_doc, indent=2, ensure_ascii=False))
    elif fmt == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"[{report.pqc_posture}] ({report.decision.upper()}) {report.reason}")
        for a in report.algorithm_assessments:
            print(
                f"  - {a.surface}: alg={a.algorithm} -> {a.classification} "
                f"(status={a.verification_status})"
            )
        for f in report.findings:
            print(f"  ! [{f.severity}] ({f.vector}/{f.code}) {f.field}: {f.detail}")

    if report.passed:
        return EXIT_OK
    if report.decision == "denied":
        return EXIT_DENIED
    return EXIT_REVIEW_REQUIRED


def _cmd_pqc_keygen(args: argparse.Namespace) -> int:
    from .a2a_guard import _b64url_encode
    from .pqc_guard import (
        SLH_DSA_SHA2_128F_ALG,
        build_slh_dsa_public_jwk,
        slh_dsa_sha2_128f_keygen,
    )

    seed_hex = str(getattr(args, "seed_hex", "") or "").strip()
    seed_bytes: bytes | None = None
    if seed_hex:
        seed_bytes = bytes.fromhex(seed_hex)
        if len(seed_bytes) != 48:
            raise ValueError("--seed-hex must decode to exactly 48 bytes (96 hex characters)")

    kp = slh_dsa_sha2_128f_keygen(seed_bytes)
    kid = str(args.kid).strip()
    jwk = build_slh_dsa_public_jwk(kp.public_key, kid=kid, kty=str(args.kty))

    sk_out = str(getattr(args, "sk_out", "") or "").strip()
    if sk_out:
        sk_path = Path(sk_out)
        sk_path.parent.mkdir(parents=True, exist_ok=True)
        sk_path.write_text(kp.secret_key.hex() + "\n", encoding="utf-8")
        try:
            os.chmod(sk_path, 0o600)
        except OSError:
            pass

    pk_out = str(getattr(args, "pk_out", "") or "").strip()
    if pk_out:
        pk_path = Path(pk_out)
        pk_path.parent.mkdir(parents=True, exist_ok=True)
        pk_path.write_text(kp.public_key.hex() + "\n", encoding="utf-8")

    jwk_out = str(getattr(args, "jwk_out", "") or "").strip()
    if jwk_out:
        jwk_path = Path(jwk_out)
        jwk_path.parent.mkdir(parents=True, exist_ok=True)
        jwk_path.write_text(json.dumps(jwk, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    jwks_doc: dict[str, Any] = {"keys": [jwk]}
    jwks_out = str(getattr(args, "jwks_out", "") or "").strip()
    if jwks_out:
        jwks_path = Path(jwks_out)
        if bool(getattr(args, "append_jwks", False)) and jwks_path.is_file():
            existing = json.loads(jwks_path.read_text(encoding="utf-8"))
            if isinstance(existing, dict) and isinstance(existing.get("keys"), list):
                kept = [
                    k
                    for k in existing["keys"]
                    if not (isinstance(k, dict) and k.get("kid") == kid)
                ]
                kept.append(jwk)
                jwks_doc = {"keys": kept}
        jwks_path.parent.mkdir(parents=True, exist_ok=True)
        jwks_path.write_text(
            json.dumps(jwks_doc, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    out_payload: dict[str, Any] = {
        "command": "pqc-keygen",
        "algorithm": SLH_DSA_SHA2_128F_ALG,
        "kid": kid,
        "public_key_hex": kp.public_key.hex(),
        "public_key_b64url": _b64url_encode(kp.public_key),
        "jwk": jwk,
        "jwks": jwks_doc,
    }
    if not sk_out:
        out_payload["secret_key_hex"] = kp.secret_key.hex()
        out_payload["secret_key_b64url"] = _b64url_encode(kp.secret_key)
    else:
        out_payload["sk_file"] = str(Path(sk_out))

    if args.json:
        print(json.dumps(out_payload, indent=2, ensure_ascii=False))
    else:
        print(f"Generated {SLH_DSA_SHA2_128F_ALG} keypair (kid={kid})")
        print(f"  public_key (32B b64url): {out_payload['public_key_b64url']}")
        if sk_out:
            print(f"  secret_key (64B hex):    written to {sk_out}")
        else:
            print(f"  secret_key (64B hex):    {kp.secret_key.hex()}")
        if jwks_out:
            print(f"  jwks written to:         {jwks_out}")
    return EXIT_OK


def _resolve_pqc_sk_input(args: argparse.Namespace) -> bytes | str:
    sk_file = str(getattr(args, "sk_file", "") or "").strip()
    sk_env = str(getattr(args, "sk_env", "") or "").strip()
    sk_inline = str(getattr(args, "sk", "") or "").strip()
    supplied = sum(bool(x) for x in (sk_file, sk_env, sk_inline))
    if supplied != 1:
        raise ValueError("Provide exactly one of '--sk-file', '--sk-env', or '--sk'.")
    if sk_file:
        raw_bytes = Path(sk_file).read_bytes()
        if len(raw_bytes) == 64:
            return raw_bytes
        return raw_bytes.decode("utf-8").strip()
    if sk_env:
        val = os.environ.get(sk_env, "").strip()
        if not val:
            raise ValueError(f"Environment variable {sk_env!r} is empty or unset.")
        return val
    return sk_inline


def _cmd_pqc_sign_card(args: argparse.Namespace) -> int:
    from .pqc_guard import sign_agent_card_slh_dsa

    raw_in = str(args.input).strip()
    raw_text = raw_in if raw_in.startswith("{") else Path(raw_in).read_text(encoding="utf-8")
    card, parse_findings = parse_strict_agent_card_json(raw_text)
    if parse_findings:
        raise ValueError(
            f"Refusing to sign AgentCard with JSON smuggling findings: {parse_findings[0].detail}"
        )

    sk_material = _resolve_pqc_sk_input(args)
    signed_card = sign_agent_card_slh_dsa(
        card,
        sk_material,
        kid=str(args.kid).strip(),
        detached=not bool(getattr(args, "embed_payload", False)),
        deterministic=bool(getattr(args, "deterministic", False)),
    )
    rendered = json.dumps(signed_card, indent=2, ensure_ascii=False)
    out_file = str(getattr(args, "output", "") or "").strip()
    if out_file:
        out_path = Path(out_file)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
        if args.json:
            print(
                json.dumps(
                    {
                        "command": "pqc-sign-card",
                        "output": str(out_path),
                        "kid": str(args.kid).strip(),
                        "signatures_count": len(signed_card.get("signatures", [])),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            print(
                f"Signed AgentCard with SLH-DSA-SHA2-128f (kid={args.kid}) -> {out_path}"
            )
    else:
        print(rendered)
    return EXIT_OK


def _cmd_pqc_verify_card(args: argparse.Namespace) -> int:
    from .pqc_guard import _load_json_mapping_or_url, verify_agent_card_slh_dsa

    card_obj, parse_findings, resolved_src = _load_json_mapping_or_url(args.input, is_jwks=False)
    jwks_arg = str(getattr(args, "jwks", "") or "").strip()
    if bool(getattr(args, "auto_jwks", False)) and not jwks_arg:
        jwks_arg = "auto"
    if not jwks_arg:
        raise ValueError("Provide '--jwks <path_or_url_or_json>' or '--auto-jwks'.")

    if jwks_arg.lower() == "auto":
        origin_ref = (
            resolved_src
            if resolved_src.startswith("https://")
            else _extract_primary_agent_url(card_obj)
        )
        jwks_url = derive_well_known_jwks_url(origin_ref)
        jwks_obj, _, _ = _load_json_mapping_or_url(jwks_url, is_jwks=True)
    else:
        jwks_obj, _, _ = _load_json_mapping_or_url(jwks_arg, is_jwks=True)

    res = verify_agent_card_slh_dsa(card_obj, jwks_obj, now_epoch=getattr(args, "now", None))
    verified = res.verified and not parse_findings
    payload = {
        "command": "pqc-verify-card",
        "input": resolved_src,
        **res.to_dict(),
    }
    if parse_findings:
        payload["verified"] = False
        payload["passed"] = False
        payload["findings"] = [f.to_dict() for f in parse_findings] + payload["findings"]

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        tag = "VERIFIED" if verified else "FAILED"
        print(f"[{tag}] {res.reason} (jcs_sha256={res.canonical_digest[:12]}..)")
        for f in payload["findings"]:
            print(f"  - [{f['severity']}] ({f['code']}) {f['field']}: {f['detail']}")
    return EXIT_OK if verified else EXIT_DENIED


def _cmd_serve(_args: argparse.Namespace) -> int:
    from .mcp_server import run_mcp_stdio_server

    return run_mcp_stdio_server()


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not raw_argv:
        raw_argv = ["scan-local"]
    elif raw_argv[0].startswith("-") and raw_argv[0] not in {"-h", "--help", "-V", "--version"}:
        raw_argv = ["scan-local", *raw_argv]

    parser = build_parser()
    args = parser.parse_args(raw_argv)
    try:
        return int(args.func(args))
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def main_a2a(argv: Sequence[str] | None = None) -> int:
    parser = build_a2a_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
