"""Command-line interface for mcp-tool-guard."""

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
    audit_a2a_delegation,
    audit_agent_card,
    load_agent_card_lockfile,
    parse_strict_agent_card_json,
    pin_agent_card,
    save_agent_card_lockfile,
    select_pinned_card_record,
    verify_agent_card_pin,
)
from .a2a_x402 import BASE_MAINNET_NETWORK, build_agent_card
from .guard import MCPToolGuard
from .loader import load_tools_list_file
from .models import ToolEvaluationDecision
from .scanner import scan_tool_definition
from .stateless import verify_stateless_request_headers
from .toolbox_audit import audit_mcp_toolbox_yaml
from .typosquat import check_server_typosquat

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_REVIEW_REQUIRED = 2
EXIT_A2A_FINDING = 2
EXIT_DENIED = 3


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
    tools = load_tools_list_file(args.input, default_server=args.server)

    results: list[dict[str, Any]] = []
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
        if dec.decision == "denied":
            exit_code = EXIT_DENIED
        elif dec.decision == "human_review" and exit_code < EXIT_REVIEW_REQUIRED:
            exit_code = EXIT_REVIEW_REQUIRED

    # Check if any previously pinned tools for the evaluated server(s) disappeared
    evaluated_servers = {t.server_name.strip() for t in tools} or {args.server.strip()}
    removed_tools = sorted(
        f"{srv}/{tname}"
        for (srv, tname) in guard.pins
        if srv in evaluated_servers and (srv, tname) not in seen_keys
    )

    if args.audit_out:
        guard.audit.write_jsonl(args.audit_out)

    payload = {
        "command": "verify",
        "input": str(Path(args.input)),
        "lockfile": str(Path(args.lockfile)),
        "total_tools": len(tools),
        "removed_tools": removed_tools,
        "audit_chain_valid": guard.audit.verify_chain()[0],
        "results": results,
    }
    if args.json:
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
    tools = load_tools_list_file(args.input, default_server=args.server)
    trusted = tuple(args.trusted_server or ())

    results: list[dict[str, Any]] = []
    exit_code = EXIT_OK

    for tool in tools:
        typo = check_server_typosquat(tool.server_name, trusted) if trusted else None
        inj = scan_tool_definition(tool)
        status = "CLEAN"
        if inj.detected:
            status = "POISONED"
            exit_code = EXIT_DENIED
        elif typo and typo.flagged:
            status = "TYPOSQUAT"
            if exit_code < EXIT_REVIEW_REQUIRED:
                exit_code = EXIT_REVIEW_REQUIRED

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

    payload = {
        "command": "scan",
        "input": str(Path(args.input)),
        "total_tools": len(tools),
        "flagged_count": sum(1 for r in results if r["status"] != "CLEAN"),
        "results": results,
    }
    if args.json:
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-tool-guard",
        description="Pin, verify, and audit MCP tools/list and A2A v1.0 AgentCard definitions.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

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
    p_ver.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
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
    p_scan.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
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
    p_tb.add_argument("--json", action="store_true", help="Emit JSON output.")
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

    p_card = sub.add_parser(
        "agent-card",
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

    p_a2a_audit = sub.add_parser(
        "a2a-audit",
        help="Run A2A v1.0 & A2ABreak (A2A-01..05) + RFC 7515 JWS audit on an AgentCard JSON.",
    )
    p_a2a_audit.add_argument("input", help="Path to A2A v1.0 AgentCard JSON file.")
    p_a2a_audit.add_argument(
        "--hmac-secret-env",
        default="",
        help="Optional env var name holding HMAC secret for HS256/HS384/HS512 JWS verification.",
    )
    p_a2a_audit.add_argument(
        "--public-key",
        default="",
        help="Optional path to PEM public key for asymmetric JWS verification (if installed).",
    )
    p_a2a_audit.add_argument(
        "--jwks",
        default="",
        help="Optional path to RFC 7517 JWKS JSON file for kid-based asymmetric verification.",
    )
    p_a2a_audit.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="Allow unsigned AgentCards without flagging A2A_UNSIGNED_CARD.",
    )
    p_a2a_audit.add_argument(
        "--allow-unverified-signature",
        action="store_true",
        help="Opt into structural-only JWS checks when no verification key is supplied.",
    )
    p_a2a_audit.add_argument(
        "--strict-v1",
        action="store_true",
        help="Enforce strict A2A v1.0 ACTS required fields and reject deprecated v0.3 fields.",
    )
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
    p_a2a_audit.add_argument(
        "--now",
        type=int,
        default=None,
        help="Optional integer Unix epoch override for deterministic exp/nbf evaluation.",
    )
    p_a2a_audit.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_a2a_audit.set_defaults(func=_cmd_a2a_audit)

    p_a2a_pin = sub.add_parser(
        "a2a-pin",
        help="Audit and pin an A2A v1.0 AgentCard into an RFC 8785 JCS SHA-256 lockfile.",
    )
    p_a2a_pin.add_argument("input", help="Path to A2A v1.0 AgentCard JSON file.")
    p_a2a_pin.add_argument(
        "-o",
        "--output",
        default="a2a-card.lock.json",
        help="Destination lockfile path (default: a2a-card.lock.json).",
    )
    p_a2a_pin.add_argument(
        "--hmac-secret-env",
        default="",
        help="Optional env var name holding HMAC secret for HS256/HS384/HS512 JWS verification.",
    )
    p_a2a_pin.add_argument(
        "--public-key",
        default="",
        help="Optional path to PEM public key for asymmetric JWS verification.",
    )
    p_a2a_pin.add_argument(
        "--jwks",
        default="",
        help="Optional path to RFC 7517 JWKS JSON file for kid-based asymmetric verification.",
    )
    p_a2a_pin.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="Allow pinning unsigned AgentCards cleanly.",
    )
    p_a2a_pin.add_argument(
        "--allow-unverified-signature",
        action="store_true",
        help="Opt into structural-only JWS checks when no verification key is supplied.",
    )
    p_a2a_pin.add_argument(
        "--strict-v1",
        action="store_true",
        help="Enforce strict A2A v1.0 ACTS required fields and reject deprecated v0.3 fields.",
    )
    p_a2a_pin.add_argument(
        "--force-write",
        action="store_true",
        help="Write lockfile even if A2ABreak audit reports findings.",
    )
    p_a2a_pin.add_argument(
        "--now",
        type=int,
        default=None,
        help="Optional integer Unix epoch override for deterministic exp/nbf evaluation.",
    )
    p_a2a_pin.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_a2a_pin.set_defaults(func=_cmd_a2a_pin)

    p_a2a_ver = sub.add_parser(
        "a2a-verify",
        help="Verify an A2A v1.0 AgentCard against a pinned JCS lockfile (exit 2 on drift).",
    )
    p_a2a_ver.add_argument("input", help="Path to current/live A2A v1.0 AgentCard JSON file.")
    p_a2a_ver.add_argument(
        "-l",
        "--lockfile",
        required=True,
        help="Path to previously generated A2A AgentCard lockfile JSON.",
    )
    p_a2a_ver.add_argument(
        "--hmac-secret-env",
        default="",
        help="Optional env var name holding HMAC secret for HS256/HS384/HS512 JWS verification.",
    )
    p_a2a_ver.add_argument(
        "--public-key",
        default="",
        help="Optional path to PEM public key for asymmetric JWS verification.",
    )
    p_a2a_ver.add_argument(
        "--jwks",
        default="",
        help="Optional path to RFC 7517 JWKS JSON file for kid-based asymmetric verification.",
    )
    p_a2a_ver.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="Allow unsigned AgentCards during verification (pin drift still fails).",
    )
    p_a2a_ver.add_argument(
        "--allow-unverified-signature",
        action="store_true",
        help="Opt into structural-only JWS checks when no verification key is supplied.",
    )
    p_a2a_ver.add_argument(
        "--strict-v1",
        action="store_true",
        help="Enforce strict A2A v1.0 ACTS required fields and reject deprecated v0.3 fields.",
    )
    p_a2a_ver.add_argument(
        "--now",
        type=int,
        default=None,
        help="Optional integer Unix epoch override for deterministic exp/nbf evaluation.",
    )
    p_a2a_ver.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_a2a_ver.set_defaults(func=_cmd_a2a_verify)

    p_a2a_del = sub.add_parser(
        "a2a-delegation-audit",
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
    p_a2a_del.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_a2a_del.set_defaults(func=_cmd_a2a_delegation_audit)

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
    if args.json:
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
    jwks_obj: dict[str, Any] | None = None
    if getattr(args, "jwks", ""):
        jwks_obj = _load_json_object(str(args.jwks), "JWKS")
    return hmac_secret, pub_pem, jwks_obj


def _load_json_object(path_str: str, label: str) -> dict[str, Any]:
    raw = json.loads(Path(path_str).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{label} JSON must be a top-level object")
    return raw


def _cmd_a2a_audit(args: argparse.Namespace) -> int:
    raw_text = Path(args.input).read_text(encoding="utf-8")
    card, parse_findings = parse_strict_agent_card_json(raw_text)
    hmac_secret, pub_pem, jwks_obj = _resolve_optional_a2a_keys(args)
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
        now_epoch=args.now,
        webhook_urls=tuple(args.webhook_url or ()),
        task_context=task_ctx,
        extra_findings=parse_findings,
    )
    payload = {
        "command": "a2a-audit",
        "input": str(Path(args.input)),
        **report.to_dict(),
    }
    if args.json:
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
    raw_text = Path(args.input).read_text(encoding="utf-8")
    card, parse_findings = parse_strict_agent_card_json(raw_text)
    hmac_secret, pub_pem, jwks_obj = _resolve_optional_a2a_keys(args)
    audit_rep = audit_agent_card(
        card,
        hmac_secret=hmac_secret,
        public_key_pem=pub_pem,
        jwks=jwks_obj,
        allow_unsigned=bool(args.allow_unsigned),
        require_crypto_verification=not bool(args.allow_unverified_signature),
        strict_v1=bool(args.strict_v1),
        now_epoch=args.now,
        extra_findings=parse_findings,
    )
    rec = pin_agent_card(card)
    write_lockfile = audit_rep.passed or bool(args.force_write)
    if write_lockfile:
        save_agent_card_lockfile([rec], args.output)

    payload = {
        "command": "a2a-pin",
        "input": str(Path(args.input)),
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
    raw_text = Path(args.input).read_text(encoding="utf-8")
    card, parse_findings = parse_strict_agent_card_json(raw_text)
    records = load_agent_card_lockfile(args.lockfile)
    pinned = select_pinned_card_record(records, card)
    hmac_secret, pub_pem, jwks_obj = _resolve_optional_a2a_keys(args)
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
        from .a2a_guard import A2ACardVerifyReport, _decision_from_findings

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
    payload = {
        "command": "a2a-verify",
        "input": str(Path(args.input)),
        "lockfile": str(Path(args.lockfile)),
        **report.to_dict(),
    }
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"[{report.decision.upper()}] {report.reason}")
        if report.changed_fields:
            print(f"  changed_fields: {', '.join(report.changed_fields)}")
        for f in report.findings:
            print(f"  - [{f.severity}] ({f.vector}/{f.code}) {f.field}: {f.detail}")
    return EXIT_OK if report.passed else EXIT_A2A_FINDING


def _cmd_a2a_delegation_audit(args: argparse.Namespace) -> int:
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
    payload = {
        "command": "a2a-delegation-audit",
        "input": str(Path(args.input)),
        **report.to_dict(),
    }
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"[{report.decision.upper()}] {report.reason}")
        for f in report.findings:
            print(f"  - [{f.severity}] ({f.vector}/{f.code}) {f.field}: {f.detail}")
    return EXIT_OK if report.passed else EXIT_A2A_FINDING


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
