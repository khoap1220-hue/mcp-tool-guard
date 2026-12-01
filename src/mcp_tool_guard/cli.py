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
        description="Pin, verify, and scan MCP tools/list JSON definitions.",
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
        help="Emit a canonical A2A /.well-known/agent.json card (with optional a2a-x402 metadata).",
    )
    p_card.add_argument("--url", required=True, help="Public HTTPS base URL of the agent.")
    p_card.add_argument("--name", default="mcp-tool-guard", help="Agent name.")
    p_card.add_argument("--pay-to", default="", help="Optional EVM payTo address for a2a-x402.")
    p_card.add_argument("--price-usdc", default="0.05", help="Per-call USDC price (default: 0.05).")
    p_card.add_argument(
        "--network",
        default=BASE_MAINNET_NETWORK,
        help=f"x402 settlement network (default: {BASE_MAINNET_NETWORK}).",
    )
    p_card.set_defaults(func=_cmd_agent_card)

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
    )
    print(json.dumps(card, indent=2, ensure_ascii=False))
    return EXIT_OK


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
