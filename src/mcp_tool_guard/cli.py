"""Command-line interface for mcp-tool-guard."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .guard import MCPToolGuard
from .loader import load_tools_list_file
from .models import ToolEvaluationDecision
from .scanner import scan_tool_definition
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

    return parser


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
