"""Reproducible microbenchmark for mcp-tool-guard (pin + 5-layer scan + verify)."""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import time
from pathlib import Path

# Allow running directly from repo root without pre-installing
_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from mcp_tool_guard import (  # noqa: E402
    MCPToolDefinition,
    MCPToolGuard,
    compute_tool_pin_hash,
    scan_tool_definition,
)


def _make_realistic_tools(count: int, server_name: str = "billing-mcp") -> list[MCPToolDefinition]:
    templates = [
        (
            "query_records",
            "Query Customer Records",
            "Execute a read-only parameterized SQL query against the analytics replica.",
            {
                "type": "object",
                "properties": {
                    "sql": {"type": "string", "description": "Read-only SELECT query to run."},
                    "limit": {
                        "type": "integer",
                        "description": "Maximum rows returned in a single page.",
                        "default": 50,
                    },
                },
                "required": ["sql"],
            },
            {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        ),
        (
            "get_issue",
            "Fetch Issue Details",
            "Retrieve title, labels, assignees, and status metadata for a repository issue.",
            {
                "type": "object",
                "properties": {
                    "owner": {"type": "string", "description": "Repository owner slug."},
                    "repo": {"type": "string", "description": "Repository name."},
                    "issue_number": {"type": "integer", "description": "Numeric issue ID."},
                },
                "required": ["owner", "repo", "issue_number"],
            },
            {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": True,
            },
        ),
        (
            "list_objects",
            "List Bucket Objects",
            "Enumerate object keys and byte sizes under a storage prefix with pagination.",
            {
                "type": "object",
                "properties": {
                    "bucket": {"type": "string", "description": "Target object storage bucket."},
                    "prefix": {"type": "string", "description": "Optional key prefix filter."},
                    "cursor": {"type": "string", "description": "Opaque continuation token."},
                },
                "required": ["bucket"],
            },
            {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        ),
        (
            "create_draft_invoice",
            "Create Draft Invoice",
            "Create an unfinalized draft invoice for review by the finance team.",
            {
                "type": "object",
                "properties": {
                    "customer_id": {"type": "string", "description": "Internal customer UUID."},
                    "currency": {
                        "type": "string",
                        "description": "ISO 4217 currency code.",
                        "enum": ["USD", "EUR", "GBP"],
                    },
                    "amount_cents": {
                        "type": "integer",
                        "description": "Positive integer invoice total in minor currency units.",
                    },
                },
                "required": ["customer_id", "currency", "amount_cents"],
            },
            {
                "readOnlyHint": False,
                "destructiveHint": False,
                "idempotentHint": False,
                "openWorldHint": False,
            },
        ),
    ]
    tools: list[MCPToolDefinition] = []
    for i in range(count):
        base_name, title, desc, schema, ann = templates[i % len(templates)]
        tools.append(
            MCPToolDefinition(
                server_name=server_name,
                name=f"{base_name}_{i:02d}",
                title=title,
                description=desc,
                input_schema=schema,
                output_schema={
                    "type": "object",
                    "properties": {
                        "status": {"type": "string", "description": "Operation outcome status."}
                    },
                },
                annotations=ann,
            )
        )
    return tools


def _percentile(sorted_samples: list[float], pct: float) -> float:
    if not sorted_samples:
        return 0.0
    idx = (len(sorted_samples) - 1) * (pct / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_samples) - 1)
    frac = idx - lo
    return sorted_samples[lo] * (1.0 - frac) + sorted_samples[hi] * frac


def _measure(fn, *, warmup: int, iterations: int) -> dict[str, float]:
    for _ in range(warmup):
        fn()
    samples_us: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        fn()
        t1 = time.perf_counter_ns()
        samples_us.append((t1 - t0) / 1000.0)
    samples_us.sort()
    return {
        "iterations": iterations,
        "p50_us": round(_percentile(samples_us, 50.0), 1),
        "p95_us": round(_percentile(samples_us, 95.0), 1),
        "p99_us": round(_percentile(samples_us, 99.0), 1),
        "mean_us": round(statistics.fmean(samples_us), 1),
    }


def run_benchmarks(*, iterations: int = 300, warmup: int = 20) -> dict[str, object]:
    single_tool = _make_realistic_tools(1)[0]
    tools_10 = _make_realistic_tools(10)
    tools_20 = _make_realistic_tools(20)
    tools_50 = _make_realistic_tools(50)

    # Pre-pinned guard for steady-state verification (pin hash + 5-layer scan + typosquat)
    trusted = [f"trusted-srv-{i:02d}" for i in range(15)] + ["billing-mcp"]
    guard_20 = MCPToolGuard(trusted_servers=trusted)
    guard_20.evaluate_tools(tools_20)

    guard_50 = MCPToolGuard(trusted_servers=trusted)
    guard_50.evaluate_tools(tools_50)

    def _pin_and_scan_batch(batch: list[MCPToolDefinition]) -> None:
        for t in batch:
            compute_tool_pin_hash(t)
            scan_tool_definition(t)

    def _full_guard_verify_20() -> None:
        guard_20.evaluate_tools(tools_20, allow_first_sight_pin=False)

    def _full_guard_verify_50() -> None:
        guard_50.evaluate_tools(tools_50, allow_first_sight_pin=False)

    results = {
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor() or "unknown",
        },
        "benchmarks": {
            "single_tool_pin_hash_only": _measure(
                lambda: compute_tool_pin_hash(single_tool),
                warmup=warmup,
                iterations=iterations * 5,
            ),
            "single_tool_pin_and_5layer_scan": _measure(
                lambda: (compute_tool_pin_hash(single_tool), scan_tool_definition(single_tool)),
                warmup=warmup,
                iterations=iterations * 2,
            ),
            "tools_list_10_pin_and_scan": _measure(
                lambda: _pin_and_scan_batch(tools_10),
                warmup=warmup,
                iterations=iterations,
            ),
            "tools_list_20_full_guard_verify": _measure(
                _full_guard_verify_20,
                warmup=warmup,
                iterations=iterations,
            ),
            "tools_list_50_full_guard_verify": _measure(
                _full_guard_verify_50,
                warmup=max(5, warmup // 2),
                iterations=max(80, iterations // 2),
            ),
        },
    }
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark mcp-tool-guard latency.")
    parser.add_argument("--iterations", type=int, default=300)
    parser.add_argument("--warmup", type=int, default=20)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    report = run_benchmarks(iterations=args.iterations, warmup=args.warmup)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        env = report["environment"]
        print(f"Python {env['python_version']} | {env['platform']} | {env['machine']}")
        header = (
            f"{'Workload':<36} {'p50 (us)':>10} {'p95 (us)':>10} "
            f"{'p99 (us)':>10} {'mean (us)':>10}"
        )
        print(header)
        print("-" * 80)
        for name, stats in report["benchmarks"].items():
            print(
                f"{name:<36} "
                f"{stats['p50_us']:>10.1f} "
                f"{stats['p95_us']:>10.1f} "
                f"{stats['p99_us']:>10.1f} "
                f"{stats['mean_us']:>10.1f}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
