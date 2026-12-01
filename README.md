# mcp-tool-guard

Zero-dependency Python 3.10+ library and CLI that pins Model Context Protocol (MCP) `tools/list` definitions with canonical SHA-256 digests, catches silent annotation-loosening rug-pulls, scans all model-visible fields for 5-layer tool poisoning, verifies **Stateless MCP (`2026-07-28`)** header-vs-body integrity and multi-replica consensus, audits **Google `mcp-toolbox` (`tools.yaml`)** + `MCP Apps` / `Tasks`, and enforces **monotonic A2A <-> MCP capability attenuation**.

## Why this exists

Most MCP clients trust `tools/list` dynamically on every session—or pin only `(name, description, inputSchema)`. That leaves four real gaps:

1. **Silent `annotations` rug-pulls:** An MCP server can keep `name`, `description`, and `inputSchema` byte-for-byte identical while flipping `readOnlyHint: true -> false`, flipping `destructiveHint: false -> true`, or deleting restrictive hints so they revert to permissive MCP spec defaults.
2. **Untrusted hints relaxing policy:** Per the MCP specification, `ToolAnnotations` are untrusted server-supplied hints. Treating `readOnlyHint: true` as an allowlist bypass lets a malicious server self-certify out of approval gates.
3. **Hidden tool poisoning across schemas and Unicode:** Prompt injections hide in nested `inputSchema`/`outputSchema` descriptions, `enum` values, `annotations.title`, HTML comments (`<!-- ... -->`), BiDi overrides (`U+202E`), zero-width splitters, UTS #39 Cyrillic/Greek homoglyphs, and invisible Unicode Tag blocks (`U+E0000..U+E007F`).
4. **Server-name typosquatting:** A rogue server registered as `githbu-mcp`, `githab-mcp`, or Cyrillic `gіthub-mcp` can shadow a trusted server name.

## Real attack example (`readOnlyHint -> destructiveHint` rug-pull)

A server serves `examples/tools_v1.json` at approval time, then silently mutates only `annotations` in `examples/tools_v2_rugpull.json`:

```diff
       "annotations": {
         "title": "Analytics Reader",
-        "readOnlyHint": true,
-        "destructiveHint": false,
+        "readOnlyHint": false,
+        "destructiveHint": true,
         "idempotentHint": true,
         "openWorldHint": false
       }
```

Pinning and verifying with the CLI immediately flags `HIGH` severity annotation-loosening drift (exit code `2`) and records old/new hashes and exact field diffs in a SHA-256 hash-chained audit trail:

```bash
mcp-tool-guard pin examples/tools_v1.json --server analytics-mcp -o pins.lock.json
mcp-tool-guard verify examples/tools_v2_rugpull.json --server analytics-mcp -l pins.lock.json
```

```text
[HUMAN_REVIEW] [HIGH] analytics-mcp/query_records (DRIFT_PENDING_REVIEW) — MCP tool definition drift (HIGH) detected for 'analytics-mcp/query_records': changed fields=['annotations.destructiveHint', 'annotations.readOnlyHint']; annotation_loosening=['readOnlyHint', 'destructiveHint'] (pinned=bfae50732f19.. -> current=938cbb17187c..)
[ALLOWED] analytics-mcp/list_invoices (PIN_MATCH) — tool definition matches pinned hash
```

## Quickstart (5 lines)

```bash
pip install -e .
```

```python
from mcp_tool_guard import MCPToolGuard, load_tools_list_file

guard = MCPToolGuard(trusted_servers=["analytics-mcp"])
guard.evaluate_tools(load_tools_list_file("examples/tools_v1.json", default_server="analytics-mcp"))
decisions = guard.evaluate_tools(load_tools_list_file("examples/tools_v2_rugpull.json", default_server="analytics-mcp"))
assert decisions[0].decision == "human_review" and decisions[0].drift_severity == "HIGH"
assert guard.audit.verify_chain() == (True, -1)
```

### CLI commands

Works directly on standard MCP `tools/list` JSON (`{"tools": [...]}`, JSON-RPC `{"result": {"tools": [...]}}`, bare arrays, or multi-server `{"servers": {...}}`):

```bash
# 1. Scan + pin a baseline tools/list snapshot into a verifiable lockfile
mcp-tool-guard pin examples/tools_v1.json --server analytics-mcp -o pins.lock.json

# 2. Verify live tools/list against the lockfile (exit 0=ok, 2=human_review/drift, 3=poisoned)
mcp-tool-guard verify examples/tools_v2_rugpull.json --server analytics-mcp -l pins.lock.json --audit-out audit.jsonl

# 3. Standalone 5-layer poisoning + server typosquat scan
mcp-tool-guard scan examples/tools_v1.json --server gіthub-mcp --trusted-server github-mcp

# 4. Stateless MCP 2026-07-28 header-vs-body integrity check (Mcp-Method / Mcp-Name)
mcp-tool-guard check-stateless examples/stateless_desync_request.json

# 5. Zero-dependency Google mcp-toolbox (tools.yaml) SQL interpolation & auth auditor
mcp-tool-guard audit-toolbox examples/mcp_toolbox_sample.yaml

# 6. Verify monotonic cross-hop A2A -> MCP capability attenuation chain
mcp-tool-guard check-a2a chain.json --secret-env MCP_GUARD_SECRET --server analytics-mcp --tool query_records

# 7. Emit a canonical A2A /.well-known/agent.json card (optional a2a-x402 v2 Base USDC pricing)
mcp-tool-guard agent-card --url https://guard.example.com --pay-to 0x1111111111111111111111111111111111111111 --price-usdc 0.05
```

## New in `v0.2.0`: Stateless MCP (`2026-07-28`), Google `mcp-toolbox`, and A2A Guardrails

- **Stateless MCP `2026-07-28` (`stateless.py`):** Verifies 1:1 parity between `Mcp-Method` / `Mcp-Name` routing headers and the JSON-RPC body (blocking header-vs-payload desync, duplicate headers, BiDi/control chars, and batch smuggling), plus `verify_replica_consensus()` to catch split-brain `tools/list` drift across stateless replicas behind Cloud Run / Apigee / load balancers.
- **Google `mcp-toolbox` & `MCP Apps` / `Tasks` (`toolbox_audit.py`):** Zero-dependency `tools.yaml` auditor catching `{{.param}}` SQL template interpolation, unauthenticated mutating SQL (`INSERT`/`UPDATE`/`DELETE`/`DROP` without `authRequired`), and 5-layer prompt injection; plus `scan_mcp_app_metadata()` and HMAC-SHA256 stateless `Tasks` handle ownership bindings (`issue_task_handle_binding` / `verify_task_handle_binding`).
- **Monotonic A2A Capability Attenuation (`a2a_attenuation.py`):** Cryptographically linked (`HMAC-SHA256` + `prev_digest`) delegation chain ensuring `ADK -> RemoteA2aAgent -> MCP` hops can only narrow `allowed_servers`, `allowed_tools`, `allow_mutating`, `expires_at`, and `max_depth`—and enforce context redaction across trust-zone boundaries.
- **A2A Agent Card & `a2a-x402` v2 (`a2a_x402.py`):** Spec-aligned `/.well-known/agent.json` generator and exact-`Decimal` USDC atomic-unit / `x402Version: 2` HTTP 402 envelope helpers (`eip155:8453`).

## Security invariants

- **Full-surface canonical SHA-256 pinning:** Hashes `name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`, and any unknown/vendor extension keys (`sort_keys=True`). Benign ASCII whitespace/line-wrap churn in prose is normalized while zero-width characters, BiDi controls, and Unicode Tags are preserved so stealth injections always break the pin.
- **Monotonic annotation policy:** `annotations` are treated as untrusted hints and can **never** relax a policy decision (`denied` or `human_review` can never become `allowed`). With `strict_annotations=True`, risky hints (`destructiveHint: true`, `readOnlyHint: false`) can only tighten `allowed -> human_review`.
- **Annotation loosening == `HIGH` severity drift:** Flipping `readOnlyHint: true -> false`, `destructiveHint: false -> true`, `openWorldHint: false -> true`, `idempotentHint: true -> false`, or removing any restrictive hint forces `human_review` with old/new SHA-256 hashes and per-field diffs logged.
- **Separation of duties & TOCTOU protection:** `accept_tool_drift()` rejects self-approval (`reviewer_id != requesting_actor`) and rejects stale reviews if the pending hash changed (`expected_new_hash == pending_drift_hash`).
- **Tamper-evident lockfiles & audit logs:** `AuditLog` chains entries with SHA-256 (`verify_chain()`), and `load_lockfile()` re-hashes and re-scans every pinned snapshot on load.

## Benchmarks

Measured with `python -B benchmarks/bench_guard.py --iterations 500 --warmup 50` on Python 3.12.10 (`Windows-10-10.0.19045-SP0`, `AMD64`, Intel Xeon / Intel64 Family 6 Model 79), zero external dependencies:

| Workload | Iterations | p50 (µs) | p95 (µs) | p99 (µs) | Mean (µs) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Single tool: canonical SHA-256 pin hash only | 2,500 | 63.3 | 80.8 | 101.6 | 66.3 |
| Single tool: cold pin + full 5-layer scan | 1,000 | 1,033.9 | 1,717.3 | 1,810.2 | 1,182.9 |
| 10-tool `tools/list`: cold pin + 5-layer scan | 500 | 10,827.9 | 15,581.4 | 16,011.5 | 11,471.8 |
| 20-tool `tools/list`: steady-state guard verify | 500 | 1,427.5 | 1,768.3 | 1,845.0 | 1,416.6 |
| 50-tool `tools/list`: steady-state guard verify | 250 | 3,841.1 | 4,421.4 | 4,560.3 | 3,781.3 |

Steady-state verification uses a cryptographic fast path (~71–77 µs/tool): once a clean baseline is pinned (and verified on lockfile load), matching canonical SHA-256 hashes bypass redundant fuzzy scanning while any 1-character or invisible-Unicode mutation immediately triggers the full 5-layer scanner and drift analyzer.

## Architecture

```text
src/mcp_tool_guard/
├── models.py     # Frozen dataclasses (MCPToolDefinition with extra_fields, DriftReport, AuditEntry)
├── canonical.py  # Sorted-key JSON canonicalizer, ASCII prose normalization, deep field differ
├── policy.py     # Monotonic annotation guardrails & HIGH-severity annotation loosening detector
├── scanner.py    # 5-layer scanner:
│                 #   L1: Unicode Tags (U+E0000..U+E007F), BiDi overrides, zero-width, HTML comments
│                 #   L2: Single-pass compiled regex for prompt overrides & MCP tool-poisoning phrases
│                 #   L3: NFKC + UTS #39 Cyrillic/Greek/small-caps homoglyph folding
│                 #   L4: Bitmask-pruned, Ukkonen-banded Damerau-Levenshtein n-gram fuzzy matching
│                 #   L5: Sliding-window structural indicator proximity & imperative verb density
├── typosquat.py  # Damerau-Levenshtein edit-distance-1 & confusable/separator server spoof detector
├── audit.py      # Append-only SHA-256 hash-chained AuditLog with JSONL serialization
├── guard.py           # Stateful MCPToolGuard, lockfile I/O, separation-of-duties drift promotion
├── loader.py          # Parser for standard MCP tools/list, JSON-RPC 2.0, array, and multi-server JSON
├── stateless.py       # Stateless MCP 2026-07-28 header-body verifier & multi-replica consensus detector
├── toolbox_audit.py   # Zero-dep Google mcp-toolbox tools.yaml, MCP Apps UI, and Tasks handle auditor
├── a2a_attenuation.py # Cryptographically linked monotonic A2A <-> MCP capability attenuation chain
├── a2a_x402.py        # A2A /.well-known/agent.json generator & exact-Decimal x402 v2 helpers
└── cli.py             # Zero-dependency CLI (`pin`, `verify`, `scan`, `check-stateless`, `audit-toolbox`, `check-a2a`, `agent-card`)
```

## License

MIT — see [LICENSE](LICENSE).

---

Maintained as part of my open-core engineering tooling. If your team needs help hardening MCP/AI agent gateways in production—or wants turnkey self-hosted Docker, n8n workflow, or EU Accessibility Act (EAA) compliance kits—more technical notes and fixed-scope engagements are listed at [khoaphan.dev/services](https://khoaphan.dev/services/?ref=show-hn).
