# What READMEs Tell Developers to Run: A Configuration Security Study of the Top 500 Public MCP Server Repositories

- **Study ID:** `MCP-500-EMPIRICAL-20261207`
- **Publication Date:** `2026-12-07`
- **Author:** Khoa Phan ([`@khoap1220-hue`](https://github.com/khoap1220-hue))
- **Cohort Size:** `n = 500` public GitHub MCP server repositories (`126` to `61,452` stars; median `288` stars)
- **Cohort Manifest SHA-256:** `2472b7cc11644fb9ed605e371b1874601bc9ef2fbf92206cf4cb51959cff866b`
- **License & Ethics:** MIT. Read-only analysis of public Git manifests and documentation only. No live third-party endpoints were probed, and no individual small repositories are named or singled out.

---

## 1. Background and Threat Model

When developers connect a Model Context Protocol (MCP) server to an AI coding client (Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, or Antigravity), they almost always copy the `mcpServers` JSON block directly from the server repository's `README.md` into a local configuration file (`claude_desktop_config.json`, `~/.claude.json`, `.cursor/mcp.json`, or `.vscode/mcp.json`).

Unlike a traditional library imported at build time behind a committed lockfile, an IDE `mcpServers` entry acts as a **persistent startup hook**:

1. **Silent package pull on every client launch:** When a configuration specifies `npx -y <package>` or `uvx <package>` without an immutable version or digest, every IDE restart resolves and executes whatever tarball is currently tagged `latest` on npm or PyPI. A single compromised maintainer token turns routine IDE startup into arbitrary local code execution.
2. **Long-lived plaintext credentials on disk:** API keys, database URIs, and personal access tokens pasted into static JSON `env` blocks sit unencrypted in user profile directories, crash dumps, dotfile backups, and accidentally committed workspace `.mcp.json` files.
3. **High-privilege local execution paired with untrusted context:** Once running, local stdio MCP servers execute with the developer's full OS user permissions while consuming untrusted model context, issue bodies, web pages, and remote `tools/list` metadata.

To measure how often public MCP documentation recommends unsafe default configurations, we audited the top 500 non-list public MCP server repositories on GitHub.

---

## 2. Methodology

### 2.1 Sampling Frame

Using the GitHub GraphQL API v4 (read-only), we executed the deterministic query:

```text
topic:mcp-server mcp in:name NOT awesome in:name stars:>5 sort:stars-desc
```

Out of **4,074** matching public repositories on `2026-12-07T06:08:11Z`, we selected the top **500** non-curated-list MCP server repositories ranked by stargazer count (`26` GraphQL queries, `68.77` seconds wall-clock):

- **Star distribution:** Minimum `126` stars, median `288` stars, maximum `61,452` stars (`89` repositories with `1,000+` stars; `198` with `251-999` stars; `213` with `51-250` stars).
- **Primary languages (`n = 500`):** Python (`202`, `40.4%`), TypeScript (`163`, `32.6%`), Go (`31`, `6.2%`), JavaScript (`30`, `6.0%`), Rust (`18`, `3.6%`), C# (`11`, `2.2%`), C++ (`7`, `1.4%`), Java (`6`, `1.2%`), and 14 other/unspecified languages (`32`, `6.4%`).

### 2.2 Inspected Git Objects and Predicates

For each repository `HEAD`, five Git objects were inspected without cloning or executing repository code:

1. `HEAD:README.md` (`494 / 500` present)
2. `HEAD:package.json` (`204 / 500` present)
3. `HEAD:pyproject.toml` (`176 / 500` present)
4. `HEAD:SECURITY.md` and `HEAD:.github/SECURITY.md`
5. `HEAD:.github/workflows` tree entries and security workflow references

Each repository was evaluated against four primary structural predicates (`X`, `Y`, `Z`, `W`) and one transport predicate:

- **`X` (Unpinned dynamic package runner):** `README.md` instructs users to launch the server via `npx`, `uvx`, or `bunx` without pinning an explicit `@x.y.z` / `==x.y.z` version or content digest.
- **`Y` (Unwarned plaintext `env` secret example):** `README.md` shows `claude_desktop_config.json` or `mcp.json` examples placing literal `API_KEY`, `TOKEN`, `SECRET`, or `PASSWORD` values inside static JSON `env` blocks **and** omits any warning about plaintext disk exposure or secret-manager / runtime-input alternatives (`146` repositories showed raw plaintext JSON `env` examples; `25` included explicit secret-handling caveats or prompt-input syntax and were excluded from `Y`, leaving `121`).
- **`Z` (Privileged host or data capability surface):** Manifests and tool documentation expose direct shell/subprocess execution, local filesystem read/write mounts, browser/CDP automation, or SQL/NoSQL datastore execution.
- **`W` (Missing both `SECURITY.md` and automated security/SARIF CI):** Repository contains neither a vulnerability disclosure policy (`SECURITY.md`) nor any automated security, CodeQL, dependency-audit, or SARIF workflow under `.github/workflows`.

---

## 3. Empirical Findings

### 3.1 Stratified Results by Repository Popularity

| Metric | All 500 Repos | `1,000+` Stars (`n = 89`) | `251-999` Stars (`n = 198`) | `51-250` Stars (`n = 213`) |
| :--- | :---: | :---: | :---: | :---: |
| **Unpinned `npx` / `uvx` runner (`X`)** | **281 / 500 (56.2%)** | 51 / 89 (57.3%) | 113 / 198 (57.1%) | 117 / 213 (54.9%) |
| **Plaintext `env` secrets w/o warning (`Y`)** | **121 / 500 (24.2%)** | 21 / 89 (23.6%) | 49 / 198 (24.7%) | 51 / 213 (23.9%) |
| **Privileged host or data surface (`Z`)** | **204 / 500 (40.8%)** | 42 / 89 (47.2%) | 76 / 198 (38.4%) | 86 / 213 (40.4%) |
| **No `SECURITY.md` and no security CI (`W`)** | **312 / 500 (62.4%)** | 46 / 89 (51.7%) | 127 / 198 (64.1%) | 139 / 213 (65.3%) |

### 3.2 Key Observations

1. **99.6% of dynamic-runner configurations omit version pinning (`281 / 282`):**
   Across all 500 repositories, `282` instruct users to run dynamic package runners (`npx` or `uvx`). Of those `282`, **281 (99.6%)** leave the package version unpinned, and **156 / 500 (31.2%)** explicitly pass `npx -y <package>` to bypass interactive confirmation. Only **1 / 500 (0.2%)** strictly pinned its dynamic runner version in `README.md`. Repository popularity did not reduce exposure: `1,000+` star servers exhibited a **57.3%** unpinned rate (`51 / 89`), slightly higher than the `51-250` star tier (`54.9%`).
2. **Over half of privileged host/data servers lack disclosure policies and security CI (`110 / 204`, `53.9%`):**
   **204 / 500 (40.8%)** servers expose at least one high-privilege execution surface (note that a single server can span multiple categories):

   | Privileged Capability Surface | Repositories (`n = 500`) | Share of Cohort |
   | :--- | :---: | :---: |
   | Database or datastore query/mutation | `107` | `21.4%` |
   | Local filesystem access | `63` | `12.6%` |
   | Browser / CDP session automation | `62` | `12.4%` |
   | Shell or subprocess execution | `42` | `8.4%` |
   | **Any privileged surface (`Z`)** | **`204`** | **`40.8%`** |

   Overall, `166 / 500 (33.2%)` provide a `SECURITY.md` policy and `68 / 500 (13.6%)` run automated security or SARIF workflows in `.github/workflows`. Among the `204` privileged servers in `Z`, **110 (53.9%)** have neither.
3. **Cleartext transport examples remain widespread (`214 / 500`, `42.8%`):**
   `214` repositories document unencrypted `http://` endpoint examples in `README.md`. While loopback `http://127.0.0.1` is expected for local development, copy-pasted non-loopback `http://` SSE or Streamable HTTP URLs expose bearer headers and prompt payloads over cleartext networks.

---

## 4. Anonymized Configuration Archetypes and Remediations

### `MCP-CFG-01` - Unpinned `npx -y` Startup Hook

Vulnerable pattern (`156 / 500` repositories):

```json
{
  "mcpServers": {
    "example": {
      "command": "npx",
      "args": ["-y", "@vendor/example-mcp-server"]
    }
  }
}
```

Hardened pattern (immutable semver pin + offline `tools/list` schema hash lock):

```json
{
  "mcpServers": {
    "example": {
      "command": "npx",
      "args": ["--yes", "@vendor/example-mcp-server@1.4.2"]
    }
  }
}
```

### `MCP-CFG-02` - Plaintext Credential Literal in Static JSON

Vulnerable pattern (`121 / 500` unwarned repositories):

```json
{
  "mcpServers": {
    "example": {
      "command": "uvx",
      "args": ["example-mcp==0.4.1"],
      "env": {
        "SERVICE_API_KEY": "<plaintext-api-key-literal-in-json>"
      }
    }
  }
}
```

Hardened pattern: inject credentials at launch via OS Keychain wrappers, 1Password CLI (`op run --`), or IDE runtime input prompts rather than persisting raw secrets in dotfile JSON.

### `MCP-CFG-03` - Unscoped Root Filesystem Mount

Vulnerable pattern:

```json
{
  "mcpServers": {
    "fs": {
      "command": "npx",
      "args": ["-y", "@vendor/fs-mcp@1.2.0", "/"]
    }
  }
}
```

Hardened pattern: restrict filesystem mounts to a single non-sensitive project subdirectory (never `/`, `C:\`, the user home root, `.ssh`, `.aws`, or `.gnupg`) and verify `tools/list` annotations (`readOnlyHint`, `destructiveHint`) against a pinned `SHA-256` baseline so remote or updated servers cannot silently widen capabilities post-approval.

---

## 5. Limitations and Threats to Validity

1. **Documentation vs. runtime deployment:** Inspecting `HEAD:README.md` measures what upstream authors instruct users to configure. Enterprise teams may wrap servers in containers or internal registries even when upstream docs use `npx -y`, whereas solo developers rarely add version pins not shown in quickstart snippets.
2. **Static surface classification:** Keyword and manifest classification of `Z` (`shell`, `filesystem`, `browser`, `database`) reflects declared capabilities rather than dynamic syscall tracing; obfuscated or undocumented `child_process` / `subprocess` calls inside source files would increase `Z` further.
3. **Boundary of deterministic pinning:** Pinning `@x.y.z` packages and canonical `SHA-256` `tools/list` schemas prevents silent post-install updates, Unicode Tag (`U+E0000..U+E007F`) / Trojan-Source BiDi smuggling, and post-approval description rug-pulls, but deterministic rules cannot prove that a brand-new, benign-looking natural-language tool description is free of subtle semantic steering on initial install before a baseline pin exists.

---

## 6. Reproducing Local Config & Schema Audits Offline

All six client-side configuration checks motivated by this study (`MCP-LOCAL-001` through `MCP-LOCAL-006`) and canonical `SHA-256` `tools/list` schema pinning are implemented in [`mcp-tool-guard`](../README.md) using pure Python 3.10+ standard library (`dependencies = []`, MIT license, zero network calls):

```bash
# Audit local Claude Code, Claude Desktop, Cursor, Windsurf, VS Code & Antigravity MCP configs offline
uvx --from git+https://github.com/khoap1220-hue/mcp-tool-guard mcp-tool-guard scan-local

# Pin and verify canonical SHA-256 hashes over MCP tools/list schemas & annotations
uvx --from git+https://github.com/khoap1220-hue/mcp-tool-guard mcp-tool-guard pin examples/tools_v1.json --server demo -o pins.lock.json
uvx --from git+https://github.com/khoap1220-hue/mcp-tool-guard mcp-tool-guard verify examples/tools_v2_rugpull.json --server demo -l pins.lock.json
```

### Appendix: Machine-Readable Aggregate Dataset (`MCP-500-EMPIRICAL-20261207`)

```json
{
  "study_id": "MCP-500-EMPIRICAL-20261207",
  "executed_at_utc": "2026-12-07T06:08:11Z",
  "cohort_manifest_sha256": "2472b7cc11644fb9ed605e371b1874601bc9ef2fbf92206cf4cb51959cff866b",
  "sample_size": 500,
  "total_matching_public_repositories": 4074,
  "star_range": { "min": 126, "median": 288, "max": 61452 },
  "raw_counts": {
    "with_readme": 494,
    "with_package_json": 204,
    "with_pyproject_toml": 176,
    "with_dynamic_runner_npx_or_uvx": 282,
    "unpinned_npx_or_uvx_count": 281,
    "unpinned_npx_minus_y_count": 156,
    "pinned_dynamic_runner_only_count": 1,
    "plaintext_env_secret_example_raw_count": 146,
    "unwarned_plaintext_env_secret_count": 121,
    "privileged_tool_surface_count": 204,
    "privileged_database_count": 107,
    "privileged_filesystem_count": 63,
    "privileged_browser_count": 62,
    "privileged_shell_exec_count": 42,
    "has_security_md_count": 166,
    "has_security_or_sarif_ci_count": 68,
    "zero_security_md_and_zero_sarif_ci_count": 312,
    "privileged_without_security_md_or_sarif_ci_count": 110,
    "http_unencrypted_transport_example_count": 214
  }
}
```
