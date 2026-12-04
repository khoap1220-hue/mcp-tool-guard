"""Zero-dependency A2A SDK Supply-Chain & Lockfile Vulnerability Scanner (`A2A-08`).

Closes the live OSV/Dependabot/pip-audit/npm-audit package-mapping blindspot where 2026
`a2aproject/*` CVEs are indexed by git commit SHA rather than PyPI, npm, Go, or Cargo
package coordinates, and detects `A2A v0.3 <-> v1.0` framework split-brain hazards.

Supported manifest and lockfile formats (Python 3.10+ stdlib only):
- Python: ``uv.lock``, ``poetry.lock``, ``requirements*.txt``, ``pyproject.toml``
- JS/TS: ``package-lock.json`` (v1/v2/v3 + aliases), ``pnpm-lock.yaml``, ``package.json``
- Go: ``go.mod`` (single & block ``require`` + ``replace`` directives)
- Rust: ``Cargo.lock``
- Java: ``pom.xml`` (with ``<properties>${...}</properties>`` interpolation & XXE/DOCTYPE rejection)
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .a2a_guard import A2AFinding, A2ASeverity, _decision_from_findings
from .models import PolicyDecision

try:
    import tomllib as _tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    _tomllib = None  # type: ignore[assignment]


@dataclass(frozen=True)
class A2AAdvisory:
    """Ground-truth OSV-verified security advisory for an A2A SDK package."""

    cve_id: str
    ghsa_id: str
    ecosystem: str  # "pypi" | "npm" | "golang" | "cargo" | "maven"
    packages: tuple[str, ...]
    fixed_version: str  # Exclusive upper bound when inclusive_max is None
    inclusive_max: str | None  # Vulnerable when version <= inclusive_max (or < fixed_version)
    severity: A2ASeverity
    a2abreak_ref: str
    summary: str
    maven_artifacts: tuple[str, ...] = ()  # Empty means all artifacts or non-maven


# 11 live OSV-verified advisories (2025-2026) across Python, JS/TS, Go, Rust, and Java.
A2A_SDK_ADVISORIES: tuple[A2AAdvisory, ...] = (
    A2AAdvisory(
        cve_id="CVE-2026-90790",
        ghsa_id="",
        ecosystem="pypi",
        packages=("a2a-sdk",),
        fixed_version="1.1.4",
        inclusive_max="1.1.3",
        severity="HIGH",
        a2abreak_ref="A2ABreak #7",
        summary=(
            "SSRF via unvalidated Push Notification URL in "
            "base_push_notification_sender.py:_dispatch_notification() allowing HTTP POSTs "
            "to loopback, RFC 1918, and cloud metadata endpoints."
        ),
    ),
    A2AAdvisory(
        cve_id="CVE-2025-6167",
        ghsa_id="GHSA-rp38-pj7h-r8q2",
        ecosystem="pypi",
        packages=("python-a2a",),
        fixed_version="0.5.6",
        inclusive_max=None,
        severity="MEDIUM",
        a2abreak_ref="Impl. Path Traversal",
        summary=(
            "Path traversal via unsanitized workflow identifier in "
            "pythona2a/agent_flow/server/api.py:create_workflow()."
        ),
    ),
    A2AAdvisory(
        cve_id="CVE-2026-118128",
        ghsa_id="",
        ecosystem="npm",
        packages=("@a2a-js/sdk",),
        fixed_version="1.2.0",
        inclusive_max="1.1.0",
        severity="HIGH",
        a2abreak_ref="A2ABreak #6",
        summary=(
            "Remote race condition (TOCTOU) in Task state machine "
            "ResultManager.applyStatusUpdate() allowing concurrent status corruption."
        ),
    ),
    A2AAdvisory(
        cve_id="CVE-2026-116478",
        ghsa_id="",
        ecosystem="golang",
        packages=("github.com/a2aproject/a2a-go", "github.com/a2aproject/a2a-go/v2"),
        fixed_version="2.5.0",
        inclusive_max="2.4.0",
        severity="MEDIUM",
        a2abreak_ref="A2ABreak #7",
        summary=(
            "Internal network and execution error exposure in push notification handler "
            "a2asrv/agentexec.go:CreateExecutor()."
        ),
    ),
    A2AAdvisory(
        cve_id="CVE-2026-113706",
        ghsa_id="",
        ecosystem="cargo",
        packages=("a2a-rs", "a2a-lf", "a2a-server", "a2a-server-lf", "a2a"),
        fixed_version="0.4.4",
        inclusive_max="0.4.3",
        severity="MEDIUM",
        a2abreak_ref="A2ABreak #3",
        summary=(
            "Unauthorized task conversation history disclosure via historyLength parameter "
            "manipulation in a2a-server/src/task_store/inmemory.rs (patched in 68f1b7e7)."
        ),
    ),
    A2AAdvisory(
        cve_id="CVE-2026-90819",
        ghsa_id="",
        ecosystem="maven",
        packages=("io.a2a.sdk",),
        fixed_version="1.3.0",
        inclusive_max=None,
        severity="HIGH",
        a2abreak_ref="A2ABreak #7",
        summary=(
            "HTTP Response Splitting / CRLF injection via unsafe Authorization header "
            "construction in BasePushNotificationSender.dispatchNotification()."
        ),
        maven_artifacts=(
            "a2a-java-sdk-server-common",
            "server-common",
        ),
    ),
    A2AAdvisory(
        cve_id="CVE-2026-111761",
        ghsa_id="GHSA-q78c-5jjq-57g8",
        ecosystem="maven",
        packages=("io.a2a.sdk",),
        fixed_version="1.3.0",
        inclusive_max=None,
        severity="MEDIUM",
        a2abreak_ref="A2ABreak #7",
        summary=(
            "SSRF via Push Notification storing TaskPushNotificationConfig.url without "
            "scheme validation, private-IP blocklist, or redirect cap."
        ),
        maven_artifacts=(
            "a2a-java-sdk-server-common",
            "server-common",
        ),
    ),
    A2AAdvisory(
        cve_id="CVE-2026-111762",
        ghsa_id="GHSA-x32g-jvvm-4725",
        ecosystem="maven",
        packages=("io.a2a.sdk",),
        fixed_version="1.3.0",
        inclusive_max=None,
        severity="MEDIUM",
        a2abreak_ref="A2ABreak #7",
        summary=(
            "Cleartext webhook bearer token logging at SEVERE on "
            "InvalidProtocolBufferException in RestHandler.parseRequestBody()."
        ),
        maven_artifacts=(
            "a2a-java-sdk-transport-rest",
            "transport-rest",
        ),
    ),
    A2AAdvisory(
        cve_id="CVE-2026-111763",
        ghsa_id="GHSA-9rhm-2h4x-jwmx",
        ecosystem="maven",
        packages=("io.a2a.sdk",),
        fixed_version="1.3.0",
        inclusive_max=None,
        severity="HIGH",
        a2abreak_ref="A2ABreak #1, #2",
        summary=(
            "Cross-domain client API key leak on HTTP 30x redirects via attacker-controlled "
            "APIKeySecurityScheme.name() header in AuthInterceptor.intercept()."
        ),
        maven_artifacts=(
            "a2a-java-sdk-parent",
            "a2a-java-sdk-client",
            "a2a-java-sdk-http-client",
            "a2a-java-sdk-http-client-android",
            "client",
            "http-client",
            "http-client-android",
        ),
    ),
    A2AAdvisory(
        cve_id="CVE-2026-111764",
        ghsa_id="GHSA-qw47-mcm5-934w",
        ecosystem="maven",
        packages=("io.a2a.sdk",),
        fixed_version="1.3.0",
        inclusive_max=None,
        severity="HIGH",
        a2abreak_ref="A2ABreak #3",
        summary=(
            "Fail-open default task authorization (IDOR) in InMemoryTaskStore.get() when "
            "authorizationProvider is null, exposing cross-tenant tasks and artifacts."
        ),
        maven_artifacts=(
            "a2a-java-sdk-server-common",
            "server-common",
        ),
    ),
    A2AAdvisory(
        cve_id="CVE-2026-111765",
        ghsa_id="GHSA-4fpj-g9jf-9rgg",
        ecosystem="maven",
        packages=("io.a2a.sdk",),
        fixed_version="1.3.2",
        inclusive_max=None,
        severity="HIGH",
        a2abreak_ref="A2ABreak #1, #2",
        summary=(
            "Cross-authority credential forwarding on synchronous POST redirects in "
            "AndroidA2AHttpClient (incomplete fix for CVE-2026-111763)."
        ),
        maven_artifacts=(
            "a2a-java-sdk-http-client-android",
            "http-client-android",
        ),
    ),
)

_MAVEN_UMBRELLA_ARTIFACTS: frozenset[str] = frozenset(
    {
        "*",
        "a2a-java-sdk",
        "a2a-java-sdk-parent",
        "a2a-java-sdk-bom",
        "a2a-sdk",
    }
)

# Frameworks verified on 2026-12-03 to hard-lock A2A v0.3 (`a2a-sdk < 0.4` / `@a2a-js/sdk ^0.3.x`).
_V03_LOCKED_PYPI_FRAMEWORKS: dict[str, tuple[str, str]] = {
    "crewai": ("1.99.999999", "pins a2a-sdk~=0.3.10 (A2A v0.3 wire protocol)"),
    "strands-agents": (
        "1.99.999999",
        "pins a2a-sdk>=0.3.0,<0.4.0 and imports removed A2AStarletteApplication",
    ),
    "beeai-framework": ("0.99.999999", "pins a2a-sdk>=0.3.9,<0.4.0 (A2A v0.3 wire protocol)"),
}
_V03_LOCKED_NPM_FRAMEWORKS: dict[str, tuple[str, str]] = {
    "@strands-agents/sdk": ("0.99.999999", "pins @a2a-js/sdk ^0.3.10 (A2A v0.3 wire protocol)"),
}
_V10_NATIVE_PYPI_PACKAGES: frozenset[str] = frozenset({"agent-framework-a2a"})

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        "dist",
        "build",
        "target",
    }
)

_MANIFEST_FILENAMES: frozenset[str] = frozenset(
    {
        "uv.lock",
        "poetry.lock",
        "pyproject.toml",
        "package-lock.json",
        "package.json",
        "pnpm-lock.yaml",
        "go.mod",
        "go.sum",
        "Cargo.lock",
        "pom.xml",
    }
)


@dataclass(frozen=True)
class ScannedDependency:
    """Single dependency record extracted from a lockfile or package manifest."""

    ecosystem: str
    name: str
    version_spec: str
    resolved_version: str | None  # Exact version for lockfiles; max-allowed version for ranges
    is_exact_lock: bool
    source_file: str
    line: int = 1
    alias_of: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "ecosystem": self.ecosystem,
            "name": self.name,
            "version_spec": self.version_spec,
            "resolved_version": self.resolved_version,
            "is_exact_lock": self.is_exact_lock,
            "source_file": self.source_file,
            "line": self.line,
        }
        if self.alias_of:
            out["alias_of"] = self.alias_of
        return out


@dataclass(frozen=True)
class A2ASCAReport:
    """Result of scanning manifests/lockfiles for A2A SDK CVEs & split-brain (`A2A-08`)."""

    passed: bool
    decision: PolicyDecision
    scanned_files: tuple[str, ...] = ()
    dependencies: tuple[ScannedDependency, ...] = ()
    findings: tuple[A2AFinding, ...] = ()
    reason: str = ""
    line_map: dict[int, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "decision": self.decision,
            "scanned_files": list(self.scanned_files),
            "dependency_count": len(self.dependencies),
            "dependencies": [d.to_dict() for d in self.dependencies],
            "findings": [f.to_dict() for f in self.findings],
            "reason": self.reason,
        }


# ─── Deterministic SemVer / PEP 440 / Maven Version Comparison ────────────────

_RELEASE_QUALIFIERS: frozenset[str] = frozenset({"final", "release", "ga"})
_PRERELEASE_MARKER_RE = re.compile(
    r"(?:[-.]?(?:alpha|beta|rc|preview|pre|dev|a|b)\d*)", re.IGNORECASE
)


def _parse_version_key(raw_version: str) -> tuple[tuple[int, ...], int, str] | None:
    """Normalize a version string into a comparable ``(nums, is_final, pre_tag)`` key.

    ``is_final == 1`` for normal releases and ``.Final`` / ``.RELEASE`` / ``.GA``;
    ``is_final == 0`` for pre-releases (``alpha``, ``beta``, ``rc``, ``preview``, ``b1``)
    so ``1.3.0-rc1 < 1.3.0 == 1.3.0.Final < 1.3.2.Final``.
    """
    s = raw_version.strip()
    if not s:
        return None
    if s.startswith(("v", "V")) and len(s) > 1 and s[1].isdigit():
        s = s[1:]
    # Strip build metadata (+incompatible, +20261101, etc.)
    s = s.split("+", 1)[0].strip()
    if not s or not s[0].isdigit():
        return None

    parts = re.split(r"[._-]", s)
    nums: list[int] = []
    is_final = 1
    pre_tag = ""

    for idx, token in enumerate(parts):
        if not token:
            continue
        low = token.lower()
        if low in _RELEASE_QUALIFIERS:
            continue
        if token.isdigit():
            nums.append(int(token))
            continue
        m = re.match(r"^(\d+)([a-zA-Z].*)$", token)
        if m:
            nums.append(int(m.group(1)))
            suffix = m.group(2).lower()
            if suffix not in _RELEASE_QUALIFIERS:
                is_final = 0
                pre_tag = ".".join([suffix, *parts[idx + 1 :]]).lower()
            break
        is_final = 0
        pre_tag = ".".join(parts[idx:]).lower()
        break

    if not nums:
        return None
    while len(nums) < 3:
        nums.append(0)
    return (tuple(nums), is_final, pre_tag)


def compare_versions(v_a: str, v_b: str) -> int:
    """Return -1 if ``v_a < v_b``, 0 if equal, +1 if ``v_a > v_b``."""
    ka = _parse_version_key(v_a)
    kb = _parse_version_key(v_b)
    if ka is None or kb is None:
        raise ValueError(f"Unparseable version comparison: {v_a!r} vs {v_b!r}")
    nums_a, fin_a, pre_a = ka
    nums_b, fin_b, pre_b = kb
    max_len = max(len(nums_a), len(nums_b))
    pa = nums_a + (0,) * (max_len - len(nums_a))
    pb = nums_b + (0,) * (max_len - len(nums_b))
    if pa != pb:
        return -1 if pa < pb else 1
    if fin_a != fin_b:
        return -1 if fin_a < fin_b else 1
    if pre_a != pre_b:
        return -1 if pre_a < pre_b else 1
    return 0


def _decrement_floor(nums: tuple[int, ...]) -> str:
    """Construct a synthetic version strictly below ``nums`` for ``< X.Y.Z`` range caps."""
    lst = list(nums)
    for i in range(len(lst) - 1, -1, -1):
        if lst[i] > 0:
            lst[i] -= 1
            for j in range(i + 1, len(lst)):
                lst[j] = 999999
            return ".".join(str(x) for x in lst)
    return "0.0.0-0"


def _upper_bound_from_spec(spec: str, *, ecosystem: str) -> tuple[str | None, bool]:
    """Infer ``(max_satisfiable_version, is_exact)`` from a PEP 440 / npm / Maven specifier.

    Returns ``(None, False)`` for open-ended lower bounds like ``>=1.0.0`` or ``^1.1.0``
    so unlocked manifests never trigger false-positive CVE alerts when fixed versions satisfy
    the constraint.
    """
    raw = spec.strip()
    if not raw or raw == "*":
        return None, False

    # Handle npm alias syntax: npm:@a2a-js/sdk@^0.3.13 or npm:@a2a-js/sdk@1.1.0
    if raw.startswith("npm:") and "@" in raw[4:]:
        raw = raw.rsplit("@", 1)[1].strip()

    # Exact bare version (e.g. "1.1.3", "v2.4.0", "1.3.0.Final")
    if re.match(r"^[vV]?\d+\.\d+(?:[._-][0-9A-Za-z]+)*$", raw):
        return raw.lstrip("vV"), True

    # Exact PEP 440 / npm pin: ==1.1.3, ===1.1.3, =1.1.3
    m_eq = re.match(r"^={1,3}\s*([vV]?\d+(?:\.\d+)*(?:[._-][0-9A-Za-z]+)*)$", raw)
    if m_eq:
        return m_eq.group(1).lstrip("vV"), True

    # Compatible release PEP 440 (~=0.3.10 -> <0.4.0; ~=1.1 -> <2.0) or npm tilde (~1.0.2 -> <1.1.0)
    m_compat = re.match(r"^~=\s*(\d+(?:\.\d+)+)", raw)
    if m_compat:
        segs = [int(x) for x in m_compat.group(1).split(".")]
        if len(segs) >= 2:
            segs[-2] += 1
            segs[-1] = 0
            key = _parse_version_key(".".join(str(x) for x in segs))
            return (_decrement_floor(key[0]) if key else None), False

    if ecosystem == "npm":
        # npm caret: ^0.3.10 -> <0.4.0; ^0.0.5 -> <0.0.6; ^1.1.0 -> <2.0.0
        m_caret = re.match(r"^\^\s*(\d+)\.(\d+)\.(\d+)", raw)
        if m_caret:
            maj, min_, pat = (
                int(m_caret.group(1)),
                int(m_caret.group(2)),
                int(m_caret.group(3)),
            )
            if maj == 0 and min_ == 0:
                return _decrement_floor((0, 0, pat + 1)), False
            if maj == 0:
                return _decrement_floor((0, min_ + 1, 0)), False
            return _decrement_floor((maj + 1, 0, 0)), False

        m_tilde = re.match(r"^~\s*(\d+)\.(\d+)(?:\.(\d+))?", raw)
        if m_tilde:
            maj, min_ = int(m_tilde.group(1)), int(m_tilde.group(2))
            return _decrement_floor((maj, min_ + 1, 0)), False

    # Comma/whitespace-separated clauses (PEP 508 ">=0.3.0,<0.4.0" or npm ">=0.3.0 <0.4.0")
    clauses = [c.strip() for c in re.split(r",|\s+(?=[<>!=~^])", raw) if c.strip()]
    best_upper: str | None = None
    is_exact = False
    for cl in clauses:
        m_exact = re.match(r"^={1,3}\s*([vV]?\d+(?:\.\d+)*(?:[._-][0-9A-Za-z]+)*)$", cl)
        if m_exact and "*" not in cl:
            cand = m_exact.group(1).lstrip("vV")
            return cand, True
        m_wild = re.match(r"^==\s*(\d+)\.(\d+)\.\*$", cl)
        if m_wild:
            cand = _decrement_floor((int(m_wild.group(1)), int(m_wild.group(2)) + 1, 0))
            best_upper = (
                cand
                if best_upper is None or compare_versions(cand, best_upper) < 0
                else best_upper
            )
            continue
        m_le = re.match(r"^<=\s*([vV]?\d+(?:\.\d+)*(?:[._-][0-9A-Za-z]+)*)$", cl)
        if m_le:
            cand = m_le.group(1).lstrip("vV")
            best_upper = (
                cand
                if best_upper is None or compare_versions(cand, best_upper) < 0
                else best_upper
            )
            continue
        m_lt = re.match(r"^<\s*([vV]?\d+(?:\.\d+)*(?:[._-][0-9A-Za-z]+)*)$", cl)
        if m_lt:
            key = _parse_version_key(m_lt.group(1))
            if key is not None:
                cand = _decrement_floor(key[0])
                best_upper = (
                    cand
                    if best_upper is None or compare_versions(cand, best_upper) < 0
                    else best_upper
                )
    return best_upper, is_exact


def _normalize_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _find_line_number(text: str, needle: str, start_line: int = 1) -> int:
    if not needle:
        return start_line
    for idx, line in enumerate(text.splitlines(), start=1):
        if idx >= start_line and needle in line:
            return idx
    return start_line


# ─── Individual Manifest & Lockfile Parsers (Zero External Dependencies) ──────


_PEP508_REQ_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([^;#@]*)"
)


def _parse_pep508_requirement(
    req_str: str,
    *,
    source_file: str,
    line: int,
) -> ScannedDependency | None:
    cleaned = req_str.split("#", 1)[0].split(";", 1)[0].strip()
    if not cleaned or cleaned.startswith(("-", "http://", "https://", "git+")):
        return None
    if " @ " in cleaned:
        pkg_raw = cleaned.split(" @ ", 1)[0].split("[", 1)[0].strip()
        return ScannedDependency(
            ecosystem="pypi",
            name=_normalize_pypi_name(pkg_raw),
            version_spec="@url",
            resolved_version=None,
            is_exact_lock=False,
            source_file=source_file,
            line=line,
        )
    m = _PEP508_REQ_RE.match(cleaned)
    if not m:
        return None
    pkg_name = _normalize_pypi_name(m.group(1))
    spec = m.group(2).strip()
    # Strip --hash=... tails in requirements.txt
    spec = re.split(r"\s+--", spec, maxsplit=1)[0].strip()
    upper, is_exact = _upper_bound_from_spec(spec, ecosystem="pypi")
    return ScannedDependency(
        ecosystem="pypi",
        name=pkg_name,
        version_spec=spec or "*",
        resolved_version=upper,
        is_exact_lock=is_exact,
        source_file=source_file,
        line=line,
    )


def _parse_toml_package_blocks(
    text: str,
    *,
    ecosystem: str,
    source_file: str,
) -> list[ScannedDependency]:
    """Parse ``[[package]]`` sections in ``uv.lock``, ``poetry.lock``, and ``Cargo.lock``.

    Works identically on Python 3.10 (line-state parser) and Python 3.11+ while
    preserving exact 1-based line numbers for SARIF physical locations.
    """
    deps: list[ScannedDependency] = []
    in_pkg = False
    cur_name = ""
    cur_ver = ""
    cur_line = 1

    name_re = re.compile(r'^\s*name\s*=\s*["\']([^"\']+)["\']')
    ver_re = re.compile(r'^\s*version\s*=\s*["\']([^"\']+)["\']')

    def _flush() -> None:
        nonlocal cur_name, cur_ver
        if in_pkg and cur_name and cur_ver:
            norm_name = _normalize_pypi_name(cur_name) if ecosystem == "pypi" else cur_name.strip()
            deps.append(
                ScannedDependency(
                    ecosystem=ecosystem,
                    name=norm_name,
                    version_spec=f"=={cur_ver}",
                    resolved_version=cur_ver.strip(),
                    is_exact_lock=True,
                    source_file=source_file,
                    line=cur_line,
                )
            )
        cur_name = ""
        cur_ver = ""

    for idx, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if stripped.startswith("#") or not stripped:
            continue
        if stripped.startswith("[["):
            _flush()
            in_pkg = stripped == "[[package]]"
            cur_line = idx
            continue
        if stripped.startswith("[") and not stripped.startswith("[["):
            _flush()
            in_pkg = False
            continue
        if in_pkg:
            m_n = name_re.match(raw_line)
            if m_n and not cur_name:
                cur_name = m_n.group(1)
                cur_line = idx
                continue
            m_v = ver_re.match(raw_line)
            if m_v and not cur_ver:
                cur_ver = m_v.group(1)

    _flush()
    return deps


def _parse_requirements_txt(text: str, *, source_file: str) -> list[ScannedDependency]:
    deps: list[ScannedDependency] = []
    continued = ""
    start_line = 1
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        line_no_comment = raw_line.split("#", 1)[0].rstrip()
        if not continued:
            start_line = idx
        if line_no_comment.endswith("\\"):
            continued += line_no_comment[:-1] + " "
            continue
        full_line = (continued + line_no_comment).strip()
        continued = ""
        if not full_line:
            continue
        dep = _parse_pep508_requirement(full_line, source_file=source_file, line=start_line)
        if dep is not None:
            deps.append(dep)
    if continued.strip():
        dep = _parse_pep508_requirement(continued.strip(), source_file=source_file, line=start_line)
        if dep is not None:
            deps.append(dep)
    return deps


def _parse_pyproject_toml_fallback(text: str, *, source_file: str) -> list[ScannedDependency]:
    """Python 3.10 zero-dep fallback parser for PEP 621 & Poetry ``pyproject.toml``."""
    deps: list[ScannedDependency] = []
    section = ""
    in_array = False
    array_buf: list[str] = []

    for idx, raw_line in enumerate(text.splitlines(), start=1):
        clean = raw_line.split("#", 1)[0].strip()
        if not clean:
            continue
        if not in_array and clean.startswith("[") and clean.endswith("]"):
            section = clean[1:-1].strip()
            continue

        if in_array:
            array_buf.append(clean)
            unquoted = re.sub(r'["\'][^"\']*["\']', "", clean)
            if "]" in unquoted:
                in_array = False
                joined = " ".join(array_buf)
                for m_str in re.finditer(r'["\']([^"\']+)["\']', joined):
                    dep = _parse_pep508_requirement(
                        m_str.group(1),
                        source_file=source_file,
                        line=_find_line_number(text, m_str.group(1)),
                    )
                    if dep is not None:
                        deps.append(dep)
                array_buf = []
            continue

        if section in {"project", "project.optional-dependencies", "dependency-groups"} or (
            section.startswith("dependency-groups.")
        ):
            if "=" in clean and "[" in clean.split("=", 1)[1]:
                rhs = clean.split("=", 1)[1].strip()
                rhs_unquoted = re.sub(r'["\'][^"\']*["\']', "", rhs)
                if "]" in rhs_unquoted:
                    for m_str in re.finditer(r'["\']([^"\']+)["\']', rhs):
                        dep = _parse_pep508_requirement(
                            m_str.group(1), source_file=source_file, line=idx
                        )
                        if dep is not None:
                            deps.append(dep)
                else:
                    in_array = True
                    array_buf = [rhs]
        elif section == "tool.poetry.dependencies" or (
            section.startswith("tool.poetry.group.") and section.endswith(".dependencies")
        ):
            m_kv = re.match(r'^([A-Za-z0-9._-]+)\s*=\s*(.+)$', clean)
            if m_kv:
                pkg = _normalize_pypi_name(m_kv.group(1))
                if pkg == "python":
                    continue
                rhs = m_kv.group(2).strip()
                ver_spec = ""
                m_s = re.match(r'^["\']([^"\']+)["\']', rhs)
                if m_s:
                    ver_spec = m_s.group(1)
                else:
                    m_inline = re.search(r'version\s*=\s*["\']([^"\']+)["\']', rhs)
                    if m_inline:
                        ver_spec = m_inline.group(1)
                if ver_spec:
                    upper, is_exact = _upper_bound_from_spec(ver_spec, ecosystem="npm")
                    deps.append(
                        ScannedDependency(
                            ecosystem="pypi",
                            name=pkg,
                            version_spec=ver_spec,
                            resolved_version=upper,
                            is_exact_lock=is_exact,
                            source_file=source_file,
                            line=idx,
                        )
                    )
    return deps


def _parse_pyproject_toml(text: str, *, source_file: str) -> list[ScannedDependency]:
    if _tomllib is None:
        return _parse_pyproject_toml_fallback(text, source_file=source_file)

    data = _tomllib.loads(text)
    deps: list[ScannedDependency] = []

    def _add_pep508_list(items: Any) -> None:
        if not isinstance(items, list):
            return
        for item in items:
            if isinstance(item, str):
                ln = _find_line_number(text, item)
                dep = _parse_pep508_requirement(item, source_file=source_file, line=ln)
                if dep is not None:
                    deps.append(dep)

    project = data.get("project")
    if isinstance(project, Mapping):
        _add_pep508_list(project.get("dependencies"))
        opt = project.get("optional-dependencies")
        if isinstance(opt, Mapping):
            for group_items in opt.values():
                _add_pep508_list(group_items)

    dep_groups = data.get("dependency-groups")
    if isinstance(dep_groups, Mapping):
        for group_items in dep_groups.values():
            _add_pep508_list(group_items)

    poetry = data.get("tool", {}).get("poetry") if isinstance(data.get("tool"), Mapping) else None
    if isinstance(poetry, Mapping):
        poetry_tables: list[Mapping[str, Any]] = []
        if isinstance(poetry.get("dependencies"), Mapping):
            poetry_tables.append(poetry["dependencies"])
        groups = poetry.get("group")
        if isinstance(groups, Mapping):
            for grp in groups.values():
                if isinstance(grp, Mapping) and isinstance(grp.get("dependencies"), Mapping):
                    poetry_tables.append(grp["dependencies"])
        for tbl in poetry_tables:
            for raw_pkg, raw_spec in tbl.items():
                pkg = _normalize_pypi_name(str(raw_pkg))
                if pkg == "python":
                    continue
                ver_spec = ""
                if isinstance(raw_spec, str):
                    ver_spec = raw_spec.strip()
                elif isinstance(raw_spec, Mapping) and isinstance(raw_spec.get("version"), str):
                    ver_spec = raw_spec["version"].strip()
                if ver_spec:
                    # Poetry uses caret/tilde ranges identical to npm semver
                    upper, is_exact = _upper_bound_from_spec(ver_spec, ecosystem="npm")
                    deps.append(
                        ScannedDependency(
                            ecosystem="pypi",
                            name=pkg,
                            version_spec=ver_spec,
                            resolved_version=upper,
                            is_exact_lock=is_exact,
                            source_file=source_file,
                            line=_find_line_number(text, str(raw_pkg)),
                        )
                    )
    return deps


def _normalize_npm_alias(pkg_name: str, ver_spec: str) -> tuple[str, str, str]:
    """Unwrap npm alias specs like ``@a2a-js/sdk-v1: npm:@a2a-js/sdk@1.1.0``."""
    spec = ver_spec.strip()
    if spec.startswith("npm:") and "@" in spec[4:]:
        body = spec[4:]
        real_pkg, real_ver = body.rsplit("@", 1)
        if real_pkg:
            return real_pkg.strip(), real_ver.strip(), pkg_name
    if pkg_name in {"@a2a-js/sdk-v1", "@a2a-js/sdk-v0_3"}:
        return "@a2a-js/sdk", spec, pkg_name
    return pkg_name, spec, ""


def _parse_package_lock_json(text: str, *, source_file: str) -> list[ScannedDependency]:
    raw = json.loads(text)
    if not isinstance(raw, Mapping):
        return []
    deps: list[ScannedDependency] = []
    seen: set[tuple[str, str, str]] = set()

    # npm lockfile v2 / v3: "packages" map
    packages = raw.get("packages")
    if isinstance(packages, Mapping):
        for pkg_path, info in packages.items():
            if not pkg_path or not isinstance(info, Mapping):
                continue
            ver = str(info.get("version", "")).strip()
            if not ver:
                continue
            key_pkg = (
                pkg_path.rsplit("node_modules/", 1)[-1]
                if "node_modules/" in pkg_path
                else str(pkg_path)
            )
            declared_name = str(info.get("name", "")).strip() or key_pkg
            real_name, clean_ver, alias = _normalize_npm_alias(declared_name, ver)
            if not alias and declared_name != key_pkg:
                alias = key_pkg
            dedup_key = (real_name, clean_ver, alias)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            deps.append(
                ScannedDependency(
                    ecosystem="npm",
                    name=real_name,
                    version_spec=f"=={clean_ver}",
                    resolved_version=clean_ver,
                    is_exact_lock=True,
                    source_file=source_file,
                    line=_find_line_number(text, pkg_path),
                    alias_of=alias,
                )
            )

    # npm lockfile v1 fallback: recursive "dependencies" map
    def _walk_v1(dep_map: Mapping[str, Any]) -> None:
        for name_key, info in dep_map.items():
            if not isinstance(info, Mapping):
                continue
            ver_raw = str(info.get("version", "")).strip()
            if ver_raw:
                real_name, clean_ver, alias = _normalize_npm_alias(str(name_key), ver_raw)
                dedup_key = (real_name, clean_ver, alias)
                if dedup_key not in seen:
                    seen.add(dedup_key)
                    deps.append(
                        ScannedDependency(
                            ecosystem="npm",
                            name=real_name,
                            version_spec=f"=={clean_ver}",
                            resolved_version=clean_ver,
                            is_exact_lock=True,
                            source_file=source_file,
                            line=_find_line_number(text, f'"{name_key}"'),
                            alias_of=alias,
                        )
                    )
            nested = info.get("dependencies")
            if isinstance(nested, Mapping):
                _walk_v1(nested)

    if not deps and isinstance(raw.get("dependencies"), Mapping):
        _walk_v1(raw["dependencies"])

    return deps


def _parse_package_json(text: str, *, source_file: str) -> list[ScannedDependency]:
    raw = json.loads(text)
    if not isinstance(raw, Mapping):
        return []
    deps: list[ScannedDependency] = []
    for sec in ("dependencies", "devDependencies", "optionalDependencies"):
        sec_map = raw.get(sec)
        if not isinstance(sec_map, Mapping):
            continue
        for pkg_key, spec_val in sec_map.items():
            if not isinstance(spec_val, str):
                continue
            real_name, clean_spec, alias = _normalize_npm_alias(str(pkg_key), spec_val)
            upper, is_exact = _upper_bound_from_spec(clean_spec, ecosystem="npm")
            deps.append(
                ScannedDependency(
                    ecosystem="npm",
                    name=real_name,
                    version_spec=clean_spec,
                    resolved_version=upper,
                    is_exact_lock=is_exact,
                    source_file=source_file,
                    line=_find_line_number(text, f'"{pkg_key}"'),
                    alias_of=alias,
                )
            )
    return deps


_PNPM_PKG_HEADER_RE = re.compile(
    r"^\s{2,4}['\"]?/?(@?[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?)[@/]([0-9][0-9A-Za-z._+-]*)"
    r"(?:\([^)]*\))?['\"]?:\s*$"
)


def _parse_pnpm_lock_yaml(text: str, *, source_file: str) -> list[ScannedDependency]:
    deps: list[ScannedDependency] = []
    seen: set[tuple[str, str]] = set()
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        m = _PNPM_PKG_HEADER_RE.match(raw_line)
        if not m:
            continue
        pkg_raw, ver_raw = m.group(1), m.group(2)
        real_name, clean_ver, alias = _normalize_npm_alias(pkg_raw, ver_raw)
        if (real_name, clean_ver) in seen:
            continue
        seen.add((real_name, clean_ver))
        deps.append(
            ScannedDependency(
                ecosystem="npm",
                name=real_name,
                version_spec=f"=={clean_ver}",
                resolved_version=clean_ver,
                is_exact_lock=True,
                source_file=source_file,
                line=idx,
                alias_of=alias,
            )
        )
    return deps


def _parse_go_mod(text: str, *, source_file: str) -> list[ScannedDependency]:
    requires: list[tuple[str, str, int]] = []
    replaces: dict[str, tuple[str, int]] = {}
    mode = ""

    for idx, raw_line in enumerate(text.splitlines(), start=1):
        clean = raw_line.split("//", 1)[0].strip()
        if not clean:
            continue
        if clean == ")":
            mode = ""
            continue
        if clean.startswith("require (") or clean == "require(":
            mode = "require"
            continue
        if clean.startswith("replace (") or clean == "replace(":
            mode = "replace"
            continue

        if clean.startswith("require "):
            parts = clean[len("require ") :].strip().split()
            if len(parts) >= 2:
                requires.append((parts[0], parts[1], idx))
            continue
        if clean.startswith("replace ") and "=>" in clean:
            lhs, rhs = clean[len("replace ") :].split("=>", 1)
            lhs_parts = lhs.strip().split()
            rhs_parts = rhs.strip().split()
            if lhs_parts and len(rhs_parts) >= 2 and rhs_parts[1].startswith("v"):
                replaces[lhs_parts[0]] = (rhs_parts[1], idx)
            continue

        if mode == "require":
            parts = clean.split()
            if len(parts) >= 2:
                requires.append((parts[0], parts[1], idx))
        elif mode == "replace" and "=>" in clean:
            lhs, rhs = clean.split("=>", 1)
            lhs_parts = lhs.strip().split()
            rhs_parts = rhs.strip().split()
            if lhs_parts and len(rhs_parts) >= 2 and rhs_parts[1].startswith("v"):
                replaces[lhs_parts[0]] = (rhs_parts[1], idx)

    deps: list[ScannedDependency] = []
    for mod_path, ver_raw, ln in requires:
        eff_ver, eff_line = replaces.get(mod_path, (ver_raw, ln))
        clean_ver = eff_ver.lstrip("vV").split("+incompatible", 1)[0]
        deps.append(
            ScannedDependency(
                ecosystem="golang",
                name=mod_path,
                version_spec=eff_ver,
                resolved_version=clean_ver,
                is_exact_lock=True,
                source_file=source_file,
                line=eff_line,
            )
        )
    return deps


def _strip_xml_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _interpolate_maven_props(val: str, props: Mapping[str, str]) -> str:
    out = val.strip()
    for _ in range(5):
        m = re.search(r"\$\{([^}]+)\}", out)
        if not m:
            break
        key = m.group(1).strip()
        if key not in props:
            break
        out = out[: m.start()] + props[key] + out[m.end() :]
    return out


def _parse_pom_xml(text: str, *, source_file: str) -> list[ScannedDependency]:
    # Guard against XML entity expansion / DOCTYPE bombs before invoking ElementTree.
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", text, re.IGNORECASE):
        raise ValueError(f"Refusing DTD/ENTITY declaration in Maven POM: {source_file}")

    root = ET.fromstring(text)
    props: dict[str, str] = {}

    # Collect project.version / parent.version & <properties>
    for child in root:
        cname = _strip_xml_ns(child.tag)
        if cname == "version" and child.text:
            props["project.version"] = child.text.strip()
        elif cname == "parent":
            for pchild in child:
                if _strip_xml_ns(pchild.tag) == "version" and pchild.text:
                    props.setdefault("project.parent.version", pchild.text.strip())
                    props.setdefault("project.version", pchild.text.strip())
        elif cname == "properties":
            for prop in child:
                pname = _strip_xml_ns(prop.tag)
                if prop.text is not None:
                    props[pname] = prop.text.strip()

    deps: list[ScannedDependency] = []
    # Also inspect <parent> itself if groupId is io.a2a.sdk
    for elem in root.iter():
        ename = _strip_xml_ns(elem.tag)
        if ename not in {"dependency", "parent"}:
            continue
        group_id = ""
        artifact_id = ""
        version_raw = ""
        for sub in elem:
            sname = _strip_xml_ns(sub.tag)
            if sname == "groupId" and sub.text:
                group_id = _interpolate_maven_props(sub.text, props)
            elif sname == "artifactId" and sub.text:
                artifact_id = _interpolate_maven_props(sub.text, props)
            elif sname == "version" and sub.text:
                version_raw = _interpolate_maven_props(sub.text, props)
        if not group_id or not artifact_id or not version_raw or "${" in version_raw:
            continue
        coord = f"{group_id}:{artifact_id}"
        # Handle Maven bracket ranges like [1.0.0,1.2.0] or exact "1.2.0"
        clean_spec = version_raw.strip()
        resolved: str | None = None
        is_exact = False
        if clean_spec.startswith(("[", "(")) and "," in clean_spec:
            upper_part = clean_spec.split(",", 1)[1].strip()
            inclusive = upper_part.endswith("]")
            u_ver = upper_part.rstrip("])").strip()
            if u_ver:
                if inclusive:
                    resolved = u_ver
                else:
                    k = _parse_version_key(u_ver)
                    resolved = _decrement_floor(k[0]) if k else None
        else:
            resolved, is_exact = _upper_bound_from_spec(clean_spec, ecosystem="maven")

        deps.append(
            ScannedDependency(
                ecosystem="maven",
                name=coord,
                version_spec=clean_spec,
                resolved_version=resolved,
                is_exact_lock=is_exact,
                source_file=source_file,
                line=_find_line_number(text, artifact_id),
            )
        )
    return deps


def _parse_go_sum(text: str, *, source_file: str) -> list[ScannedDependency]:
    deps: list[ScannedDependency] = []
    seen: set[tuple[str, str]] = set()
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        clean = raw_line.strip()
        if not clean or clean.startswith("#"):
            continue
        parts = clean.split()
        if len(parts) < 3:
            continue
        mod_path = parts[0].strip()
        ver_token = parts[1].strip()
        if ver_token.endswith("/go.mod"):
            ver_token = ver_token[: -len("/go.mod")]
        clean_ver = ver_token.lstrip("vV").split("+incompatible", 1)[0]
        if not mod_path or not clean_ver or (mod_path, clean_ver) in seen:
            continue
        seen.add((mod_path, clean_ver))
        deps.append(
            ScannedDependency(
                ecosystem="golang",
                name=mod_path,
                version_spec=ver_token,
                resolved_version=clean_ver,
                is_exact_lock=True,
                source_file=source_file,
                line=idx,
            )
        )
    return deps


def parse_manifest_text(
    text: str,
    *,
    filename: str,
    display_path: str | None = None,
) -> list[ScannedDependency]:
    """Parse inline manifest/lockfile text into normalized dependency records."""
    p = Path(filename)
    name = p.name
    label = display_path or filename.replace("\\", "/")

    if name in {"uv.lock", "poetry.lock"}:
        return _parse_toml_package_blocks(text, ecosystem="pypi", source_file=label)
    if name == "Cargo.lock":
        return _parse_toml_package_blocks(text, ecosystem="cargo", source_file=label)
    if name == "pyproject.toml":
        return _parse_pyproject_toml(text, source_file=label)
    if name.startswith("requirements") and name.endswith(".txt"):
        return _parse_requirements_txt(text, source_file=label)
    if name == "package-lock.json":
        return _parse_package_lock_json(text, source_file=label)
    if name == "package.json":
        return _parse_package_json(text, source_file=label)
    if name == "pnpm-lock.yaml":
        return _parse_pnpm_lock_yaml(text, source_file=label)
    if name == "go.mod":
        return _parse_go_mod(text, source_file=label)
    if name == "go.sum":
        return _parse_go_sum(text, source_file=label)
    if name == "pom.xml":
        return _parse_pom_xml(text, source_file=label)
    if p.parent.name == "requirements" and name.endswith(".txt"):
        return _parse_requirements_txt(text, source_file=label)
    raise ValueError(f"Unsupported manifest/lockfile format: {name}")


def parse_manifest_file(
    path: str | Path, *, display_path: str | None = None
) -> list[ScannedDependency]:
    """Parse a supported lockfile or package manifest into normalized dependency records."""
    p = Path(path)
    label = display_path or str(p).replace("\\", "/")
    text = p.read_text(encoding="utf-8")
    return parse_manifest_text(text, filename=str(p), display_path=label)


# ─── Advisory Matching & Framework Split-Brain Evaluation ─────────────────────


def _is_version_vulnerable(version: str, advisory: A2AAdvisory) -> bool:
    if advisory.inclusive_max is not None:
        return compare_versions(version, advisory.inclusive_max) <= 0
    return compare_versions(version, advisory.fixed_version) < 0


def _matches_advisory_package(dep: ScannedDependency, advisory: A2AAdvisory) -> bool:
    if dep.ecosystem != advisory.ecosystem:
        return False
    if dep.ecosystem == "maven":
        if ":" not in dep.name:
            return False
        group_id, artifact_id = dep.name.split(":", 1)
        if group_id not in advisory.packages:
            return False
        if not advisory.maven_artifacts or artifact_id in _MAVEN_UMBRELLA_ARTIFACTS:
            return True
        if artifact_id in advisory.maven_artifacts:
            return True
        # Ensure unknown io.a2a.sdk sub-artifacts < 1.3.0 still match the parent SDK CVE-2026-111763
        if advisory.cve_id == "CVE-2026-111763" and artifact_id not in {
            "a2a-java-sdk-server-common",
            "server-common",
            "a2a-java-sdk-transport-rest",
            "transport-rest",
        }:
            return True
        return False
    return dep.name in advisory.packages


def _is_v1_agent_card(card: Mapping[str, Any]) -> bool:
    ifaces = card.get("supportedInterfaces")
    if isinstance(ifaces, list) and len(ifaces) > 0:
        for item in ifaces:
            if isinstance(item, Mapping):
                pver = str(item.get("protocolVersion", "")).strip()
                if not pver or pver.startswith("1."):
                    return True
        return True
    caps = card.get("capabilities")
    if isinstance(caps, Mapping) and "extendedAgentCard" in caps:
        return True
    if "securityRequirements" in card:
        return True
    return False


def _discover_manifests(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    found: list[Path] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if any(part in _SKIP_DIRS for part in p.parts):
            continue
        fname = p.name
        if (
            fname in _MANIFEST_FILENAMES
            or (fname.startswith("requirements") and fname.endswith(".txt"))
            or (p.parent.name == "requirements" and fname.endswith(".txt"))
        ):
            # If package-lock.json or pnpm-lock.yaml exists in the same directory, still parse
            # package.json only if no JS lockfile is present in that directory to avoid duplicates.
            if fname == "package.json" and (
                (p.parent / "package-lock.json").exists()
                or (p.parent / "pnpm-lock.yaml").exists()
            ):
                continue
            found.append(p)
    return found


def _discover_default_agent_card(root: Path) -> Path | None:
    if root.is_file():
        return None
    for rel in (
        ".well-known/agent-card.json",
        "agent-card.json",
        "public/.well-known/agent-card.json",
        "static/.well-known/agent-card.json",
    ):
        cand = root / rel
        if cand.is_file():
            return cand
    return None


def scan_a2a_lockfiles(
    target: str | Path | Sequence[str | Path],
    *,
    agent_card: Mapping[str, Any] | None = None,
    agent_card_path: str | Path | None = None,
    base_dir: str | Path | None = None,
) -> A2ASCAReport:
    """Scan lockfiles/manifests for vulnerable A2A SDKs & `v0.3`/`v1.0` split-brain (`A2A-08`)."""
    base = Path(base_dir).resolve() if base_dir is not None else None
    manifest_paths: list[Path] = []

    if isinstance(target, (str, Path)):
        t_path = Path(target)
        if not t_path.exists():
            raise FileNotFoundError(f"SCA target path does not exist: {target}")
        if base is None:
            base = (t_path if t_path.is_dir() else t_path.parent).resolve()
        manifest_paths.extend(_discover_manifests(t_path))
        if agent_card is None and agent_card_path is None:
            agent_card_path = _discover_default_agent_card(t_path)
    else:
        for item in target:
            ip = Path(item)
            if not ip.exists():
                raise FileNotFoundError(f"SCA target path does not exist: {item}")
            manifest_paths.extend(_discover_manifests(ip))

    def _rel_label(p: Path) -> str:
        resolved = p.resolve()
        if base is not None:
            try:
                return resolved.relative_to(base).as_posix()
            except ValueError:
                pass
        return str(p).replace("\\", "/")

    card_obj: Mapping[str, Any] | None = agent_card
    card_label = "agent-card.json"
    if card_obj is None and agent_card_path is not None:
        cp = Path(agent_card_path)
        card_label = _rel_label(cp)
        parsed = json.loads(cp.read_text(encoding="utf-8"))
        if isinstance(parsed, Mapping):
            card_obj = parsed

    all_deps: list[ScannedDependency] = []
    scanned_labels: list[str] = []
    for mp in manifest_paths:
        lbl = _rel_label(mp)
        scanned_labels.append(lbl)
        all_deps.extend(parse_manifest_file(mp, display_path=lbl))

    return _evaluate_scanned_dependencies(
        all_deps,
        scanned_labels=scanned_labels,
        card_obj=card_obj,
        card_label=card_label,
    )


def scan_a2a_lockfile_text(
    text: str,
    *,
    filename: str,
    agent_card: Mapping[str, Any] | None = None,
    card_label: str = "agent-card.json",
) -> A2ASCAReport:
    """Scan an inline lockfile/manifest string for all 11 A2A SDK CVEs & split-brain."""
    label = filename.replace("\\", "/")
    deps = parse_manifest_text(text, filename=filename, display_path=label)
    return _evaluate_scanned_dependencies(
        deps,
        scanned_labels=[label],
        card_obj=agent_card,
        card_label=card_label,
    )


def _evaluate_scanned_dependencies(
    all_deps: Sequence[ScannedDependency],
    *,
    scanned_labels: Sequence[str],
    card_obj: Mapping[str, Any] | None,
    card_label: str,
) -> A2ASCAReport:

    findings: list[A2AFinding] = []
    line_map: dict[int, int] = {}
    seen_cve_keys: set[tuple[str, str, str]] = set()

    # 1. Check all 11 ground-truth A2A SDK advisories
    for dep in all_deps:
        if dep.resolved_version is None:
            continue
        for adv in A2A_SDK_ADVISORIES:
            if not _matches_advisory_package(dep, adv):
                continue
            try:
                is_vuln = _is_version_vulnerable(dep.resolved_version, adv)
            except ValueError:
                continue
            if not is_vuln:
                continue
            dedup = (dep.source_file, dep.name, adv.cve_id)
            if dedup in seen_cve_keys:
                continue
            seen_cve_keys.add(dedup)
            ghsa_note = f" / {adv.ghsa_id}" if adv.ghsa_id else ""
            alias_note = f" (via alias {dep.alias_of!r})" if dep.alias_of else ""
            idx = len(findings)
            line_map[idx] = dep.line
            findings.append(
                A2AFinding(
                    vector="A2A-08",
                    code=adv.cve_id,
                    severity=adv.severity,
                    field=f"{dep.source_file}:{dep.name}",
                    detail=(
                        f"{adv.cve_id}{ghsa_note} ({adv.a2abreak_ref}): {dep.ecosystem} package "
                        f"{dep.name!r}{alias_note} ({dep.version_spec}) is vulnerable "
                        f"(upgrade to >= {adv.fixed_version}). {adv.summary}"
                    ),
                )
            )

    # 2. Check A2A v0.3 <-> v1.0 framework split-brain (`A2A_V03_V10_FRAMEWORK_SPLIT_BRAIN`)
    has_v1_card = card_obj is not None and _is_v1_agent_card(card_obj)
    has_v1_sdk_or_pkg = False
    for dep in all_deps:
        if dep.ecosystem == "pypi" and dep.name in _V10_NATIVE_PYPI_PACKAGES:
            has_v1_sdk_or_pkg = True
        elif dep.ecosystem == "pypi" and dep.name == "a2a-sdk":
            if dep.resolved_version is not None:
                try:
                    if compare_versions(dep.resolved_version, "1.0.0") >= 0:
                        has_v1_sdk_or_pkg = True
                except ValueError:
                    pass
            elif ">=1." in dep.version_spec.replace(" ", "") or "^1." in dep.version_spec:
                has_v1_sdk_or_pkg = True
        elif dep.ecosystem == "npm" and dep.name == "@a2a-js/sdk":
            if dep.resolved_version is not None:
                try:
                    if compare_versions(dep.resolved_version, "1.0.0") >= 0:
                        has_v1_sdk_or_pkg = True
                except ValueError:
                    pass
            elif ">=1." in dep.version_spec.replace(" ", "") or "^1." in dep.version_spec:
                has_v1_sdk_or_pkg = True

    v03_culprits: list[tuple[ScannedDependency, str]] = []
    for dep in all_deps:
        if dep.ecosystem == "pypi" and dep.name == "a2a-sdk" and dep.resolved_version is not None:
            try:
                if compare_versions(dep.resolved_version, "0.4.0") < 0:
                    v03_culprits.append(
                        (dep, f"locks a2a-sdk ({dep.version_spec}) to legacy A2A v0.3 (< 0.4.0)")
                    )
            except ValueError:
                pass
        elif (
            dep.ecosystem == "npm"
            and dep.name == "@a2a-js/sdk"
            and dep.resolved_version is not None
        ):
            try:
                if compare_versions(dep.resolved_version, "0.4.0") < 0:
                    v03_culprits.append(
                        (
                            dep,
                            f"locks @a2a-js/sdk ({dep.version_spec}) to legacy A2A v0.3 (< 0.4.0)",
                        )
                    )
            except ValueError:
                pass
        elif dep.ecosystem == "pypi" and dep.name in _V03_LOCKED_PYPI_FRAMEWORKS:
            max_v03_ver, reason_txt = _V03_LOCKED_PYPI_FRAMEWORKS[dep.name]
            is_locked_v03 = True
            if dep.resolved_version is not None:
                try:
                    is_locked_v03 = compare_versions(dep.resolved_version, max_v03_ver) <= 0
                except ValueError:
                    is_locked_v03 = True
            if is_locked_v03:
                v03_culprits.append((dep, reason_txt))
        elif dep.ecosystem == "npm" and dep.name in _V03_LOCKED_NPM_FRAMEWORKS:
            max_v03_ver, reason_txt = _V03_LOCKED_NPM_FRAMEWORKS[dep.name]
            is_locked_v03 = True
            if dep.resolved_version is not None:
                try:
                    is_locked_v03 = compare_versions(dep.resolved_version, max_v03_ver) <= 0
                except ValueError:
                    is_locked_v03 = True
            if is_locked_v03:
                v03_culprits.append((dep, reason_txt))

    if v03_culprits and (has_v1_card or has_v1_sdk_or_pkg):
        seen_sb: set[tuple[str, str]] = set()
        peer_desc = (
            f"A2A v1.0 AgentCard ({card_label})"
            if has_v1_card
            else "A2A v1.0 SDK/framework dependency"
        )
        for dep, why in v03_culprits:
            if (dep.source_file, dep.name) in seen_sb:
                continue
            seen_sb.add((dep.source_file, dep.name))
            idx = len(findings)
            line_map[idx] = dep.line
            findings.append(
                A2AFinding(
                    vector="A2A-08",
                    code="A2A_V03_V10_FRAMEWORK_SPLIT_BRAIN",
                    severity="HIGH",
                    field=f"{dep.source_file}:{dep.name}",
                    detail=(
                        f"A2A v0.3 <-> v1.0 protocol split-brain: {dep.name!r} "
                        f"({dep.version_spec} in {dep.source_file}) {why} alongside {peer_desc}; "
                        "JSON-RPC PascalCase methods (SendMessage), Proto3 SecurityScheme oneofs, "
                        "and unified Part payloads will break at runtime without a v0.3<->v1.0 "
                        "compatibility shim."
                    ),
                )
            )

    decision = _decision_from_findings(findings)
    passed = len(findings) == 0
    if passed:
        reason = (
            f"A2A SCA scan passed across {len(scanned_labels)} manifest(s) "
            f"({len(all_deps)} dependency entries, 0 vulnerable SDKs or split-brain issues)"
        )
    else:
        codes = sorted({f.code for f in findings})
        reason = (
            f"A2A SCA scan flagged {len(findings)} finding(s) across "
            f"{len(scanned_labels)} manifest(s): {', '.join(codes)}"
        )

    return A2ASCAReport(
        passed=passed,
        decision=decision,
        scanned_files=tuple(scanned_labels),
        dependencies=tuple(all_deps),
        findings=tuple(findings),
        reason=reason,
        line_map=line_map,
    )
