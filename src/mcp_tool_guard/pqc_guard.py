"""NIST FIPS 205 (SLH-DSA-SHA2-128f) & Post-Quantum Readiness Guardrails for MCP & A2A v1.0.1.

100% pure Python 3.10+ standard-library implementation (`dependencies = []`) providing:

1. **Bit-Exact NIST FIPS 205 `SLH-DSA-SHA2-128f` (Stateless Hash-Based Digital Signatures)**:
   - Exact FIPS 205 Table 2 Category-1 fast parameter set:
     `n=16, h=66, d=22, h'=3, a=6, k=33, lg_w=4 (w=16, len=35), m=34`,
     compressed 22-byte SHA-2 address `ADRS^c` (FIPS 205 §11.2), SHA-256/HMAC-SHA-256/MGF1
     tweakable hash instantiation (FIPS 205 §11.2.1), and pure SLH-DSA domain separation
     `0x00 || toByte(len(ctx), 1) || ctx || M` (FIPS 205 Algorithms 21, 22, 24).
   - Verified bit-exact against official NIST ACVP `SLH-DSA-keyGen-FIPS205`,
     `SLH-DSA-sigGen-FIPS205`, and `SLH-DSA-sigVer-FIPS205` test vectors (interoperable with
     OpenSSL 3.5+ and `liboqs`).
2. **A2A v1.0.1 RFC 8785 JCS & RFC 7515 / RFC 9864 (`AKP`) Dual-Hybrid JWS Signing**:
   - `sign_agent_card_slh_dsa`, `verify_agent_card_slh_dsa`, and `build_slh_dsa_public_jwk`
     enabling Dual Hybrid `[EdDSA, SLH-DSA-SHA2-128f]` `AgentCard` attestation.
3. **Gidney-2025, NIST CNSA 2.0 & EU NIS2 Post-Quantum Readiness Auditor (`audit_pqc_readiness`)**:
   - Grounded in peer-reviewed quantum resource estimates:
     * Craig Gidney (`arXiv:2505.15917`, 2025): `RSA-2048` (`RS256`/`PS256`) factored by
       `< 1,000,000` noisy physical qubits (~5 days via Magic State Cultivation + Yoked Surface
       Codes) -> `QUANTUM_VULNERABLE` (`HIGH`).
     * Roetteler et al. + cultivation scaling: standalone `Ed25519` (`EdDSA`), `P-256` (`ES256`),
       and `secp256k1` (`ES256K`) -> `QUANTUM_VULNERABLE_CLASSICAL_ONLY` (`MEDIUM`) unless paired
       with a verified NIST PQC signature in `signatures[]`.
     * Grover's algorithm (`O(2^(n/2))`): `AES-128` / `SHA-1` -> `DEGRADED`; `AES-256-GCM` /
       `SHA-256` / `SHA-384` / `SHA-512` -> `QUANTUM_SAFE_SYMMETRIC` (`>= 128-bit` PQ security).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, NamedTuple

from .a2a_guard import (
    A2AFinding,
    _b64url_decode,
    _b64url_encode,
    _decision_from_findings,
    _parse_jws_entry,
    _select_jwk_by_kid,
    _verify_asymmetric_optional,
    canonical_agent_card_payload,
    compute_agent_card_digest,
    derive_well_known_jwks_url,
    fetch_ssrf_safe_https_text,
    jcs_canonicalize_bytes,
    normalize_well_known_agent_card_url,
    parse_strict_agent_card_json,
)
from .models import PolicyDecision

# ─── NIST FIPS 205 Table 2 Constants (`SLH-DSA-SHA2-128f`) ────────────────────

SLH_DSA_SHA2_128F_ALG = "SLH-DSA-SHA2-128f"
SLH_DSA_SHA2_128F_N = 16
SLH_DSA_SHA2_128F_H = 66
SLH_DSA_SHA2_128F_D = 22
SLH_DSA_SHA2_128F_HP = 3
SLH_DSA_SHA2_128F_A = 6
SLH_DSA_SHA2_128F_K = 33
SLH_DSA_SHA2_128F_LG_W = 4
SLH_DSA_SHA2_128F_W = 16
SLH_DSA_SHA2_128F_LEN1 = 32
SLH_DSA_SHA2_128F_LEN2 = 3
SLH_DSA_SHA2_128F_WOTS_LEN = 35
SLH_DSA_SHA2_128F_M = 34

SLH_DSA_SHA2_128F_PK_BYTES = 32
SLH_DSA_SHA2_128F_SK_BYTES = 64
SLH_DSA_SHA2_128F_SIG_BYTES = 17088

_FORS_SIG_BYTES = SLH_DSA_SHA2_128F_K * (1 + SLH_DSA_SHA2_128F_A) * SLH_DSA_SHA2_128F_N  # 3696
_WOTS_SIG_BYTES = SLH_DSA_SHA2_128F_WOTS_LEN * SLH_DSA_SHA2_128F_N  # 560
_XMSS_SIG_BYTES = (SLH_DSA_SHA2_128F_WOTS_LEN + SLH_DSA_SHA2_128F_HP) * SLH_DSA_SHA2_128F_N  # 608

# Precomputed big-endian u32 byte constants for zero-overhead hot loops (max FORS index = 2111).
_U32_TABLE: tuple[bytes, ...] = tuple(i.to_bytes(4, "big") for i in range(2112))
_J0_15: tuple[bytes, ...] = _U32_TABLE[:15]
_I0_35: tuple[bytes, ...] = _U32_TABLE[:35]
_ZERO4 = b"\x00\x00\x00\x00"
_ZERO8 = b"\x00" * 8
_PAD48 = b"\x00" * 48

# Bounded deterministic cache for top-layer (layer=21, tree=0) WOTS+ leaf public keys.
_TOP_LAYER_LEAVES_CACHE: dict[bytes, tuple[bytes, ...]] = {}
_MAX_TOP_LAYER_CACHE = 32

PQCPosture = Literal[
    "QUANTUM_SAFE_HYBRID",
    "QUANTUM_SAFE_PURE_PQC",
    "QUANTUM_SAFE_SYMMETRIC",
    "QUANTUM_VULNERABLE_CLASSICAL_ONLY",
    "QUANTUM_VULNERABLE",
    "DEGRADED",
    "UNSIGNED",
    "VERIFICATION_FAILED",
]

# Classification catalogs grounded in Gidney (2025), Roetteler et al., Grover, and NIST FIPS 204/205
_RSA_SHOR_ALGS: frozenset[str] = frozenset(
    {
        "RS256",
        "RS384",
        "RS512",
        "PS256",
        "PS384",
        "PS512",
        "RSA",
        "RSA-1024",
        "RSA-2048",
        "RSA-3072",
        "RSA-4096",
        "RSAES-OAEP",
        "RSASSA-PSS",
    }
)

_CLASSICAL_ECC_ALGS: frozenset[str] = frozenset(
    {
        "EDDSA",
        "ED25519",
        "ED448",
        "ES256",
        "ES384",
        "ES512",
        "ES256K",
        "ECDSA",
        "P-256",
        "P-384",
        "P-521",
        "SECP256K1",
        "X25519",
        "ECDH-ES",
    }
)

_NIST_PQC_SIG_ALGS: frozenset[str] = frozenset(
    {
        "SLH-DSA-SHA2-128F",
        "SLH-DSA-SHA2-128S",
        "SLH-DSA-SHA2-192F",
        "SLH-DSA-SHA2-192S",
        "SLH-DSA-SHA2-256F",
        "SLH-DSA-SHA2-256S",
        "SLH-DSA-SHAKE-128F",
        "SLH-DSA-SHAKE-128S",
        "SLH-DSA-SHAKE-192F",
        "SLH-DSA-SHAKE-192S",
        "SLH-DSA-SHAKE-256F",
        "SLH-DSA-SHAKE-256S",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
    }
)

_GROVER_DEGRADED_HIGH: frozenset[str] = frozenset(
    {"SHA-1", "SHA1", "HS1", "MD5", "3DES", "DES", "RC4"}
)
_GROVER_DEGRADED_MEDIUM: frozenset[str] = frozenset(
    {"AES-128", "AES-128-GCM", "AES-128-CBC", "AES-128-CTR", "A128GCM", "A128CBC-HS256"}
)
_QUANTUM_SAFE_SYMMETRIC_ALGS: frozenset[str] = frozenset(
    {
        "AES-256",
        "AES-256-GCM",
        "AES-256-CBC",
        "A256GCM",
        "CHACHA20-POLY1305",
        "SHA-256",
        "SHA256",
        "SHA-384",
        "SHA384",
        "SHA-512",
        "SHA512",
        "SHA3-256",
        "SHA3-384",
        "SHA3-512",
        "SHAKE-128",
        "SHAKE-256",
        "SHAKE128",
        "SHAKE256",
        "HS256",
        "HS384",
        "HS512",
        "HMAC-SHA256",
        "HMAC-SHA384",
        "HMAC-SHA512",
    }
)


# ─── Data Models ──────────────────────────────────────────────────────────────


class SLHDSAKeyPair(NamedTuple):
    """NIST FIPS 205 `SLH-DSA-SHA2-128f` keypair (`(public_key, secret_key)` = `(32B, 64B)`)."""

    public_key: bytes
    secret_key: bytes

    @property
    def pk(self) -> bytes:
        return self.public_key

    @property
    def sk(self) -> bytes:
        return self.secret_key


@dataclass(frozen=True)
class SLHDSACardVerifyResult:
    """Result of verifying `SLH-DSA-SHA2-128f` JWS signature(s) on an A2A v1.0.1 AgentCard."""

    verified: bool
    passed: bool
    algorithm: str
    key_id: str
    status: str
    canonical_digest: str
    findings: tuple[A2AFinding, ...] = ()
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "passed": self.passed,
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "status": self.status,
            "canonical_digest": self.canonical_digest,
            "findings": [f.to_dict() for f in self.findings],
            "reason": self.reason,
        }


@dataclass(frozen=True)
class PQCAlgorithmAssessment:
    """Quantum Cryptanalysis & NIST CNSA 2.0 / EU NIS2 assessment for a single primitive."""

    surface: str
    algorithm: str
    classification: str
    cryptographically_verified: bool
    verification_status: str
    quantum_attack_model: str
    reference: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "surface": self.surface,
            "algorithm": self.algorithm,
            "classification": self.classification,
            "cryptographically_verified": self.cryptographically_verified,
            "verification_status": self.verification_status,
            "quantum_attack_model": self.quantum_attack_model,
            "reference": self.reference,
        }


@dataclass(frozen=True)
class PQCReadinessReport:
    """Post-Quantum Cryptography readiness report for an A2A AgentCard, JWKS, or cipher suite."""

    passed: bool
    decision: PolicyDecision
    pqc_posture: PQCPosture
    nis2_cnsa2_ready: bool
    compliance_badge: str
    target_kind: str
    canonical_digest: str
    algorithm_assessments: tuple[PQCAlgorithmAssessment, ...] = ()
    findings: tuple[A2AFinding, ...] = ()
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "decision": self.decision,
            "pqc_posture": self.pqc_posture,
            "nis2_cnsa2_ready": self.nis2_cnsa2_ready,
            "compliance_badge": self.compliance_badge,
            "target_kind": self.target_kind,
            "canonical_digest": self.canonical_digest,
            "algorithm_assessments": [a.to_dict() for a in self.algorithm_assessments],
            "findings": [f.to_dict() for f in self.findings],
            "reason": self.reason,
        }


# ─── 1. Bit-Exact NIST FIPS 205 `SLH-DSA-SHA2-128f` Primitives ────────────────


def compress_adrs_sha2(adrs32: bytes | bytearray | memoryview) -> bytes:
    """Compress a 32-byte FIPS 205 `ADRS` to 22-byte `ADRS^c` per FIPS 205 §11.2.

    `ADRS^c = ADRS[3] || ADRS[8..15] || ADRS[19] || ADRS[20..31]` (22 bytes).
    """
    raw = bytes(adrs32)
    if len(raw) != 32:
        raise ValueError(f"FIPS 205 ADRS must be 32 bytes, got {len(raw)}")
    return raw[3:4] + raw[8:16] + raw[19:20] + raw[20:32]


def _mgf1_sha256_34(seed64: bytes) -> bytes:
    """Compute 34-byte `MGF1-SHA-256(seed64, 34)` for `H_msg` (`m = 34` in `SLH-DSA-SHA2-128f`)."""
    base = hashlib.sha256(seed64)
    h0 = base.copy()
    h0.update(_ZERO4)
    h1 = base.copy()
    h1.update(_U32_TABLE[1])
    return h0.digest() + h1.digest()[:2]


def _h_msg_sha2_128f(r: bytes, pk_seed: bytes, pk_root: bytes, m_prime: bytes) -> bytes:
    """FIPS 205 §11.2.1 `H_msg(R, PK.seed, PK.root, M')` -> 34 bytes."""
    inner = hashlib.sha256(r + pk_seed + pk_root + m_prime).digest()
    return _mgf1_sha256_34(r + pk_seed + inner)


def _prf_msg_sha2_128f(sk_prf: bytes, opt_rand: bytes, m_prime: bytes) -> bytes:
    """FIPS 205 §11.2.1 `PRF_msg(SK.prf, opt_rand, M') = Trunc_16(HMAC-SHA-256(...))`."""
    return hmac.new(sk_prf, opt_rand + m_prime, hashlib.sha256).digest()[:16]


def _wots_base_2b_and_csum(msg16: bytes) -> list[int]:
    """FIPS 205 Algorithm 7 base-16 decomposition + 3-nibble checksum (`len = 35`)."""
    vals = [0] * 35
    csum = 0
    idx = 0
    for b in msg16:
        hi = b >> 4
        lo = b & 0x0F
        vals[idx] = hi
        vals[idx + 1] = lo
        csum += 30 - hi - lo
        idx += 2
    vals[32] = (csum >> 8) & 0x0F
    vals[33] = (csum >> 4) & 0x0F
    vals[34] = csum & 0x0F
    return vals


def _wots_pk_gen(
    copy_mid: Any,
    layer_tree9: bytes,
    kp_bytes: bytes,
    zero4_sk: bytes,
) -> bytes:
    """FIPS 205 Algorithm 6 `wots_pkGen` with precomputed SHA-256 block-1 midstate."""
    prf_pre = layer_tree9 + b"\x05" + kp_bytes
    chn_pre = layer_tree9 + b"\x00" + kp_bytes
    j0, j1, j2, j3, j4, j5, j6, j7, j8, j9, j10, j11, j12, j13, j14 = _J0_15
    tmp_parts: list[bytes] = []
    append_part = tmp_parts.append
    for ib in _I0_35:
        h = copy_mid()
        h.update(prf_pre + ib + zero4_sk)
        x = h.digest()[:16]
        p18 = chn_pre + ib
        h = copy_mid()
        h.update(p18 + j0 + x)
        x = h.digest()[:16]
        h = copy_mid()
        h.update(p18 + j1 + x)
        x = h.digest()[:16]
        h = copy_mid()
        h.update(p18 + j2 + x)
        x = h.digest()[:16]
        h = copy_mid()
        h.update(p18 + j3 + x)
        x = h.digest()[:16]
        h = copy_mid()
        h.update(p18 + j4 + x)
        x = h.digest()[:16]
        h = copy_mid()
        h.update(p18 + j5 + x)
        x = h.digest()[:16]
        h = copy_mid()
        h.update(p18 + j6 + x)
        x = h.digest()[:16]
        h = copy_mid()
        h.update(p18 + j7 + x)
        x = h.digest()[:16]
        h = copy_mid()
        h.update(p18 + j8 + x)
        x = h.digest()[:16]
        h = copy_mid()
        h.update(p18 + j9 + x)
        x = h.digest()[:16]
        h = copy_mid()
        h.update(p18 + j10 + x)
        x = h.digest()[:16]
        h = copy_mid()
        h.update(p18 + j11 + x)
        x = h.digest()[:16]
        h = copy_mid()
        h.update(p18 + j12 + x)
        x = h.digest()[:16]
        h = copy_mid()
        h.update(p18 + j13 + x)
        x = h.digest()[:16]
        h = copy_mid()
        h.update(p18 + j14 + x)
        x = h.digest()[:16]
        append_part(x)
    h_tl = copy_mid()
    h_tl.update(layer_tree9 + b"\x01" + kp_bytes + _ZERO8 + b"".join(tmp_parts))
    return h_tl.digest()[:16]


def _wots_sign_and_pk(
    msg16: bytes,
    copy_mid: Any,
    layer_tree9: bytes,
    kp_bytes: bytes,
    zero4_sk: bytes,
) -> tuple[bytes, bytes]:
    """Single-pass FIPS 205 Algorithm 7 `wots_sign` + leaf public key derivation."""
    vals = _wots_base_2b_and_csum(msg16)
    prf_pre = layer_tree9 + b"\x05" + kp_bytes
    chn_pre = layer_tree9 + b"\x00" + kp_bytes
    j_tab = _J0_15
    sig_parts: list[bytes] = []
    pk_parts: list[bytes] = []
    for idx_i, ib in enumerate(_I0_35):
        v = vals[idx_i]
        h = copy_mid()
        h.update(prf_pre + ib + zero4_sk)
        x = h.digest()[:16]
        p18 = chn_pre + ib
        for j in range(v):
            h = copy_mid()
            h.update(p18 + j_tab[j] + x)
            x = h.digest()[:16]
        sig_parts.append(x)
        for j in range(v, 15):
            h = copy_mid()
            h.update(p18 + j_tab[j] + x)
            x = h.digest()[:16]
        pk_parts.append(x)
    h_tl = copy_mid()
    h_tl.update(layer_tree9 + b"\x01" + kp_bytes + _ZERO8 + b"".join(pk_parts))
    return b"".join(sig_parts), h_tl.digest()[:16]


def _wots_pk_from_sig(
    sig560: bytes,
    msg16: bytes,
    copy_mid: Any,
    layer_tree9: bytes,
    kp_bytes: bytes,
) -> bytes:
    """FIPS 205 Algorithm 8 `wots_pkFromSig`."""
    vals = _wots_base_2b_and_csum(msg16)
    chn_pre = layer_tree9 + b"\x00" + kp_bytes
    j_tab = _J0_15
    pk_parts: list[bytes] = []
    for idx_i, ib in enumerate(_I0_35):
        v = vals[idx_i]
        x = sig560[idx_i * 16 : (idx_i + 1) * 16]
        p18 = chn_pre + ib
        for j in range(v, 15):
            h = copy_mid()
            h.update(p18 + j_tab[j] + x)
            x = h.digest()[:16]
        pk_parts.append(x)
    h_tl = copy_mid()
    h_tl.update(layer_tree9 + b"\x01" + kp_bytes + _ZERO8 + b"".join(pk_parts))
    return h_tl.digest()[:16]


def _get_top_layer_leaves(sk_seed: bytes, pk_seed: bytes, copy_mid: Any) -> tuple[bytes, ...]:
    cache_key = sk_seed + pk_seed
    cached = _TOP_LAYER_LEAVES_CACHE.get(cache_key)
    if cached is not None:
        return cached
    lt9 = bytes([SLH_DSA_SHA2_128F_D - 1]) + _ZERO8
    zero4_sk = _ZERO4 + sk_seed
    leaves = tuple(_wots_pk_gen(copy_mid, lt9, _U32_TABLE[i], zero4_sk) for i in range(8))
    if len(_TOP_LAYER_LEAVES_CACHE) >= _MAX_TOP_LAYER_CACHE:
        _TOP_LAYER_LEAVES_CACHE.pop(next(iter(_TOP_LAYER_LEAVES_CACHE)))
    _TOP_LAYER_LEAVES_CACHE[cache_key] = leaves
    return leaves


def _merkle_root_8(leaves: Sequence[bytes], copy_mid: Any, layer_tree9: bytes) -> bytes:
    tree_pre = layer_tree9 + b"\x02\x00\x00\x00\x00"
    u32 = _U32_TABLE
    h1 = tree_pre + u32[1]
    n1: list[bytes] = []
    for j in range(4):
        hh = copy_mid()
        hh.update(h1 + u32[j] + leaves[2 * j] + leaves[2 * j + 1])
        n1.append(hh.digest()[:16])
    h2 = tree_pre + u32[2]
    n2: list[bytes] = []
    for j in range(2):
        hh = copy_mid()
        hh.update(h2 + u32[j] + n1[2 * j] + n1[2 * j + 1])
        n2.append(hh.digest()[:16])
    hh = copy_mid()
    hh.update(tree_pre + u32[3] + _ZERO4 + n2[0] + n2[1])
    return hh.digest()[:16]


def _xmss_sign_and_root(
    msg16: bytes,
    sk_seed: bytes,
    pk_seed: bytes,
    idx: int,
    copy_mid: Any,
    layer: int,
    tree: int,
    zero4_sk: bytes,
) -> tuple[bytes, bytes]:
    """FIPS 205 Algorithm 9 + 10 `xmss_sign` & root computation (`h' = 3`, 8 leaves)."""
    layer_tree9 = bytes([layer]) + tree.to_bytes(8, "big")
    u32 = _U32_TABLE
    if layer == SLH_DSA_SHA2_128F_D - 1 and tree == 0:
        nodes = list(_get_top_layer_leaves(sk_seed, pk_seed, copy_mid))
        sig_wots, leaf_pk = _wots_sign_and_pk(msg16, copy_mid, layer_tree9, u32[idx], zero4_sk)
        nodes[idx] = leaf_pk
    else:
        nodes = [b""] * 8
        sig_wots, nodes[idx] = _wots_sign_and_pk(
            msg16, copy_mid, layer_tree9, u32[idx], zero4_sk
        )
        for i in range(8):
            if i != idx:
                nodes[i] = _wots_pk_gen(copy_mid, layer_tree9, u32[i], zero4_sk)

    tree_pre = layer_tree9 + b"\x02\x00\x00\x00\x00"
    auth0 = nodes[idx ^ 1]

    h1 = tree_pre + u32[1]
    n1: list[bytes] = []
    for j in range(4):
        hh = copy_mid()
        hh.update(h1 + u32[j] + nodes[2 * j] + nodes[2 * j + 1])
        n1.append(hh.digest()[:16])
    idx1 = idx >> 1
    auth1 = n1[idx1 ^ 1]

    h2 = tree_pre + u32[2]
    n2: list[bytes] = []
    for j in range(2):
        hh = copy_mid()
        hh.update(h2 + u32[j] + n1[2 * j] + n1[2 * j + 1])
        n2.append(hh.digest()[:16])
    idx2 = idx1 >> 1
    auth2 = n2[idx2 ^ 1]

    hh = copy_mid()
    hh.update(tree_pre + u32[3] + _ZERO4 + n2[0] + n2[1])
    root = hh.digest()[:16]
    return sig_wots + auth0 + auth1 + auth2, root


def _fors_base_2b_indices(md25: bytes) -> list[int]:
    """Extract `k = 33` 6-bit indices from the top 198 bits of 25-byte `md` (FIPS 205 Alg 4)."""
    val = int.from_bytes(md25, "big") >> 2
    indices = [0] * 33
    for i in range(32, -1, -1):
        indices[i] = val & 0x3F
        val >>= 6
    return indices


def _fors_sign_and_pk(
    md25: bytes,
    sk_seed: bytes,
    copy_mid: Any,
    idx_tree: int,
    idx_leaf: int,
) -> tuple[bytes, bytes]:
    """FIPS 205 Algorithm 16 `fors_sign` + FORS root public key (`k=33, a=6`)."""
    indices = _fors_base_2b_indices(md25)
    layer_tree9 = b"\x00" + idx_tree.to_bytes(8, "big")
    u32 = _U32_TABLE
    kp_bytes = u32[idx_leaf]
    prf_pre = layer_tree9 + b"\x06" + kp_bytes + _ZERO4
    ftree_pre0 = layer_tree9 + b"\x03" + kp_bytes + _ZERO4
    ftree_pre = layer_tree9 + b"\x03" + kp_bytes

    sig_parts: list[bytes] = []
    roots: list[bytes] = []
    for i in range(33):
        base_idx = i << 6
        leaf_off = indices[i]
        nodes: list[bytes] = []
        append_node = nodes.append
        sk_chosen = b""
        for j in range(64):
            ig = u32[base_idx + j]
            hp = copy_mid()
            hp.update(prf_pre + ig + sk_seed)
            skj = hp.digest()[:16]
            if j == leaf_off:
                sk_chosen = skj
            hf = copy_mid()
            hf.update(ftree_pre0 + ig + skj)
            append_node(hf.digest()[:16])

        sig_parts.append(sk_chosen)
        cur = leaf_off
        cur_base = base_idx
        for lvl in range(1, 7):
            sig_parts.append(nodes[cur ^ 1])
            cur >>= 1
            cur_base >>= 1
            hlvl = ftree_pre + u32[lvl]
            next_nodes: list[bytes] = []
            append_next = next_nodes.append
            for m_idx in range(len(nodes) >> 1):
                hh = copy_mid()
                hh.update(hlvl + u32[cur_base + m_idx] + nodes[2 * m_idx] + nodes[2 * m_idx + 1])
                append_next(hh.digest()[:16])
            nodes = next_nodes
        roots.append(nodes[0])

    h_pk = copy_mid()
    h_pk.update(layer_tree9 + b"\x04" + kp_bytes + _ZERO8 + b"".join(roots))
    return b"".join(sig_parts), h_pk.digest()[:16]


def slh_dsa_sha2_128f_keygen_internal(
    sk_seed: bytes,
    sk_prf: bytes,
    pk_seed: bytes,
) -> SLHDSAKeyPair:
    """FIPS 205 Algorithm 18 `slh_keygen_internal(SK.seed, SK.prf, PK.seed)`."""
    s_seed = bytes(sk_seed)
    s_prf = bytes(sk_prf)
    p_seed = bytes(pk_seed)
    if len(s_seed) != 16 or len(s_prf) != 16 or len(p_seed) != 16:
        raise ValueError(
            "SLH-DSA-SHA2-128f requires 16-byte SK.seed, 16-byte SK.prf, and 16-byte PK.seed"
        )
    midstate = hashlib.sha256(p_seed + _PAD48)
    copy_mid = midstate.copy
    leaves = _get_top_layer_leaves(s_seed, p_seed, copy_mid)
    lt9 = bytes([SLH_DSA_SHA2_128F_D - 1]) + _ZERO8
    pk_root = _merkle_root_8(leaves, copy_mid, lt9)
    pk = p_seed + pk_root
    sk = s_seed + s_prf + p_seed + pk_root
    return SLHDSAKeyPair(public_key=pk, secret_key=sk)


def slh_dsa_sha2_128f_keygen(
    seed: bytes | None = None,
    *,
    sk_seed: bytes | None = None,
    sk_prf: bytes | None = None,
    pk_seed: bytes | None = None,
) -> SLHDSAKeyPair:
    """FIPS 205 Algorithm 21 `slh_keygen()` for `SLH-DSA-SHA2-128f`.

    Returns `SLHDSAKeyPair(public_key, secret_key)` (`32` bytes, `64` bytes).
    """
    if sk_seed is not None or sk_prf is not None or pk_seed is not None:
        if sk_seed is None or sk_prf is None or pk_seed is None:
            raise ValueError("Provide all three of sk_seed, sk_prf, and pk_seed together")
        return slh_dsa_sha2_128f_keygen_internal(sk_seed, sk_prf, pk_seed)

    if seed is not None:
        raw_seed = bytes(seed)
        if len(raw_seed) != 48:
            raise ValueError(
                f"SLH-DSA-SHA2-128f combined seed must be 48 bytes (3*n), got {len(raw_seed)}"
            )
    else:
        raw_seed = secrets.token_bytes(48)

    return slh_dsa_sha2_128f_keygen_internal(raw_seed[:16], raw_seed[16:32], raw_seed[32:48])


def slh_dsa_sha2_128f_sign_internal(
    message: bytes,
    sk_bytes: bytes,
    addrnd: bytes | None = None,
) -> bytes:
    """FIPS 205 Algorithm 19 `slh_sign_internal(M, SK, addrnd)` -> 17,088-byte signature."""
    sk = bytes(sk_bytes)
    if len(sk) != SLH_DSA_SHA2_128F_SK_BYTES:
        hint = " (did you pass the 32-byte public key instead?)" if len(sk) == 32 else ""
        raise ValueError(f"SLH-DSA-SHA2-128f secret key must be 64 bytes, got {len(sk)}{hint}")
    msg = bytes(message)
    if addrnd is not None:
        opt_rand = bytes(addrnd)
        if len(opt_rand) != 16:
            raise ValueError(f"SLH-DSA-SHA2-128f addrnd must be 16 bytes, got {len(opt_rand)}")
    else:
        opt_rand = sk[32:48]  # Deterministic mode: opt_rand = PK.seed

    sk_seed = sk[:16]
    sk_prf = sk[16:32]
    pk_seed = sk[32:48]
    pk_root = sk[48:64]

    r = _prf_msg_sha2_128f(sk_prf, opt_rand, msg)
    digest = _h_msg_sha2_128f(r, pk_seed, pk_root, msg)
    md = digest[:25]
    idx_tree = int.from_bytes(digest[25:33], "big") & 0x7FFFFFFFFFFFFFFF
    idx_leaf = digest[33] & 0x07

    midstate = hashlib.sha256(pk_seed + _PAD48)
    copy_mid = midstate.copy
    zero4_sk = _ZERO4 + sk_seed

    sig_fors, cur_msg = _fors_sign_and_pk(md, sk_seed, copy_mid, idx_tree, idx_leaf)
    ht_parts: list[bytes] = []
    for layer in range(SLH_DSA_SHA2_128F_D):
        sig_xmss, cur_msg = _xmss_sign_and_root(
            cur_msg,
            sk_seed,
            pk_seed,
            idx_leaf,
            copy_mid,
            layer,
            idx_tree,
            zero4_sk,
        )
        ht_parts.append(sig_xmss)
        idx_leaf = idx_tree & 0x07
        idx_tree >>= 3

    # Fault-injection / malformed-SK defense: hypertree root MUST equal PK.root
    if not hmac.compare_digest(cur_msg, pk_root):
        raise ValueError(
            "SLH-DSA-SHA2-128f secret key fault/integrity error: computed root != PK.root"
        )
    return r + sig_fors + b"".join(ht_parts)


def slh_dsa_sha2_128f_sign(
    message: bytes,
    sk_bytes: bytes,
    *,
    ctx: bytes = b"",
    deterministic: bool = False,
    addrnd: bytes | None = None,
) -> bytes:
    """FIPS 205 Algorithm 22 `slh_sign(M, ctx, SK)` (pure SLH-DSA mode).

    Domain-separates `M' = 0x00 || toByte(len(ctx), 1) || ctx || M` per FIPS 205 §9.2.
    """
    ctx_b = bytes(ctx)
    if len(ctx_b) > 255:
        raise ValueError(f"FIPS 205 context string length must be <= 255 bytes, got {len(ctx_b)}")
    m_prime = b"\x00" + bytes([len(ctx_b)]) + ctx_b + bytes(message)
    if addrnd is not None:
        eff_rand: bytes | None = bytes(addrnd)
    elif deterministic:
        eff_rand = None
    else:
        eff_rand = secrets.token_bytes(16)
    return slh_dsa_sha2_128f_sign_internal(m_prime, sk_bytes, addrnd=eff_rand)


def slh_dsa_sha2_128f_verify_internal(
    message: bytes,
    signature: bytes,
    pk_bytes: bytes,
) -> bool:
    """FIPS 205 Algorithm 20 `slh_verify_internal(M, SIG, PK)`."""
    if not isinstance(signature, (bytes, bytearray, memoryview)) or not isinstance(
        pk_bytes, (bytes, bytearray, memoryview)
    ):
        return False
    sig = bytes(signature)
    pk = bytes(pk_bytes)
    if len(sig) != SLH_DSA_SHA2_128F_SIG_BYTES or len(pk) != SLH_DSA_SHA2_128F_PK_BYTES:
        return False

    pk_seed = pk[:16]
    pk_root = pk[16:32]
    r = sig[:16]
    sig_fors = sig[16 : 16 + _FORS_SIG_BYTES]
    sig_ht = sig[16 + _FORS_SIG_BYTES :]

    digest = _h_msg_sha2_128f(r, pk_seed, pk_root, bytes(message))
    md = digest[:25]
    idx_tree = int.from_bytes(digest[25:33], "big") & 0x7FFFFFFFFFFFFFFF
    idx_leaf = digest[33] & 0x07

    midstate = hashlib.sha256(pk_seed + _PAD48)
    copy_mid = midstate.copy
    u32 = _U32_TABLE

    # FORS public key recovery (FIPS 205 Algorithm 17 `fors_pkFromSig`)
    indices = _fors_base_2b_indices(md)
    layer_tree9 = b"\x00" + idx_tree.to_bytes(8, "big")
    kp_bytes = u32[idx_leaf]
    ftree_pre0 = layer_tree9 + b"\x03" + kp_bytes + _ZERO4
    ftree_pre = layer_tree9 + b"\x03" + kp_bytes
    roots: list[bytes] = []
    for i in range(33):
        off = i * 112
        sk_val = sig_fors[off : off + 16]
        cur_idx = (i << 6) + indices[i]
        hf = copy_mid()
        hf.update(ftree_pre0 + u32[cur_idx] + sk_val)
        node = hf.digest()[:16]
        for lvl in range(6):
            auth_j = sig_fors[off + (1 + lvl) * 16 : off + (2 + lvl) * 16]
            p_idx = cur_idx >> 1
            hh = copy_mid()
            body = (node + auth_j) if (cur_idx & 1) == 0 else (auth_j + node)
            hh.update(ftree_pre + u32[lvl + 1] + u32[p_idx] + body)
            node = hh.digest()[:16]
            cur_idx = p_idx
        roots.append(node)

    h_pk = copy_mid()
    h_pk.update(layer_tree9 + b"\x04" + kp_bytes + _ZERO8 + b"".join(roots))
    node = h_pk.digest()[:16]

    # Hypertree verification (FIPS 205 Algorithm 11 + 13 `xmss_pkFromSig` & `ht_verify`)
    for layer in range(SLH_DSA_SHA2_128F_D):
        xmss_off = layer * _XMSS_SIG_BYTES
        sig_tmp = sig_ht[xmss_off : xmss_off + _XMSS_SIG_BYTES]
        lt9 = bytes([layer]) + idx_tree.to_bytes(8, "big")
        node = _wots_pk_from_sig(sig_tmp[:_WOTS_SIG_BYTES], node, copy_mid, lt9, u32[idx_leaf])
        t_pre = lt9 + b"\x02\x00\x00\x00\x00"
        cur_idx = idx_leaf
        for k_lvl in range(SLH_DSA_SHA2_128F_HP):
            auth_k = sig_tmp[
                _WOTS_SIG_BYTES + k_lvl * 16 : _WOTS_SIG_BYTES + (k_lvl + 1) * 16
            ]
            p_idx = cur_idx >> 1
            hh = copy_mid()
            body = (node + auth_k) if (cur_idx & 1) == 0 else (auth_k + node)
            hh.update(t_pre + u32[k_lvl + 1] + u32[p_idx] + body)
            node = hh.digest()[:16]
            cur_idx = p_idx
        idx_leaf = idx_tree & 0x07
        idx_tree >>= 3

    return hmac.compare_digest(node, pk_root)


def slh_dsa_sha2_128f_verify(
    message: bytes,
    signature: bytes,
    pk_bytes: bytes,
    *,
    ctx: bytes = b"",
) -> bool:
    """FIPS 205 Algorithm 24 `slh_verify(M, SIG, ctx, PK)` (pure SLH-DSA mode)."""
    if not isinstance(ctx, (bytes, bytearray, memoryview)):
        return False
    ctx_b = bytes(ctx)
    if len(ctx_b) > 255:
        return False
    m_prime = b"\x00" + bytes([len(ctx_b)]) + ctx_b + bytes(message)
    return slh_dsa_sha2_128f_verify_internal(m_prime, signature, pk_bytes)


# ─── 2. A2A v1.0.1 AgentCard SLH-DSA JWS & JWKS Helpers ───────────────────────


def _coerce_key_bytes(raw: bytes | str, expected_len: int, label: str) -> bytes:
    if isinstance(raw, (bytes, bytearray, memoryview)):
        b = bytes(raw)
        if len(b) != expected_len:
            raise ValueError(f"{label} must be {expected_len} bytes, got {len(b)}")
        return b
    if isinstance(raw, str):
        cleaned = raw.strip()
        if len(cleaned) == expected_len * 2:
            try:
                return bytes.fromhex(cleaned)
            except ValueError:
                pass
        decoded = _b64url_decode(cleaned)
        if len(decoded) != expected_len:
            raise ValueError(
                f"Decoded {label} must be {expected_len} bytes, got {len(decoded)}"
            )
        return decoded
    raise TypeError(f"{label} must be bytes or hex/base64url str, got {type(raw).__name__}")


def build_slh_dsa_public_jwk(
    pk_bytes: bytes | str,
    kid: str = "a2a-slh-dsa-sha2-128f-v1",
    *,
    kty: str = "AKP",
) -> dict[str, Any]:
    """Build an RFC 9864 (`AKP`) or `OKP` public JWK for `SLH-DSA-SHA2-128f`."""
    pk = _coerce_key_bytes(pk_bytes, SLH_DSA_SHA2_128F_PK_BYTES, "SLH-DSA public key")
    if kty not in {"AKP", "OKP"}:
        raise ValueError(f"Unsupported JWK kty {kty!r} for SLH-DSA-SHA2-128f; use 'AKP' or 'OKP'")
    pub_b64 = _b64url_encode(pk)
    jwk: dict[str, Any] = {
        "kty": kty,
        "use": "sig",
        "alg": SLH_DSA_SHA2_128F_ALG,
        "kid": kid,
        "pub": pub_b64,
    }
    if kty == "OKP":
        jwk["x"] = pub_b64
    return jwk


def extract_slh_dsa_pk_from_jwk(jwk_obj: Mapping[str, Any]) -> tuple[bytes | None, str]:
    """Extract and validate a 32-byte `SLH-DSA-SHA2-128f` public key from a JWK."""
    if not isinstance(jwk_obj, Mapping):
        return None, "INVALID_JWK_OBJECT"
    kty = str(jwk_obj.get("kty") or "").strip()
    if kty not in {"AKP", "OKP"}:
        return None, f"UNSUPPORTED_JWK_KTY_{kty or 'EMPTY'}"
    use = str(jwk_obj.get("use") or "").strip()
    if use and use != "sig":
        return None, f"INVALID_JWK_USE_{use.upper()}"
    alg = str(jwk_obj.get("alg") or "").strip()
    if alg and alg != SLH_DSA_SHA2_128F_ALG:
        return None, f"JWK_ALG_MISMATCH_{alg}_VS_{SLH_DSA_SHA2_128F_ALG}"

    raw_pub = str(jwk_obj.get("pub") or jwk_obj.get("x") or "").strip()
    if not raw_pub:
        return None, "MISSING_JWK_PUB_KEY"
    try:
        pk = _b64url_decode(raw_pub)
    except ValueError as exc:
        return None, f"INVALID_JWK_PUB_B64URL: {exc}"
    if len(pk) != SLH_DSA_SHA2_128F_PK_BYTES:
        return None, f"INVALID_SLH_DSA_PK_LEN_{len(pk)}"
    return pk, "OK"


def sign_agent_card_slh_dsa(
    card_dict: Mapping[str, Any],
    sk_bytes: bytes | str,
    kid: str = "a2a-slh-dsa-sha2-128f-v1",
    *,
    detached: bool = True,
    deterministic: bool = False,
    iat: int | None = None,
    exp: int | None = None,
    nbf: int | None = None,
) -> dict[str, Any]:
    """Attach an `SLH-DSA-SHA2-128f` RFC 7515 JWS signature over the RFC 8785 JCS AgentCard.

    Preserves any existing `signatures` entries (such as `EdDSA`) so callers can build
    Dual Hybrid `[EdDSA, SLH-DSA-SHA2-128f]` A2A v1.0.1 `AgentCard` payloads directly.
    """
    sk = _coerce_key_bytes(sk_bytes, SLH_DSA_SHA2_128F_SK_BYTES, "SLH-DSA secret key")
    if not kid or not kid.strip():
        raise ValueError("kid must be a non-empty string")

    unsigned = canonical_agent_card_payload(card_dict, include_signatures=False)
    payload_bytes = jcs_canonicalize_bytes(unsigned)
    payload_b64 = _b64url_encode(payload_bytes)

    header: dict[str, Any] = {
        "alg": SLH_DSA_SHA2_128F_ALG,
        "typ": "JOSE",
        "kid": kid.strip(),
        "cty": "application/a2a-agent-card+json",
    }
    if iat is not None:
        header["iat"] = int(iat)
    if nbf is not None:
        header["nbf"] = int(nbf)
    if exp is not None:
        header["exp"] = int(exp)

    protected_b64 = _b64url_encode(jcs_canonicalize_bytes(header))
    signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")
    sig_raw = slh_dsa_sha2_128f_sign(
        signing_input,
        sk,
        ctx=b"",
        deterministic=deterministic,
    )
    sig_entry: dict[str, Any] = {
        "protected": protected_b64,
        "signature": _b64url_encode(sig_raw),
        "header": {"kid": kid.strip()},
    }
    if not detached:
        sig_entry["payload"] = payload_b64

    out = canonical_agent_card_payload(card_dict, include_signatures=True)
    existing = out.get("signatures")
    sigs = list(existing) if isinstance(existing, list) else []
    sigs.append(sig_entry)
    out["signatures"] = sigs
    return out


def _normalize_jwks_input(jwks_or_jwk: Mapping[str, Any]) -> dict[str, Any]:
    if "keys" in jwks_or_jwk and isinstance(jwks_or_jwk["keys"], list):
        return dict(jwks_or_jwk)
    if "kty" in jwks_or_jwk:
        return {"keys": [dict(jwks_or_jwk)]}
    raise ValueError("jwks_dict must be an RFC 7517 JWKS object {'keys': [...]} or a JWK object")


def verify_agent_card_slh_dsa(
    card_dict: Mapping[str, Any],
    jwks_dict: Mapping[str, Any],
    *,
    now_epoch: int | None = None,
) -> SLHDSACardVerifyResult:
    """Cryptographically verify `SLH-DSA-SHA2-128f` signature(s) on an A2A v1.0.1 AgentCard."""
    if not isinstance(card_dict, Mapping):
        raise TypeError("card_dict must be a JSON object")
    if not isinstance(jwks_dict, Mapping):
        raise TypeError("jwks_dict must be a JSON object")

    jwks_norm = _normalize_jwks_input(jwks_dict)
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    digest = compute_agent_card_digest(card_dict, include_signatures=True)
    unsigned_bytes = jcs_canonicalize_bytes(
        canonical_agent_card_payload(card_dict, include_signatures=False)
    )
    expected_payload_b64 = _b64url_encode(unsigned_bytes)

    raw_sigs = card_dict.get("signatures")
    if not isinstance(raw_sigs, list) or not raw_sigs:
        f_missing = A2AFinding(
            vector="A2A-PQC",
            code="PQC_MISSING_SLH_DSA_SIGNATURE",
            severity="HIGH",
            field="signatures",
            detail="AgentCard carries no JWS signatures.",
        )
        return SLHDSACardVerifyResult(
            verified=False,
            passed=False,
            algorithm=SLH_DSA_SHA2_128F_ALG,
            key_id="",
            status="MISSING_SIGNATURE",
            canonical_digest=digest,
            findings=(f_missing,),
            reason="AgentCard has no SLH-DSA-SHA2-128f JWS signature",
        )

    found_slh = False
    last_kid = ""
    findings: list[A2AFinding] = []
    verified_any = False

    for idx, entry in enumerate(raw_sigs):
        field_ref = f"signatures[{idx}]"
        protected_b64, embedded_payload_b64, sig_b64, unprotected, parse_findings = (
            _parse_jws_entry(entry, idx)
        )
        if protected_b64 is None or sig_b64 is None:
            findings.extend(parse_findings)
            continue
        try:
            hdr = json.loads(_b64url_decode(protected_b64).decode("utf-8"))
        except Exception as exc:
            findings.append(
                A2AFinding(
                    vector="A2A-PQC",
                    code="PQC_INVALID_JWS_HEADER",
                    severity="HIGH",
                    field=f"{field_ref}.protected",
                    detail=f"Malformed protected JWS header: {exc}",
                )
            )
            continue
        if not isinstance(hdr, Mapping):
            continue
        alg = str(hdr.get("alg") or "").strip()
        if alg != SLH_DSA_SHA2_128F_ALG:
            continue

        found_slh = True
        kid = str(hdr.get("kid") or (unprotected.get("kid") if unprotected else "") or "").strip()
        last_kid = kid

        if hdr.get("b64") is False or hdr.get("crit") is not None:
            findings.append(
                A2AFinding(
                    vector="A2A-PQC",
                    code="PQC_UNSUPPORTED_JWS_HEADER_EXT",
                    severity="CRITICAL",
                    field=f"{field_ref}.protected",
                    detail="Unsupported b64=false or critical JWS header extension.",
                )
            )
            continue

        exp_val = hdr.get("exp")
        if isinstance(exp_val, int) and not isinstance(exp_val, bool) and now > exp_val:
            findings.append(
                A2AFinding(
                    vector="A2A-PQC",
                    code="PQC_SIGNATURE_EXPIRED",
                    severity="HIGH",
                    field=f"{field_ref}.protected.exp",
                    detail=f"SLH-DSA-SHA2-128f signature expired (exp={exp_val} < now={now}).",
                )
            )
            continue

        nbf_val = hdr.get("nbf")
        if isinstance(nbf_val, int) and not isinstance(nbf_val, bool) and now < nbf_val:
            findings.append(
                A2AFinding(
                    vector="A2A-PQC",
                    code="PQC_SIGNATURE_NOT_YET_VALID",
                    severity="HIGH",
                    field=f"{field_ref}.protected.nbf",
                    detail=(
                        f"SLH-DSA-SHA2-128f signature not yet valid (nbf={nbf_val} > now={now})."
                    ),
                )
            )
            continue

        if embedded_payload_b64 is not None:
            try:
                emb_obj = json.loads(_b64url_decode(embedded_payload_b64).decode("utf-8"))
                if not hmac.compare_digest(jcs_canonicalize_bytes(emb_obj), unsigned_bytes):
                    findings.append(
                        A2AFinding(
                            vector="A2A-PQC",
                            code="PQC_EMBEDDED_PAYLOAD_MISMATCH",
                            severity="CRITICAL",
                            field=f"{field_ref}.payload",
                            detail="Embedded JWS payload diverges from RFC 8785 JCS AgentCard.",
                        )
                    )
                    continue
            except Exception as exc:
                findings.append(
                    A2AFinding(
                        vector="A2A-PQC",
                        code="PQC_INVALID_EMBEDDED_PAYLOAD",
                        severity="CRITICAL",
                        field=f"{field_ref}.payload",
                        detail=f"Invalid embedded payload: {exc}",
                    )
                )
                continue

        jwk_match = _select_jwk_by_kid(jwks_norm, kid)
        if jwk_match is None and not kid:
            for item in jwks_norm.get("keys", ()):
                if isinstance(item, Mapping) and item.get("alg") == SLH_DSA_SHA2_128F_ALG:
                    jwk_match = item
                    break
        if jwk_match is None:
            findings.append(
                A2AFinding(
                    vector="A2A-PQC",
                    code="PQC_UNKNOWN_KID_IN_JWKS",
                    severity="HIGH",
                    field=f"{field_ref}.protected.kid",
                    detail=f"No SLH-DSA-SHA2-128f key matching kid={kid!r} in JWKS.",
                )
            )
            continue

        pk_bytes, pk_status = extract_slh_dsa_pk_from_jwk(jwk_match)
        if pk_bytes is None:
            findings.append(
                A2AFinding(
                    vector="A2A-PQC",
                    code="PQC_INVALID_JWK_MATERIAL",
                    severity="CRITICAL",
                    field=f"{field_ref}.protected.kid",
                    detail=f"Invalid SLH-DSA-SHA2-128f JWK material ({pk_status}).",
                )
            )
            continue

        try:
            sig_raw = _b64url_decode(sig_b64)
        except ValueError as exc:
            findings.append(
                A2AFinding(
                    vector="A2A-PQC",
                    code="PQC_INVALID_SIGNATURE_ENCODING",
                    severity="CRITICAL",
                    field=f"{field_ref}.signature",
                    detail=f"Invalid base64url SLH-DSA signature: {exc}",
                )
            )
            continue

        payload_seg = embedded_payload_b64 if embedded_payload_b64 is not None else (
            expected_payload_b64
        )
        signing_input = f"{protected_b64}.{payload_seg}".encode("ascii")
        if slh_dsa_sha2_128f_verify(signing_input, sig_raw, pk_bytes, ctx=b""):
            verified_any = True
        else:
            findings.append(
                A2AFinding(
                    vector="A2A-PQC",
                    code="PQC_SLH_DSA_SIGNATURE_INVALID",
                    severity="CRITICAL",
                    field=f"{field_ref}.signature",
                    detail=(
                        "NIST FIPS 205 SLH-DSA-SHA2-128f signature verification failed over "
                        "RFC 8785 JCS AgentCard signing input."
                    ),
                )
            )

    if not found_slh:
        findings.append(
            A2AFinding(
                vector="A2A-PQC",
                code="PQC_MISSING_SLH_DSA_SIGNATURE",
                severity="HIGH",
                field="signatures",
                detail="No signature entry with alg='SLH-DSA-SHA2-128f' found in signatures[].",
            )
        )

    passed = verified_any and not findings
    status = "VERIFIED_SLH_DSA" if passed else "FAILED"
    reason = (
        f"Verified NIST FIPS 205 SLH-DSA-SHA2-128f signature (kid={last_kid!r})"
        if passed
        else f"SLH-DSA-SHA2-128f AgentCard verification failed ({len(findings)} finding(s))"
    )
    return SLHDSACardVerifyResult(
        verified=passed,
        passed=passed,
        algorithm=SLH_DSA_SHA2_128F_ALG,
        key_id=last_kid,
        status=status,
        canonical_digest=digest,
        findings=tuple(findings),
        reason=reason,
    )


# ─── 3. Gidney-2025, CNSA 2.0 & EU NIS2 Post-Quantum Readiness Auditor ────────


def _classify_symmetric_or_hash(
    alg_raw: str,
    surface: str,
) -> tuple[PQCAlgorithmAssessment, A2AFinding | None]:
    norm = alg_raw.strip().upper().replace("_", "-")
    if norm in _GROVER_DEGRADED_HIGH:
        assessment = PQCAlgorithmAssessment(
            surface=surface,
            algorithm=alg_raw,
            classification="DEGRADED",
            cryptographically_verified=False,
            verification_status="POLICY_INSPECTED",
            quantum_attack_model=(
                "Broken collision/key-space resistance (<64-bit classical/quantum security; "
                "Grover O(2^(n/2)) & BHT collision search)."
            ),
            reference="NIST SP 800-131A Rev. 2 / NIST IR 8547",
        )
        finding = A2AFinding(
            vector="A2A-PQC",
            code="PQC_BROKEN_HASH_OR_CIPHER",
            severity="HIGH",
            field=surface,
            detail=(
                f"Primitive {alg_raw!r} is cryptographically broken/degraded; upgrade to "
                "SHA-256/SHA-384/SHA-512 or AES-256-GCM."
            ),
        )
        return assessment, finding

    if norm in _GROVER_DEGRADED_MEDIUM:
        assessment = PQCAlgorithmAssessment(
            surface=surface,
            algorithm=alg_raw,
            classification="DEGRADED",
            cryptographically_verified=False,
            verification_status="POLICY_INSPECTED",
            quantum_attack_model=(
                "Grover's quadratic search reduces 128-bit symmetric key to ~64-bit theoretical "
                "quantum query bound (below NIST CNSA 2.0 256-bit key requirement)."
            ),
            reference="Grover (STOC 1996); NIST CNSA 2.0 (AES-256 requirement)",
        )
        finding = A2AFinding(
            vector="A2A-PQC",
            code="PQC_SYMMETRIC_GROVER_DEGRADED",
            severity="MEDIUM",
            field=surface,
            detail=(
                f"Symmetric cipher {alg_raw!r} provides <128-bit post-quantum margin under "
                "NIST CNSA 2.0; prefer AES-256-GCM or ChaCha20-Poly1305."
            ),
        )
        return assessment, finding

    if norm in _QUANTUM_SAFE_SYMMETRIC_ALGS:
        return (
            PQCAlgorithmAssessment(
                surface=surface,
                algorithm=alg_raw,
                classification="QUANTUM_SAFE_SYMMETRIC",
                cryptographically_verified=False,
                verification_status="POLICY_INSPECTED",
                quantum_attack_model=(
                    "Grover-resilient symmetric/hash primitive (>=128-bit post-quantum security)."
                ),
                reference="NIST CNSA 2.0 & FIPS 180-4 / FIPS 202",
            ),
            None,
        )

    return (
        PQCAlgorithmAssessment(
            surface=surface,
            algorithm=alg_raw,
            classification="DEGRADED",
            cryptographically_verified=False,
            verification_status="UNKNOWN_PRIMITIVE",
            quantum_attack_model="Unrecognized cryptographic algorithm identifier.",
            reference="NIST IR 8547",
        ),
        A2AFinding(
            vector="A2A-PQC",
            code="PQC_UNRECOGNIZED_ALGORITHM",
            severity="MEDIUM",
            field=surface,
            detail=f"Unrecognized cryptographic primitive {alg_raw!r}.",
        ),
    )


def _load_json_mapping_or_url(
    raw: Mapping[str, Any] | str | Path,
    *,
    is_jwks: bool = False,
) -> tuple[dict[str, Any], list[A2AFinding], str]:
    if isinstance(raw, Mapping):
        return dict(raw), [], "<mapping>"
    if isinstance(raw, Path):
        text = raw.read_text(encoding="utf-8")
        if is_jwks:
            parsed = json.loads(text)
            if not isinstance(parsed, dict):
                raise ValueError("JWKS file must contain a JSON object")
            return parsed, [], str(raw)
        obj, pf = parse_strict_agent_card_json(text)
        return obj, pf, str(raw)

    s = str(raw).strip()
    if s.startswith("{"):
        if is_jwks:
            parsed = json.loads(s)
            if not isinstance(parsed, dict):
                raise ValueError("Inline JWKS JSON must be a JSON object")
            return parsed, [], "<inline>"
        obj, pf = parse_strict_agent_card_json(s)
        return obj, pf, "<inline>"

    if s.startswith(("https://", "http://")):
        url = s if is_jwks else normalize_well_known_agent_card_url(s)
        accept = (
            "application/jwk-set+json, application/json"
            if is_jwks
            else "application/a2a+json, application/a2a-agent-card+json, application/json"
        )
        text = fetch_ssrf_safe_https_text(url, accept=accept)
        if is_jwks:
            parsed = json.loads(text)
            if not isinstance(parsed, dict):
                raise ValueError("Remote JWKS JSON must be a JSON object")
            return parsed, [], url
        obj, pf = parse_strict_agent_card_json(text)
        return obj, pf, url

    p = Path(s)
    text = p.read_text(encoding="utf-8")
    if is_jwks:
        parsed = json.loads(text)
        if not isinstance(parsed, dict):
            raise ValueError("JWKS file must contain a JSON object")
        return parsed, [], str(p)
    obj, pf = parse_strict_agent_card_json(text)
    return obj, pf, str(p)


def audit_pqc_readiness(
    target: Mapping[str, Any] | str | Path,
    *,
    jwks: Mapping[str, Any] | str | Path | None = None,
    symmetric_algorithms: Sequence[str] = (),
    require_crypto_verification: bool = True,
    now_epoch: int | None = None,
) -> PQCReadinessReport:
    """Audit Post-Quantum Cryptography readiness of an A2A AgentCard, JWKS, or cipher config.

    Evaluates:
    - Craig Gidney (`arXiv:2505.15917`, 2025) `< 1,000,000` noisy physical qubit RSA-2048 break.
    - Shor elliptic-curve vulnerability (`Ed25519`, `ES256`, `ES256K`) when used standalone.
    - Grover symmetric/hash bounds (`AES-128`/`SHA-1` vs `AES-256-GCM`/`SHA-256`/`SHA-512`).
    - Pure-stdlib NIST FIPS 205 `SLH-DSA-SHA2-128f` + classical `EdDSA`/`ES256` Dual Hybrid
      RFC 8785 JCS `AgentCard` verification.
    """
    obj, parse_findings, resolved_src = _load_json_mapping_or_url(target, is_jwks=False)
    findings: list[A2AFinding] = list(parse_findings)
    assessments: list[PQCAlgorithmAssessment] = []
    now = int(time.time()) if now_epoch is None else int(now_epoch)

    jwks_obj: dict[str, Any] | None = None
    if jwks is not None:
        if isinstance(jwks, str) and jwks.strip().lower() == "auto":
            origin_url = (
                resolved_src
                if resolved_src.startswith("https://")
                else str(obj.get("url") or "")
            )
            if not origin_url and isinstance(obj.get("supportedInterfaces"), list):
                for iface in obj["supportedInterfaces"]:
                    if isinstance(iface, Mapping) and iface.get("url"):
                        origin_url = str(iface["url"])
                        break
            jwks_url = derive_well_known_jwks_url(origin_url)
            jwks_obj, _, _ = _load_json_mapping_or_url(jwks_url, is_jwks=True)
        elif isinstance(jwks, Mapping):
            jwks_obj = _normalize_jwks_input(jwks)
        else:
            loaded_jwks, _, _ = _load_json_mapping_or_url(jwks, is_jwks=True)
            jwks_obj = _normalize_jwks_input(loaded_jwks)

    extra_sym: list[str] = list(symmetric_algorithms)
    for sym_key in ("symmetric_algorithms", "ciphers", "hash_algorithms", "hashAlgorithms"):
        raw_list = obj.get(sym_key)
        if isinstance(raw_list, list):
            extra_sym.extend(str(x).strip() for x in raw_list if str(x).strip())

    for s_idx, s_alg in enumerate(extra_sym):
        s_ass, s_find = _classify_symmetric_or_hash(s_alg, f"symmetric_algorithms[{s_idx}]")
        assessments.append(s_ass)
        if s_find is not None:
            findings.append(s_find)

    # Case A: Pure symmetric / cipher policy object (no AgentCard fields and no JWKS keys)
    is_jwks_doc = "keys" in obj and isinstance(obj.get("keys"), list) and "name" not in obj
    is_cipher_only = (
        not is_jwks_doc
        and "name" not in obj
        and "signatures" not in obj
        and "supportedInterfaces" not in obj
        and "skills" not in obj
        and bool(extra_sym)
    )
    if is_cipher_only:
        canon_dig = hashlib.sha256(jcs_canonicalize_bytes(obj)).hexdigest()
        has_high = any(f.severity in {"CRITICAL", "HIGH"} for f in findings)
        has_degraded = any(a.classification == "DEGRADED" for a in assessments)
        if has_high:
            posture: PQCPosture = "QUANTUM_VULNERABLE"
        elif has_degraded:
            posture = "DEGRADED"
        else:
            posture = "QUANTUM_SAFE_SYMMETRIC"
        passed = len(findings) == 0
        badge = (
            "NIST CNSA 2.0 Symmetric Ready (>=128-bit PQ)"
            if passed
            else "Symmetric/Hash Upgrade Required"
        )
        return PQCReadinessReport(
            passed=passed,
            decision=_decision_from_findings(findings),
            pqc_posture=posture,
            nis2_cnsa2_ready=passed,
            compliance_badge=badge,
            target_kind="cipher_policy",
            canonical_digest=canon_dig,
            algorithm_assessments=tuple(assessments),
            findings=tuple(findings),
            reason=(
                f"Symmetric/hash policy posture: {posture} "
                f"({len(assessments)} primitive(s) evaluated)"
            ),
        )

    # Case B: Standalone RFC 7517 / RFC 9864 JWKS document (`{"keys": [...]}`)
    if is_jwks_doc:
        canon_dig = hashlib.sha256(jcs_canonicalize_bytes(obj)).hexdigest()
        keys_list = obj.get("keys") or []
        has_rsa = False
        has_ecc = False
        has_valid_pqc = False
        has_invalid_key = False

        for k_idx, jwk_item in enumerate(keys_list):
            surf = f"keys[{k_idx}]"
            if not isinstance(jwk_item, Mapping):
                continue
            kty = str(jwk_item.get("kty") or "").strip().upper()
            alg = str(jwk_item.get("alg") or "").strip()
            crv = str(jwk_item.get("crv") or "").strip()
            label = alg or crv or kty or "UNKNOWN"
            norm_upper = label.upper()

            if kty == "RSA" or norm_upper in _RSA_SHOR_ALGS:
                has_rsa = True
                assessments.append(
                    PQCAlgorithmAssessment(
                        surface=surf,
                        algorithm=label,
                        classification="QUANTUM_VULNERABLE",
                        cryptographically_verified=False,
                        verification_status="JWK_KEY_INSPECTED",
                        quantum_attack_model=(
                            "Shor's factoring algorithm via Magic State Cultivation + Yoked "
                            "Surface Codes (<1,000,000 noisy physical qubits, ~5 days)."
                        ),
                        reference="Craig Gidney, arXiv:2505.15917 (2025); NIST IR 8547",
                    )
                )
                findings.append(
                    A2AFinding(
                        vector="A2A-PQC",
                        code="PQC_RSA_SHOR_GIDNEY_2025",
                        severity="HIGH",
                        field=surf,
                        detail=(
                            f"JWKS key {surf} ({label}) uses RSA, factorable by <1,000,000 noisy "
                            "physical qubits (~5 days, Gidney arXiv:2505.15917); migrate to "
                            "Dual Hybrid Ed25519 + SLH-DSA-SHA2-128f / ML-DSA."
                        ),
                    )
                )
            elif norm_upper in _NIST_PQC_SIG_ALGS or kty == "AKP":
                if alg == SLH_DSA_SHA2_128F_ALG:
                    pk_b, pk_st = extract_slh_dsa_pk_from_jwk(jwk_item)
                    if pk_b is not None:
                        has_valid_pqc = True
                        assessments.append(
                            PQCAlgorithmAssessment(
                                surface=surf,
                                algorithm=SLH_DSA_SHA2_128F_ALG,
                                classification="QUANTUM_SAFE_PQC",
                                cryptographically_verified=True,
                                verification_status="VALID_FIPS_205_32B_PK",
                                quantum_attack_model=(
                                    "Stateless hash-based signature security reducible solely to "
                                    "SHA-256 preimage/second-preimage resistance (NIST FIPS 205)."
                                ),
                                reference="NIST FIPS 205 (SLH-DSA-SHA2-128f); EU NIS2 Art. 21",
                            )
                        )
                    else:
                        has_invalid_key = True
                        findings.append(
                            A2AFinding(
                                vector="A2A-PQC",
                                code="PQC_INVALID_JWK_MATERIAL",
                                severity="CRITICAL",
                                field=surf,
                                detail=f"Invalid SLH-DSA-SHA2-128f JWK in {surf}: {pk_st}",
                            )
                        )
                else:
                    has_valid_pqc = True
                    assessments.append(
                        PQCAlgorithmAssessment(
                            surface=surf,
                            algorithm=label,
                            classification="QUANTUM_SAFE_PQC",
                            cryptographically_verified=False,
                            verification_status="JWK_PQC_DECLARED",
                            quantum_attack_model="NIST FIPS 204 / FIPS 205 Post-Quantum Signature.",
                            reference="NIST FIPS 204 / FIPS 205; CNSA 2.0",
                        )
                    )
            elif kty in {"OKP", "EC"} or norm_upper in _CLASSICAL_ECC_ALGS:
                has_ecc = True
                assessments.append(
                    PQCAlgorithmAssessment(
                        surface=surf,
                        algorithm=label,
                        classification="QUANTUM_VULNERABLE_CLASSICAL_ONLY",
                        cryptographically_verified=False,
                        verification_status="JWK_KEY_INSPECTED",
                        quantum_attack_model=(
                            "Shor discrete logarithm on elliptic curves (Roetteler et al., "
                            "ASIACRYPT 2017 + magic-state cultivation scaling)."
                        ),
                        reference="Roetteler et al. (2017); EU NIS2 PQC Transition Roadmap",
                    )
                )

        if has_ecc and not has_valid_pqc:
            findings.append(
                A2AFinding(
                    vector="A2A-PQC",
                    code="PQC_CLASSICAL_ECC_STANDALONE",
                    severity="MEDIUM",
                    field="keys",
                    detail=(
                        "JWKS publishes classical ECC/Ed25519 keys without a paired NIST FIPS 205 "
                        "(SLH-DSA-SHA2-128f) or FIPS 204 (ML-DSA) post-quantum verification key."
                    ),
                )
            )
        if not keys_list:
            findings.append(
                A2AFinding(
                    vector="A2A-PQC",
                    code="PQC_EMPTY_JWKS",
                    severity="HIGH",
                    field="keys",
                    detail="JWKS contains an empty 'keys' array.",
                )
            )

        if has_invalid_key:
            posture = "VERIFICATION_FAILED"
        elif has_rsa:
            posture = "QUANTUM_VULNERABLE"
        elif has_valid_pqc and has_ecc:
            posture = "QUANTUM_SAFE_HYBRID"
        elif has_valid_pqc:
            posture = "QUANTUM_SAFE_PURE_PQC"
        elif has_ecc:
            posture = "QUANTUM_VULNERABLE_CLASSICAL_ONLY"
        else:
            posture = "UNSIGNED"

        nis2_ready = posture in {"QUANTUM_SAFE_HYBRID", "QUANTUM_SAFE_PURE_PQC"} and not findings
        passed = nis2_ready
        badge = (
            "NIST FIPS 205 + EU NIS2 Ready"
            if nis2_ready
            else f"Post-Quantum Migration Needed ({posture})"
        )
        return PQCReadinessReport(
            passed=passed,
            decision=_decision_from_findings(findings),
            pqc_posture=posture,
            nis2_cnsa2_ready=nis2_ready,
            compliance_badge=badge,
            target_kind="jwks",
            canonical_digest=canon_dig,
            algorithm_assessments=tuple(assessments),
            findings=tuple(findings),
            reason=f"JWKS PQC readiness posture: {posture} ({len(keys_list)} key(s) inspected)",
        )

    # Case C: A2A v1.0.1 `AgentCard` JCS + JWS Post-Quantum Audit
    canon_dig = compute_agent_card_digest(obj, include_signatures=True)
    unsigned_jcs = jcs_canonicalize_bytes(
        canonical_agent_card_payload(obj, include_signatures=False)
    )
    expected_payload_b64 = _b64url_encode(unsigned_jcs)

    raw_sigs = obj.get("signatures")
    if not isinstance(raw_sigs, list) or len(raw_sigs) == 0:
        findings.append(
            A2AFinding(
                vector="A2A-PQC",
                code="PQC_UNSIGNED_AGENT_CARD",
                severity="HIGH",
                field="signatures",
                detail=(
                    "AgentCard carries no JWS signatures; sign with Dual Hybrid EdDSA + "
                    "SLH-DSA-SHA2-128f over RFC 8785 JCS."
                ),
            )
        )
        return PQCReadinessReport(
            passed=False,
            decision="denied",
            pqc_posture="UNSIGNED",
            nis2_cnsa2_ready=False,
            compliance_badge="Unsigned AgentCard (Not PQC Ready)",
            target_kind="agent_card",
            canonical_digest=canon_dig,
            algorithm_assessments=tuple(assessments),
            findings=tuple(findings),
            reason="AgentCard has no JWS signatures",
        )

    has_rsa_sig = False
    has_classical_ecc_sig = False
    classical_ecc_failed = False
    has_verified_pqc_sig = False
    has_declared_other_pqc = False
    has_sig_failure = False

    for idx, entry in enumerate(raw_sigs):
        surf = f"signatures[{idx}]"
        protected_b64, embedded_payload_b64, sig_b64, unprotected, p_finds = _parse_jws_entry(
            entry, idx
        )
        if protected_b64 is None or sig_b64 is None:
            has_sig_failure = True
            findings.extend(p_finds)
            continue

        try:
            hdr = json.loads(_b64url_decode(protected_b64).decode("utf-8"))
        except Exception as exc:
            has_sig_failure = True
            findings.append(
                A2AFinding(
                    vector="A2A-PQC",
                    code="PQC_INVALID_JWS_HEADER",
                    severity="CRITICAL",
                    field=f"{surf}.protected",
                    detail=f"Malformed JWS protected header: {exc}",
                )
            )
            continue

        if not isinstance(hdr, Mapping):
            has_sig_failure = True
            continue

        alg = str(hdr.get("alg") or "").strip()
        alg_upper = alg.upper()
        kid = str(hdr.get("kid") or (unprotected.get("kid") if unprotected else "") or "").strip()

        # Verify embedded payload parity against JCS(card_without_signatures) when present
        payload_seg = expected_payload_b64
        if embedded_payload_b64 is not None:
            try:
                emb_parsed = json.loads(_b64url_decode(embedded_payload_b64).decode("utf-8"))
                if not hmac.compare_digest(jcs_canonicalize_bytes(emb_parsed), unsigned_jcs):
                    has_sig_failure = True
                    findings.append(
                        A2AFinding(
                            vector="A2A-PQC",
                            code="PQC_JCS_PAYLOAD_MISMATCH",
                            severity="CRITICAL",
                            field=f"{surf}.payload",
                            detail="Embedded JWS payload does not match RFC 8785 JCS AgentCard.",
                        )
                    )
                    continue
                payload_seg = embedded_payload_b64
            except Exception as exc:
                has_sig_failure = True
                findings.append(
                    A2AFinding(
                        vector="A2A-PQC",
                        code="PQC_INVALID_JWS_PAYLOAD",
                        severity="CRITICAL",
                        field=f"{surf}.payload",
                        detail=f"Invalid embedded JWS payload: {exc}",
                    )
                )
                continue

        exp_val = hdr.get("exp")
        if isinstance(exp_val, int) and not isinstance(exp_val, bool) and now > exp_val:
            has_sig_failure = True
            findings.append(
                A2AFinding(
                    vector="A2A-PQC",
                    code="PQC_SIGNATURE_EXPIRED",
                    severity="HIGH",
                    field=f"{surf}.protected.exp",
                    detail=f"Signature expired (exp={exp_val} < now={now}).",
                )
            )
            continue

        signing_input = f"{protected_b64}.{payload_seg}".encode("ascii")

        # 1. RSA family (RS256 / PS256 / etc.) -> Gidney 2025 QUANTUM_VULNERABLE (HIGH)
        if alg_upper in _RSA_SHOR_ALGS:
            has_rsa_sig = True
            assessments.append(
                PQCAlgorithmAssessment(
                    surface=surf,
                    algorithm=alg,
                    classification="QUANTUM_VULNERABLE",
                    cryptographically_verified=False,
                    verification_status="SHOR_VULNERABLE_RSA",
                    quantum_attack_model=(
                        "RSA-2048 factored by <1,000,000 noisy physical qubits in ~5 days via "
                        "Magic State Cultivation + Yoked Surface Codes."
                    ),
                    reference="Craig Gidney, arXiv:2505.15917 (2025); NIST CNSA 2.0",
                )
            )
            findings.append(
                A2AFinding(
                    vector="A2A-PQC",
                    code="PQC_RSA_SHOR_GIDNEY_2025",
                    severity="HIGH",
                    field=f"{surf}.protected.alg",
                    detail=(
                        f"AgentCard signature {surf} uses {alg!r} (RSA), broken by <1,000,000 "
                        "noisy physical qubits (~5 days, Gidney arXiv:2505.15917); replace with "
                        "Dual Hybrid EdDSA + SLH-DSA-SHA2-128f."
                    ),
                )
            )
            continue

        # 2. NIST FIPS 205 SLH-DSA-SHA2-128f -> 100% pure-stdlib cryptographic verification!
        if alg == SLH_DSA_SHA2_128F_ALG:
            try:
                sig_raw = _b64url_decode(sig_b64)
            except ValueError as exc:
                has_sig_failure = True
                findings.append(
                    A2AFinding(
                        vector="A2A-PQC",
                        code="PQC_SIGNATURE_VERIFICATION_FAILED",
                        severity="CRITICAL",
                        field=f"{surf}.signature",
                        detail=f"Malformed base64url SLH-DSA-SHA2-128f signature: {exc}",
                    )
                )
                continue

            if jwks_obj is None:
                if require_crypto_verification:
                    has_sig_failure = True
                    findings.append(
                        A2AFinding(
                            vector="A2A-PQC",
                            code="PQC_MISSING_JWKS_FOR_VERIFICATION",
                            severity="HIGH",
                            field=surf,
                            detail=(
                                "Supply jwks.json to cryptographically verify SLH-DSA-SHA2-128f "
                                "signature (or set require_crypto_verification=False)."
                            ),
                        )
                    )
                assessments.append(
                    PQCAlgorithmAssessment(
                        surface=surf,
                        algorithm=alg,
                        classification="QUANTUM_SAFE_PQC",
                        cryptographically_verified=False,
                        verification_status="STRUCTURALLY_VALID_NO_JWKS",
                        quantum_attack_model=(
                            "NIST FIPS 205 stateless hash-based signature (SHA-256 Category 1)."
                        ),
                        reference="NIST FIPS 205; EU NIS2 Art. 21(2)(h)",
                    )
                )
                continue

            jwk_entry = _select_jwk_by_kid(jwks_obj, kid)
            if jwk_entry is None:
                has_sig_failure = True
                findings.append(
                    A2AFinding(
                        vector="A2A-PQC",
                        code="PQC_SIGNATURE_VERIFICATION_FAILED",
                        severity="CRITICAL",
                        field=f"{surf}.protected.kid",
                        detail=f"Unknown SLH-DSA-SHA2-128f kid={kid!r} in JWKS.",
                    )
                )
                continue

            pk_raw, pk_err = extract_slh_dsa_pk_from_jwk(jwk_entry)
            if pk_raw is None:
                has_sig_failure = True
                findings.append(
                    A2AFinding(
                        vector="A2A-PQC",
                        code="PQC_SIGNATURE_VERIFICATION_FAILED",
                        severity="CRITICAL",
                        field=f"{surf}.protected.kid",
                        detail=f"Invalid SLH-DSA-SHA2-128f JWK ({pk_err}).",
                    )
                )
                continue

            if slh_dsa_sha2_128f_verify(signing_input, sig_raw, pk_raw, ctx=b""):
                has_verified_pqc_sig = True
                assessments.append(
                    PQCAlgorithmAssessment(
                        surface=surf,
                        algorithm=alg,
                        classification="QUANTUM_SAFE_PQC",
                        cryptographically_verified=True,
                        verification_status="VERIFIED_SLH_DSA",
                        quantum_attack_model=(
                            "EUF-CMA stateless hash-based signature reducible strictly to "
                            "SHA-256 preimage/second-preimage resistance (128-bit PQ security)."
                        ),
                        reference="NIST FIPS 205 (SLH-DSA-SHA2-128f); EU NIS2; NIST CNSA 2.0",
                    )
                )
            else:
                has_sig_failure = True
                assessments.append(
                    PQCAlgorithmAssessment(
                        surface=surf,
                        algorithm=alg,
                        classification="QUANTUM_SAFE_PQC",
                        cryptographically_verified=False,
                        verification_status="FAILED",
                        quantum_attack_model="NIST FIPS 205 SLH-DSA-SHA2-128f verification failed.",
                        reference="NIST FIPS 205",
                    )
                )
                findings.append(
                    A2AFinding(
                        vector="A2A-PQC",
                        code="PQC_SIGNATURE_VERIFICATION_FAILED",
                        severity="CRITICAL",
                        field=f"{surf}.signature",
                        detail=(
                            "SLH-DSA-SHA2-128f cryptographic verification failed over RFC 8785 "
                            "JCS AgentCard payload."
                        ),
                    )
                )
            continue

        # 3. Other NIST FIPS 204 / 205 PQC identifiers (e.g. ML-DSA-65 / ML-DSA-87)
        if alg_upper in _NIST_PQC_SIG_ALGS:
            has_declared_other_pqc = True
            assessments.append(
                PQCAlgorithmAssessment(
                    surface=surf,
                    algorithm=alg,
                    classification="QUANTUM_SAFE_PQC",
                    cryptographically_verified=False,
                    verification_status="DECLARED_PQC_UNVERIFIED_STDLIB",
                    quantum_attack_model="NIST FIPS 204 / FIPS 205 Post-Quantum Signature.",
                    reference="NIST FIPS 204 / FIPS 205; CNSA 2.0",
                )
            )
            if require_crypto_verification:
                findings.append(
                    A2AFinding(
                        vector="A2A-PQC",
                        code="PQC_STDLIB_VERIFIER_REQUIRES_SLH_DSA_128F",
                        severity="MEDIUM",
                        field=f"{surf}.protected.alg",
                        detail=(
                            f"Algorithm {alg!r} is declared, but zero-dependency stdlib "
                            "cryptographic verification requires 'SLH-DSA-SHA2-128f'."
                        ),
                    )
                )
            continue

        # 4. Classical Elliptic Curve (`EdDSA`, `ES256`, `ES384`, `ES512`, `ES256K`)
        if alg_upper in _CLASSICAL_ECC_ALGS:
            has_classical_ecc_sig = True
            c_verified = False
            v_status = "STRUCTURALLY_VALID"
            try:
                sig_raw_ecc = _b64url_decode(sig_b64)
            except ValueError as exc:
                classical_ecc_failed = True
                has_sig_failure = True
                findings.append(
                    A2AFinding(
                        vector="A2A-PQC",
                        code="PQC_CLASSICAL_SIGNATURE_INVALID",
                        severity="CRITICAL",
                        field=f"{surf}.signature",
                        detail=f"Invalid base64url classical signature: {exc}",
                    )
                )
                continue

            if jwks_obj is not None:
                ecc_jwk = _select_jwk_by_kid(jwks_obj, kid)
                if ecc_jwk is None:
                    classical_ecc_failed = True
                    has_sig_failure = True
                    findings.append(
                        A2AFinding(
                            vector="A2A-PQC",
                            code="PQC_UNKNOWN_CLASSICAL_KID_IN_JWKS",
                            severity="CRITICAL",
                            field=f"{surf}.protected.kid",
                            detail=f"No classical JWK matching kid={kid!r} in JWKS.",
                        )
                    )
                elif alg in {"EdDSA", "ES256", "ES384", "ES512"}:
                    ok_opt, st_opt = _verify_asymmetric_optional(
                        alg,
                        signing_input,
                        sig_raw_ecc,
                        jwk_obj=ecc_jwk,
                    )
                    if ok_opt is True:
                        c_verified = True
                        v_status = st_opt
                    elif ok_opt is False:
                        classical_ecc_failed = True
                        has_sig_failure = True
                        v_status = "FAILED"
                        findings.append(
                            A2AFinding(
                                vector="A2A-PQC",
                                code="PQC_CLASSICAL_SIGNATURE_INVALID",
                                severity="CRITICAL",
                                field=f"{surf}.signature",
                                detail=f"Classical {alg} verification failed ({st_opt}).",
                            )
                        )
                    else:
                        # Optional `cryptography` absent: verify structural 64B Ed25519 + 32B OKP x
                        if alg == "EdDSA" and str(ecc_jwk.get("kty")) == "OKP":
                            try:
                                x_b = _b64url_decode(str(ecc_jwk.get("x") or ""))
                            except ValueError:
                                x_b = b""
                            if len(x_b) == 32 and len(sig_raw_ecc) == 64:
                                v_status = "STRUCTURALLY_VALID_JWK_MATCHED"
                            else:
                                classical_ecc_failed = True
                                has_sig_failure = True
                                v_status = "FAILED"
                                findings.append(
                                    A2AFinding(
                                        vector="A2A-PQC",
                                        code="PQC_CLASSICAL_SIGNATURE_INVALID",
                                        severity="CRITICAL",
                                        field=f"{surf}.signature",
                                        detail="Invalid Ed25519 JWK/signature byte lengths.",
                                    )
                                )
                        else:
                            v_status = st_opt

            assessments.append(
                PQCAlgorithmAssessment(
                    surface=surf,
                    algorithm=alg,
                    classification="QUANTUM_VULNERABLE_CLASSICAL_ONLY",
                    cryptographically_verified=c_verified,
                    verification_status=v_status,
                    quantum_attack_model=(
                        "Shor's discrete logarithm algorithm on elliptic curves (Roetteler et al. "
                        "+ cultivation scaling); safe only when paired with a NIST PQC signature."
                    ),
                    reference="Roetteler et al. (ASIACRYPT 2017); IETF Composite/Hybrid JWS",
                )
            )
            continue

        # 5. Symmetric HMAC or other algorithm on AgentCard
        sym_ass, sym_find = _classify_symmetric_or_hash(alg or "none", f"{surf}.protected.alg")
        assessments.append(sym_ass)
        if sym_find is not None:
            findings.append(sym_find)

    # Standalone classical ECC warning when NOT paired with a verified PQC signature
    if (
        has_classical_ecc_sig
        and not has_verified_pqc_sig
        and not has_declared_other_pqc
        and not has_sig_failure
    ):
        findings.append(
            A2AFinding(
                vector="A2A-PQC",
                code="PQC_CLASSICAL_ECC_STANDALONE",
                severity="MEDIUM",
                field="signatures",
                detail=(
                    "AgentCard relies on standalone classical ECC/Ed25519 signature(s) without a "
                    "paired NIST FIPS 205 (SLH-DSA-SHA2-128f) signature; vulnerable to future "
                    "FTQC forgery under EU NIS2 / NIST CNSA 2.0 transition timelines."
                ),
            )
        )

    if has_sig_failure or classical_ecc_failed:
        posture = "VERIFICATION_FAILED"
    elif has_rsa_sig:
        posture = "QUANTUM_VULNERABLE"
    elif has_verified_pqc_sig and has_classical_ecc_sig:
        posture = "QUANTUM_SAFE_HYBRID"
    elif has_verified_pqc_sig:
        posture = "QUANTUM_SAFE_PURE_PQC"
    elif has_classical_ecc_sig:
        posture = "QUANTUM_VULNERABLE_CLASSICAL_ONLY"
    elif any(a.classification == "DEGRADED" for a in assessments):
        posture = "DEGRADED"
    elif any(a.classification == "QUANTUM_SAFE_SYMMETRIC" for a in assessments):
        posture = "QUANTUM_SAFE_SYMMETRIC"
    else:
        posture = "QUANTUM_VULNERABLE"

    nis2_ready = posture in {"QUANTUM_SAFE_HYBRID", "QUANTUM_SAFE_PURE_PQC"} and not findings
    passed = nis2_ready
    if posture == "QUANTUM_SAFE_HYBRID" and passed:
        badge = "NIST FIPS 205 + EU NIS2 Ready (Dual Hybrid EdDSA + SLH-DSA-SHA2-128f)"
        reason = (
            "Verified Dual Hybrid AgentCard over RFC 8785 JCS (classical EdDSA/ECC + pure-stdlib "
            "NIST FIPS 205 SLH-DSA-SHA2-128f)"
        )
    elif posture == "QUANTUM_SAFE_PURE_PQC" and passed:
        badge = "NIST FIPS 205 + EU NIS2 Ready (SLH-DSA-SHA2-128f)"
        reason = "Verified pure-stdlib NIST FIPS 205 SLH-DSA-SHA2-128f AgentCard signature"
    else:
        badge = f"Post-Quantum Action Required ({posture})"
        reason = f"AgentCard PQC posture: {posture} ({len(findings)} finding(s))"

    return PQCReadinessReport(
        passed=passed,
        decision=_decision_from_findings(findings),
        pqc_posture=posture,
        nis2_cnsa2_ready=nis2_ready,
        compliance_badge=badge,
        target_kind="agent_card",
        canonical_digest=canon_dig,
        algorithm_assessments=tuple(assessments),
        findings=tuple(findings),
        reason=reason,
    )


__all__ = [
    "PQCPosture",
    "PQCAlgorithmAssessment",
    "PQCReadinessReport",
    "SLHDSACardVerifyResult",
    "SLHDSAKeyPair",
    "SLH_DSA_SHA2_128F_ALG",
    "SLH_DSA_SHA2_128F_PK_BYTES",
    "SLH_DSA_SHA2_128F_SIG_BYTES",
    "SLH_DSA_SHA2_128F_SK_BYTES",
    "audit_pqc_readiness",
    "build_slh_dsa_public_jwk",
    "compress_adrs_sha2",
    "extract_slh_dsa_pk_from_jwk",
    "sign_agent_card_slh_dsa",
    "slh_dsa_sha2_128f_keygen",
    "slh_dsa_sha2_128f_keygen_internal",
    "slh_dsa_sha2_128f_sign",
    "slh_dsa_sha2_128f_sign_internal",
    "slh_dsa_sha2_128f_verify",
    "slh_dsa_sha2_128f_verify_internal",
    "verify_agent_card_slh_dsa",
]
