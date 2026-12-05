"""Unit, NIST ACVP FIPS 205 bit-exactness, adversarial tamper, CLI & MCP tests for v0.8.0 PQC.

Covers:
1. Official NIST ACVP `SLH-DSA-SHA2-128f` (`FIPS 205`) bit-exact test vectors:
   - `SLH-DSA-keyGen-FIPS205` (`tcId=21`)
   - `SLH-DSA-sigGen-FIPS205` (`tcId=2` pure `ctx=b""` deterministic, `tcId=4` pure with `ctx`,
     and `tcId=319` hedged with `additionalRandomness`)
   - `SLH-DSA-sigVer-FIPS205` (`tcId=1` valid external pure & `tcId=169` modified `SIG_FORS`)
   - FIPS 205 §11.2 22-byte compressed SHA-2 address `ADRS^c` & pure-stdlib latency bounds.
2. 1-bit signature tamper rejection (`R`, `SIG_FORS`, `SIG_HT`) and 1-bit RFC 8785 JCS
   `AgentCard` payload tamper rejection + key-order invariance.
3. `audit_pqc_readiness` & `audit_agent_card` across:
   - `RS256` / `PS256` (`QUANTUM_VULNERABLE` `HIGH` per Gidney `arXiv:2505.15917`, 2025)
   - Standalone `EdDSA` / `ES256` / `ES256K` (`QUANTUM_VULNERABLE_CLASSICAL_ONLY` `MEDIUM`)
   - Grover symmetric/hash (`AES-128` / `SHA-1` `DEGRADED` vs `AES-256-GCM` / `SHA-256` / `SHA-512`
     `QUANTUM_SAFE_SYMMETRIC`)
   - Dual Hybrid `[EdDSA, SLH-DSA-SHA2-128f]` `AgentCard` + `jwks.json` (`QUANTUM_SAFE_HYBRID`,
     `audit_agent_card(..., strict_v1=True)` `VERIFIED_SLH_DSA` + `VERIFIED_EDDSA`).
4. CLI subcommands (`pqc-keygen`, `pqc-sign-card`, `pqc-verify-card`, `pqc-audit`) and
   MCP `tools/list` (`8` read-only tools) + `audit_pqc_readiness` tool #8 execution.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

import pytest

from mcp_tool_guard import (
    MCP_SECURITY_TOOLS,
    SLH_DSA_SHA2_128F_ALG,
    SLH_DSA_SHA2_128F_PK_BYTES,
    SLH_DSA_SHA2_128F_SIG_BYTES,
    SLH_DSA_SHA2_128F_SK_BYTES,
    MCPStdioServer,
    audit_agent_card,
    audit_pqc_readiness,
    build_slh_dsa_public_jwk,
    compress_adrs_sha2,
    jcs_canonicalize_bytes,
    sign_agent_card_slh_dsa,
    slh_dsa_sha2_128f_keygen,
    slh_dsa_sha2_128f_keygen_internal,
    slh_dsa_sha2_128f_sign,
    slh_dsa_sha2_128f_verify,
    slh_dsa_sha2_128f_verify_internal,
    verify_agent_card_slh_dsa,
)
from mcp_tool_guard.a2a_guard import _b64url_decode, _b64url_encode, canonical_agent_card_payload
from mcp_tool_guard.cli import main as cli_main
from mcp_tool_guard.cli import main_a2a as cli_main_a2a

_FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "nist_acvp_slh_dsa_sha2_128f.json"
_ACVP = json.loads(_FIXTURE_PATH.read_text(encoding="utf-8"))

# Deterministic test keypair from NIST ACVP keyGen tcId=21 (instant zero-keygen reuse in unit tests)
_TEST_SK = bytes.fromhex(_ACVP["keyGen_tc21"]["sk"])
_TEST_PK = bytes.fromhex(_ACVP["keyGen_tc21"]["pk"])


def _strict_v1_card(**overrides: Any) -> dict[str, Any]:
    card: dict[str, Any] = {
        "name": "pqc-hybrid-guard-agent",
        "description": "Post-Quantum Dual-Hybrid A2A v1.0.1 verification agent.",
        "version": "1.0.1",
        "supportedInterfaces": [
            {
                "url": "https://agent.khoaphan.dev/a2a",
                "protocolBinding": "HTTP+JSON",
                "protocolVersion": "1.0",
            }
        ],
        "provider": {"organization": "Khoa Phan Engineering", "url": "https://khoaphan.dev"},
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "extendedAgentCard": False,
        },
        "securitySchemes": {
            "bearer": {
                "httpAuthSecurityScheme": {
                    "scheme": "Bearer",
                    "bearerFormat": "JWT",
                }
            }
        },
        "securityRequirements": [{"schemes": {"bearer": {"list": ["a2a:invoke"]}}}],
        "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"],
        "skills": [
            {
                "id": "pqc-verify",
                "name": "PQC Readiness Verification",
                "description": "Verify NIST FIPS 205 SLH-DSA-SHA2-128f Dual-Hybrid AgentCards.",
                "tags": ["security", "pqc", "fips-205"],
                "examples": ["Verify hybrid agent card signature."],
            }
        ],
    }
    card.update(overrides)
    return card


def _make_fake_or_real_ed25519_sig_and_jwk(
    card: dict[str, Any],
    kid: str = "ed25519-2026-01",
) -> tuple[dict[str, Any], dict[str, Any], bool]:
    """Sign card with real Ed25519 if `cryptography` is installed, else structural 64B Ed25519."""
    unsigned = canonical_agent_card_payload(card, include_signatures=False)
    payload_b64 = _b64url_encode(jcs_canonicalize_bytes(unsigned))
    hdr = {
        "alg": "EdDSA",
        "typ": "JOSE",
        "kid": kid,
        "cty": "application/a2a-agent-card+json",
    }
    protected_b64 = _b64url_encode(jcs_canonicalize_bytes(hdr))
    signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")

    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519

        priv = ed25519.Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"pqc1-ed").digest())
        pub_raw = priv.public_key().public_bytes_raw()
        sig_raw = priv.sign(signing_input)
        has_crypto = True
    except ImportError:
        pub_raw = hashlib.sha256(b"pqc1-ed-pub").digest()
        sig_raw = hashlib.sha512(signing_input).digest()
        has_crypto = False

    sig_entry = {
        "protected": protected_b64,
        "signature": _b64url_encode(sig_raw),
        "header": {"kid": kid},
    }
    ed_jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "use": "sig",
        "alg": "EdDSA",
        "kid": kid,
        "x": _b64url_encode(pub_raw),
    }
    out = canonical_agent_card_payload(card, include_signatures=True)
    out["signatures"] = [sig_entry]
    return out, ed_jwk, has_crypto


# ─── 1. Official NIST ACVP FIPS 205 Vectors & Compressed ADRS^c ───────────────


def test_fips205_compressed_adrs_sha2_22_bytes() -> None:
    adrs = bytearray(32)
    adrs[3] = 21  # layer = 21
    adrs[8:16] = (0x0123456789ABCDEF).to_bytes(8, "big")
    adrs[19] = 5  # WOTS_PRF
    adrs[20:24] = (7).to_bytes(4, "big")
    adrs[24:28] = (34).to_bytes(4, "big")
    adrs[28:32] = (0).to_bytes(4, "big")

    adrs_c = compress_adrs_sha2(adrs)
    assert len(adrs_c) == 22
    assert adrs_c[0] == 21
    assert adrs_c[1:9] == bytes.fromhex("0123456789ABCDEF")
    assert adrs_c[9] == 5
    assert int.from_bytes(adrs_c[10:14], "big") == 7
    assert int.from_bytes(adrs_c[14:18], "big") == 34
    assert int.from_bytes(adrs_c[18:22], "big") == 0


def test_nist_acvp_fips205_slh_dsa_sha2_128f_keygen_and_siggen_bit_exact() -> None:
    # 1. Official NIST ACVP SLH-DSA-keyGen-FIPS205 (tgId=3, tcId=21)
    kg = _ACVP["keyGen_tc21"]
    kp = slh_dsa_sha2_128f_keygen_internal(
        bytes.fromhex(kg["skSeed"]),
        bytes.fromhex(kg["skPrf"]),
        bytes.fromhex(kg["pkSeed"]),
    )
    assert len(kp.public_key) == SLH_DSA_SHA2_128F_PK_BYTES == 32
    assert len(kp.secret_key) == SLH_DSA_SHA2_128F_SK_BYTES == 64
    assert kp.pk.hex().upper() == kg["pk"]
    assert kp.sk.hex().upper() == kg["sk"]

    # Combined 48-byte seed entrypoint produces identical keypair
    kp_48 = slh_dsa_sha2_128f_keygen(
        bytes.fromhex(kg["skSeed"] + kg["skPrf"] + kg["pkSeed"])
    )
    assert kp_48 == kp

    # 2. Official NIST ACVP SLH-DSA-sigGen-FIPS205 (tcId=2, pure mode ctx=b"", deterministic)
    v_empty_ctx = _ACVP["sigGen_pure_empty_ctx_det_tc2"]
    sig_tc2 = slh_dsa_sha2_128f_sign(
        bytes.fromhex(v_empty_ctx["message"]),
        bytes.fromhex(v_empty_ctx["sk"]),
        ctx=b"",
        deterministic=True,
    )
    assert len(sig_tc2) == SLH_DSA_SHA2_128F_SIG_BYTES == 17088
    assert sig_tc2.hex().upper() == v_empty_ctx["signature"]
    assert (
        slh_dsa_sha2_128f_verify(
            bytes.fromhex(v_empty_ctx["message"]),
            sig_tc2,
            bytes.fromhex(v_empty_ctx["pk"]),
            ctx=b"",
        )
        is True
    )

    # 3. Official NIST ACVP SLH-DSA-sigGen-FIPS205 (tcId=4, pure mode non-empty ctx, deterministic)
    v_ctx = _ACVP["sigGen_pure_ctx_det_tc4"]
    ctx_4 = bytes.fromhex(v_ctx["context"])
    msg_4 = bytes.fromhex(v_ctx["message"])
    sig_tc4 = slh_dsa_sha2_128f_sign(
        msg_4,
        bytes.fromhex(v_ctx["sk"]),
        ctx=ctx_4,
        deterministic=True,
    )
    assert sig_tc4.hex().upper() == v_ctx["signature"]
    assert slh_dsa_sha2_128f_verify(msg_4, sig_tc4, bytes.fromhex(v_ctx["pk"]), ctx=ctx_4) is True
    # Wrong context MUST fail verification
    assert slh_dsa_sha2_128f_verify(msg_4, sig_tc4, bytes.fromhex(v_ctx["pk"]), ctx=b"") is False

    # 4. Official NIST ACVP SLH-DSA-sigGen-FIPS205 (tcId=319, hedged mode with addrnd)
    v_hedged = _ACVP["sigGen_pure_hedged_tc319"]
    sig_tc319 = slh_dsa_sha2_128f_sign(
        bytes.fromhex(v_hedged["message"]),
        bytes.fromhex(v_hedged["sk"]),
        ctx=bytes.fromhex(v_hedged["context"]),
        addrnd=bytes.fromhex(v_hedged["additionalRandomness"]),
    )
    assert sig_tc319.hex().upper() == v_hedged["signature"]

    # 5. Official NIST ACVP SLH-DSA-sigVer-FIPS205 (tcId=1 valid & tcId=169 tampered SIG_FORS)
    sv_ok = _ACVP["sigVer_pure_valid_tc1"]
    assert (
        slh_dsa_sha2_128f_verify(
            bytes.fromhex(sv_ok["message"]),
            bytes.fromhex(sv_ok["signature"]),
            bytes.fromhex(sv_ok["pk"]),
            ctx=bytes.fromhex(sv_ok["context"]),
        )
        is True
    )
    sv_bad = _ACVP["sigVer_internal_tampered_tc169"]
    assert (
        slh_dsa_sha2_128f_verify_internal(
            bytes.fromhex(sv_bad["message"]),
            bytes.fromhex(sv_bad["signature"]),
            bytes.fromhex(sv_bad["pk"]),
        )
        is False
    )


def test_slh_dsa_sha2_128f_latency_and_1bit_tamper_rejection() -> None:
    msg = b"A2A-v1.0.1-JCS-PQC-benchmark-payload"
    # Warm & measure best of 3 runs
    best_sign_ms = float("inf")
    sig = b""
    for _ in range(3):
        t0 = time.perf_counter()
        sig = slh_dsa_sha2_128f_sign(msg, _TEST_SK, deterministic=True)
        dt = (time.perf_counter() - t0) * 1000.0
        if dt < best_sign_ms:
            best_sign_ms = dt

    best_ver_ms = float("inf")
    for _ in range(5):
        t0 = time.perf_counter()
        assert slh_dsa_sha2_128f_verify(msg, sig, _TEST_PK) is True
        dt = (time.perf_counter() - t0) * 1000.0
        if dt < best_ver_ms:
            best_ver_ms = dt

    assert best_ver_ms < 25.0, f"Verification exceeded latency ceiling: {best_ver_ms:.2f}ms"
    assert best_sign_ms < 300.0, f"Signing exceeded CI ceiling: {best_sign_ms:.2f}ms"

    # Flip 1 bit in R (byte 0), SIG_FORS (byte 600), and SIG_HT (last byte)
    for pos in (0, 600, len(sig) - 1):
        mutated = bytearray(sig)
        mutated[pos] ^= 0x01
        assert slh_dsa_sha2_128f_verify(msg, bytes(mutated), _TEST_PK) is False

    # Flip 1 bit in message
    assert slh_dsa_sha2_128f_verify(b"B2A-v1.0.1-JCS-PQC-benchmark-payload", sig, _TEST_PK) is False

    # Context > 255 bytes rejected per FIPS 205 Algorithm 22 & 24
    with pytest.raises(ValueError, match="255"):
        slh_dsa_sha2_128f_sign(msg, _TEST_SK, ctx=b"x" * 256)
    assert slh_dsa_sha2_128f_verify(msg, sig, _TEST_PK, ctx=b"x" * 256) is False


# ─── 2. AgentCard JCS Signing, 1-Bit Payload Tamper & Dual-Hybrid Audit ───────


def test_agent_card_slh_dsa_sign_verify_key_order_and_1bit_tamper() -> None:
    card = _strict_v1_card()
    kid = "khoaphan-slh-dsa-2026-01"
    signed = sign_agent_card_slh_dsa(card, _TEST_SK, kid, deterministic=True)
    jwks = {"keys": [build_slh_dsa_public_jwk(_TEST_PK, kid=kid, kty="AKP")]}

    res = verify_agent_card_slh_dsa(signed, jwks)
    assert res.verified is True
    assert res.passed is True
    assert res.status == "VERIFIED_SLH_DSA"
    assert res.algorithm == SLH_DSA_SHA2_128F_ALG
    assert res.key_id == kid

    # Reversed dictionary insertion order remains 100% valid under RFC 8785 JCS
    reversed_card = dict(reversed(list(signed.items())))
    assert verify_agent_card_slh_dsa(reversed_card, jwks).verified is True

    # 1-bit tamper in AgentCard JCS payload (mutate description by 1 bit: '.' -> '/')
    tampered_payload_card = dict(signed)
    tampered_payload_card["description"] = (
        "Post-Quantum Dual-Hybrid A2A v1.0.1 verification agent/"
    )
    res_bad_payload = verify_agent_card_slh_dsa(tampered_payload_card, jwks)
    assert res_bad_payload.verified is False
    assert res_bad_payload.status == "FAILED"

    audit_bad_payload = audit_agent_card(tampered_payload_card, jwks=jwks, strict_v1=True)
    assert audit_bad_payload.passed is False
    assert audit_bad_payload.signature_checks[0].status == "FAILED"

    # 1-bit tamper in base64url SLH-DSA signature bytes
    raw_sig = bytearray(_b64url_decode(signed["signatures"][0]["signature"]))
    raw_sig[1024] ^= 0x04
    tampered_sig_card = json.loads(json.dumps(signed))
    tampered_sig_card["signatures"][0]["signature"] = _b64url_encode(bytes(raw_sig))
    res_bad_sig = verify_agent_card_slh_dsa(tampered_sig_card, jwks)
    assert res_bad_sig.verified is False
    assert res_bad_sig.status == "FAILED"


# ─── 3. Post-Quantum Readiness Auditor (`audit_pqc_readiness`) ────────────────


def test_audit_pqc_readiness_rs256_eddsa_grover_and_dual_hybrid() -> None:
    # A. RS256 (RSA-2048) -> QUANTUM_VULNERABLE (HIGH, Gidney arXiv:2505.15917)
    rsa_hdr = _b64url_encode(
        jcs_canonicalize_bytes({"alg": "RS256", "typ": "JOSE", "kid": "rsa-k1"})
    )
    rsa_card = _strict_v1_card(
        signatures=[{"protected": rsa_hdr, "signature": _b64url_encode(b"\x11" * 256)}]
    )
    rep_rsa = audit_pqc_readiness(rsa_card, require_crypto_verification=False)
    assert rep_rsa.pqc_posture == "QUANTUM_VULNERABLE"
    assert rep_rsa.passed is False
    assert rep_rsa.decision == "denied"
    assert any(
        f.code == "PQC_RSA_SHOR_GIDNEY_2025" and f.severity == "HIGH" for f in rep_rsa.findings
    )

    # B. Standalone EdDSA (Ed25519) -> QUANTUM_VULNERABLE_CLASSICAL_ONLY (MEDIUM)
    ed_card, ed_jwk, has_crypto = _make_fake_or_real_ed25519_sig_and_jwk(_strict_v1_card())
    rep_ed = audit_pqc_readiness(ed_card, jwks={"keys": [ed_jwk]})
    assert rep_ed.pqc_posture == "QUANTUM_VULNERABLE_CLASSICAL_ONLY"
    assert rep_ed.passed is False
    assert rep_ed.decision == "human_review"
    assert any(
        f.code == "PQC_CLASSICAL_ECC_STANDALONE" and f.severity == "MEDIUM"
        for f in rep_ed.findings
    )

    # C. Grover symmetric/hash bounds: AES-128 / SHA-1 vs AES-256-GCM / SHA-256 / SHA-512
    rep_sym_ok = audit_pqc_readiness(
        {"symmetric_algorithms": ["AES-256-GCM", "SHA-256", "SHA-384", "SHA-512"]}
    )
    assert rep_sym_ok.pqc_posture == "QUANTUM_SAFE_SYMMETRIC"
    assert rep_sym_ok.passed is True
    assert rep_sym_ok.decision == "allowed"

    rep_sym_deg = audit_pqc_readiness({"symmetric_algorithms": ["AES-128"]})
    assert rep_sym_deg.pqc_posture == "DEGRADED"
    assert rep_sym_deg.passed is False
    assert rep_sym_deg.decision == "human_review"

    rep_sha1 = audit_pqc_readiness({"symmetric_algorithms": ["SHA-1"]})
    assert rep_sha1.pqc_posture == "QUANTUM_VULNERABLE"
    assert rep_sha1.passed is False
    assert rep_sha1.decision == "denied"

    # D. Dual Hybrid [EdDSA, SLH-DSA-SHA2-128f] AgentCard + JWKS -> QUANTUM_SAFE_HYBRID!
    pqc_kid = "pqc-slh-dsa-2026-01"
    hybrid_card = sign_agent_card_slh_dsa(ed_card, _TEST_SK, pqc_kid, deterministic=True)
    assert len(hybrid_card["signatures"]) == 2
    hybrid_jwks = {
        "keys": [
            ed_jwk,
            build_slh_dsa_public_jwk(_TEST_PK, kid=pqc_kid, kty="AKP"),
        ]
    }

    rep_hyb = audit_pqc_readiness(hybrid_card, jwks=hybrid_jwks)
    assert rep_hyb.pqc_posture == "QUANTUM_SAFE_HYBRID"
    assert rep_hyb.nis2_cnsa2_ready is True
    assert rep_hyb.passed is True
    assert rep_hyb.decision == "allowed"
    assert rep_hyb.findings == ()

    # Also verify audit_agent_card(..., strict_v1=True) passes natively on Dual Hybrid card!
    card_audit = audit_agent_card(hybrid_card, jwks=hybrid_jwks, strict_v1=True)
    assert card_audit.passed is True
    statuses = [sc.status for sc in card_audit.signature_checks]
    assert statuses[1] == "VERIFIED_SLH_DSA"
    if has_crypto:
        assert statuses == ["VERIFIED_EDDSA", "VERIFIED_SLH_DSA"]

    # Also test OKP JWK variant with `x` / `pub` for SLH-DSA-SHA2-128f
    okp_jwks = {
        "keys": [
            ed_jwk,
            build_slh_dsa_public_jwk(_TEST_PK, kid=pqc_kid, kty="OKP"),
        ]
    }
    assert audit_pqc_readiness(hybrid_card, jwks=okp_jwks).pqc_posture == "QUANTUM_SAFE_HYBRID"
    assert audit_agent_card(hybrid_card, jwks=okp_jwks, strict_v1=True).passed is True


# ─── 4. CLI Subcommands & MCP Server Tool #8 (`audit_pqc_readiness`) ──────────


def test_cli_pqc_keygen_sign_verify_and_audit_end_to_end(
    tmp_path: Path, capsys: Any
) -> None:
    sk_file = tmp_path / "slh_dsa.key"
    jwks_file = tmp_path / "jwks.json"
    unsigned_file = tmp_path / "agent_card.json"
    signed_file = tmp_path / "agent_card.signed.json"
    sarif_file = tmp_path / "pqc.sarif"

    unsigned_file.write_text(json.dumps(_strict_v1_card(), indent=2), encoding="utf-8")

    seed_hex = (
        _ACVP["keyGen_tc21"]["skSeed"]
        + _ACVP["keyGen_tc21"]["skPrf"]
        + _ACVP["keyGen_tc21"]["pkSeed"]
    )
    rc_kg = cli_main(
        [
            "pqc-keygen",
            "--kid",
            "cli-pqc-k1",
            "--seed-hex",
            seed_hex,
            "--sk-out",
            str(sk_file),
            "--jwks-out",
            str(jwks_file),
            "--json",
        ]
    )
    assert rc_kg == 0
    kg_out = json.loads(capsys.readouterr().out)
    assert kg_out["algorithm"] == "SLH-DSA-SHA2-128f"
    assert sk_file.is_file() and jwks_file.is_file()

    rc_sign = cli_main(
        [
            "pqc-sign-card",
            str(unsigned_file),
            "--sk-file",
            str(sk_file),
            "--kid",
            "cli-pqc-k1",
            "--deterministic",
            "-o",
            str(signed_file),
            "--json",
        ]
    )
    assert rc_sign == 0
    capsys.readouterr()

    rc_ver = cli_main_a2a(
        ["pqc-verify-card", str(signed_file), "--jwks", str(jwks_file), "--json"]
    )
    assert rc_ver == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["verified"] is True
    assert ver_out["status"] == "VERIFIED_SLH_DSA"

    rc_aud = cli_main(
        [
            "pqc-audit",
            str(signed_file),
            "--jwks",
            str(jwks_file),
            "--sarif-out",
            str(sarif_file),
            "--json",
        ]
    )
    assert rc_aud == 0
    aud_out = json.loads(capsys.readouterr().out)
    assert aud_out["pqc_posture"] == "QUANTUM_SAFE_PURE_PQC"
    assert aud_out["passed"] is True
    assert sarif_file.is_file()

    # Standalone JWKS audit via CLI
    rc_jwks_aud = cli_main_a2a(["pqc-audit", str(jwks_file), "--json"])
    assert rc_jwks_aud == 0
    jwks_aud_out = json.loads(capsys.readouterr().out)
    assert jwks_aud_out["pqc_posture"] == "QUANTUM_SAFE_PURE_PQC"


def test_mcp_server_tool_8_audit_pqc_readiness_and_sarif_export() -> None:
    srv = MCPStdioServer()
    list_resp = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert list_resp is not None
    tools = list_resp["result"]["tools"]
    assert len(tools) == 8
    assert len(MCP_SECURITY_TOOLS) == 8

    tool_8 = tools[7]
    assert tool_8["name"] == "audit_pqc_readiness"
    assert tool_8["annotations"] == {
        "title": "NIST FIPS 205 SLH-DSA & Post-Quantum Readiness Auditor",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }

    ed_card, ed_jwk, _ = _make_fake_or_real_ed25519_sig_and_jwk(_strict_v1_card())
    hybrid_card = sign_agent_card_slh_dsa(
        ed_card, _TEST_SK, "mcp-slh-k1", deterministic=True
    )
    jwks = {"keys": [ed_jwk, build_slh_dsa_public_jwk(_TEST_PK, kid="mcp-slh-k1")]}

    call_resp = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "audit_pqc_readiness",
                "arguments": {
                    "card_json": json.dumps(hybrid_card),
                    "jwks_json": json.dumps(jwks),
                },
            },
        }
    )
    assert call_resp is not None
    assert call_resp["result"]["isError"] is False
    pqc_body = json.loads(call_resp["result"]["content"][0]["text"])
    assert pqc_body["tool"] == "audit_pqc_readiness"
    assert pqc_body["passed"] is True
    assert pqc_body["pqc_posture"] == "QUANTUM_SAFE_HYBRID"

    # Vulnerable RS256 card -> export_security_sarif produces SARIF v2.1.0 finding
    rsa_hdr = _b64url_encode(jcs_canonicalize_bytes({"alg": "RS256", "kid": "rsa-1"}))
    rsa_card = _strict_v1_card(
        signatures=[{"protected": rsa_hdr, "signature": _b64url_encode(b"\x22" * 256)}]
    )
    vuln_resp = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "audit_pqc_readiness",
                "arguments": {
                    "card_json": json.dumps(rsa_card),
                    "allow_unverified_signature": True,
                },
            },
        }
    )
    assert vuln_resp is not None
    vuln_text = vuln_resp["result"]["content"][0]["text"]
    sarif_resp = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "export_security_sarif",
                "arguments": {"findings_json": vuln_text},
            },
        }
    )
    assert sarif_resp is not None
    sarif_body = json.loads(sarif_resp["result"]["content"][0]["text"])
    assert sarif_body["issue_count"] == 1
    assert sarif_body["sarif"]["runs"][0]["results"][0]["ruleId"] == "PQC_RSA_SHOR_GIDNEY_2025"
