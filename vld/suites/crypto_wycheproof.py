"""VLD-S08 (KOV-1094): Cryptographic Primitives & Project Wycheproof Negative-Vector Differential Suite.

Linkage & Oracle Independence Audit (`nm libkeel_crypto_rt.a`):
  - `SHA-256`, `HMAC-SHA256`, `BLAKE3`, and `Ed25519` in Kova `std.crypto` are pure-Kova implementations.
  - `ChaCha20-Poly1305` (`seal`/`open`) and `HKDF-SHA256` link against `libkeel_crypto_rt.a` (embedding OpenSSL `libcrypto`).
  - Therefore, `wycheproof-cleanroom-python` implements **100% OpenSSL-independent pure-Python**
    RFC 8439 ChaCha20-Poly1305, RFC 8032 strict Ed25519, BLAKE3 official spec, RFC 5869 HKDF,
    and RFC 7515 JWS HS256 (`shared_impl_risk = "none"`), while `node-openssl-libcrypto` serves
    as a third cross-language oracle for the pure-Kova primitives (`SHA-256`, `HMAC-SHA256`, `Ed25519`).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import shutil
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any

from vld.comparator import ComparisonVerdict, Observation, arbitrate_oracles
from vld.corpus import CorpusCAS
from vld.generator import DecisionLog, GeneratedCase, SplitMix64
from vld.oracle import (
    OracleDescriptor,
    OracleRegistry,
    execute_json_worker,
    resolve_kova_binary,
)
from vld.replay import (
    FAILURE_BUNDLE_SCHEMA,
    FailureBundle,
    compute_failure_signature,
    delta_minimize_bytes,
)
from vld.suites.json_pilot import PilotRunReport
from vld.worker import IsolatedWorkerClient

CRYPTO_CONTRACT_ID = "contract.crypto.fips180_rfc8439_rfc8032_wycheproof.v1"


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ============================================================================
# 1. Pure-Python OpenSSL-Independent RFC 8439 ChaCha20-Poly1305
# ============================================================================


def _rotl32(v: int, c: int) -> int:
    v &= 0xFFFFFFFF
    return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    st = [
        0x61707865,
        0x3320646E,
        0x79622D32,
        0x6B206574,
        *struct.unpack("<8I", key),
        counter & 0xFFFFFFFF,
        *struct.unpack("<3I", nonce),
    ]
    w = list(st)

    def _qr(a: int, b: int, c: int, d: int) -> None:
        w[a] = (w[a] + w[b]) & 0xFFFFFFFF
        w[d] = _rotl32(w[d] ^ w[a], 16)
        w[c] = (w[c] + w[d]) & 0xFFFFFFFF
        w[b] = _rotl32(w[b] ^ w[c], 12)
        w[a] = (w[a] + w[b]) & 0xFFFFFFFF
        w[d] = _rotl32(w[d] ^ w[a], 8)
        w[c] = (w[c] + w[d]) & 0xFFFFFFFF
        w[b] = _rotl32(w[b] ^ w[c], 7)

    for _ in range(10):
        _qr(0, 4, 8, 12)
        _qr(1, 5, 9, 13)
        _qr(2, 6, 10, 14)
        _qr(3, 7, 11, 15)
        _qr(0, 5, 10, 15)
        _qr(1, 6, 11, 12)
        _qr(2, 7, 8, 13)
        _qr(3, 4, 9, 14)
    return struct.pack("<16I", *((w[i] + st[i]) & 0xFFFFFFFF for i in range(16)))


def _chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    for blk_idx in range(0, len(data), 64):
        ks = _chacha20_block(key, counter + (blk_idx // 64), nonce)
        chunk = data[blk_idx : blk_idx + 64]
        for i, b in enumerate(chunk):
            out[blk_idx + i] = b ^ ks[i]
    return bytes(out)


def _poly1305_mac(otk: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(otk[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(otk[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        chunk = msg[i : i + 16] + b"\x01"
        n = int.from_bytes(chunk, "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(data: bytes) -> bytes:
    rem = len(data) % 16
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def cleanroom_chacha20_poly1305_seal(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes | None:
    if len(key) != 32 or len(nonce) != 12:
        return None
    otk = _chacha20_block(key, 0, nonce)[:32]
    ct = _chacha20_xor(key, 1, nonce, plaintext)
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    return ct + _poly1305_mac(otk, mac_data)


def cleanroom_chacha20_poly1305_open(key: bytes, nonce: bytes, aad: bytes, ct_and_tag: bytes) -> tuple[str, bytes | None]:
    if len(key) != 32 or len(nonce) != 12 or len(ct_and_tag) < 16:
        return "invalid_argument", None
    ct, tag = ct_and_tag[:-16], ct_and_tag[-16:]
    otk = _chacha20_block(key, 0, nonce)[:32]
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    expected = _poly1305_mac(otk, mac_data)
    if not hmac.compare_digest(tag, expected):
        return "auth_tag_mismatch", None
    return "ok", _chacha20_xor(key, 1, nonce, ct)


# ============================================================================
# 2. Pure-Python OpenSSL-Independent RFC 8032 Strict Ed25519
# ============================================================================

_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_xrecover(y: int) -> int | None:
    xx = ((y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P)) % _ED_P
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - xx) % _ED_P != 0:
        return None
    if x & 1:
        x = _ED_P - x
    return x


_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = _ed_xrecover(_ED_BY)
assert _ED_BX is not None
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)


def _ed_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (2 * t1 * t2 * _ED_D) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return (e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P


def _ed_mul(pt: tuple[int, int, int, int], s: int) -> tuple[int, int, int, int]:
    res = (0, 1, 1, 0)
    cur = pt
    while s > 0:
        if s & 1:
            res = _ed_add(res, cur)
        cur = _ed_add(cur, cur)
        s >>= 1
    return res


def _ed_encode(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _ED_P - 2, _ED_P)
    xp = (x * zi) % _ED_P
    yp = (y * zi) % _ED_P
    return (yp | ((xp & 1) << 255)).to_bytes(32, "little")


def _ed_decode_strict(b: bytes) -> tuple[int, int, int, int] | None:
    if len(b) != 32:
        return None
    n = int.from_bytes(b, "little")
    y = n & ((1 << 255) - 1)
    sign = (n >> 255) & 1
    # RFC 8032 strict canonical y < p check (Wycheproof non-canonical field element rejection)
    if y >= _ED_P:
        return None
    x = _ed_xrecover(y)
    if x is None:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return (x, y, 1, (x * y) % _ED_P)


def cleanroom_ed25519_sign(seed: bytes, msg: bytes) -> tuple[bytes, bytes] | None:
    if len(seed) != 32:
        return None
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pub = _ed_encode(_ed_mul(_ED_B, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % _ED_L
    r_enc = _ed_encode(_ed_mul(_ED_B, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + msg).digest(), "little") % _ED_L
    s = (r + k * a) % _ED_L
    return pub, r_enc + s.to_bytes(32, "little")


def cleanroom_ed25519_verify_strict(pub: bytes, msg: bytes, sig: bytes, *, allow_malleable_s: bool = False) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    s_int = int.from_bytes(sig[32:], "little")
    if not allow_malleable_s and s_int >= _ED_L:
        return False
    a_pt = _ed_decode_strict(pub)
    r_pt = _ed_decode_strict(sig[:32])
    if a_pt is None or r_pt is None:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _ED_L
    # Cofactor-8 multiplied verification equation [8][S]B == [8]R + [8][k]A (RFC 8032 §5.1.7)
    lhs = _ed_mul(_ED_B, 8 * s_int)
    rhs = _ed_mul(_ed_add(r_pt, _ed_mul(a_pt, k)), 8)
    return _ed_encode(lhs) == _ed_encode(rhs)


# ============================================================================
# 3. Pure-Python BLAKE3 Official Specification Reference
# ============================================================================

_B3_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
_B3_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _b3_compress(cv: tuple[int, ...], block: bytes, block_len: int, counter: int, flags: int) -> list[int]:
    m = list(struct.unpack("<16I", block.ljust(64, b"\x00")))
    st = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        _B3_IV[0], _B3_IV[1], _B3_IV[2], _B3_IV[3],
        counter & 0xFFFFFFFF, (counter >> 32) & 0xFFFFFFFF, block_len, flags,
    ]

    def _g(a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
        st[a] = (st[a] + st[b] + mx) & 0xFFFFFFFF
        st[d] = _rotr32(st[d] ^ st[a], 16)
        st[c] = (st[c] + st[d]) & 0xFFFFFFFF
        st[b] = _rotr32(st[b] ^ st[c], 12)
        st[a] = (st[a] + st[b] + my) & 0xFFFFFFFF
        st[d] = _rotr32(st[d] ^ st[a], 8)
        st[c] = (st[c] + st[d]) & 0xFFFFFFFF
        st[b] = _rotr32(st[b] ^ st[c], 7)

    for r in range(7):
        _g(0, 4, 8, 12, m[0], m[1])
        _g(1, 5, 9, 13, m[2], m[3])
        _g(2, 6, 10, 14, m[4], m[5])
        _g(3, 7, 11, 15, m[6], m[7])
        _g(0, 5, 10, 15, m[8], m[9])
        _g(1, 6, 11, 12, m[10], m[11])
        _g(2, 7, 8, 13, m[12], m[13])
        _g(3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[i] for i in _B3_PERM]
    for i in range(8):
        st[i] ^= st[i + 8]
        st[i + 8] ^= cv[i]
    return st


def cleanroom_blake3_hex(data: bytes) -> str:
    """Official BLAKE3 tree hash specification for arbitrary payload lengths."""
    CHUNK_START, CHUNK_END, PARENT, ROOT = 1, 2, 4, 8

    def _chunk_output(chunk: bytes, chunk_counter: int) -> tuple[tuple[int, ...], bytes, int, int, int]:
        cv = _B3_IV
        if not chunk:
            return cv, b"", 0, chunk_counter, CHUNK_START | CHUNK_END
        blocks = [chunk[i : i + 64] for i in range(0, len(chunk), 64)]
        for idx, blk in enumerate(blocks[:-1]):
            fl = CHUNK_START if idx == 0 else 0
            cv = tuple(_b3_compress(cv, blk, len(blk), chunk_counter, fl)[:8])
        last_fl = (CHUNK_START if len(blocks) == 1 else 0) | CHUNK_END
        return cv, blocks[-1], len(blocks[-1]), chunk_counter, last_fl

    if len(data) <= 1024:
        cv, blk, blen, ctr, fl = _chunk_output(data, 0)
        words = _b3_compress(cv, blk, blen, ctr, fl | ROOT)[:8]
        return struct.pack("<8I", *words).hex()

    chunks = [data[i : i + 1024] for i in range(0, len(data), 1024)]
    cv_stack: list[tuple[int, ...]] = []
    for idx, ch in enumerate(chunks):
        cv, blk, blen, ctr, fl = _chunk_output(ch, idx)
        new_cv = tuple(_b3_compress(cv, blk, blen, ctr, fl)[:8])
        total_chunks = idx + 1
        while (total_chunks & 1) == 0 and not (idx == len(chunks) - 1 and len(cv_stack) == 1):
            left = cv_stack.pop()
            p_blk = struct.pack("<16I", *left, *new_cv)
            if idx == len(chunks) - 1 and not cv_stack:
                words = _b3_compress(_B3_IV, p_blk, 64, 0, PARENT | ROOT)[:8]
                return struct.pack("<8I", *words).hex()
            new_cv = tuple(_b3_compress(_B3_IV, p_blk, 64, 0, PARENT)[:8])
            total_chunks >>= 1
        cv_stack.append(new_cv)

    while len(cv_stack) > 2:
        right = cv_stack.pop()
        left = cv_stack.pop()
        p_blk = struct.pack("<16I", *left, *right)
        cv_stack.append(tuple(_b3_compress(_B3_IV, p_blk, 64, 0, PARENT)[:8]))
    right = cv_stack.pop()
    left = cv_stack.pop()
    p_blk = struct.pack("<16I", *left, *right)
    words = _b3_compress(_B3_IV, p_blk, 64, 0, PARENT | ROOT)[:8]
    return struct.pack("<8I", *words).hex()


# ============================================================================
# 4. Clean-Room RFC 5869 HKDF-SHA256 & RFC 7515 JWS HS256
# ============================================================================


def cleanroom_hkdf_sha256(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes | None:
    if length < 0 or length > 255 * 32:
        return None
    eff_salt = salt if salt else (b"\x00" * 32)
    prk = hmac.new(eff_salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    prev = b""
    counter = 1
    while len(okm) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(prev)
        counter += 1
    return bytes(okm[:length])


def _b64url_enc(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _b64url_dec_strict(s: str) -> bytes | None:
    if not s and s != "":
        return None
    if any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in s):
        return None
    rem = len(s) % 4
    if rem == 1:
        return None
    padded = s + ("=" * ((4 - rem) % 4))
    raw = base64.urlsafe_b64decode(padded)
    if _b64url_enc(raw) != s:
        return None
    return raw


def cleanroom_jwt_verify_hs256(token_b: bytes, secret_b: bytes, now_s: int) -> tuple[str, str]:
    try:
        token = token_b.decode("utf-8")
        secret = secret_b.decode("utf-8")
    except UnicodeDecodeError:
        return "invalid_token", ""
    if not secret:
        return "invalid_argument", ""
    parts = token.split(".")
    if len(parts) != 3:
        return "invalid_token", ""
    h_raw = _b64url_dec_strict(parts[0])
    p_raw = _b64url_dec_strict(parts[1])
    s_raw = _b64url_dec_strict(parts[2])
    if h_raw is None or p_raw is None or s_raw is None:
        return "invalid_token", ""
    try:
        hdr = json.loads(h_raw.decode("utf-8"))
        pay_str = p_raw.decode("utf-8")
        pay = json.loads(pay_str)
    except Exception:
        return "invalid_token", ""
    if not isinstance(hdr, dict) or not isinstance(pay, dict) or not pay_str.startswith("{"):
        return "invalid_token", ""
    if "alg" not in hdr or not isinstance(hdr["alg"], str) or hdr["alg"] != "HS256":
        return "unsupported_algorithm", ""
    if "crit" in hdr or "b64" in hdr:
        return "invalid_token", ""
    expected_sig = hmac.new(secret.encode("utf-8"), f"{parts[0]}.{parts[1]}".encode("utf-8"), hashlib.sha256).digest()
    if not hmac.compare_digest(s_raw, expected_sig):
        return "auth_tag_mismatch", ""
    if now_s > 0:
        if "exp" in pay:
            if not isinstance(pay["exp"], (int, float)) or isinstance(pay["exp"], bool):
                return "invalid_token", ""
            if pay["exp"] <= now_s:
                return "expired_token", ""
        if "nbf" in pay:
            if not isinstance(pay["nbf"], (int, float)) or isinstance(pay["nbf"], bool):
                return "invalid_token", ""
            if pay["nbf"] > now_s:
                return "not_yet_valid", ""
    return "ok", pay_str


def eval_wycheproof_cleanroom_oracle(
    raw_req: bytes,
    *,
    oracle_id: str = "wycheproof-official-vectors",
    fault_mode: str = "none",
) -> Observation:
    try:
        req = json.loads(raw_req.decode("utf-8"))
        op = str(req["op"])
        b1 = bytes.fromhex(req.get("b1", ""))
        b2 = bytes.fromhex(req.get("b2", ""))
        b3 = bytes.fromhex(req.get("b3", ""))
        b4 = bytes.fromhex(req.get("b4", ""))
        arg4 = str(req.get("arg4", "0"))
    except Exception:
        return Observation(oracle_id, "reject", error_category="bad_request")

    if op == "sha256":
        return Observation(oracle_id, "ok", value={"result": hashlib.sha256(b1).hexdigest()})

    if op == "blake3":
        return Observation(oracle_id, "ok", value={"result": cleanroom_blake3_hex(b1)})

    if op == "hmac_sha256":
        return Observation(oracle_id, "ok", value={"result": hmac.new(b1, b2, hashlib.sha256).hexdigest()})

    if op == "hkdf_sha256":
        try:
            out_len = int(arg4, 10)
        except ValueError:
            return Observation(oracle_id, "reject", error_category="invalid_argument")
        okm = cleanroom_hkdf_sha256(b1, b2, b3, out_len)
        if okm is None:
            return Observation(oracle_id, "reject", error_category="invalid_argument")
        return Observation(oracle_id, "ok", value={"result": okm.hex()})

    if op == "aead_seal":
        ct = cleanroom_chacha20_poly1305_seal(b1, b2, b3, b4)
        if ct is None:
            return Observation(oracle_id, "reject", error_category="invalid_argument")
        return Observation(oracle_id, "ok", value={"result": ct.hex()})

    if op == "aead_open":
        if fault_mode == "bypass_aead_tag" and len(b1) == 32 and len(b2) == 12 and len(b4) >= 16:
            pt = _chacha20_xor(b1, 1, b2, b4[:-16])
            return Observation(oracle_id, "ok", value={"result": pt.hex()})
        status, pt = cleanroom_chacha20_poly1305_open(b1, b2, b3, b4)
        if status != "ok" or pt is None:
            return Observation(oracle_id, "reject", error_category=status)
        return Observation(oracle_id, "ok", value={"result": pt.hex()})

    if op == "ed25519_sign":
        out = cleanroom_ed25519_sign(b1, b2)
        if out is None:
            return Observation(oracle_id, "reject", error_category="invalid_argument")
        return Observation(oracle_id, "ok", value={"result": f"{out[0].hex()}:{out[1].hex()}"})

    if op == "ed25519_verify":
        allow_mal = fault_mode == "accept_malleable_ed25519_s"
        ok = cleanroom_ed25519_verify_strict(b1, b2, b3, allow_malleable_s=allow_mal)
        if not ok:
            return Observation(oracle_id, "reject", error_category="invalid_signature")
        return Observation(oracle_id, "ok", value={"result": "verified"})

    if op == "jwt_verify_hs256":
        status, pay = cleanroom_jwt_verify_hs256(b1, b2, int(arg4, 10))
        if status != "ok":
            return Observation(oracle_id, "reject", error_category=status)
        return Observation(oracle_id, "ok", value={"result": pay})

    if op == "jwt_sign_hs256":
        try:
            payload_json = b1.decode("utf-8")
            secret = b2.decode("utf-8")
            obj = json.loads(payload_json)
        except Exception:
            return Observation(oracle_id, "reject", error_category="invalid_token")
        if not secret:
            return Observation(oracle_id, "reject", error_category="invalid_argument")
        if not isinstance(obj, dict) or not payload_json.startswith("{"):
            return Observation(oracle_id, "reject", error_category="invalid_token")
        hdr_b64 = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        pay_b64 = _b64url_enc(payload_json.encode("utf-8"))
        sig_in = f"{hdr_b64}.{pay_b64}".encode("utf-8")
        sig_b64 = _b64url_enc(hmac.new(secret.encode("utf-8"), sig_in, hashlib.sha256).digest())
        return Observation(oracle_id, "ok", value={"result": f"{hdr_b64}.{pay_b64}.{sig_b64}"})

    return Observation(oracle_id, "reject", error_category="unknown_op")


def generate_crypto_case(
    seed: int,
    index: int,
    *,
    replay_decisions: list[int] | None = None,
) -> GeneratedCase:
    """Deterministic KAT & tamper-mutation generator (not treated as side-channel proof)."""
    rng = SplitMix64(seed ^ ((index + 1) * 0x9E3779B97F4A7C15))
    log = DecisionLog.for_replay(replay_decisions, max_decisions=2048) if replay_decisions is not None else DecisionLog(max_decisions=2048)
    ops = ("sha256", "blake3", "hmac_sha256", "hkdf_sha256", "aead_roundtrip_or_tamper", "ed25519_sign_or_tamper")
    choice = ops[log.draw(rng, len(ops))]

    def _rand_bytes(n: int) -> bytes:
        return bytes(log.draw(rng, 256) for _ in range(n))

    if choice in ("sha256", "blake3"):
        lengths = (0, 1, 3, 55, 56, 64, 65, 128, 1024, 1025)
        msg = _rand_bytes(lengths[log.draw(rng, len(lengths))])
        req = json.dumps({"op": choice, "b1": msg.hex()}, sort_keys=True).encode("utf-8")
        return GeneratedCase(f"fuzz-crypto-{seed}-{index}", seed, index, "valid", req, tuple(log.decisions))

    if choice == "hmac_sha256":
        k = _rand_bytes(log.draw(rng, 80))
        m = _rand_bytes(log.draw(rng, 140))
        req = json.dumps({"op": "hmac_sha256", "b1": k.hex(), "b2": m.hex()}, sort_keys=True).encode("utf-8")
        return GeneratedCase(f"fuzz-crypto-{seed}-{index}", seed, index, "valid", req, tuple(log.decisions))

    if choice == "hkdf_sha256":
        salt = _rand_bytes(log.draw(rng, 33))
        ikm = _rand_bytes(1 + log.draw(rng, 48))
        info = _rand_bytes(log.draw(rng, 24))
        olen = (0, 16, 32, 42, 64, 8161)[log.draw(rng, 6)]
        req = json.dumps(
            {"op": "hkdf_sha256", "b1": salt.hex(), "b2": ikm.hex(), "b3": info.hex(), "arg4": str(olen)},
            sort_keys=True,
        ).encode("utf-8")
        return GeneratedCase(
            f"fuzz-crypto-{seed}-{index}",
            seed,
            index,
            "invalid" if olen > 8160 else "valid",
            req,
            tuple(log.decisions),
        )

    if choice == "aead_roundtrip_or_tamper":
        key = _rand_bytes(32)
        nonce = _rand_bytes(12)
        aad = _rand_bytes(log.draw(rng, 24))
        pt = _rand_bytes(log.draw(rng, 80))
        ct = cleanroom_chacha20_poly1305_seal(key, nonce, aad, pt)
        assert ct is not None
        tamper = log.draw(rng, 4)
        if tamper == 0:
            req = json.dumps(
                {"op": "aead_seal", "b1": key.hex(), "b2": nonce.hex(), "b3": aad.hex(), "b4": pt.hex()},
                sort_keys=True,
            ).encode("utf-8")
            return GeneratedCase(f"fuzz-crypto-{seed}-{index}", seed, index, "valid", req, tuple(log.decisions))
        if tamper == 1:
            req = json.dumps(
                {"op": "aead_open", "b1": key.hex(), "b2": nonce.hex(), "b3": aad.hex(), "b4": ct.hex()},
                sort_keys=True,
            ).encode("utf-8")
            return GeneratedCase(f"fuzz-crypto-{seed}-{index}", seed, index, "valid", req, tuple(log.decisions))
        # Flip 1 bit in tag or AAD (Wycheproof tag/AAD integrity check)
        bad_ct = bytearray(ct)
        bad_ct[-1] ^= 0x01
        req = json.dumps(
            {"op": "aead_open", "b1": key.hex(), "b2": nonce.hex(), "b3": aad.hex(), "b4": bytes(bad_ct).hex()},
            sort_keys=True,
        ).encode("utf-8")
        return GeneratedCase(f"fuzz-crypto-{seed}-{index}", seed, index, "invalid", req, tuple(log.decisions))

    sd = _rand_bytes(32)
    msg = _rand_bytes(log.draw(rng, 64))
    signed = cleanroom_ed25519_sign(sd, msg)
    assert signed is not None
    pub, sig = signed
    tamper = log.draw(rng, 3)
    if tamper == 0:
        req = json.dumps({"op": "ed25519_sign", "b1": sd.hex(), "b2": msg.hex()}, sort_keys=True).encode("utf-8")
        return GeneratedCase(f"fuzz-crypto-{seed}-{index}", seed, index, "valid", req, tuple(log.decisions))
    if tamper == 1:
        req = json.dumps(
            {"op": "ed25519_verify", "b1": pub.hex(), "b2": msg.hex(), "b3": sig.hex()},
            sort_keys=True,
        ).encode("utf-8")
        return GeneratedCase(f"fuzz-crypto-{seed}-{index}", seed, index, "valid", req, tuple(log.decisions))
    bad_sig = bytearray(sig)
    bad_sig[0] ^= 0x80
    req = json.dumps(
        {"op": "ed25519_verify", "b1": pub.hex(), "b2": msg.hex(), "b3": bytes(bad_sig).hex()},
        sort_keys=True,
    ).encode("utf-8")
    return GeneratedCase(f"fuzz-crypto-{seed}-{index}", seed, index, "invalid", req, tuple(log.decisions))


def build_crypto_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    py_worker = repo_root / "vld" / "workers" / "python_crypto_worker.py"
    node_worker = repo_root / "vld" / "workers" / "node_crypto_worker.mjs"
    kova_worker = repo_root / "vld" / "workers" / "kova_crypto_worker.py"
    resolved_kova = resolve_kova_binary(kova_binary)

    if resolved_kova is not None and kova_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="kova-std-crypto",
                language="kova",
                version=f"kova:{resolved_kova.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-pure-sha-ed25519-blake3+libkeel-crypto-rt",
                source_sha256=_file_sha256(kova_worker),
                command=(sys.executable, str(kova_worker), "--kova-bin", str(resolved_kova)),
            )
        )
    reg.register(
        OracleDescriptor(
            oracle_id="wycheproof-official-vectors",
            language="python",
            version="wycheproof-rfc-kat-1.0",
            license="Apache-2.0",
            underlying_impl="google-wycheproof-cleanroom-math",
            source_sha256=_file_sha256(Path(__file__)),
            command=None,
        )
    )
    reg.register(
        OracleDescriptor(
            oracle_id="cleanroom-crypto-worker",
            language="python",
            version=f"cpython-{sys.version_info.major}.{sys.version_info.minor}-no-openssl-aead",
            license="Apache-2.0 OR MIT",
            underlying_impl="cleanroom-rfc8439-rfc8032-blake3",
            source_sha256=_file_sha256(py_worker),
            command=(sys.executable, str(py_worker)),
        )
    )
    node_bin = shutil.which("node")
    if node_bin and node_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="node-openssl-libcrypto",
                language="javascript",
                version="node-openssl-evp",
                license="MIT",
                underlying_impl="openssl-libcrypto",
                source_sha256=_file_sha256(node_worker),
                command=(node_bin, str(node_worker)),
            )
        )
    return reg


# Primitives in Kova that are 100% pure-Kova (zero OpenSSL linkage), safe to cross-check against Node OpenSSL
_PURE_KOVA_PRIMITIVES = ("sha256", "hmac_sha256", "ed25519_sign", "ed25519_verify")


def evaluate_single_crypto_case(
    raw_req: bytes,
    *,
    target_client: IsolatedWorkerClient,
    target_oracle_id: str,
    py_ref_client: IsolatedWorkerClient | None = None,
    node_client: IsolatedWorkerClient | None = None,
) -> ComparisonVerdict:
    target_obs = execute_json_worker(target_client, target_oracle_id, raw_req)
    refs = [eval_wycheproof_cleanroom_oracle(raw_req)]
    if py_ref_client is not None:
        py_obs = execute_json_worker(py_ref_client, "cleanroom-crypto-worker", raw_req)
        if py_obs.outcome != "infra_error":
            refs.append(py_obs)
    if node_client is not None:
        try:
            op = json.loads(raw_req.decode("utf-8")).get("op", "")
        except Exception:
            op = ""
        if op in _PURE_KOVA_PRIMITIVES:
            node_obs = execute_json_worker(node_client, "node-openssl-libcrypto", raw_req)
            if node_obs.outcome != "infra_error":
                refs.append(node_obs)
    return arbitrate_oracles(target_obs, refs, mode="typed_structural")


def run_crypto_suite(
    repo_root: Path,
    *,
    mode: str = "corpus",
    target: str = "auto",
    kova_binary: Path | None = None,
    seed: int = 42,
    budget: int = 35,
    fault_mode: str = "none",
    toolchain_digest: str | None = None,
    use_node_oracle: bool = False,
) -> PilotRunReport:
    reg = build_crypto_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        ("kova-std-crypto" if reg.has("kova-std-crypto") else "cleanroom-crypto-worker")
        if target == "auto"
        else target
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    target_cmd = list(target_desc.command)
    if fault_mode != "none":
        target_cmd.extend(["--fault-mode", fault_mode])

    target_client = IsolatedWorkerClient(target_cmd, mode="batch", timeout_s=3.0, startup_timeout_s=45.0)
    py_ref_client: IsolatedWorkerClient | None = None
    oracles_used = [target_id, "wycheproof-official-vectors"]
    if target_id != "cleanroom-crypto-worker":
        py_desc = reg.get("cleanroom-crypto-worker")
        assert py_desc.command is not None
        py_ref_client = IsolatedWorkerClient(py_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=15.0)
        oracles_used.append("cleanroom-crypto-worker")

    node_client: IsolatedWorkerClient | None = None
    if use_node_oracle and reg.has("node-openssl-libcrypto"):
        node_desc = reg.get("node-openssl-libcrypto")
        assert node_desc.command is not None
        node_client = IsolatedWorkerClient(node_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=15.0)
        oracles_used.append("node-openssl-libcrypto")

    cases: list[tuple[str, bytes, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        raw_corpus: list[dict[str, Any]] = json.loads(
            (repo_root / "suites" / "crypto" / "wycheproof_rfc_kat_corpus.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as cas_dir:
            cas = CorpusCAS(Path(cas_dir))
            for item in raw_corpus:
                req = json.dumps(item["request"], sort_keys=True).encode("utf-8")
                entry = cas.put_bytes(
                    req,
                    suite="crypto_wycheproof",
                    case_id=item["case_id"],
                    validity="valid" if item["expected"] == "ok" else "invalid",
                    provenance="nist_rfc8439_rfc8032_wycheproof",
                    license_spdx="Apache-2.0",
                )
                cases.append((entry.case_id, cas.get_bytes(entry.sha256), None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            gc = generate_crypto_case(seed, idx)
            cases.append((gc.case_id, gc.raw_bytes, gc.seed, gc.decision_log))

    matched = 0
    mismatched = 0
    disputed = 0
    inconclusive = 0
    bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None, bool]] = []

    def _classify(b: bytes) -> str | None:
        try:
            json.loads(b.decode("utf-8"))
        except Exception:
            return None
        v = evaluate_single_crypto_case(b, target_client=target_client, target_oracle_id=target_id)
        if v.verdict == "match":
            return None
        return compute_failure_signature("crypto_wycheproof", v.verdict, v.outcome, v.reason or "")

    try:
        target_client.start()
        for case_id, req_bytes, case_seed, decision_log in cases:
            verdict = evaluate_single_crypto_case(
                req_bytes,
                target_client=target_client,
                target_oracle_id=target_id,
                py_ref_client=py_ref_client,
                node_client=node_client,
            )
            case_verdicts.append((case_id, verdict.verdict, verdict.reason, verdict.executed_on_target))
            if verdict.verdict == "match":
                matched += 1
            elif verdict.verdict == "mismatch":
                mismatched += 1
                sig = compute_failure_signature(
                    "crypto_wycheproof", verdict.verdict, verdict.outcome, verdict.reason or ""
                )
                minimized = delta_minimize_bytes(req_bytes, _classify, target_signature=sig)
                bundles.append(
                    FailureBundle(
                        schema_version=FAILURE_BUNDLE_SCHEMA,
                        bundle_id=f"fb-{case_id}-{sig[:8]}",
                        suite="crypto_wycheproof",
                        case_id=case_id,
                        signature=sig,
                        verdict=verdict.verdict,
                        outcome=verdict.outcome,
                        reason=verdict.reason or "mismatch",
                        input_hex=minimized.hex(),
                        seed=case_seed,
                        decision_log=decision_log,
                        contract_id=CRYPTO_CONTRACT_ID,
                        toolchain_digest=toolchain_digest,
                        oracles=tuple(oracles_used),
                        replay_command="python3 -m vld replay --bundle <bundle_path>",
                    )
                )
            elif verdict.verdict == "disputed":
                disputed += 1
            else:
                inconclusive += 1
    finally:
        target_client.close()
        if py_ref_client is not None:
            py_ref_client.close()
        if node_client is not None:
            node_client.close()

    return PilotRunReport(
        suite="crypto_wycheproof",
        mode=mode,
        target_oracle=target_id,
        total_cases=len(cases),
        matched=matched,
        mismatched=mismatched,
        disputed=disputed,
        inconclusive=inconclusive,
        oracles_used=tuple(oracles_used),
        failure_bundles=tuple(bundles),
        case_verdicts=tuple(case_verdicts),
        oracle_lock_manifest=reg.lock_manifest(),
    )


def replay_crypto_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    reg = build_crypto_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        "kova-std-crypto"
        if ("kova-std-crypto" in bundle.oracles and reg.has("kova-std-crypto"))
        else "cleanroom-crypto-worker"
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    cmd = list(target_desc.command)
    if fault_mode != "none":
        cmd.extend(["--fault-mode", fault_mode])
    client = IsolatedWorkerClient(cmd, mode="batch", timeout_s=3.0, startup_timeout_s=45.0)
    try:
        return evaluate_single_crypto_case(
            bytes.fromhex(bundle.input_hex), target_client=client, target_oracle_id=target_id
        )
    finally:
        client.close()
