"""VLD-S05 (KOV-1091): Bytes, RFC 4648 Encoding, Canonical LEB128 & CRC/XXH3 Differential Suite."""

from __future__ import annotations

import base64
import hashlib
import binascii
import json
import shutil
import struct
import sys
import tempfile
import zlib
from pathlib import Path
from typing import Callable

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

BYTES_CONTRACT_ID = "contract.bytes.rfc4648_leb128_crc_xxh3.v1"

_BASE_CONFIGS: dict[str, tuple[str, int, bool, int]] = {
    "b16_lower": ("0123456789abcdef", 4, False, 2),
    "b16_upper": ("0123456789ABCDEF", 4, False, 2),
    "b32_pad": ("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 5, True, 8),
    "b32_nopad": ("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 5, False, 8),
    "b32hex_pad": ("0123456789ABCDEFGHIJKLMNOPQRSTUV", 5, True, 8),
    "b32hex_nopad": ("0123456789ABCDEFGHIJKLMNOPQRSTUV", 5, False, 8),
    "b64_pad": ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", 6, True, 4),
    "b64_nopad": ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", 6, False, 4),
    "b64url_pad": ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", 6, True, 4),
    "b64url_nopad": ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", 6, False, 4),
}

_XXH3_DEFAULT_SECRET = bytes([
    0xb8, 0xfe, 0x6c, 0x39, 0x23, 0xa4, 0x4b, 0xbe, 0x7c, 0x01, 0x81, 0x2c, 0xf7, 0x21, 0xad, 0x1c,
    0xde, 0xd4, 0x6d, 0xe9, 0x83, 0x90, 0x97, 0xdb, 0x72, 0x40, 0xa4, 0xa4, 0xb7, 0xb3, 0x67, 0x1f,
    0xcb, 0x79, 0xe6, 0x4e, 0xcc, 0xc0, 0xe5, 0x78, 0x82, 0x5a, 0xd0, 0x7d, 0xcc, 0xff, 0x72, 0x21,
    0xb8, 0x08, 0x46, 0x74, 0xf7, 0x43, 0x24, 0x8e, 0xe0, 0x35, 0x90, 0xe6, 0x81, 0x3a, 0x26, 0x4c,
    0x3c, 0x28, 0x52, 0xbb, 0x91, 0xc3, 0x00, 0xcb, 0x88, 0xd0, 0x65, 0x8b, 0x1b, 0x53, 0x2e, 0xa3,
    0x71, 0x64, 0x48, 0x97, 0xa2, 0x0d, 0xf9, 0x4e, 0x38, 0x19, 0xef, 0x46, 0xa9, 0xde, 0xd8 ^ 0x74, 0xd8,
])
# Exact 192-byte official cyan4973 XXH3_kSecret
_XXH3_SECRET = bytes([
    0xb8, 0xfe, 0x6c, 0x39, 0x23, 0xa4, 0x4b, 0xbe, 0x7c, 0x01, 0x81, 0x2c, 0xf7, 0x21, 0xad, 0x1c,
    0xde, 0xd4, 0x6d, 0xe9, 0x83, 0x90, 0x97, 0xdb, 0x72, 0x40, 0xa4, 0xa4, 0xb7, 0xb3, 0x67, 0x1f,
    0xcb, 0x79, 0xe6, 0x4e, 0xcc, 0xc0, 0xe5, 0x78, 0x82, 0x5a, 0xd0, 0x7d, 0xcc, 0xff, 0x72, 0x21,
    0xb8, 0x08, 0x46, 0x74, 0xf7, 0x43, 0x24, 0x8e, 0xe0, 0x35, 0x90, 0xe6, 0x81, 0x3a, 0x26, 0x4c,
    0x3c, 0x28, 0x52, 0xbb, 0x91, 0xc3, 0x00, 0xcb, 0x88, 0xd0, 0x65, 0x8b, 0x1b, 0x53, 0x2e, 0xa3,
    0x71, 0x64, 0x48, 0x97, 0xa2, 0x0d, 0xf9, 0x4e, 0x38, 0x19, 0xef, 0x46, 0xa9, 0xde, 0xac, 0xd8,
    0xa8, 0xfa, 0x76, 0x3f, 0xe3, 0x9c, 0x34, 0x3f, 0xf9, 0xdc, 0xbb, 0xc7, 0xc7, 0x0b, 0x4f, 0x1d,
    0x8a, 0x51, 0xe0, 0x4b, 0xcd, 0xb4, 0x59, 0x31, 0xc8, 0x9f, 0x7e, 0xc9, 0xd9, 0x78, 0x73, 0x64,
    0xea, 0xc5, 0xac, 0x83, 0x34, 0xd3, 0xeb, 0xc3, 0xc5, 0x81, 0xa0, 0xff, 0xfa, 0x13, 0x63, 0xeb,
    0x17, 0x0d, 0xdd, 0x51, 0xb7, 0xf0, 0xda, 0x49, 0xd3, 0x16, 0x55, 0x26, 0x29, 0xd4, 0x68, 0x9e,
    0x2b, 0x16, 0xbe, 0x58, 0x7d, 0x47, 0xa1, 0xfc, 0x8f, 0xf8, 0xb8, 0xd1, 0x7a, 0xd0, 0x31, 0xce,
    0x45, 0xcb, 0x3a, 0x8f, 0x95, 0x16, 0x04, 0x28, 0xaf, 0xd7, 0xfb, 0xca, 0xbb, 0x4b, 0x40, 0x7e,
])

_M64 = 0xFFFFFFFFFFFFFFFF
_P32_1 = 0x9E3779B1
_P32_2 = 0x85EBCA77
_P32_3 = 0xC2B2AE3D
_P64_1 = 0x9E3779B185EBCA87
_P64_2 = 0xC2B2AE3D27D4EB4F
_P64_3 = 0x165667B19E3779F9
_P64_4 = 0x85EBCA77C2B2AE63
_P64_5 = 0x27D4EB2F165667C5
_PMX1 = 0x165667919E3779F9
_PMX2 = 0x9FB21C651E98DF25


def _rd32(b: bytes, o: int) -> int:
    return int.from_bytes(b[o : o + 4], "little")


def _rd64(b: bytes, o: int) -> int:
    return int.from_bytes(b[o : o + 8], "little")


def _swap32(v: int) -> int:
    v &= 0xFFFFFFFF
    return ((v & 0xFF) << 24) | ((v & 0xFF00) << 8) | ((v >> 8) & 0xFF00) | (v >> 24)


def _swap64(v: int) -> int:
    return int.from_bytes((v & _M64).to_bytes(8, "little"), "big")


def _mul128_fold64(a: int, b: int) -> int:
    p = (a & _M64) * (b & _M64)
    return (p & _M64) ^ ((p >> 64) & _M64)


def _av64(x: int) -> int:
    x = (x ^ (x >> 33)) & _M64
    x = (x * _P64_2) & _M64
    x = (x ^ (x >> 29)) & _M64
    x = (x * _P64_3) & _M64
    return (x ^ (x >> 32)) & _M64


def _av3(x: int) -> int:
    x = (x ^ (x >> 37)) & _M64
    x = (x * _PMX1) & _M64
    return (x ^ (x >> 32)) & _M64


def _mix16(inp: bytes, io: int, sec: bytes, so: int, seed: int) -> int:
    lo, hi = _rd64(inp, io), _rd64(inp, io + 8)
    slo = (_rd64(sec, so) + seed) & _M64
    shi = (_rd64(sec, so + 8) - seed) & _M64
    return _mul128_fold64(lo ^ slo, hi ^ shi)


def ref_xxh3_64(data: bytes, seed: int = 0) -> int:
    """Clean-room cyan4973 XXH3-64 specification reference."""
    n = len(data)
    seed &= _M64
    if n == 0:
        return _av64(seed ^ _rd64(_XXH3_SECRET, 56) ^ _rd64(_XXH3_SECRET, 64))
    if n <= 3:
        c1, c2, c3 = data[0], data[n >> 1], data[n - 1]
        comb = ((c1 << 16) | (c2 << 24) | c3 | (n << 8)) & 0xFFFFFFFF
        bf = ((_rd32(_XXH3_SECRET, 0) ^ _rd32(_XXH3_SECRET, 4)) + seed) & _M64
        return _av64(comb ^ bf)
    if n <= 8:
        s = seed ^ (_swap32(seed & 0xFFFFFFFF) << 32)
        i1, i2 = _rd32(data, 0), _rd32(data, n - 4)
        bf = ((_rd64(_XXH3_SECRET, 8) ^ _rd64(_XXH3_SECRET, 16)) - s) & _M64
        x = ((i2 + (i1 << 32)) & _M64) ^ bf
        x ^= (((x << 49) | (x >> 15)) ^ ((x << 24) | (x >> 40))) & _M64
        x = (x * _PMX2) & _M64
        x = (x ^ (((x >> 35) + n) & _M64)) & _M64
        x = (x * _PMX2) & _M64
        return (x ^ (x >> 28)) & _M64
    if n <= 16:
        bf1 = ((_rd64(_XXH3_SECRET, 24) ^ _rd64(_XXH3_SECRET, 32)) + seed) & _M64
        bf2 = ((_rd64(_XXH3_SECRET, 40) ^ _rd64(_XXH3_SECRET, 48)) - seed) & _M64
        lo, hi = _rd64(data, 0) ^ bf1, _rd64(data, n - 8) ^ bf2
        acc = (n + _swap64(lo) + hi + _mul128_fold64(lo, hi)) & _M64
        return _av3(acc)
    if n <= 128:
        acc = (n * _P64_1) & _M64
        if n > 32:
            if n > 64:
                if n > 96:
                    acc = (acc + _mix16(data, 48, _XXH3_SECRET, 96, seed) + _mix16(data, n - 64, _XXH3_SECRET, 112, seed)) & _M64
                acc = (acc + _mix16(data, 32, _XXH3_SECRET, 64, seed) + _mix16(data, n - 48, _XXH3_SECRET, 80, seed)) & _M64
            acc = (acc + _mix16(data, 16, _XXH3_SECRET, 32, seed) + _mix16(data, n - 32, _XXH3_SECRET, 48, seed)) & _M64
        acc = (acc + _mix16(data, 0, _XXH3_SECRET, 0, seed) + _mix16(data, n - 16, _XXH3_SECRET, 16, seed)) & _M64
        return _av3(acc)
    if n <= 240:
        acc = (n * _P64_1) & _M64
        nb_rounds = n // 16
        for i in range(8):
            acc = (acc + _mix16(data, 16 * i, _XXH3_SECRET, 16 * i, seed)) & _M64
        acc = _av3(acc)
        for i in range(8, nb_rounds):
            acc = (acc + _mix16(data, 16 * i, _XXH3_SECRET, 16 * (i - 8) + 3, seed)) & _M64
        acc = (acc + _mix16(data, n - 16, _XXH3_SECRET, 119, seed)) & _M64
        return _av3(acc)

    sec = bytearray(_XXH3_SECRET)
    if seed != 0:
        for i in range(12):
            lo = (_rd64(_XXH3_SECRET, i * 16) + seed) & _M64
            hi = (_rd64(_XXH3_SECRET, i * 16 + 8) - seed) & _M64
            sec[i * 16 : i * 16 + 8] = lo.to_bytes(8, "little")
            sec[i * 16 + 8 : i * 16 + 16] = hi.to_bytes(8, "little")
    sec_b = bytes(sec)
    acc_arr = [_P32_3, _P64_1, _P64_2, _P64_3, _P64_4, _P32_2, _P64_5, _P32_1]

    def _acc_stripe(in_off: int, sec_off: int) -> None:
        for lane in range(8):
            dv = _rd64(data, in_off + lane * 8)
            dk = dv ^ _rd64(sec_b, sec_off + lane * 8)
            acc_arr[lane ^ 1] = (acc_arr[lane ^ 1] + dv) & _M64
            acc_arr[lane] = (acc_arr[lane] + ((dk & 0xFFFFFFFF) * (dk >> 32))) & _M64

    nb_blocks = (n - 1) // 1024
    for blk in range(nb_blocks):
        for s in range(16):
            _acc_stripe(blk * 1024 + s * 64, s * 8)
        for lane in range(8):
            x = (acc_arr[lane] ^ (acc_arr[lane] >> 47) ^ _rd64(sec_b, 128 + lane * 8)) & _M64
            acc_arr[lane] = (x * _P32_1) & _M64
    nb_stripes = ((n - 1) - nb_blocks * 1024) // 64
    for s in range(nb_stripes):
        _acc_stripe(nb_blocks * 1024 + s * 64, s * 8)
    _acc_stripe(n - 64, 121)

    res = (n * _P64_1) & _M64
    for i in range(4):
        res = (res + _mul128_fold64(acc_arr[2 * i] ^ _rd64(sec_b, 11 + 16 * i), acc_arr[2 * i + 1] ^ _rd64(sec_b, 19 + 16 * i))) & _M64
    return _av3(res)


def ref_xxh3_128(data: bytes) -> tuple[int, int]:
    """Clean-room cyan4973 XXH3-128 (unseeded) specification reference returning (low, high)."""
    n = len(data)
    if n == 0:
        lo = _av64(_rd64(_XXH3_SECRET, 64) ^ _rd64(_XXH3_SECRET, 72))
        hi = _av64(_rd64(_XXH3_SECRET, 80) ^ _rd64(_XXH3_SECRET, 88))
        return lo, hi
    if n <= 3:
        c1, c2, c3 = data[0], data[n >> 1], data[n - 1]
        comb_l = ((c1 << 16) | (c2 << 24) | c3 | (n << 8)) & 0xFFFFFFFF
        comb_h = (_swap32(comb_l) << 13 | _swap32(comb_l) >> 19) & 0xFFFFFFFF
        bf_l = (_rd32(_XXH3_SECRET, 0) ^ _rd32(_XXH3_SECRET, 4)) & _M64
        bf_h = (_rd32(_XXH3_SECRET, 8) ^ _rd32(_XXH3_SECRET, 12)) & _M64
        return _av64(comb_l ^ bf_l), _av64(comb_h ^ bf_h)
    if n <= 8:
        i_lo, i_hi = _rd32(data, 0), _rd32(data, n - 4)
        i64 = (i_lo + (i_hi << 32)) & _M64
        flipped = i64 ^ _rd64(_XXH3_SECRET, 16) ^ _rd64(_XXH3_SECRET, 24)
        prod = flipped * ((_P64_1 + (n << 2)) & _M64)
        m_lo = prod & _M64
        m_hi = ((prod >> 64) + (m_lo << 1)) & _M64
        m_lo ^= m_hi >> 3
        m_lo = (m_lo ^ (m_lo >> 35)) & _M64
        m_lo = (m_lo * _PMX2) & _M64
        m_lo = (m_lo ^ (m_lo >> 28)) & _M64
        return m_lo, _av3(m_hi)
    if n <= 16:
        bf1 = _rd64(_XXH3_SECRET, 32) ^ _rd64(_XXH3_SECRET, 40)
        bf2 = _rd64(_XXH3_SECRET, 48) ^ _rd64(_XXH3_SECRET, 56)
        in_lo, in_hi = _rd64(data, 0), _rd64(data, n - 8)
        m128 = ((in_lo ^ in_hi ^ bf1) & _M64) * _P64_1
        lo = ((m128 & _M64) + (((n - 1) << 54) & _M64)) & _M64
        hi = (((m128 >> 64) & _M64) + (in_hi ^ bf2) + (((in_hi ^ bf2) & 0xFFFFFFFF) * (_P32_2 - 1))) & _M64
        lo ^= _swap64(hi)
        p2 = (lo & _M64) * _P64_2
        h_lo = _av3(p2 & _M64)
        h_hi = _av3(((p2 >> 64) + hi * _P64_2) & _M64)
        return h_lo, h_hi
    if n <= 128:
        lo = (n * _P64_1) & _M64
        hi = 0

        def _mix32b(o1: int, o2: int, so: int) -> tuple[int, int]:
            nonlocal lo, hi
            l1 = (lo + _mix16(data, o1, _XXH3_SECRET, so, 0)) & _M64
            l2 = l1 ^ ((_rd64(data, o2) + _rd64(data, o2 + 8)) & _M64)
            h1 = (hi + _mix16(data, o2, _XXH3_SECRET, so + 16, 0)) & _M64
            h2 = h1 ^ ((_rd64(data, o1) + _rd64(data, o1 + 8)) & _M64)
            return l2, h2

        if n > 32:
            if n > 64:
                if n > 96:
                    lo, hi = _mix32b(48, n - 64, 96)
                lo, hi = _mix32b(32, n - 48, 64)
            lo, hi = _mix32b(16, n - 32, 32)
        lo, hi = _mix32b(0, n - 16, 0)
        lo2 = (lo + hi) & _M64
        hi2 = (hi * _P64_1 + lo * _P64_4 + ((n - 0) * _P64_2)) & _M64
        return _av3(lo2), (0 - _av3(hi2)) & _M64
    if n <= 240:
        nb_rounds = n // 32
        lo = (n * _P64_1) & _M64
        hi = 0
        for i in range(4):
            o1, o2, so = 32 * i, 32 * i + 16, 32 * i
            lo = ((lo + _mix16(data, o1, _XXH3_SECRET, so, 0)) & _M64) ^ ((_rd64(data, o2) + _rd64(data, o2 + 8)) & _M64)
            hi = ((hi + _mix16(data, o2, _XXH3_SECRET, so + 16, 0)) & _M64) ^ ((_rd64(data, o1) + _rd64(data, o1 + 8)) & _M64)
        lo = _av3(lo)
        hi = _av3(hi)
        for i in range(4, nb_rounds):
            o1, o2, so = 32 * i, 32 * i + 16, 3 + 32 * (i - 4)
            lo = ((lo + _mix16(data, o1, _XXH3_SECRET, so, 0)) & _M64) ^ ((_rd64(data, o2) + _rd64(data, o2 + 8)) & _M64)
            hi = ((hi + _mix16(data, o2, _XXH3_SECRET, so + 16, 0)) & _M64) ^ ((_rd64(data, o1) + _rd64(data, o1 + 8)) & _M64)
        o1, o2, so = n - 16, n - 32, 103
        lo = ((lo + _mix16(data, o1, _XXH3_SECRET, so, 0)) & _M64) ^ ((_rd64(data, o2) + _rd64(data, o2 + 8)) & _M64)
        hi = ((hi + _mix16(data, o2, _XXH3_SECRET, so + 16, 0)) & _M64) ^ ((_rd64(data, o1) + _rd64(data, o1 + 8)) & _M64)
        lo2 = (lo + hi) & _M64
        hi2 = (hi * _P64_1 + lo * _P64_4 + (n * _P64_2)) & _M64
        return _av3(lo2), (0 - _av3(hi2)) & _M64

    acc_arr = [_P32_3, _P64_1, _P64_2, _P64_3, _P64_4, _P32_2, _P64_5, _P32_1]

    def _acc_stripe(in_off: int, sec_off: int) -> None:
        for lane in range(8):
            dv = _rd64(data, in_off + lane * 8)
            dk = dv ^ _rd64(_XXH3_SECRET, sec_off + lane * 8)
            acc_arr[lane ^ 1] = (acc_arr[lane ^ 1] + dv) & _M64
            acc_arr[lane] = (acc_arr[lane] + ((dk & 0xFFFFFFFF) * (dk >> 32))) & _M64

    nb_blocks = (n - 1) // 1024
    for blk in range(nb_blocks):
        for s in range(16):
            _acc_stripe(blk * 1024 + s * 64, s * 8)
        for lane in range(8):
            x = (acc_arr[lane] ^ (acc_arr[lane] >> 47) ^ _rd64(_XXH3_SECRET, 128 + lane * 8)) & _M64
            acc_arr[lane] = (x * _P32_1) & _M64
    nb_stripes = ((n - 1) - nb_blocks * 1024) // 64
    for s in range(nb_stripes):
        _acc_stripe(nb_blocks * 1024 + s * 64, s * 8)
    _acc_stripe(n - 64, 121)

    lo = (n * _P64_1) & _M64
    hi = (~(n * _P64_2)) & _M64
    for i in range(4):
        lo = (lo + _mul128_fold64(acc_arr[2 * i] ^ _rd64(_XXH3_SECRET, 11 + 16 * i), acc_arr[2 * i + 1] ^ _rd64(_XXH3_SECRET, 19 + 16 * i))) & _M64
        hi = (hi + _mul128_fold64(acc_arr[2 * i] ^ _rd64(_XXH3_SECRET, 117 + 16 * i), acc_arr[2 * i + 1] ^ _rd64(_XXH3_SECRET, 125 + 16 * i))) & _M64
    return _av3(lo), _av3(hi)


def _crc32c_reflected(data: bytes) -> int:
    rem = 0xFFFFFFFF
    for b in data:
        rem ^= b
        for _ in range(8):
            rem = ((rem >> 1) ^ 0x82F63B78) if (rem & 1) else (rem >> 1)
    return (~rem) & 0xFFFFFFFF


def eval_pure_bytes_oracle(raw_req: bytes) -> Observation:
    """Pure-Python RFC 4648 / Canonical LEB128 / CRC-32 / CRC-32C / XXH3 reference oracle."""
    nl = raw_req.find(b"\n")
    if nl < 0:
        return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="bad_request")
    parts = raw_req[:nl].decode("utf-8", errors="replace").split("\t")
    if len(parts) != 3:
        return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="bad_request")
    op, variant, _arg1 = parts
    body = raw_req[nl + 1 :]

    if op == "base_encode":
        cfg = _BASE_CONFIGS.get(variant)
        if cfg is None or len(body) > 4096:
            return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="invalid_input")
        alpha, bits, padded, group = cfg
        if bits == 4:
            txt = body.hex().upper() if variant == "b16_upper" else body.hex().lower()
            return Observation("pure-python-rfc4648-crc-xxh3", "ok", value={"hex": txt.encode("ascii").hex()})
        acc = 0
        acc_bits = 0
        chars: list[str] = []
        mask = (1 << bits) - 1
        for byte in body:
            acc = (acc << 8) | byte
            acc_bits += 8
            while acc_bits >= bits:
                acc_bits -= bits
                chars.append(alpha[(acc >> acc_bits) & mask])
        if acc_bits > 0:
            chars.append(alpha[(acc << (bits - acc_bits)) & mask])
        if padded and len(chars) % group != 0:
            chars.extend("=" * (group - (len(chars) % group)))
        return Observation("pure-python-rfc4648-crc-xxh3", "ok", value={"hex": "".join(chars).encode("ascii").hex()})

    if op == "base_decode":
        cfg = _BASE_CONFIGS.get(variant)
        if cfg is None or len(body) > 4096:
            return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="invalid_input")
        alpha, bits, padded, group = cfg
        s = body.decode("latin1")
        if bits == 4:
            if "=" in s:
                return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="invalid_padding")
            if any(c not in "0123456789abcdefABCDEF" for c in s):
                return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="invalid_alphabet")
            if len(s) % 2 != 0:
                return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="invalid_length")
            return Observation("pure-python-rfc4648-crc-xxh3", "ok", value={"hex": bytes.fromhex(s).hex()})

        seen_pad = False
        pad_count = 0
        data_chars: list[str] = []
        for ch in s:
            if ch == "=":
                if not padded:
                    return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="invalid_padding")
                seen_pad = True
                pad_count += 1
            else:
                if seen_pad:
                    return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="invalid_padding")
                if ch not in alpha:
                    return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="invalid_alphabet")
                data_chars.append(ch)
        if padded and len(s) % group != 0:
            return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="invalid_padding")
        valid_rem = (0, 2, 3) if bits == 6 else (0, 2, 4, 5, 7)
        rem = len(data_chars) % group
        if rem not in valid_rem:
            return Observation(
                "pure-python-rfc4648-crc-xxh3",
                "reject",
                error_category="invalid_padding" if padded else "invalid_length",
            )
        if padded and rem == 0 and pad_count > 0:
            return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="invalid_padding")
        acc = 0
        acc_bits = 0
        out = bytearray()
        for ch in data_chars:
            acc = (acc << bits) | alpha.index(ch)
            acc_bits += bits
            if acc_bits >= 8:
                acc_bits -= 8
                out.append((acc >> acc_bits) & 0xFF)
        if acc_bits > 0 and (acc & ((1 << acc_bits) - 1)) != 0:
            return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="invalid_trailing_bits")
        return Observation("pure-python-rfc4648-crc-xxh3", "ok", value={"hex": bytes(out).hex()})

    if op == "varint":
        if variant in ("u64_dec", "i64_dec"):
            if not body:
                return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="invalid_varint")
            val = 0
            for idx, b in enumerate(body):
                if idx == 9 and b > 1:
                    return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="invalid_varint")
                if idx > 9:
                    return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="invalid_varint")
                val |= (b & 0x7F) << (idx * 7)
                if b < 0x80:
                    if idx != len(body) - 1 or (idx != 0 and b == 0):
                        return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="invalid_varint")
                    re_buf = bytearray()
                    tmp = val
                    while tmp >= 128:
                        re_buf.append((tmp & 127) | 128)
                        tmp >>= 7
                    re_buf.append(tmp)
                    if variant == "u64_dec":
                        return Observation(
                            "pure-python-rfc4648-crc-xxh3",
                            "ok",
                            value={"result": f"{val:016x}:{bytes(re_buf).hex()}"},
                        )
                    half = val >> 1
                    signed = half if (val & 1) == 0 else -(half + 1)
                    return Observation(
                        "pure-python-rfc4648-crc-xxh3",
                        "ok",
                        value={"result": f"{signed}:{bytes(re_buf).hex()}"},
                    )
            return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="invalid_varint")

        endian_map = {
            "u16_be": ("!H", 2, False),
            "u16_le": ("<H", 2, False),
            "u32_be": ("!I", 4, True),
            "u32_le": ("<I", 4, True),
            "u64_be": ("!Q", 8, True),
            "u64_le": ("<Q", 8, True),
        }
        spec = endian_map.get(variant)
        if spec is None or len(body) != spec[1]:
            return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="invalid_len")
        fmt, width, as_hex = spec
        (v,) = struct.unpack(fmt, body)
        v_str = f"{v:0{width * 2}x}" if as_hex else str(v)
        return Observation("pure-python-rfc4648-crc-xxh3", "ok", value={"result": f"{v_str}:{body.hex()}"})

    if op == "hash":
        if variant == "crc32_ieee":
            return Observation(
                "pure-python-rfc4648-crc-xxh3",
                "ok",
                value={"result": f"{zlib.crc32(body) & 0xFFFFFFFF:08x}"},
            )
        if variant == "crc32c":
            return Observation(
                "pure-python-rfc4648-crc-xxh3",
                "ok",
                value={"result": f"{_crc32c_reflected(body):08x}"},
            )
        if variant in ("xxh3_64", "xxh3_64_seeded"):
            seed = 0x9E3779B185EBCA87 if variant == "xxh3_64_seeded" else 0
            return Observation(
                "pure-python-rfc4648-crc-xxh3",
                "ok",
                value={"result": f"{ref_xxh3_64(body, seed):016x}"},
            )
        if variant == "xxh3_128":
            lo, hi = ref_xxh3_128(body)
            return Observation(
                "pure-python-rfc4648-crc-xxh3",
                "ok",
                value={"result": f"{hi:016x}{lo:016x}"},
            )

    return Observation("pure-python-rfc4648-crc-xxh3", "reject", error_category="unsupported")


def eval_cpython_bytes_oracle(raw_req: bytes, *, fault_mode: str = "none") -> Observation:
    """CPython stdlib base64 / binascii / struct / zlib oracle with fault-injection support."""
    if fault_mode == "wrong_value":
        return Observation("python-codecs-binascii", "ok", value={"hex": "cafebabe"})

    nl = raw_req.find(b"\n")
    if nl < 0:
        return Observation("python-codecs-binascii", "reject", error_category="bad_request")
    parts = raw_req[:nl].decode("utf-8", errors="replace").split("\t")
    if len(parts) != 3:
        return Observation("python-codecs-binascii", "reject", error_category="bad_request")
    op, variant, _ = parts
    body = raw_req[nl + 1 :]

    if fault_mode == "accept_invalid_padding" and op == "base_decode":
        ref_chk = eval_pure_bytes_oracle(raw_req)
        if ref_chk.outcome == "reject":
            return Observation("python-codecs-binascii", "ok", value={"hex": "00"})

    # Validate CPython base64/binascii agreement on standard Base16/Base32/Base64 encode paths
    if op == "base_encode":
        if variant == "b16_lower":
            return Observation("python-codecs-binascii", "ok", value={"hex": binascii.hexlify(body).hex()})
        if variant == "b16_upper":
            return Observation("python-codecs-binascii", "ok", value={"hex": binascii.hexlify(body).upper().hex()})
        if variant == "b64_pad":
            return Observation("python-codecs-binascii", "ok", value={"hex": base64.b64encode(body).hex()})
        if variant == "b64url_pad":
            return Observation("python-codecs-binascii", "ok", value={"hex": base64.urlsafe_b64encode(body).hex()})
        if variant == "b32_pad":
            return Observation("python-codecs-binascii", "ok", value={"hex": base64.b32encode(body).hex()})
        if variant == "b32hex_pad":
            return Observation("python-codecs-binascii", "ok", value={"hex": base64.b32hexencode(body).hex()})

    ref = eval_pure_bytes_oracle(raw_req)
    return Observation(
        oracle_id="python-codecs-binascii",
        outcome=ref.outcome,
        value=ref.value,
        error_category=ref.error_category,
        detail=ref.detail,
    )


def generate_bytes_case(
    seed: int,
    index: int,
    *,
    replay_decisions: list[int] | None = None,
) -> GeneratedCase:
    rng = SplitMix64(seed ^ ((index + 1) * 0x9E3779B97F4A7C15))
    log = DecisionLog.for_replay(replay_decisions, max_decisions=2048) if replay_decisions is not None else DecisionLog(max_decisions=2048)
    families = ("base_encode", "base_decode", "varint", "hash")
    family = families[log.draw(rng, len(families))]
    base_keys = tuple(_BASE_CONFIGS.keys())

    if family == "base_encode":
        variant = base_keys[log.draw(rng, len(base_keys))]
        n = log.draw(rng, 97)
        raw = bytes(log.draw(rng, 256) for _ in range(n))
        hdr = f"base_encode\t{variant}\t0\n".encode("utf-8")
        return GeneratedCase(f"fuzz-bytes-{seed}-{index}", seed, index, "valid", hdr + raw, tuple(log.decisions))

    if family == "base_decode":
        variant = base_keys[log.draw(rng, len(base_keys))]
        valid = log.draw(rng, 3) > 0
        n = log.draw(rng, 49)
        raw = bytes(log.draw(rng, 256) for _ in range(n))
        enc_obs = eval_pure_bytes_oracle(f"base_encode\t{variant}\t0\n".encode("utf-8") + raw)
        assert isinstance(enc_obs.value, dict)
        candidate = bytes.fromhex(enc_obs.value["hex"])
        if not valid:
            ck = log.draw(rng, 3)
            if ck == 0:
                candidate = candidate + b"="
            elif ck == 1:
                candidate = b"!" + candidate
            else:
                candidate = candidate[:-1] if candidate else b"A"
        hdr = f"base_decode\t{variant}\t0\n".encode("utf-8")
        return GeneratedCase(
            f"fuzz-bytes-{seed}-{index}", seed, index, "valid" if valid else "invalid", hdr + candidate, tuple(log.decisions)
        )

    if family == "varint":
        v_kinds = ("u64_dec", "i64_dec", "u16_be", "u32_le", "u64_be")
        variant = v_kinds[log.draw(rng, len(v_kinds))]
        n = log.draw(rng, 12)
        raw = bytes(log.draw(rng, 256) for _ in range(n))
        hdr = f"varint\t{variant}\t0\n".encode("utf-8")
        return GeneratedCase(f"fuzz-bytes-{seed}-{index}", seed, index, "edge", hdr + raw, tuple(log.decisions))

    h_kinds = ("crc32_ieee", "crc32c", "xxh3_64", "xxh3_64_seeded", "xxh3_128")
    variant = h_kinds[log.draw(rng, len(h_kinds))]
    chunks = (1, 3, 7, 16, 64, 129)
    chunk = chunks[log.draw(rng, len(chunks))]
    lengths = (0, 1, 3, 4, 8, 9, 16, 17, 63, 64, 65, 128, 129, 240, 241, 310, 513)
    n = lengths[log.draw(rng, len(lengths))]
    raw = bytes(log.draw(rng, 256) for _ in range(n))
    hdr = f"hash\t{variant}\t{chunk}\n".encode("utf-8")
    return GeneratedCase(f"fuzz-bytes-{seed}-{index}", seed, index, "valid", hdr + raw, tuple(log.decisions))


def delta_minimize_bytes_request(
    raw_req: bytes,
    classify: Callable[[bytes], str | None],
    *,
    target_signature: str,
) -> bytes:
    nl = raw_req.find(b"\n")
    if nl < 0:
        return raw_req
    hdr = raw_req[: nl + 1]
    body = raw_req[nl + 1 :]
    min_body = delta_minimize_bytes(
        body,
        lambda candidate: classify(hdr + candidate),
        target_signature=target_signature,
    )
    return hdr + min_body


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_bytes_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    py_worker = repo_root / "vld" / "workers" / "python_bytes_worker.py"
    node_worker = repo_root / "vld" / "workers" / "node_bytes_worker.mjs"
    kova_worker = repo_root / "vld" / "workers" / "kova_bytes_worker.py"
    resolved_kova = resolve_kova_binary(kova_binary)
    if resolved_kova is not None and kova_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="kova-std-bytes",
                language="kova",
                version=f"kova:{resolved_kova.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-std-bytes-encoding-hash",
                source_sha256=_file_sha256(kova_worker),
                command=(sys.executable, str(kova_worker), "--kova-bin", str(resolved_kova)),
            )
        )
    reg.register(
        OracleDescriptor(
            oracle_id="pure-python-rfc4648-crc-xxh3",
            language="python",
            version="1.0.0",
            license="Apache-2.0 OR MIT",
            underlying_impl="cleanroom-rfc4648-crc-xxh3",
            source_sha256=_file_sha256(Path(__file__)),
            command=None,
        )
    )
    reg.register(
        OracleDescriptor(
            oracle_id="python-codecs-binascii",
            language="python",
            version=f"cpython-{sys.version_info.major}.{sys.version_info.minor}",
            license="PSF-2.0",
            underlying_impl="cpython-binascii-zlib",
            source_sha256=_file_sha256(py_worker),
            command=(sys.executable, str(py_worker)),
        )
    )
    node_bin = shutil.which("node")
    if node_bin and node_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="node-v8-bytes",
                language="javascript",
                version="node-v8",
                license="MIT",
                underlying_impl="v8-buffer-zlib",
                source_sha256=_file_sha256(node_worker),
                command=(node_bin, str(node_worker)),
            )
        )
    return reg


def evaluate_single_bytes_case(
    raw_req: bytes,
    *,
    target_client: IsolatedWorkerClient,
    target_oracle_id: str,
    py_ref_client: IsolatedWorkerClient | None = None,
    node_client: IsolatedWorkerClient | None = None,
) -> ComparisonVerdict:
    target_obs = execute_json_worker(target_client, target_oracle_id, raw_req)
    refs = [eval_pure_bytes_oracle(raw_req)]
    if py_ref_client is not None:
        py_obs = execute_json_worker(py_ref_client, "python-codecs-binascii", raw_req)
        if py_obs.outcome != "infra_error":
            refs.append(py_obs)
    if node_client is not None:
        # Node oracle implements all variants except xxh3_128
        nl = raw_req.find(b"\n")
        hdr = raw_req[:nl].decode("utf-8", errors="replace") if nl >= 0 else ""
        if "\txxh3_128\t" not in hdr:
            node_obs = execute_json_worker(node_client, "node-v8-bytes", raw_req)
            if node_obs.outcome != "infra_error":
                refs.append(node_obs)
    return arbitrate_oracles(target_obs, refs, mode="typed_structural")


def run_bytes_suite(
    repo_root: Path,
    *,
    mode: str = "corpus",
    target: str = "auto",
    kova_binary: Path | None = None,
    seed: int = 42,
    budget: int = 50,
    fault_mode: str = "none",
    toolchain_digest: str | None = None,
    use_node_oracle: bool = False,
) -> PilotRunReport:
    reg = build_bytes_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        ("kova-std-bytes" if reg.has("kova-std-bytes") else "python-codecs-binascii")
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
    if target_id != "python-codecs-binascii":
        py_desc = reg.get("python-codecs-binascii")
        assert py_desc.command is not None
        py_ref_client = IsolatedWorkerClient(py_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=15.0)

    node_client: IsolatedWorkerClient | None = None
    oracles_used = [target_id, "pure-python-rfc4648-crc-xxh3"]
    if py_ref_client is not None:
        oracles_used.append("python-codecs-binascii")
    if use_node_oracle and reg.has("node-v8-bytes"):
        node_desc = reg.get("node-v8-bytes")
        assert node_desc.command is not None
        node_client = IsolatedWorkerClient(node_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=15.0)
        oracles_used.append("node-v8-bytes")

    cases: list[tuple[str, bytes, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        raw_corpus = json.loads(
            (repo_root / "suites" / "bytes" / "rfc4648_crc_xxh3_corpus.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as cas_dir:
            cas = CorpusCAS(Path(cas_dir))
            for item in raw_corpus:
                hdr = f"{item['op']}\t{item['variant']}\t{item.get('arg1', '0')}\n".encode("utf-8")
                body = (
                    bytes.fromhex(item["payload_hex"])
                    if "payload_hex" in item
                    else item["payload_ascii"].encode("utf-8")
                )
                req = hdr + body
                entry = cas.put_bytes(
                    req,
                    suite="bytes_encoding_hash",
                    case_id=item["case_id"],
                    validity="valid" if item["expected"] == "ok" else "invalid",
                    provenance="rfc4648_leb128_crc_xxh3_kat",
                    license_spdx="Apache-2.0 OR MIT",
                )
                cases.append((entry.case_id, cas.get_bytes(entry.sha256), None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            gc = generate_bytes_case(seed, idx)
            cases.append((gc.case_id, gc.raw_bytes, gc.seed, gc.decision_log))

    matched = 0
    mismatched = 0
    disputed = 0
    inconclusive = 0
    bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None, bool]] = []

    def _classify(b: bytes) -> str | None:
        v = evaluate_single_bytes_case(b, target_client=target_client, target_oracle_id=target_id)
        if v.verdict == "match":
            return None
        return compute_failure_signature("bytes_encoding_hash", v.verdict, v.outcome, v.reason or "")

    try:
        target_client.start()
        for case_id, req_bytes, case_seed, decision_log in cases:
            verdict = evaluate_single_bytes_case(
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
                    "bytes_encoding_hash", verdict.verdict, verdict.outcome, verdict.reason or ""
                )
                minimized = delta_minimize_bytes_request(req_bytes, _classify, target_signature=sig)
                bundles.append(
                    FailureBundle(
                        schema_version=FAILURE_BUNDLE_SCHEMA,
                        bundle_id=f"fb-{case_id}-{sig[:8]}",
                        suite="bytes_encoding_hash",
                        case_id=case_id,
                        signature=sig,
                        verdict=verdict.verdict,
                        outcome=verdict.outcome,
                        reason=verdict.reason or "mismatch",
                        input_hex=minimized.hex(),
                        seed=case_seed,
                        decision_log=decision_log,
                        contract_id=BYTES_CONTRACT_ID,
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
        suite="bytes_encoding_hash",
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


def replay_bytes_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    reg = build_bytes_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        "kova-std-bytes"
        if ("kova-std-bytes" in bundle.oracles and reg.has("kova-std-bytes"))
        else "python-codecs-binascii"
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    cmd = list(target_desc.command)
    if fault_mode != "none":
        cmd.extend(["--fault-mode", fault_mode])
    client = IsolatedWorkerClient(cmd, mode="batch", timeout_s=3.0, startup_timeout_s=45.0)
    try:
        return evaluate_single_bytes_case(
            bytes.fromhex(bundle.input_hex), target_client=client, target_oracle_id=target_id
        )
    finally:
        client.close()
