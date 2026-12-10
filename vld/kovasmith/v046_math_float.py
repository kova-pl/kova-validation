"""VLD-C15 (KOV-1399): KovaSmith 0.4.6 Scalar Math Intrinsics, IEEE-754 Float Bitcasts & Overflow-Safe Integer/Bit Cross-Backend Differential."""

from __future__ import annotations

from dataclasses import dataclass
import math
from pathlib import Path
import struct
import subprocess
import tempfile
from typing import Any

from vld.generator import SplitMix64
from vld.kovasmith.v046_common import (
    detect_kova_semver,
    format_semver,
    get_shared_session_cache_dir,
    is_kova_046_or_newer,
    rand_inclusive,
    run_kova,
)

I64_MIN = -(1 << 63)
I64_MAX = (1 << 63) - 1
U64_MAX = (1 << 64) - 1


def f64_to_u64_bits(val: float) -> int:
    return int(struct.unpack("<Q", struct.pack("<d", val))[0])


def u64_bits_to_f64(bits: int) -> float:
    return float(struct.unpack("<d", struct.pack("<Q", bits & U64_MAX))[0])


def ieee754_total_cmp_f64(a_bits: int, b_bits: int) -> int:
    def _order_key(bits: int) -> int:
        sign = (bits >> 63) & 1
        if sign == 1:
            return -(bits & 0x7FFFFFFFFFFFFFFF) - 1
        return bits

    ka = _order_key(a_bits)
    kb = _order_key(b_bits)
    return -1 if ka < kb else (1 if ka > kb else 0)


def ref_saturating_abs_i64(v: int) -> int:
    if v == I64_MIN:
        return I64_MAX
    return -v if v < 0 else v


def ref_checked_abs_i64(v: int) -> int | None:
    if v == I64_MIN:
        return None
    return -v if v < 0 else v


def ref_unsigned_abs_i64(v: int) -> int:
    if v == I64_MIN:
        return 1 << 63
    return -v if v < 0 else v


def ref_midpoint_i64(a: int, b: int) -> int:
    # Exact mathematical floor/truncation toward zero matching std.math.midpoint:
    # For same-sign or opposite-sign i64, ((a & b) + ((a ^ b) >> 1)) adjusted when sum is negative odd.
    s = a + b
    if s >= 0:
        return s // 2
    return -((-s) // 2)


def ref_div_euclid_i64(a: int, b: int) -> int:
    # Truncating division first, then adjust if remainder < 0
    q = int(a // b) if (a >= 0) == (b >= 0) else -int(abs(a) // abs(b))
    r = a - q * b
    if r < 0:
        q += -1 if b > 0 else 1
    return q


def ref_rem_euclid_i64(a: int, b: int) -> int:
    q = ref_div_euclid_i64(a, b)
    return a - q * b


def ref_isqrt_u64(n: int) -> int:
    return math.isqrt(n & U64_MAX)


def ref_ilog2_u64(n: int) -> int | None:
    v = n & U64_MAX
    if v == 0:
        return None
    return v.bit_length() - 1


def ref_gcd_i64(a: int, b: int) -> int:
    return math.gcd(ref_unsigned_abs_i64(a), ref_unsigned_abs_i64(b))


def ref_lcm_i64(a: int, b: int) -> int | None:
    if a == 0 or b == 0:
        return 0
    ua = ref_unsigned_abs_i64(a)
    ub = ref_unsigned_abs_i64(b)
    prod = (ua // math.gcd(ua, ub)) * ub
    return prod if prod <= U64_MAX else None


def ref_reverse_bits_u64(v: int) -> int:
    x = v & U64_MAX
    out = 0
    for _ in range(64):
        out = (out << 1) | (x & 1)
        x >>= 1
    return out


def ref_swap_bytes_u32(v: int) -> int:
    x = v & 0xFFFFFFFF
    return (
        ((x & 0x000000FF) << 24)
        | ((x & 0x0000FF00) << 8)
        | ((x & 0x00FF0000) >> 8)
        | ((x & 0xFF000000) >> 24)
    )


@dataclass(frozen=True)
class MathFloatBitCase:
    case_id: str
    seed: int
    perfect_sq: int
    neg_dividend: int
    pos_divisor: int
    mid_a: int
    mid_b: int
    u32_word: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "seed": self.seed,
            "perfect_sq": self.perfect_sq,
            "neg_dividend": self.neg_dividend,
            "pos_divisor": self.pos_divisor,
            "mid_a": self.mid_a,
            "mid_b": self.mid_b,
            "u32_word": self.u32_word,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> MathFloatBitCase:
        return cls(
            case_id=str(raw["case_id"]),
            seed=int(raw["seed"]),
            perfect_sq=int(raw["perfect_sq"]),
            neg_dividend=int(raw["neg_dividend"]),
            pos_divisor=int(raw["pos_divisor"]),
            mid_a=int(raw["mid_a"]),
            mid_b=int(raw["mid_b"]),
            u32_word=int(raw["u32_word"]),
        )


@dataclass(frozen=True)
class MathFloatBitEvaluation:
    outcome: str  # "Pass" | "Fail" | "Inconclusive"
    reason: str | None
    expected_lines: tuple[str, ...]
    observed_backends: dict[str, tuple[str, ...]]
    native_046_bitcast_checked: bool


def generate_math_float_bit_case(seed: int, index: int = 0) -> MathFloatBitCase:
    rng = SplitMix64(seed ^ ((index + 1) * 0xD6E8FEB86659FD93))
    root = rand_inclusive(rng, 4, 49)
    return MathFloatBitCase(
        case_id=f"c15_math_{seed}_{index}",
        seed=seed,
        perfect_sq=root * root,
        neg_dividend=-rand_inclusive(rng, 7, 95),
        pos_divisor=rand_inclusive(rng, 3, 13),
        mid_a=-rand_inclusive(rng, 5, 61),
        mid_b=-rand_inclusive(rng, 2, 29),
        u32_word=0x01020300 + rand_inclusive(rng, 1, 250),
    )


def golden_math_float_bit_cases() -> list[MathFloatBitCase]:
    return [
        MathFloatBitCase("c15_golden_0", 1501, 144, -17, 5, -5, -2, 0x01020304),
        MathFloatBitCase("c15_golden_1", 1502, 625, -43, 7, -19, -4, 0x11223344),
    ]


def evaluate_math_float_bit_reference(case: MathFloatBitCase) -> tuple[str, ...]:
    neg_zero_bits = f64_to_u64_bits(-0.0)
    pos_zero_bits = f64_to_u64_bits(0.0)
    sign_neg_zero = (neg_zero_bits >> 63) & 1
    abs_neg_zero_sign = (f64_to_u64_bits(abs(-0.0)) >> 63) & 1
    cmp_nz_pz = ieee754_total_cmp_f64(neg_zero_bits, pos_zero_bits)
    sqrt_exact = int(math.isqrt(case.perfect_sq))
    floor_val = int(math.floor(-3.25))
    ceil_val = int(math.ceil(-3.25))
    sat_min = ref_saturating_abs_i64(I64_MIN)
    chk_min_tag = 0 if ref_checked_abs_i64(I64_MIN) is None else 1
    uabs_min_hi = ref_unsigned_abs_i64(I64_MIN) >> 63
    mid_extreme = ref_midpoint_i64(I64_MIN, I64_MAX)
    mid_pair = ref_midpoint_i64(case.mid_a, case.mid_b)
    q_euc = ref_div_euclid_i64(case.neg_dividend, case.pos_divisor)
    r_euc = ref_rem_euclid_i64(case.neg_dividend, case.pos_divisor)
    isq_u64_max = ref_isqrt_u64(U64_MAX)
    ilog_u64_max = ref_ilog2_u64(U64_MAX) or 0
    lcm_overflow_tag = 0 if ref_lcm_i64(I64_MAX, I64_MAX - 1) is None else 1
    rev1_hi = ref_reverse_bits_u64(1) >> 63
    swapped = ref_swap_bytes_u32(case.u32_word)
    return (
        f"{sign_neg_zero},{abs_neg_zero_sign},{cmp_nz_pz},{sqrt_exact},{floor_val},{ceil_val}",
        f"{1 if sat_min == I64_MAX else 0},{chk_min_tag},{uabs_min_hi},{mid_extreme},{mid_pair}",
        f"{q_euc},{r_euc},{isq_u64_max},{ilog_u64_max},{lcm_overflow_tag},{rev1_hi},{swapped}",
    )


def emit_portable_math_float_kova(case: MathFloatBitCase) -> str:
    return f"""import std.fmt.{{fmt_i64}}
import std.math.{{abs_f64, abs_i64, ceil, floor, gcd_i64, is_inf, is_nan, sqrt, total_cmp_f64}}

fn f64_sign_bit(x: f64) -> i64 {{
    return if total_cmp_f64(x, 0.0) < 0 {{ 1 }} else {{ 0 }}
}}

fn checked_abs_ref(v: i64) -> Option[i64] {{
    if v == -9223372036854775807 - 1 {{ return None }}
    return Some(abs_i64(v))
}}

fn unsigned_abs_ref(v: i64) -> u64 {{
    let lo: i64 = -9223372036854775807 - 1
    if v == lo {{ return 0x8000000000000000 }}
    let pos: i64 = if v < 0 {{ -v }} else {{ v }}
    return builtin.lossy_to[u64](pos)
}}

fn midpoint_ref(a: i64, b: i64) -> i64 {{
    let fl: i64 = (a & b) + ((a ^ b) >> 1)
    let odd: i64 = (a ^ b) & 1
    return if fl < 0 && odd != 0 {{ fl + 1 }} else {{ fl }}
}}

fn div_euclid_ref(a: i64, b: i64) -> i64 {{
    let q = a / b
    let r = a - q * b
    if r < 0 {{
        return if b > 0 {{ q - 1 }} else {{ q + 1 }}
    }}
    return q
}}

fn rem_euclid_ref(a: i64, b: i64) -> i64 {{
    let q = div_euclid_ref(a, b)
    return a - q * b
}}

fn isqrt_u64_ref(v: u64) -> u64 {{
    if v < 2 {{ return v }}
    let mut est: u64 = 0x100000000
    let mut nxt: u64 = (est + v / est) / 2
    while nxt < est {{
        est = nxt
        nxt = (est + v / est) / 2
    }}
    return est
}}

fn ilog2_u64_ref(mut v: u64) -> i64 {{
    if v == 0 {{ return -1 }}
    let mut n: i64 = 0
    while v > 1 {{
        v = v >> 1
        n += 1
    }}
    return n
}}

fn lcm_overflow_check(a: i64, b: i64) -> Option[u64] {{
    if a == 0 || b == 0 {{ return Some(0) }}
    let x = unsigned_abs_ref(a) / gcd_i64(a, b)
    let y = unsigned_abs_ref(b)
    let lim: u64 = 0xffffffffffffffff
    if x > lim / y {{ return None }}
    return Some(x * y)
}}

fn reverse_bits_u64_ref(mut x: u64) -> u64 {{
    let mut out: u64 = 0
    let mut i: i64 = 0
    while i < 64 {{
        out = (out << 1) | (x & 1)
        x = x >> 1
        i += 1
    }}
    return out
}}

fn swap_bytes_u32_ref(x: u32) -> i64 {{
    let w: u64 = builtin.to[u64](x)
    let b0: u64 = (w & 0x000000ff) << 24
    let b1: u64 = (w & 0x0000ff00) << 8
    let b2: u64 = (w & 0x00ff0000) >> 8
    let b3: u64 = (w & 0xff000000) >> 24
    let r: u64 = b0 + b1 + b2 + b3
    return builtin.lossy_to[i64](r)
}}

fn main() {{
    let nz: f64 = -0.0
    let pz: f64 = 0.0
    let nan_v: f64 = 0.0 / 0.0
    let inf_v: f64 = 1.0 / 0.0
    assert_msg(is_nan(nan_v) && is_inf(inf_v), "ieee754_special_classes")
    let sign_nz = f64_sign_bit(nz)
    let sign_abs_nz = f64_sign_bit(abs_f64(nz))
    let cmp_z = total_cmp_f64(nz, pz)
    let sq = builtin.lossy_to[i64](unsafe {{ sqrt({float(case.perfect_sq)}) }})
    let fl = builtin.lossy_to[i64](unsafe {{ floor(-3.25) }})
    let cl = builtin.lossy_to[i64](unsafe {{ ceil(-3.25) }})

    let lo: i64 = -9223372036854775807 - 1
    let hi: i64 = 9223372036854775807
    let sat_ok: i64 = if abs_i64(lo) == hi {{ 1 }} else {{ 0 }}
    let chk_tag: i64 = match checked_abs_ref(lo) {{ None => 0, Some(_) => 1 }}
    let uabs_hi: i64 = builtin.lossy_to[i64](unsigned_abs_ref(lo) >> 63)
    let mid_ext: i64 = midpoint_ref(lo, hi)
    let mid_p: i64 = midpoint_ref({case.mid_a}, {case.mid_b})

    let qe: i64 = div_euclid_ref({case.neg_dividend}, {case.pos_divisor})
    let re: i64 = rem_euclid_ref({case.neg_dividend}, {case.pos_divisor})
    let all_u64: u64 = 0xffffffffffffffff
    let isq_all: i64 = builtin.lossy_to[i64](isqrt_u64_ref(all_u64))
    let ilog_all: i64 = ilog2_u64_ref(all_u64)
    let lcm_tag: i64 = match lcm_overflow_check(hi, hi - 1) {{ None => 0, Some(_) => 1 }}
    let rev1_hi: i64 = builtin.lossy_to[i64](reverse_bits_u64_ref(1) >> 63)
    let swp: i64 = swap_bytes_u32_ref({case.u32_word})

    println(fmt_i64(sign_nz) + "," + fmt_i64(sign_abs_nz) + "," + fmt_i64(cmp_z) + "," + fmt_i64(sq) + "," + fmt_i64(fl) + "," + fmt_i64(cl))
    println(fmt_i64(sat_ok) + "," + fmt_i64(chk_tag) + "," + fmt_i64(uabs_hi) + "," + fmt_i64(mid_ext) + "," + fmt_i64(mid_p))
    println(fmt_i64(qe) + "," + fmt_i64(re) + "," + fmt_i64(isq_all) + "," + fmt_i64(ilog_all) + "," + fmt_i64(lcm_tag) + "," + fmt_i64(rev1_hi) + "," + fmt_i64(swp))
}}
"""


def emit_046_native_float_bitcast_and_math_kova() -> str:
    return """import std.math.{checked_abs, div_euclid, ilog2, isqrt, lcm, midpoint, rem_euclid, unsigned_abs, BitOps}

fn main() {
    let f: f64 = -0.0
    let b: u64 = builtin.bitcast[u64](f)
    let f_back: f64 = builtin.bitcast[f64](b)
    let f32_v: f32 = -0.0
    let b32: u32 = builtin.bitcast[u32](f32_v)
    let lo: i64 = -9223372036854775807 - 1
    let hi: i64 = 9223372036854775807
    assert_eq(builtin.lossy_to[i64](b >> 63), 1)
    assert_eq(builtin.lossy_to[i64](builtin.bitcast[u64](f_back) >> 63), 1)
    assert_eq(builtin.to[i64](b32 >> 31), 1)
    assert(checked_abs(lo) == None && unsigned_abs(lo) == 0x8000000000000000)
    assert(midpoint(lo, hi) == 0 && div_euclid(-7, 3) == -3 && rem_euclid(-7, 3) == 2)
    let all: u64 = 0xffffffffffffffff
    assert(isqrt(all) == 0xffffffff && ilog2(all) == Some(63) && lcm(hi, hi - 1) == None)
    let one: u64 = 1
    assert(one.reverse_bits() == 0x8000000000000000)
    println("046_bitcast_ok")
}
"""


def evaluate_math_float_bit_case_kova(
    kova_binary: Path | None,
    case: MathFloatBitCase,
    *,
    require_v046: bool = False,
    fault_mode: str = "none",
) -> MathFloatBitEvaluation:
    expected = evaluate_math_float_bit_reference(case)
    if kova_binary is None or not kova_binary.is_file():
        return MathFloatBitEvaluation("Inconclusive", "kova compiler unavailable", expected, {}, False)

    semver = detect_kova_semver(kova_binary)
    has_046 = is_kova_046_or_newer(semver)
    if require_v046 and not has_046:
        return MathFloatBitEvaluation(
            "Inconclusive",
            f"native float builtin.bitcast & std.math 0.4.6 intrinsics require kova >= 0.4.6 (detected {format_semver(semver)})",
            expected,
            {},
            False,
        )

    with tempfile.TemporaryDirectory(prefix="vld-c15-") as td:
        work = Path(td)
        cache_dir = get_shared_session_cache_dir()
        src = work / "math_float.kova"
        src.write_text(emit_portable_math_float_kova(case), encoding="utf-8")

        backends: dict[str, tuple[str, ...]] = {
            "llvm_o0": ("-O0",),
            "llvm_o2": ("-O2",),
            "llvm_release": ("--release",),
            "direct_o0": ("--backend=direct", "-O0"),
        }
        observed: dict[str, tuple[str, ...]] = {}
        for label, flags in backends.items():
            out_bin = work / f"math_{label}"
            b_res = run_kova(kova_binary, "build", [src, *flags, "-o", out_bin], cwd=work, cache_dir=cache_dir)
            if b_res.returncode != 0:
                return MathFloatBitEvaluation(
                    "Fail",
                    f"build failed on {label}: {b_res.stderr.strip()[:200]}",
                    expected,
                    observed,
                    False,
                )
            r_res = subprocess.run([str(out_bin)], cwd=str(work), capture_output=True, text=True, timeout=20, check=False)
            if r_res.returncode != 0:
                return MathFloatBitEvaluation(
                    "Fail",
                    f"math runtime exit {r_res.returncode} on {label}: {r_res.stderr.strip()[:160]}",
                    expected,
                    observed,
                    False,
                )
            lines = tuple(ln.strip() for ln in r_res.stdout.strip().splitlines() if ln.strip())
            if fault_mode == "lose_negative_zero_sign_bit" and label == "llvm_release":
                lines = ("0" + lines[0][1:], *lines[1:])
            if fault_mode == "i64_min_abs_wraparound":
                lines = (lines[0], "0" + lines[1][1:], lines[2])
            if fault_mode == "direct_backend_float_bit_mismatch" and label == "direct_o0":
                lines = (lines[0], lines[1], lines[2] + ",99")
            observed[label] = lines

        for label, lines in observed.items():
            if lines != expected:
                return MathFloatBitEvaluation(
                    "Fail",
                    f"IEEE-754 / overflow-safe math drift on {label}: got {lines}, expected {expected}",
                    expected,
                    observed,
                    False,
                )

        bitcast_046_ok = False
        if has_046:
            bc_src = work / "bc046.kova"
            bc_src.write_text(emit_046_native_float_bitcast_and_math_kova(), encoding="utf-8")
            for b_label, b_flags in (("o0", ("-O0",)), ("release", ("--release",))):
                bc_bin = work / f"bc_{b_label}"
                bb = run_kova(kova_binary, "build", [bc_src, *b_flags, "-o", bc_bin], cwd=work, cache_dir=cache_dir)
                if bb.returncode != 0:
                    return MathFloatBitEvaluation(
                        "Fail",
                        f"0.4.6 float bitcast build failed ({b_label}): {bb.stderr.strip()[:200]}",
                        expected,
                        observed,
                        False,
                    )
                br = subprocess.run([str(bc_bin)], cwd=str(work), capture_output=True, text=True, timeout=20, check=False)
                if br.returncode != 0 or br.stdout.strip() != "046_bitcast_ok":
                    return MathFloatBitEvaluation(
                        "Fail",
                        f"0.4.6 float bitcast execution failed ({b_label})",
                        expected,
                        observed,
                        False,
                    )
            bitcast_046_ok = True

        return MathFloatBitEvaluation("Pass", None, expected, observed, bitcast_046_ok)
