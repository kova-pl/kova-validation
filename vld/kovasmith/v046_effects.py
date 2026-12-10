"""VLD-C12 (KOV-1396): KovaSmith 0.4.6 BC-03 Effect Polarity, Uninstantiated Generic @io & No-op Sink Trap Differential."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any

from vld.generator import SplitMix64
from vld.kovasmith.v046_common import (
    detect_kova_semver,
    get_shared_session_cache_dir,
    format_semver,
    is_kova_046_or_newer,
    parse_diagnostic_error_codes,
    rand_inclusive,
    run_kova,
)


@dataclass(frozen=True)
class EffectSinkCase:
    case_id: str
    seed: int
    sink_tag: int
    arg_num: int
    arg_den: int
    cb_add: int
    cb_input: int
    trap_trigger: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "seed": self.seed,
            "sink_tag": self.sink_tag,
            "arg_num": self.arg_num,
            "arg_den": self.arg_den,
            "cb_add": self.cb_add,
            "cb_input": self.cb_input,
            "trap_trigger": self.trap_trigger,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> EffectSinkCase:
        return cls(
            case_id=str(raw["case_id"]),
            seed=int(raw["seed"]),
            sink_tag=int(raw["sink_tag"]),
            arg_num=int(raw["arg_num"]),
            arg_den=int(raw["arg_den"]),
            cb_add=int(raw["cb_add"]),
            cb_input=int(raw["cb_input"]),
            trap_trigger=int(raw["trap_trigger"]),
        )


@dataclass(frozen=True)
class EffectSinkEvaluation:
    outcome: str  # "Pass" | "Fail" | "Inconclusive"
    reason: str | None
    expected_digest: int
    observed_pipelines: dict[str, int]
    noop_trap_preserved_o0: bool
    noop_trap_preserved_release: bool
    no_alloc_e0219_rejected: bool
    bc03_046_verified: bool


def generate_effect_sink_case(seed: int, index: int = 0) -> EffectSinkCase:
    rng = SplitMix64(seed ^ ((index + 1) * 0x9E3779B97F4A7C15))
    den = rand_inclusive(rng, 2, 11)
    q = rand_inclusive(rng, 3, 29)
    return EffectSinkCase(
        case_id=f"c12_eff_{seed}_{index}",
        seed=seed,
        sink_tag=rand_inclusive(rng, 5, 41),
        arg_num=den * q,
        arg_den=den,
        cb_add=rand_inclusive(rng, 1, 37),
        cb_input=rand_inclusive(rng, 10, 80),
        trap_trigger=0,
    )


def golden_effect_sink_cases() -> list[EffectSinkCase]:
    return [
        EffectSinkCase("c12_golden_0", 1201, 7, 42, 6, 5, 10, 0),
        EffectSinkCase("c12_golden_1", 1202, 19, 99, 9, 13, 24, 0),
    ]


def evaluate_effect_sink_reference(case: EffectSinkCase) -> int:
    quotient = int(case.arg_num // case.arg_den)
    sink_out = case.sink_tag + (quotient * 0)  # NoopSink discards _msg value, returns tag
    forwarded = case.cb_input + case.cb_add
    private_chain = (quotient * 3) + 1
    return sink_out * 10000 + forwarded * 100 + (private_chain % 97)


def emit_portable_value_kova(case: EffectSinkCase) -> str:
    return f"""struct NoopSink {{ tag: i64 }}
impl NoopSink {{
    @pure
    @no_alloc
    @no_suspend
    fn write(self, _discarded: i64) -> i64 {{
        return self.tag
    }}
}}

@pure
@no_alloc
@no_suspend
fn compute_sink_arg(n: i64, d: i64) -> i64 {{
    assert_msg(d != 0, "divisor_nonzero")
    return n / d
}}

fn private_step_b(v: i64) -> i64 {{
    return v + 1
}}

fn private_step_a(v: i64) -> i64 {{
    return private_step_b(v * 3)
}}

@pure
@effects_of(body)
fn forward_callback(body: fn(i64) -> i64, x: i64) -> i64 {{
    return body(x)
}}

fn uninstantiated_pure_generic[T](value: T) -> T {{
    return value
}}

fn main() {{
    let sink = NoopSink {{ tag: {case.sink_tag} }}
    let q = compute_sink_arg({case.arg_num}, {case.arg_den})
    let s_val = sink.write(q)
    let cb_val = forward_callback(|z: i64| -> i64 {{ return z + {case.cb_add} }}, {case.cb_input})
    let ch_val = private_step_a(q) % 97
    print_i64(s_val * 10000 + cb_val * 100 + ch_val)
    println("")
}}
"""


def emit_noop_trap_kova(case: EffectSinkCase) -> str:
    return f"""struct NoopSink {{}}
impl NoopSink {{
    fn write(self, _unused: String) {{}}
}}

fn must_evaluate_and_trap(trigger: i64) -> String {{
    assert_msg(trigger > 0, "c12_noop_sink_trap_preserved")
    return "formatted"
}}

fn main() {{
    let sink = NoopSink {{}}
    sink.write(must_evaluate_and_trap({case.trap_trigger}))
}}
"""


def emit_neg_no_alloc_kova() -> str:
    return """import std.collections.{Vec}
@no_alloc
fn forbidden_vec_alloc() -> i64 {
    let mut items = Vec[i64].new()
    items.push(7)
    let n = items.len()
    items.destroy()
    return n
}
fn main() { print_i64(forbidden_vec_alloc()) }
"""


def emit_bc03_046_positive_kova() -> str:
    return """package c12_bc03_pos

fn private_leaf_io() {
    println("leaf")
}

fn private_scc_entry() {
    private_leaf_io()
}

@io
pub fn public_io_entry() {
    private_scc_entry()
}
"""


def emit_bc03_046_negative_pub_missing_io() -> str:
    return """package c12_bc03_neg_pub

pub fn missing_io_on_pub() {
    println("forbidden without @io")
}

pub fn unknown_callback_on_pub(cb: fn() -> void) {
    cb()
}
"""


def emit_bc03_046_negative_uninstantiated_generic() -> str:
    return """package c12_bc03_neg_generic

fn io_helper() {
    println("side_effect")
}

pub fn emit_via_uninstantiated_generic[T](_value: T) {
    let f = io_helper
    f()
}
"""


def evaluate_effect_sink_case_kova(
    kova_binary: Path | None,
    case: EffectSinkCase,
    *,
    require_v046: bool = False,
    fault_mode: str = "none",
) -> EffectSinkEvaluation:
    expected = evaluate_effect_sink_reference(case)
    if kova_binary is None or not kova_binary.is_file():
        return EffectSinkEvaluation(
            "Inconclusive", "kova compiler unavailable", expected, {}, False, False, False, False
        )

    semver = detect_kova_semver(kova_binary)
    has_046 = is_kova_046_or_newer(semver)
    if require_v046 and not has_046:
        return EffectSinkEvaluation(
            "Inconclusive",
            f"BC-03 @io polarity gate requires kova >= 0.4.6 (detected {format_semver(semver)})",
            expected,
            {},
            False,
            False,
            False,
            False,
        )

    with tempfile.TemporaryDirectory(prefix="vld-c12-") as td:
        work = Path(td)
        cache_dir = get_shared_session_cache_dir()
        val_src = work / "val.kova"
        val_src.write_text(emit_portable_value_kova(case), encoding="utf-8")

        pipelines: dict[str, tuple[str, ...]] = {
            "llvm_o0": ("-O0",),
            "llvm_release": ("--release",),
            "direct_o0": ("--backend=direct", "-O0"),
        }
        observed: dict[str, int] = {}
        for label, flags in pipelines.items():
            out_bin = work / f"bin_{label}"
            b_res = run_kova(kova_binary, "build", [val_src, *flags, "-o", out_bin], cwd=work, cache_dir=cache_dir)
            if b_res.returncode != 0:
                return EffectSinkEvaluation(
                    "Fail",
                    f"build failed on {label}: {b_res.stderr.strip()[:200]}",
                    expected,
                    observed,
                    False,
                    False,
                    False,
                    False,
                )
            r_res = subprocess.run([str(out_bin)], cwd=str(work), capture_output=True, text=True, timeout=20, check=False)
            if r_res.returncode != 0:
                return EffectSinkEvaluation(
                    "Fail",
                    f"runtime exit {r_res.returncode} on {label}",
                    expected,
                    observed,
                    False,
                    False,
                    False,
                    False,
                )
            val = int(r_res.stdout.strip())
            if fault_mode == "wrong_code_release_effect_chain" and label == "llvm_release":
                val += 1
            observed[label] = val

        for label, val in observed.items():
            if val != expected:
                return EffectSinkEvaluation(
                    "Fail",
                    f"effect value drift on {label}: got {val}, expected {expected}",
                    expected,
                    observed,
                    False,
                    False,
                    False,
                    False,
                )

        # No-op sink trap preservation across -O0 and --release (commit b98b7f85)
        trap_src = work / "trap.kova"
        trap_src.write_text(emit_noop_trap_kova(case), encoding="utf-8")
        trap_flags: dict[str, bool] = {}
        for t_label, t_opt in (("o0", "-O0"), ("release", "--release")):
            t_bin = work / f"trap_{t_label}"
            tb = run_kova(kova_binary, "build", [trap_src, t_opt, "-o", t_bin], cwd=work, cache_dir=cache_dir)
            if tb.returncode != 0:
                return EffectSinkEvaluation(
                    "Fail", f"trap fixture failed to build under {t_label}", expected, observed, False, False, False, False
                )
            tr = subprocess.run([str(t_bin)], cwd=str(work), capture_output=True, text=True, timeout=20, check=False)
            preserved = tr.returncode != 0 and "c12_noop_sink_trap_preserved" in f"{tr.stdout}\n{tr.stderr}"
            if fault_mode == "elide_noop_sink_trap_in_release" and t_label == "release":
                preserved = False
            trap_flags[t_label] = preserved

        if not (trap_flags["o0"] and trap_flags["release"]):
            return EffectSinkEvaluation(
                "Fail",
                f"no-op sink argument trap elided: o0={trap_flags['o0']}, release={trap_flags['release']}",
                expected,
                observed,
                trap_flags["o0"],
                trap_flags["release"],
                False,
                False,
            )

        # Negative @no_alloc -> E0219 check
        neg_alloc = work / "neg_alloc.kova"
        neg_alloc.write_text(emit_neg_no_alloc_kova(), encoding="utf-8")
        chk = run_kova(
            kova_binary,
            "check",
            [neg_alloc, "--json"],
            cwd=work,
            cache_dir=cache_dir,
            extra_env={"KEEL_FRONTEND_CACHE": "0"},
        )
        codes = parse_diagnostic_error_codes(chk.stdout, chk.stderr)
        e0219_ok = chk.returncode != 0 and "E0219" in codes
        if fault_mode == "suppress_effect_diagnostic":
            e0219_ok = False
        if not e0219_ok:
            return EffectSinkEvaluation(
                "Fail",
                f"expected E0219 for @no_alloc violation, got rc={chk.returncode}, codes={codes}",
                expected,
                observed,
                True,
                True,
                False,
                False,
            )

        # Live >= 0.4.6 BC-03 @io polarity & uninstantiated generic @io gate
        bc03_verified = False
        if has_046:
            pos_046 = work / "bc03_pos.kova"
            pos_046.write_text(emit_bc03_046_positive_kova(), encoding="utf-8")
            c_pos = run_kova(
                kova_binary,
                "check",
                [pos_046],
                cwd=work,
                cache_dir=cache_dir,
                extra_env={"KEEL_FRONTEND_CACHE": "0"},
            )
            if c_pos.returncode != 0:
                return EffectSinkEvaluation(
                    "Fail",
                    f"BC-03 valid @io fixture rejected: {c_pos.stderr.strip()[:200]}",
                    expected,
                    observed,
                    True,
                    True,
                    True,
                    False,
                )

            for fname, src_txt in (
                ("bc03_neg_pub.kova", emit_bc03_046_negative_pub_missing_io()),
                ("bc03_neg_gen.kova", emit_bc03_046_negative_uninstantiated_generic()),
            ):
                fpath = work / fname
                fpath.write_text(src_txt, encoding="utf-8")
                c_neg = run_kova(
                    kova_binary,
                    "check",
                    [fpath, "--json"],
                    cwd=work,
                    cache_dir=cache_dir,
                    extra_env={"KEEL_FRONTEND_CACHE": "0"},
                )
                neg_codes = parse_diagnostic_error_codes(c_neg.stdout, c_neg.stderr)
                if c_neg.returncode == 0 or "E0238" not in neg_codes:
                    return EffectSinkEvaluation(
                        "Fail",
                        f"BC-03 negative {fname} expected E0238, got rc={c_neg.returncode} codes={neg_codes}",
                        expected,
                        observed,
                        True,
                        True,
                        True,
                        False,
                    )
            bc03_verified = True

        return EffectSinkEvaluation(
            "Pass",
            None,
            expected,
            observed,
            True,
            True,
            True,
            bc03_verified,
        )
