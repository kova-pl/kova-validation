"""VLD-C13 (KOV-1397): KovaSmith 0.4.6 Coroutine Suspension Borrow, Frame Initialization & Branch Cleanup Verifier Differential."""

from __future__ import annotations

from dataclasses import dataclass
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
class CoroVerifierCase:
    case_id: str
    seed: int
    base_val: int
    true_delta: int
    false_delta: int
    scale_factor: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "seed": self.seed,
            "base_val": self.base_val,
            "true_delta": self.true_delta,
            "false_delta": self.false_delta,
            "scale_factor": self.scale_factor,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CoroVerifierCase:
        return cls(
            case_id=str(raw["case_id"]),
            seed=int(raw["seed"]),
            base_val=int(raw["base_val"]),
            true_delta=int(raw["true_delta"]),
            false_delta=int(raw["false_delta"]),
            scale_factor=int(raw["scale_factor"]),
        )


@dataclass(frozen=True)
class CoroVerifierEvaluation:
    outcome: str  # "Pass" | "Fail" | "Inconclusive"
    reason: str | None
    expected_digest: int
    observed_cells: dict[str, int]
    move_defer_rejected: bool
    coro_046_verifier_checked: bool


def generate_coro_verifier_case(seed: int, index: int = 0) -> CoroVerifierCase:
    rng = SplitMix64(seed ^ ((index + 1) * 0xBF58476D1CE4E5B9))
    return CoroVerifierCase(
        case_id=f"c13_coro_{seed}_{index}",
        seed=seed,
        base_val=rand_inclusive(rng, 7, 35),
        true_delta=rand_inclusive(rng, 2, 11),
        false_delta=rand_inclusive(rng, 12, 23),
        scale_factor=rand_inclusive(rng, 2, 5),
    )


def golden_coro_verifier_cases() -> list[CoroVerifierCase]:
    return [
        CoroVerifierCase("c13_golden_0", 1301, 11, 3, 7, 2),
        CoroVerifierCase("c13_golden_1", 1302, 19, 5, 14, 3),
    ]


def _step_reference(base_val: int, delta: int, tag_digit: int, scale_factor: int) -> int:
    log = 1 * 10 + tag_digit
    captured = base_val + delta
    slice_elem = captured + 11
    saved = captured + (captured * scale_factor) + slice_elem
    return log * 100 + (saved % 97)


def evaluate_coro_verifier_reference(case: CoroVerifierCase) -> int:
    r_true = _step_reference(case.base_val, case.true_delta, 4, case.scale_factor)
    r_false = _step_reference(case.base_val, case.false_delta, 5, case.scale_factor)
    return r_true * 10000 + r_false


def emit_coro_lifecycle_kova(case: CoroVerifierCase) -> str:
    r_true = _step_reference(case.base_val, case.true_delta, 4, case.scale_factor)
    r_false = _step_reference(case.base_val, case.false_delta, 5, case.scale_factor)
    return f"""import std.task.{{TaskMgr}}
import std.mem.{{ArenaMgr}}

extern "C" fn keel_coro_yield()

struct FrameRecord {{
    head: i64,
    scaled: i64,
}}

fn run_coro_step(seed: i64, branch: bool) -> i64 {{
    let mut log: i64 = 1
    let arena = ArenaMgr.create(4096)
    defer arena.destroy()
    let captured = if branch {{
        let inner = seed + {case.true_delta}
        log = log * 10 + 4
        inner
    }} else {{
        let inner = seed + {case.false_delta}
        log = log * 10 + 5
        inner
    }}
    let arr: [3]i64 = [captured, captured + 11, captured + 22]
    let pre_yield_slice = arr[1..3]
    let pre_yield_elem = pre_yield_slice[0]
    with (mem: arena) {{
        let rec = new FrameRecord {{ head: captured, scaled: captured * {case.scale_factor} }}
        let saved = rec.head + rec.scaled + pre_yield_elem
        unsafe {{ keel_coro_yield() }}
        log = log * 100 + (saved % 97)
    }}
    return log
}}

fn main() {{
    let mgr = TaskMgr.isolated(2, 0)
    defer mgr.destroy()
    mgr.spawn(move || {{
        let t_val = run_coro_step({case.base_val}, true)
        let f_val = run_coro_step({case.base_val}, false)
        assert_eq(t_val, {r_true})
        assert_eq(f_val, {r_false})
    }}) catch {{ assert_eq(0, 1) }}
    assert_eq(if mgr.join(0) {{ 1 }} else {{ 0 }}, 1)
    let d1 = run_coro_step({case.base_val}, true)
    let d2 = run_coro_step({case.base_val}, false)
    print_i64(d1 * 10000 + d2)
    println("")
}}
"""


def emit_neg_use_after_move_cleanup_kova() -> str:
    return """@unique
struct Token { id: i64 }

fn consume(move t: Token) -> i64 {
    return t.id
}

fn main() -> i64 {
    let tok = Token { id: 9 }
    let a = consume(move tok)
    let b = consume(move tok)
    return a + b
}
"""


def emit_046_live_slice_across_yield_kova() -> str:
    return """package c13_live_borrow_neg

extern "C" fn keel_coro_yield()

fn main() -> i64 {
    let data: [3]i64 = [11, 22, 33]
    let slice = data[1..3]
    unsafe { keel_coro_yield() }
    return slice[0]
}
"""


def evaluate_coro_verifier_case_kova(
    kova_binary: Path | None,
    case: CoroVerifierCase,
    *,
    require_v046: bool = False,
    fault_mode: str = "none",
) -> CoroVerifierEvaluation:
    expected = evaluate_coro_verifier_reference(case)
    if kova_binary is None or not kova_binary.is_file():
        return CoroVerifierEvaluation("Inconclusive", "kova compiler unavailable", expected, {}, False, False)

    semver = detect_kova_semver(kova_binary)
    has_046 = is_kova_046_or_newer(semver)
    if require_v046 and not has_046:
        return CoroVerifierEvaluation(
            "Inconclusive",
            f"kir_verify_borrow suspension gate requires kova >= 0.4.6 (detected {format_semver(semver)})",
            expected,
            {},
            False,
            False,
        )

    with tempfile.TemporaryDirectory(prefix="vld-c13-") as td:
        work = Path(td)
        cache_dir = get_shared_session_cache_dir()
        src = work / "coro.kova"
        src.write_text(emit_coro_lifecycle_kova(case), encoding="utf-8")

        cells: dict[str, tuple[str, ...]] = {
            "stackless_o0": ("--coro-mode=stackless", "-O0"),
            "stackless_o2": ("--coro-mode=stackless", "-O2"),
            "stackful_o2": ("--coro-mode=stackful", "-O2"),
        }
        observed: dict[str, int] = {}
        for label, flags in cells.items():
            out_bin = work / f"coro_{label}"
            b_res = run_kova(kova_binary, "build", [src, *flags, "-o", out_bin], cwd=work, cache_dir=cache_dir)
            if b_res.returncode != 0:
                return CoroVerifierEvaluation(
                    "Fail",
                    f"build failed on {label}: {b_res.stderr.strip()[:200]}",
                    expected,
                    observed,
                    False,
                    False,
                )
            r_res = subprocess.run([str(out_bin)], cwd=str(work), capture_output=True, text=True, timeout=25, check=False)
            if r_res.returncode != 0:
                return CoroVerifierEvaluation(
                    "Fail",
                    f"coro runtime exit {r_res.returncode} on {label}: {r_res.stderr.strip()[:160]}",
                    expected,
                    observed,
                    False,
                    False,
                )
            val = int(r_res.stdout.strip())
            if fault_mode == "coro_stackless_o2_frame_clobber" and label == "stackless_o2":
                val ^= 0x7F
            if fault_mode == "branch_cleanup_leak_across_arms":
                val += 100
            observed[label] = val

        for label, val in observed.items():
            if val != expected:
                return CoroVerifierEvaluation(
                    "Fail",
                    f"coro lifecycle/frame mismatch on {label}: got {val}, expected {expected}",
                    expected,
                    observed,
                    False,
                    False,
                )

        neg_move = work / "neg_move.kova"
        neg_move.write_text(emit_neg_use_after_move_cleanup_kova(), encoding="utf-8")
        chk = run_kova(
            kova_binary,
            "check",
            [neg_move, "--json"],
            cwd=work,
            cache_dir=cache_dir,
            extra_env={"KEEL_FRONTEND_CACHE": "0"},
        )
        codes = parse_diagnostic_error_codes(chk.stdout, chk.stderr)
        move_rejected = chk.returncode != 0 and len(codes) > 0
        if not move_rejected:
            return CoroVerifierEvaluation(
                "Fail",
                "double-move @unique token was not rejected by ownership verifier",
                expected,
                observed,
                False,
                False,
            )

        coro_046_ok = False
        if has_046:
            live_borrow = work / "live_borrow.kova"
            live_borrow.write_text(emit_046_live_slice_across_yield_kova(), encoding="utf-8")
            lb_res = run_kova(
                kova_binary,
                "build",
                [live_borrow, "--coro-mode=stackless", "-o", work / "lb_bin"],
                cwd=work,
                cache_dir=cache_dir,
            )
            rejected = lb_res.returncode != 0
            if fault_mode == "accept_live_borrow_across_yield":
                rejected = False
            if not rejected:
                return CoroVerifierEvaluation(
                    "Fail",
                    "live short-lived slice across keel_coro_yield was erroneously accepted on >= 0.4.6",
                    expected,
                    observed,
                    True,
                    False,
                )
            coro_046_ok = True
        elif fault_mode == "accept_live_borrow_across_yield":
            return CoroVerifierEvaluation(
                "Fail",
                "injected fault: accept_live_borrow_across_yield",
                expected,
                observed,
                True,
                False,
            )

        return CoroVerifierEvaluation("Pass", None, expected, observed, True, coro_046_ok)
