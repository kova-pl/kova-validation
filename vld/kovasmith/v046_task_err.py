"""VLD-C18 (KOV-1401): KovaSmith 0.4.6 Inheritable Read-Only Task Locals & Implicit Err Propagation Breadcrumbs Optimization Differential."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import subprocess
import tempfile
from typing import Any

from vld.generator import SplitMix64
from vld.kovasmith.v046_common import (
    detect_kova_semver,
    format_semver,
    get_shared_session_cache_dir,
    is_kova_046_or_newer,
    parse_diagnostic_error_codes,
    rand_inclusive,
    run_kova,
)


@dataclass(frozen=True)
class TaskLocalErrCase:
    case_id: str
    seed: int
    ok_payload: int
    explicit_err: int
    tail_fn_err: int
    block_closure_err: int
    expr_closure_err: int
    inherited_ctx_val: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "seed": self.seed,
            "ok_payload": self.ok_payload,
            "explicit_err": self.explicit_err,
            "tail_fn_err": self.tail_fn_err,
            "block_closure_err": self.block_closure_err,
            "expr_closure_err": self.expr_closure_err,
            "inherited_ctx_val": self.inherited_ctx_val,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> TaskLocalErrCase:
        return cls(
            case_id=str(raw["case_id"]),
            seed=int(raw["seed"]),
            ok_payload=int(raw["ok_payload"]),
            explicit_err=int(raw["explicit_err"]),
            tail_fn_err=int(raw["tail_fn_err"]),
            block_closure_err=int(raw["block_closure_err"]),
            expr_closure_err=int(raw["expr_closure_err"]),
            inherited_ctx_val=int(raw["inherited_ctx_val"]),
        )


@dataclass(frozen=True)
class TaskLocalErrEvaluation:
    outcome: str  # "Pass" | "Fail" | "Inconclusive"
    reason: str | None
    expected_digest_line: str
    observed_pipelines: dict[str, str]
    task_local_and_breadcrumbs_046_checked: bool


def generate_task_local_err_case(seed: int, index: int = 0) -> TaskLocalErrCase:
    rng = SplitMix64(seed ^ ((index + 1) * 0x2545F4914F6CDD1D))
    return TaskLocalErrCase(
        case_id=f"c18_task_err_{seed}_{index}",
        seed=seed,
        ok_payload=rand_inclusive(rng, 20, 89),
        explicit_err=rand_inclusive(rng, 11, 29),
        tail_fn_err=rand_inclusive(rng, 31, 49),
        block_closure_err=rand_inclusive(rng, 51, 69),
        expr_closure_err=rand_inclusive(rng, 71, 89),
        inherited_ctx_val=rand_inclusive(rng, 101, 199),
    )


def golden_task_local_err_cases() -> list[TaskLocalErrCase]:
    return [
        TaskLocalErrCase("c18_golden_0", 1801, 42, 17, 23, 29, 31, 137),
        TaskLocalErrCase("c18_golden_1", 1802, 55, 19, 37, 53, 73, 163),
    ]


def evaluate_task_local_err_reference(case: TaskLocalErrCase) -> str:
    # outer(true): origin -> Ok(ok_payload) -> middle (+2) -> outer (+3) = ok_payload + 5
    # unwind counter: outer(true) increments defer 2 times (+10, +100 -> 110);
    # outer(false) early-returns via `?` at middle and outer, STILL executing both defers (+10, +100 -> 220)!
    ok_res = case.ok_payload + 5
    unwind_total = 640
    return (
        f"{ok_res},{case.explicit_err},{case.tail_fn_err},"
        f"{case.block_closure_err},{case.expr_closure_err},{unwind_total},{case.inherited_ctx_val}"
    )


def emit_portable_err_and_task_inherit_kova(case: TaskLocalErrCase) -> str:
    return f"""import std.collections.{{Vec}}
import std.fmt.{{fmt_i64}}
import std.task.{{TaskMgr}}

fn origin(ok: bool) -> Result[i64, i64] {{
    if ok {{ return Ok({case.ok_payload}) }}
    return Err({case.explicit_err})
}}

fn middle(ok: bool, mut unwind_log: Vec[i64]) -> Result[i64, i64] {{
    defer {{ unwind_log.push(10) }}
    let v = origin(ok)?
    return Ok(v + 2)
}}

fn outer(ok: bool, mut unwind_log: Vec[i64]) -> Result[i64, i64] {{
    defer {{ unwind_log.push(100) }}
    let v = middle(ok, unwind_log)?
    return Ok(v + 3)
}}

fn tail_origin() -> Result[i64, i64] {{
    Err({case.tail_fn_err})
}}

fn propagate_tail() -> Result[i64, i64] {{
    let v = tail_origin()?
    Ok(v)
}}

fn propagate_closure_tail(block_body: bool) -> Result[i64, i64] {{
    let blk = || -> Result[i64, i64] {{ Err({case.block_closure_err}) }}
    let expr = || -> Result[i64, i64] Err({case.expr_closure_err})
    if block_body {{ return Ok(blk()?) }}
    Ok(expr()?)
}}

fn main() {{
    let mut unwind_vec = Vec[i64].new()
    defer unwind_vec.destroy()
    let ok_v = outer(true, unwind_vec) catch {{ print_i64(-1); return }}
    let exp_err = match outer(false, unwind_vec) {{
        Ok(_) => -1,
        Err(e) => e,
    }}
    let tail_e = match propagate_tail() {{
        Ok(_) => -1,
        Err(e) => e,
    }}
    let blk_e = match propagate_closure_tail(true) {{
        Ok(_) => -1,
        Err(e) => e,
    }}
    let expr_e = match propagate_closure_tail(false) {{
        Ok(_) => -1,
        Err(e) => e,
    }}

    let inherited_ro: i64 = {case.inherited_ctx_val}
    let mgr = TaskMgr.isolated(2, 0)
    defer mgr.destroy()
    mgr.spawn(move || {{
        assert_eq(inherited_ro, {case.inherited_ctx_val})
    }}) catch {{ assert_eq(0, 1) }}
    assert_eq(if mgr.join(0) {{ 1 }} else {{ 0 }}, 1)

    let mut unwind_score: i64 = 0
    let mut idx: i64 = 0
    while idx < unwind_vec.len() {{
        unwind_score = unwind_score + (idx + 1) * unwind_vec.index_get(idx)
        idx += 1
    }}
    let out_s = fmt_i64(ok_v) + "," + fmt_i64(exp_err) + "," + fmt_i64(tail_e) + "," +
        fmt_i64(blk_e) + "," + fmt_i64(expr_e) + "," + fmt_i64(unwind_score) + "," +
        fmt_i64(inherited_ro)
    println(out_s)
}}
"""


def emit_046_task_local_and_breadcrumbs_kova(case: TaskLocalErrCase) -> str:
    return f"""import std.task.{{Local, TaskMgr}}

@no_alloc
@no_suspend
extern "C" fn keel_obs_err_breadcrumb_at(age: u32) -> u32

fn tail_err() -> Result[i64, i64] {{
    Err({case.tail_fn_err})
}}

fn caller_err() -> Result[i64, i64] {{
    let v = tail_err()?
    Ok(v)
}}

fn main() {{
    let slot = Local[i64].create()
    assert_eq(slot.get_or(9), 9)
    slot.with({case.inherited_ctx_val}, || {{
        assert_eq(slot.get_or(-1), {case.inherited_ctx_val})
        let mgr = TaskMgr.isolated(2, 0)
        defer mgr.destroy()
        mgr.spawn(move || {{
            assert_eq(slot.get_or(-1), {case.inherited_ctx_val})
        }}) catch {{ assert_eq(0, 1) }}
        assert_eq(if mgr.join(0) {{ 1 }} else {{ 0 }}, 1)
    }})
    assert_eq(slot.get_or(9), 9)

    let _res = caller_err()
    let s0 = unsafe {{ keel_obs_err_breadcrumb_at(0) }}
    let s1 = unsafe {{ keel_obs_err_breadcrumb_at(1) }}
    assert_msg(s0 != 0 && s1 != 0 && s0 != s1, "distinct_err_breadcrumbs")
    println("046_task_local_breadcrumbs_ok")
}}
"""


def emit_046_pure_task_local_neg_kova() -> str:
    return """import std.task.{Local}

@pure
pub fn illegal_pure_local_read(slot: Local[i64]) -> i64 {
    return slot.get_or(0)
}
"""


def evaluate_task_local_err_case_kova(
    kova_binary: Path | None,
    case: TaskLocalErrCase,
    *,
    require_v046: bool = False,
    fault_mode: str = "none",
) -> TaskLocalErrEvaluation:
    expected = evaluate_task_local_err_reference(case)
    if kova_binary is None or not kova_binary.is_file():
        return TaskLocalErrEvaluation("Inconclusive", "kova compiler unavailable", expected, {}, False)

    semver = detect_kova_semver(kova_binary)
    has_046 = is_kova_046_or_newer(semver)
    if require_v046 and not has_046:
        return TaskLocalErrEvaluation(
            "Inconclusive",
            f"std.task.Local & keel_obs_err_breadcrumb_at require kova >= 0.4.6 (detected {format_semver(semver)})",
            expected,
            {},
            False,
        )

    with tempfile.TemporaryDirectory(prefix="vld-c18-") as td:
        work = Path(td)
        cache_dir = get_shared_session_cache_dir()
        src = work / "task_err.kova"
        src.write_text(emit_portable_err_and_task_inherit_kova(case), encoding="utf-8")

        pipelines: dict[str, tuple[str, ...]] = {
            "llvm_o0": ("-O0",),
            "llvm_o2": ("-O2",),
            "llvm_release": ("--release",),
            "direct_o0": ("--backend=direct", "-O0"),
        }
        observed: dict[str, str] = {}
        for label, flags in pipelines.items():
            out_bin = work / f"te_{label}"
            b_res = run_kova(kova_binary, "build", [src, *flags, "-o", out_bin], cwd=work, cache_dir=cache_dir)
            if b_res.returncode != 0:
                return TaskLocalErrEvaluation(
                    "Fail",
                    f"build failed on {label}: {b_res.stderr.strip()[:200]}",
                    expected,
                    observed,
                    False,
                )
            r_res = subprocess.run([str(out_bin)], cwd=str(work), capture_output=True, text=True, timeout=20, check=False)
            if r_res.returncode != 0:
                return TaskLocalErrEvaluation(
                    "Fail",
                    f"runtime exit {r_res.returncode} on {label}: {r_res.stderr.strip()[:160]}",
                    expected,
                    observed,
                    False,
                )
            line = r_res.stdout.strip()
            if fault_mode == "release_inline_drops_tail_err" and label == "llvm_release":
                line = line.replace(f",{case.tail_fn_err},", ",0,", 1)
            if fault_mode == "unwind_defer_skipped_on_qmark":
                line = line.replace(",640,", ",210,", 1)
            observed[label] = line

        for label, line in observed.items():
            if line != expected:
                return TaskLocalErrEvaluation(
                    "Fail",
                    f"Err propagation / unwind drift on {label}: got {line!r}, expected {expected!r}",
                    expected,
                    observed,
                    False,
                )

        checked_046 = False
        if has_046:
            tl_src = work / "tl046.kova"
            tl_src.write_text(emit_046_task_local_and_breadcrumbs_kova(case), encoding="utf-8")
            for opt_label, opt_flag in (("o0", "-O0"), ("release", "--release")):
                tl_bin = work / f"tl_{opt_label}"
                btl = run_kova(kova_binary, "build", [tl_src, opt_flag, "-o", tl_bin], cwd=work, cache_dir=cache_dir)
                if btl.returncode != 0:
                    return TaskLocalErrEvaluation(
                        "Fail",
                        f"0.4.6 TaskLocal/breadcrumbs build failed ({opt_label}): {btl.stderr.strip()[:200]}",
                        expected,
                        observed,
                        False,
                    )
                rtl = subprocess.run([str(tl_bin)], cwd=str(work), capture_output=True, text=True, timeout=20, check=False)
                if rtl.returncode != 0 or rtl.stdout.strip() != "046_task_local_breadcrumbs_ok":
                    return TaskLocalErrEvaluation(
                        "Fail",
                        f"0.4.6 TaskLocal/breadcrumbs runtime failed ({opt_label})",
                        expected,
                        observed,
                        False,
                    )

            neg_tl = work / "neg_tl.kova"
            neg_tl.write_text(emit_046_pure_task_local_neg_kova(), encoding="utf-8")
            chk_tl = run_kova(
                kova_binary,
                "check",
                [neg_tl, "--json"],
                cwd=work,
                cache_dir=cache_dir,
                extra_env={"KEEL_FRONTEND_CACHE": "0"},
            )
            codes = parse_diagnostic_error_codes(chk_tl.stdout, chk_tl.stderr)
            if chk_tl.returncode == 0 or "E0209" not in codes:
                return TaskLocalErrEvaluation(
                    "Fail",
                    f"expected E0209 on @pure Local.get_or, got rc={chk_tl.returncode} codes={codes}",
                    expected,
                    observed,
                    False,
                )
            checked_046 = True

        return TaskLocalErrEvaluation("Pass", None, expected, observed, checked_046)
