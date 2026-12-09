"""VLD-C06 (KOV-1111): KovaSmith Extension — Ownership, Effect, `defer` LIFO & Resource Lifecycle Model.

Builds an independent resource-event & LIFO cleanup stack model (without copying
Kova's internal proof checker) covering:
1. Legal `@unique` linear resource acquisition, non-consuming borrow (`peek`),
   explicit `move` handoff, `defer` LIFO cleanup across both normal completion
   and early `Result[i64, i64]` `catch` error propagation, and `@pure @no_alloc @no_suspend`
   memory/effect region contracts.
2. Three targeted single-constraint negative mutations aligned with I-3/I-4 safety obligations:
   - `ownership_double_move` (`E0208` / `E0709`)
   - `cross_suspension_violation` (`E0220`)
   - `missing_cleanup_obligation` (`E0709`)
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from vld.generator import DecisionLog, SplitMix64
from vld.kovasmith.evaluator import EvalResult
from vld.kovasmith.negative import (
    DiagnosticCheckVerdict,
    NegativeCase,
    evaluate_negative_case_with_kova,
)

KOVASMITH_LIFECYCLE_SCHEMA = "kova.vld.kovasmith_lifecycle.v1"

LIFECYCLE_NEGATIVE_SPECS: dict[str, tuple[str, ...]] = {
    "ownership_double_move": ("E0208", "E0709"),
    "cross_suspension_violation": ("E0220",),
    "missing_cleanup_obligation": ("E0709",),
}


@dataclass(frozen=True)
class KSLifecycleProgram:
    program_id: str
    region_budget: int
    scenarios: tuple[dict[str, Any], ...]
    seed: int | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": KOVASMITH_LIFECYCLE_SCHEMA,
            "program_id": self.program_id,
            "region_budget": self.region_budget,
            "scenarios": list(self.scenarios),
        }
        if self.seed is not None:
            out["seed"] = self.seed
        return out

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "KSLifecycleProgram":
        if d.get("schema_version") != KOVASMITH_LIFECYCLE_SCHEMA:
            raise ValueError(f"unexpected schema_version: {d.get('schema_version')!r}")
        return cls(
            program_id=str(d["program_id"]),
            region_budget=int(d["region_budget"]),
            scenarios=tuple(dict(x) for x in d["scenarios"]),
            seed=int(d["seed"]) if d.get("seed") is not None else None,
        )


def evaluate_lifecycle_reference(
    prog: KSLifecycleProgram,
    *,
    fault_mode: str = "none",
) -> EvalResult:
    """Independent resource-event & LIFO defer cleanup stack reference model."""
    events: list[str] = []
    checksum = 0

    for sc in prog.scenarios:
        defer_stack: list[int] = []
        moved_set: set[int] = set()
        live_set: set[int] = set()

        deferred_ids = [int(x) for x in sc["deferred_ids"]]
        handoff_id = int(sc["handoff_id"])
        borrow_before_handoff = bool(sc.get("borrow_before_handoff", True))
        fail_at_step = bool(sc["trigger_error"])
        payload_val = int(sc["payload_val"])

        # 1. Acquire deferred `@unique` guards and register LIFO `defer` obligations
        for gid in deferred_ids:
            live_set.add(gid)
            events.append(f"acq:{gid}")
            defer_stack.append(gid)

        # 2. Acquire immediate `@unique` guard, borrow (`peek`) without consuming, then `move` to handoff consumer
        live_set.add(handoff_id)
        events.append(f"acq:{handoff_id}")
        if borrow_before_handoff:
            events.append(f"borrow:{handoff_id}")
            checksum += handoff_id
        moved_set.add(handoff_id)
        live_set.remove(handoff_id)
        events.append(f"handoff_close:{handoff_id}")

        # 3. Pure `@no_alloc @no_suspend` region quota check + fallible Result propagation
        quota_val = min(prog.region_budget, payload_val * 3 + handoff_id)
        if fail_at_step:
            err_code = 500 + payload_val
            events.append(f"err:{err_code}")
            ret_val = err_code
        else:
            events.append(f"ok:{quota_val}")
            ret_val = quota_val
        checksum += ret_val

        # 4. Scope exit runs registered `defer` cleanups in strict LIFO order (unless fault_mode == "fifo_defer_order" or "skip_defer_on_err")
        if not (fault_mode == "skip_defer_on_err" and fail_at_step):
            order = list(defer_stack) if fault_mode == "fifo_defer_order" else list(reversed(defer_stack))
            for gid in order:
                live_set.discard(gid)
                events.append(f"close:{gid}")

        if live_set and fault_mode != "skip_defer_on_err":
            return EvalResult(outcome="RuntimeTrap", return_type="String", trap=f"leaked_guards:{sorted(live_set)}")

    events.append(f"sum:{checksum}")
    return EvalResult(outcome="Pass", return_type="String", value_str="|".join(events))


def emit_lifecycle_kova(
    prog: KSLifecycleProgram,
    *,
    fault_mode: str = "none",
) -> str:
    """Emit legal Kova source exercising `@unique` move/borrow, `defer` LIFO, `Result` `catch` & `@pure @no_alloc @no_suspend`."""
    lines: list[str] = [
        f"//! KovaSmith C06 Ownership, Effect, Defer & Lifecycle program: {prog.program_id}",
        "package main",
        "",
        "import std.fmt.{fmt_i64}",
        "import std.io.{println}",
        "",
        "@unique",
        "struct KsRegionGuard {",
        "    id: i64,",
        "}",
        "",
        "impl KsRegionGuard {",
        "    @pure",
        "    @no_alloc",
        "    @no_suspend",
        "    fn peek(self) -> i64 {",
        "        return self.id",
        "    }",
        "",
        "    fn close_with_log(move self) -> String {",
        "        let tag: i64 = self.id",
        "        self.destroy()",
        '        return "close:" + fmt_i64(tag)',
        "    }",
        "",
        "    fn handoff_close(move self) -> String {",
        "        let tag: i64 = self.id",
        "        self.destroy()",
        '        return "handoff_close:" + fmt_i64(tag)',
        "    }",
        "",
        "    @pure",
        "    @no_alloc",
        "    @no_suspend",
        "    fn destroy(self) -> void {}",
        "}",
        "",
        "@pure",
        "@no_alloc",
        "@no_suspend",
        "fn compute_region_quota(budget: i64, payload: i64, hid: i64) -> i64 {",
        "    let cand: i64 = (payload * 3) + hid",
        "    return if cand < budget { cand } else { budget }",
        "}",
        "",
        "@pure",
        "@no_alloc",
        "@no_suspend",
        "fn fallible_region_step(quota: i64, payload: i64, fail: bool) -> Result[i64, i64] {",
        "    if fail {",
        "        return Err(500 + payload)",
        "    }",
        "    return Ok(quota)",
        "}",
        "",
        "fn consume_handoff(move g: KsRegionGuard) -> String {",
        "    return g.handoff_close()",
        "}",
        "",
    ]

    for idx, sc in enumerate(prog.scenarios):
        d_ids = [int(x) for x in sc["deferred_ids"]]
        hid = int(sc["handoff_id"])
        borrow_flag = bool(sc.get("borrow_before_handoff", True))
        fail_lit = "true" if sc["trigger_error"] else "false"
        pval = int(sc["payload_val"])

        lines.append(f"fn run_scenario_{idx}() -> i64 {{")
        for g_i, gid in enumerate(d_ids):
            lines.append(f"    let dg_{g_i} = KsRegionGuard {{ id: {gid} }}")
            lines.append(f'    println("acq:{gid}")')
            if fault_mode == "fifo_defer_order":
                # Deliberate immediate close instead of LIFO defer to test LIFO order sensitivity
                lines.append(f"    println(dg_{g_i}.close_with_log())")
            else:
                lines.append(f"    defer {{ println(dg_{g_i}.close_with_log()) }}")

        lines.append(f"    let hg = KsRegionGuard {{ id: {hid} }}")
        lines.append(f'    println("acq:{hid}")')
        lines.append("    let mut bonus: i64 = 0")
        if borrow_flag:
            lines.append("    let peeked: i64 = hg.peek()")
            lines.append('    println("borrow:" + fmt_i64(peeked))')
            lines.append("    bonus = peeked")
        lines.append("    println(consume_handoff(move hg))")
        lines.append(f"    let q: i64 = compute_region_quota({prog.region_budget}, {pval}, {hid})")
        lines.append(f"    let res: i64 = fallible_region_step(q, {pval}, {fail_lit}) catch err {{")
        lines.append('        println("err:" + fmt_i64(err))')
        lines.append("        return bonus + err")
        lines.append("    }")
        lines.append('    println("ok:" + fmt_i64(res))')
        lines.append("    return bonus + res")
        lines.append("}")
        lines.append("")

    lines.append("fn main() -> void {")
    lines.append("    let mut sum: i64 = 0")
    for idx in range(len(prog.scenarios)):
        lines.append(f"    sum = sum + run_scenario_{idx}()")
    lines.append('    println("sum:" + fmt_i64(sum))')
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


def compile_and_run_lifecycle_kova(
    kova_binary: Path,
    prog: KSLifecycleProgram,
    *,
    backend_flags: Sequence[str] = ("-O0",),
    fault_mode: str = "none",
) -> EvalResult:
    src = emit_lifecycle_kova(prog, fault_mode=fault_mode)
    kova_path = Path(kova_binary).resolve()
    st = kova_path.stat()
    digest = hashlib.sha256(f"{kova_path}:{st.st_mtime_ns}:{','.join(backend_flags)}:{src}".encode("utf-8")).hexdigest()[:24]
    cache_dir = Path(tempfile.gettempdir()) / "vld-kovasmith-bin-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    global_cache = Path(tempfile.gettempdir()) / "vld-kova-global-cache"
    global_cache.mkdir(parents=True, exist_ok=True)

    bin_path = cache_dir / f"kslife_{digest}"
    if not (bin_path.is_file() and os.access(bin_path, os.X_OK)):
        work_dir = Path(tempfile.mkdtemp(prefix="vld-kslife-"))
        try:
            sf = work_dir / "main.kova"
            sf.write_text(src, encoding="utf-8")
            tb = work_dir / "out"
            bp = subprocess.run(
                [str(kova_path), "build", "--global-cache-dir", str(global_cache), str(sf), "-o", str(tb), *backend_flags],
                capture_output=True,
                text=True,
                timeout=35.0,
            )
            if bp.returncode != 0 or not tb.is_file():
                return EvalResult(outcome="CompileReject", return_type="String", trap=bp.stderr.strip()[:240])
            tb.chmod(0o755)
            shutil.move(str(tb), str(bin_path))
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)

    rp = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=5.0)
    if rp.returncode == 0:
        lines = [ln.strip() for ln in rp.stdout.strip().splitlines() if ln.strip()]
        return EvalResult(outcome="Pass", return_type="String", value_str="|".join(lines))
    return EvalResult(outcome="RuntimeTrap", return_type="String", trap=rp.stderr.strip()[:160])


def mutate_lifecycle_negative(
    prog: KSLifecycleProgram,
    violation_kind: str,
) -> NegativeCase:
    """Mutate a legal `KSLifecycleProgram` to violate exactly one I-3/I-4 safety/cleanup obligation."""
    if violation_kind not in LIFECYCLE_NEGATIVE_SPECS:
        raise ValueError(f"unknown lifecycle violation_kind: {violation_kind!r}")
    lines = emit_lifecycle_kova(prog).splitlines()
    expected_codes = LIFECYCLE_NEGATIVE_SPECS[violation_kind]
    cid = f"{prog.program_id}-neg-{violation_kind}"
    main_idx = next(i for i, l in enumerate(lines) if l.startswith("fn main()"))

    if violation_kind == "ownership_double_move":
        lines.insert(main_idx + 1, "    let __g_dup = KsRegionGuard { id: 91 } // KS_NEG_SETUP")
        lines.insert(main_idx + 2, "    let __s1 = consume_handoff(move __g_dup) // KS_NEG_SETUP")
        lines.insert(main_idx + 3, "    let __s2 = consume_handoff(move __g_dup) // KS_NEG_MARKER")
        err_line = main_idx + 4
        return NegativeCase(cid, "negative", violation_kind, expected_codes, err_line - 1, err_line, "\n".join(lines) + "\n")

    if violation_kind == "cross_suspension_violation":
        imp_idx = next(i for i, l in enumerate(lines) if l.startswith("import std.io."))
        lines.insert(imp_idx + 1, "import std.net.{UdpSocket} // KS_NEG_SETUP")
        main_idx = next(i for i, l in enumerate(lines) if l.startswith("fn main()"))
        ns_fn = [
            "@no_suspend // KS_NEG_SETUP",
            "fn __bad_region_suspend(sock: UdpSocket) -> String { // KS_NEG_SETUP",
            "    return sock.recv_from(32) // KS_NEG_MARKER",
            "} // KS_NEG_SETUP",
        ]
        for off, nl in enumerate(ns_fn):
            lines.insert(main_idx + off, nl)
        err_line = main_idx + 3
        return NegativeCase(cid, "negative", violation_kind, expected_codes, err_line, err_line, "\n".join(lines) + "\n")

    if violation_kind == "missing_cleanup_obligation":
        # Acquire a `@unique` guard and exit scope without `defer` or `close` -> E0709 live `@unique` lost
        leak_fn = [
            "fn __leaked_guard_scope() -> i64 { // KS_NEG_SETUP",
            "    let __unclosed = KsRegionGuard { id: 404 } // KS_NEG_MARKER",
            "    return 1 // KS_NEG_MARKER",
            "} // KS_NEG_SETUP",
        ]
        for off, nl in enumerate(leak_fn):
            lines.insert(main_idx + off, nl)
        return NegativeCase(
            cid,
            "negative",
            violation_kind,
            expected_codes,
            main_idx + 1,
            main_idx + 4,
            "\n".join(lines) + "\n",
        )

    raise ValueError(violation_kind)


def evaluate_lifecycle_constraint_matrix(
    kova_binary: Path | None,
    prog: KSLifecycleProgram,
    *,
    fault_mode: str = "none",
) -> dict[str, DiagnosticCheckVerdict]:
    """Verify positive lifecycle acceptance + all 3 single-constraint negative rejections."""
    pos_src = emit_lifecycle_kova(prog)
    pos_case = NegativeCase(
        case_id=f"{prog.program_id}-positive",
        polarity="positive_control",
        category="lifecycle_positive_control",
        expected_codes=(),
        expected_line_start=1,
        expected_line_end=len(pos_src.splitlines()),
        source_text=pos_src,
    )
    out: dict[str, DiagnosticCheckVerdict] = {
        "positive_control": evaluate_negative_case_with_kova(kova_binary, pos_case, fault_mode=fault_mode)
    }
    for vkind in LIFECYCLE_NEGATIVE_SPECS:
        nc = mutate_lifecycle_negative(prog, vkind)
        out[vkind] = evaluate_negative_case_with_kova(kova_binary, nc, fault_mode=fault_mode)
    return out


def generate_lifecycle_program(
    seed: int,
    index: int,
    *,
    replay_decisions: list[int] | None = None,
) -> tuple[KSLifecycleProgram, tuple[int, ...]]:
    rng = SplitMix64(seed ^ ((index + 1) * 0xBF58476D1CE4E5B9))
    log = DecisionLog.for_replay(replay_decisions) if replay_decisions is not None else DecisionLog()

    budget = 50 + log.draw(rng, 200)
    scenarios = []
    next_id = 1
    for _ in range(2 + log.draw(rng, 2)):
        n_def = 2 + log.draw(rng, 2)
        d_ids = [next_id + k for k in range(n_def)]
        next_id += n_def
        hid = next_id
        next_id += 1
        scenarios.append({
            "deferred_ids": d_ids,
            "handoff_id": hid,
            "borrow_before_handoff": log.draw(rng, 2) == 0,
            "trigger_error": log.draw(rng, 2) == 1,
            "payload_val": 5 + log.draw(rng, 30),
        })
    return (
        KSLifecycleProgram(
            program_id=f"ks-life-s{seed}-i{index}",
            region_budget=budget,
            scenarios=tuple(scenarios),
            seed=seed,
        ),
        tuple(log.decisions),
    )
