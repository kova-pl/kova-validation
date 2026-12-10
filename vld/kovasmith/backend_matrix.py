"""VLD-C07 (KOV-1112): Multi-Backend, Optimization-Level & Architecture Differential Execution Matrix.

Executes `KSProgram` across all available Kova backends and optimization levels:
- `direct_o0`: `--backend=direct -O0` (Native Direct/Debug backend)
- `llvm_o0`: `--backend=llvm -O0`
- `llvm_o2`: `--backend=llvm -O2`
- `llvm_o3`: `--backend=llvm -O3`
- `wasm32_v8`: `--target=wasm32-unknown-unknown` executed live inside Node V8 `WebAssembly`

Compares ONLY deterministic observable channels (return values, explicit trace outputs,
canonical trap categories) against BOTH independent reference evaluators
(`kovasmith-python-scalar-ref` & `kovasmith-node-bigint-ref`) so that:
1. Single-backend optimizer wrong-code bugs (`llvm_o3_wrong_code`) are pinpointed.
2. Shared front-end/lowering wrong-code bugs (`all_kova_backends_shared_bug`) where all 5
   compiler backends agree with each other on a wrong value are STILL caught fail-closed
   by the independent evaluators.
3. Reference-oracle internal disputes (`reference_oracle_dispute`) are isolated as `disputed`.
4. `Unsupported` features and unavailable cross-architecture runners (`aarch64_linux` on `x86_64`
   or vice-versa) are explicitly listed separately and never counted as `Pass`.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from vld.kova_build_inputs import KovaBuildInputs
from vld.kovasmith.emitter import (
    _emit_function,
    _emit_resource,
    classify_kova_trap_stderr,
    compile_and_run_kova_program,
)
from vld.kovasmith.evaluator import (
    EvalResult,
    evaluate_program,
    evaluate_program_with_node_ref,
)
from vld.kovasmith.model import (
    SIGNED_INT_TYPES,
    KSProgram,
    audit_program_legality,
)

NATIVE_BACKEND_MATRIX: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("direct_o0", ("--backend=direct", "-O0"), ("x86_64", "amd64")),
    ("llvm_o0", ("--backend=llvm", "-O0"), ("x86_64", "amd64", "aarch64", "arm64")),
    ("llvm_o2", ("--backend=llvm", "-O2"), ("x86_64", "amd64", "aarch64", "arm64")),
    ("llvm_o3", ("--backend=llvm", "-O3"), ("x86_64", "amd64", "aarch64", "arm64")),
)


@dataclass(frozen=True)
class BackendMatrixCellResult:
    program_id: str
    verdict: str  # match | mismatch | disputed | unsupported | inconclusive
    reference_observation: dict[str, Any]
    backend_observations: dict[str, dict[str, Any]]
    diverging_backends: tuple[str, ...]
    platform_isolated_targets: tuple[dict[str, str], ...]
    reason: str | None = None
    oracles_used: tuple[str, ...] = ()

    @property
    def executed_on_target(self) -> bool:
        return any(obs["outcome"] in ("Pass", "CompileReject", "RuntimeTrap")
                   for obs in self.backend_observations.values())

    def to_dict(self) -> dict[str, Any]:
        return {
            "program_id": self.program_id,
            "verdict": self.verdict,
            "reference_observation": self.reference_observation,
            "backend_observations": self.backend_observations,
            "executed_on_target": self.executed_on_target,
            "diverging_backends": list(self.diverging_backends),
            "platform_isolated_targets": list(self.platform_isolated_targets),
            "reason": self.reason,
            "oracles_used": list(self.oracles_used),
        }


def detect_host_architecture() -> str:
    mach = platform.machine().lower()
    if mach in ("x86_64", "amd64"):
        return "x86_64"
    if mach in ("aarch64", "arm64"):
        return "aarch64"
    return mach


def probe_platform_availability(*, has_kova: bool, has_node: bool) -> tuple[list[str], list[dict[str, str]]]:
    """Return `(active_backend_ids, isolated_platform_targets)` for the current host."""
    arch = detect_host_architecture()
    active: list[str] = []
    isolated: list[dict[str, str]] = []

    if not has_kova:
        return active, [{"target_id": "all_kova_backends", "status": "toolchain_unavailable", "reason": "kova binary not present"}]

    for bid, _, supported_archs in NATIVE_BACKEND_MATRIX:
        if arch in supported_archs:
            active.append(bid)
        else:
            isolated.append({
                "target_id": bid,
                "status": "platform_unavailable",
                "reason": f"host_arch={arch} not in {supported_archs}",
            })

    if has_node:
        active.append("wasm32_v8")
    else:
        isolated.append({
            "target_id": "wasm32_v8",
            "status": "platform_unavailable",
            "reason": "node V8 WebAssembly host unavailable",
        })

    # Always explicitly record cross-architecture peer target status (x86_64 vs aarch64)
    peer_arch = "aarch64-unknown-linux-gnu" if arch == "x86_64" else "x86_64-unknown-linux-gnu"
    qemu_bin = shutil.which("qemu-aarch64" if arch == "x86_64" else "qemu-x86_64")
    if not qemu_bin:
        isolated.append({
            "target_id": f"cross_{peer_arch}",
            "status": "platform_unavailable",
            "reason": f"host_arch={arch}; cross user-mode emulator for {peer_arch} not installed",
        })
    return active, isolated


def emit_wasm_kova_source(program: KSProgram, *, fault_mode: str = "none") -> tuple[str, str]:
    """Emit a freestanding `wasm32-unknown-unknown` Kova module exporting `ks_wasm_entry`."""
    chunks: list[str] = [
        f"//! KovaSmith Wasm32 freestanding module: {program.program_id}",
        "package main",
        "",
    ]
    for res in program.resources:
        chunks.append(_emit_resource(res))
    loop_counter = [0]
    stmt_fault = "wrong_code_skip_loop" if fault_mode == "all_kova_backends_shared_bug" else "none"
    for fn in program.functions:
        chunks.append(_emit_function(fn, loop_counter, fault_mode=stmt_fault))

    ret_ty = program.expected_contract.return_type
    call_expr = f"{program.entry_fn}()"
    if fault_mode in ("wasm32_wrong_code", "all_kova_backends_shared_bug") and ret_ty in SIGNED_INT_TYPES:
        call_expr = f"({call_expr} ^ builtin.lossy_to[{ret_ty}](1))"

    if ret_ty == "bool":
        abi_kind = "bool_i32"
        export_fn = (
            '@export("ks_wasm_entry")\n'
            "pub fn ks_wasm_entry() -> i32 {\n"
            f"    return if {call_expr} {{ builtin.lossy_to[i32](1) }} else {{ builtin.lossy_to[i32](0) }}\n"
            "}\n"
        )
    elif ret_ty == "f64":
        abi_kind = "f64"
        export_fn = (
            '@export("ks_wasm_entry")\n'
            "pub fn ks_wasm_entry() -> f64 {\n"
            f"    return {call_expr}\n"
            "}\n"
        )
    elif ret_ty == "u64":
        abi_kind = "u64"
        export_fn = (
            '@export("ks_wasm_entry")\n'
            "pub fn ks_wasm_entry() -> u64 {\n"
            f"    return {call_expr}\n"
            "}\n"
        )
    elif ret_ty == "i64":
        abi_kind = "i64"
        export_fn = (
            '@export("ks_wasm_entry")\n'
            "pub fn ks_wasm_entry() -> i64 {\n"
            f"    return {call_expr}\n"
            "}\n"
        )
    else:
        # Sub-64-bit signed/unsigned integers widen losslessly to i64 across Wasm boundary
        abi_kind = "i64"
        export_fn = (
            '@export("ks_wasm_entry")\n'
            "pub fn ks_wasm_entry() -> i64 {\n"
            f"    return builtin.to[i64]({call_expr})\n"
            "}\n"
        )

    chunks.append(export_fn)
    chunks.append("fn main() -> void {}\n")
    return "\n".join(chunks), abi_kind


_WASM_RUNNER_JS = r"""
const fs = require("node:fs");
const [wasmPath, abiKind] = process.argv.slice(1);

(async () => {
  const bytes = fs.readFileSync(wasmPath);
  const { instance } = await WebAssembly.instantiate(bytes, {});
  try {
    const raw = instance.exports.ks_wasm_entry();
    let valStr;
    if (abiKind === "bool_i32") {
      valStr = Number(raw) !== 0 ? "true" : "false";
    } else if (abiKind === "u64") {
      valStr = BigInt.asUintN(64, BigInt(raw)).toString(10);
    } else if (abiKind === "i64") {
      valStr = BigInt.asIntN(64, BigInt(raw)).toString(10);
    } else if (abiKind === "f64") {
      const f = Object.is(Number(raw), -0) ? 0 : Number(raw);
      const buf = new ArrayBuffer(8);
      const dv = new DataView(buf);
      dv.setFloat64(0, f, false);
      valStr = "f64:0x" + dv.getBigUint64(0, false).toString(16).padStart(16, "0");
    } else {
      throw new Error("unknown abiKind " + abiKind);
    }
    process.stdout.write(JSON.stringify({ outcome: "Pass", value_str: valStr, trap_msg: null }));
  } catch (err) {
    let msg = String(err && err.message ? err.message : err);
    if (typeof instance.exports.keel_wasm_last_trap_message === "function" && instance.exports.memory) {
      const ptr = instance.exports.keel_wasm_last_trap_message();
      if (ptr > 0) {
        const mem = new Uint8Array(instance.exports.memory.buffer);
        let end = ptr;
        while (end < mem.length && mem[end] !== 0) end++;
        const decoded = Buffer.from(mem.subarray(ptr, end)).toString("utf8");
        if (decoded) msg = decoded;
      }
    }
    process.stdout.write(JSON.stringify({ outcome: "RuntimeTrap", value_str: null, trap_msg: msg }));
  }
})();
"""


def compile_and_run_wasm_program(
    kova_binary: Path,
    program: KSProgram,
    *,
    fault_mode: str = "none",
) -> EvalResult:
    """Compile `program` to `wasm32-unknown-unknown` and execute inside Node V8 WebAssembly."""
    node_bin = shutil.which("node")
    if not node_bin:
        return EvalResult(outcome="Unsupported", return_type=program.expected_contract.return_type, trap="no_node")

    src_text, abi_kind = emit_wasm_kova_source(program, fault_mode=fault_mode)
    inputs = KovaBuildInputs.from_compiler(kova_binary)
    digest = inputs.cache_key("wasm32-unknown-unknown", src_text)

    cache_dir = Path(tempfile.gettempdir()) / "vld-kovasmith-bin-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    global_cache = Path(tempfile.gettempdir()) / "vld-kova-global-cache" / inputs.cache_key()
    global_cache.mkdir(parents=True, exist_ok=True)

    wasm_path = cache_dir / f"ks_{digest}.wasm"
    if not wasm_path.is_file():
        with tempfile.TemporaryDirectory(prefix="vld-ks-wasm-", dir=cache_dir) as directory:
            work_dir = Path(directory)
            sf = work_dir / "main.kova"
            sf.write_text(src_text, encoding="utf-8")
            tw = work_dir / "out.wasm"
            bp = subprocess.run(
                [
                    str(inputs.compiler),
                    "build",
                    "--global-cache-dir",
                    str(global_cache),
                    "--target=wasm32-unknown-unknown",
                    str(sf),
                    "-o",
                    str(tw),
                ],
                capture_output=True,
                text=True,
                timeout=35.0,
            )
            if bp.returncode != 0 or not tw.is_file():
                return EvalResult(
                    outcome="CompileReject",
                    return_type=program.expected_contract.return_type,
                    trap=bp.stderr.strip()[:240],
                )
            inputs.verify_current()
            tw.replace(wasm_path)

    np = subprocess.run(
        [node_bin, "-e", _WASM_RUNNER_JS, str(wasm_path), abi_kind],
        capture_output=True,
        text=True,
        timeout=5.0,
    )
    if np.returncode != 0:
        return EvalResult(
            outcome="RuntimeTrap",
            return_type=program.expected_contract.return_type,
            trap=f"wasm_host_error:{np.stderr.strip()[:120]}",
        )
    data = json.loads(np.stdout)
    if data["outcome"] == "Pass":
        return EvalResult(
            outcome="Pass",
            return_type=program.expected_contract.return_type,
            value_str=str(data["value_str"]),
        )
    return EvalResult(
        outcome="RuntimeTrap",
        return_type=program.expected_contract.return_type,
        trap=classify_kova_trap_stderr(str(data.get("trap_msg") or "")),
    )


def _norm_eval_dict(res: EvalResult) -> dict[str, Any]:
    if res.outcome == "Pass":
        return {"outcome": "Pass", "value": res.value_str}
    return {"outcome": res.outcome, "trap": res.trap}


def _observe_backend(run: Callable[[], EvalResult]) -> dict[str, Any]:
    try:
        return _norm_eval_dict(run())
    except subprocess.TimeoutExpired as exc:
        return {"outcome": "Timeout", "trap": "backend_timeout", "timeout_s": exc.timeout}


def evaluate_program_across_backend_matrix(
    repo_root: Path,
    program: KSProgram,
    *,
    kova_binary: Path | None,
    use_node_oracle: bool = True,
    fault_mode: str = "none",
) -> BackendMatrixCellResult:
    """Execute `program` across independent evaluators + all available Kova native/LLVM/Wasm backends."""
    has_node = bool(shutil.which("node"))
    active, isolated_targets = probe_platform_availability(has_kova=(kova_binary is not None), has_node=has_node)
    node_ref_id = "kovasmith-node-bigint-ref"
    node_ref_available = has_node and (repo_root / "vld" / "workers" / "node_kovasmith_scalar_ref.mjs").is_file()
    if use_node_oracle and not node_ref_available:
        isolated_targets.append({
            "target_id": node_ref_id,
            "status": "platform_unavailable",
            "reason": "node runtime unavailable" if not has_node else "Node reference worker unavailable",
        })

    leg = audit_program_legality(program, repo_root=repo_root)
    if leg.status == "unsupported":
        return BackendMatrixCellResult(
            program_id=program.program_id,
            verdict="unsupported",
            reference_observation={"outcome": "Unsupported", "reasons": list(leg.unsupported_reasons)},
            backend_observations={},
            diverging_backends=(),
            platform_isolated_targets=tuple(isolated_targets),
            reason="unsupported_v1_feature",
        )

    # 1. Evaluate independent reference oracles first (so shared compiler bugs cannot hide behind consensus!)
    py_fault = "python_floor_div" if fault_mode == "reference_oracle_dispute" else "none"
    py_ref = _norm_eval_dict(evaluate_program(program, repo_root=repo_root, fault_mode=py_fault))
    oracles_used = ["kovasmith-python-scalar-ref"]
    if kova_binary is None:
        return BackendMatrixCellResult(
            program_id=program.program_id,
            verdict="inconclusive",
            reference_observation=py_ref,
            backend_observations={},
            diverging_backends=(),
            platform_isolated_targets=tuple(isolated_targets),
            reason="kova compiler unavailable",
            oracles_used=tuple(oracles_used),
        )

    incomplete: list[str] = []
    if use_node_oracle and not node_ref_available:
        incomplete.append("requested Node reference unavailable")
    elif use_node_oracle:
        oracles_used.append(node_ref_id)
        try:
            node_ref = _norm_eval_dict(evaluate_program_with_node_ref(repo_root, program))
        except subprocess.TimeoutExpired:
            incomplete.append("Node reference timeout")
        else:
            if node_ref != py_ref:
                return BackendMatrixCellResult(
                    program_id=program.program_id,
                    verdict="disputed",
                    reference_observation={"python_ref": py_ref, "node_ref": node_ref},
                    backend_observations={},
                    diverging_backends=(),
                    platform_isolated_targets=tuple(isolated_targets),
                    reason=f"reference_oracle_disagreement:{py_ref} vs {node_ref}",
                    oracles_used=tuple(oracles_used),
                )

    backend_obs: dict[str, dict[str, Any]] = {}
    for bid, flags, _ in NATIVE_BACKEND_MATRIX:
        if bid not in active:
            continue
        wrong_code = fault_mode == "all_kova_backends_shared_bug" or (
            fault_mode == "llvm_o3_wrong_code" and bid == "llvm_o3"
        )
        backend_obs[bid] = _observe_backend(
            lambda: compile_and_run_kova_program(
                kova_binary, program, backend_flags=flags, fault_mode="wrong_code_flip_sign" if wrong_code else "none"
            )
        )
    if "wasm32_v8" in active:
        w_fault = fault_mode if fault_mode in ("all_kova_backends_shared_bug", "wasm32_wrong_code") else "none"
        backend_obs["wasm32_v8"] = _observe_backend(
            lambda: compile_and_run_wasm_program(kova_binary, program, fault_mode=w_fault)
        )

    oracles_used.extend(f"kova-{bid.replace('_', '-')}" for bid in backend_obs)
    timed_out = [bid for bid, obs in backend_obs.items() if obs["outcome"] == "Timeout"]
    if timed_out:
        incomplete.append(f"backend timeout: {', '.join(timed_out)}")
    if not backend_obs:
        incomplete.append("no Kova backend available on this host")
    diverging = [bid for bid, obs in backend_obs.items() if bid not in timed_out and obs != py_ref]

    reason = None
    verdict = "match"
    if diverging:
        all_same_wrong = len(diverging) == len(backend_obs) and len({json.dumps(v, sort_keys=True) for v in backend_obs.values()}) == 1
        tag = "shared_compiler_wrong_code_across_all_backends" if all_same_wrong else "backend_divergence"
        verdict = "mismatch"
        reason = f"{tag}:diverging={diverging},ref={py_ref},got={backend_obs[diverging[0]]}"
    elif incomplete:
        verdict = "inconclusive"
    if incomplete:
        reason = "; ".join(([reason] if reason else []) + incomplete)

    return BackendMatrixCellResult(
        program_id=program.program_id,
        verdict=verdict,
        reference_observation=py_ref,
        backend_observations=backend_obs,
        diverging_backends=tuple(diverging),
        platform_isolated_targets=tuple(isolated_targets),
        reason=reason,
        oracles_used=tuple(oracles_used),
    )
