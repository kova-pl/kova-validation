"""VLD-C03 (KOV-1095): `kovasmith_scalar` CLI Differential Suite Adapter."""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
from pathlib import Path
from typing import Any

from vld.comparator import ComparisonVerdict, Observation, arbitrate_oracles
from vld.kova_build_inputs import KovaBuildInputs
from vld.kovasmith.emitter import compile_and_run_kova_program
from vld.kovasmith.evaluator import evaluate_program, evaluate_program_with_node_ref
from vld.kovasmith.generator import generate_kovasmith_program, shrink_kovasmith_program
from vld.kovasmith.model import KSProgram
from vld.oracle import OracleDescriptor, OracleRegistry, resolve_kova_binary
from vld.replay import (
    FAILURE_BUNDLE_SCHEMA,
    FailureBundle,
    compute_failure_signature,
)
from vld.suites.json_pilot import PilotRunReport

KOVASMITH_SCALAR_CONTRACT_ID = "contract.kovasmith.v1_deterministic_scalar"


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _eval_result_to_obs(oracle_id: str, res_outcome: str, val_str: str | None, trap: str | None) -> Observation:
    if res_outcome == "Pass":
        return Observation(oracle_id, "ok", value={"outcome": "Pass", "value": val_str})
    if res_outcome == "RuntimeTrap":
        return Observation(oracle_id, "ok", value={"outcome": "RuntimeTrap", "trap": trap})
    return Observation(oracle_id, "reject", error_category=trap or res_outcome)


def build_kovasmith_scalar_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    resolved_kova = resolve_kova_binary(kova_binary)
    emitter_py = repo_root / "vld" / "kovasmith" / "emitter.py"
    eval_py = repo_root / "vld" / "kovasmith" / "evaluator.py"
    node_ref = repo_root / "vld" / "workers" / "node_kovasmith_scalar_ref.mjs"

    if resolved_kova is not None:
        reg.register(
            OracleDescriptor(
                oracle_id="kova-compiler-scalar-o0",
                language="kova",
                version=f"kova:{resolved_kova.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-llvm-o0-native",
                source_sha256=_file_sha256(emitter_py),
                command=(str(resolved_kova),),
            )
        )
    reg.register(
        OracleDescriptor(
            oracle_id="kovasmith-python-scalar-ref",
            language="python",
            version=f"cpython-{sys.version_info.major}.{sys.version_info.minor}",
            license="Apache-2.0 OR MIT",
            underlying_impl="cleanroom-fixed-width-scalar-evaluator",
            source_sha256=_file_sha256(eval_py),
            command=None,
        )
    )
    node_bin = shutil.which("node")
    if node_bin and node_ref.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="kovasmith-node-bigint-ref",
                language="javascript",
                version="node-v8-bigint-dataview",
                license="MIT",
                underlying_impl="v8-bigint-float64-evaluator",
                source_sha256=_file_sha256(node_ref),
                command=(node_bin, str(node_ref)),
            )
        )
    return reg


def evaluate_single_kovasmith_program(
    repo_root: Path,
    prog: KSProgram,
    *,
    resolved_kova: Path | None,
    use_node_oracle: bool = False,
    fault_mode: str = "none",
    build_inputs: KovaBuildInputs | None = None,
) -> tuple[ComparisonVerdict, str]:
    py_ref = evaluate_program(prog, repo_root=repo_root)
    refs = [_eval_result_to_obs("kovasmith-python-scalar-ref", py_ref.outcome, py_ref.value_str, py_ref.trap)]
    if use_node_oracle and shutil.which("node"):
        n_ref = evaluate_program_with_node_ref(repo_root, prog)
        refs.append(_eval_result_to_obs("kovasmith-node-bigint-ref", n_ref.outcome, n_ref.value_str, n_ref.trap))

    if resolved_kova is not None:
        target_id = "kova-compiler-scalar-o0"
        k_res = compile_and_run_kova_program(
            resolved_kova, prog, backend_flags=("-O0",), fault_mode=fault_mode,
            build_inputs=build_inputs,
        )
        t_obs = _eval_result_to_obs(target_id, k_res.outcome, k_res.value_str, k_res.trap)
    else:
        target_id = "kovasmith-python-scalar-target"
        t_res = evaluate_program(prog, repo_root=repo_root, fault_mode=fault_mode)
        t_obs = _eval_result_to_obs(target_id, t_res.outcome, t_res.value_str, t_res.trap)

    return arbitrate_oracles(t_obs, refs, mode="typed_structural"), target_id


def run_kovasmith_scalar_suite(
    repo_root: Path,
    *,
    mode: str = "corpus",
    target: str = "auto",
    kova_binary: Path | None = None,
    seed: int = 42,
    budget: int = 12,
    fault_mode: str = "none",
    toolchain_digest: str | None = None,
    use_node_oracle: bool = False,
) -> PilotRunReport:
    del target
    resolved_kova = resolve_kova_binary(kova_binary)
    reg = build_kovasmith_scalar_registry(repo_root, kova_binary=resolved_kova)
    target_id = "kova-compiler-scalar-o0" if resolved_kova is not None else "kovasmith-python-scalar-target"
    build_inputs = KovaBuildInputs.from_compiler(resolved_kova) if resolved_kova is not None else None
    oracles_used = [target_id, "kovasmith-python-scalar-ref"]
    if use_node_oracle and reg.has("kovasmith-node-bigint-ref"):
        oracles_used.append("kovasmith-node-bigint-ref")

    programs: list[tuple[str, KSProgram, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        golden = json.loads(
            (repo_root / "suites" / "kovasmith" / "scalar_golden_cases.v1.json").read_text(encoding="utf-8")
        )
        for item in golden["cases"]:
            p = KSProgram.from_dict(item["program"])
            programs.append((item["case_id"], p, None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            p, dlog, _ = generate_kovasmith_program(seed, idx)
            programs.append((p.program_id, p, seed, dlog))

    matched = 0
    mismatched = 0
    disputed = 0
    inconclusive = 0
    bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None, bool]] = []

    for cid, prog, cseed, dlog in programs:
        verdict, _ = evaluate_single_kovasmith_program(
            repo_root,
            prog,
            resolved_kova=resolved_kova,
            use_node_oracle=use_node_oracle,
            fault_mode=fault_mode,
            build_inputs=build_inputs,
        )
        case_verdicts.append((cid, verdict.verdict, verdict.reason, verdict.executed_on_target))
        if verdict.verdict == "match":
            matched += 1
        elif verdict.verdict == "mismatch":
            mismatched += 1
            reason_prefix = (verdict.reason or "mismatch").split(":", 1)[0]

            def _pred(cand: KSProgram, expected_prefix: str = reason_prefix, expected_outcome: str = verdict.outcome) -> bool:
                v, _ = evaluate_single_kovasmith_program(
                    repo_root,
                    cand,
                    resolved_kova=resolved_kova,
                    use_node_oracle=False,
                    fault_mode=fault_mode,
                    build_inputs=build_inputs,
                )
                return (
                    v.verdict == "mismatch"
                    and v.outcome == expected_outcome
                    and (v.reason or "").split(":", 1)[0] == expected_prefix
                )

            shrunk = shrink_kovasmith_program(prog, _pred, repo_root=repo_root)
            shrunk_verdict, _ = evaluate_single_kovasmith_program(
                repo_root,
                shrunk,
                resolved_kova=resolved_kova,
                use_node_oracle=False,
                fault_mode=fault_mode,
                build_inputs=build_inputs,
            )
            verdict = shrunk_verdict
            sig = compute_failure_signature("kovasmith_scalar", verdict.verdict, verdict.outcome, verdict.reason or "")
            shrunk_bytes = json.dumps(shrunk.to_dict(), sort_keys=True, ensure_ascii=False).encode("utf-8")
            bundles.append(
                FailureBundle(
                    schema_version=FAILURE_BUNDLE_SCHEMA,
                    bundle_id=f"fb-{cid}-{sig[:8]}",
                    suite="kovasmith_scalar",
                    case_id=cid,
                    signature=sig,
                    verdict=verdict.verdict,
                    outcome=verdict.outcome,
                    reason=verdict.reason or "mismatch",
                    input_hex=shrunk_bytes.hex(),
                    seed=cseed,
                    decision_log=dlog,
                    contract_id=KOVASMITH_SCALAR_CONTRACT_ID,
                    toolchain_digest=toolchain_digest,
                    oracles=tuple(oracles_used),
                    replay_command="python3 -m vld replay --bundle <bundle_path>",
                )
            )
        elif verdict.verdict == "disputed":
            disputed += 1
        else:
            inconclusive += 1

    locks = reg.lock_manifest()
    if build_inputs is not None:
        if KovaBuildInputs.from_compiler(build_inputs.compiler) != build_inputs:
            raise RuntimeError("Kova compiler or SDK changed during the scalar run")
        locks["oracles"][target_id]["build"] = build_inputs.metadata()
    return PilotRunReport(
        suite="kovasmith_scalar",
        mode=mode,
        target_oracle=target_id,
        total_cases=len(programs),
        matched=matched,
        mismatched=mismatched,
        disputed=disputed,
        inconclusive=inconclusive,
        oracles_used=tuple(oracles_used),
        failure_bundles=tuple(bundles),
        case_verdicts=tuple(case_verdicts),
        oracle_lock_manifest=locks,
    )


def replay_kovasmith_scalar_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    prog = KSProgram.from_dict(json.loads(bytes.fromhex(bundle.input_hex).decode("utf-8")))
    resolved_kova = resolve_kova_binary(kova_binary) if "kova-compiler-scalar-o0" in bundle.oracles else None
    verdict, _ = evaluate_single_kovasmith_program(
        repo_root,
        prog,
        resolved_kova=resolved_kova,
        use_node_oracle=False,
        fault_mode=fault_mode,
    )
    return verdict
