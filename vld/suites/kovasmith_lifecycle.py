"""VLD-C06 (KOV-1111): `kovasmith_lifecycle` Differential & Safety-Obligation Suite Adapter."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from vld.comparator import ComparisonVerdict, Observation, arbitrate_oracles
from vld.kovasmith.lifecycle import (
    KSLifecycleProgram,
    compile_and_run_lifecycle_kova,
    evaluate_lifecycle_constraint_matrix,
    evaluate_lifecycle_reference,
    generate_lifecycle_program,
)
from vld.oracle import OracleDescriptor, OracleRegistry, resolve_kova_binary
from vld.replay import (
    FAILURE_BUNDLE_SCHEMA,
    FailureBundle,
    compute_failure_signature,
)
from vld.suites.json_pilot import PilotRunReport

KOVASMITH_LIFECYCLE_CONTRACT_ID = "contract.kovasmith.v1_ownership_effect_defer_lifecycle"


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_kovasmith_lifecycle_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    resolved_kova = resolve_kova_binary(kova_binary)
    mod_py = repo_root / "vld" / "kovasmith" / "lifecycle.py"
    if resolved_kova is not None:
        reg.register(
            OracleDescriptor(
                oracle_id="kova-compiler-lifecycle",
                language="kova",
                version=f"kova:{resolved_kova.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-unique-defer-effect-runtime",
                source_sha256=_file_sha256(mod_py),
                command=(str(resolved_kova),),
            )
        )
    reg.register(
        OracleDescriptor(
            oracle_id="kovasmith-lifecycle-stack-ref",
            language="python",
            version=f"cpython-{sys.version_info.major}.{sys.version_info.minor}",
            license="Apache-2.0 OR MIT",
            underlying_impl="independent-lifo-cleanup-and-ownership-model",
            source_sha256=_file_sha256(mod_py),
            command=None,
        )
    )
    return reg


def _eval_single(
    prog: KSLifecycleProgram,
    *,
    resolved_kova: Path | None,
    fault_mode: str = "none",
) -> tuple[ComparisonVerdict, str]:
    ref_trace = evaluate_lifecycle_reference(prog, fault_mode="none")
    ref_obs = Observation(
        "kovasmith-lifecycle-stack-ref",
        "ok",
        value={
            "event_trace": ref_trace.value_str,
            "constraints": {
                "positive_control": "ExpectedAccept",
                "ownership_double_move": "ExpectedReject",
                "cross_suspension_violation": "ExpectedReject",
                "missing_cleanup_obligation": "ExpectedReject",
            },
        },
    )

    diag_fault = fault_mode if fault_mode in ("false_accept", "false_reject_valid") else "none"
    run_fault = fault_mode if fault_mode == "fifo_defer_order" else "none"
    cmat = evaluate_lifecycle_constraint_matrix(resolved_kova, prog, fault_mode=diag_fault)
    obs_constraints = {k: v.classification for k, v in cmat.items()}

    if resolved_kova is not None:
        target_id = "kova-compiler-lifecycle"
        tres = compile_and_run_lifecycle_kova(resolved_kova, prog, fault_mode=run_fault)
    else:
        target_id = "kovasmith-lifecycle-fallback"
        tres = evaluate_lifecycle_reference(prog, fault_mode=run_fault)

    if tres.outcome == "Pass":
        t_obs = Observation(
            target_id,
            "ok",
            value={"event_trace": tres.value_str, "constraints": obs_constraints},
        )
    else:
        t_obs = Observation(target_id, "reject", error_category=tres.trap or tres.outcome)
    return arbitrate_oracles(t_obs, [ref_obs], mode="typed_structural"), target_id


def run_kovasmith_lifecycle_suite(
    repo_root: Path,
    *,
    mode: str = "corpus",
    target: str = "auto",
    kova_binary: Path | None = None,
    seed: int = 42,
    budget: int = 6,
    fault_mode: str = "none",
    toolchain_digest: str | None = None,
    use_node_oracle: bool = False,
) -> PilotRunReport:
    del target, use_node_oracle
    resolved_kova = resolve_kova_binary(kova_binary)
    reg = build_kovasmith_lifecycle_registry(repo_root, kova_binary=resolved_kova)
    target_id = "kova-compiler-lifecycle" if resolved_kova is not None else "kovasmith-lifecycle-fallback"
    oracles_used = (target_id, "kovasmith-lifecycle-stack-ref")

    cases: list[tuple[str, KSLifecycleProgram, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        golden = json.loads(
            (repo_root / "suites" / "kovasmith" / "lifecycle_golden.v1.json").read_text(encoding="utf-8")
        )
        for item in golden["cases"]:
            cases.append((item["case_id"], KSLifecycleProgram.from_dict(item["program"]), None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            p, dlog = generate_lifecycle_program(seed, idx)
            cases.append((p.program_id, p, seed, dlog))

    matched = 0
    mismatched = 0
    bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None]] = []

    for cid, prog, cseed, dlog in cases:
        verdict, _ = _eval_single(prog, resolved_kova=resolved_kova, fault_mode=fault_mode)
        case_verdicts.append((cid, verdict.verdict, verdict.reason))
        if verdict.verdict == "match":
            matched += 1
        else:
            mismatched += 1
            sig = compute_failure_signature("kovasmith_lifecycle", verdict.verdict, verdict.outcome, verdict.reason or "")
            raw_bytes = json.dumps(prog.to_dict(), sort_keys=True, ensure_ascii=False).encode("utf-8")
            bundles.append(
                FailureBundle(
                    schema_version=FAILURE_BUNDLE_SCHEMA,
                    bundle_id=f"fb-{cid}-{sig[:8]}",
                    suite="kovasmith_lifecycle",
                    case_id=cid,
                    signature=sig,
                    verdict=verdict.verdict,
                    outcome=verdict.outcome,
                    reason=verdict.reason or "mismatch",
                    input_hex=raw_bytes.hex(),
                    seed=cseed,
                    decision_log=dlog,
                    contract_id=KOVASMITH_LIFECYCLE_CONTRACT_ID,
                    toolchain_digest=toolchain_digest,
                    oracles=oracles_used,
                    replay_command="python3 -m vld replay --bundle <bundle_path>",
                )
            )

    return PilotRunReport(
        suite="kovasmith_lifecycle",
        mode=mode,
        target_oracle=target_id,
        total_cases=len(cases),
        matched=matched,
        mismatched=mismatched,
        disputed=0,
        inconclusive=0,
        oracles_used=oracles_used,
        failure_bundles=tuple(bundles),
        case_verdicts=tuple(case_verdicts),
        oracle_lock_manifest=reg.lock_manifest(),
    )


def replay_kovasmith_lifecycle_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    del repo_root
    prog = KSLifecycleProgram.from_dict(json.loads(bytes.fromhex(bundle.input_hex).decode("utf-8")))
    resolved_kova = resolve_kova_binary(kova_binary) if "kova-compiler-lifecycle" in bundle.oracles else None
    verdict, _ = _eval_single(prog, resolved_kova=resolved_kova, fault_mode=fault_mode)
    return verdict
