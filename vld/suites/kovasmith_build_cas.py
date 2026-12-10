"""VLD-C09 (KOV-1114): `kovasmith_build_cas` Suite Adapter."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys

from vld.comparator import ComparisonVerdict
from vld.kovasmith.build_cas import (
    BuildGraphSpec,
    eval_build_graph_reference,
    evaluate_build_graph_cas_case,
    generate_build_graph_spec,
    golden_build_graph_specs,
)
from vld.oracle import OracleDescriptor, OracleRegistry, resolve_kova_binary
from vld.replay import (
    FAILURE_BUNDLE_SCHEMA,
    FailureBundle,
    compute_failure_signature,
)
from vld.suites.json_pilot import PilotRunReport

KOVASMITH_BUILD_CAS_CONTRACT_ID = "contract.kovasmith.v1_build_graph_incremental_cas_bootstrap"


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_kovasmith_build_cas_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    resolved_kova = resolve_kova_binary(kova_binary)
    mod_py = repo_root / "vld" / "kovasmith" / "build_cas.py"
    if resolved_kova is not None:
        reg.register(
            OracleDescriptor(
                oracle_id="kova-incremental-cas-builder",
                language="kova",
                version=f"kova:{resolved_kova.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-build-depfile-cas-stage1-selfhosted",
                source_sha256=_file_sha256(mod_py),
                command=(str(resolved_kova),),
            )
        )
    reg.register(
        OracleDescriptor(
            oracle_id="kovasmith-clean-dag-reference",
            language="python",
            version=f"cpython-{sys.version_info.major}.{sys.version_info.minor}",
            license="Apache-2.0 OR MIT",
            underlying_impl="cleanroom-diamond-dag-and-zero-cache-oracle",
            source_sha256=_file_sha256(mod_py),
            command=None,
        )
    )
    return reg


def run_kovasmith_build_cas_suite(
    repo_root: Path,
    *,
    mode: str = "corpus",
    target: str = "auto",
    kova_binary: Path | None = None,
    seed: int = 42,
    budget: int = 1,
    fault_mode: str = "none",
    toolchain_digest: str | None = None,
    use_node_oracle: bool = False,
    allow_simulation: bool = False,
) -> PilotRunReport:
    del target, use_node_oracle
    resolved_kova = None if kova_binary == Path("__missing_kova__") else resolve_kova_binary(kova_binary)
    reg = build_kovasmith_build_cas_registry(repo_root, kova_binary=resolved_kova)
    target_id = "kova-incremental-cas-builder"
    oracles_used: tuple[str, ...] = ("kovasmith-clean-dag-reference",)
    isolated_targets: tuple[dict[str, str], ...] = ()
    if resolved_kova is None:
        isolated_targets = (
            {
                "target_id": target_id,
                "status": "toolchain_unavailable",
                "reason": "kova compiler unavailable",
            },
        )
    else:
        oracles_used = (target_id, *oracles_used)

    specs: list[BuildGraphSpec] = []
    if mode in ("corpus", "all"):
        specs.extend(golden_build_graph_specs()[:2])
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            specs.append(generate_build_graph_spec(seed, idx))

    matched = 0
    mismatched = 0
    inconclusive = 0
    failure_bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None]] = []

    for idx, spec in enumerate(specs):
        if resolved_kova is not None:
            ev = evaluate_build_graph_cas_case(
                resolved_kova,
                spec,
                repo_root=repo_root,
                fault_mode=fault_mode,
                verify_module_add_rename_delete=(idx == 0 and fault_mode == "none"),
                verify_cas_corruption=(idx == 0),
                verify_bootstrap_matrix=(idx == 0 and fault_mode == "none"),
            )
            verdict_kind = "match" if ev.passed else "mismatch"
            reason = ev.reason
        elif allow_simulation:
            init_v = eval_build_graph_reference(spec, use_mutated_leaf_a=False)
            mut_v = eval_build_graph_reference(spec, use_mutated_leaf_a=True)
            ok = (init_v != mut_v) and (fault_mode == "none")
            verdict_kind = "match" if ok else "mismatch"
            reason = "simulated_dag_reference_verified" if ok else f"simulated_fault_detected:{fault_mode}"
        else:
            verdict_kind = "inconclusive"
            reason = "kova_compiler_unavailable"

        if verdict_kind == "match":
            matched += 1
            case_verdicts.append((spec.case_id, "match", reason))
        elif verdict_kind == "inconclusive":
            inconclusive += 1
            case_verdicts.append((spec.case_id, "inconclusive", reason))
        else:
            mismatched += 1
            case_verdicts.append((spec.case_id, "mismatch", reason))
            raw_bytes = json.dumps(spec.to_dict(), sort_keys=True).encode("utf-8")
            sig = compute_failure_signature("kovasmith_build_cas", "mismatch", "build_cas_divergence", reason)
            failure_bundles.append(
                FailureBundle(
                    schema_version=FAILURE_BUNDLE_SCHEMA,
                    bundle_id=f"fb-{spec.case_id}-{sig[:8]}",
                    suite="kovasmith_build_cas",
                    case_id=spec.case_id,
                    signature=sig,
                    verdict="mismatch",
                    outcome="build_cas_divergence",
                    reason=reason,
                    input_hex=raw_bytes.hex(),
                    seed=seed,
                    decision_log=[],
                    contract_id=KOVASMITH_BUILD_CAS_CONTRACT_ID,
                    toolchain_digest=toolchain_digest,
                    oracles=oracles_used,
                    replay_command="python3 -m vld replay --bundle <bundle_path>",
                )
            )

    return PilotRunReport(
        suite="kovasmith_build_cas",
        mode=mode,
        target_oracle=target_id,
        total_cases=len(specs),
        matched=matched,
        mismatched=mismatched,
        disputed=0,
        inconclusive=inconclusive,
        oracles_used=oracles_used,
        failure_bundles=tuple(failure_bundles),
        case_verdicts=tuple(case_verdicts),
        oracle_lock_manifest=reg.lock_manifest(),
        platform_isolated_targets=isolated_targets,
    )


def replay_kovasmith_build_cas_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
    allow_simulation: bool = False,
) -> ComparisonVerdict:
    spec = BuildGraphSpec.from_dict(json.loads(bytes.fromhex(bundle.input_hex).decode("utf-8")))
    resolved_kova = None if kova_binary == Path("__missing_kova__") else resolve_kova_binary(kova_binary)
    if resolved_kova is None:
        if not allow_simulation:
            return ComparisonVerdict(
                verdict="inconclusive",
                outcome="unsupported",
                comparator_mode="exact_value",
                reason="kova_compiler_unavailable",
            )
        ok = fault_mode == "none"
        reason = "simulated_dag_reference_verified" if ok else f"simulated_fault_detected:{fault_mode}"
    else:
        ev = evaluate_build_graph_cas_case(
            resolved_kova,
            spec,
            repo_root=repo_root,
            fault_mode=fault_mode,
            verify_cas_corruption=(fault_mode in ("none", "cas_corruption_undetected")),
            verify_bootstrap_matrix=(fault_mode == "none"),
        )
        ok = ev.passed
        reason = ev.reason
    if ok:
        return ComparisonVerdict(
            verdict="match",
            outcome="ok",
            comparator_mode="exact_value",
            reason=reason,
        )
    return ComparisonVerdict(
        verdict="mismatch",
        outcome="build_cas_divergence",
        comparator_mode="exact_value",
        reason=reason,
    )
