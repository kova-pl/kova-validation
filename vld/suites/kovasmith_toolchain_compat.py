"""VLD-C10 (KOV-1115): `kovasmith_toolchain_compat` Suite Adapter."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys

from vld.comparator import ComparisonVerdict
from vld.kovasmith.toolchain_compat import (
    ToolchainCompatCase,
    evaluate_toolchain_compat_case,
    golden_toolchain_compat_cases,
    load_toolchain_compat_matrix,
)
from vld.oracle import OracleDescriptor, OracleRegistry, resolve_kova_binary
from vld.replay import (
    FAILURE_BUNDLE_SCHEMA,
    FailureBundle,
    compute_failure_signature,
)
from vld.suites.json_pilot import PilotRunReport

KOVASMITH_TOOLCHAIN_COMPAT_CONTRACT_ID = "contract.kovasmith.v1_historical_and_public_cli_compat"


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_kovasmith_toolchain_compat_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    resolved_kova = resolve_kova_binary(kova_binary)
    mod_py = repo_root / "vld" / "kovasmith" / "toolchain_compat.py"
    if resolved_kova is not None:
        reg.register(
            OracleDescriptor(
                oracle_id="kova-public-cli-surface",
                language="kova",
                version=f"kova:{resolved_kova.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-cli-fmt-check-lint-doc-inspect-header-tidy-test",
                source_sha256=_file_sha256(mod_py),
                command=(str(resolved_kova),),
            )
        )
    reg.register(
        OracleDescriptor(
            oracle_id="kovasmith-toolchain-contract-oracle",
            language="python",
            version=f"cpython-{sys.version_info.major}.{sys.version_info.minor}",
            license="Apache-2.0 OR MIT",
            underlying_impl="pinned-cli-json-cabi-and-migration-contract-verifier",
            source_sha256=_file_sha256(mod_py),
            command=None,
        )
    )
    return reg


def run_kovasmith_toolchain_compat_suite(
    repo_root: Path,
    *,
    mode: str = "corpus",
    target: str = "auto",
    kova_binary: Path | None = None,
    seed: int = 42,
    budget: int = 2,
    fault_mode: str = "none",
    toolchain_digest: str | None = None,
    use_node_oracle: bool = False,
    allow_simulation: bool = False,
) -> PilotRunReport:
    del target, use_node_oracle
    resolved_kova = None if kova_binary == Path("__missing_kova__") else resolve_kova_binary(kova_binary)
    reg = build_kovasmith_toolchain_compat_registry(repo_root, kova_binary=resolved_kova)
    target_id = "kova-public-cli-surface"
    oracles_used: tuple[str, ...] = ("kovasmith-toolchain-contract-oracle",)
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

    cases: list[ToolchainCompatCase] = []
    if mode in ("corpus", "all"):
        cases.extend(golden_toolchain_compat_cases())
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            cases.append(
                ToolchainCompatCase(
                    case_id=f"c10_fuzz_fmt_keel_s{seed}_{idx}",
                    kind="generated_fmt_and_keel",
                    seed=(seed * 131 + idx * 17) & 0x7FFFFFFF,
                )
            )

    matrix = load_toolchain_compat_matrix(repo_root)
    matched = 0
    mismatched = 0
    inconclusive = 0
    failure_bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None]] = []

    for case in cases:
        if resolved_kova is not None:
            ev = evaluate_toolchain_compat_case(
                repo_root, resolved_kova, case, fault_mode=fault_mode
            )
            verdict_kind = "match" if ev.passed else "mismatch"
            reason = f"{ev.classification}:{ev.reason}"
        elif allow_simulation:
            ok = (len(matrix["backward_compatible_contracts"]) == 10) and (fault_mode == "none")
            verdict_kind = "match" if ok else "mismatch"
            reason = "simulated_compat_matrix_validated" if ok else f"simulated_fault:{fault_mode}"
        else:
            verdict_kind = "inconclusive"
            reason = "kova_compiler_unavailable"

        if verdict_kind == "match":
            matched += 1
            case_verdicts.append((case.case_id, "match", reason))
        elif verdict_kind == "inconclusive":
            inconclusive += 1
            case_verdicts.append((case.case_id, "inconclusive", reason))
        else:
            mismatched += 1
            case_verdicts.append((case.case_id, "mismatch", reason))
            raw_bytes = json.dumps(case.to_dict(), sort_keys=True).encode("utf-8")
            sig = compute_failure_signature(
                "kovasmith_toolchain_compat", "mismatch", "toolchain_compat_regression", reason
            )
            failure_bundles.append(
                FailureBundle(
                    schema_version=FAILURE_BUNDLE_SCHEMA,
                    bundle_id=f"fb-{case.case_id}-{sig[:8]}",
                    suite="kovasmith_toolchain_compat",
                    case_id=case.case_id,
                    signature=sig,
                    verdict="mismatch",
                    outcome="toolchain_compat_regression",
                    reason=reason,
                    input_hex=raw_bytes.hex(),
                    seed=case.seed,
                    decision_log=[],
                    contract_id=KOVASMITH_TOOLCHAIN_COMPAT_CONTRACT_ID,
                    toolchain_digest=toolchain_digest,
                    oracles=oracles_used,
                    replay_command="python3 -m vld replay --bundle <bundle_path>",
                )
            )

    return PilotRunReport(
        suite="kovasmith_toolchain_compat",
        mode=mode,
        target_oracle=target_id,
        total_cases=len(cases),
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


def replay_kovasmith_toolchain_compat_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
    allow_simulation: bool = False,
) -> ComparisonVerdict:
    case = ToolchainCompatCase.from_dict(json.loads(bytes.fromhex(bundle.input_hex).decode("utf-8")))
    resolved_kova = None if kova_binary == Path("__missing_kova__") else resolve_kova_binary(kova_binary)
    if resolved_kova is None:
        if not allow_simulation:
            return ComparisonVerdict(
                verdict="inconclusive",
                outcome="unsupported",
                comparator_mode="typed_structural",
                reason="kova_compiler_unavailable",
            )
        ok = fault_mode == "none"
        reason = "simulated_compat_matrix_validated" if ok else f"simulated_fault:{fault_mode}"
    else:
        ev = evaluate_toolchain_compat_case(
            repo_root, resolved_kova, case, fault_mode=fault_mode
        )
        ok = ev.passed
        reason = f"{ev.classification}:{ev.reason}"
    if ok:
        return ComparisonVerdict(
            verdict="match",
            outcome="ok",
            comparator_mode="typed_structural",
            reason=reason,
        )
    return ComparisonVerdict(
        verdict="mismatch",
        outcome="toolchain_compat_regression",
        comparator_mode="typed_structural",
        reason=reason,
    )
