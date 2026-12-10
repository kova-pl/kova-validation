"""VLD-C15 (KOV-1399): `kovasmith_v046_math` Differential Suite Adapter."""

from __future__ import annotations

import json
from pathlib import Path
import sys

from vld.comparator import ComparisonVerdict
from vld.kovasmith.v046_common import (
    detect_kova_semver,
    file_sha256,
    format_semver,
    is_kova_046_or_newer,
    make_v046_failure_bundle,
    resolve_real_kova,
)
from vld.kovasmith.v046_math_float import (
    MathFloatBitCase,
    evaluate_math_float_bit_case_kova,
    generate_math_float_bit_case,
    golden_math_float_bit_cases,
)
from vld.oracle import OracleDescriptor, OracleRegistry
from vld.replay import FailureBundle
from vld.suites.json_pilot import PilotRunReport

KOVASMITH_V046_MATH_CONTRACT_ID = "contract.kovasmith.v046_scalar_math_float_bitops"


def build_kovasmith_v046_math_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
    has_046: bool = False,
) -> OracleRegistry:
    reg = OracleRegistry()
    mod_py = repo_root / "vld" / "kovasmith" / "v046_math_float.py"
    if kova_binary is not None:
        reg.register(
            OracleDescriptor(
                oracle_id="kova-math-float-4backend",
                language="kova",
                version=f"kova:{kova_binary.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-llvm-o0-o2-o3-and-direct-float-bitops-codegen",
                source_sha256=file_sha256(mod_py),
                command=(str(kova_binary),),
            )
        )
        if has_046:
            reg.register(
                OracleDescriptor(
                    oracle_id="kova-046-float-bitcast-intrinsics",
                    language="kova",
                    version=f"kova:{kova_binary.name}>=0.4.6",
                    license="Apache-2.0 OR MIT",
                    underlying_impl="kova-046-builtin-bitcast-and-std-math-stage1",
                    source_sha256=file_sha256(mod_py),
                    command=(str(kova_binary),),
                )
            )
    reg.register(
        OracleDescriptor(
            oracle_id="kovasmith-v046-ieee754-bitops-ref",
            language="python",
            version=f"cpython-{sys.version_info.major}.{sys.version_info.minor}",
            license="Apache-2.0 OR MIT",
            underlying_impl="cleanroom-ieee754-binary64-and-twos-complement-bitops-oracle",
            source_sha256=file_sha256(mod_py),
            command=None,
        )
    )
    return reg


def run_kovasmith_v046_math_suite(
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
    require_v046: bool = False,
) -> PilotRunReport:
    del target, use_node_oracle
    resolved_kova = resolve_real_kova(kova_binary)
    semver = detect_kova_semver(resolved_kova)
    has_046 = is_kova_046_or_newer(semver)
    reg = build_kovasmith_v046_math_registry(repo_root, kova_binary=resolved_kova, has_046=has_046)

    target_id = "kova-math-float-4backend"
    oracles_used: list[str] = ["kovasmith-v046-ieee754-bitops-ref"]
    isolated: list[dict[str, str]] = []
    if resolved_kova is None:
        isolated.append(
            {"target_id": target_id, "status": "toolchain_unavailable", "reason": "kova compiler unavailable"}
        )
    else:
        oracles_used.insert(0, target_id)
        if has_046:
            oracles_used.append("kova-046-float-bitcast-intrinsics")
        else:
            isolated.append(
                {
                    "target_id": "kova-046-float-bitcast-intrinsics",
                    "status": "requires_kova_0.4.6",
                    "reason": f"detected kova {format_semver(semver)} < 0.4.6; float builtin.bitcast isolated",
                }
            )

    cases: list[MathFloatBitCase] = []
    if mode in ("corpus", "all"):
        cases.extend(golden_math_float_bit_cases())
    if mode in ("fuzz", "all"):
        for idx in range(max(1, budget)):
            cases.append(generate_math_float_bit_case(seed, idx))

    matched = mismatched = disputed = inconclusive = 0
    verdicts: list[tuple[str, str, str | None]] = []
    bundles: list[FailureBundle] = []

    for case in cases:
        ev = evaluate_math_float_bit_case_kova(
            resolved_kova, case, require_v046=require_v046, fault_mode=fault_mode
        )
        if ev.outcome == "Pass":
            matched += 1
            verdicts.append((case.case_id, "match", None))
        elif ev.outcome == "Inconclusive":
            inconclusive += 1
            verdicts.append((case.case_id, "inconclusive", ev.reason))
        else:
            mismatched += 1
            verdicts.append((case.case_id, "mismatch", ev.reason))
            bundles.append(
                make_v046_failure_bundle(
                    suite="kovasmith_v046_math",
                    case_id=case.case_id,
                    contract_id=KOVASMITH_V046_MATH_CONTRACT_ID,
                    reason=ev.reason or "math_float_bitops_mismatch",
                    payload_dict=case.to_dict(),
                    seed=case.seed,
                    toolchain_digest=toolchain_digest,
                    oracles_used=oracles_used,
                )
            )

    return PilotRunReport(
        suite="kovasmith_v046_math",
        mode=mode,
        target_oracle=target_id,
        total_cases=len(cases),
        matched=matched,
        mismatched=mismatched,
        disputed=disputed,
        inconclusive=inconclusive,
        oracles_used=tuple(oracles_used),
        failure_bundles=tuple(bundles),
        case_verdicts=tuple(verdicts),
        oracle_lock_manifest=reg.lock_manifest(),
        platform_isolated_targets=tuple(isolated),
    )


def replay_kovasmith_v046_math_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    del repo_root
    resolved = resolve_real_kova(kova_binary)
    case = MathFloatBitCase.from_dict(json.loads(bytes.fromhex(bundle.input_hex).decode("utf-8")))
    ev = evaluate_math_float_bit_case_kova(resolved, case, fault_mode=fault_mode)
    if ev.outcome == "Pass":
        return ComparisonVerdict("match", "ok", "typed_structural", None)
    if ev.outcome == "Inconclusive":
        return ComparisonVerdict("inconclusive", "unsupported", "typed_structural", ev.reason)
    return ComparisonVerdict("mismatch", "reject", "typed_structural", ev.reason)
