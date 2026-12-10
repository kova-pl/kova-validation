"""VLD-C16 (KOV-1400): `kovasmith_v046_bmeta` Differential Suite Adapter."""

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
from vld.kovasmith.v046_qualified_bmeta import (
    QualifiedBmetaCase,
    evaluate_qualified_bmeta_case_kova,
    generate_qualified_bmeta_case,
    golden_qualified_bmeta_cases,
)
from vld.oracle import OracleDescriptor, OracleRegistry
from vld.replay import FailureBundle
from vld.suites.json_pilot import PilotRunReport

KOVASMITH_V046_BMETA_CONTRACT_ID = "contract.kovasmith.v046_qualified_imports_and_source_free_bmeta"


def build_kovasmith_v046_bmeta_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
    has_046: bool = False,
) -> OracleRegistry:
    reg = OracleRegistry()
    mod_py = repo_root / "vld" / "kovasmith" / "v046_qualified_bmeta.py"
    if kova_binary is not None:
        reg.register(
            OracleDescriptor(
                oracle_id="kova-source-vs-source-free-bmeta",
                language="kova",
                version=f"kova:{kova_binary.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-bmeta-emit-decode-and-obj-linking",
                source_sha256=file_sha256(mod_py),
                command=(str(kova_binary),),
            )
        )
        if has_046:
            reg.register(
                OracleDescriptor(
                    oracle_id="kova-046-qualified-imports-and-tidy-fix",
                    language="kova",
                    version=f"kova:{kova_binary.name}>=0.4.6",
                    license="Apache-2.0 OR MIT",
                    underlying_impl="kova-046-file-scoped-imports-pkg-abi-vtable-and-tidy",
                    source_sha256=file_sha256(mod_py),
                    command=(str(kova_binary),),
                )
            )
    reg.register(
        OracleDescriptor(
            oracle_id="kovasmith-v046-bmeta-ref",
            language="python",
            version=f"cpython-{sys.version_info.major}.{sys.version_info.minor}",
            license="Apache-2.0 OR MIT",
            underlying_impl="cleanroom-cross-package-dag-and-bmeta-contract-oracle",
            source_sha256=file_sha256(mod_py),
            command=None,
        )
    )
    return reg


def run_kovasmith_v046_bmeta_suite(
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
    require_v046: bool = False,
) -> PilotRunReport:
    del target, use_node_oracle
    resolved_kova = resolve_real_kova(kova_binary)
    semver = detect_kova_semver(resolved_kova)
    has_046 = is_kova_046_or_newer(semver)
    reg = build_kovasmith_v046_bmeta_registry(repo_root, kova_binary=resolved_kova, has_046=has_046)

    target_id = "kova-source-vs-source-free-bmeta"
    oracles_used: list[str] = ["kovasmith-v046-bmeta-ref"]
    isolated: list[dict[str, str]] = []
    if resolved_kova is None:
        isolated.append(
            {"target_id": target_id, "status": "toolchain_unavailable", "reason": "kova compiler unavailable"}
        )
    else:
        oracles_used.insert(0, target_id)
        if has_046:
            oracles_used.append("kova-046-qualified-imports-and-tidy-fix")
        else:
            isolated.append(
                {
                    "target_id": "kova-046-qualified-imports-and-tidy-fix",
                    "status": "requires_kova_0.4.6",
                    "reason": f"detected kova {format_semver(semver)} < 0.4.6; @qualified_imports & package-ABI vtable isolated",
                }
            )

    cases: list[QualifiedBmetaCase] = []
    if mode in ("corpus", "all"):
        cases.extend(golden_qualified_bmeta_cases())
    if mode in ("fuzz", "all"):
        for idx in range(max(1, budget)):
            cases.append(generate_qualified_bmeta_case(seed, idx))

    matched = mismatched = disputed = inconclusive = 0
    verdicts: list[tuple[str, str, str | None]] = []
    bundles: list[FailureBundle] = []

    for case in cases:
        ev = evaluate_qualified_bmeta_case_kova(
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
                    suite="kovasmith_v046_bmeta",
                    case_id=case.case_id,
                    contract_id=KOVASMITH_V046_BMETA_CONTRACT_ID,
                    reason=ev.reason or "qualified_bmeta_mismatch",
                    payload_dict=case.to_dict(),
                    seed=case.seed,
                    toolchain_digest=toolchain_digest,
                    oracles_used=oracles_used,
                )
            )

    return PilotRunReport(
        suite="kovasmith_v046_bmeta",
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


def replay_kovasmith_v046_bmeta_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    del repo_root
    resolved = resolve_real_kova(kova_binary)
    case = QualifiedBmetaCase.from_dict(json.loads(bytes.fromhex(bundle.input_hex).decode("utf-8")))
    ev = evaluate_qualified_bmeta_case_kova(resolved, case, fault_mode=fault_mode)
    if ev.outcome == "Pass":
        return ComparisonVerdict("match", "ok", "typed_structural", None)
    if ev.outcome == "Inconclusive":
        return ComparisonVerdict("inconclusive", "unsupported", "typed_structural", ev.reason)
    return ComparisonVerdict("mismatch", "reject", "typed_structural", ev.reason)
