"""VLD-C17 (KOV-1402): `kovasmith_v046_compat` Suite Adapter."""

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
from vld.kovasmith.v046_compat import (
    V046CompatCase,
    evaluate_v046_compat_case_kova,
    generate_v046_compat_case,
    golden_v046_compat_cases,
)
from vld.oracle import OracleDescriptor, OracleRegistry
from vld.replay import FailureBundle
from vld.suites.json_pilot import PilotRunReport

KOVASMITH_V046_COMPAT_CONTRACT_ID = "contract.kovasmith.v046_migrations_siv_wasm_verify"


def build_kovasmith_v046_compat_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
    has_046: bool = False,
) -> OracleRegistry:
    reg = OracleRegistry()
    mod_py = repo_root / "vld" / "kovasmith" / "v046_compat.py"
    if kova_binary is not None:
        reg.register(
            OracleDescriptor(
                oracle_id="kova-v046-migration-and-siv-surface",
                language="kova",
                version=f"kova:{kova_binary.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-migration-diagnostics-native-ownership-and-wasm-cli",
                source_sha256=file_sha256(mod_py),
                command=(str(kova_binary),),
            )
        )
        if has_046:
            reg.register(
                OracleDescriptor(
                    oracle_id="kova-046-e0733-siv-verify-gate",
                    language="kova",
                    version=f"kova:{kova_binary.name}>=0.4.6",
                    license="Apache-2.0 OR MIT",
                    underlying_impl="kova-046-e0733-bc03-siv-and-nonvacuous-verify",
                    source_sha256=file_sha256(mod_py),
                    command=(str(kova_binary),),
                )
            )
    reg.register(
        OracleDescriptor(
            oracle_id="kovasmith-v046-compat-contract-oracle",
            language="python",
            version=f"cpython-{sys.version_info.major}.{sys.version_info.minor}",
            license="Apache-2.0 OR MIT",
            underlying_impl="pinned-v046-migration-siv-wasm-and-verify-contract-oracle",
            source_sha256=file_sha256(mod_py),
            command=None,
        )
    )
    return reg


def run_kovasmith_v046_compat_suite(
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
    reg = build_kovasmith_v046_compat_registry(repo_root, kova_binary=resolved_kova, has_046=has_046)

    target_id = "kova-v046-migration-and-siv-surface"
    oracles_used: list[str] = ["kovasmith-v046-compat-contract-oracle"]
    isolated: list[dict[str, str]] = []
    if resolved_kova is None:
        isolated.append(
            {"target_id": target_id, "status": "toolchain_unavailable", "reason": "kova compiler unavailable"}
        )
    else:
        oracles_used.insert(0, target_id)
        if has_046:
            oracles_used.append("kova-046-e0733-siv-verify-gate")
        else:
            isolated.append(
                {
                    "target_id": "kova-046-e0733-siv-verify-gate",
                    "status": "requires_kova_0.4.6",
                    "reason": f"detected kova {format_semver(semver)} < 0.4.6; E0733/BC-03/verify 0.4.6 contracts isolated",
                }
            )

    cases: list[V046CompatCase] = []
    if mode in ("corpus", "all"):
        cases.extend(golden_v046_compat_cases())
    if mode in ("fuzz", "all"):
        for idx in range(max(1, budget)):
            cases.append(generate_v046_compat_case(seed, idx))

    matched = mismatched = disputed = inconclusive = 0
    verdicts: list[tuple[str, str, str | None]] = []
    bundles: list[FailureBundle] = []

    for case in cases:
        ev = evaluate_v046_compat_case_kova(
            repo_root, resolved_kova, case, require_v046=require_v046, fault_mode=fault_mode
        )
        if ev.outcome == "Pass":
            matched += 1
            verdicts.append((case.case_id, "match", None))
        elif ev.outcome == "Inconclusive":
            inconclusive += 1
            verdicts.append((case.case_id, "inconclusive", ev.reason))
        else:
            mismatched += 1
            reason_str = f"[{ev.classification}] {ev.reason}"
            verdicts.append((case.case_id, "mismatch", reason_str))
            bundles.append(
                make_v046_failure_bundle(
                    suite="kovasmith_v046_compat",
                    case_id=case.case_id,
                    contract_id=KOVASMITH_V046_COMPAT_CONTRACT_ID,
                    reason=reason_str,
                    payload_dict=case.to_dict(),
                    seed=case.seed,
                    toolchain_digest=toolchain_digest,
                    oracles_used=oracles_used,
                )
            )

    return PilotRunReport(
        suite="kovasmith_v046_compat",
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


def replay_kovasmith_v046_compat_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    resolved = resolve_real_kova(kova_binary)
    case = V046CompatCase.from_dict(json.loads(bytes.fromhex(bundle.input_hex).decode("utf-8")))
    ev = evaluate_v046_compat_case_kova(repo_root, resolved, case, fault_mode=fault_mode)
    if ev.outcome == "Pass":
        return ComparisonVerdict("match", "ok", "typed_structural", None)
    if ev.outcome == "Inconclusive":
        return ComparisonVerdict("inconclusive", "unsupported", "typed_structural", ev.reason)
    return ComparisonVerdict("mismatch", "reject", "typed_structural", f"[{ev.classification}] {ev.reason}")
