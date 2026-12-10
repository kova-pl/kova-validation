"""VLD-C08 (KOV-1113): `kovasmith_emi` Metamorphic / EMI & Source Reducer Suite Adapter."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from vld.comparator import ComparisonVerdict
from vld.kovasmith.emi_reducer import (
    KovaSmithReducer,
    evaluate_emi_equivalence_family,
)
from vld.kovasmith.generator import generate_kovasmith_program
from vld.kovasmith.model import KSProgram
from vld.oracle import OracleDescriptor, OracleRegistry, resolve_kova_binary
from vld.replay import (
    FAILURE_BUNDLE_SCHEMA,
    FailureBundle,
    compute_failure_signature,
)
from vld.suites.json_pilot import PilotRunReport

KOVASMITH_EMI_CONTRACT_ID = "contract.kovasmith.v1_metamorphic_emi_and_reducer"


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_kovasmith_emi_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    resolved_kova = resolve_kova_binary(kova_binary)
    emi_py = repo_root / "vld" / "kovasmith" / "emi_reducer.py"
    if resolved_kova is not None:
        reg.register(
            OracleDescriptor(
                oracle_id="kova-compiler-emi-o2",
                language="kova",
                version=f"kova:{resolved_kova.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-llvm-o2-single-and-split-package",
                source_sha256=_file_sha256(emi_py),
                command=(str(resolved_kova),),
            )
        )
    reg.register(
        OracleDescriptor(
            oracle_id="kovasmith-emi-equiv-oracle",
            language="python",
            version=f"cpython-{sys.version_info.major}.{sys.version_info.minor}",
            license="Apache-2.0 OR MIT",
            underlying_impl="precondition-checked-emi-family-reference",
            source_sha256=_file_sha256(emi_py),
            command=None,
        )
    )
    return reg


def _family_to_verdict(fam: dict) -> ComparisonVerdict:
    if fam["verdict"] == "match":
        return ComparisonVerdict("match", "ok", "emi_equivalence_family")
    if fam["verdict"] == "inconclusive":
        return ComparisonVerdict("inconclusive", "unsupported", "emi_equivalence_family", fam["reason"])
    return ComparisonVerdict("mismatch", "reject", "emi_equivalence_family", fam["reason"])


def run_kovasmith_emi_suite(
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
) -> PilotRunReport:
    del target, use_node_oracle
    resolved_kova = resolve_kova_binary(kova_binary)
    reg = build_kovasmith_emi_registry(repo_root, kova_binary=resolved_kova)
    target_id = "kova-compiler-emi-o2"
    oracles_used = ("kovasmith-emi-equiv-oracle",)
    isolated_targets = ()
    if resolved_kova is None:
        isolated_targets = tuple(
            {"target_id": coverage_id, "status": "toolchain_unavailable", "reason": "kova compiler unavailable"}
            for coverage_id in (target_id, "multi_file_package_split")
        )
    else:
        oracles_used = (target_id, *oracles_used)

    programs: list[tuple[str, KSProgram, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        golden = json.loads(
            (repo_root / "suites" / "kovasmith" / "scalar_golden_cases.v1.json").read_text(encoding="utf-8")
        )
        for idx in (0, 10):
            item = golden["cases"][idx]
            programs.append((item["case_id"], KSProgram.from_dict(item["program"]), None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            p, dlog, _ = generate_kovasmith_program(seed, idx)
            programs.append((p.program_id, p, seed, dlog))

    matched = 0
    mismatched = 0
    inconclusive = 0
    bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None, bool]] = []
    reducer = KovaSmithReducer(repo_root=repo_root)

    for cid, prog, cseed, dlog in programs:
        fam = evaluate_emi_equivalence_family(
            repo_root, prog, kova_binary=resolved_kova, fault_mode=fault_mode
        )
        verdict = _family_to_verdict(fam)
        case_verdicts.append((cid, verdict.verdict, verdict.reason, bool(fam["observations"])))
        if verdict.verdict == "match":
            matched += 1
        elif verdict.verdict == "inconclusive":
            inconclusive += 1
        else:
            mismatched += 1
            sig = compute_failure_signature("kovasmith_emi", verdict.verdict, verdict.outcome, verdict.reason or "")

            def _classify_sig(cand: KSProgram) -> str | None:
                cf = evaluate_emi_equivalence_family(
                    repo_root,
                    cand,
                    kova_binary=resolved_kova,
                    fault_mode=fault_mode,
                )
                cv = _family_to_verdict(cf)
                if cv.verdict != "mismatch":
                    return None
                return compute_failure_signature("kovasmith_emi", cv.verdict, cv.outcome, cv.reason or "")

            red = reducer.reduce(prog, _classify_sig, target_signature=sig)
            raw_bytes = json.dumps(red.reduced_program.to_dict(), sort_keys=True, ensure_ascii=False).encode("utf-8")
            bundles.append(
                FailureBundle(
                    schema_version=FAILURE_BUNDLE_SCHEMA,
                    bundle_id=f"fb-{cid}-{sig[:8]}",
                    suite="kovasmith_emi",
                    case_id=cid,
                    signature=sig,
                    verdict=verdict.verdict,
                    outcome=verdict.outcome,
                    reason=verdict.reason or "mismatch",
                    input_hex=raw_bytes.hex(),
                    seed=cseed,
                    decision_log=dlog,
                    contract_id=KOVASMITH_EMI_CONTRACT_ID,
                    toolchain_digest=toolchain_digest,
                    oracles=oracles_used,
                    replay_command="python3 -m vld replay --bundle <bundle_path>",
                )
            )

    return PilotRunReport(
        suite="kovasmith_emi",
        mode=mode,
        target_oracle=target_id,
        total_cases=len(programs),
        matched=matched,
        mismatched=mismatched,
        disputed=0,
        inconclusive=inconclusive,
        oracles_used=oracles_used,
        failure_bundles=tuple(bundles),
        case_verdicts=tuple(case_verdicts),
        oracle_lock_manifest=reg.lock_manifest(),
        platform_isolated_targets=isolated_targets,
    )


def replay_kovasmith_emi_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    prog = KSProgram.from_dict(json.loads(bytes.fromhex(bundle.input_hex).decode("utf-8")))
    resolved_kova = resolve_kova_binary(kova_binary)
    fam = evaluate_emi_equivalence_family(
        repo_root, prog, kova_binary=resolved_kova, fault_mode=fault_mode
    )
    return _family_to_verdict(fam)
