"""VLD-C04 (KOV-1096): `kovasmith_negative` Single-Rule Negative Diagnostic Suite Adapter."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from vld.comparator import ComparisonVerdict, Observation, arbitrate_oracles
from vld.kovasmith.emitter import emit_kova_source
from vld.kovasmith.model import KSProgram
from vld.kovasmith.negative import (
    NegativeCase,
    evaluate_negative_case_with_kova,
    generate_negative_case,
    minimize_negative_case,
    mutate_single_rule_negative,
)
from vld.oracle import OracleDescriptor, OracleRegistry, resolve_kova_binary
from vld.replay import (
    FAILURE_BUNDLE_SCHEMA,
    FailureBundle,
    compute_failure_signature,
)
from vld.suites.json_pilot import PilotRunReport

KOVASMITH_NEGATIVE_CONTRACT_ID = "contract.kovasmith.v1_single_rule_negative_diagnostics"


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_kovasmith_negative_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    resolved_kova = resolve_kova_binary(kova_binary)
    neg_py = repo_root / "vld" / "kovasmith" / "negative.py"
    if resolved_kova is not None:
        reg.register(
            OracleDescriptor(
                oracle_id="kova-check-json-diagnostics",
                language="kova",
                version=f"kova:{resolved_kova.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-stage1-sema-diagnostics",
                source_sha256=_file_sha256(neg_py),
                command=(str(resolved_kova), "check", "--format=json"),
            )
        )
    reg.register(
        OracleDescriptor(
            oracle_id="kovasmith-single-rule-contract-oracle",
            language="python",
            version=f"cpython-{sys.version_info.major}.{sys.version_info.minor}",
            license="Apache-2.0 OR MIT",
            underlying_impl="single-rule-negative-mutation-spec",
            source_sha256=_file_sha256(neg_py),
            command=None,
        )
    )
    return reg


def _evaluate_single_negative_case(
    case: NegativeCase,
    *,
    resolved_kova: Path | None,
    fault_mode: str = "none",
) -> tuple[ComparisonVerdict, str]:
    target_id = "kova-check-json-diagnostics"
    diag_verdict = evaluate_negative_case_with_kova(resolved_kova, case, fault_mode=fault_mode)
    if diag_verdict.classification == "Inconclusive":
        return ComparisonVerdict("inconclusive", "unsupported", "typed_structural", diag_verdict.detail), target_id

    expected_class = "ExpectedAccept" if case.polarity == "positive_control" else "ExpectedReject"
    ref_obs = Observation(
        "kovasmith-single-rule-contract-oracle",
        "ok",
        value={"classification": expected_class, "category": case.category},
    )
    target_obs = Observation(
        target_id,
        "ok",
        value={"classification": diag_verdict.classification, "category": case.category},
    )
    return arbitrate_oracles(target_obs, [ref_obs], mode="typed_structural"), target_id


def run_kovasmith_negative_suite(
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
    del target, use_node_oracle
    resolved_kova = resolve_kova_binary(kova_binary)
    reg = build_kovasmith_negative_registry(repo_root, kova_binary=resolved_kova)
    target_id = "kova-check-json-diagnostics"
    oracles_used = (target_id, "kovasmith-single-rule-contract-oracle") if resolved_kova is not None else ()

    cases: list[tuple[str, NegativeCase, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        spec = json.loads(
            (repo_root / "suites" / "kovasmith" / "negative_conformance_corpus.v1.json").read_text(encoding="utf-8")
        )
        seed_prog = KSProgram.from_dict(spec["seed_program"])
        pos_src = emit_kova_source(seed_prog)
        pos_ctrl = NegativeCase(
            case_id="conformance-positive-control",
            polarity="positive_control",
            category="valid_positive_control",
            expected_codes=(),
            expected_line_start=1,
            expected_line_end=len(pos_src.splitlines()),
            source_text=pos_src,
        )
        cases.append((pos_ctrl.case_id, pos_ctrl, None, ()))
        for cat in spec["mutation_categories"]:
            nc = mutate_single_rule_negative(seed_prog, cat, case_id=f"conformance-neg-{cat}")
            cases.append((nc.case_id, nc, None, ()))

    if mode in ("fuzz", "all"):
        for idx in range(budget):
            nc, dlog = generate_negative_case(seed, idx)
            cases.append((nc.case_id, nc, seed, dlog))

    matched = 0
    mismatched = 0
    disputed = 0
    inconclusive = 0
    bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None, bool]] = []

    for cid, ncase, cseed, dlog in cases:
        verdict, _ = _evaluate_single_negative_case(
            ncase, resolved_kova=resolved_kova, fault_mode=fault_mode
        )
        case_verdicts.append((cid, verdict.verdict, verdict.reason, verdict.executed_on_target))
        if verdict.verdict == "match":
            matched += 1
        elif verdict.verdict == "mismatch":
            mismatched += 1
            sig = compute_failure_signature("kovasmith_negative", verdict.verdict, verdict.outcome, verdict.reason or "")

            def _pred(cand: NegativeCase, expected_sig: str = sig) -> bool:
                v, _ = _evaluate_single_negative_case(
                    cand, resolved_kova=resolved_kova, fault_mode=fault_mode
                )
                if v.verdict != "mismatch":
                    return False
                return compute_failure_signature("kovasmith_negative", v.verdict, v.outcome, v.reason or "") == expected_sig

            minimized_case = minimize_negative_case(ncase, _pred)
            min_bytes = json.dumps(minimized_case.to_dict(), sort_keys=True, ensure_ascii=False).encode("utf-8")
            bundles.append(
                FailureBundle(
                    schema_version=FAILURE_BUNDLE_SCHEMA,
                    bundle_id=f"fb-{cid}-{sig[:8]}",
                    suite="kovasmith_negative",
                    case_id=cid,
                    signature=sig,
                    verdict=verdict.verdict,
                    outcome=verdict.outcome,
                    reason=verdict.reason or "mismatch",
                    input_hex=min_bytes.hex(),
                    seed=cseed,
                    decision_log=dlog,
                    contract_id=KOVASMITH_NEGATIVE_CONTRACT_ID,
                    toolchain_digest=toolchain_digest,
                    oracles=tuple(oracles_used),
                    replay_command="python3 -m vld replay --bundle <bundle_path>",
                )
            )
        elif verdict.verdict == "disputed":
            disputed += 1
        else:
            inconclusive += 1

    return PilotRunReport(
        suite="kovasmith_negative",
        mode=mode,
        target_oracle=target_id,
        total_cases=len(cases),
        matched=matched,
        mismatched=mismatched,
        disputed=disputed,
        inconclusive=inconclusive,
        oracles_used=tuple(oracles_used),
        failure_bundles=tuple(bundles),
        case_verdicts=tuple(case_verdicts),
        oracle_lock_manifest=reg.lock_manifest(),
    )


def replay_kovasmith_negative_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    del repo_root
    ncase = NegativeCase.from_dict(json.loads(bytes.fromhex(bundle.input_hex).decode("utf-8")))
    resolved_kova = resolve_kova_binary(kova_binary)
    verdict, _ = _evaluate_single_negative_case(
        ncase, resolved_kova=resolved_kova, fault_mode=fault_mode
    )
    return verdict
