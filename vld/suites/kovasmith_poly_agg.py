"""VLD-C05 (KOV-1110): `kovasmith_poly_agg` Differential Suite Adapter."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from vld.comparator import ComparisonVerdict, Observation, arbitrate_oracles
from vld.kovasmith.poly_agg import (
    KSPolyAggProgram,
    compile_and_run_poly_agg_kova,
    evaluate_poly_agg_reference,
    generate_poly_agg_program,
    shrink_poly_agg_program,
)
from vld.oracle import OracleDescriptor, OracleRegistry, resolve_kova_binary
from vld.replay import (
    FAILURE_BUNDLE_SCHEMA,
    FailureBundle,
    compute_failure_signature,
)
from vld.suites.json_pilot import PilotRunReport

KOVASMITH_POLY_AGG_CONTRACT_ID = "contract.kovasmith.v1_generics_traits_match_layout"


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_kovasmith_poly_agg_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    resolved_kova = resolve_kova_binary(kova_binary)
    mod_py = repo_root / "vld" / "kovasmith" / "poly_agg.py"
    if resolved_kova is not None:
        reg.register(
            OracleDescriptor(
                oracle_id="kova-compiler-poly-agg",
                language="kova",
                version=f"kova:{resolved_kova.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-monomorph-trait-layout-codegen",
                source_sha256=_file_sha256(mod_py),
                command=(str(resolved_kova),),
            )
        )
    reg.register(
        OracleDescriptor(
            oracle_id="kovasmith-poly-agg-ref",
            language="python",
            version=f"cpython-{sys.version_info.major}.{sys.version_info.minor}",
            license="Apache-2.0 OR MIT",
            underlying_impl="cleanroom-c-abi-layout-and-trait-dict-evaluator",
            source_sha256=_file_sha256(mod_py),
            command=None,
        )
    )
    return reg


def _eval_single(
    prog: KSPolyAggProgram,
    *,
    resolved_kova: Path | None,
    simulate: bool = False,
    fault_mode: str = "none",
) -> ComparisonVerdict:
    if resolved_kova is None and not simulate:
        return ComparisonVerdict("inconclusive", "unsupported", "typed_structural", "kova compiler unavailable")

    ref = evaluate_poly_agg_reference(prog, fault_mode="none")
    if ref.outcome != "Pass":
        return ComparisonVerdict("inconclusive", "unsupported", "typed_structural", ref.trap)
    ref_obs = Observation("kovasmith-poly-agg-ref", "ok", value={"digest": ref.value_str})
    if resolved_kova is not None:
        target_id = "kova-compiler-poly-agg"
        tres = compile_and_run_poly_agg_kova(resolved_kova, prog, fault_mode=fault_mode)
    else:
        target_id = "kovasmith-poly-agg-simulated"
        tres = evaluate_poly_agg_reference(prog, fault_mode=fault_mode)

    if tres.outcome == "Pass":
        t_obs = Observation(target_id, "ok", value={"digest": tres.value_str})
    else:
        t_obs = Observation(target_id, "reject", error_category=tres.trap or tres.outcome)
    return arbitrate_oracles(t_obs, [ref_obs], mode="typed_structural")


def run_kovasmith_poly_agg_suite(
    repo_root: Path,
    *,
    mode: str = "corpus",
    target: str = "auto",
    kova_binary: Path | None = None,
    seed: int = 42,
    budget: int = 8,
    fault_mode: str = "none",
    toolchain_digest: str | None = None,
    use_node_oracle: bool = False,
    simulate: bool = False,
) -> PilotRunReport:
    del target, use_node_oracle
    resolved_kova = None if simulate else resolve_kova_binary(kova_binary)
    reg = build_kovasmith_poly_agg_registry(repo_root, kova_binary=resolved_kova)
    target_id = "kovasmith-poly-agg-simulated" if simulate else "kova-compiler-poly-agg"
    oracles_used = (target_id, "kovasmith-poly-agg-ref") if simulate or resolved_kova is not None else ()

    cases: list[tuple[str, KSPolyAggProgram, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        golden = json.loads(
            (repo_root / "suites" / "kovasmith" / "poly_agg_golden.v1.json").read_text(encoding="utf-8")
        )
        for item in golden["cases"]:
            cases.append((item["case_id"], KSPolyAggProgram.from_dict(item["program"]), None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            p, dlog = generate_poly_agg_program(seed, idx)
            cases.append((p.program_id, p, seed, dlog))

    matched = 0
    mismatched = 0
    inconclusive = 0
    bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None, bool]] = []

    for cid, prog, cseed, dlog in cases:
        verdict = _eval_single(prog, resolved_kova=resolved_kova, simulate=simulate, fault_mode=fault_mode)
        case_verdicts.append((cid, verdict.verdict, verdict.reason, verdict.executed_on_target))
        if verdict.verdict == "match":
            matched += 1
        elif verdict.verdict == "inconclusive":
            inconclusive += 1
        else:
            mismatched += 1
            prefix = (verdict.reason or "mismatch").split(":", 1)[0]

            def _pred(cand: KSPolyAggProgram, pfx: str = prefix) -> bool:
                v = _eval_single(cand, resolved_kova=resolved_kova, simulate=simulate, fault_mode=fault_mode)
                return v.verdict == "mismatch" and (v.reason or "").split(":", 1)[0] == pfx

            shrunk = shrink_poly_agg_program(prog, _pred)
            shrunk_v = _eval_single(shrunk, resolved_kova=resolved_kova, simulate=simulate, fault_mode=fault_mode)
            sig = compute_failure_signature("kovasmith_poly_agg", shrunk_v.verdict, shrunk_v.outcome, shrunk_v.reason or "")
            raw_bytes = json.dumps(shrunk.to_dict(), sort_keys=True, ensure_ascii=False).encode("utf-8")
            bundles.append(
                FailureBundle(
                    schema_version=FAILURE_BUNDLE_SCHEMA,
                    bundle_id=f"fb-{cid}-{sig[:8]}",
                    suite="kovasmith_poly_agg",
                    case_id=cid,
                    signature=sig,
                    verdict=shrunk_v.verdict,
                    outcome=shrunk_v.outcome,
                    reason=shrunk_v.reason or "mismatch",
                    input_hex=raw_bytes.hex(),
                    seed=cseed,
                    decision_log=dlog,
                    contract_id=KOVASMITH_POLY_AGG_CONTRACT_ID,
                    toolchain_digest=toolchain_digest,
                    oracles=oracles_used,
                    replay_command="python3 -m vld replay --bundle <bundle_path>",
                )
            )

    return PilotRunReport(
        suite="kovasmith_poly_agg",
        mode=mode,
        target_oracle=target_id,
        total_cases=len(cases),
        matched=matched,
        mismatched=mismatched,
        disputed=0,
        inconclusive=inconclusive,
        oracles_used=oracles_used,
        failure_bundles=tuple(bundles),
        case_verdicts=tuple(case_verdicts),
        oracle_lock_manifest=reg.lock_manifest(),
    )


def replay_kovasmith_poly_agg_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
    simulate: bool = False,
) -> ComparisonVerdict:
    del repo_root
    prog = KSPolyAggProgram.from_dict(json.loads(bytes.fromhex(bundle.input_hex).decode("utf-8")))
    resolved_kova = None if simulate else resolve_kova_binary(kova_binary)
    return _eval_single(prog, resolved_kova=resolved_kova, simulate=simulate, fault_mode=fault_mode)
