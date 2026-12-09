"""VLD-S17 (KOV-1109): Three-Pilot Acceptance, Mutation Score Evaluation & Semantic Coverage Report."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from vld.replay import (
    FAILURE_BUNDLE_SCHEMA,
    FailureBundle,
    compute_failure_signature,
    load_failure_bundle,
    write_failure_bundle,
)
from vld.suites.collections_pilot import (
    replay_collections_failure_bundle,
    run_collections_pilot,
)
from vld.suites.compress_pilot import (
    replay_compress_failure_bundle,
    run_compress_pilot,
)
from vld.suites.json_pilot import replay_json_failure_bundle, run_json_pilot

PILOT_EVAL_SCHEMA = "kova.vld.pilot_evaluation.v1"

MUTANT_MATRIX: tuple[tuple[str, str, str, str], ...] = (
    ("json_pilot", "python-stdlib-json", "wrong_value", "Corrupts decoded JSON value on valid inputs"),
    ("json_pilot", "python-stdlib-json", "accept_invalid", "Silently accepts malformed/invalid RFC 8259 inputs as null"),
    ("collections_pilot", "python-stdlib-collections", "wrong_value", "Returns stale/corrupted value & LIFO eviction"),
    ("collections_pilot", "python-stdlib-collections", "reverse_btree_order", "Violates BTreeMap ascending lexicographic key invariant"),
    ("compress_pilot", "python-stdlib-compress", "wrong_value", "Corrupts compressed/decompressed payload bytes"),
    ("compress_pilot", "python-stdlib-compress", "bypass_security_checks", "Accepts unsafe '../' archive paths and bomb quotas"),
)


def evaluate_three_pilots(
    repo_root: Path,
    *,
    seed: int = 42,
    budget: int = 20,
    kova_binary: Path | None = None,
    use_node_oracle: bool = False,
) -> dict[str, Any]:
    """Run clean baseline + 6-mutant fault injection -> minimization -> replay evaluation across S02, S03, S04."""
    runners = {
        "json_pilot": (run_json_pilot, replay_json_failure_bundle),
        "collections_pilot": (run_collections_pilot, replay_collections_failure_bundle),
        "compress_pilot": (run_compress_pilot, replay_compress_failure_bundle),
    }

    suite_summaries: dict[str, Any] = {}
    total_clean_cases = 0
    total_false_positives = 0

    for suite_name, (run_fn, _rep_fn) in runners.items():
        clean_report = run_fn(
            repo_root,
            mode="all",
            target="auto",
            kova_binary=kova_binary,
            seed=seed,
            budget=budget,
            fault_mode="none",
            use_node_oracle=use_node_oracle,
        )
        total_clean_cases += clean_report.total_cases
        fp = clean_report.mismatched + clean_report.disputed + clean_report.inconclusive
        total_false_positives += fp
        suite_summaries[suite_name] = {
            "target_oracle": clean_report.target_oracle,
            "oracles_used": list(clean_report.oracles_used),
            "clean_total_cases": clean_report.total_cases,
            "clean_matched": clean_report.matched,
            "false_positives": fp,
        }

    mutant_results: list[dict[str, Any]] = []
    unique_signatures: set[str] = set()
    killed_count = 0
    reproduced_count = 0

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_p = Path(tmp_dir)
        for suite_name, mutant_target, fault_mode, desc in MUTANT_MATRIX:
            run_fn, replay_fn = runners[suite_name]
            fault_report = run_fn(
                repo_root,
                mode="corpus",
                target=mutant_target,
                seed=seed,
                budget=budget,
                fault_mode=fault_mode,
                use_node_oracle=False,
            )
            killed = fault_report.mismatched > 0 and len(fault_report.failure_bundles) > 0
            reproduced = False
            clean_pass_on_minimized = False
            sig: str | None = None
            minimized_hex: str | None = None

            if killed:
                killed_count += 1
                fb = fault_report.failure_bundles[0]
                sig = fb.signature
                minimized_hex = fb.input_hex
                unique_signatures.add(sig)

                bundle_file = write_failure_bundle(fb, tmp_p / f"{suite_name}_{fault_mode}.json")
                loaded = load_failure_bundle(bundle_file)

                buggy_verdict = replay_fn(repo_root, loaded, fault_mode=fault_mode)
                buggy_sig = (
                    compute_failure_signature(
                        suite_name,
                        buggy_verdict.verdict,
                        buggy_verdict.outcome,
                        buggy_verdict.reason or "",
                    )
                    if buggy_verdict.verdict != "match"
                    else None
                )
                clean_verdict = replay_fn(repo_root, loaded, fault_mode="none")
                reproduced = buggy_sig == fb.signature
                clean_pass_on_minimized = clean_verdict.verdict == "match"
                if reproduced and clean_pass_on_minimized:
                    reproduced_count += 1

            mutant_results.append(
                {
                    "suite": suite_name,
                    "fault_mode": fault_mode,
                    "description": desc,
                    "killed": killed,
                    "mismatched_cases": fault_report.mismatched,
                    "signature": sig,
                    "minimized_input_hex": minimized_hex,
                    "reproduced_exact_signature": reproduced,
                    "clean_worker_passes_minimized": clean_pass_on_minimized,
                }
            )

    frozen_regs = load_frozen_regressions(
        repo_root / "suites" / "regressions" / "v1_frozen_pilot_regressions.json"
    )
    frozen_passed = 0
    for reg_entry in frozen_regs:
        r_suite = reg_entry["suite"]
        _, replay_fn = runners[r_suite]
        active_oracles = tuple(suite_summaries[r_suite]["oracles_used"])
        synthetic_bundle = FailureBundle(
            schema_version=FAILURE_BUNDLE_SCHEMA,
            bundle_id=reg_entry["regression_id"],
            suite=r_suite,
            case_id=reg_entry["regression_id"],
            signature="frozen_regression_baseline",
            verdict="match",
            outcome="ok",
            reason="frozen_regression_check",
            input_hex=reg_entry["input_hex"],
            seed=None,
            decision_log=(),
            contract_id=reg_entry["contract_id"],
            toolchain_digest=None,
            oracles=active_oracles,
            replay_command="python3 -m vld replay --bundle <bundle_path>",
        )
        reg_verdict = replay_fn(repo_root, synthetic_bundle, fault_mode="none", kova_binary=kova_binary)
        if reg_verdict.verdict == "match":
            frozen_passed += 1

    total_mutants = len(MUTANT_MATRIX)
    mutation_score = killed_count / total_mutants if total_mutants else 0.0
    repro_rate = reproduced_count / killed_count if killed_count else 0.0
    fp_rate = total_false_positives / total_clean_cases if total_clean_cases else 0.0

    all_passed = (
        total_false_positives == 0
        and killed_count == total_mutants
        and reproduced_count == total_mutants
        and frozen_passed == len(frozen_regs)
    )

    return {
        "schema_version": PILOT_EVAL_SCHEMA,
        "status": "ok" if all_passed else "failed",
        "seed": seed,
        "fuzz_budget_per_suite": budget,
        "metrics": {
            "total_clean_cases_evaluated": total_clean_cases,
            "false_positives": total_false_positives,
            "false_positive_rate": round(fp_rate, 4),
            "mutants_total": total_mutants,
            "mutants_killed": killed_count,
            "mutation_score": round(mutation_score, 4),
            "unique_failure_signatures": len(unique_signatures),
            "minimized_reproduction_rate": round(repro_rate, 4),
            "frozen_regressions_total": len(frozen_regs),
            "frozen_regressions_passed": frozen_passed,
        },
        "suites": suite_summaries,
        "mutants": mutant_results,
    }


def load_frozen_regressions(path: Path) -> list[dict[str, Any]]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    if doc.get("schema_version") != "kova.vld.frozen_regressions.v1":
        raise ValueError("invalid frozen regressions schema_version")
    return list(doc["regressions"])
