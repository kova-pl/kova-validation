"""VLD-C07 (KOV-1112): `kovasmith_backends` Multi-Backend Differential Matrix Suite Adapter."""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
from pathlib import Path
from typing import Any

from vld.comparator import ComparisonVerdict
from vld.kovasmith.backend_matrix import BackendMatrixCellResult, evaluate_program_across_backend_matrix
from vld.kovasmith.generator import generate_kovasmith_program, shrink_kovasmith_program
from vld.kovasmith.model import KSProgram
from vld.oracle import OracleDescriptor, OracleRegistry, resolve_kova_binary
from vld.replay import (
    FAILURE_BUNDLE_SCHEMA,
    FailureBundle,
    compute_failure_signature,
)
from vld.suites.json_pilot import PilotRunReport

KOVASMITH_BACKENDS_CONTRACT_ID = "contract.kovasmith.v1_multi_backend_opt_arch_matrix"


class BackendMatrixRunReport(PilotRunReport):
    def to_dict(self) -> dict[str, Any]:
        report = super().to_dict()
        report["case_verdicts"] = [
            {"case_id": case_id, "verdict": verdict, "reason": reason, "executed_on_target": executed}
            for case_id, verdict, reason, executed in self.case_verdicts
        ]
        return report


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_kovasmith_backends_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    resolved_kova = resolve_kova_binary(kova_binary)
    mat_py = repo_root / "vld" / "kovasmith" / "backend_matrix.py"
    eval_py = repo_root / "vld" / "kovasmith" / "evaluator.py"
    node_ref = repo_root / "vld" / "workers" / "node_kovasmith_scalar_ref.mjs"

    if resolved_kova is not None:
        for bid, impl in (
            ("kova-direct-o0", "kova-native-direct-o0"),
            ("kova-llvm-o0", "kova-llvm-o0"),
            ("kova-llvm-o2", "kova-llvm-o2"),
            ("kova-llvm-o3", "kova-llvm-o3"),
            ("kova-wasm32-v8", "kova-wasm32-unknown-unknown-v8"),
        ):
            reg.register(
                OracleDescriptor(
                    oracle_id=bid,
                    language="kova",
                    version=f"kova:{resolved_kova.name}",
                    license="Apache-2.0 OR MIT",
                    underlying_impl=impl,
                    source_sha256=_file_sha256(mat_py),
                    command=(str(resolved_kova),),
                )
            )
    reg.register(
        OracleDescriptor(
            oracle_id="kovasmith-python-scalar-ref",
            language="python",
            version=f"cpython-{sys.version_info.major}.{sys.version_info.minor}",
            license="Apache-2.0 OR MIT",
            underlying_impl="cleanroom-fixed-width-scalar-evaluator",
            source_sha256=_file_sha256(eval_py),
            command=None,
        )
    )
    node_bin = shutil.which("node")
    if node_bin and node_ref.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="kovasmith-node-bigint-ref",
                language="javascript",
                version="node-v8-bigint-dataview",
                license="MIT",
                underlying_impl="v8-bigint-float64-evaluator",
                source_sha256=_file_sha256(node_ref),
                command=(node_bin, str(node_ref)),
            )
        )
    return reg


def _cell_to_verdict(cell: BackendMatrixCellResult) -> ComparisonVerdict:
    if cell.verdict == "match":
        return ComparisonVerdict("match", "ok", "multi_backend_matrix")
    if cell.verdict == "disputed":
        return ComparisonVerdict("disputed", "oracle_disagreement", "multi_backend_matrix", reason=cell.reason)
    if cell.verdict in ("unsupported", "inconclusive"):
        timed_out = any(obs["outcome"] == "Timeout" for obs in cell.backend_observations.values())
        outcome = "timeout" if timed_out else "unsupported"
        return ComparisonVerdict(cell.verdict, outcome, "multi_backend_matrix", reason=cell.reason)
    return ComparisonVerdict("mismatch", "reject", "multi_backend_matrix", reason=cell.reason)


def run_kovasmith_backends_suite(
    repo_root: Path,
    *,
    mode: str = "corpus",
    target: str = "auto",
    kova_binary: Path | None = None,
    seed: int = 42,
    budget: int = 4,
    fault_mode: str = "none",
    toolchain_digest: str | None = None,
    use_node_oracle: bool = False,
) -> PilotRunReport:
    del target
    resolved_kova = resolve_kova_binary(kova_binary)
    reg = build_kovasmith_backends_registry(repo_root, kova_binary=resolved_kova)
    target_id = "kova-5backend-matrix"

    programs: list[tuple[str, KSProgram, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        golden = json.loads(
            (repo_root / "suites" / "kovasmith" / "scalar_golden_cases.v1.json").read_text(encoding="utf-8")
        )
        # Select representative golden cases covering trunc-div, bit-shifts/widths, overflow trap, short-circuit, loop+@unique, and f64
        for idx in (0, 1, 2, 10, 11):
            item = golden["cases"][idx]
            programs.append((item["case_id"], KSProgram.from_dict(item["program"]), None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            p, dlog, _ = generate_kovasmith_program(seed, idx)
            programs.append((p.program_id, p, seed, dlog))

    matched = 0
    mismatched = 0
    disputed = 0
    inconclusive = 0
    bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None, bool]] = []
    oracles_used: set[str] = set()
    isolated_targets: dict[str, dict[str, str]] = {}

    for cid, prog, cseed, dlog in programs:
        cell = evaluate_program_across_backend_matrix(
            repo_root,
            prog,
            kova_binary=resolved_kova,
            use_node_oracle=use_node_oracle,
            fault_mode=fault_mode,
        )
        oracles_used.update(cell.oracles_used)
        isolated_targets.update((entry["target_id"], entry) for entry in cell.platform_isolated_targets)
        verdict = _cell_to_verdict(cell)
        case_verdicts.append((cid, verdict.verdict, verdict.reason, cell.executed_on_target))
        if verdict.verdict == "match":
            matched += 1
        elif verdict.verdict == "mismatch":
            mismatched += 1
            prefix = (verdict.reason or "mismatch").split(":", 1)[0]

            def _pred(cand: KSProgram, pfx: str = prefix) -> bool:
                c = evaluate_program_across_backend_matrix(
                    repo_root,
                    cand,
                    kova_binary=resolved_kova,
                    use_node_oracle=use_node_oracle,
                    fault_mode=fault_mode,
                )
                return c.verdict == "mismatch" and (c.reason or "").split(":", 1)[0] == pfx

            shrunk = shrink_kovasmith_program(prog, _pred, repo_root=repo_root)
            shrunk_cell = evaluate_program_across_backend_matrix(
                repo_root,
                shrunk,
                kova_binary=resolved_kova,
                use_node_oracle=use_node_oracle,
                fault_mode=fault_mode,
            )
            if shrunk_cell.verdict != "mismatch" or (shrunk_cell.reason or "").split(":", 1)[0] != prefix:
                shrunk, shrunk_cell = prog, cell
            shrunk_v = _cell_to_verdict(shrunk_cell)
            sig = compute_failure_signature("kovasmith_backends", shrunk_v.verdict, shrunk_v.outcome, shrunk_v.reason or "")
            raw_bytes = json.dumps(shrunk.to_dict(), sort_keys=True, ensure_ascii=False).encode("utf-8")
            bundles.append(
                FailureBundle(
                    schema_version=FAILURE_BUNDLE_SCHEMA,
                    bundle_id=f"fb-{cid}-{sig[:8]}",
                    suite="kovasmith_backends",
                    case_id=cid,
                    signature=sig,
                    verdict=shrunk_v.verdict,
                    outcome=shrunk_v.outcome,
                    reason=shrunk_v.reason or "mismatch",
                    input_hex=raw_bytes.hex(),
                    seed=cseed,
                    decision_log=dlog,
                    contract_id=KOVASMITH_BACKENDS_CONTRACT_ID,
                    toolchain_digest=toolchain_digest,
                    oracles=shrunk_cell.oracles_used,
                    replay_command="python3 -m vld replay --bundle <bundle_path>",
                )
            )
        elif verdict.verdict == "disputed":
            disputed += 1
        else:
            # `unsupported` or `inconclusive` explicitly isolated and NEVER counted as `matched`!
            inconclusive += 1

    manifest = reg.lock_manifest()
    manifest["oracles"] = {oid: desc for oid, desc in manifest["oracles"].items() if oid in oracles_used}
    return BackendMatrixRunReport(
        suite="kovasmith_backends",
        mode=mode,
        target_oracle=target_id,
        total_cases=len(programs),
        matched=matched,
        mismatched=mismatched,
        disputed=disputed,
        inconclusive=inconclusive,
        oracles_used=tuple(sorted(oracles_used)),
        failure_bundles=tuple(bundles),
        case_verdicts=tuple(case_verdicts),
        oracle_lock_manifest=manifest,
        platform_isolated_targets=tuple(isolated_targets.values()),
    )


def replay_kovasmith_backends_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    prog = KSProgram.from_dict(json.loads(bytes.fromhex(bundle.input_hex).decode("utf-8")))
    resolved_kova = resolve_kova_binary(kova_binary)
    cell = evaluate_program_across_backend_matrix(
        repo_root,
        prog,
        kova_binary=resolved_kova,
        use_node_oracle="kovasmith-node-bigint-ref" in bundle.oracles,
        fault_mode=fault_mode,
    )
    return _cell_to_verdict(cell)
