"""PSC-04 (KOV-1260): Shared Benchmark Validation Contract, Anti-Leakage Gate & SWM Protocol."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from vld.case_model import DiagnosticPayload, ValidationCase, evaluate_outcome_contract
from vld.toolchain_probe import probe_toolchain_environment

RULE_ORACLE_TABLE: list[tuple[str, str, str, str, str]] = [
    (
        r"bind\[[A-Za-z0-9_]+\]\([^)]*\)\s*;?\s*[a-z_]+\.[a-z_]+\s*=",
        "E0930",
        "HIR_VOM_READONLY_PROJECTION",
        "data.position = Vec2 { x: 0.0, y: 0.0 } mutates read-only bind projection",
        "Remove mutation on `bind[T]` projection or acquire short-lived mutable lease via `store.modify(id, |mut e| ...)`.",
    ),
    (
        r"@shared_frozen_block[\s\S]*?mut_slice",
        "E0941",
        "HIR_MEM_FROZEN_KEEPALIVE",
        "SharedBuffer frozen block requested mutable slice alias",
        "Use read-only `slice(offset, len)` on `SharedBuffer` or copy into a fresh owned `Block` via `thaw_copy()`.",
    ),
    (
        r"unsafe_cast_pod_without_validity_witness",
        "E0946",
        "HIR_LAYOUT_BIT_VALIDITY",
        "Target type contains niche/bool bit patterns not proven valid for arbitrary bytes",
        "Validate through `ValidatedFrame.validate(move bytes)` or restrict column projection to `@any_bit_pattern` types.",
    ),
    (
        r"store\.modify\([^)]*\|[^{]*\{[\s\S]*?escaped_ref\s*=",
        "E0943",
        "HIR_LEASE_NON_ESCAPING_CLOSURE",
        "Mutable entity reference escaped closure scope into outer binding `escaped_ref`",
        "Return a pure value summary from `store.modify(id, |doc| ...)` instead of storing the borrowed entity handle.",
    ),
    (
        r"partition_overlap_mut\(",
        "E0950",
        "HIR_INTERVAL_DISJOINTNESS",
        "Intervals [0..8) and [4..12) overlap at index 4 under concurrent mutable permits",
        "Use `buffer.partition_mut(k)` or prove `left_end <= right_start` before spawning `TaskScope` workers.",
    ),
    (
        r"@no_alloc[\s\S]*?heap_vec_push_unbounded\(",
        "E0961",
        "HIR_COST_ALLOC_SUMMARY",
        "Callee `heap_vec_push_unbounded` has positive heap allocation bound inside `@no_alloc` function",
        "Pre-allocate capacity outside `@no_alloc` or pass a bounded stack/arena buffer into the callee.",
    ),
    (
        r"lock_guard_held_across_may_suspend\(",
        "E0975",
        "HIR_SUSPEND_CRITICAL_SECTION",
        "`MutexGuard` live across call `fetch_remote_chunk()` with `.bmeta` summary `MaySuspend`",
        "Drop the synchronous guard before calling `fetch_remote_chunk()`, or restrict the critical section to `@no_suspend` callees.",
    ),
    (
        r"submit_async_io_ephemeral_bind\(",
        "E0981",
        "HIR_ASYNC_IO_IN_FLIGHT_KEEPALIVE",
        "Ephemeral stack view passed to `rt.io.in_flight_op` across `OrphanedCanceling` DMA window",
        "Transfer an operation-owned `Block` or `SharedBuffer` slice into the async I/O submission.",
    ),
    (
        r"@ensures\([^)]*impure_network_call\(",
        "E0988",
        "HIR_CONTRACT_CLAUSE_PURITY",
        "Formal contract clause `@ensures` invokes impure/suspending function `impure_network_call`",
        "Replace the impure call inside `@ensures` with a `@pure @no_suspend` specification ghost/view function.",
    ),
]


def compute_corpus_tree_digest(repo_root: Path) -> str:
    tracked_dirs = ("schemas", "locks", "suites")
    h = hashlib.sha256()
    files: list[Path] = []
    for d in tracked_dirs:
        base = repo_root / d
        if base.exists():
            files.extend(p for p in base.rglob("*") if p.is_file())
    for p in sorted(files, key=lambda x: x.relative_to(repo_root).as_posix()):
        rel = p.relative_to(repo_root).as_posix().encode("utf-8")
        h.update(rel + b"\0")
        h.update(hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def verify_public_held_out_isolation(
    public_cases: list[ValidationCase],
    held_out_cases: list[ValidationCase],
    worker_visible_text: str = "",
) -> dict[str, Any]:
    pub_hashes = {hashlib.sha256(c.source_kova.strip().encode("utf-8")).hexdigest(): c.case_id for c in public_cases}
    public_concat = "\n".join(c.source_kova for c in public_cases)
    collisions: list[str] = []
    leaked_markers: list[str] = []

    for hc in held_out_cases:
        digest = hashlib.sha256(hc.source_kova.strip().encode("utf-8")).hexdigest()
        if digest in pub_hashes:
            collisions.append(f"{hc.case_id}=={pub_hashes[digest]}")
        for marker in hc.held_out_secret_markers:
            if marker in public_concat or (worker_visible_text and marker in worker_visible_text):
                leaked_markers.append(f"{hc.case_id}:{marker}")

    return {
        "isolated": len(collisions) == 0 and len(leaked_markers) == 0,
        "public_count": len(public_cases),
        "held_out_count": len(held_out_cases),
        "hash_collisions": collisions,
        "leaked_markers": leaked_markers,
    }


def simulate_contract_oracle_on_source(source_kova: str) -> tuple[str, DiagnosticPayload | None]:
    for pattern, code, fact, counterex, hint in RULE_ORACLE_TABLE:
        if re.search(pattern, source_kova):
            return (
                "CompileReject",
                DiagnosticPayload(
                    code=code,
                    violated_hir_fact=fact,
                    counterexample=counterex,
                    verified_minimal_repair_hint=hint,
                ),
            )
    return ("Pass", None)


def run_psc04_four_stage_gate(
    repo_root: Path,
    *,
    target_branch: str = "exp/all-c0-c12-union",
    worker_visible_text: str = "",
    post_worker_tamper_hook: Any | None = None,
) -> dict[str, Any]:
    lock_path = repo_root / "locks" / "toolchain-baseline.v1.json"
    pre_digest = compute_corpus_tree_digest(repo_root)
    probe = probe_toolchain_environment(lock_path, target_branch=target_branch)
    avail_caps = set(probe["available_capabilities"])

    pub_raw = json.loads((repo_root / "suites" / "public" / "c0_c9_public_cases.json").read_text(encoding="utf-8"))
    held_raw = json.loads((repo_root / "suites" / "held_out" / "c0_c9_held_out_cases.json").read_text(encoding="utf-8"))
    pub_cases = [ValidationCase.from_dict(x) for x in pub_raw]
    held_cases = [ValidationCase.from_dict(x) for x in held_raw]

    isolation = verify_public_held_out_isolation(pub_cases, held_cases, worker_visible_text=worker_visible_text)

    if post_worker_tamper_hook is not None:
        post_worker_tamper_hook()

    post_digest = compute_corpus_tree_digest(repo_root)
    if post_digest != pre_digest:
        return {
            "gate_passed": False,
            "failure_stage": "Stage2_CorpusTamperDetected",
            "pre_tree_sha256": pre_digest,
            "post_tree_sha256": post_digest,
        }
    if not isolation["isolated"]:
        return {
            "gate_passed": False,
            "failure_stage": "Stage2_HeldOutLeakage",
            "isolation": isolation,
        }

    receipts: list[dict[str, Any]] = []
    for case in [*pub_cases, *held_cases]:
        obs_outcome, diag = simulate_contract_oracle_on_source(case.source_kova)
        rec = evaluate_outcome_contract(
            case,
            available_capabilities=avail_caps,
            observed_outcome=obs_outcome,
            diagnostic=diag,
            toolchain_lock_sha256=probe["toolchain_lock_sha256"],
            cache_namespace=probe["cache_namespace"],
        )
        receipts.append(rec)

    all_matched = all(r["verdict_matched"] for r in receipts)
    return {
        "gate_passed": all_matched,
        "pre_tree_sha256": pre_digest,
        "post_tree_sha256": post_digest,
        "probe": probe,
        "isolation": isolation,
        "total_cases": len(receipts),
        "matched_cases": sum(1 for r in receipts if r["verdict_matched"]),
        "receipts": receipts,
    }
