"""VLD-S02 (KOV-1088): JSON Differential Testing Pilot (Curated Corpus + Deterministic Fuzz + Replay)."""

from __future__ import annotations

import json
import math
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vld.comparator import ComparisonVerdict, Observation, arbitrate_oracles, compare_pair
from vld.corpus import CorpusCAS
from vld.generator import generate_json_case
from vld.oracle import build_default_json_registry, eval_pure_rfc8259, execute_json_worker
from vld.receipt import case_verdict_was_executed
from vld.replay import (
    FAILURE_BUNDLE_SCHEMA,
    FailureBundle,
    compute_failure_signature,
    delta_minimize_bytes,
)
from vld.worker import IsolatedWorkerClient

JSON_CONTRACT_ID = "contract.json.rfc8259.v1"
_MAX_IEEE754_SAFE_INT = (1 << 53) - 1


def _within_v8_capability(ref_obs: Observation) -> bool:
    """Return True iff the input lies inside V8 JSON.parse's declared IEEE-754 capability envelope."""
    if ref_obs.duplicate_keys_seen:
        return False
    if ref_obs.outcome != "ok":
        return True

    def _ok_val(v: Any) -> bool:
        if isinstance(v, bool) or v is None or isinstance(v, str):
            return True
        if isinstance(v, int):
            return -_MAX_IEEE754_SAFE_INT <= v <= _MAX_IEEE754_SAFE_INT
        if isinstance(v, float):
            if not math.isfinite(v):
                return False
            if v == 0.0 and math.copysign(1.0, v) < 0:
                return False
            if v.is_integer():
                return False
            return True
        if isinstance(v, list):
            return all(_ok_val(item) for item in v)
        if isinstance(v, dict):
            return all(_ok_val(val) for val in v.values())
        return False

    return _ok_val(ref_obs.value)


@dataclass(frozen=True)
class PilotRunReport:
    suite: str
    mode: str
    target_oracle: str
    total_cases: int
    matched: int
    mismatched: int
    disputed: int
    inconclusive: int
    oracles_used: tuple[str, ...]
    failure_bundles: tuple[FailureBundle, ...]
    case_verdicts: tuple[tuple[str, str, str | None], ...] = ()
    oracle_lock_manifest: dict[str, Any] = field(default_factory=dict)
    platform_isolated_targets: tuple[dict[str, str], ...] = ()

    @property
    def executed_cases(self) -> int:
        return sum(case_verdict_was_executed(verdict) for _, verdict, _ in self.case_verdicts)

    def exit_code(self) -> int:
        if self.mismatched > 0:
            return 1
        if self.disputed > 0 or self.inconclusive > 0:
            return 2
        return 0

    def to_dict(self) -> dict[str, Any]:
        report = {
            "schema_version": "kova.vld.pilot_report.v1",
            "suite": self.suite,
            "mode": self.mode,
            "target_oracle": self.target_oracle,
            "total_cases": self.total_cases,
            "executed_cases": self.executed_cases,
            "matched": self.matched,
            "mismatched": self.mismatched,
            "disputed": self.disputed,
            "inconclusive": self.inconclusive,
            "oracles_used": list(self.oracles_used),
            "exit_code": self.exit_code(),
            "failure_bundles": [b.to_dict() for b in self.failure_bundles],
        }
        if self.platform_isolated_targets:
            report["platform_isolated_targets"] = list(self.platform_isolated_targets)
        return report


def _evaluate_single_json_input(
    raw_bytes: bytes,
    *,
    target_client: IsolatedWorkerClient,
    target_oracle_id: str,
    py_ref_client: IsolatedWorkerClient | None = None,
    node_client: IsolatedWorkerClient | None = None,
) -> tuple[ComparisonVerdict, Observation, list[Observation]]:
    target_obs = execute_json_worker(target_client, target_oracle_id, raw_bytes)

    strict_dup = target_oracle_id == "kova-std-json"
    ref_lenient = eval_pure_rfc8259(raw_bytes, reject_duplicate_keys=False)
    ref_primary = (
        eval_pure_rfc8259(raw_bytes, reject_duplicate_keys=True)
        if strict_dup
        else ref_lenient
    )
    refs = [ref_primary]

    if py_ref_client is not None and not ref_lenient.duplicate_keys_seen:
        py_obs = execute_json_worker(py_ref_client, "python-stdlib-json", raw_bytes)
        if py_obs.outcome != "infra_error":
            refs.append(py_obs)

    if node_client is not None and not ref_lenient.duplicate_keys_seen and _within_v8_capability(ref_lenient):
        node_obs = execute_json_worker(node_client, "node-v8-json", raw_bytes)
        if node_obs.outcome != "infra_error":
            refs.append(node_obs)

    verdict = arbitrate_oracles(
        target_obs,
        refs,
        mode="typed_structural",
        allowed_differences=("ignore_numeric_lexeme",),
    )

    if verdict.verdict == "match" and target_obs.outcome == "ok" and not ref_lenient.duplicate_keys_seen:
        serialized = json.dumps(target_obs.value, ensure_ascii=False).encode("utf-8")
        rt_obs = eval_pure_rfc8259(serialized, reject_duplicate_keys=strict_dup)
        rt_cmp = compare_pair(
            target_obs,
            rt_obs,
            mode="typed_structural",
            allowed_differences=("ignore_numeric_lexeme",),
        )
        if rt_cmp.verdict != "match":
            return rt_cmp, target_obs, refs

    return verdict, target_obs, refs


def run_json_pilot(
    repo_root: Path,
    *,
    mode: str = "corpus",
    target: str = "auto",
    kova_binary: Path | None = None,
    seed: int = 42,
    budget: int = 50,
    fault_mode: str = "none",
    toolchain_digest: str | None = None,
    use_node_oracle: bool = False,
) -> PilotRunReport:
    """Execute the VLD-S02 JSON differential pilot over curated corpus or deterministic fuzzer."""
    reg = build_default_json_registry(repo_root, kova_binary=kova_binary)
    if target == "auto":
        target_id = "kova-std-json" if reg.has("kova-std-json") else "python-stdlib-json"
    else:
        target_id = target

    if target_id.startswith("kova-") and not reg.has(target_id):
        raise ValueError(f"Kova target unavailable: {target_id}")
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    cmd = list(target_desc.command)
    if fault_mode != "none":
        cmd.extend(["--fault-mode", fault_mode])

    target_client = IsolatedWorkerClient(cmd, mode="persistent", timeout_s=2.0, startup_timeout_s=25.0)
    py_ref_client: IsolatedWorkerClient | None = None
    node_client: IsolatedWorkerClient | None = None

    primary_ref_name = (
        "pure-python-rfc8259-strict" if target_id == "kova-std-json" else "pure-python-rfc8259"
    )
    oracles_used = [target_id, primary_ref_name]

    if target_id != "python-stdlib-json":
        py_desc = reg.get("python-stdlib-json")
        if py_desc.command is not None:
            py_ref_client = IsolatedWorkerClient(py_desc.command, mode="persistent", timeout_s=2.0)
            py_ref_client.start()
            oracles_used.append("python-stdlib-json")

    if use_node_oracle and shutil.which("node") and reg.has("node-v8-json"):
        try:
            node_desc = reg.get("node-v8-json")
            if node_desc.command is not None:
                node_client = IsolatedWorkerClient(
                    node_desc.command, mode="persistent", timeout_s=2.0, startup_timeout_s=15.0
                )
                node_client.start()
                oracles_used.append("node-v8-json")
        except Exception:
            node_client = None

    cases: list[tuple[str, bytes, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        with tempfile.TemporaryDirectory() as tmp_cas:
            cas = CorpusCAS(Path(tmp_cas))
            entries = cas.import_json_corpus_file(repo_root / "suites" / "json" / "rfc8259_corpus.json")
            for entry in entries:
                cases.append((entry.case_id, cas.get_bytes(entry.sha256), None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            gc = generate_json_case(seed, idx)
            cases.append((gc.case_id, gc.raw_bytes, gc.seed, gc.decision_log))

    matched = 0
    mismatched = 0
    disputed = 0
    inconclusive = 0
    bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None]] = []

    try:
        target_client.start()
        for case_id, raw_bytes, case_seed, decision_log in cases:
            verdict, _target_obs, _refs = _evaluate_single_json_input(
                raw_bytes,
                target_client=target_client,
                target_oracle_id=target_id,
                py_ref_client=py_ref_client,
                node_client=node_client,
            )
            case_verdicts.append((case_id, verdict.verdict, verdict.reason))
            if verdict.verdict == "match":
                matched += 1
            elif verdict.verdict == "mismatch":
                mismatched += 1
                sig = compute_failure_signature(
                    "json_pilot", verdict.verdict, verdict.outcome, verdict.reason or ""
                )
                minimized = delta_minimize_bytes(
                    raw_bytes,
                    lambda b: _classify_for_minimize(b, target_client, target_id),
                    target_signature=sig,
                    max_steps=40,
                )
                bundles.append(
                    FailureBundle(
                        schema_version=FAILURE_BUNDLE_SCHEMA,
                        bundle_id=f"fb-{case_id}-{sig[:8]}",
                        suite="json_pilot",
                        case_id=case_id,
                        signature=sig,
                        verdict=verdict.verdict,
                        outcome=verdict.outcome,
                        reason=verdict.reason or "mismatch",
                        input_hex=minimized.hex(),
                        seed=case_seed,
                        decision_log=decision_log,
                        contract_id=JSON_CONTRACT_ID,
                        toolchain_digest=toolchain_digest,
                        oracles=tuple(oracles_used),
                        replay_command="python3 -m vld replay --bundle <bundle_path>",
                    )
                )
            elif verdict.verdict == "disputed":
                disputed += 1
            else:
                inconclusive += 1
    finally:
        target_client.close()
        if py_ref_client is not None:
            py_ref_client.close()
        if node_client is not None:
            node_client.close()

    return PilotRunReport(
        suite="json_pilot",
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


def _classify_for_minimize(
    raw: bytes, target_client: IsolatedWorkerClient, oracle_id: str
) -> str | None:
    verdict, _, _ = _evaluate_single_json_input(
        raw, target_client=target_client, target_oracle_id=oracle_id
    )
    if verdict.verdict == "match":
        return None
    return compute_failure_signature(
        "json_pilot", verdict.verdict, verdict.outcome, verdict.reason or ""
    )


def replay_json_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    """Deterministically replay a recorded JSON failure bundle."""
    reg = build_default_json_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        "kova-std-json"
        if ("kova-std-json" in bundle.oracles and reg.has("kova-std-json"))
        else "python-stdlib-json"
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    cmd = list(target_desc.command)
    if fault_mode != "none":
        cmd.extend(["--fault-mode", fault_mode])
    client = IsolatedWorkerClient(cmd, mode="batch", timeout_s=2.0, startup_timeout_s=25.0)
    try:
        raw = bytes.fromhex(bundle.input_hex)
        verdict, _, _ = _evaluate_single_json_input(
            raw, target_client=client, target_oracle_id=target_id
        )
        return verdict
    finally:
        client.close()
