"""VLD-S02 (KOV-1088): JSON Differential Testing Pilot (Curated Corpus + Deterministic Fuzz + Replay)."""

from __future__ import annotations

import math
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vld.comparator import ComparisonVerdict, Observation, arbitrate_oracles
from vld.corpus import CorpusCAS
from vld.generator import generate_json_case
from vld.oracle import build_default_json_registry, eval_pure_rfc8259, execute_json_worker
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
            # JS JSON.stringify serializes whole-number floats (e.g., 1.0, -0.0) without '.0'
            # and loses the sign bit of -0.0; exclude those from V8 cross-check.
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
    total_cases: int
    matched: int
    mismatched: int
    disputed: int
    inconclusive: int
    oracles_used: tuple[str, ...]
    failure_bundles: tuple[FailureBundle, ...]

    def exit_code(self) -> int:
        if self.mismatched > 0:
            return 1
        if self.disputed > 0 or self.inconclusive > 0:
            return 2
        return 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "kova.vld.pilot_report.v1",
            "suite": self.suite,
            "mode": self.mode,
            "total_cases": self.total_cases,
            "matched": self.matched,
            "mismatched": self.mismatched,
            "disputed": self.disputed,
            "inconclusive": self.inconclusive,
            "oracles_used": list(self.oracles_used),
            "exit_code": self.exit_code(),
            "failure_bundles": [b.to_dict() for b in self.failure_bundles],
        }


def _evaluate_single_json_input(
    raw_bytes: bytes,
    *,
    target_client: IsolatedWorkerClient,
    target_oracle_id: str,
    node_client: IsolatedWorkerClient | None = None,
) -> tuple[ComparisonVerdict, Observation, list[Observation]]:
    target_obs = execute_json_worker(target_client, target_oracle_id, raw_bytes)
    ref_rfc = eval_pure_rfc8259(raw_bytes)
    refs = [ref_rfc]

    # Cross-check against Node.js V8 when available and within V8's declared capability envelope.
    if node_client is not None and _within_v8_capability(ref_rfc):
        node_obs = execute_json_worker(node_client, "node-v8-json", raw_bytes)
        if node_obs.outcome != "infra_error":
            refs.append(node_obs)

    verdict = arbitrate_oracles(
        target_obs,
        refs,
        mode="typed_structural",
        allowed_differences=("ignore_numeric_lexeme",),
    )
    return verdict, target_obs, refs


def run_json_pilot(
    repo_root: Path,
    *,
    mode: str = "corpus",
    seed: int = 42,
    budget: int = 50,
    fault_mode: str = "none",
    toolchain_digest: str | None = None,
    use_node_oracle: bool = False,
) -> PilotRunReport:
    """Execute the VLD-S02 JSON differential pilot over curated corpus or deterministic fuzzer."""
    reg = build_default_json_registry(repo_root)
    py_desc = reg.get("python-stdlib-json")
    assert py_desc.command is not None

    cmd = list(py_desc.command)
    if fault_mode != "none":
        cmd.extend(["--fault-mode", fault_mode])

    target_client = IsolatedWorkerClient(cmd, mode="persistent", timeout_s=2.0)
    node_client: IsolatedWorkerClient | None = None
    oracles_used = ["python-stdlib-json", "pure-python-rfc8259"]

    if use_node_oracle and shutil.which("node"):
        try:
            node_desc = reg.get("node-v8-json")
            if node_desc.command is not None:
                node_client = IsolatedWorkerClient(node_desc.command, mode="persistent", timeout_s=2.0)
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

    try:
        target_client.start()
        for case_id, raw_bytes, case_seed, decision_log in cases:
            verdict, _target_obs, _refs = _evaluate_single_json_input(
                raw_bytes,
                target_client=target_client,
                target_oracle_id="python-stdlib-json",
                node_client=node_client,
            )
            if verdict.verdict == "match":
                matched += 1
            elif verdict.verdict == "mismatch":
                mismatched += 1
                sig = compute_failure_signature(
                    "json_pilot", verdict.verdict, verdict.outcome, verdict.reason or ""
                )
                minimized = delta_minimize_bytes(
                    raw_bytes,
                    lambda b: _classify_for_minimize(b, target_client, "python-stdlib-json"),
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
                        replay_command=f"python3 -m vld replay --bundle <bundle_path>",
                    )
                )
            elif verdict.verdict == "disputed":
                disputed += 1
            else:
                inconclusive += 1
    finally:
        target_client.close()
        if node_client is not None:
            node_client.close()

    return PilotRunReport(
        suite="json_pilot",
        mode=mode,
        total_cases=len(cases),
        matched=matched,
        mismatched=mismatched,
        disputed=disputed,
        inconclusive=inconclusive,
        oracles_used=tuple(oracles_used),
        failure_bundles=tuple(bundles),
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
    repo_root: Path, bundle: FailureBundle, *, fault_mode: str = "none"
) -> ComparisonVerdict:
    """Deterministically replay a recorded JSON failure bundle."""
    reg = build_default_json_registry(repo_root)
    py_desc = reg.get("python-stdlib-json")
    assert py_desc.command is not None
    cmd = list(py_desc.command)
    if fault_mode != "none":
        cmd.extend(["--fault-mode", fault_mode])
    client = IsolatedWorkerClient(cmd, mode="batch", timeout_s=2.0)
    try:
        raw = bytes.fromhex(bundle.input_hex)
        verdict, _, _ = _evaluate_single_json_input(
            raw, target_client=client, target_oracle_id="python-stdlib-json"
        )
        return verdict
    finally:
        client.close()
