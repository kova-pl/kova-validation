"""Integration & unit tests for VLD-F04..F09, VLD-F11, and VLD-S02 JSON differential pilot."""

from __future__ import annotations

import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

from vld.cli import main as cli_main
from vld.comparator import Observation, arbitrate_oracles, compare_pair
from vld.corpus import CorpusCAS
from vld.generator import generate_json_case
from vld.oracle import (
    OracleDescriptor,
    OracleRegistry,
    build_default_json_registry,
    eval_pure_rfc8259,
    execute_json_worker,
)
from vld.replay import delta_minimize_bytes, load_failure_bundle, write_failure_bundle
from vld.suites.json_pilot import replay_json_failure_bundle, run_json_pilot
from vld.worker import (
    HEADER_STRUCT,
    MSG_EXEC,
    ProtocolError,
    decode_frame_header,
    IsolatedWorkerClient,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
PY_WORKER = [sys.executable, str(REPO_ROOT / "vld" / "workers" / "python_json_worker.py")]


class TestV1CoreAndJsonPilot(unittest.TestCase):
    # --- VLD-F04: Binary worker protocol & process isolation ---
    def test_f04_bad_frame_version_and_oversized_length(self) -> None:
        with self.assertRaises(ProtocolError):
            decode_frame_header(b"BAD!" + b"\x00" * 16)
        with self.assertRaises(ProtocolError):
            decode_frame_header(HEADER_STRUCT.pack(b"KVLD", 99, MSG_EXEC, 1, 0))
        with self.assertRaises(ProtocolError):
            decode_frame_header(
                HEADER_STRUCT.pack(b"KVLD", 1, MSG_EXEC, 1, 1024),
                max_frame_bytes=128,
            )

    def test_f04_worker_crash_isolation_and_rerun(self) -> None:
        client = IsolatedWorkerClient(PY_WORKER + ["--fault-mode", "crash"], timeout_s=1.0)
        try:
            res = client.execute(b'{"a":1}')
            self.assertEqual(res.outcome, "crash")
            rerun = client.execute_isolated_rerun(b'{"a":1}')
            self.assertEqual(rerun.outcome, "crash")
        finally:
            client.close()

    def test_f04_worker_hang_timeout_kills_process(self) -> None:
        client = IsolatedWorkerClient(PY_WORKER + ["--fault-mode", "hang"], timeout_s=0.2)
        try:
            res = client.execute(b'{"a":1}')
            self.assertEqual(res.outcome, "timeout")
        finally:
            client.close()

    def test_f04_worker_bad_frame_and_reset_clears_state(self) -> None:
        bad_client = IsolatedWorkerClient(PY_WORKER + ["--fault-mode", "bad_frame"], timeout_s=1.0)
        try:
            res = bad_client.execute(b"{}")
            self.assertEqual(res.outcome, "infra_error")
        finally:
            bad_client.close()

        stateful = IsolatedWorkerClient(PY_WORKER + ["--fault-mode", "stateful_leak"], timeout_s=1.0)
        try:
            obs1 = execute_json_worker(stateful, "stateful", b"{}")
            obs2 = execute_json_worker(stateful, "stateful", b"{}")
            self.assertEqual(obs1.value, 1)
            self.assertEqual(obs2.value, 2)
            stateful.reset()
            obs3 = execute_json_worker(stateful, "stateful", b"{}")
            self.assertEqual(obs3.value, 1)
        finally:
            stateful.close()

    # --- VLD-F05: Oracle registry & multi-language execution ---
    def test_f05_oracle_registry_shared_impl_detection_and_lock(self) -> None:
        reg = OracleRegistry()
        reg.register(OracleDescriptor("o1", "python", "1.0", "MIT", "shared-lib-x", "a" * 64))
        reg.register(OracleDescriptor("o2", "rust", "1.0", "MIT", "shared-lib-x", "b" * 64))
        conflicts = reg.detect_shared_implementations(["o1", "o2"])
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(conflicts[0][2], "shared-lib-x")
        self.assertIn("o1", reg.lock_manifest()["oracles"])

    def test_f05_cross_language_node_worker_when_available(self) -> None:
        if not shutil.which("node"):
            self.skipTest("node not installed")
        reg = build_default_json_registry(REPO_ROOT)
        node_desc = reg.get("node-v8-json")
        assert node_desc.command is not None
        client = IsolatedWorkerClient(node_desc.command, timeout_s=2.0)
        try:
            obs = execute_json_worker(client, "node-v8-json", b'{"x":[1,true,null]}')
            self.assertEqual(obs.outcome, "ok")
            self.assertEqual(obs.value, {"x": [1, True, None]})
        finally:
            client.close()

    # --- VLD-F06: Comparators & oracle disagreement ---
    def test_f06_comparator_never_hides_duplicate_keys_or_signed_zero(self) -> None:
        a = Observation("o1", "ok", {"a": 2}, duplicate_keys_seen=True)
        b = Observation("o2", "ok", {"a": 2}, duplicate_keys_seen=False)
        verdict = compare_pair(a, b, mode="typed_structural")
        self.assertEqual(verdict.verdict, "mismatch")

        pos_zero = Observation("o1", "ok", 0.0)
        neg_zero = Observation("o2", "ok", -0.0)
        self.assertEqual(compare_pair(pos_zero, neg_zero, mode="numeric_ulp").verdict, "mismatch")

        # Conflicting reference oracles -> disputed
        target = Observation("target", "ok", 1)
        ref1 = Observation("ref1", "ok", 1)
        ref2 = Observation("ref2", "ok", 2)
        arb = arbitrate_oracles(target, [ref1, ref2], mode="exact")
        self.assertEqual(arb.verdict, "disputed")
        self.assertEqual(arb.outcome, "oracle_disagreement")

    # --- VLD-F07: Deterministic generator & DecisionLog replay ---
    def test_f07_generator_seed_and_decision_log_replay(self) -> None:
        c1 = generate_json_case(seed=12345, index=7)
        c2 = generate_json_case(seed=12345, index=7)
        c3 = generate_json_case(seed=99999, index=0, replay_decisions=list(c1.decision_log))
        self.assertEqual(c1.raw_bytes, c2.raw_bytes)
        self.assertEqual(c1.raw_bytes, c3.raw_bytes)

    # --- VLD-F08: Corpus CAS idempotency & corruption fail-closed ---
    def test_f08_corpus_cas_idempotent_and_corruption_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cas = CorpusCAS(Path(tmp))
            corpus_file = REPO_ROOT / "suites" / "json" / "rfc8259_corpus.json"
            first = cas.import_json_corpus_file(corpus_file)
            second = cas.import_json_corpus_file(corpus_file)
            self.assertEqual(len(first), len(second))
            self.assertEqual(len(cas.list_entries(suite="json_pilot")), len(first))

            # Corrupt a blob on disk and verify fail-closed error
            target_sha = first[0].sha256
            blob = Path(tmp) / "objects" / target_sha[:2] / target_sha
            blob.write_bytes(b"corrupted-payload")
            with self.assertRaises(ValueError):
                cas.get_bytes(target_sha)

    # --- VLD-F09: Property-preserving ddmin reducer ---
    def test_f09_minimizer_preserves_exact_failure_signature(self) -> None:
        def classify(data: bytes) -> str | None:
            if b"CRASH" in data:
                return "sig_crash"
            if b"BUG" in data:
                return "sig_mismatch"
            return None

        minimized = delta_minimize_bytes(
            b"prefix-12345-BUG-67890-suffix",
            classify,
            target_signature="sig_mismatch",
        )
        self.assertEqual(minimized, b"BUG")

    # --- VLD-S02 & VLD-F11: JSON differential pilot, fault injection & CLI replay ---
    def test_s02_json_pilot_corpus_and_fuzz_pass_cleanly(self) -> None:
        corpus_report = run_json_pilot(REPO_ROOT, mode="corpus")
        self.assertEqual(corpus_report.exit_code(), 0)
        self.assertEqual(corpus_report.mismatched, 0)
        self.assertGreaterEqual(corpus_report.total_cases, 10)

        fuzz_report = run_json_pilot(REPO_ROOT, mode="fuzz", seed=42, budget=30)
        self.assertEqual(fuzz_report.exit_code(), 0)
        self.assertEqual(fuzz_report.mismatched, 0)

    def test_s02_fault_injection_caught_minimized_and_replayed(self) -> None:
        report = run_json_pilot(REPO_ROOT, mode="corpus", fault_mode="wrong_value")
        self.assertEqual(report.exit_code(), 1)
        self.assertGreater(report.mismatched, 0)
        self.assertTrue(report.failure_bundles)

        with tempfile.TemporaryDirectory() as tmp:
            bundle_path = write_failure_bundle(report.failure_bundles[0], Path(tmp) / "fb.json")
            loaded = load_failure_bundle(bundle_path)
            # Replaying against the buggy worker reproduces the mismatch
            v_buggy = replay_json_failure_bundle(REPO_ROOT, loaded, fault_mode="wrong_value")
            self.assertEqual(v_buggy.verdict, "mismatch")
            # Replaying against the fixed worker passes
            v_fixed = replay_json_failure_bundle(REPO_ROOT, loaded, fault_mode="none")
            self.assertEqual(v_fixed.verdict, "match")
            # CLI replay smoke
            self.assertEqual(cli_main(["replay", "--bundle", str(bundle_path)]), 0)
            self.assertEqual(
                cli_main(["replay", "--bundle", str(bundle_path), "--fault-mode", "wrong_value"]),
                1,
            )


if __name__ == "__main__":
    unittest.main()
