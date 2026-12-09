"""Unit & 4-oracle integration tests for VLD-S03 (KOV-1089): Collections State-Machine Differential Pilot."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from vld.cli import main as cli_main
from vld.oracle import resolve_kova_binary
from vld.replay import load_failure_bundle, write_failure_bundle
from vld.suites.collections_pilot import (
    delta_minimize_trace_lines,
    generate_collections_trace_case,
    replay_collections_failure_bundle,
    run_collections_pilot,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _find_optional_kova_bin() -> Path | None:
    env_bin = os.environ.get("KOVA_BIN")
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)
    resolved = resolve_kova_binary()
    if resolved is not None:
        return resolved
    nightly_glob = sorted(Path("/tmp/kova-nightly").glob("kova-*/bin/kova"))
    return nightly_glob[-1] if nightly_glob else None


class TestS03CollectionsPilot(unittest.TestCase):
    def test_trace_generator_seed_and_decision_log_replay(self) -> None:
        c1 = generate_collections_trace_case(seed=77, index=4)
        c2 = generate_collections_trace_case(seed=77, index=4)
        c3 = generate_collections_trace_case(seed=1, index=0, replay_decisions=list(c1.decision_log))
        self.assertEqual(c1.raw_bytes, c2.raw_bytes)
        self.assertEqual(c1.raw_bytes, c3.raw_bytes)

    def test_trace_line_minimizer_preserves_header_and_signature(self) -> None:
        trace = (
            b"KIND\thashmap\t0\n"
            b"insert\ta\t1\n"
            b"insert\tb\t2\n"
            b"insert\tbug_key\t99\n"
            b"get\tbug_key\n"
            b"insert\tc\t3\n"
            b"len"
        )

        def classify(raw: bytes) -> str | None:
            lines = raw.decode("utf-8").splitlines()
            if lines[0] != "KIND\thashmap\t0":
                return "sig_bad_header"
            has_ins = "insert\tbug_key\t99" in lines[1:]
            has_get = "get\tbug_key" in lines[1:]
            return "sig_bug_mismatch" if (has_ins and has_get) else None

        minimized = delta_minimize_trace_lines(trace, classify, target_signature="sig_bug_mismatch")
        self.assertEqual(
            minimized.decode("utf-8").splitlines(),
            ["KIND\thashmap\t0", "insert\tbug_key\t99", "get\tbug_key"],
        )

    def test_collections_corpus_and_fuzz_with_node(self) -> None:
        corpus_report = run_collections_pilot(
            REPO_ROOT,
            mode="corpus",
            target="python-stdlib-collections",
            use_node_oracle=bool(shutil.which("node")),
        )
        self.assertEqual(corpus_report.exit_code(), 0)
        self.assertEqual(corpus_report.matched, 12)

        fuzz_report = run_collections_pilot(
            REPO_ROOT,
            mode="fuzz",
            target="python-stdlib-collections",
            seed=42,
            budget=35,
            use_node_oracle=bool(shutil.which("node")),
        )
        self.assertEqual(fuzz_report.exit_code(), 0)
        self.assertEqual(fuzz_report.mismatched, 0)

    def test_native_kova_std_collections_4_oracle_when_available(self) -> None:
        kova_bin = _find_optional_kova_bin()
        if kova_bin is None:
            self.skipTest("kova nightly binary not installed")
        report = run_collections_pilot(
            REPO_ROOT,
            mode="corpus",
            target="kova-std-collections",
            kova_binary=kova_bin,
            use_node_oracle=bool(shutil.which("node")),
        )
        self.assertEqual(report.target_oracle, "kova-std-collections")
        self.assertEqual(report.exit_code(), 0)
        self.assertEqual(report.matched, 12)

    def test_fault_injection_caught_minimized_and_replayed(self) -> None:
        report = run_collections_pilot(
            REPO_ROOT,
            mode="corpus",
            target="python-stdlib-collections",
            fault_mode="wrong_value",
        )
        self.assertEqual(report.exit_code(), 1)
        self.assertGreater(report.mismatched, 0)
        bundle = report.failure_bundles[0]
        # Verify the 17-step tombstone trace or multi-step trace got minimized
        minimized_lines = bytes.fromhex(bundle.input_hex).decode("utf-8").splitlines()
        self.assertLessEqual(len(minimized_lines), 4)

        with tempfile.TemporaryDirectory() as tmp:
            bp = write_failure_bundle(bundle, Path(tmp) / "coll_fb.json")
            loaded = load_failure_bundle(bp)
            self.assertEqual(
                replay_collections_failure_bundle(REPO_ROOT, loaded, fault_mode="wrong_value").verdict,
                "mismatch",
            )
            self.assertEqual(
                replay_collections_failure_bundle(REPO_ROOT, loaded, fault_mode="none").verdict,
                "match",
            )
            self.assertEqual(cli_main(["replay", "--bundle", str(bp)]), 0)
            self.assertEqual(cli_main(["replay", "--bundle", str(bp), "--fault-mode", "wrong_value"]), 1)

    def test_upstream_findings_manifest_is_valid(self) -> None:
        doc = json.loads(
            (REPO_ROOT / "suites" / "collections" / "known_upstream_findings.json").read_text(encoding="utf-8")
        )
        self.assertEqual(doc["schema_version"], "kova.vld.upstream_findings.v1")
        self.assertGreaterEqual(len(doc["findings"]), 1)
        self.assertEqual(doc["findings"][0]["finding_id"], "VLD-FINDING-2026-001")


if __name__ == "__main__":
    unittest.main()
