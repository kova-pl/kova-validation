"""Unit & 4-oracle cross-impl interop tests for VLD-S04 (KOV-1090): Compress Differential Pilot."""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path

from vld.cli import main as cli_main
from vld.oracle import resolve_kova_binary
from vld.replay import load_failure_bundle, write_failure_bundle
from vld.suites.compress_pilot import (
    generate_compress_case,
    replay_compress_failure_bundle,
    run_compress_pilot,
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


class TestS04CompressPilot(unittest.TestCase):
    def test_compress_generator_seed_and_decision_log_replay(self) -> None:
        c1 = generate_compress_case(seed=314, index=9)
        c2 = generate_compress_case(seed=314, index=9)
        c3 = generate_compress_case(seed=1, index=0, replay_decisions=list(c1.decision_log))
        self.assertEqual(c1.raw_bytes, c2.raw_bytes)
        self.assertEqual(c1.raw_bytes, c3.raw_bytes)

    def test_compress_corpus_and_fuzz_with_node(self) -> None:
        corpus_report = run_compress_pilot(
            REPO_ROOT,
            mode="corpus",
            target="python-stdlib-compress",
            use_node_oracle=bool(shutil.which("node")),
        )
        self.assertEqual(corpus_report.exit_code(), 0)
        self.assertEqual(corpus_report.matched, 12)

        fuzz_report = run_compress_pilot(
            REPO_ROOT,
            mode="fuzz",
            target="python-stdlib-compress",
            seed=42,
            budget=35,
            use_node_oracle=bool(shutil.which("node")),
        )
        self.assertEqual(fuzz_report.exit_code(), 0)
        self.assertEqual(fuzz_report.mismatched, 0)

    def test_native_kova_std_compress_bidirectional_interop_when_available(self) -> None:
        kova_bin = _find_optional_kova_bin()
        if kova_bin is None:
            self.skipTest("kova nightly binary not installed")
        report = run_compress_pilot(
            REPO_ROOT,
            mode="corpus",
            target="kova-std-compress",
            kova_binary=kova_bin,
            use_node_oracle=bool(shutil.which("node")),
        )
        self.assertEqual(report.target_oracle, "kova-std-compress")
        self.assertEqual(report.exit_code(), 0)
        self.assertEqual(report.matched, 12)

    def test_fault_injection_caught_minimized_and_replayed(self) -> None:
        report = run_compress_pilot(
            REPO_ROOT,
            mode="corpus",
            target="python-stdlib-compress",
            fault_mode="wrong_value",
        )
        self.assertEqual(report.exit_code(), 1)
        self.assertGreater(report.mismatched, 0)
        bundle = report.failure_bundles[0]

        with tempfile.TemporaryDirectory() as tmp:
            bp = write_failure_bundle(bundle, Path(tmp) / "comp_fb.json")
            loaded = load_failure_bundle(bp)
            self.assertEqual(
                replay_compress_failure_bundle(REPO_ROOT, loaded, fault_mode="wrong_value").verdict,
                "mismatch",
            )
            self.assertEqual(
                replay_compress_failure_bundle(REPO_ROOT, loaded, fault_mode="none").verdict,
                "match",
            )
            self.assertEqual(cli_main(["replay", "--bundle", str(bp)]), 0)
            self.assertEqual(cli_main(["replay", "--bundle", str(bp), "--fault-mode", "wrong_value"]), 1)


if __name__ == "__main__":
    unittest.main()
