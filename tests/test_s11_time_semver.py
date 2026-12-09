"""Unit & integration tests for VLD-S11 (KOV-1103): Civil Time, pinned TZDB DST & SemVer 2.0.0 suite."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from vld.kova_mod_builder import build_cached_kova_mod_harness
from vld.oracle import resolve_kova_binary
from vld.replay import compute_failure_signature, load_failure_bundle, write_failure_bundle
from vld.suites.time_semver import (
    generate_time_semver_case,
    replay_time_semver_failure_bundle,
    run_time_semver_suite,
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


class TestS11TimeSemVer(unittest.TestCase):
    def test_boundary_manifest_pins_tzdb_and_unsupported_dialects(self) -> None:
        manifest = json.loads(
            (REPO_ROOT / "suites" / "time_semver" / "boundary_manifest.v1.json").read_text(encoding="utf-8")
        )
        self.assertEqual(manifest["ticket"], "KOV-1103")
        self.assertTrue(manifest["pinned_tzdb"]["ambient_clock_and_host_tz_isolated"])
        self.assertGreaterEqual(len(manifest["semver_dialect_boundaries"]["explicit_unsupported_dialects"]), 2)
        self.assertGreaterEqual(len(manifest["upstream_findings"]), 2)

    def test_generator_determinism(self) -> None:
        c1 = generate_time_semver_case(42, 9)
        c2 = generate_time_semver_case(42, 9)
        self.assertEqual(c1.raw_bytes, c2.raw_bytes)
        self.assertEqual(c1.decision_log, c2.decision_log)

    def test_corpus_and_fuzz_pass_across_kova_civil_and_semver2(self) -> None:
        kova_bin = _find_optional_kova_bin()
        has_node = bool(shutil.which("node"))
        corpus_rep = run_time_semver_suite(
            REPO_ROOT, mode="corpus", kova_binary=kova_bin, use_node_oracle=has_node
        )
        self.assertEqual(corpus_rep.exit_code(), 0, f"non-match: {corpus_rep.case_verdicts}")
        self.assertEqual(corpus_rep.matched, corpus_rep.total_cases)

        fuzz_rep = run_time_semver_suite(
            REPO_ROOT,
            mode="fuzz",
            seed=42,
            budget=35,
            kova_binary=kova_bin,
            use_node_oracle=has_node,
        )
        self.assertEqual(fuzz_rep.exit_code(), 0, f"fuzz non-match: {fuzz_rep.case_verdicts}")
        self.assertEqual(fuzz_rep.matched, 35)

    def test_pinned_tzif_v2_dst_gap_and_fold_across_python_zoneinfo_and_node(self) -> None:
        has_node = bool(shutil.which("node"))
        tz_rep = run_time_semver_suite(
            REPO_ROOT,
            mode="corpus",
            target="python-datetime-zoneinfo",
            use_node_oracle=has_node,
        )
        self.assertEqual(tz_rep.exit_code(), 0, f"tzdb non-match: {tz_rep.case_verdicts}")
        self.assertEqual(tz_rep.total_cases, 18)
        self.assertEqual(tz_rep.matched, 18)

    def test_upstream_finding_kov_1377_tzdb_compile_probe(self) -> None:
        kova_bin = _find_optional_kova_bin()
        if kova_bin is None:
            self.skipTest("Kova binary not installed")
        try:
            bin_p = build_cached_kova_mod_harness(
                kova_bin,
                REPO_ROOT / "vld" / "workers" / "kova_tzdb_harness.kova",
                mod_name="probe_kov_1377_tzdb",
            )
            self.assertTrue(bin_p.is_file())
        except RuntimeError as exc:
            self.assertIn("E0920", str(exc))

    def test_lexicographic_prerelease_fault_caught_and_replayed(self) -> None:
        fault_rep = run_time_semver_suite(
            REPO_ROOT,
            mode="corpus",
            target="python-datetime-zoneinfo",
            fault_mode="lexicographic_prerelease",
        )
        self.assertGreater(fault_rep.mismatched, 0)
        fb = fault_rep.failure_bundles[0]
        with tempfile.TemporaryDirectory() as td:
            p = write_failure_bundle(fb, Path(td) / "fb.json")
            loaded = load_failure_bundle(p)
            buggy = replay_time_semver_failure_bundle(REPO_ROOT, loaded, fault_mode="lexicographic_prerelease")
            sig = compute_failure_signature(
                "time_semver", buggy.verdict, buggy.outcome, buggy.reason or ""
            )
            self.assertEqual(sig, fb.signature)
            clean = replay_time_semver_failure_bundle(REPO_ROOT, loaded, fault_mode="none")
            self.assertEqual(clean.verdict, "match")


if __name__ == "__main__":
    unittest.main()
