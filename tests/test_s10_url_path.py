"""Unit & integration tests for VLD-S10 (KOV-1102): URL RFC 3986 profile & OS Path differential suite."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from vld.oracle import resolve_kova_binary
from vld.replay import compute_failure_signature, load_failure_bundle, write_failure_bundle
from vld.suites.url_path import (
    generate_url_path_case,
    replay_url_path_failure_bundle,
    run_url_path_suite,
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


class TestS10UrlPath(unittest.TestCase):
    def test_profile_manifest_exists_and_declares_anti_over_normalization(self) -> None:
        manifest = json.loads(
            (REPO_ROOT / "suites" / "url_path" / "profile_manifest.v1.json").read_text(encoding="utf-8")
        )
        self.assertEqual(manifest["ticket"], "KOV-1102")
        self.assertGreaterEqual(len(manifest["url_profile"]["anti_over_normalization_rules"]), 3)
        self.assertGreaterEqual(len(manifest["path_profile"]["platform_isolation_rules"]), 2)

    def test_generator_determinism(self) -> None:
        c1 = generate_url_path_case(42, 7)
        c2 = generate_url_path_case(42, 7)
        self.assertEqual(c1.raw_bytes, c2.raw_bytes)
        self.assertEqual(c1.decision_log, c2.decision_log)

    def test_corpus_and_fuzz_pass_across_rfc3986_and_posix_windows_paths(self) -> None:
        kova_bin = _find_optional_kova_bin()
        has_node = bool(shutil.which("node"))
        corpus_rep = run_url_path_suite(
            REPO_ROOT, mode="corpus", kova_binary=kova_bin, use_node_oracle=has_node
        )
        self.assertEqual(corpus_rep.exit_code(), 0, f"non-match: {corpus_rep.case_verdicts}")
        self.assertEqual(corpus_rep.matched, corpus_rep.total_cases)

        fuzz_rep = run_url_path_suite(
            REPO_ROOT,
            mode="fuzz",
            seed=42,
            budget=35,
            kova_binary=kova_bin,
            use_node_oracle=has_node,
        )
        self.assertEqual(fuzz_rep.exit_code(), 0, f"fuzz non-match: {fuzz_rep.case_verdicts}")
        self.assertEqual(fuzz_rep.matched, 35)

    def test_over_normalization_fault_caught_and_replayed(self) -> None:
        fault_rep = run_url_path_suite(
            REPO_ROOT,
            mode="corpus",
            target="python-urllib-pathlib",
            fault_mode="over_normalize_parse_path",
        )
        self.assertGreater(fault_rep.mismatched, 0)
        fb = fault_rep.failure_bundles[0]
        with tempfile.TemporaryDirectory() as td:
            p = write_failure_bundle(fb, Path(td) / "fb.json")
            loaded = load_failure_bundle(p)
            buggy = replay_url_path_failure_bundle(REPO_ROOT, loaded, fault_mode="over_normalize_parse_path")
            sig = compute_failure_signature(
                "url_path", buggy.verdict, buggy.outcome, buggy.reason or ""
            )
            self.assertEqual(sig, fb.signature)
            clean = replay_url_path_failure_bundle(REPO_ROOT, loaded, fault_mode="none")
            self.assertEqual(clean.verdict, "match")


if __name__ == "__main__":
    unittest.main()
