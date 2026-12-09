"""Unit & integration tests for VLD-S05 (KOV-1091): Bytes, RFC 4648, LEB128 & CRC/XXH3 differential suite."""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path

from vld.oracle import resolve_kova_binary
from vld.replay import compute_failure_signature, load_failure_bundle, write_failure_bundle
from vld.suites.bytes_encoding_hash import (
    generate_bytes_case,
    ref_xxh3_128,
    ref_xxh3_64,
    replay_bytes_failure_bundle,
    run_bytes_suite,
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


class TestS05BytesEncodingHash(unittest.TestCase):
    def test_xxh3_cleanroom_matches_official_empty_kat(self) -> None:
        self.assertEqual(ref_xxh3_64(b"", 0), 0x2D06800538D394C2)
        lo, hi = ref_xxh3_128(b"")
        self.assertEqual(lo, 0x6001C324468D497F)
        self.assertEqual(hi, 0x99AA06D3014798D8)

    def test_generator_seed_and_decision_log_determinism(self) -> None:
        c1 = generate_bytes_case(42, 7)
        c2 = generate_bytes_case(42, 7)
        self.assertEqual(c1.raw_bytes, c2.raw_bytes)
        self.assertEqual(c1.decision_log, c2.decision_log)

    def test_corpus_and_fuzz_pass_across_all_available_oracles(self) -> None:
        kova_bin = _find_optional_kova_bin()
        has_node = bool(shutil.which("node"))
        corpus_rep = run_bytes_suite(
            REPO_ROOT, mode="corpus", kova_binary=kova_bin, use_node_oracle=has_node
        )
        self.assertEqual(corpus_rep.exit_code(), 0, f"mismatches: {corpus_rep.failure_bundles}")
        self.assertEqual(corpus_rep.matched, corpus_rep.total_cases)

        fuzz_rep = run_bytes_suite(
            REPO_ROOT,
            mode="fuzz",
            seed=42,
            budget=40,
            kova_binary=kova_bin,
            use_node_oracle=has_node,
        )
        self.assertEqual(fuzz_rep.exit_code(), 0, f"fuzz mismatches: {fuzz_rep.failure_bundles}")
        self.assertEqual(fuzz_rep.matched, 40)

    def test_fault_injection_caught_minimized_and_replayed(self) -> None:
        fault_rep = run_bytes_suite(
            REPO_ROOT,
            mode="corpus",
            target="python-codecs-binascii",
            fault_mode="accept_invalid_padding",
        )
        self.assertGreater(fault_rep.mismatched, 0)
        fb = fault_rep.failure_bundles[0]
        with tempfile.TemporaryDirectory() as td:
            p = write_failure_bundle(fb, Path(td) / "fb.json")
            loaded = load_failure_bundle(p)
            buggy = replay_bytes_failure_bundle(REPO_ROOT, loaded, fault_mode="accept_invalid_padding")
            sig = compute_failure_signature(
                "bytes_encoding_hash", buggy.verdict, buggy.outcome, buggy.reason or ""
            )
            self.assertEqual(sig, fb.signature)
            clean = replay_bytes_failure_bundle(REPO_ROOT, loaded, fault_mode="none")
            self.assertEqual(clean.verdict, "match")


if __name__ == "__main__":
    unittest.main()
