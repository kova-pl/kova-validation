"""Unit & integration tests for VLD-S08 (KOV-1094): Cryptographic Primitives & Project Wycheproof differential suite."""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path

from vld.oracle import resolve_kova_binary
from vld.replay import compute_failure_signature, load_failure_bundle, write_failure_bundle
from vld.suites.crypto_wycheproof import (
    cleanroom_blake3_hex,
    generate_crypto_case,
    replay_crypto_failure_bundle,
    run_crypto_suite,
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


class TestS08CryptoWycheproof(unittest.TestCase):
    def test_cleanroom_blake3_matches_official_empty_and_multichunk_vectors(self) -> None:
        self.assertEqual(
            cleanroom_blake3_hex(b""),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        )
        # Official BLAKE3 test input: bytes([i % 251 for i in range(1025)]) (> 1 chunk tree merge)
        sample_1025 = bytes(i % 251 for i in range(1025))
        self.assertEqual(
            cleanroom_blake3_hex(sample_1025),
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
        )

    def test_generator_determinism(self) -> None:
        c1 = generate_crypto_case(42, 4)
        c2 = generate_crypto_case(42, 4)
        self.assertEqual(c1.raw_bytes, c2.raw_bytes)
        self.assertEqual(c1.decision_log, c2.decision_log)

    def test_corpus_and_fuzz_pass_across_kova_cleanroom_and_openssl(self) -> None:
        kova_bin = _find_optional_kova_bin()
        has_node = bool(shutil.which("node"))
        corpus_rep = run_crypto_suite(
            REPO_ROOT, mode="corpus", kova_binary=kova_bin, use_node_oracle=has_node
        )
        self.assertEqual(corpus_rep.exit_code(), 0, f"non-match: {corpus_rep.case_verdicts}")
        self.assertEqual(corpus_rep.matched, corpus_rep.total_cases)

        fuzz_rep = run_crypto_suite(
            REPO_ROOT,
            mode="fuzz",
            seed=42,
            budget=35,
            kova_binary=kova_bin,
            use_node_oracle=has_node,
        )
        self.assertEqual(fuzz_rep.exit_code(), 0, f"fuzz non-match: {fuzz_rep.case_verdicts}")
        self.assertEqual(fuzz_rep.matched, 35)

    def test_wycheproof_aead_tag_bypass_and_ed25519_malleability_faults_caught(self) -> None:
        for fault in ("bypass_aead_tag", "accept_malleable_ed25519_s"):
            fault_rep = run_crypto_suite(
                REPO_ROOT,
                mode="corpus",
                target="cleanroom-crypto-worker",
                fault_mode=fault,
            )
            self.assertGreater(fault_rep.mismatched, 0, f"fault {fault} was not caught")
            fb = fault_rep.failure_bundles[0]
            with tempfile.TemporaryDirectory() as td:
                p = write_failure_bundle(fb, Path(td) / "fb.json")
                loaded = load_failure_bundle(p)
                buggy = replay_crypto_failure_bundle(REPO_ROOT, loaded, fault_mode=fault)
                sig = compute_failure_signature(
                    "crypto_wycheproof", buggy.verdict, buggy.outcome, buggy.reason or ""
                )
                self.assertEqual(sig, fb.signature)
                clean = replay_crypto_failure_bundle(REPO_ROOT, loaded, fault_mode="none")
                self.assertEqual(clean.verdict, "match")


if __name__ == "__main__":
    unittest.main()
