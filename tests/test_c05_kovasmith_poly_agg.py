"""Unit & real-compiler differential tests for VLD-C05 (KOV-1110): Generics, Trait, Pattern Matching & Aggregate Layout."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from vld.kovasmith.poly_agg import (
    KSPolyAggProgram,
    compute_c_abi_layout,
    emit_poly_agg_kova,
    generate_poly_agg_program,
)
from vld.oracle import resolve_kova_binary
from vld.replay import compute_failure_signature, load_failure_bundle, write_failure_bundle
from vld.suites.kovasmith_poly_agg import (
    replay_kovasmith_poly_agg_failure_bundle,
    run_kovasmith_poly_agg_suite,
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


class TestC05KovaSmithPolyAgg(unittest.TestCase):
    def test_independent_c_abi_nested_struct_layout_calculation(self) -> None:
        golden = json.loads(
            (REPO_ROOT / "suites" / "kovasmith" / "poly_agg_golden.v1.json").read_text(encoding="utf-8")
        )
        prog = KSPolyAggProgram.from_dict(golden["cases"][0]["program"])
        by_name = {s["name"]: s for s in prog.c_structs}
        # CInnerAlign8: u8 (0..1) + 7 pad + i64 (8..16) + u8 (16..17) + 7 tail pad -> sizeof=24, align=8
        sz_in, al_in, off_in = compute_c_abi_layout("CInnerAlign8", by_name)
        self.assertEqual((sz_in, al_in), (24, 8))
        self.assertEqual(off_in, {"tag": 0, "wide": 8, "tail_b": 16})
        # COuterComposite: bool (0..1) + 7 pad + CInnerAlign8 (8..32) + u16 (32..34) + 6 tail pad -> sizeof=40, align=8
        sz_out, al_out, off_out = compute_c_abi_layout("COuterComposite", by_name)
        self.assertEqual((sz_out, al_out), (40, 8))
        self.assertEqual(off_out, {"flag": 0, "inner": 8, "mid": 32})

    def test_golden_and_generated_fuzz_match_real_kova_compiler(self) -> None:
        kova_bin = _find_optional_kova_bin()
        corpus_rep = run_kovasmith_poly_agg_suite(REPO_ROOT, mode="corpus", kova_binary=kova_bin)
        self.assertEqual(corpus_rep.exit_code(), 0, f"golden verdicts: {corpus_rep.case_verdicts}")
        self.assertEqual(corpus_rep.matched, 1)

        fuzz_rep = run_kovasmith_poly_agg_suite(
            REPO_ROOT, mode="fuzz", seed=42, budget=6, kova_binary=kova_bin
        )
        self.assertEqual(fuzz_rep.exit_code(), 0, f"fuzz verdicts: {fuzz_rep.case_verdicts}")
        self.assertEqual(fuzz_rep.matched, 6)

    def test_trait_dispatch_mismatch_shrunk_to_minimal_readable_source_and_replayed(self) -> None:
        kova_bin = _find_optional_kova_bin()
        orig_prog, _ = generate_poly_agg_program(42, 0)
        fault_rep = run_kovasmith_poly_agg_suite(
            REPO_ROOT,
            mode="corpus",
            kova_binary=kova_bin,
            fault_mode="wrong_trait_dispatch_zero",
        )
        self.assertEqual(fault_rep.mismatched, 1)
        fb = fault_rep.failure_bundles[0]
        shrunk = KSPolyAggProgram.from_dict(json.loads(bytes.fromhex(fb.input_hex).decode("utf-8")))
        # Unrelated monomorph_pairs, enum_invocations, and layout_checks are pruned to 0!
        self.assertEqual(len(shrunk.monomorph_pairs), 0)
        self.assertEqual(len(shrunk.enum_invocations), 0)
        self.assertEqual(len(shrunk.layout_checks), 0)
        self.assertGreaterEqual(len(shrunk.trait_invocations), 1)
        self.assertLess(len(emit_poly_agg_kova(shrunk)), len(emit_poly_agg_kova(orig_prog)))

        with tempfile.TemporaryDirectory() as td:
            p = write_failure_bundle(fb, Path(td) / "fb-poly.json")
            loaded = load_failure_bundle(p)
            buggy = replay_kovasmith_poly_agg_failure_bundle(
                REPO_ROOT, loaded, fault_mode="wrong_trait_dispatch_zero", kova_binary=kova_bin
            )
            sig = compute_failure_signature(
                "kovasmith_poly_agg", buggy.verdict, buggy.outcome, buggy.reason or ""
            )
            self.assertEqual(sig, fb.signature)
            clean = replay_kovasmith_poly_agg_failure_bundle(
                REPO_ROOT, loaded, fault_mode="none", kova_binary=kova_bin
            )
            self.assertEqual(clean.verdict, "match")


if __name__ == "__main__":
    unittest.main()
