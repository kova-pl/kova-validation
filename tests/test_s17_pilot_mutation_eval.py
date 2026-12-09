"""Integration tests for VLD-S17 (KOV-1109): Three-Pilot Acceptance, Mutation Score & Frozen Regressions."""

from __future__ import annotations

import os
import shutil
import unittest
from pathlib import Path

from vld.cli import main as vld_main
from vld.oracle import resolve_kova_binary
from vld.pilot_eval import evaluate_three_pilots, load_frozen_regressions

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


class TestS17PilotMutationEval(unittest.TestCase):
    def test_frozen_pilot_regressions_manifest_is_complete(self) -> None:
        regs = load_frozen_regressions(
            REPO_ROOT / "suites" / "regressions" / "v1_frozen_pilot_regressions.json"
        )
        suites = {r["suite"] for r in regs}
        self.assertEqual(suites, {"json_pilot", "collections_pilot", "compress_pilot"})
        self.assertGreaterEqual(len(regs), 6)

    def test_cli_compare_supports_all_three_pilot_suites(self) -> None:
        regs = load_frozen_regressions(
            REPO_ROOT / "suites" / "regressions" / "v1_frozen_pilot_regressions.json"
        )
        for reg in regs:
            rc = vld_main(["compare", "--suite", reg["suite"], "--input-hex", reg["input_hex"]])
            self.assertEqual(rc, 0, f"vld compare failed on {reg['regression_id']}")
        rc_conflict = vld_main(
            [
                "compare",
                "--suite",
                "collections_pilot",
                "--input-hex",
                regs[2]["input_hex"],
                "--inject-oracle-conflict",
            ]
        )
        self.assertEqual(rc_conflict, 2)

    def test_three_pilots_achieve_zero_false_positives_and_100pct_mutation_kill_and_replay(self) -> None:
        kova_bin = _find_optional_kova_bin()
        report = evaluate_three_pilots(
            REPO_ROOT,
            seed=42,
            budget=15,
            kova_binary=kova_bin,
            use_node_oracle=bool(shutil.which("node")),
        )
        self.assertEqual(report["status"], "ok")
        metrics = report["metrics"]
        self.assertEqual(metrics["false_positives"], 0)
        self.assertEqual(metrics["false_positive_rate"], 0.0)
        self.assertEqual(metrics["mutants_total"], 6)
        self.assertEqual(metrics["mutants_killed"], 6)
        self.assertEqual(metrics["mutation_score"], 1.0)
        self.assertEqual(metrics["minimized_reproduction_rate"], 1.0)
        self.assertEqual(metrics["frozen_regressions_passed"], metrics["frozen_regressions_total"])
        self.assertGreaterEqual(metrics["unique_failure_signatures"], 3)


if __name__ == "__main__":
    unittest.main()
