"""Unit & integration tests for VLD-S16 (KOV-1108): Ecosystem Suite Registration, Public-SDK Boundary & Driver-TCK Interop."""

from __future__ import annotations

import copy
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from vld.oracle import resolve_kova_binary
from vld.replay import compute_failure_signature, load_failure_bundle, write_failure_bundle
from vld.suites.ecosystem_tck import (
    ECOSYSTEM_SQL_PILOT_SUITE_ID,
    attribute_regression_owner,
    audit_ecosystem_registry,
    audit_public_sdk_boundary,
    generate_eco_sql_case,
    ingest_driver_tck_report,
    load_ecosystem_registry,
    normalize_kova_sdk_version,
    register_ecosystem_suite,
    replay_ecosystem_tck_failure_bundle,
    revoke_ecosystem_suite,
    run_ecosystem_tck_suite,
    semver_satisfies_range,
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


class TestS16EcosystemTck(unittest.TestCase):
    def test_generator_determinism(self) -> None:
        c1 = generate_eco_sql_case(42, 7)
        c2 = generate_eco_sql_case(42, 7)
        self.assertEqual(c1.raw_bytes, c2.raw_bytes)
        self.assertEqual(c1.decision_log, c2.decision_log)

    def test_ecosystem_registry_audit_and_public_sdk_only_enforcement(self) -> None:
        summary = audit_ecosystem_registry(REPO_ROOT, sdk_version="v0.4.5-nightly.202612090418")
        self.assertEqual(summary["status"], "ok")
        self.assertEqual(summary["sdk_version_checked"], "0.4.5")
        self.assertTrue(summary["public_sdk_only"])
        self.assertTrue(summary["no_tck_migration_duplication"])
        self.assertEqual(summary["public_sdk_boundary_violations"], 0)
        self.assertIn(ECOSYSTEM_SQL_PILOT_SUITE_ID, summary["active_suites"])

        # Strict SemVer 2.0.0: 0.4.5-nightly < 0.4.5 unless normalized or matched against ^0.4.5-0
        self.assertEqual(normalize_kova_sdk_version("v0.4.5-nightly.202612090418"), "0.4.5")
        self.assertTrue(semver_satisfies_range("0.4.5", "^0.4.5"))
        self.assertTrue(semver_satisfies_range("0.4.5-nightly.202612090418", "^0.4.5-0"))
        self.assertFalse(semver_satisfies_range("0.3.9", "^0.4.5"))
        self.assertFalse(semver_satisfies_range("0.5.0", "^0.4.5"))
        with self.assertRaises(ValueError):
            audit_ecosystem_registry(REPO_ROOT, sdk_version="0.3.9")

        # Reject private compiler/runtime imports fail-closed
        bad_kova_src = (
            "package main\n"
            "import std.collections.{Vec}\n"
            "import std.internal.rt.{raw_alloc}\n"
            "import compiler.hir.{Node}\n"
        )
        violations = audit_public_sdk_boundary(bad_kova_src)
        self.assertGreaterEqual(len(violations), 2)

    def test_register_and_revoke_lifecycle_blocks_revoked_suite_execution(self) -> None:
        base_reg = load_ecosystem_registry(REPO_ROOT)
        new_entry = {
            "suite_id": "eco.kova_benchmarks.micro_smoke",
            "repository": "kova-pl/benchmarks",
            "pinned_commit_sha": "1111111111111111111111111111111111111111",
            "artifact_version": "0.1.0",
            "adapter_version": "1.0.0",
            "contract_version": "contract.eco.kova_benchmarks.smoke.v1",
            "kova_sdk_range": "^0.4.5",
            "execution_mode": "delegated_owner_repo",
            "status": "active",
            "owned_packages": ["x.bench"],
            "regression_owner_repo": "kova-pl/benchmarks",
        }
        with_new = register_ecosystem_suite(REPO_ROOT, base_reg, new_entry)
        self.assertEqual(len(with_new["suites"]), len(base_reg["suites"]) + 1)

        # Duplicate registration rejected
        with self.assertRaises(ValueError):
            register_ecosystem_suite(REPO_ROOT, with_new, new_entry)

        # Revoke active pilot suite -> execution must be blocked fail-closed
        revoked_reg = revoke_ecosystem_suite(
            REPO_ROOT,
            with_new,
            ECOSYSTEM_SQL_PILOT_SUITE_ID,
            reason="Contract frozen during breaking driver wire upgrade",
        )
        with self.assertRaises(PermissionError):
            run_ecosystem_tck_suite(REPO_ROOT, mode="corpus", registry_override=revoked_reg)

    def test_driver_tck_report_ingestion_and_multi_layer_owner_attribution(self) -> None:
        reg = load_ecosystem_registry(REPO_ROOT)
        samples = json.loads(
            (REPO_ROOT / "suites" / "ecosystem_tck" / "sample_driver_tck_reports.json").read_text(encoding="utf-8")
        )
        pass_res = ingest_driver_tck_report(REPO_ROOT, samples["passing_report"], registry_dict=reg)
        self.assertTrue(pass_res["schema_valid"])
        self.assertEqual(pass_res["attributed_failures"], [])

        fail_res = ingest_driver_tck_report(REPO_ROOT, samples["failing_multi_layer_report"], registry_dict=reg)
        self.assertTrue(fail_res["schema_valid"])
        self.assertEqual(
            fail_res["failures_by_owner"],
            {
                "kova-pl/data": 1,
                "kova-pl/kova": 1,
                "kova-pl/driver-tck": 1,
            },
        )
        self.assertEqual(attribute_regression_owner("x.ui.vdom_patch", reg), "kova-pl/ui")
        self.assertEqual(attribute_regression_owner("x.text.prose_wrap", reg), "kova-pl/text")

        # Tampered summary count or missing required failure fields must fail closed
        tampered = copy.deepcopy(samples["passing_report"])
        tampered["summary"]["passed"] = 99
        with self.assertRaises(ValueError):
            ingest_driver_tck_report(REPO_ROOT, tampered, registry_dict=reg)

    def test_four_oracle_sql_pilot_corpus_fuzz_and_fault_replay(self) -> None:
        kova_bin = _find_optional_kova_bin()
        has_node = bool(shutil.which("node"))

        corpus_rep = run_ecosystem_tck_suite(
            REPO_ROOT,
            mode="corpus",
            kova_binary=kova_bin,
            use_node_oracle=has_node,
        )
        self.assertEqual(corpus_rep.exit_code(), 0, f"corpus verdicts: {corpus_rep.case_verdicts}")
        self.assertEqual(corpus_rep.matched, 6)

        fuzz_rep = run_ecosystem_tck_suite(
            REPO_ROOT,
            mode="fuzz",
            seed=42,
            budget=30,
            kova_binary=kova_bin,
            use_node_oracle=has_node,
        )
        self.assertEqual(fuzz_rep.exit_code(), 0, f"fuzz verdicts: {fuzz_rep.case_verdicts}")
        self.assertEqual(fuzz_rep.matched, 30)

        # Inject SQL single-quote escaping regression and verify deterministic FailureBundle replay
        fault_rep = run_ecosystem_tck_suite(
            REPO_ROOT,
            mode="corpus",
            kova_binary=kova_bin,
            fault_mode="unescaped_single_quote",
        )
        self.assertGreater(fault_rep.mismatched, 0)
        fb = fault_rep.failure_bundles[0]
        with tempfile.TemporaryDirectory() as td:
            p = write_failure_bundle(fb, Path(td) / "fb-eco.json")
            loaded = load_failure_bundle(p)
            buggy = replay_ecosystem_tck_failure_bundle(
                REPO_ROOT, loaded, fault_mode="unescaped_single_quote", kova_binary=kova_bin
            )
            sig = compute_failure_signature(
                "ecosystem_tck", buggy.verdict, buggy.outcome, buggy.reason or ""
            )
            self.assertEqual(sig, fb.signature)
            clean = replay_ecosystem_tck_failure_bundle(
                REPO_ROOT, loaded, fault_mode="none", kova_binary=kova_bin
            )
            self.assertEqual(clean.verdict, "match")


if __name__ == "__main__":
    unittest.main()
