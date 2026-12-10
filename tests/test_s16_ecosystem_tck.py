"""Unit & integration tests for VLD-S16 (KOV-1108): Ecosystem Suite Registration, Public-SDK Boundary & Driver-TCK Interop."""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from vld.suites.ecosystem_tck import (
    attribute_regression_owner,
    audit_ecosystem_registry,
    audit_public_sdk_boundary,
    ingest_driver_tck_report,
    load_ecosystem_registry,
    normalize_kova_sdk_version,
    register_ecosystem_suite,
    revoke_ecosystem_suite,
    semver_satisfies_range,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestS16EcosystemTck(unittest.TestCase):
    def test_ecosystem_registry_audit_and_public_sdk_only_enforcement(self) -> None:
        summary = audit_ecosystem_registry(REPO_ROOT, sdk_version="v0.4.5-nightly.202612090418")
        self.assertEqual(summary["status"], "ok")
        self.assertEqual(summary["sdk_version_checked"], "0.4.5")
        self.assertTrue(summary["public_sdk_only"])
        self.assertTrue(summary["no_tck_migration_duplication"])
        self.assertEqual(summary["public_sdk_boundary_violations"], 0)
        self.assertGreater(summary["public_sdk_harnesses_checked"], 0)
        self.assertEqual(summary["driver_tck_interop"], {"status": "not_requested"})
        self.assertIn("eco.kova_data.driver_conformance", summary["active_suites"])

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

    def test_register_and_revoke_lifecycle(self) -> None:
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

        # Revoke an active registration and retain the reason.
        revoked_reg = revoke_ecosystem_suite(
            REPO_ROOT,
            with_new,
            "eco.kova_data.driver_conformance",
            reason="Contract frozen during breaking driver wire upgrade",
        )
        self.assertEqual(revoked_reg["suites"][0]["status"], "revoked")
        self.assertEqual(with_new["suites"][0]["status"], "active")

    def test_driver_tck_report_ingestion_and_multi_layer_owner_attribution(self) -> None:
        reg = load_ecosystem_registry(REPO_ROOT)
        samples = json.loads(
            (REPO_ROOT / "tests" / "fixtures" / "sample_driver_tck_reports.json").read_text(encoding="utf-8")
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

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "driver-tck-run.json"
            path.write_text(json.dumps(samples["failing_multi_layer_report"]), encoding="utf-8")
            audit = audit_ecosystem_registry(REPO_ROOT, driver_tck_report_path=path)
            self.assertEqual(audit["status"], "driver_tck_failed")
            self.assertEqual(audit["driver_tck_interop"]["run_id"], fail_res["run_id"])

        # Tampered summary count or missing required failure fields must fail closed
        tampered = copy.deepcopy(samples["passing_report"])
        tampered["summary"]["passed"] = 99
        with self.assertRaises(ValueError):
            ingest_driver_tck_report(REPO_ROOT, tampered, registry_dict=reg)

if __name__ == "__main__":
    unittest.main()
