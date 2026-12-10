"""Unit & CLI integration tests for VLD-F10 (KOV-1081): OutcomeReceipt & Tamper-Evident ExecutionReceipt."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vld.cli import main as cli_main
from vld.receipt import (
    OutcomeReceipt,
    build_execution_receipt,
    compute_outcome_chain_sha256,
    verify_execution_receipt_dict,
    verify_execution_receipt_file,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestF10ExecutionReceipt(unittest.TestCase):
    def test_sdk_runtime_is_distinct_from_compiler_compiled_attestation(self) -> None:
        args = {
            "suite": "std_web", "mode": "corpus", "target_oracle": "sdk-std-web",
            "oracles_used": ("sdk-std-web", "python-web-portable-model"),
            "oracle_lock_manifest": {}, "toolchain_lock_sha256": "a" * 64,
            "toolchain_digest": None, "validation_sha": None,
            "cache_namespace": ".keel-cache/vld-web-test",
            "case_verdicts": [("web-case", "match", None, True)],
            "target_runtime": {
                "kind": "sdk_runtime", "node_version": "v24.22.1", "node_sha256": "b" * 64,
                "harness_sha256": "c" * 64,
                "module_sha256": {"esm_runtime.mjs": "d" * 64, "host_async_runtime.mjs": "e" * 64},
            },
        }
        sdk = build_execution_receipt(**args).to_dict()
        self.assertEqual(sdk["provenance_kind"], "sdk_runtime")
        self.assertNotIn("target_build", sdk)
        self.assertIsNone(sdk["toolchain_digest"])
        self.assertEqual(verify_execution_receipt_dict(sdk), (True, "ok"))

        build = {"compiler_sha256": "f" * 64, "artifact_sha256": "1" * 64}
        compiled = build_execution_receipt(**{
            **args, "suite": "std_sql", "target_oracle": "kova-std-sql",
            "oracles_used": ("kova-std-sql", "python-sqlite"),
            "target_runtime": None, "toolchain_digest": "f" * 64, "target_build": build,
        }).to_dict()
        self.assertEqual(compiled["provenance_kind"], "compiler_compiled")
        self.assertEqual(compiled["target_build"], build)
        self.assertNotIn("target_runtime", compiled)
        self.assertEqual(verify_execution_receipt_dict(compiled), (True, "ok"))

        with self.assertRaisesRegex(ValueError, "cannot include compiler attestation"):
            build_execution_receipt(**{**args, "target_build": build, "toolchain_digest": "f" * 64})

        # Even recomputing the receipt digest cannot legitimize a false compiler claim
        # or an SDK receipt missing its executable/module evidence.
        mutations = (
            {"provenance_kind": "compiler_compiled", "target_build": build, "toolchain_digest": "f" * 64},
            {"provenance_kind": None},
            {"target_oracle": "kova-std-web"},
            {"target_build": build},
            {"toolchain_digest": "f" * 64},
            {"target_runtime": {**sdk["target_runtime"], "module_sha256": {"esm_runtime.mjs": "d" * 64}}},
            {"target_runtime": {**sdk["target_runtime"], "node_sha256": "invalid"}},
            {"target_runtime": {**sdk["target_runtime"], "node_version": "v26.4.0"}},
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                body = {key: value for key, value in {**sdk, **mutation}.items() if key != "receipt_sha256"}
                digest = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"),
                                                  ensure_ascii=False).encode("utf-8")).hexdigest()
                ok, reason = verify_execution_receipt_dict({**body, "receipt_sha256": digest})
                self.assertFalse(ok)
                self.assertIn("invalid_provenance", reason)

    def test_outcome_receipt_enforces_schema_and_cache_isolation(self) -> None:
        r = OutcomeReceipt(
            case_id="c-001",
            observed_outcome="Pass",
            verdict_matched=True,
            executed_on_target=True,
            toolchain_lock_sha256="a" * 64,
            cache_namespace=".keel-cache/vld-json-pilot",
        )
        d = r.to_dict()
        self.assertEqual(d["schema_version"], "kova.vld.outcome.v1")
        roundtripped = OutcomeReceipt.from_dict(d)
        self.assertEqual(roundtripped, r)

        # Unisolated mainline cache namespace must fail closed
        with self.assertRaises(ValueError):
            OutcomeReceipt(
                case_id="c-001",
                observed_outcome="Pass",
                verdict_matched=True,
                executed_on_target=True,
                toolchain_lock_sha256="a" * 64,
                cache_namespace=".keel-cache/main",
            )

        # Extra properties forbidden per additionalProperties: false
        bad = dict(d)
        bad["injected"] = 123
        with self.assertRaises(ValueError):
            OutcomeReceipt.from_dict(bad)

    def test_execution_receipt_detects_any_tampering(self) -> None:
        rcpt = build_execution_receipt(
            suite="json_pilot",
            mode="corpus",
            target_oracle="python-stdlib-json",
            oracles_used=("python-stdlib-json", "pure-python-rfc8259"),
            oracle_lock_manifest={"oracles": {"python-stdlib-json": {"version": "3.11"}}},
            toolchain_lock_sha256="b" * 64,
            toolchain_digest="c" * 64,
            toolchain_version="kova 0.5.0-breaking",
            target_package="std.json",
            validation_sha="d" * 40,
            cache_namespace=".keel-cache/vld-test",
            case_verdicts=[
                ("case-1", "match", None, True),
                ("case-2", "mismatch", "typed_structural_mismatch", True),
                ("case-3", "unsupported", "platform_isolated", False),
                ("case-4", "infra_error", "worker_startup_failure", False),
            ],
            failure_signatures=("deadbeef12345678",),
        )
        raw = rcpt.to_dict()
        ok, status = verify_execution_receipt_dict(raw)
        self.assertTrue(ok)
        self.assertEqual(status, "ok")
        self.assertEqual(raw["total_cases"], 4)
        self.assertEqual(raw["executed_cases"], 2)
        self.assertEqual(raw["target_package"], "std.json")
        self.assertEqual(raw["toolchain_version"], "kova 0.5.0-breaking")
        self.assertFalse(verify_execution_receipt_dict({**raw, "executed_cases": 4})[0])

        # Tamper 1: flip a case verdict without updating chain/body hash
        tampered_case = json.loads(json.dumps(raw))
        tampered_case["outcome_receipts"][1]["verdict_matched"] = True
        tampered_case["matched"] = 2
        tampered_case["mismatched"] = 0
        ok2, reason2 = verify_execution_receipt_dict(tampered_case)
        self.assertFalse(ok2)
        self.assertIn("TamperDetected", reason2)

        # Tamper 2: mutate oracle_lock_sha256
        tampered_oracle = json.loads(json.dumps(raw))
        tampered_oracle["oracle_lock_sha256"] = "f" * 64
        ok3, reason3 = verify_execution_receipt_dict(tampered_oracle)
        self.assertFalse(ok3)
        self.assertIn("TamperDetected:receipt_sha256_mismatch", reason3)

    def test_cli_run_receipt_out_and_verify_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rcpt_path = Path(tmp) / "exec_receipt.json"
            record = Path(tmp) / "trusted.sha256"
            verify = ["verify-receipt", "--receipt", str(rcpt_path), "--trusted-run-record", str(record)]
            rc = cli_main(
                [
                    "run",
                    "--suite",
                    "json_pilot",
                    "--target",
                    "python-stdlib-json",
                    "--receipt-out",
                    str(rcpt_path),
                    "--receipt-record-out",
                    str(record),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(rcpt_path.is_file())
            self.assertEqual(cli_main(verify), 0)

            # Corrupt the file on disk and verify exit code 1
            doc = json.loads(rcpt_path.read_text(encoding="utf-8"))
            self.assertIsNone(doc["toolchain_digest"])
            self.assertIsNone(doc["toolchain_version"])
            self.assertEqual(doc["target_package"], "cpython-json-scanner")
            doc["toolchain_digest"] = "0" * 64
            rcpt_path.write_text(json.dumps(doc), encoding="utf-8")
            ok, reason = verify_execution_receipt_file(rcpt_path)
            self.assertFalse(ok)
            self.assertIn("TamperDetected", reason)
            self.assertEqual(cli_main(verify), 1)

            def reseal(claims: dict) -> None:
                claims.pop("receipt_sha256", None)
                body = json.dumps(claims, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                claims["receipt_sha256"] = hashlib.sha256(body.encode()).hexdigest()
                rcpt_path.write_text(json.dumps(claims), encoding="utf-8")

            claims = {**doc, "suite": "edited_suite", "target_package": "edited_package",
                      "oracle_lock_sha256": "f" * 64}
            reseal(claims)
            self.assertEqual(verify_execution_receipt_file(rcpt_path), (True, "ok"))
            self.assertEqual(cli_main(verify), 1)

            for retained in (1, 0):
                outcomes = doc["outcome_receipts"][:retained]
                shortened = {
                    **doc, "total_cases": retained, "executed_cases": retained, "matched": retained,
                    "outcome_receipts": outcomes,
                    "outcome_chain_sha256": compute_outcome_chain_sha256(
                        [OutcomeReceipt.from_dict(item) for item in outcomes]
                    ),
                }
                reseal(shortened)
                self.assertEqual(cli_main(verify), 1)
                if not retained:
                    self.assertIn("no_executed_cases", verify_execution_receipt_file(rcpt_path)[1])

    def test_empty_execution_does_not_publish_a_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "empty.json"
            record = Path(tmp) / "empty.sha256"
            paths = ["--receipt-out", str(receipt), "--receipt-record-out", str(record)]
            self.assertEqual(cli_main(["fuzz", "--require-kova", "--budget", "0", *paths]), 1)

            with patch("vld.cli.run_json_pilot") as runner:
                runner.return_value.target_oracle = "python-stdlib-json"
                runner.return_value.oracle_lock_manifest = {}
                runner.return_value.failure_bundles = ()
                runner.return_value.executed_cases = 0
                runner.return_value.to_dict.return_value = {"exit_code": 0}
                self.assertEqual(cli_main(["run", *paths]), 1)

            self.assertFalse(receipt.exists())
            self.assertFalse(record.exists())

    def test_missing_kova_fails_before_suite_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"PATH": tmp}):
            receipt = Path(tmp) / "unexecuted.json"
            for command in ("run", "fuzz"):
                for args in (
                    ["--require-kova"],
                    ["--target", "kova-std-json"],
                    ["--require-kova", "--toolchain", str(Path(tmp) / "missing-kova")],
                ):
                    with self.subTest(command=command, args=args):
                        with patch("vld.cli.run_json_pilot") as runner:
                            self.assertEqual(cli_main([command, "--receipt-out", str(receipt), *args]), 1)
                            runner.assert_not_called()
                        self.assertFalse(receipt.exists())


if __name__ == "__main__":
    unittest.main()
