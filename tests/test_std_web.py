"""Checks for the std.web corpus and its independent reference model."""

import json
import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vld.cli import main
from vld.receipt import verify_execution_receipt_dict
from vld.suites.std_web import WEB_SUITE, _generate, _reference
from vld.toolchain_probe import compute_sha256_file

REPO_ROOT = Path(__file__).resolve().parents[1]


def _has_node_24():
    if not shutil.which("node"):
        return False
    result = subprocess.run(["node", "--version"], capture_output=True, text=True, timeout=5)
    return result.returncode == 0 and result.stdout.startswith("v24.")


HAS_NODE_24 = _has_node_24()


class TestStdWeb(unittest.TestCase):
    def test_ci_commands_pass_cli_target_validation(self):
        workflow = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        commands = [
            shlex.split(line)[3:]
            for line in map(str.strip, workflow.splitlines())
            if line.startswith("python3 -m vld ") and "--suite std_web" in line
        ]
        self.assertCountEqual([args[0] for args in commands], ["run", "fuzz"])
        for args in commands:
            # SDK discovery is reached only after CLI target validation.
            with self.subTest(args=args), patch(
                "vld.cli.resolve_web_sdk", side_effect=FileNotFoundError("SDK unavailable")
            ) as resolve_sdk:
                main(args)
                resolve_sdk.assert_called_once()

    def _sdk(self, root):
        compiler = root / "kova"
        # Discovery may use the compiler location; runtime execution must never invoke it.
        compiler.write_text('#!/bin/sh\ntouch "$(dirname "$0")/compiler-invoked"\nexit 1\n')
        compiler.chmod(0o755)
        modules = root / "std" / "web"
        modules.mkdir(parents=True)
        (modules / "esm_runtime.mjs").write_text("export const i64Div = (a, b) => BigInt(a) / BigInt(b);\n")
        (modules / "host_async_runtime.mjs").write_text("export {};\n")
        return compiler, modules

    def test_scalar_boundaries_and_cancelled_write(self):
        self.assertEqual(_reference({"op": "slice", "text": "é", "start": 1, "end": 1}).error_category,
                         "invalid_utf8_char_boundary")
        self.assertEqual(_reference({"op": "scope", "value": 4, "exit": "cancel"}).value, {
            "exit": "CancelledAbort", "cleanups": ["last", "error", "first"], "value": 4, "suppressed": 1,
        })
        self.assertEqual(_generate(42, 0), _generate(42, 0))

    @unittest.skipUnless(HAS_NODE_24, "needs Node 24")
    def test_strict_and_explicit_sdk_runs_have_only_runtime_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdk = Path(tmp)
            compiler, modules = self._sdk(sdk)
            receipt = sdk / "receipt.json"
            record = sdk / "receipt.sha256"
            args = ["fuzz", "--suite", "std_web", "--budget", "1", "--receipt-out", str(receipt),
                    "--receipt-record-out", str(record)]
            node = Path(subprocess.check_output(["node", "-p", "process.execPath"], text=True).strip())
            for options in (
                ["--require-kova", "--toolchain", str(compiler)],
                ["--require-kova", "--target", "sdk-std-web", "--sdk-root", str(sdk)],
                ["--target", "sdk-std-web", "--sdk-root", str(sdk)],
            ):
                with self.subTest(options=options):
                    self.assertEqual(main([*args, *options]), 0)
                    data = json.loads(receipt.read_bytes())
                    self.assertEqual(data["target_oracle"], "sdk-std-web")
                    self.assertEqual(data["provenance_kind"], "sdk_runtime")
                    self.assertEqual(data["executed_cases"], 1)
                    self.assertEqual(data["target_package"], "std.web")
                    self.assertIsNone(data["toolchain_digest"])
                    self.assertIsNone(data["toolchain_version"])
                    self.assertNotIn("target_build", data)
                    runtime = data["target_runtime"]
                    self.assertEqual(runtime["kind"], "sdk_runtime")
                    self.assertTrue(runtime["node_version"].startswith("v24."))
                    self.assertEqual(runtime["node_sha256"], compute_sha256_file(node))
                    self.assertEqual(runtime["module_sha256"], {
                        name: compute_sha256_file(modules / name)
                        for name in ("esm_runtime.mjs", "host_async_runtime.mjs")
                    })
                    self.assertEqual(verify_execution_receipt_dict(data, expected_sha256=record.read_text().strip()),
                                     (True, "ok"))
                    self.assertFalse((sdk / "compiler-invoked").exists())

    def test_required_runtime_fails_closed_before_writing_receipts(self):
        for command in ("run", "fuzz"):
            for missing in ("esm_runtime.mjs", "host_async_runtime.mjs", "node", "wrong-node"):
                with self.subTest(command=command, missing=missing), tempfile.TemporaryDirectory() as tmp:
                    sdk = Path(tmp)
                    compiler, modules = self._sdk(sdk)
                    receipt, record = sdk / "receipt.json", sdk / "receipt.sha256"
                    if missing.endswith(".mjs"):
                        (modules / missing).unlink()
                    node = sdk / "node"
                    node.write_text('#!/bin/sh\necho \'{"version":"v26.4.0","executable":"/unused"}\'\n')
                    node.chmod(0o755)
                    with patch("vld.suites.std_web.shutil.which", return_value=None if missing == "node" else str(node)):
                        self.assertEqual(main([
                            command, "--suite", "std_web", "--require-kova", "--toolchain", str(compiler),
                            "--receipt-out", str(receipt), "--receipt-record-out", str(record),
                        ]), 1)
                    self.assertFalse(receipt.exists())
                    self.assertFalse(record.exists())
                    self.assertFalse((sdk / "compiler-invoked").exists())

    def test_required_runtime_cannot_fall_back_when_sdk_is_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "receipt.json"
            with patch("vld.suites.std_web.resolve_kova_binary", return_value=None):
                self.assertEqual(main(["run", "--suite", "std_web", "--require-kova",
                                       "--receipt-out", str(receipt)]), 1)
            self.assertFalse(receipt.exists())

    @unittest.skipUnless(HAS_NODE_24, "needs Node 24")
    def test_sdk_module_change_during_execution_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdk = Path(tmp)
            _, modules = self._sdk(sdk)
            receipt, record = sdk / "receipt.json", sdk / "receipt.sha256"
            run = subprocess.run

            def mutate_module(command, **kwargs):
                result = run(command, **kwargs)
                if "kova_std_web_harness.mjs" in str(command):
                    (modules / "host_async_runtime.mjs").write_text("// changed\nexport {};\n")
                return result

            with patch("vld.suites.std_web.subprocess.run", side_effect=mutate_module):
                self.assertEqual(main([
                    "fuzz", "--suite", "std_web", "--require-kova", "--sdk-root", str(sdk), "--budget", "1",
                    "--receipt-out", str(receipt), "--receipt-record-out", str(record),
                ]), 1)
            self.assertFalse(receipt.exists())
            self.assertFalse(record.exists())

    @unittest.skipUnless(os.environ.get("KOVA_BIN") and HAS_NODE_24, "needs KOVA_BIN and Node 24")
    def test_sdk_web_runtime(self):
        report = WEB_SUITE.run(REPO_ROOT, kova_binary=Path(os.environ["KOVA_BIN"]))
        self.assertEqual(report.exit_code(), 0, report.case_verdicts)
        self.assertEqual(report.executed_cases, len(WEB_SUITE.corpus))
        lock = report.oracle_lock_manifest["oracles"][WEB_SUITE.target_id]
        self.assertNotIn("build", lock)
        self.assertEqual(lock["provenance_kind"], "sdk_runtime")
        self.assertEqual(lock["runtime"]["kind"], "sdk_runtime")
        self.assertEqual(set(lock["runtime"]["module_sha256"]), {"esm_runtime.mjs", "host_async_runtime.mjs"})
