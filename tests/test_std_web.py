"""Checks for the std.web corpus and its independent reference model."""

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from vld.cli import main
from vld.suites.std_web import WEB_SUITE, _generate, _reference

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestStdWeb(unittest.TestCase):
    def test_scalar_boundaries_and_cancelled_write(self):
        self.assertEqual(_reference({"op": "slice", "text": "é", "start": 1, "end": 1}).error_category,
                         "invalid_utf8_char_boundary")
        self.assertEqual(_reference({"op": "scope", "value": 4, "exit": "cancel"}).value, {
            "exit": "CancelledAbort", "cleanups": ["last", "error", "first"], "value": 4, "suppressed": 1,
        })
        self.assertEqual(_generate(42, 0), _generate(42, 0))

    @unittest.skipUnless(shutil.which("node"), "needs Node")
    def test_version_only_compiler_cannot_attest_an_sdk_runtime(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdk = Path(tmp)
            compiler = sdk / "kova"
            compiler.write_text('#!/bin/sh\n[ "$1" = --version ] && { echo "kova test"; exit 0; }\nexit 1\n')
            compiler.chmod(0o755)
            modules = sdk / "std" / "web"
            modules.mkdir(parents=True)
            (modules / "esm_runtime.mjs").write_text("export const i64Div = (a, b) => BigInt(a) / BigInt(b);\n")
            (modules / "host_async_runtime.mjs").write_text("export {};\n")
            receipt = sdk / "receipt.json"
            args = ["fuzz", "--suite", "std_web", "--budget", "1", "--receipt-out", str(receipt)]

            self.assertEqual(main([*args, "--require-kova", "--toolchain", str(compiler)]), 1)
            self.assertFalse(receipt.exists())
            self.assertEqual(main([*args, "--target", "sdk-std-web", "--sdk-root", str(sdk)]), 0)
            data = json.loads(receipt.read_bytes())
            self.assertEqual(data["target_oracle"], "sdk-std-web")
            self.assertIsNone(data["toolchain_digest"])
            self.assertNotIn("target_build", data)
            self.assertEqual(data["target_runtime"]["kind"], "sdk_runtime")
            self.assertEqual(len(data["target_runtime"]["node_sha256"]), 64)
            self.assertEqual(set(data["target_runtime"]["module_sha256"]), {"esm_runtime.mjs", "host_async_runtime.mjs"})

    @unittest.skipUnless(os.environ.get("KOVA_BIN") and shutil.which("node"), "needs KOVA_BIN and Node")
    def test_sdk_web_runtime(self):
        report = WEB_SUITE.run(REPO_ROOT, kova_binary=Path(os.environ["KOVA_BIN"]))
        self.assertEqual(report.exit_code(), 0, report.case_verdicts)
        self.assertEqual(report.executed_cases, len(WEB_SUITE.corpus))
        lock = report.oracle_lock_manifest["oracles"][WEB_SUITE.target_id]
        self.assertEqual(lock["build"]["kind"], "wasm32_i64_probe")
        self.assertEqual(len(lock["build"]["artifact_sha256"]), 64)
