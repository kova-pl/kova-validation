"""Checks for the std.web corpus and its independent reference model."""

import os
import shutil
import unittest
from pathlib import Path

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

    @unittest.skipUnless(os.environ.get("KOVA_BIN") and shutil.which("node"), "needs KOVA_BIN and Node")
    def test_sdk_web_runtime(self):
        report = WEB_SUITE.run(REPO_ROOT, kova_binary=Path(os.environ["KOVA_BIN"]))
        self.assertEqual(report.exit_code(), 0, report.case_verdicts)
        self.assertEqual(report.executed_cases, len(WEB_SUITE.corpus))
