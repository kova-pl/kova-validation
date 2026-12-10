"""VLD-S14 distinguishes TCK scenario registration from observed runs."""

import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from vld.suites.http_wire import ingest_http_driver_tck_report

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "suites/http_wire/driver_tck_catalog.v1.json"


class TestHttpDriverTckIngest(unittest.TestCase):
    def test_all_catalog_scenarios_and_observed_runner(self):
        catalog = json.loads(CATALOG.read_bytes())["scenarios"]
        self.assertEqual(Counter(catalog.values()), {"l1": 11, "l2": 4, "crosstalk": 11, "soak": 1})
        cases = [
            {"scenario_id": case, "protocol": "http", "tier": tier,
             "status": "passed", "artifacts": {"keel_result": f"{case}/keel.result.json"}}
            for case, tier in catalog.items()
        ]
        report = {
            "schema_version": "1.0", "run_id": "test-run", "driver_target": "rc2-http",
            "artifacts_dir": "artifacts", "exit_code": 0,
            "summary": {"passed": 27, "failed": 0, "skipped": 0}, "scenarios": cases,
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            result = ingest_http_driver_tck_report(ROOT, path)
            self.assertEqual(result["status"], "complete")
            self.assertEqual(result["observed_kova_scenarios"], 27)

            cases[0]["artifacts"] = {"go_result": "go.result.json"}
            path.write_text(json.dumps(report), encoding="utf-8")
            result = ingest_http_driver_tck_report(ROOT, path)
            self.assertEqual(result["status"], "incomplete")
            self.assertEqual(result["observed_kova_scenarios"], 26)

            cases[-1] = cases[0]
            path.write_text(json.dumps(report), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate"):
                ingest_http_driver_tck_report(ROOT, path)
