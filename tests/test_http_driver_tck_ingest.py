"""VLD-S14 accepts coverage backed by pinned driver-TCK run artifacts."""

import hashlib
import json
import tempfile
import unittest
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from vld.cli import main
from vld.driver_tck_evidence import RECORD_SCHEMA
from vld.suites.ecosystem_tck import audit_ecosystem_registry
from vld.suites.http_wire import ingest_http_driver_tck_report

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "suites/http_wire/driver_tck_catalog.v1.json"


def write_artifact(root, path, data):
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps(data), encoding="utf-8")


def create_run(root):
    root.mkdir()
    catalog = json.loads(CATALOG.read_bytes())
    cases = []
    for case, tier in catalog["scenarios"].items():
        path = f"{case}/keel/keel.result.json"
        kind = "keel_result"
        data = {
            "schema_version": "1.0", "runner": "keel", "scenario_id": case,
            "status": "completed", "protocol": "http", "steps": [{"outcome": "ok"}],
        }
        if tier == "soak":
            path, kind = f"{case}/rss.json", "rss"
            data = {"rss_kb_after": [{"keel": [100]}, {"keel": [101]}]}
        write_artifact(root, path, data)
        cases.append({"scenario_id": case, "protocol": "http", "tier": tier, "status": "passed",
                      "artifacts": {kind: path, "scenario_dir": case, "build_dir": "build"}})

    write_artifact(root, "build/keel.command.json", {"argv": ["kova", "build"]})
    (root / "build/keel-runner").write_bytes(b"compiled artifact")
    now = datetime.now(timezone.utc)
    report = {
        "schema_version": "1.0", "run_id": now.strftime("%Y%m%dT%H%M%S") + "-0123456789ab",
        "driver_target": "keel-x", "artifacts_dir": str(root), "exit_code": 0,
        "summary": {"passed": 27, "failed": 0, "skipped": 0}, "scenarios": cases,
    }
    record = {
        "schema_version": RECORD_SCHEMA, "repository": catalog["repository"], "revision": catalog["revision"],
        "compiler_sha256": "a" * 64, "started_at_unix": int(now.timestamp()),
        "finished_at_unix": int(now.timestamp()), "run_id": report["run_id"],
    }
    return report, record


def snapshot_run(root, report, record):
    path = root / "report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    record["report_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    record["artifact_sha256"] = {
        str(file.relative_to(root)): hashlib.sha256(file.read_bytes()).hexdigest()
        for file in root.rglob("*") if file.is_file() and file != path
    }
    record_path = root.with_suffix(".trusted.json")
    record_path.write_text(json.dumps(record), encoding="utf-8")
    return path, record_path


class TestHttpDriverTckIngest(unittest.TestCase):
    def test_all_catalog_scenarios_and_observed_runner(self):
        catalog = json.loads(CATALOG.read_bytes())["scenarios"]
        self.assertEqual(Counter(catalog.values()), {"l1": 11, "l2": 4, "crosstalk": 11, "soak": 1})
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "artifacts"
            report, record = create_run(root)
            path, record_path = snapshot_run(root, report, record)
            result = ingest_http_driver_tck_report(ROOT, path, record_path)
            self.assertEqual(result["status"], "complete")
            self.assertEqual(result["observed_kova_scenarios"], 27)
            self.assertEqual(result["evidence"]["artifact_sha256"], record["artifact_sha256"])
            audit = audit_ecosystem_registry(ROOT, driver_tck_report_path=path, driver_tck_record_path=record_path)
            self.assertEqual(audit["driver_tck_interop"]["status"], "ingested")

            first = report["scenarios"][0]
            file = root / first["artifacts"]["keel_result"]
            data = json.loads(file.read_bytes())
            file.unlink()
            with self.assertRaisesRegex(ValueError, "missing or empty"):
                ingest_http_driver_tck_report(ROOT, path, record_path)
            write_artifact(root, file.relative_to(root), {**data, "scenario_id": "http.wrong.01"})
            with self.assertRaisesRegex(ValueError, "artifact digests"):
                ingest_http_driver_tck_report(ROOT, path, record_path)

            # Even with a matching snapshot, an artifact for another case cannot count.
            snapshot_run(root, report, record)
            result = ingest_http_driver_tck_report(ROOT, path, record_path)
            self.assertEqual(result["status"], "incomplete")
            self.assertEqual(result["unobserved_scenarios"], [first["scenario_id"]])

            record_path.write_text(json.dumps({**record, "revision": "0" * 40}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "producer revision"):
                ingest_http_driver_tck_report(ROOT, path, record_path)

    def test_soak_requires_kova_samples_and_contained_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "artifacts"
            report, record = create_run(root)
            path, record_path = snapshot_run(root, report, record)
            soak = next(c for c in report["scenarios"] if c["tier"] == "soak")
            rss = soak["artifacts"]["rss"]
            (root / rss).unlink()
            with self.assertRaisesRegex(ValueError, "missing or empty"):
                ingest_http_driver_tck_report(ROOT, path, record_path)

            write_artifact(root, rss, {"rss_kb_after": [{"go": [1]}, {"go": [1]}]})
            snapshot_run(root, report, record)
            self.assertEqual(ingest_http_driver_tck_report(ROOT, path, record_path)["observed_kova_scenarios"], 26)
            (root / rss).unlink()
            outside = root.parent / "rss.json"
            outside.write_text("{}")
            (root / rss).symlink_to(outside)
            with self.assertRaisesRegex(ValueError, "escapes"):
                ingest_http_driver_tck_report(ROOT, path, record_path)

    def test_required_gate_fails_before_the_local_suite_without_report_and_record(self):
        with patch("vld.cli.run_http_wire_suite") as runner:
            self.assertEqual(main(["run", "--suite", "http_wire", "--require-driver-tck"]), 1)
            runner.assert_not_called()
