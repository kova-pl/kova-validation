"""Unit tests for VLD-S01 (KOV-1070): Stdlib, x/* & Ecosystem Target Matrix Audit."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from vld.oracle import resolve_kova_binary
from vld.target_matrix import load_and_audit_target_matrix
from vld.toolchain_probe import find_kova_sdk_root

REPO_ROOT = Path(__file__).resolve().parent.parent


def _find_optional_kova_sdk_root() -> Path | None:
    env_bin = os.environ.get("KOVA_BIN")
    kova_bin = Path(env_bin) if (env_bin and Path(env_bin).is_file()) else resolve_kova_binary()
    if kova_bin is not None:
        return find_kova_sdk_root(kova_bin)
    nightly_glob = sorted(Path("/tmp/kova-nightly").glob("kova-*"))
    return nightly_glob[-1] if nightly_glob else None


class TestS01TargetMatrix(unittest.TestCase):
    def test_manifest_covers_pilots_p0_p1_and_live_sdk_packages(self) -> None:
        manifest = REPO_ROOT / "manifests" / "stdlib_target_matrix.v1.json"
        sdk_root = _find_optional_kova_sdk_root()
        summary = load_and_audit_target_matrix(manifest, kova_sdk_root=sdk_root)
        self.assertEqual(summary["status"], "ok")
        self.assertEqual(summary["tiers"]["pilot_v1"], 3)
        self.assertGreaterEqual(summary["tiers"]["p0"], 4)
        self.assertGreaterEqual(summary["tiers"]["p1"], 7)
        self.assertIn("kova-pl/driver-tck", summary["external_boundaries"])
        if sdk_root is not None:
            self.assertGreaterEqual(summary["discovered_sdk_packages_count"], 50)
            self.assertEqual(summary["unaccounted_sdk_packages"], [])

    def test_fail_closed_rejects_consensus_as_spec_or_duplicate_oracle_impl(self) -> None:
        manifest = REPO_ROOT / "manifests" / "stdlib_target_matrix.v1.json"
        base_doc = json.loads(manifest.read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            bad_spec = json.loads(json.dumps(base_doc))
            bad_spec["targets"][0]["authoritative_spec"] = "Mainstream browser consensus"
            p1 = Path(tmp) / "bad_spec.json"
            p1.write_text(json.dumps(bad_spec), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_and_audit_target_matrix(p1)

            dup_impl = json.loads(json.dumps(base_doc))
            dup_impl["targets"][0]["independent_oracles"] = [
                {"id": "o1", "underlying_impl": "same-c-lib"},
                {"id": "o2", "underlying_impl": "same-c-lib"},
            ]
            p2 = Path(tmp) / "dup_impl.json"
            p2.write_text(json.dumps(dup_impl), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_and_audit_target_matrix(p2)


if __name__ == "__main__":
    unittest.main()
