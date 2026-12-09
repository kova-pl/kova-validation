"""Unit tests for VLD-F01..F03 V0 foundation: typed cases, fail-closed probe, and CLI smoke."""

from __future__ import annotations

import json
import stat
import tempfile
import unittest
from pathlib import Path

from vld.cli import main as cli_main
from vld.toolchain_probe import compute_sha256_file, resolve_build_descriptor
from vld.typed_case import VALID_DIFF_OUTCOMES, TypedCase

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestV0TypedContractAndProbe(unittest.TestCase):
    def test_positive_typed_case_fixtures_cover_json_collections_compress(self) -> None:
        raw = json.loads((REPO_ROOT / "suites" / "fixtures" / "typed_cases_valid.json").read_text("utf-8"))
        cases = [TypedCase.from_dict(item) for item in raw]
        suites = {c.suite for c in cases}
        self.assertTrue({"std.json", "std.collections", "std.compress"}.issubset(suites))
        self.assertEqual(len(VALID_DIFF_OUTCOMES), 9)

    def test_negative_typed_case_fixtures_fail_closed(self) -> None:
        raw = json.loads((REPO_ROOT / "suites" / "fixtures" / "typed_cases_invalid.json").read_text("utf-8"))
        self.assertGreaterEqual(len(raw), 5)
        for entry in raw:
            with self.subTest(reason=entry["reason"]):
                with self.assertRaises(ValueError):
                    TypedCase.from_dict(entry["case"])

    def test_build_descriptor_fail_closed_on_digest_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "kova"
            fake_bin.write_text("#!/bin/sh\necho 'kova 0.4.3-nightly (test)'\n", encoding="utf-8")
            fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR)
            real_digest = compute_sha256_file(fake_bin)

            desc, skips = resolve_build_descriptor(
                channel="nightly",
                kova_binary=fake_bin,
                expected_digest=real_digest,
                repo_root=REPO_ROOT,
                require_binary=True,
            )
            self.assertEqual(desc.digest, real_digest)
            self.assertIn("0.4.3-nightly", desc.binary_version or "")
            self.assertEqual(skips, {})

            with self.assertRaises(ValueError):
                resolve_build_descriptor(
                    channel="nightly",
                    kova_binary=fake_bin,
                    expected_digest="0" * 64,
                    repo_root=REPO_ROOT,
                    require_binary=True,
                )

    def test_build_descriptor_emits_explicit_skip_reason_when_offline(self) -> None:
        desc, skips = resolve_build_descriptor(
            channel="local",
            kova_binary=Path("/nonexistent/kova-binary"),
            repo_root=REPO_ROOT,
            require_binary=False,
        )
        self.assertIsNone(desc.digest)
        self.assertIn("native_kova_execution", skips)

        with self.assertRaises(FileNotFoundError):
            resolve_build_descriptor(
                channel="local",
                kova_binary=Path("/nonexistent/kova-binary"),
                repo_root=REPO_ROOT,
                require_binary=True,
            )

    def test_cli_validate_fixtures_and_probe_smoke(self) -> None:
        self.assertEqual(cli_main(["validate-fixtures"]), 0)
        self.assertEqual(cli_main(["probe", "--channel", "local"]), 0)


if __name__ == "__main__":
    unittest.main()
