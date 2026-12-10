"""Tests for VLD-H01 (KOV-1072): Core White-Box Harness Boundary, Thin ABI & Frontend Resilience Probe."""

from __future__ import annotations

from pathlib import Path
import shutil
import unittest

from vld.cli import main as vld_main
from vld.oracle import resolve_kova_binary
from vld.whitebox_boundary import (
    WhiteboxBoundaryViolationError,
    WhiteboxHarnessDescriptor,
    audit_whitebox_boundary,
    load_whitebox_boundary_manifest,
    resolve_canonical_kova_source_path,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _discover_kova() -> Path | None:
    found = resolve_kova_binary(None)
    if found is not None:
        return found
    for candidate in sorted(Path("/tmp/kova-nightly").glob("*/bin/kova")):
        if candidate.is_file():
            return candidate
    which = shutil.which("kova")
    return Path(which) if which else None


class TestH01WhiteboxBoundary(unittest.TestCase):
    def test_legacy_stage1_and_rt_paths_resolve_to_canonical_compiler_and_runtime(self) -> None:
        manifest = load_whitebox_boundary_manifest(REPO_ROOT)
        self.assertEqual(
            resolve_canonical_kova_source_path("stage1/lexer.kova", manifest),
            "compiler/lexer.kova",
        )
        self.assertEqual(
            resolve_canonical_kova_source_path("./rt/mem/arena.kova", manifest),
            "runtime/mem/arena.kova",
        )
        self.assertEqual(
            resolve_canonical_kova_source_path("keel.mod", manifest),
            "mod.kova",
        )
        self.assertEqual(
            resolve_canonical_kova_source_path("compiler/kir_verify.kova", manifest),
            "compiler/kir_verify.kova",
        )

    def test_descriptor_rejects_asan_tsan_combo_false_edge_feedback_and_core_external_deps(self) -> None:
        manifest = load_whitebox_boundary_manifest(REPO_ROOT)

        with self.assertRaises(WhiteboxBoundaryViolationError):
            WhiteboxHarnessDescriptor(
                harness_id="bad_combined_san",
                ticket_id="KOV-1085",
                target_paths=("runtime/native/keel_rt.c",),
                abi_kind="libfuzzer_c_abi_v1",
                sanitizer_profile="asan_ubsan+tsan",
                feedback_signal="none",
            ).validate(manifest)

        with self.assertRaises(WhiteboxBoundaryViolationError):
            WhiteboxHarnessDescriptor(
                harness_id="bad_instrprof_claim",
                ticket_id="KOV-1118",
                target_paths=("compiler/coverage/llvm23_instrprof_covmap.kova",),
                abi_kind="libfuzzer_c_abi_v1",
                sanitizer_profile="none",
                feedback_signal="llvm23_instrprof_source_cov",
                claims_coverage_guided=True,
            ).validate(manifest)

        with self.assertRaises(WhiteboxBoundaryViolationError):
            WhiteboxHarnessDescriptor(
                harness_id="bad_core_ext_dep",
                ticket_id="KOV-1083",
                target_paths=("compiler/parser.kova",),
                abi_kind="libfuzzer_c_abi_v1",
                sanitizer_profile="asan_ubsan",
                feedback_signal="sanitizer_cov_8bit_counters",
                claims_coverage_guided=True,
                core_external_deps=1,
            ).validate(manifest)

    def test_full_whitebox_boundary_audit_adr0004_and_live_frontend_malformed_probe(self) -> None:
        adr_path = REPO_ROOT / "adr" / "ADR-0004-whitebox-harness-boundary-and-reuse-map.md"
        self.assertTrue(adr_path.is_file())
        adr_text = adr_path.read_text(encoding="utf-8")
        for heading in (
            "## 1. 背景与动机",
            "## 2. 主仓真实目录迁移映射与既有设施复用清单",
            "## 3. 核心设计方案：双仓职责切分与薄 C ABI / Harness Descriptor v1",
            "## 4. `H02`–`H10` 最小主仓写集与排他集成窗口",
            "## 5. 备选方案与否决理由",
            "## 6. 验收门禁",
        ):
            self.assertIn(heading, adr_text)

        kova_bin = _discover_kova()
        summary = audit_whitebox_boundary(REPO_ROOT, kova_binary=kova_bin)
        self.assertEqual(summary["status"], "ok")
        self.assertEqual(summary["reused_facilities_count"], 7)
        self.assertEqual(summary["target_subsystems_count"], 9)
        self.assertTrue(summary["write_scope_audit"]["pairwise_disjoint"])
        if kova_bin is not None:
            probe = summary["external_frontend_resilience_probe"]
            self.assertEqual(probe["probed_cases"], 6)
            self.assertTrue(probe["all_handled_without_crash"])

        argv = ["audit-whitebox"]
        if kova_bin is not None:
            argv.extend(["--toolchain", str(kova_bin)])
        self.assertEqual(vld_main(argv), 0)


if __name__ == "__main__":
    unittest.main()
