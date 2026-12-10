"""VLD-H01 (KOV-1072): Core White-Box Harness Boundary Auditor, Thin ABI Descriptor Validator & External Frontend Resilience Probe.

Codifies and enforces the architectural boundary between `kova-pl/kova` (zero external reference
dependencies, zero large corpora, zero production build overhead, separate ASan+UBSan vs TSan builds)
and `kova-pl/kova-validation` (large corpora, independent state-machine/linearizability oracles,
>256-step DecisionLog external traces, and minimal repro export), while transparently mapping legacy
`stage1/` and `rt/` paths to canonical post-cutover `compiler/` and `runtime/` paths.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any

from vld.oracle import resolve_kova_binary

WHITEBOX_BOUNDARY_SCHEMA = "kova.vld.whitebox_harness_boundary.v1"
HARNESS_DESCRIPTOR_SCHEMA = "kova.vld.whitebox_harness_descriptor.v1"


class WhiteboxBoundaryViolationError(ValueError):
    """Raised when a white-box harness descriptor or write-scope rule violates VLD-H01 invariants."""


@dataclass(frozen=True)
class WhiteboxHarnessDescriptor:
    """Versioned thin white-box harness descriptor (aligned with ADR-0002 & VLD-H09)."""

    harness_id: str
    ticket_id: str
    target_paths: tuple[str, ...]
    abi_kind: str  # "libfuzzer_c_abi_v1" | "sim_decision_tape_v1" | "kova_cli_blackbox_bridge_v1"
    sanitizer_profile: str  # "none" | "asan_ubsan" | "tsan"
    feedback_signal: str  # "none" | "llvm23_instrprof_source_cov" | "sanitizer_cov_8bit_counters"
    claims_coverage_guided: bool = False
    core_external_deps: int = 0
    max_input_bytes: int = 65536
    max_recursion_depth: int = 256
    per_input_timeout_ms: int = 2000

    def validate(self, boundary_manifest: dict[str, Any]) -> tuple[str, ...]:
        """Fail-closed validation of sanitizer separation, signal honesty, zero core deps, and path mapping."""
        abi_contract = boundary_manifest["thin_harness_abi_contract"]
        allowed_san = set(abi_contract["allowed_sanitizer_profiles"])
        if "+" in self.sanitizer_profile or "," in self.sanitizer_profile:
            if "asan" in self.sanitizer_profile and "tsan" in self.sanitizer_profile:
                raise WhiteboxBoundaryViolationError(
                    f"{self.harness_id}: ASan/UBSan and TSan cannot be combined in a single build ({self.sanitizer_profile!r})"
                )
        if self.sanitizer_profile not in allowed_san:
            raise WhiteboxBoundaryViolationError(
                f"{self.harness_id}: unsupported sanitizer_profile {self.sanitizer_profile!r}"
            )

        sig_table = abi_contract["allowed_feedback_signals"]
        if self.feedback_signal not in sig_table:
            raise WhiteboxBoundaryViolationError(
                f"{self.harness_id}: unknown feedback_signal {self.feedback_signal!r}"
            )
        can_claim = bool(sig_table[self.feedback_signal]["can_claim_coverage_guided"])
        if self.claims_coverage_guided and not can_claim:
            raise WhiteboxBoundaryViolationError(
                f"{self.harness_id}: signal_kind={self.feedback_signal!r} cannot claim coverage-guided fuzzing"
            )

        if self.core_external_deps != 0:
            raise WhiteboxBoundaryViolationError(
                f"{self.harness_id}: core repo harness must have 0 external reference dependencies (got {self.core_external_deps})"
            )
        if self.max_input_bytes <= 0 or self.max_recursion_depth <= 0 or self.per_input_timeout_ms <= 0:
            raise WhiteboxBoundaryViolationError(
                f"{self.harness_id}: resource caps must be strictly positive"
            )

        return tuple(
            resolve_canonical_kova_source_path(p, boundary_manifest) for p in self.target_paths
        )

    def to_dict(self, boundary_manifest: dict[str, Any]) -> dict[str, Any]:
        canon_paths = self.validate(boundary_manifest)
        return {
            "schema_version": HARNESS_DESCRIPTOR_SCHEMA,
            "harness_id": self.harness_id,
            "ticket_id": self.ticket_id,
            "canonical_target_paths": list(canon_paths),
            "abi_kind": self.abi_kind,
            "sanitizer_profile": self.sanitizer_profile,
            "feedback_signal": self.feedback_signal,
            "claims_coverage_guided": self.claims_coverage_guided,
            "core_external_deps": self.core_external_deps,
            "resource_caps": {
                "max_input_bytes": self.max_input_bytes,
                "max_recursion_depth": self.max_recursion_depth,
                "per_input_timeout_ms": self.per_input_timeout_ms,
            },
        }


def load_whitebox_boundary_manifest(repo_root: Path) -> dict[str, Any]:
    path = repo_root / "manifests" / "whitebox_harness_boundary.v1.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema_version") != WHITEBOX_BOUNDARY_SCHEMA:
        raise ValueError(f"unexpected white-box boundary schema_version: {data.get('schema_version')!r}")
    return data


def resolve_canonical_kova_source_path(raw_path: str, boundary_manifest: dict[str, Any]) -> str:
    """Translate legacy `stage1/*`, `rt/*`, or `keel.mod` paths to post-cutover `compiler/*`, `runtime/*`, `mod.kova`."""
    norm = raw_path.strip().lstrip("./")
    for rule in boundary_manifest.get("migration_path_map", []):
        leg = str(rule["legacy_prefix"])
        can = str(rule["canonical_prefix"])
        if leg.endswith("/"):
            if norm.startswith(leg):
                return can + norm[len(leg) :]
        elif norm == leg or norm.endswith("/" + leg):
            return norm[: len(norm) - len(leg)] + can
    return norm


def check_core_write_scope_disjointness(boundary_manifest: dict[str, Any]) -> dict[str, Any]:
    """Verify every Backlog ticket's minimal core write scope is pairwise disjoint (preventing concurrent collisions)."""
    seen_owners: dict[str, str] = {}
    collisions: list[str] = []
    for entry in boundary_manifest["whitebox_vs_blackbox_target_matrix"]:
        tid = str(entry["ticket_id"])
        for path_glob in entry.get("minimal_core_write_scope", []):
            prev = seen_owners.get(path_glob)
            if prev is not None and prev != tid:
                collisions.append(f"{path_glob}:{prev}_vs_{tid}")
            seen_owners[path_glob] = tid
    return {
        "total_minimal_core_paths": len(seen_owners),
        "collisions": collisions,
        "pairwise_disjoint": len(collisions) == 0,
    }


def external_malformed_frontend_corpus() -> tuple[tuple[str, bytes], ...]:
    """External seed fixtures for VLD-H02 Lexer/Parser resilience (invalid UTF-8, NULs, truncation, deep nesting)."""
    deep_parens = b"package main\nfn f() -> i64 { return " + (b"(" * 96) + b"1" + (b")" * 96) + b" }\n"
    deep_generics = (
        b"package main\nstruct Box[T] { v: T }\nfn g() -> void {\n    let x: "
        + (b"Box[" * 32)
        + b"i64"
        + (b"]" * 32)
        + b" = 0\n}\n"
    )
    return (
        ("invalid_utf8_lead_bytes", b"package main\n// \xff\xfe\xfd\nfn broken() -> i64 {\xff return 0 }\n"),
        ("embedded_nul_and_ctrl_bytes", b"package main\nfn nul_probe() -> i64 {\x00\x07\x1b return 1 }\n"),
        ("truncated_unterminated_string_eof", b'package main\nfn s() -> String { return "unterminated_escape_\\'),
        ("deep_96_nested_parentheses", deep_parens),
        ("deep_32_nested_generic_types", deep_generics),
        ("malformed_annotation_token_storm", b"package main\n@@@pure(((\n@no_alloc[\nfn bad_ann( -> {\n"),
    )


def run_external_lexer_parser_boundary_probe(
    kova_binary: Path,
    *,
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Feed pathological raw-byte inputs into `kova check --syntax-only --format=json` & `kova fmt --stdin`.

    Verifies the front-end never crashes with fatal signal (`rc < 0` or `rc >= 128`), ICE panic, or timeout.
    """
    results: list[dict[str, Any]] = []
    crashes: list[str] = []
    global_cache = Path(tempfile.gettempdir()) / "vld-kova-global-cache"
    global_cache.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="vld-h01-lexprobe-") as td:
        td_path = Path(td)
        for case_id, raw_bytes in external_malformed_frontend_corpus():
            src_file = td_path / f"{case_id}.kova"
            src_file.write_bytes(raw_bytes)
            try:
                cproc = subprocess.run(
                    [
                        str(kova_binary),
                        "check",
                        "--syntax-only",
                        "--global-cache-dir",
                        str(global_cache),
                        str(src_file),
                        "--format=json",
                    ],
                    capture_output=True,
                    timeout=timeout_s,
                )
                fproc = subprocess.run(
                    [str(kova_binary), "fmt", "--stdin"],
                    input=raw_bytes,
                    capture_output=True,
                    timeout=timeout_s,
                )
            except subprocess.TimeoutExpired:
                crashes.append(f"{case_id}:timeout")
                continue

            stderr_combined = (cproc.stderr + b"\n" + fproc.stderr).decode("utf-8", errors="replace").lower()
            fatal_signal = (
                cproc.returncode < 0
                or cproc.returncode >= 128
                or fproc.returncode < 0
                or fproc.returncode >= 128
                or "internal compiler error" in stderr_combined
                or "segmentation fault" in stderr_combined
            )
            if fatal_signal:
                crashes.append(f"{case_id}:check_rc={cproc.returncode},fmt_rc={fproc.returncode}")
            results.append(
                {
                    "case_id": case_id,
                    "byte_len": len(raw_bytes),
                    "check_syntax_rc": cproc.returncode,
                    "fmt_stdin_rc": fproc.returncode,
                    "handled_cleanly": not fatal_signal,
                }
            )

    return {
        "probed_cases": len(results),
        "fatal_crashes_or_hangs": crashes,
        "all_handled_without_crash": len(crashes) == 0,
        "cases": results,
    }


def audit_whitebox_boundary(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> dict[str, Any]:
    """Audit VLD-H01 white-box boundary manifest, descriptor rules, write-scope disjointness, and optional frontend probe."""
    manifest = load_whitebox_boundary_manifest(repo_root)
    invariants = manifest["core_invariants"]
    if (
        invariants.get("core_external_reference_dependencies") != 0
        or invariants.get("delete_existing_tests_or_facilities") is not False
        or invariants.get("asan_ubsan_and_tsan_separate_builds") is not True
        or invariants.get("instrprof_source_coverage_never_claimed_as_edge_feedback") is not True
    ):
        raise WhiteboxBoundaryViolationError("core_invariants violated in whitebox_harness_boundary.v1.json")

    for fac in manifest["existing_facilities_reuse_ledger"]:
        if fac.get("preserve_existing") is not True:
            raise WhiteboxBoundaryViolationError(f"facility {fac.get('facility_id')} must set preserve_existing=true")

    # Validate synthesized descriptors for every matrix entry
    validated_descriptors: list[dict[str, Any]] = []
    for item in manifest["whitebox_vs_blackbox_target_matrix"]:
        if int(item.get("core_external_deps", -1)) != 0:
            raise WhiteboxBoundaryViolationError(f"{item['code']} declared non-zero core_external_deps")
        for san in item["sanitizer_builds"]:
            fb = "sanitizer_cov_8bit_counters" if san == "asan_ubsan" and item["code"] == "VLD-H02" else "none"
            desc = WhiteboxHarnessDescriptor(
                harness_id=f"{item['code'].lower()}_{san}",
                ticket_id=str(item["ticket_id"]),
                target_paths=tuple(item["core_targets"]),
                abi_kind="sim_decision_tape_v1" if item["code"] in ("VLD-H05", "VLD-H07") else "libfuzzer_c_abi_v1",
                sanitizer_profile=san,
                feedback_signal=fb,
                claims_coverage_guided=(fb == "sanitizer_cov_8bit_counters"),
                core_external_deps=int(item["core_external_deps"]),
            )
            validated_descriptors.append(desc.to_dict(manifest))

    disjoint = check_core_write_scope_disjointness(manifest)
    if not disjoint["pairwise_disjoint"]:
        raise WhiteboxBoundaryViolationError(f"core write-scope overlap detected: {disjoint['collisions']}")

    resolved_kova = None if kova_binary == Path("__missing_kova__") else resolve_kova_binary(kova_binary)
    frontend_probe: dict[str, Any]
    if resolved_kova is not None:
        frontend_probe = run_external_lexer_parser_boundary_probe(resolved_kova)
    else:
        frontend_probe = {
            "status": "toolchain_unavailable",
            "probed_cases": 0,
            "all_handled_without_crash": None,
        }

    ok = disjoint["pairwise_disjoint"] and (
        frontend_probe.get("all_handled_without_crash") in (True, None)
    )
    return {
        "schema_version": WHITEBOX_BOUNDARY_SCHEMA,
        "governance_issue": "KOV-1072",
        "status": "ok" if ok else "failed",
        "migration_rules_count": len(manifest["migration_path_map"]),
        "reused_facilities_count": len(manifest["existing_facilities_reuse_ledger"]),
        "target_subsystems_count": len(manifest["whitebox_vs_blackbox_target_matrix"]),
        "validated_harness_descriptors": len(validated_descriptors),
        "write_scope_audit": disjoint,
        "active_upstream_conflict_watch": manifest["active_upstream_conflict_watch"],
        "external_frontend_resilience_probe": frontend_probe,
    }
