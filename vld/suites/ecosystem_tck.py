"""VLD-S16 (KOV-1108): Ecosystem Repository Suite Registration, Public-SDK Boundary & Driver-TCK Interop."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

from vld.driver_tck_evidence import verify_driver_tck_evidence
from vld.suites.json_schema import SchemaEngineError, evaluate_draft2020_12_offline
from vld.suites.time_semver import _before_upper, _parse_semver_range_intervals, parse_semver2

DEFAULT_PINNED_SDK_VERSION = "0.4.5"


def normalize_kova_sdk_version(raw_version: str) -> str:
    """Normalize a Kova release or nightly toolchain version (e.g. `v0.4.5-nightly.20261209`) to its SemVer SDK core."""
    s = raw_version.strip()
    if s.startswith("v"):
        s = s[1:]
    ver = parse_semver2(s)
    if ver is None:
        return raw_version.strip()
    if ver.prerelease.startswith("nightly"):
        return f"{ver.major}.{ver.minor}.{ver.patch}"
    return ver.without_build().to_str()


def semver_satisfies_range(version_str: str, range_expr: str) -> bool:
    """Return True iff `version_str` satisfies `range_expr` under strict SemVer 2.0.0 interval semantics."""
    ver = parse_semver2(version_str)
    if ver is None:
        return False
    intervals = _parse_semver_range_intervals(range_expr)
    if intervals is None:
        return False
    return any(ver.compare(lo) >= 0 and _before_upper(ver, up) for lo, up in intervals)


def audit_public_sdk_boundary(
    source_text: str,
    forbidden_prefixes: tuple[str, ...] | list[str] = (
        "std.internal",
        "compiler.",
        "rt.private",
        "../kova",
    ),
) -> list[str]:
    """Scan Kova ecosystem harness/adapter source for forbidden private compiler/runtime references."""
    violations: list[str] = []
    for lineno, raw_line in enumerate(source_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        code_part = stripped.split("//", 1)[0]
        for prefix in forbidden_prefixes:
            if prefix in code_part:
                violations.append(f"line {lineno}: forbidden non-public SDK reference {prefix!r} in {code_part.strip()!r}")
        if code_part.startswith("import "):
            imp_target = code_part[len("import ") :].strip()
            root_pkg = re.split(r"[.\s{]", imp_target, maxsplit=1)[0]
            if root_pkg not in ("std", "x"):
                violations.append(
                    f"line {lineno}: non-public root package {root_pkg!r} imported ({code_part.strip()!r})"
                )
    return violations


def validate_ecosystem_registry_dict(
    repo_root: Path,
    registry_dict: dict[str, Any],
) -> None:
    """Validate an ecosystem suite registration manifest against Draft 2020-12 schema and SemVer invariants."""
    schema_path = repo_root / "schemas" / "ecosystem_suite_registration.v1.schema.json"
    schema_text = schema_path.read_text(encoding="utf-8")
    inst_text = json.dumps(registry_dict, ensure_ascii=False)
    try:
        valid = evaluate_draft2020_12_offline(schema_text, inst_text, {})
    except SchemaEngineError as exc:
        raise ValueError(f"ecosystem registry schema error: {exc.category}") from exc
    if not valid:
        raise ValueError("ecosystem registry manifest failed Draft 2020-12 schema validation")

    seen_ids: set[str] = set()
    for entry in registry_dict.get("suites", []):
        sid = entry["suite_id"]
        if sid in seen_ids:
            raise ValueError(f"duplicate ecosystem suite_id: {sid!r}")
        seen_ids.add(sid)
        if parse_semver2(entry["artifact_version"]) is None:
            raise ValueError(f"invalid SemVer artifact_version on {sid}: {entry['artifact_version']!r}")
        if parse_semver2(entry["adapter_version"]) is None:
            raise ValueError(f"invalid SemVer adapter_version on {sid}: {entry['adapter_version']!r}")
        if _parse_semver_range_intervals(entry["kova_sdk_range"]) is None:
            raise ValueError(f"invalid SemVer kova_sdk_range on {sid}: {entry['kova_sdk_range']!r}")
        if entry["status"] == "revoked" and not entry.get("revocation_reason"):
            raise ValueError(f"revoked ecosystem suite {sid!r} must record a non-empty revocation_reason")


def load_ecosystem_registry(
    repo_root: Path,
    *,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    path = manifest_path or (repo_root / "manifests" / "ecosystem_suite_registry.v1.json")
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    validate_ecosystem_registry_dict(repo_root, data)
    return data


def register_ecosystem_suite(
    repo_root: Path,
    registry_dict: dict[str, Any],
    new_suite: dict[str, Any],
) -> dict[str, Any]:
    """Return a validated copy of `registry_dict` with `new_suite` registered."""
    updated = copy.deepcopy(registry_dict)
    updated.setdefault("suites", []).append(copy.deepcopy(new_suite))
    validate_ecosystem_registry_dict(repo_root, updated)
    return updated


def revoke_ecosystem_suite(
    repo_root: Path,
    registry_dict: dict[str, Any],
    suite_id: str,
    *,
    reason: str,
) -> dict[str, Any]:
    """Return a validated copy of `registry_dict` with `suite_id` transitioned to `revoked`."""
    if not reason or not reason.strip():
        raise ValueError("revocation reason must be non-empty")
    updated = copy.deepcopy(registry_dict)
    matched = False
    for entry in updated.get("suites", []):
        if entry.get("suite_id") == suite_id:
            entry["status"] = "revoked"
            entry["revocation_reason"] = reason.strip()
            matched = True
            break
    if not matched:
        raise KeyError(f"unknown ecosystem suite_id: {suite_id!r}")
    validate_ecosystem_registry_dict(repo_root, updated)
    return updated


def attribute_regression_owner(
    suspected_layer: str,
    registry_dict: dict[str, Any],
) -> str:
    """Route a TCK or ecosystem failure's `suspected_layer` to its owning repository."""
    layer = suspected_layer.strip()
    if layer.startswith(("std.", "rt.", "compiler.", "builtin.")):
        return "kova-pl/kova"
    if layer.startswith(("wire_twin.", "tck.", "harness.")):
        return "kova-pl/driver-tck"

    # Prefer primary package-owning repositories (optional_adapter / delegated_owner_repo)
    best_owner: str | None = None
    best_len = -1
    for preferred_modes in (("optional_adapter", "delegated_owner_repo"), ("tck_report_ingest",)):
        for entry in registry_dict.get("suites", []):
            if entry.get("execution_mode") not in preferred_modes:
                continue
            for pkg in entry.get("owned_packages", []):
                if layer == pkg or layer.startswith(pkg + "."):
                    if len(pkg) > best_len:
                        best_len = len(pkg)
                        best_owner = str(entry["regression_owner_repo"])
        if best_owner is not None:
            return best_owner
    return "kova-pl/kova-validation"


def ingest_driver_tck_report(
    repo_root: Path,
    report_dict: dict[str, Any],
    *,
    registry_dict: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate an external `kova-pl/driver-tck` report v1.0 and attribute regressions without test migration."""
    reg = registry_dict if registry_dict is not None else load_ecosystem_registry(repo_root)
    schema_path = repo_root / "suites" / "ecosystem_tck" / "driver_tck_report.v1.schema.json"
    schema_text = schema_path.read_text(encoding="utf-8")
    inst_text = json.dumps(report_dict, ensure_ascii=False)
    try:
        valid = evaluate_draft2020_12_offline(schema_text, inst_text, {})
    except SchemaEngineError as exc:
        raise ValueError(f"driver-tck report schema error: {exc.category}") from exc
    if not valid:
        raise ValueError("driver-tck report failed Draft 2020-12 schema validation")

    scenarios = list(report_dict.get("scenarios", []))
    summary = report_dict["summary"]
    counts = {"passed": 0, "failed": 0, "skipped": 0}
    scenario_ids = set()
    for sc in scenarios:
        if sc["scenario_id"] in scenario_ids:
            raise ValueError(f"duplicate driver-tck scenario: {sc['scenario_id']}")
        scenario_ids.add(sc["scenario_id"])
        st = sc["status"]
        counts[st] = counts.get(st, 0) + 1
    if (
        counts["passed"] != summary["passed"]
        or counts["failed"] != summary["failed"]
        or counts["skipped"] != summary["skipped"]
    ):
        raise ValueError(
            f"driver-tck summary mismatch: declared={summary}, observed={counts}"
        )
    if (report_dict["exit_code"] == 0) and (counts["failed"] or report_dict.get("junit_error")):
        raise ValueError("driver-tck exit code does not reflect the reported failures")

    attributed_failures: list[dict[str, Any]] = []
    owners_hit: dict[str, int] = {}
    for sc in scenarios:
        if sc["status"] != "failed":
            continue
        owner_repo = attribute_regression_owner(sc["suspected_layer"], reg)
        owners_hit[owner_repo] = owners_hit.get(owner_repo, 0) + 1
        attributed_failures.append(
            {
                "scenario_id": sc["scenario_id"],
                "protocol": sc["protocol"],
                "tier": sc["tier"],
                "failure_kind": sc["failure_kind"],
                "suspected_layer": sc["suspected_layer"],
                "owner_repository": owner_repo,
                "repro_cmd": sc["repro_cmd"],
            }
        )

    return {
        "schema_valid": True,
        "run_id": report_dict["run_id"],
        "driver_target": report_dict["driver_target"],
        "exit_code": report_dict["exit_code"],
        "summary": dict(summary),
        "attributed_failures": attributed_failures,
        "failures_by_owner": owners_hit,
    }


def audit_ecosystem_registry(
    repo_root: Path,
    *,
    manifest_path: Path | None = None,
    sdk_version: str = DEFAULT_PINNED_SDK_VERSION,
    driver_tck_report_path: Path | None = None,
    driver_tck_record_path: Path | None = None,
) -> dict[str, Any]:
    """Audit ecosystem registry schema, public-SDK boundary, SemVer locks, and driver-tck report interop."""
    reg = load_ecosystem_registry(repo_root, manifest_path=manifest_path)
    normalized_sdk = normalize_kova_sdk_version(sdk_version)
    forbidden = tuple(reg["policy"]["forbidden_private_prefixes"])
    harnesses = sorted((repo_root / "vld" / "workers").glob("*.kova"))
    for harness_path in harnesses:
        violations = audit_public_sdk_boundary(harness_path.read_text(encoding="utf-8"), forbidden)
        if violations:
            raise ValueError(f"public-SDK boundary violation in {harness_path.name}: {violations}")

    active_ids: list[str] = []
    revoked_ids: list[str] = []
    incompatible: list[str] = []
    for entry in reg["suites"]:
        sid = entry["suite_id"]
        if entry["status"] == "revoked":
            revoked_ids.append(sid)
            continue
        active_ids.append(sid)
        if not semver_satisfies_range(normalized_sdk, entry["kova_sdk_range"]):
            incompatible.append(f"{sid} requires {entry['kova_sdk_range']}, got {normalized_sdk}")
    if incompatible:
        raise ValueError(f"SDK version incompatibility: {incompatible}")

    interop: dict[str, Any] = {"status": "not_requested"}
    if driver_tck_record_path is not None and driver_tck_report_path is None:
        raise ValueError("--driver-tck-record requires --driver-tck-report")
    if driver_tck_report_path is not None:
        raw = driver_tck_report_path.read_bytes()
        doc = json.loads(raw)
        interop = ingest_driver_tck_report(repo_root, doc, registry_dict=reg)
        interop["evidence"] = verify_driver_tck_evidence(repo_root, driver_tck_report_path, driver_tck_record_path, doc, raw)
        interop["status"] = "ingested"

    return {
        "status": "ok" if interop.get("exit_code", 0) == 0 else "driver_tck_failed",
        "schema_version": reg["schema_version"],
        "sdk_version_checked": normalized_sdk,
        "public_sdk_only": True,
        "no_tck_migration_duplication": True,
        "active_suites": active_ids,
        "revoked_suites": revoked_ids,
        "public_sdk_harnesses_checked": len(harnesses),
        "public_sdk_boundary_violations": 0,
        "driver_tck_interop": interop,
    }
