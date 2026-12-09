"""VLD-S01 (KOV-1070): Stdlib, x/* & External Ecosystem Target Matrix Auditor."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

TARGET_MATRIX_SCHEMA = "kova.vld.target_matrix.v1"
VALID_TIERS = frozenset({"pilot_v1", "p0", "p1"})


def load_and_audit_target_matrix(
    manifest_path: Path,
    *,
    kova_sdk_root: Path | None = None,
) -> dict[str, Any]:
    """Fail-closed audit of manifests/stdlib_target_matrix.v1.json against live Kova SDK layout when available."""
    doc: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))
    if doc.get("schema_version") != TARGET_MATRIX_SCHEMA:
        raise ValueError(f"unsupported target matrix schema: {doc.get('schema_version')!r}")

    targets = doc.get("targets", [])
    if not targets:
        raise ValueError("target matrix contains zero targets")

    covered_packages: set[str] = set()
    shared_impl_warnings: list[str] = []
    by_tier: dict[str, int] = {"pilot_v1": 0, "p0": 0, "p1": 0}

    for entry in targets:
        pkg = entry["package"]
        tier = entry["tier"]
        if tier not in VALID_TIERS:
            raise ValueError(f"invalid tier {tier!r} for {pkg}")
        by_tier[tier] += 1

        spec = str(entry.get("authoritative_spec", "")).strip()
        if not spec or "consensus" in spec.lower():
            raise ValueError(f"target {pkg} lacks a normative authoritative_spec (consensus is not spec)")

        oracles = entry.get("independent_oracles", [])
        if not oracles:
            raise ValueError(f"target {pkg} must declare >= 1 independent reference oracle")

        impls_seen: set[str] = set()
        for orc in oracles:
            impl = orc.get("underlying_impl", "")
            if not impl:
                raise ValueError(f"oracle {orc.get('id')} on {pkg} missing underlying_impl")
            if impl in impls_seen:
                raise ValueError(f"duplicate underlying_impl {impl!r} across oracles on {pkg}")
            impls_seen.add(impl)

        if entry.get("shared_impl_risk") not in ("none", None, ""):
            shared_impl_warnings.append(f"{pkg}:{entry['shared_impl_risk']}")

        if not entry.get("error_categories"):
            raise ValueError(f"target {pkg} must declare explicit error_categories")

        covered_packages.add(pkg)
        for sub in entry.get("covered_subpackages", []):
            covered_packages.add(sub)

    for core_pkg in doc.get("core_and_whitebox_owned_packages", []):
        covered_packages.add(core_pkg)
    for ext in doc.get("external_ecosystem_boundaries", []):
        if ext.get("ownership") != "external_repo_tck_do_not_duplicate":
            raise ValueError(f"external boundary {ext.get('repository')} missing non-duplication ownership")
        for rel_pkg in ext.get("related_stdlib", []):
            covered_packages.add(rel_pkg)

    unaccounted_sdk_packages: list[str] = []
    discovered_sdk_packages: list[str] = []
    if kova_sdk_root is not None and kova_sdk_root.is_dir():
        std_dir = kova_sdk_root / "std"
        x_dir = kova_sdk_root / "x"
        if std_dir.is_dir():
            for child in sorted(std_dir.iterdir()):
                if child.is_dir():
                    name = f"std.{child.name}"
                    discovered_sdk_packages.append(name)
                    if name not in covered_packages:
                        unaccounted_sdk_packages.append(name)
        if x_dir.is_dir():
            for child in sorted(x_dir.iterdir()):
                if child.is_dir():
                    name = f"x.{child.name}"
                    discovered_sdk_packages.append(name)
                    if name not in covered_packages:
                        unaccounted_sdk_packages.append(name)
        if unaccounted_sdk_packages:
            raise ValueError(
                f"unaccounted Kova SDK packages in target matrix: {unaccounted_sdk_packages}"
            )

    return {
        "status": "ok",
        "schema_version": TARGET_MATRIX_SCHEMA,
        "total_differential_targets": len(targets),
        "tiers": by_tier,
        "total_covered_packages": len(covered_packages),
        "discovered_sdk_packages_count": len(discovered_sdk_packages),
        "unaccounted_sdk_packages": unaccounted_sdk_packages,
        "shared_impl_risk_notes": shared_impl_warnings,
        "external_boundaries": [e["repository"] for e in doc.get("external_ecosystem_boundaries", [])],
    }
