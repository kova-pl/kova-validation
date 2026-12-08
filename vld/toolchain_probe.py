"""VLD-F03 (KOV-1069): Toolchain Artifact SHA-256 Resolver, Capability Probe & Environment Lock."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
from pathlib import Path
from typing import Any


def compute_sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_toolchain_lock(lock_path: Path) -> tuple[dict[str, Any], str]:
    raw_bytes = lock_path.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    data = json.loads(raw_bytes.decode("utf-8"))
    if data.get("schema_version") != "kova.vld.toolchain_lock.v1":
        raise ValueError("invalid toolchain lock schema_version")
    for plat, art in data["stage0_artifacts"].items():
        if len(art.get("sha256", "")) != 64:
            raise ValueError(f"invalid sha256 for platform {plat}")
    return data, digest


def detect_host_platform_key() -> str:
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    if sys_name == "linux" and machine in ("x86_64", "amd64"):
        return "linux-x86_64"
    if sys_name == "linux" and machine in ("aarch64", "arm64"):
        return "linux-aarch64"
    if sys_name == "darwin" and machine in ("arm64", "aarch64"):
        return "macos-arm64"
    if sys_name.startswith("win"):
        return "windows-x86_64"
    return f"{sys_name}-{machine}"


def build_isolated_execution_env(lock_data: dict[str, Any], branch_slug: str) -> dict[str, str]:
    safe_slug = branch_slug.replace("/", "-").replace("_", "-")
    cache_ns = f".keel-cache/{safe_slug}"
    if cache_ns in (".keel-cache", ".keel-cache/main", ""):
        raise ValueError(f"experimental run cannot share mainline cache namespace: {cache_ns}")
    env = dict(os.environ)
    for k, v in lock_data["deterministic_env"].items():
        env[k] = str(v)
    env["KOVA_CACHE_NAMESPACE"] = cache_ns
    return env


def probe_toolchain_environment(
    lock_path: Path,
    *,
    target_branch: str,
    artifact_tarball: Path | None = None,
    kova_binary: Path | None = None,
) -> dict[str, Any]:
    lock_data, lock_sha = load_toolchain_lock(lock_path)
    plat_key = detect_host_platform_key()
    expected_art = lock_data["stage0_artifacts"].get(plat_key)
    env = build_isolated_execution_env(lock_data, target_branch)

    artifact_verified = False
    artifact_sha: str | None = None
    if artifact_tarball is not None and artifact_tarball.is_file():
        artifact_sha = compute_sha256_file(artifact_tarball)
        if expected_art and artifact_sha != expected_art["sha256"]:
            raise ValueError(
                f"Stage-0 artifact SHA-256 mismatch for {plat_key}: expected {expected_art['sha256']}, got {artifact_sha}"
            )
        artifact_verified = True

    binary_mode = "offline_contract_oracle"
    binary_version: str | None = None
    if kova_binary is not None and kova_binary.is_file() and os.access(kova_binary, os.X_OK):
        proc = subprocess.run([str(kova_binary), "--version"], capture_output=True, text=True, timeout=10, env=env)
        if proc.returncode == 0:
            binary_mode = "native_compiler_binary"
            binary_version = proc.stdout.strip()

    declared_caps: set[str] = set()
    for caps in lock_data["experimental_branch_capabilities"].values():
        if target_branch == "exp/all-c0-c12-union":
            declared_caps.update(caps)
    if target_branch in lock_data["experimental_branch_capabilities"]:
        declared_caps.update(lock_data["experimental_branch_capabilities"][target_branch])

    return {
        "toolchain_lock_sha256": lock_sha,
        "host_platform": plat_key,
        "fixed_main_baseline_sha": lock_data["fixed_main_baseline_sha"],
        "stage0_expected_sha256": expected_art["sha256"] if expected_art else None,
        "artifact_tarball_verified": artifact_verified,
        "execution_mode": binary_mode,
        "binary_version": binary_version,
        "cache_namespace": env["KOVA_CACHE_NAMESPACE"],
        "available_capabilities": sorted(declared_caps),
    }
