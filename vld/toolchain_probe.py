"""VLD-F03 (KOV-1069): Toolchain Artifact SHA-256 Resolver, Capability Probe & Environment Lock."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

VALID_BUILD_CHANNELS = frozenset(
    {"local", "pr", "main", "nightly", "release", "instrumented"}
)


def find_kova_sdk_root(binary: Path) -> Path | None:
    """Find the SDK beside an installed bin directory or above a build directory."""
    resolved = binary.resolve()
    candidates = (*resolved.parents[:3], resolved.parent.parent / "share" / "kova")
    return next((root for root in candidates if (root / "std").is_dir()), None)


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


@dataclass(frozen=True)
class BuildDescriptor:
    channel: str
    digest: str | None
    commit: str | None
    target: str
    backend: str
    abi: str
    stdlib: str
    features: tuple[str, ...] = ()
    instrumentation: tuple[str, ...] = ()
    binary_path: str | None = None
    binary_version: str | None = None
    validation_sha: str | None = None
    environment: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "kova.vld.build_descriptor.v1",
            "channel": self.channel,
            "digest": self.digest,
            "commit": self.commit,
            "target": self.target,
            "backend": self.backend,
            "abi": self.abi,
            "stdlib": self.stdlib,
            "features": list(self.features),
            "instrumentation": list(self.instrumentation),
            "binary_path": self.binary_path,
            "binary_version": self.binary_version,
            "validation_sha": self.validation_sha,
            "environment": dict(self.environment),
        }


def _detect_git_sha(repo_root: Path) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0:
            return proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def resolve_build_descriptor(
    *,
    channel: str = "nightly",
    kova_binary: Path | None = None,
    expected_digest: str | None = None,
    repo_root: Path | None = None,
    require_binary: bool = False,
    probe_binary: bool = True,
) -> tuple[BuildDescriptor, dict[str, str]]:
    """Resolve a live or offline Kova build descriptor with fail-closed digest checking and explicit skip reasons."""
    if channel not in VALID_BUILD_CHANNELS:
        raise ValueError(f"unsupported build channel: {channel!r}")

    target = detect_host_platform_key()
    env_lock = {
        "os": platform.system(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "LC_ALL": os.environ.get("LC_ALL", "C"),
        "TZ": os.environ.get("TZ", "UTC"),
    }
    validation_sha = _detect_git_sha(repo_root or Path.cwd())

    resolved_bin: Path | None = kova_binary if probe_binary else None
    if resolved_bin is None and probe_binary:
        found = shutil.which("kova")
        if found:
            resolved_bin = Path(found)

    skip_reasons: dict[str, str] = {}
    if resolved_bin is None or not resolved_bin.is_file():
        if require_binary:
            raise FileNotFoundError("kova binary not found (fail-closed)")
        skip_reasons["native_kova_execution"] = "kova binary not installed in current environment"
        return (
            BuildDescriptor(
                channel=channel,
                digest=None,
                commit=None,
                target=target,
                backend="unknown",
                abi="unknown",
                stdlib="unknown",
                validation_sha=validation_sha,
                environment=env_lock,
            ),
            skip_reasons,
        )

    resolved_bin = resolved_bin.resolve()
    if not os.access(resolved_bin, os.X_OK):
        raise PermissionError(f"kova binary is not executable: {resolved_bin}")

    digest = compute_sha256_file(resolved_bin)
    if expected_digest is not None and digest != expected_digest:
        raise ValueError(
            f"kova binary SHA-256 mismatch (fail-closed): expected {expected_digest}, got {digest}"
        )

    proc = subprocess.run(
        [str(resolved_bin), "--version"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"kova --version failed (rc={proc.returncode}): {proc.stderr.strip()}")

    version_str = (proc.stdout or proc.stderr).strip()
    if not version_str:
        raise RuntimeError("kova --version returned no version")
    features = ("cli_run", "cli_test", "std.json", "std.collections", "std.compress")
    return (
        BuildDescriptor(
            channel=channel,
            digest=digest,
            commit=None,
            target=target,
            backend="llvm",
            abi="native",
            stdlib="bundled",
            features=features,
            instrumentation=("sanitizer",) if channel == "instrumented" else (),
            binary_path=str(resolved_bin),
            binary_version=version_str,
            validation_sha=validation_sha,
            environment=env_lock,
        ),
        skip_reasons,
    )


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
    binary_sha256: str | None = None
    skip_reasons: dict[str, str] = {}
    if kova_binary is not None and kova_binary.is_file() and os.access(kova_binary, os.X_OK):
        proc = subprocess.run([str(kova_binary), "--version"], capture_output=True, text=True, timeout=10, env=env)
        if proc.returncode == 0:
            binary_mode = "native_compiler_binary"
            binary_version = proc.stdout.strip()
            binary_sha256 = compute_sha256_file(kova_binary)
        else:
            skip_reasons["native_compiler_binary"] = f"kova --version exited {proc.returncode}"
    else:
        skip_reasons["native_compiler_binary"] = "kova binary not provided or not executable"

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
        "binary_sha256": binary_sha256,
        "cache_namespace": env["KOVA_CACHE_NAMESPACE"],
        "available_capabilities": sorted(declared_caps),
        "skip_reasons": skip_reasons,
    }
