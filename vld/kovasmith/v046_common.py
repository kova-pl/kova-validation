"""Shared compiler semver detection, isolated cache execution, and JSON diagnostic helpers for KovaSmith v0.4.6 suites (VLD-C12..VLD-C18)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any, Sequence

from vld.generator import SplitMix64
from vld.oracle import resolve_kova_binary
from vld.replay import FAILURE_BUNDLE_SCHEMA, FailureBundle, compute_failure_signature

_SEMVER_RE = re.compile(r"\bkova\s+(\d+)\.(\d+)\.(\d+)\b")


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rand_inclusive(rng: SplitMix64, lo: int, hi: int) -> int:
    span = hi - lo + 1
    return lo + int(rng.next_u64() % span)


def resolve_real_kova(kova_binary: Path | None) -> Path | None:
    if kova_binary == Path("__missing_kova__"):
        return None
    resolved = resolve_kova_binary(kova_binary)
    if resolved is not None and resolved.is_file():
        return resolved
    for candidate in sorted(Path("/tmp/kova-nightly").glob("*/bin/kova")):
        if candidate.is_file():
            return candidate
    which = shutil.which("kova")
    return Path(which) if which else None


def detect_kova_semver(kova_binary: Path | None) -> tuple[int, int, int] | None:
    if kova_binary is None or not kova_binary.is_file():
        return None
    try:
        proc = subprocess.run(
            [str(kova_binary), "--version"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    combined = f"{proc.stdout}\n{proc.stderr}"
    match = _SEMVER_RE.search(combined)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def format_semver(semver: tuple[int, int, int] | None) -> str:
    if semver is None:
        return "unknown"
    return f"{semver[0]}.{semver[1]}.{semver[2]}"


def is_kova_046_or_newer(semver: tuple[int, int, int] | None) -> bool:
    return semver is not None and semver >= (0, 4, 6)


def build_isolated_kova_env(
    cache_dir: Path,
    extra_env: dict[str, str] | None = None,
) -> dict[str, str]:
    cache_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["TZ"] = "UTC"
    env["XDG_CACHE_HOME"] = str(cache_dir / "xdg")
    env["KOVA_CACHE_DIR"] = str(cache_dir)
    env["KEEL_CACHE_DIR"] = str(cache_dir)
    env["KEEL_GLOBAL_CACHE_DIR"] = str(cache_dir)
    if extra_env:
        env.update(extra_env)
    return env


def run_kova(
    kova_binary: Path,
    subcommand: str,
    args: Sequence[str | Path],
    *,
    cwd: Path,
    cache_dir: Path,
    extra_env: dict[str, str] | None = None,
    timeout: float = 60.0,
    inject_global_cache_flag: bool = True,
) -> subprocess.CompletedProcess[str]:
    cmd: list[str] = [str(kova_binary), subcommand]
    if inject_global_cache_flag and subcommand in {"check", "build", "run", "test", "lint", "doc", "cache"}:
        cmd.extend(["--global-cache-dir", str(cache_dir)])
    cmd.extend(str(a) for a in args)
    env = build_isolated_kova_env(cache_dir, extra_env=extra_env)
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def parse_diagnostic_error_codes(stdout: str, stderr: str = "") -> list[str]:
    codes: list[str] = []
    stripped = stdout.strip()
    if stripped.startswith("{"):
        try:
            payload: dict[str, Any] = json.loads(stripped)
            for item in payload.get("diagnostics", []):
                if isinstance(item, dict) and item.get("severity") == "error":
                    code = item.get("code")
                    if isinstance(code, str):
                        codes.append(code)
            if codes:
                return codes
        except json.JSONDecodeError:
            pass
    for match in re.finditer(r"error\[(E\d{4})\]", f"{stdout}\n{stderr}"):
        codes.append(match.group(1))
    return codes


def make_v046_failure_bundle(
    *,
    suite: str,
    case_id: str,
    contract_id: str,
    reason: str,
    payload_dict: dict[str, Any],
    seed: int | None,
    toolchain_digest: str | None,
    oracles_used: Sequence[str],
) -> FailureBundle:
    raw = json.dumps(payload_dict, sort_keys=True).encode("utf-8")
    sig = compute_failure_signature(suite, "mismatch", "reject", reason)
    bundle_id = f"fb-{suite}-{case_id}-{sig[:12]}"
    return FailureBundle(
        schema_version=FAILURE_BUNDLE_SCHEMA,
        bundle_id=bundle_id,
        suite=suite,
        case_id=case_id,
        signature=sig,
        verdict="mismatch",
        outcome="reject",
        reason=reason,
        input_hex=raw.hex(),
        seed=seed,
        decision_log=(),
        contract_id=contract_id,
        toolchain_digest=toolchain_digest,
        oracles=tuple(oracles_used),
        replay_command=f"python3 -m vld replay --bundle bundles/{bundle_id}.json",
    )

import atexit
import tempfile

_SESSION_CACHE_DIR: Path | None = None


def get_shared_session_cache_dir() -> Path:
    global _SESSION_CACHE_DIR
    if _SESSION_CACHE_DIR is None or not _SESSION_CACHE_DIR.exists():
        td = tempfile.mkdtemp(prefix="vld-ks046-shared-cache-")
        _SESSION_CACHE_DIR = Path(td)
        atexit.register(lambda p=td: shutil.rmtree(p, ignore_errors=True))
    return _SESSION_CACHE_DIR
