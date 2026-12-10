"""Capture and verify evidence from a pinned driver-tck run."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from time import time
from typing import Any

from vld.toolchain_probe import compute_sha256_file, find_kova_sdk_root

RECORD_SCHEMA = "kova.vld.driver_tck_run.v1"
_RUN_ID = re.compile(r"(\d{8}T\d{6})-[0-9a-f]{12}")
_RUNNERS = ("keel", "go")


def load_driver_tck_catalog(repo_root: Path) -> dict[str, Any]:
    path = repo_root / "suites/http_wire/driver_tck_catalog.v1.json"
    return json.loads(path.read_bytes())


def _json_object(raw: bytes) -> dict[str, Any]:
    result = json.loads(raw)
    if not isinstance(result, dict):
        raise ValueError("driver-tck evidence must be a JSON object")
    return result


def _artifact_path(root: Path, value: str, *, under: Path) -> Path:
    path = Path(value)
    resolved = (root / path).resolve()
    if path.is_absolute() or ".." in path.parts or not resolved.is_relative_to(under):
        raise ValueError(f"driver-tck artifact escapes its run location: {value}")
    return resolved


def _artifact_digests(root: Path, doc: dict[str, Any]) -> dict[str, str]:
    digests: dict[str, str] = {}
    for scenario in doc["scenarios"]:
        case = scenario["scenario_id"]
        case_dir = root / case
        for kind, value in scenario["artifacts"].items():
            under = root / "build" if kind == "build_dir" else case_dir
            path = _artifact_path(root, value, under=under)
            if kind in ("build_dir", "scenario_dir"):
                if path != under or not path.is_dir():
                    raise ValueError(f"missing or mismatched driver-tck directory: {value}")
            elif not path.is_file() or path.stat().st_size == 0:
                raise ValueError(f"missing or empty driver-tck artifact: {value}")
            elif value not in digests:
                digests[value] = compute_sha256_file(path)

    for runner in _RUNNERS:
        for name in (f"{runner}-runner", f"{runner}.command.json", f"{runner}.capabilities.stdout"):
            value = f"build/{name}"
            path = _artifact_path(root, value, under=root / "build")
            if path.is_file() and path.stat().st_size:
                digests[value] = compute_sha256_file(path)
    return digests


def has_runner_observation(
    scenario: dict[str, Any], root: Path, digests: dict[str, str], runner: str,
) -> bool:
    artifacts = scenario["artifacts"]
    if f"build/{runner}-runner" not in digests or f"build/{runner}.command.json" not in digests:
        return False
    if scenario["tier"] == "soak":
        rss = artifacts.get("rss")
        if rss not in digests:
            return False
        samples = _read_observation(root, rss, digests).get("rss_kb_after")
        return isinstance(samples, list) and len(samples) >= 2 and all(
            isinstance(sample, dict) and isinstance(sample.get(runner), list) and sample[runner]
            and all(type(size) is int and size > 0 for size in sample[runner])
            for sample in samples
        )
    result = artifacts.get(f"{runner}_result")
    if result in digests:
        data = _read_observation(root, result, digests)
        if (
            data.get("schema_version") == "1.0"
            and data.get("runner") == runner
            and data.get("scenario_id") == scenario["scenario_id"]
            and data.get("protocol") == scenario["protocol"]
            and data.get("status") == "completed"
            and isinstance(data.get("steps"), list) and data["steps"]
        ):
            return True
    audit = artifacts.get("keel_server_audit")
    if runner == "keel" and scenario["tier"] == "crosstalk" and audit in digests:
        data = _read_observation(root, audit, digests)
        if data.get("supported") is True and type(data.get("fd_after")) is int and data["fd_after"] >= 0:
            return True
    return False


def _read_observation(root: Path, value: str, digests: dict[str, str]) -> dict[str, Any]:
    raw = (root / value).read_bytes()
    if hashlib.sha256(raw).hexdigest() != digests[value]:
        raise ValueError(f"driver-tck artifact changed during verification: {value}")
    return _json_object(raw)


def verify_driver_tck_evidence(
    repo_root: Path, report_path: Path, record_path: Path | None, doc: dict[str, Any], raw: bytes,
) -> dict[str, Any]:
    if record_path is None:
        raise ValueError("driver-tck report requires a trusted producer run record")
    root = report_path.resolve().parent
    record_path = record_path.resolve()
    if record_path.is_relative_to(root):
        raise ValueError("trusted driver-tck run record must be kept outside the artifact directory")
    record = _json_object(record_path.read_bytes())
    catalog = load_driver_tck_catalog(repo_root)
    if record.get("schema_version") != RECORD_SCHEMA:
        raise ValueError("invalid driver-tck run record schema")
    if record.get("repository") != catalog["repository"] or record.get("revision") != catalog["revision"]:
        raise ValueError("driver-tck producer revision does not match the pinned catalog")
    if not re.fullmatch(r"[0-9a-f]{64}", str(record.get("compiler_sha256", ""))):
        raise ValueError("invalid driver-tck producer compiler digest")
    match = _RUN_ID.fullmatch(doc["run_id"])
    if match is None or record.get("run_id") != doc["run_id"]:
        raise ValueError("invalid or mismatched driver-tck run ID")
    timestamp = datetime.strptime(match[1], "%Y%m%dT%H%M%S").replace(tzinfo=timezone.utc).timestamp()
    start, end = record.get("started_at_unix"), record.get("finished_at_unix")
    if type(start) is not int or type(end) is not int or not start <= timestamp <= end <= time() + 1:
        raise ValueError("driver-tck run ID is outside the recorded run interval")
    if hashlib.sha256(raw).hexdigest() != record.get("report_sha256"):
        raise ValueError("driver-tck report digest does not match the run record")
    actual_digests = _artifact_digests(root, doc)
    if actual_digests != record.get("artifact_sha256"):
        raise ValueError("driver-tck artifact digests do not match the run record")
    if not any(
        has_runner_observation(scenario, root, actual_digests, runner)
        for scenario in doc["scenarios"] if scenario["status"] != "skipped" for runner in _RUNNERS
    ):
        raise ValueError("driver-tck run has no verified runner observations")
    return record


def _checkout_revision(checkout: Path) -> str:
    def git(*args: str) -> str:
        proc = subprocess.run(["git", "-C", str(checkout), *args], capture_output=True, text=True, check=True)
        return proc.stdout.strip()

    if Path(git("rev-parse", "--show-toplevel")).resolve() != checkout or git("status", "--porcelain", "--untracked-files=all"):
        raise ValueError("driver-tck producer requires a clean checkout")
    return git("rev-parse", "HEAD")


def _http_target(checkout: Path, sdk: Path, compiler: Path) -> dict[str, Any]:
    # The pinned TCK supports unbound optional drivers. Keep its HTTP, PG and
    # Redis bindings and omit the adapters outside the HTTP scenario selection.
    targets = _json_object((checkout / "tck.targets.json").read_bytes())
    binding = targets["targets"]["keel-x"]
    return {
        "schema_version": targets["schema_version"], "default": "keel-x",
        "targets": {"keel-x": {
            **binding, "keel_root": str(sdk), "keelc": str(compiler),
            "keel_runner": str(checkout / binding["keel_runner"]),
            "go_runner": str(checkout / binding["go_runner"]),
            "driver_packages": {name: binding["driver_packages"][name] for name in ("http", "pg", "redis")},
        }},
    }


def run_pinned_driver_tck(
    repo_root: Path, *, checkout: Path, run_dir: Path, record_path: Path, compiler: Path,
    protocol: str, driver_target: str,
) -> int:
    catalog = load_driver_tck_catalog(repo_root)
    checkout, run_dir, record_path, compiler = (p.resolve() for p in (checkout, run_dir, record_path, compiler))
    revision = _checkout_revision(checkout)
    if revision != catalog["revision"]:
        raise ValueError("driver-tck producer revision does not match the pinned catalog")
    if run_dir.exists() or record_path.exists() or record_path.is_relative_to(run_dir):
        raise ValueError("driver-tck requires a fresh run directory and a separate fresh record path")
    sdk = find_kova_sdk_root(compiler)
    if sdk is None:
        raise ValueError("driver-tck requires the Kova SDK alongside the compiler")
    compiler_sha = compute_sha256_file(compiler)
    env = os.environ.copy()
    for var in ("PYTHONPATH", "TCK_TARGETS_FILE", "TCK_KEEL_RUNNER", "TCK_GO_RUNNER", "TCK_KEEL_DATA_ROOT"):
        env.pop(var, None)
    env["TCK_KEEL_ROOT"] = str(sdk)
    command = [
        sys.executable, "-m", "tck", "run", "--protocol", protocol, "--runner", "both",
        "--driver-target", driver_target, "--keelc", str(compiler),
        "--format", "text", "--artifacts-dir", str(run_dir),
    ]
    binding_sha = None
    with tempfile.TemporaryDirectory(prefix="vld-tck-binding-") as directory:
        if protocol == "http" and driver_target == "keel-x":
            target_config = Path(directory) / "tck.targets.json"
            target_config.write_text(json.dumps(_http_target(checkout, sdk, compiler), sort_keys=True), encoding="utf-8")
            binding_sha = compute_sha256_file(target_config)
            env["TCK_TARGETS_FILE"] = str(target_config)
        start = int(time())
        proc = subprocess.run(command, cwd=checkout, env=env)
        end = int(time())
    report = run_dir / "report.json"
    if not report.is_file():
        raise RuntimeError(f"driver-tck did not produce a report (exit {proc.returncode})")
    if _checkout_revision(checkout) != revision or compute_sha256_file(compiler) != compiler_sha:
        raise RuntimeError("driver-tck producer or Kova compiler changed during the run")
    raw = report.read_bytes()
    doc = _json_object(raw)
    if doc["exit_code"] != proc.returncode or doc["artifacts_dir"] != str(run_dir):
        raise ValueError("driver-tck report does not describe the completed producer invocation")
    record = {
        "schema_version": RECORD_SCHEMA,
        "repository": catalog["repository"],
        "revision": revision,
        "compiler_sha256": compiler_sha,
        "target_binding_sha256": binding_sha,
        "started_at_unix": start,
        "finished_at_unix": end,
        "run_id": doc["run_id"],
        "report_sha256": hashlib.sha256(raw).hexdigest(),
        "artifact_sha256": _artifact_digests(run_dir, doc),
    }
    record_path.parent.mkdir(parents=True, exist_ok=True)
    with record_path.open("x", encoding="utf-8") as out:
        json.dump(record, out, indent=2, sort_keys=True)
        out.write("\n")
    return proc.returncode
