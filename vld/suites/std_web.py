"""Differential tests of the SDK's public std.web ES2022 and async runtime."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any

from vld.comparator import Observation
from vld.generator import DecisionLog, GeneratedCase, SplitMix64
from vld.oracle import resolve_kova_binary
from vld.suites.stdlib_blackbox import BlackBoxSuite
from vld.toolchain_probe import compute_sha256_file, find_kova_sdk_root

TARGET = "kova-std-web"
SDK_TARGET = "sdk-std-web"
ORACLE = "python-web-portable-model"
HARNESS = Path(__file__).resolve().parents[1] / "workers" / "kova_std_web_harness.mjs"
PROBE = HARNESS.with_name("kova_std_web_probe.kova")
_WASM_PROBE = """
const { readFileSync } = require("node:fs");
WebAssembly.instantiate(readFileSync(process.argv[1]), {}).then(({instance}) => {
  process.stdout.write(instance.exports.vld_web_add(9007199254740992n, 1n).toString());
});
"""
I64_MIN = -(1 << 63)
I64_MAX = (1 << 63) - 1
EXITS = ("normal", "error", "cancel")


def _reject(category: str) -> Observation:
    return Observation(ORACLE, "reject", error_category=category)


def _reference(req: dict[str, Any]) -> Observation:
    operation = req["op"]
    if operation in ("add", "div"):
        a, b = int(req["a"]), int(req["b"])
        if operation == "add":
            computed = a + b
        else:
            if b == 0:
                return _reject("divide_by_zero")
            computed = abs(a) // abs(b)
            if (a < 0) != (b < 0):
                computed = -computed
        if not I64_MIN <= computed <= I64_MAX:
            return _reject("integer_overflow")
        value = str(computed)
    elif operation == "slice":
        encoded = req["text"].encode("utf-8")
        start, end = req["start"], req["end"]
        if not 0 <= start <= end <= len(encoded):
            return _reject("bounds_out_of_range")
        try:
            encoded[:start].decode("utf-8")
            value = encoded[start:end].decode("utf-8")
        except UnicodeDecodeError:
            return _reject("invalid_utf8_char_boundary")
    elif operation == "clone":
        value = req["values"]
    elif operation == "scope":
        exit_kind = {"normal": "NormalOk", "error": "ResultErr", "cancel": "CancelledAbort"}[req["exit"]]
        value = {
            "exit": exit_kind,
            "cleanups": ["last", "first"] if exit_kind == "NormalOk" else ["last", "error", "first"],
            "value": req["value"] + (exit_kind == "NormalOk"),
            "suppressed": int(exit_kind == "CancelledAbort"),
        }
    else:
        raise ValueError(f"unknown web operation: {operation}")
    return Observation(ORACLE, "ok", value=value)


def _generate(seed: int, index: int) -> GeneratedCase:
    rng = SplitMix64(seed ^ ((index + 1) * 0x9E3779B97F4A7C15))
    log = DecisionLog()
    operation = ("add", "div", "slice", "clone", "scope")[log.draw(rng, 5)]
    req: dict[str, Any] = {"op": operation}
    if operation in ("add", "div"):
        numbers = (I64_MIN, I64_MAX, -1, 0, 1, log.draw(rng, 1000) - 500)
        req.update(a=str(numbers[log.draw(rng, len(numbers))]), b=str(numbers[log.draw(rng, len(numbers))]))
    elif operation == "slice":
        chars = ("a", "é", "界", "🍵")
        text = "".join(chars[log.draw(rng, len(chars))] for _ in range(log.draw(rng, 8)))
        bounds = len(text.encode("utf-8")) + 3
        req.update(text=text, start=log.draw(rng, bounds) - 1, end=log.draw(rng, bounds) - 1)
    elif operation == "clone":
        req["values"] = [log.draw(rng, 100) for _ in range(log.draw(rng, 8))]
    else:
        req.update(exit=EXITS[log.draw(rng, len(EXITS))], value=log.draw(rng, 100))
    return GeneratedCase(
        f"fuzz-web-{seed}-{index}", seed, index, "edge",
        json.dumps(req, ensure_ascii=False).encode("utf-8"), tuple(log.decisions),
    )


def resolve_web_sdk(compiler: Path | None) -> Path:
    binary = resolve_kova_binary(compiler)
    root = find_kova_sdk_root(binary) if binary else None
    if root is None:
        raise FileNotFoundError("std.web SDK unavailable. Provide --sdk-root or an installed Kova toolchain")
    return root


def _compile_probe(compiler: Path, node: Path) -> dict[str, str]:
    compiler_sha = compute_sha256_file(compiler)
    with tempfile.TemporaryDirectory(prefix="vld-web-wasm-") as directory:
        work = Path(directory)
        source = work / PROBE.name
        source.write_bytes(PROBE.read_bytes())
        artifact = work / "web.wasm"
        proc = subprocess.run(
            [str(compiler), "build", str(source), "--target=wasm32-unknown-unknown",
             "--global-cache-dir", str(work / "cache"), "-o", str(artifact)],
            cwd=work, capture_output=True, text=True, timeout=90,
        )
        if proc.returncode != 0 or not artifact.is_file():
            raise RuntimeError(f"Kova std.web WebAssembly probe build failed: {proc.stderr.strip()}")
        run = subprocess.run([str(node), "-e", _WASM_PROBE, str(artifact)], capture_output=True, text=True, timeout=10)
        if run.returncode != 0 or run.stdout != "9007199254740993":
            raise RuntimeError(f"Kova std.web WebAssembly probe failed: {run.stderr.strip() or run.stdout!r}")
        if compute_sha256_file(compiler) != compiler_sha:
            raise RuntimeError("Kova compiler changed during the std.web probe")
        return {"kind": "wasm32_i64_probe", "compiler_sha256": compiler_sha,
                "source_sha256": compute_sha256_file(source), "artifact_sha256": compute_sha256_file(artifact)}


@contextmanager
def _web_target(root: Path, target_id: str, compiler: Path | None = None):
    runtime = root / "std" / "web"
    modules = ("esm_runtime.mjs", "host_async_runtime.mjs")
    for module in modules:
        if not (runtime / module).is_file():
            raise FileNotFoundError(f"SDK std.web module unavailable: {runtime / module}")
    node_path = shutil.which("node")
    if node_path is None:
        raise FileNotFoundError("Node is required to run the std.web ES2022 runtime")
    node = Path(node_path).resolve()
    version = subprocess.run([str(node), "--version"], capture_output=True, text=True, timeout=5)
    if version.returncode != 0 or not version.stdout.strip():
        raise RuntimeError("Cannot resolve the std.web Node runtime version")
    provenance = {
        "kind": "sdk_runtime",
        "node_version": version.stdout.strip(),
        "node_sha256": compute_sha256_file(node),
        "harness_sha256": compute_sha256_file(HARNESS),
        "module_sha256": {module: compute_sha256_file(runtime / module) for module in modules},
    }
    locks = {
        target_id: {
            "language": "javascript", "underlying_impl": "std.web", "runtime": provenance,
        },
        ORACLE: {
            "language": "python", "underlying_impl": "python-web-portable-model",
            "source_sha256": compute_sha256_file(Path(__file__)),
        },
    }
    if compiler is not None:
        locks[target_id]["build"] = _compile_probe(compiler, node)

    def observe(req: dict[str, Any]) -> Observation:
        proc = subprocess.run(
            [str(node), str(HARNESS), str(runtime)], input=json.dumps(req).encode("utf-8"),
            capture_output=True, timeout=10,
        )
        if proc.returncode != 0:
            return Observation(target_id, "infra_error", detail=proc.stderr.decode("utf-8", errors="replace"))
        result = json.loads(proc.stdout)
        if "trap" in result:
            return Observation(target_id, "reject", error_category=result["trap"])
        return Observation(target_id, "ok", value=result["value"])

    yield observe, locks
    paths = {node: provenance["node_sha256"], HARNESS: provenance["harness_sha256"]}
    paths.update({runtime / name: digest for name, digest in provenance["module_sha256"].items()})
    if any(compute_sha256_file(path) != digest for path, digest in paths.items()):
        raise RuntimeError("Node or the SDK runtime changed during the std.web run")


def _target(compiler: Path):
    return _web_target(resolve_web_sdk(compiler), TARGET, compiler)


def _sdk_target(location: Path):
    return _web_target(location if location.is_dir() else resolve_web_sdk(location), SDK_TARGET)


WEB_SUITE = BlackBoxSuite(
    "std_web", TARGET, ORACLE, "web-portable-profile.v1",
    (
        ("web-exact-i64", {"op": "add", "a": "9007199254740992", "b": "1"}),
        ("web-i64-overflow", {"op": "add", "a": str(I64_MAX), "b": "1"}),
        ("web-truncate-div", {"op": "div", "a": "-10", "b": "3"}),
        ("web-divide-by-zero", {"op": "div", "a": "1", "b": "0"}),
        ("web-divide-overflow", {"op": "div", "a": str(I64_MIN), "b": "-1"}),
        ("web-utf8-slice", {"op": "slice", "text": "A🍵é", "start": 1, "end": 5}),
        ("web-utf8-invalid-boundary", {"op": "slice", "text": "A🍵é", "start": 2, "end": 5}),
        ("web-utf8-out-of-bounds", {"op": "slice", "text": "é", "start": 0, "end": 3}),
        ("web-mvs-clone", {"op": "clone", "values": [1, 2, 3]}),
        ("web-normal-cleanup", {"op": "scope", "exit": "normal", "value": 1}),
        ("web-error-cleanup", {"op": "scope", "exit": "error", "value": 1}),
        ("web-cancel-late-write", {"op": "scope", "exit": "cancel", "value": 1}),
    ),
    _generate, _reference, _target,
)
WEB_RUNTIME_SUITE = replace(WEB_SUITE, target_id=SDK_TARGET, target_context=_sdk_target)
