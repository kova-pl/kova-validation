"""Differential tests of the SDK's public std.web ES2022 and async runtime."""

from __future__ import annotations

import json
import shutil
import subprocess
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from vld.comparator import Observation
from vld.generator import DecisionLog, GeneratedCase, SplitMix64
from vld.suites.stdlib_blackbox import BlackBoxSuite
from vld.toolchain_probe import compute_sha256_file, find_kova_sdk_root

TARGET = "kova-std-web"
ORACLE = "python-web-portable-model"
HARNESS = Path(__file__).resolve().parents[1] / "workers" / "kova_std_web_harness.mjs"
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


@contextmanager
def _target(compiler: Path):
    root = find_kova_sdk_root(compiler)
    if root is None:
        raise FileNotFoundError(f"SDK std directory unavailable for {compiler}")
    runtime = root / "std" / "web"
    modules = ("esm_runtime.mjs", "host_async_runtime.mjs")
    for module in modules:
        if not (runtime / module).is_file():
            raise FileNotFoundError(f"SDK std.web module unavailable: {runtime / module}")
    node = shutil.which("node")
    if node is None:
        raise FileNotFoundError("Node is required to run the std.web ES2022 runtime")
    version = subprocess.run([node, "--version"], capture_output=True, check=True, text=True, timeout=5)
    locks = {
        TARGET: {
            "language": "javascript", "underlying_impl": "std.web", "node_version": version.stdout.strip(),
            "source_sha256": compute_sha256_file(HARNESS),
            "module_digests": {module: compute_sha256_file(runtime / module) for module in modules},
        },
        ORACLE: {
            "language": "python", "underlying_impl": "python-web-portable-model",
            "source_sha256": compute_sha256_file(Path(__file__)),
        },
    }

    def observe(req: dict[str, Any]) -> Observation:
        proc = subprocess.run(
            [node, str(HARNESS), str(runtime)], input=json.dumps(req).encode("utf-8"),
            capture_output=True, timeout=10,
        )
        if proc.returncode != 0:
            return Observation(TARGET, "infra_error", detail=proc.stderr.decode("utf-8", errors="replace"))
        result = json.loads(proc.stdout)
        if "trap" in result:
            return Observation(TARGET, "reject", error_category=result["trap"])
        return Observation(TARGET, "ok", value=result["value"])

    yield observe, locks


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
