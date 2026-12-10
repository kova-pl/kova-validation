"""VLD-S15 (KOV-1107): Cache LRU-TTL, IO Stream & Sandboxed Filesystem State-Machine Reference Suite."""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tempfile
from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable

from vld.comparator import ComparisonVerdict, Observation, arbitrate_oracles
from vld.corpus import CorpusCAS
from vld.generator import DecisionLog, GeneratedCase, SplitMix64
from vld.oracle import (
    OracleDescriptor,
    OracleRegistry,
    execute_json_worker,
    resolve_kova_binary,
)
from vld.replay import (
    FAILURE_BUNDLE_SCHEMA,
    FailureBundle,
    compute_failure_signature,
)
from vld.suites.json_pilot import PilotRunReport
from vld.worker import IsolatedWorkerClient

CACHE_IO_FS_CONTRACT_ID = "contract.cache_io_fs.lru_ttl_stream_and_sandbox_osfs.v1"


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _valid_confined_rel_path(path: str) -> bool:
    if not path or path.startswith("/") or "\x00" in path:
        return False
    parts = path.split("/")
    return not any(p == ".." for p in parts)


def _norm_rel_parts(path: str) -> tuple[str, ...]:
    return tuple(p for p in path.split("/") if p and p != ".")


def eval_pure_vfs_cache_model(
    raw_req: bytes,
    *,
    oracle_id: str = "pure-python-vfs-cache-model",
    fault_mode: str = "none",
) -> Observation:
    try:
        req = json.loads(raw_req.decode("utf-8"))
        domain = str(req["domain"])
        capacity = int(req.get("capacity", 0))
        initial = str(req.get("initial", ""))
        limit = int(req.get("limit", 0))
        steps = list(req.get("steps") or [])
    except Exception:
        return Observation(oracle_id, "reject", error_category="bad_request")

    trace: list[str] = []

    if domain == "cache_lru_ttl":
        cap = max(0, capacity)
        # OrderedDict from LRU (front) -> MRU (back): key -> (val, inserted_ns, ttl_ns)
        entries: OrderedDict[str, tuple[str, int, int]] = OrderedDict()
        hits = 0
        misses = 0
        evictions = 0

        def sweep(now_ns: int) -> None:
            nonlocal evictions
            expired = [k for k, (_v, ins, ttl) in entries.items() if (now_ns - ins) >= ttl]
            for k in expired:
                del entries[k]
                if fault_mode == "count_ttl_expiry_as_eviction":
                    evictions += 1

        for st in steps:
            op = str(st.get("op", ""))
            k = str(st.get("k", ""))
            v = str(st.get("v", ""))
            now_ns = int(st.get("now", 0))
            ttl_ns = int(st.get("ttl", 0))
            if op == "put":
                sweep(now_ns)
                if ttl_ns <= 0:
                    entries.pop(k, None)
                elif cap > 0:
                    if k in entries:
                        del entries[k]
                        entries[k] = (v, now_ns, ttl_ns)
                    else:
                        if len(entries) == cap:
                            entries.popitem(last=False)
                            evictions += 1
                        entries[k] = (v, now_ns, ttl_ns)
                res = "ok"
            elif op == "get":
                sweep(now_ns)
                if k not in entries:
                    misses += 1
                    res = "miss"
                else:
                    val, ins, ttl = entries[k]
                    if fault_mode != "no_mru_promote_on_get":
                        entries.move_to_end(k, last=True)
                    hits += 1
                    res = f"hit:{val}"
            else:
                return Observation(oracle_id, "reject", error_category="unknown_cache_op")
            trace.append(f"{res}|len={len(entries)}|h={hits}|m={misses}|ev={evictions}")
        return Observation(oracle_id, "ok", value={"trace": trace})

    if domain == "io_stream":
        buf = initial.encode("utf-8")
        cursor = 0
        w_buf = bytearray()
        for st in steps:
            op = str(st.get("op", ""))
            n_val = int(st.get("n", 0))
            s_val = str(st.get("s", ""))
            if op == "read":
                if n_val < 0:
                    res = "err:invalid_input"
                else:
                    avail = len(buf) - cursor
                    cnt = min(n_val, avail)
                    chunk = buf[cursor : cursor + cnt]
                    cursor += cnt
                    w_buf.extend(chunk)
                    res = f"read:{cnt}:{chunk.decode('utf-8')}"
            elif op == "reset":
                cursor = 0
                res = "reset"
            elif op == "clear_writer":
                w_buf.clear()
                res = "cleared"
            elif op == "write":
                sb = s_val.encode("utf-8")
                w_buf.extend(sb)
                res = f"wrote:{len(sb)}"
            else:
                return Observation(oracle_id, "reject", error_category="unknown_io_op")
            trace.append(f"{res}|pos={cursor}|rem={len(buf) - cursor}|w={w_buf.decode('utf-8')}")
        return Observation(oracle_id, "ok", value={"trace": trace})

    if domain == "io_limited":
        buf = initial.encode("utf-8")
        cursor = 0
        rem_lim = max(0, limit)
        for st in steps:
            n_val = int(st.get("n", 0))
            if n_val < 0:
                res = "err:invalid_input"
            elif rem_lim == 0:
                res = "read:0:"
            else:
                allowed = min(n_val, rem_lim)
                avail = len(buf) - cursor
                cnt = min(allowed, avail)
                chunk = buf[cursor : cursor + cnt]
                cursor += cnt
                rem_lim -= cnt
                res = f"read:{cnt}:{chunk.decode('utf-8')}"
            trace.append(f"{res}|lrem={rem_lim}")
        return Observation(oracle_id, "ok", value={"trace": trace})

    if domain == "sandbox_osfs":
        dirs: set[tuple[str, ...]] = {()}
        files: dict[tuple[str, ...], str] = {}
        for st in steps:
            op = str(st.get("op", ""))
            p = str(st.get("p", ""))
            c = str(st.get("c", ""))
            mx = int(st.get("max", 0))

            if op in ("exists", "is_file", "is_dir"):
                if not _valid_confined_rel_path(p):
                    trace.append("bool:false")
                    continue
                pts = _norm_rel_parts(p)
                if op == "exists":
                    hit = pts in files or pts in dirs
                elif op == "is_file":
                    hit = pts in files
                else:
                    hit = pts in dirs
                trace.append("bool:true" if hit else "bool:false")
                continue

            if not _valid_confined_rel_path(p):
                trace.append("err:permission_denied")
                continue
            pts = _norm_rel_parts(p)
            if not pts:
                trace.append("err:permission_denied")
                continue

            if op == "mkdir_all":
                conflict = False
                for i in range(1, len(pts) + 1):
                    if pts[:i] in files:
                        conflict = True
                        break
                if conflict:
                    trace.append("err:other")
                else:
                    for i in range(1, len(pts) + 1):
                        dirs.add(pts[:i])
                    trace.append("ok")
            elif op == "write_atomic":
                parent = pts[:-1]
                if parent not in dirs or pts in dirs:
                    trace.append("err:not_found" if parent not in dirs else "err:other")
                else:
                    files[pts] = c
                    trace.append("ok")
            elif op == "read_str":
                if mx < 0:
                    trace.append("err:limit_exceeded")
                elif pts not in files:
                    trace.append("err:not_found" if pts not in dirs else "err:other")
                else:
                    val = files[pts]
                    if len(val.encode("utf-8")) > mx:
                        trace.append("err:limit_exceeded")
                    else:
                        trace.append(f"ok:{val}")
            elif op == "remove":
                if pts in files:
                    del files[pts]
                    trace.append("ok")
                elif pts in dirs:
                    has_children = any(len(k) > len(pts) and k[: len(pts)] == pts for k in list(files) + list(dirs))
                    if has_children:
                        trace.append("err:other")
                    else:
                        dirs.remove(pts)
                        trace.append("ok")
                else:
                    trace.append("err:not_found")
            else:
                return Observation(oracle_id, "reject", error_category="unknown_fs_op")
        return Observation(oracle_id, "ok", value={"trace": trace})

    return Observation(oracle_id, "reject", error_category="unknown_domain")


def minimize_state_machine_trace(
    raw_req: bytes,
    classify: Callable[[bytes], str | None],
    *,
    target_signature: str,
) -> bytes:
    """Delta-minimize the steps array of a state-machine request while preserving failure signature."""
    try:
        req = json.loads(raw_req.decode("utf-8"))
        steps = list(req.get("steps") or [])
    except Exception:
        return raw_req
    if len(steps) <= 1:
        return raw_req

    granularity = 2
    while len(steps) >= 2:
        chunk_len = max(1, len(steps) // granularity)
        reduced = False
        idx = 0
        while idx < len(steps):
            candidate_steps = steps[:idx] + steps[idx + chunk_len :]
            if candidate_steps:
                cand_req = dict(req)
                cand_req["steps"] = candidate_steps
                cand_bytes = json.dumps(cand_req, sort_keys=True, ensure_ascii=False).encode("utf-8")
                if classify(cand_bytes) == target_signature:
                    steps = candidate_steps
                    granularity = max(2, granularity - 1)
                    reduced = True
                    break
            idx += chunk_len
        if not reduced:
            if granularity >= len(steps):
                break
            granularity = min(len(steps), granularity * 2)

    out_req = dict(req)
    out_req["steps"] = steps
    return json.dumps(out_req, sort_keys=True, ensure_ascii=False).encode("utf-8")


def generate_cache_io_fs_case(
    seed: int,
    index: int,
    *,
    replay_decisions: list[int] | None = None,
) -> GeneratedCase:
    rng = SplitMix64(seed ^ ((index + 1) * 0x9E3779B97F4A7C15))
    log = DecisionLog.for_replay(replay_decisions) if replay_decisions is not None else DecisionLog()
    dom_idx = log.draw(rng, 3)
    if dom_idx == 0:
        cap = log.draw(rng, 4)
        keys = ("k0", "k1", "k2", "k3")
        steps: list[dict[str, Any]] = []
        now = 100
        for _ in range(6 + log.draw(rng, 5)):
            now += 10 * (1 + log.draw(rng, 4))
            if log.draw(rng, 2) == 0:
                ttls = (0, 25, 80, 300)
                steps.append({
                    "op": "put",
                    "k": keys[log.draw(rng, len(keys))],
                    "v": f"v{log.draw(rng, 10)}",
                    "now": now,
                    "ttl": ttls[log.draw(rng, len(ttls))],
                })
            else:
                steps.append({
                    "op": "get",
                    "k": keys[log.draw(rng, len(keys))],
                    "v": "",
                    "now": now,
                    "ttl": 0,
                })
        payload = {"domain": "cache_lru_ttl", "capacity": cap, "initial": "", "limit": 0, "steps": steps}
    elif dom_idx == 1:
        steps = []
        for _ in range(5):
            kind = log.draw(rng, 4)
            if kind in (0, 1):
                steps.append({"op": "read", "n": 1 + log.draw(rng, 5), "s": ""})
            elif kind == 2:
                steps.append({"op": "reset", "n": 0, "s": ""})
            else:
                steps.append({"op": "write", "n": 0, "s": "xy"})
        payload = {"domain": "io_stream", "capacity": 0, "initial": "stream_bytes_123", "limit": 0, "steps": steps}
    else:
        paths = ("a/f1.txt", "a/f2.txt", "../escape.txt", "/abs.txt")
        steps = [{"op": "mkdir_all", "p": "a", "c": "", "max": 0}]
        for _ in range(5):
            p = paths[log.draw(rng, len(paths))]
            act = log.draw(rng, 3)
            if act == 0:
                steps.append({"op": "write_atomic", "p": p, "c": "payload", "max": 0})
            elif act == 1:
                steps.append({"op": "read_str", "p": p, "c": "", "max": 4 + log.draw(rng, 16)})
            else:
                steps.append({"op": "exists", "p": p, "c": "", "max": 0})
        payload = {"domain": "sandbox_osfs", "capacity": 0, "initial": "", "limit": 0, "steps": steps}

    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return GeneratedCase(
        f"fuzz-cacheiofs-{seed}-{index}",
        seed,
        index,
        "valid",
        raw,
        tuple(log.decisions),
    )


def build_cache_io_fs_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    py_worker = repo_root / "vld" / "workers" / "python_cache_io_fs_worker.py"
    node_worker = repo_root / "vld" / "workers" / "node_cache_io_fs_worker.mjs"
    kova_worker = repo_root / "vld" / "workers" / "kova_cache_io_fs_worker.py"
    resolved_kova = resolve_kova_binary(kova_binary)

    if resolved_kova is not None and kova_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="kova-std-cache-io-fs",
                language="kova",
                version=f"kova:{resolved_kova.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-std-cache-io-osfs",
                source_sha256=_file_sha256(kova_worker),
                command=(sys.executable, str(kova_worker), "--kova-bin", str(resolved_kova)),
            )
        )
    reg.register(
        OracleDescriptor(
            oracle_id="pure-python-vfs-cache-model",
            language="python",
            version="1.0.0",
            license="Apache-2.0 OR MIT",
            underlying_impl="kova-validation-vfs-model",
            source_sha256=_file_sha256(Path(__file__)),
            command=None,
        )
    )
    reg.register(
        OracleDescriptor(
            oracle_id="python-osfs-io-worker",
            language="python",
            version=f"cpython-os-io-{sys.version_info.major}.{sys.version_info.minor}",
            license="PSF-2.0",
            underlying_impl="cpython-posix-fs-bytesio",
            source_sha256=_file_sha256(py_worker),
            command=(sys.executable, str(py_worker)),
        )
    )
    node_bin = shutil.which("node")
    if node_bin and node_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="node-fs-stream-cache-worker",
                language="javascript",
                version="node-libuv-fs-map",
                license="MIT",
                underlying_impl="libuv-fs-v8-map",
                source_sha256=_file_sha256(node_worker),
                command=(node_bin, str(node_worker)),
            )
        )
    return reg


def evaluate_single_cache_io_fs_case(
    raw_req: bytes,
    *,
    target_client: IsolatedWorkerClient,
    target_oracle_id: str,
    py_ref_client: IsolatedWorkerClient | None = None,
    node_client: IsolatedWorkerClient | None = None,
) -> ComparisonVerdict:
    target_obs = execute_json_worker(target_client, target_oracle_id, raw_req)
    refs = [eval_pure_vfs_cache_model(raw_req, oracle_id="pure-python-vfs-cache-model")]
    if py_ref_client is not None:
        py_obs = execute_json_worker(py_ref_client, "python-osfs-io-worker", raw_req)
        if py_obs.outcome != "infra_error":
            refs.append(py_obs)
    if node_client is not None:
        node_obs = execute_json_worker(node_client, "node-fs-stream-cache-worker", raw_req)
        if node_obs.outcome != "infra_error":
            refs.append(node_obs)
    return arbitrate_oracles(target_obs, refs, mode="trace_equivalence")


def run_cache_io_fs_suite(
    repo_root: Path,
    *,
    mode: str = "corpus",
    target: str = "auto",
    kova_binary: Path | None = None,
    seed: int = 42,
    budget: int = 35,
    fault_mode: str = "none",
    toolchain_digest: str | None = None,
    use_node_oracle: bool = False,
) -> PilotRunReport:
    reg = build_cache_io_fs_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        ("kova-std-cache-io-fs" if reg.has("kova-std-cache-io-fs") else "python-osfs-io-worker")
        if target == "auto"
        else target
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    target_cmd = list(target_desc.command)
    if fault_mode != "none":
        target_cmd.extend(["--fault-mode", fault_mode])

    target_client = IsolatedWorkerClient(target_cmd, mode="batch", timeout_s=3.0, startup_timeout_s=60.0)
    py_ref_client: IsolatedWorkerClient | None = None
    oracles_used = [target_id, "pure-python-vfs-cache-model"]
    if target_id != "python-osfs-io-worker":
        py_desc = reg.get("python-osfs-io-worker")
        assert py_desc.command is not None
        py_ref_client = IsolatedWorkerClient(py_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=15.0)
        oracles_used.append("python-osfs-io-worker")

    node_client: IsolatedWorkerClient | None = None
    if use_node_oracle and reg.has("node-fs-stream-cache-worker"):
        node_desc = reg.get("node-fs-stream-cache-worker")
        assert node_desc.command is not None
        node_client = IsolatedWorkerClient(node_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=15.0)
        oracles_used.append("node-fs-stream-cache-worker")

    cases: list[tuple[str, bytes, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        raw_corpus: list[dict[str, Any]] = json.loads(
            (repo_root / "suites" / "cache_io_fs" / "state_machine_corpus.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as cas_dir:
            cas = CorpusCAS(Path(cas_dir))
            for item in raw_corpus:
                req = json.dumps(item["request"], sort_keys=True, ensure_ascii=False).encode("utf-8")
                entry = cas.put_bytes(
                    req,
                    suite="cache_io_fs",
                    case_id=item["case_id"],
                    validity="valid",
                    provenance="cache_io_osfs_state_machine",
                    license_spdx="Apache-2.0 OR MIT",
                )
                cases.append((entry.case_id, cas.get_bytes(entry.sha256), None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            gc = generate_cache_io_fs_case(seed, idx)
            cases.append((gc.case_id, gc.raw_bytes, gc.seed, gc.decision_log))

    matched = 0
    mismatched = 0
    disputed = 0
    inconclusive = 0
    bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None, bool]] = []

    def _classify(b: bytes) -> str | None:
        v = evaluate_single_cache_io_fs_case(b, target_client=target_client, target_oracle_id=target_id)
        if v.verdict == "match":
            return None
        return compute_failure_signature("cache_io_fs", v.verdict, v.outcome, v.reason or "")

    try:
        target_client.start()
        for case_id, req_bytes, case_seed, decision_log in cases:
            verdict = evaluate_single_cache_io_fs_case(
                req_bytes,
                target_client=target_client,
                target_oracle_id=target_id,
                py_ref_client=py_ref_client,
                node_client=node_client,
            )
            case_verdicts.append((case_id, verdict.verdict, verdict.reason, verdict.executed_on_target))
            if verdict.verdict == "match":
                matched += 1
            elif verdict.verdict == "mismatch":
                mismatched += 1
                sig = compute_failure_signature(
                    "cache_io_fs", verdict.verdict, verdict.outcome, verdict.reason or ""
                )
                minimized = minimize_state_machine_trace(req_bytes, _classify, target_signature=sig)
                bundles.append(
                    FailureBundle(
                        schema_version=FAILURE_BUNDLE_SCHEMA,
                        bundle_id=f"fb-{case_id}-{sig[:8]}",
                        suite="cache_io_fs",
                        case_id=case_id,
                        signature=sig,
                        verdict=verdict.verdict,
                        outcome=verdict.outcome,
                        reason=verdict.reason or "mismatch",
                        input_hex=minimized.hex(),
                        seed=case_seed,
                        decision_log=decision_log,
                        contract_id=CACHE_IO_FS_CONTRACT_ID,
                        toolchain_digest=toolchain_digest,
                        oracles=tuple(oracles_used),
                        replay_command="python3 -m vld replay --bundle <bundle_path>",
                    )
                )
            elif verdict.verdict == "disputed":
                disputed += 1
            else:
                inconclusive += 1
    finally:
        target_client.close()
        if py_ref_client is not None:
            py_ref_client.close()
        if node_client is not None:
            node_client.close()

    return PilotRunReport(
        suite="cache_io_fs",
        mode=mode,
        target_oracle=target_id,
        total_cases=len(cases),
        matched=matched,
        mismatched=mismatched,
        disputed=disputed,
        inconclusive=inconclusive,
        oracles_used=tuple(oracles_used),
        failure_bundles=tuple(bundles),
        case_verdicts=tuple(case_verdicts),
        oracle_lock_manifest=reg.lock_manifest(),
    )


def replay_cache_io_fs_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    reg = build_cache_io_fs_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        "kova-std-cache-io-fs"
        if ("kova-std-cache-io-fs" in bundle.oracles and reg.has("kova-std-cache-io-fs"))
        else "python-osfs-io-worker"
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    cmd = list(target_desc.command)
    if fault_mode != "none":
        cmd.extend(["--fault-mode", fault_mode])
    client = IsolatedWorkerClient(cmd, mode="batch", timeout_s=3.0, startup_timeout_s=60.0)
    try:
        return evaluate_single_cache_io_fs_case(
            bytes.fromhex(bundle.input_hex), target_client=client, target_oracle_id=target_id
        )
    finally:
        client.close()
