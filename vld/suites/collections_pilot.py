"""VLD-S03 (KOV-1089): Collections State-Machine Differential Pilot (HashMap, BTreeMap, RingBuf)."""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tempfile
from collections import deque
from pathlib import Path
from typing import Callable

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

COLLECTIONS_CONTRACT_ID = "contract.collections.state_machine.v1"
_KEYS = ("k00", "k01", "k02", "k03", "k04", "k05", "k06", "k07", "k08", "k09")
_VALS = ("v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7")


def eval_pure_collections_trace(raw_bytes: bytes) -> Observation:
    """Independent pure-Python reference state-machine evaluator for HashMap, BTreeMap, and RingBuf."""
    oracle_id = "pure-python-collections-ref"
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        return Observation(oracle_id, "reject", error_category="invalid_utf8", detail=str(exc))

    raw_lines = text.splitlines()
    if not raw_lines:
        return Observation(oracle_id, "reject", error_category="empty_trace", detail="empty")

    hdr = raw_lines[0].strip().split("\t")
    if len(hdr) < 3 or hdr[0] != "KIND":
        return Observation(oracle_id, "reject", error_category="invalid_header", detail="missing KIND")
    kind = hdr[1]
    try:
        cap = int(hdr[2], 10)
    except ValueError:
        return Observation(oracle_id, "reject", error_category="invalid_capacity", detail="bad int")

    steps: list[str] = []
    if kind in ("hashmap", "btreemap"):
        store: dict[str, str] = {}
        for line in raw_lines[1:]:
            s = line.strip()
            if not s:
                continue
            cols = s.split("\t")
            op = cols[0]
            k = cols[1] if len(cols) > 1 else ""
            v = cols[2] if len(cols) > 2 else ""
            if op == "insert":
                prev = store.get(k)
                store[k] = v
                steps.append(f"some:{prev}" if prev is not None else "none")
            elif op == "get":
                cur = store.get(k)
                steps.append(f"some:{cur}" if cur is not None else "none")
            elif op == "contains":
                steps.append("true" if k in store else "false")
            elif op == "remove":
                prev = store.pop(k, None)
                steps.append(f"some:{prev}" if prev is not None else "none")
            elif op == "len":
                steps.append(f"len:{len(store)}")
            elif op == "clear":
                store.clear()
                steps.append("cleared")
            elif kind == "btreemap" and op == "first_key":
                sk = sorted(store.keys())
                steps.append(f"some:{sk[0]}" if sk else "none")
            elif kind == "btreemap" and op == "last_key":
                sk = sorted(store.keys())
                steps.append(f"some:{sk[-1]}" if sk else "none")
            elif kind == "btreemap" and op == "keys":
                steps.append("keys:" + ",".join(sorted(store.keys())))
            else:
                return Observation(oracle_id, "reject", error_category="unknown_op", detail=op)
        return Observation(oracle_id, "ok", value=steps)

    if kind == "ringbuf":
        if cap <= 0:
            return Observation(oracle_id, "reject", error_category="invalid_capacity", detail="<=0")
        rb: deque[str] = deque()
        for line in raw_lines[1:]:
            s = line.strip()
            if not s:
                continue
            cols = s.split("\t")
            op = cols[0]
            v = cols[1] if len(cols) > 1 else ""
            if op == "try_push_back":
                if len(rb) >= cap:
                    steps.append("false")
                else:
                    rb.append(v)
                    steps.append("true")
            elif op == "try_push_front":
                if len(rb) >= cap:
                    steps.append("false")
                else:
                    rb.appendleft(v)
                    steps.append("true")
            elif op == "push_overwrite":
                evicted = rb.popleft() if len(rb) >= cap else None
                rb.append(v)
                steps.append(f"some:{evicted}" if evicted is not None else "none")
            elif op == "pop_front":
                steps.append(f"some:{rb.popleft()}" if rb else "none")
            elif op == "pop_back":
                steps.append(f"some:{rb.pop()}" if rb else "none")
            elif op == "peek_front":
                steps.append(f"some:{rb[0]}" if rb else "none")
            elif op == "peek_back":
                steps.append(f"some:{rb[-1]}" if rb else "none")
            elif op == "len":
                steps.append(f"len:{len(rb)}")
            elif op == "clear":
                rb.clear()
                steps.append("cleared")
            else:
                return Observation(oracle_id, "reject", error_category="unknown_op", detail=op)
        return Observation(oracle_id, "ok", value=steps)

    return Observation(oracle_id, "reject", error_category="unknown_kind", detail=kind)


def generate_collections_trace_case(
    seed: int,
    index: int,
    *,
    replay_decisions: list[int] | None = None,
) -> GeneratedCase:
    """Deterministically generate a valid, edge, or invalid collection operation-sequence trace."""
    rng = SplitMix64(seed ^ ((index + 1) * 0x9E3779B97F4A7C15))
    log = DecisionLog.for_replay(replay_decisions) if replay_decisions is not None else DecisionLog()

    bucket = log.draw(rng, 10)
    kind_idx = log.draw(rng, 3)
    kind = ("hashmap", "btreemap", "ringbuf")[kind_idx]
    cap = 1 + log.draw(rng, 5) if kind == "ringbuf" else 0
    num_ops = 4 + log.draw(rng, 16)

    lines = [f"KIND\t{kind}\t{cap}"]
    for _ in range(num_ops):
        k = _KEYS[log.draw(rng, len(_KEYS))]
        v = _VALS[log.draw(rng, len(_VALS))]
        if kind == "hashmap":
            op_i = log.draw(rng, 6)
            if op_i in (0, 1):
                lines.append(f"insert\t{k}\t{v}")
            elif op_i == 2:
                lines.append(f"get\t{k}")
            elif op_i == 3:
                lines.append(f"contains\t{k}")
            elif op_i == 4:
                lines.append(f"remove\t{k}")
            else:
                lines.append("len" if log.draw(rng, 4) != 0 else "clear")
        elif kind == "btreemap":
            op_i = log.draw(rng, 8)
            if op_i in (0, 1):
                lines.append(f"insert\t{k}\t{v}")
            elif op_i == 2:
                lines.append(f"get\t{k}")
            elif op_i == 3:
                lines.append(f"remove\t{k}")
            elif op_i == 4:
                lines.append("keys")
            elif op_i == 5:
                lines.append("first_key")
            elif op_i == 6:
                lines.append("last_key")
            else:
                lines.append("len")
        else:
            op_i = log.draw(rng, 8)
            if op_i == 0:
                lines.append(f"try_push_back\t{v}")
            elif op_i == 1:
                lines.append(f"try_push_front\t{v}")
            elif op_i == 2:
                lines.append(f"push_overwrite\t{v}")
            elif op_i == 3:
                lines.append("pop_front")
            elif op_i == 4:
                lines.append("pop_back")
            elif op_i == 5:
                lines.append("peek_front")
            elif op_i == 6:
                lines.append("peek_back")
            else:
                lines.append("len" if log.draw(rng, 4) != 0 else "clear")

    validity = "valid" if bucket < 8 else "invalid"
    if validity == "invalid":
        lines.append("bogus_op\tk00")

    return GeneratedCase(
        case_id=f"gen-coll-s{seed}-i{index}",
        seed=seed,
        index=index,
        validity_class=validity,
        raw_bytes="\n".join(lines).encode("utf-8"),
        decision_log=tuple(log.decisions),
    )


def delta_minimize_trace_lines(
    raw_bytes: bytes,
    classify_fn: Callable[[bytes], str | None],
    *,
    target_signature: str,
    max_steps: int = 80,
) -> bytes:
    """Structure-aware ddmin reducer over operation lines while keeping the KIND header intact."""
    try:
        lines = raw_bytes.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        return raw_bytes
    if len(lines) <= 2:
        return raw_bytes

    header = lines[0]
    ops = lines[1:]
    n = 2
    steps = 0
    while len(ops) >= 2 and steps < max_steps:
        chunk = max(1, len(ops) // n)
        reduced = False
        for i in range(0, len(ops), chunk):
            steps += 1
            if steps > max_steps:
                break
            candidate_ops = ops[:i] + ops[i + chunk :]
            if not candidate_ops:
                continue
            candidate_bytes = "\n".join([header, *candidate_ops]).encode("utf-8")
            if classify_fn(candidate_bytes) == target_signature:
                ops = candidate_ops
                n = max(2, n - 1)
                reduced = True
                break
        if not reduced:
            if n >= len(ops):
                break
            n = min(len(ops), n * 2)
    return "\n".join([header, *ops]).encode("utf-8")


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_collections_registry(repo_root: Path, *, kova_binary: Path | None = None) -> OracleRegistry:
    reg = OracleRegistry()
    py_worker = repo_root / "vld" / "workers" / "python_collections_worker.py"
    node_worker = repo_root / "vld" / "workers" / "node_collections_worker.mjs"
    kova_worker = repo_root / "vld" / "workers" / "kova_collections_worker.py"
    resolved_kova = resolve_kova_binary(kova_binary)

    reg.register(
        OracleDescriptor(
            oracle_id="pure-python-collections-ref",
            language="python",
            version="1.0.0",
            license="Apache-2.0 OR MIT",
            underlying_impl="kova-validation-collections-sm",
            source_sha256=_file_sha256(Path(__file__)),
            command=None,
        )
    )
    reg.register(
        OracleDescriptor(
            oracle_id="python-stdlib-collections",
            language="python",
            version=f"cpython-{sys.version_info.major}.{sys.version_info.minor}",
            license="PSF-2.0",
            underlying_impl="cpython-dict-deque",
            source_sha256=_file_sha256(py_worker),
            command=(sys.executable, str(py_worker)),
        )
    )
    if node_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="node-v8-collections",
                language="javascript",
                version="node-v8",
                license="MIT",
                underlying_impl="v8-map-array",
                source_sha256=_file_sha256(node_worker),
                command=("node", str(node_worker)),
            )
        )
    if resolved_kova is not None and kova_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="kova-std-collections",
                language="kova",
                version="nightly",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-pure-std-collections",
                source_sha256=_file_sha256(resolved_kova),
                command=(sys.executable, str(kova_worker), "--kova-bin", str(resolved_kova)),
            )
        )
    return reg


def _evaluate_single_trace(
    raw_bytes: bytes,
    *,
    target_client: IsolatedWorkerClient,
    target_oracle_id: str,
    py_ref_client: IsolatedWorkerClient | None = None,
    node_client: IsolatedWorkerClient | None = None,
) -> ComparisonVerdict:
    target_obs = execute_json_worker(target_client, target_oracle_id, raw_bytes)
    refs = [eval_pure_collections_trace(raw_bytes)]
    if py_ref_client is not None:
        py_obs = execute_json_worker(py_ref_client, "python-stdlib-collections", raw_bytes)
        if py_obs.outcome != "infra_error":
            refs.append(py_obs)
    if node_client is not None:
        node_obs = execute_json_worker(node_client, "node-v8-collections", raw_bytes)
        if node_obs.outcome != "infra_error":
            refs.append(node_obs)
    return arbitrate_oracles(target_obs, refs, mode="trace_equivalence")


def run_collections_pilot(
    repo_root: Path,
    *,
    mode: str = "corpus",
    target: str = "auto",
    kova_binary: Path | None = None,
    seed: int = 42,
    budget: int = 50,
    fault_mode: str = "none",
    toolchain_digest: str | None = None,
    use_node_oracle: bool = False,
) -> PilotRunReport:
    """Execute the VLD-S03 Collections differential pilot over curated traces or deterministic fuzzer."""
    reg = build_collections_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        ("kova-std-collections" if reg.has("kova-std-collections") else "python-stdlib-collections")
        if target == "auto"
        else target
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    cmd = list(target_desc.command)
    if fault_mode != "none":
        cmd.extend(["--fault-mode", fault_mode])

    target_client = IsolatedWorkerClient(cmd, mode="persistent", timeout_s=2.0, startup_timeout_s=25.0)
    py_ref_client: IsolatedWorkerClient | None = None
    node_client: IsolatedWorkerClient | None = None
    oracles_used = [target_id, "pure-python-collections-ref"]

    if target_id != "python-stdlib-collections":
        py_desc = reg.get("python-stdlib-collections")
        if py_desc.command is not None:
            py_ref_client = IsolatedWorkerClient(py_desc.command, mode="persistent", timeout_s=2.0)
            py_ref_client.start()
            oracles_used.append("python-stdlib-collections")

    if use_node_oracle and shutil.which("node") and reg.has("node-v8-collections"):
        try:
            node_desc = reg.get("node-v8-collections")
            if node_desc.command is not None:
                node_client = IsolatedWorkerClient(
                    node_desc.command, mode="persistent", timeout_s=2.0, startup_timeout_s=15.0
                )
                node_client.start()
                oracles_used.append("node-v8-collections")
        except Exception:
            node_client = None

    cases: list[tuple[str, bytes, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        doc = json.loads(
            (repo_root / "suites" / "collections" / "state_machine_corpus.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as tmp_cas:
            cas = CorpusCAS(Path(tmp_cas))
            for item in doc["cases"]:
                entry = cas.put_bytes(
                    item["trace"].encode("utf-8"),
                    suite="collections_pilot",
                    case_id=item["case_id"],
                    validity=item["validity"],
                    provenance=doc["provenance"],
                    license_spdx=doc["license"],
                )
                cases.append((entry.case_id, cas.get_bytes(entry.sha256), None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            gc = generate_collections_trace_case(seed, idx)
            cases.append((gc.case_id, gc.raw_bytes, gc.seed, gc.decision_log))

    matched = 0
    mismatched = 0
    disputed = 0
    inconclusive = 0
    bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None, bool]] = []

    def _classify(b: bytes) -> str | None:
        v = _evaluate_single_trace(b, target_client=target_client, target_oracle_id=target_id)
        if v.verdict == "match":
            return None
        return compute_failure_signature("collections_pilot", v.verdict, v.outcome, v.reason or "")

    try:
        target_client.start()
        for case_id, raw_bytes, case_seed, decision_log in cases:
            verdict = _evaluate_single_trace(
                raw_bytes,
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
                    "collections_pilot", verdict.verdict, verdict.outcome, verdict.reason or ""
                )
                minimized = delta_minimize_trace_lines(raw_bytes, _classify, target_signature=sig)
                bundles.append(
                    FailureBundle(
                        schema_version=FAILURE_BUNDLE_SCHEMA,
                        bundle_id=f"fb-{case_id}-{sig[:8]}",
                        suite="collections_pilot",
                        case_id=case_id,
                        signature=sig,
                        verdict=verdict.verdict,
                        outcome=verdict.outcome,
                        reason=verdict.reason or "mismatch",
                        input_hex=minimized.hex(),
                        seed=case_seed,
                        decision_log=decision_log,
                        contract_id=COLLECTIONS_CONTRACT_ID,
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
        suite="collections_pilot",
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


def replay_collections_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    reg = build_collections_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        "kova-std-collections"
        if ("kova-std-collections" in bundle.oracles and reg.has("kova-std-collections"))
        else "python-stdlib-collections"
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    cmd = list(target_desc.command)
    if fault_mode != "none":
        cmd.extend(["--fault-mode", fault_mode])
    client = IsolatedWorkerClient(cmd, mode="batch", timeout_s=2.0, startup_timeout_s=25.0)
    try:
        return _evaluate_single_trace(
            bytes.fromhex(bundle.input_hex), target_client=client, target_oracle_id=target_id
        )
    finally:
        client.close()
