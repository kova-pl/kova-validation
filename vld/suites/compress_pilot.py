"""VLD-S04 (KOV-1090): Compress Bidirectional Cross-Impl Interop & Malformed Stream Differential Pilot."""

from __future__ import annotations

import gzip
import hashlib
import shutil
import struct
import sys
import tempfile
import zlib
from pathlib import Path
from typing import Callable

from vld.comparator import ComparisonVerdict, Observation, arbitrate_oracles, compare_pair
from vld.corpus import CorpusCAS
from vld.generator import DecisionLog, GeneratedCase, SplitMix64
from vld.oracle import OracleDescriptor, OracleRegistry, resolve_kova_binary
from vld.replay import (
    FAILURE_BUNDLE_SCHEMA,
    FailureBundle,
    compute_failure_signature,
    delta_minimize_bytes,
)
from vld.suites.json_pilot import PilotRunReport
from vld.worker import IsolatedWorkerClient

COMPRESS_CONTRACT_ID = "contract.compress.rfc1950_1951_1952.v1"
_REQ_HDR = struct.Struct("!BBI")


def _wbits(codec_code: int) -> int:
    if codec_code == 1:
        return -zlib.MAX_WBITS
    if codec_code == 2:
        return zlib.MAX_WBITS
    if codec_code == 3:
        return 16 + zlib.MAX_WBITS
    raise ValueError(f"unknown codec: {codec_code}")


def _ref_compress(codec_code: int, raw: bytes) -> bytes:
    if codec_code == 3:
        return gzip.compress(raw, compresslevel=6, mtime=0)
    c = zlib.compressobj(level=6, wbits=_wbits(codec_code))
    return c.compress(raw) + c.flush()


def _ref_decompress_bounded(codec_code: int, raw: bytes, max_out: int) -> Observation:
    oid = "inproc-zlib-reference"
    if not raw:
        return Observation(oid, "reject", error_category="malformed", detail="empty")
    try:
        d = zlib.decompressobj(wbits=_wbits(codec_code))
        out = d.decompress(raw, max_out + 1)
        if len(out) > max_out or d.unconsumed_tail:
            return Observation(oid, "reject", error_category="quota_exceeded", detail="max_out")
        out += d.flush()
        if len(out) > max_out:
            return Observation(oid, "reject", error_category="quota_exceeded", detail="max_out")
        if not d.eof or d.unused_data:
            return Observation(oid, "reject", error_category="malformed", detail="incomplete_or_trailing")
        return Observation(oid, "ok", value=out)
    except Exception as exc:
        msg = str(exc)
        cat = (
            "checksum_mismatch"
            if ("incorrect data check" in msg or "incorrect length check" in msg)
            else "malformed"
        )
        return Observation(oid, "reject", error_category=cat, detail=msg)


def _ref_validate_safe_archive_path(raw: bytes) -> Observation:
    oid = "inproc-zlib-reference"
    if not raw:
        return Observation(oid, "reject", error_category="unsafe_path", detail="empty")
    for b in raw:
        if b <= 31 or b == 127 or b in (58, 92):
            return Observation(oid, "reject", error_category="unsafe_path", detail="forbidden_char")
    for seg in raw.split(b"/"):
        if not seg or seg in (b".", b".."):
            return Observation(oid, "reject", error_category="unsafe_path", detail="traversal")
    try:
        raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        return Observation(oid, "reject", error_category="invalid_text", detail=str(exc))
    return Observation(oid, "ok", value=raw)


def _exec_compress_worker(
    client: IsolatedWorkerClient,
    oracle_id: str,
    op_code: int,
    codec_code: int,
    max_out: int,
    body: bytes,
) -> Observation:
    req = _REQ_HDR.pack(op_code, codec_code, max_out) + body
    res = client.execute(req)
    if res.outcome in ("crash", "timeout", "infra_error"):
        return Observation(oracle_id, res.outcome, detail=res.error_detail)
    if res.outcome == "reject":
        text = res.payload.decode("utf-8", errors="replace")
        cat, _, detail = text.partition(":")
        return Observation(oracle_id, "reject", error_category=cat or "malformed", detail=detail or text)
    return Observation(oracle_id, "ok", value=res.payload)


def generate_compress_case(
    seed: int,
    index: int,
    *,
    replay_decisions: list[int] | None = None,
) -> GeneratedCase:
    """Deterministically generate a valid roundtrip/interop payload or a corrupted/quota bitstream."""
    rng = SplitMix64(seed ^ ((index + 1) * 0xBF58476D1CE4E5B9))
    log = DecisionLog.for_replay(replay_decisions) if replay_decisions is not None else DecisionLog()

    codec_code = 1 + log.draw(rng, 3)  # 1=deflate, 2=zlib, 3=gzip
    bucket = log.draw(rng, 10)
    pattern = log.draw(rng, 4)
    length = log.draw(rng, 256)

    if pattern == 0:
        plain = bytes([log.draw(rng, 256)]) * length
    elif pattern == 1:
        plain = bytes(log.draw(rng, 256) for _ in range(length))
    elif pattern == 2:
        plain = (b"kova-compress-interop-" * (1 + (length // 16)))[:length]
    else:
        plain = bytes(range(256))[:length]

    if bucket < 7:
        validity = "valid"
        raw_req = _REQ_HDR.pack(1, codec_code, 65536) + plain
    else:
        validity = "invalid"
        comp = bytearray(_ref_compress(codec_code, plain or b"seed-payload"))
        mut_kind = log.draw(rng, 3)
        max_out = 65536
        if mut_kind == 0 and len(comp) > 2:
            # Truncate mid-stream
            cut = 1 + log.draw(rng, len(comp) - 1)
            corrupted = bytes(comp[:cut])
        elif mut_kind == 1 and codec_code in (2, 3) and len(comp) >= 4:
            # Corrupt trailing Adler32 / CRC32 checksum byte
            idx = -1 if codec_code == 2 else -8
            comp[idx] ^= 0xFF
            corrupted = bytes(comp)
        else:
            # Enforce small quota against larger payload
            corrupted = _ref_compress(codec_code, b"Q" * 256)
            max_out = 32
        raw_req = _REQ_HDR.pack(2, codec_code, max_out) + corrupted

    return GeneratedCase(
        case_id=f"gen-comp-s{seed}-i{index}",
        seed=seed,
        index=index,
        validity_class=validity,
        raw_bytes=raw_req,
        decision_log=tuple(log.decisions),
    )


def delta_minimize_compress_request(
    raw_req: bytes,
    classify_fn: Callable[[bytes], str | None],
    *,
    target_signature: str,
    max_steps: int = 40,
) -> bytes:
    """Keep the 6-byte request header fixed while ddmin-reducing the payload bytes."""
    if len(raw_req) <= _REQ_HDR.size + 1:
        return raw_req
    hdr = raw_req[: _REQ_HDR.size]
    body = raw_req[_REQ_HDR.size :]
    minimized_body = delta_minimize_bytes(
        body,
        lambda b: classify_fn(hdr + b),
        target_signature=target_signature,
        max_steps=max_steps,
    )
    return hdr + minimized_body


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_compress_registry(repo_root: Path, *, kova_binary: Path | None = None) -> OracleRegistry:
    reg = OracleRegistry()
    py_worker = repo_root / "vld" / "workers" / "python_compress_worker.py"
    node_worker = repo_root / "vld" / "workers" / "node_compress_worker.mjs"
    kova_worker = repo_root / "vld" / "workers" / "kova_compress_worker.py"
    resolved_kova = resolve_kova_binary(kova_binary)

    reg.register(
        OracleDescriptor(
            oracle_id="inproc-zlib-reference",
            language="python",
            version="1.0.0",
            license="Apache-2.0 OR MIT",
            underlying_impl="zlib-c-reference",
            source_sha256=_file_sha256(Path(__file__)),
            command=None,
        )
    )
    reg.register(
        OracleDescriptor(
            oracle_id="python-stdlib-compress",
            language="python",
            version=f"cpython-{sys.version_info.major}.{sys.version_info.minor}",
            license="PSF-2.0",
            underlying_impl="cpython-zlib-module",
            source_sha256=_file_sha256(py_worker),
            command=(sys.executable, str(py_worker)),
        )
    )
    if node_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="node-zlib-compress",
                language="javascript",
                version="node-zlib",
                license="MIT",
                underlying_impl="nodejs-zlib-binding",
                source_sha256=_file_sha256(node_worker),
                command=("node", str(node_worker)),
            )
        )
    if resolved_kova is not None and kova_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="kova-std-compress",
                language="kova",
                version="nightly",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-pure-std-compress",
                source_sha256=_file_sha256(resolved_kova),
                command=(sys.executable, str(kova_worker), "--kova-bin", str(resolved_kova)),
            )
        )
    return reg


def _evaluate_single_compress_request(
    raw_req: bytes,
    *,
    target_client: IsolatedWorkerClient,
    target_oracle_id: str,
    py_ref_client: IsolatedWorkerClient | None = None,
    node_client: IsolatedWorkerClient | None = None,
) -> ComparisonVerdict:
    if len(raw_req) < _REQ_HDR.size:
        return ComparisonVerdict("infra_error", "infra_error", "roundtrip_interop", "short_request")
    op_code, codec_code, max_out = _REQ_HDR.unpack(raw_req[: _REQ_HDR.size])
    body = raw_req[_REQ_HDR.size :]

    if op_code == 1:
        # 1. Target compresses plaintext -> external reference(s) must decompress back to exact plaintext
        comp_obs = _exec_compress_worker(
            target_client, target_oracle_id, 1, codec_code, max_out, body
        )
        if comp_obs.outcome != "ok" or not isinstance(comp_obs.value, bytes):
            return ComparisonVerdict(
                "mismatch",
                "reject",
                "roundtrip_interop",
                reason=f"target_compress_failed:{comp_obs.outcome}:{comp_obs.detail}",
                executed_on_target=comp_obs.executed_on_target,
            )
        expected_plain = Observation("expected-plaintext", "ok", value=body)

        inproc_dec = _ref_decompress_bounded(codec_code, comp_obs.value, max(len(body) + 64, max_out))
        fwd_cmp = compare_pair(inproc_dec, expected_plain, mode="exact_bytes")
        if fwd_cmp.verdict != "match":
            return ComparisonVerdict(
                "mismatch",
                "reject",
                "roundtrip_interop",
                reason=f"forward_interop_zlib_failed:{fwd_cmp.reason}",
                executed_on_target=True,
            )

        if node_client is not None:
            node_dec = _exec_compress_worker(
                node_client, "node-zlib-compress", 2, codec_code, max(len(body) + 64, max_out), comp_obs.value
            )
            node_cmp = compare_pair(node_dec, expected_plain, mode="exact_bytes")
            if node_cmp.verdict != "match":
                return ComparisonVerdict(
                    "mismatch",
                    "reject",
                    "roundtrip_interop",
                    reason=f"forward_interop_node_failed:{node_cmp.reason}",
                    executed_on_target=True,
                )

        # 2. External reference compresses plaintext (dynamic Huffman) -> Target must decompress back to exact plaintext
        ext_bitstream = _ref_compress(codec_code, body)
        target_dec = _exec_compress_worker(
            target_client, target_oracle_id, 2, codec_code, max(len(body) + 64, max_out), ext_bitstream
        )
        rev_cmp = compare_pair(target_dec, expected_plain, mode="exact_bytes")
        if rev_cmp.verdict != "match":
            return ComparisonVerdict(
                "mismatch",
                "reject",
                "roundtrip_interop",
                reason=f"reverse_interop_target_decompress_failed:{rev_cmp.reason}",
                executed_on_target=True,
            )
        return ComparisonVerdict("match", "ok", "roundtrip_interop", executed_on_target=True)

    # op_code == 2 (bounded decompress) or op_code == 3 (safe archive path validation)
    target_obs = _exec_compress_worker(target_client, target_oracle_id, op_code, codec_code, max_out, body)
    refs = [
        _ref_validate_safe_archive_path(body)
        if op_code == 3
        else _ref_decompress_bounded(codec_code, body, max_out)
    ]
    if py_ref_client is not None:
        py_obs = _exec_compress_worker(
            py_ref_client, "python-stdlib-compress", op_code, codec_code, max_out, body
        )
        if py_obs.outcome != "infra_error":
            refs.append(py_obs)
    if node_client is not None:
        node_obs = _exec_compress_worker(
            node_client, "node-zlib-compress", op_code, codec_code, max_out, body
        )
        if node_obs.outcome != "infra_error":
            refs.append(node_obs)
    return arbitrate_oracles(target_obs, refs, mode="exact_bytes")


def run_compress_pilot(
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
    """Execute the VLD-S04 Compress differential & cross-impl interop pilot."""
    reg = build_compress_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        ("kova-std-compress" if reg.has("kova-std-compress") else "python-stdlib-compress")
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
    oracles_used = [target_id, "inproc-zlib-reference"]

    if target_id != "python-stdlib-compress":
        py_desc = reg.get("python-stdlib-compress")
        if py_desc.command is not None:
            py_ref_client = IsolatedWorkerClient(py_desc.command, mode="persistent", timeout_s=2.0)
            py_ref_client.start()
            oracles_used.append("python-stdlib-compress")

    if use_node_oracle and shutil.which("node") and reg.has("node-zlib-compress"):
        try:
            node_desc = reg.get("node-zlib-compress")
            if node_desc.command is not None:
                node_client = IsolatedWorkerClient(
                    node_desc.command, mode="persistent", timeout_s=2.0, startup_timeout_s=15.0
                )
                node_client.start()
                oracles_used.append("node-zlib-compress")
        except Exception:
            node_client = None

    cases: list[tuple[str, bytes, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        with tempfile.TemporaryDirectory() as tmp_cas:
            cas = CorpusCAS(Path(tmp_cas))
            entries = cas.import_json_corpus_file(
                repo_root / "suites" / "compress" / "rfc1950_1951_1952_corpus.json"
            )
            for entry in entries:
                cases.append((entry.case_id, cas.get_bytes(entry.sha256), None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            gc = generate_compress_case(seed, idx)
            cases.append((gc.case_id, gc.raw_bytes, gc.seed, gc.decision_log))

    matched = 0
    mismatched = 0
    disputed = 0
    inconclusive = 0
    bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None, bool]] = []

    def _classify(req_b: bytes) -> str | None:
        v = _evaluate_single_compress_request(
            req_b, target_client=target_client, target_oracle_id=target_id
        )
        if v.verdict == "match":
            return None
        return compute_failure_signature("compress_pilot", v.verdict, v.outcome, v.reason or "")

    try:
        target_client.start()
        for case_id, raw_req, case_seed, decision_log in cases:
            verdict = _evaluate_single_compress_request(
                raw_req,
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
                    "compress_pilot", verdict.verdict, verdict.outcome, verdict.reason or ""
                )
                minimized = delta_minimize_compress_request(raw_req, _classify, target_signature=sig)
                bundles.append(
                    FailureBundle(
                        schema_version=FAILURE_BUNDLE_SCHEMA,
                        bundle_id=f"fb-{case_id}-{sig[:8]}",
                        suite="compress_pilot",
                        case_id=case_id,
                        signature=sig,
                        verdict=verdict.verdict,
                        outcome=verdict.outcome,
                        reason=verdict.reason or "mismatch",
                        input_hex=minimized.hex(),
                        seed=case_seed,
                        decision_log=decision_log,
                        contract_id=COMPRESS_CONTRACT_ID,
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
        suite="compress_pilot",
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


def replay_compress_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    reg = build_compress_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        "kova-std-compress"
        if ("kova-std-compress" in bundle.oracles and reg.has("kova-std-compress"))
        else "python-stdlib-compress"
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    cmd = list(target_desc.command)
    if fault_mode != "none":
        cmd.extend(["--fault-mode", fault_mode])
    client = IsolatedWorkerClient(cmd, mode="batch", timeout_s=2.0, startup_timeout_s=25.0)
    try:
        return _evaluate_single_compress_request(
            bytes.fromhex(bundle.input_hex), target_client=client, target_oracle_id=target_id
        )
    finally:
        client.close()
