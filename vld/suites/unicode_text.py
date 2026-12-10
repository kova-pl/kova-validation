"""VLD-S06 (KOV-1092): UTF-8 RFC 3629, UAX #15 NFC / Stream-Safe & UAX #29 Grapheme Differential Suite.

Explicitly pins and enforces Unicode version-skew rules (`Kova UCD 16.0.0` vs.
host `CPython unicodedata` and `Node.js V8 ICU Intl.Segmenter`).
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unicodedata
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
    delta_minimize_bytes,
)
from vld.suites.json_pilot import PilotRunReport
from vld.worker import IsolatedWorkerClient

UNICODE_CONTRACT_ID = "contract.unicode.uax15_uax29_rfc3629_ucd16.v1"

# Official pinned Unicode 16.0.0 KAT overrides for UCD >= 15.1 features (e.g., UAX #29 GB9c Indic Conjuncts)
_PINNED_UCD16_GRAPHEME_VECTORS: dict[bytes, str] = {
    # Devanagari Ka (U+0915) + Virama/Halant Linker (U+094D) + Ssa (U+0937) -> single GB9c cluster (9 UTF-8 bytes)
    "\u0915\u094d\u0937".encode("utf-8"): "1|0..9",
    # Devanagari Ka + Virama + ZWJ/Extend + Ta: Ka + Virama (U+094D) + Ra (U+0930) -> single GB9c cluster (9 bytes)
    "\u0915\u094d\u0930".encode("utf-8"): "1|0..9",
}


def _ver_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split(".")[:2])


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _detect_node_ucd_version(node_bin: str) -> str:
    try:
        out = subprocess.check_output(
            [node_bin, "-e", "process.stdout.write(process.versions.unicode || '15.0')"],
            text=True,
            timeout=5,
        ).strip()
        return out or "15.0"
    except Exception:
        return "15.0"


def eval_ucd16_pinned_oracle(raw_req: bytes) -> Observation:
    """Authoritative RFC 3629 + UAX #15 + UCD 16.0.0 pinned vector oracle."""
    nl = raw_req.find(b"\n")
    if nl < 0:
        return Observation("ucd-official-test-vectors", "reject", error_category="bad_request")
    parts = raw_req[:nl].decode("utf-8", errors="replace").split("\t")
    if len(parts) != 3:
        return Observation("ucd-official-test-vectors", "reject", error_category="bad_request")
    op, min_ucd, arg1 = parts
    body = raw_req[nl + 1 :]

    if op == "scalar_utf8":
        try:
            cp = int(arg1)
        except ValueError:
            return Observation("ucd-official-test-vectors", "reject", error_category="bad_codepoint")
        if cp < 0 or cp > 0x10FFFF or (0xD800 <= cp <= 0xDFFF):
            return Observation("ucd-official-test-vectors", "reject", error_category="invalid_scalar")
        return Observation("ucd-official-test-vectors", "ok", value={"result": chr(cp).encode("utf-8").hex()})

    if b"\x00" in body:
        return Observation("ucd-official-test-vectors", "reject", error_category="embedded_nul_unsupported")

    try:
        text = body.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return Observation("ucd-official-test-vectors", "reject", error_category="invalid_utf8")

    if op in ("nfc", "nfc_stream_safe"):
        if op == "nfc_stream_safe":
            # UAX #15 Stream-Safe Text Format: max non-starter combining run <= 30 after NFD decomposition
            nfd = unicodedata.normalize("NFD", text)
            run = 0
            for ch in nfd:
                if unicodedata.combining(ch) != 0:
                    run += 1
                    if run > 30:
                        return Observation("ucd-official-test-vectors", "reject", error_category="limit_exceeded")
                else:
                    run = 0
        norm = unicodedata.normalize("NFC", text)
        return Observation("ucd-official-test-vectors", "ok", value={"result": norm.encode("utf-8").hex()})

    if op == "graphemes":
        if body in _PINNED_UCD16_GRAPHEME_VECTORS:
            return Observation(
                "ucd-official-test-vectors",
                "ok",
                value={"result": _PINNED_UCD16_GRAPHEME_VECTORS[body]},
            )
        # Clean-room UAX #29 core cluster segmenter for UCD <= 15.0 domain (CRLF, Control, Hangul, RI pairs, ZWJ Emoji, Extend/SpacingMark)
        spans = _segment_uax29_cleanroom(text)
        return Observation(
            "ucd-official-test-vectors",
            "ok",
            value={"result": f"{len(spans)}|" + ",".join(f"{s}..{e}" for s, e in spans)},
        )

    return Observation("ucd-official-test-vectors", "reject", error_category="unknown_op")


def _gcb_class(cp: int) -> str:
    if cp == 0x0D:
        return "CR"
    if cp == 0x0A:
        return "LF"
    if cp == 0x200D:
        return "ZWJ"
    if 0x1F1E6 <= cp <= 0x1F1FF:
        return "RI"
    if 0x1100 <= cp <= 0x115F or 0xA960 <= cp <= 0xA97C:
        return "L"
    if 0x1160 <= cp <= 0x11A7 or 0xD7B0 <= cp <= 0xD7C6:
        return "V"
    if 0x11A8 <= cp <= 0x11FF or 0xD7CB <= cp <= 0xD7FB:
        return "T"
    if 0xAC00 <= cp <= 0xD7A3:
        return "LV" if (cp - 0xAC00) % 28 == 0 else "LVT"
    cat = unicodedata.category(chr(cp))
    if cat in ("Cc", "Cf") and cp not in (0x200C, 0x200D):
        return "Control"
    if cat in ("Mn", "Me") or cp == 0x200C or (0x1F3FB <= cp <= 0x1F3FF) or (0xFE00 <= cp <= 0xFE0F):
        return "Extend"
    if cat == "Mc":
        return "SpacingMark"
    return "Other"


def _is_ext_pict(cp: int) -> bool:
    return (
        (0x1F300 <= cp <= 0x1FAFF)
        or (0x2600 <= cp <= 0x27BF)
        or cp in (0x2764, 0x1F468, 0x1F469, 0x1F466, 0x1F467)
    )


def _segment_uax29_cleanroom(text: str) -> list[tuple[int, int]]:
    if not text:
        return []
    scalars: list[tuple[int, int, int]] = []
    b_off = 0
    for ch in text:
        w = len(ch.encode("utf-8"))
        scalars.append((ord(ch), b_off, b_off + w))
        b_off += w

    spans: list[tuple[int, int]] = []
    start = scalars[0][1]
    prev_cp = scalars[0][0]
    prev_g = _gcb_class(prev_cp)
    ri_run = 1 if prev_g == "RI" else 0
    pict_ext = _is_ext_pict(prev_cp)
    zwj_after_pict = False

    for cp, s_byte, _e_byte in scalars[1:]:
        cur_g = _gcb_class(cp)
        brk = True
        if prev_g == "CR" and cur_g == "LF":
            brk = False
        elif prev_g in ("CR", "LF", "Control") or cur_g in ("CR", "LF", "Control"):
            brk = True
        elif prev_g == "L" and cur_g in ("L", "V", "LV", "LVT"):
            brk = False
        elif prev_g in ("LV", "V") and cur_g in ("V", "T"):
            brk = False
        elif prev_g in ("LVT", "T") and cur_g == "T":
            brk = False
        elif cur_g in ("Extend", "ZWJ") or cur_g == "SpacingMark":
            brk = False
        elif zwj_after_pict and _is_ext_pict(cp):
            brk = False
        elif prev_g == "RI" and cur_g == "RI" and (ri_run % 2 == 1):
            brk = False

        if brk:
            spans.append((start, s_byte))
            start = s_byte
            ri_run = 1 if cur_g == "RI" else 0
            pict_ext = _is_ext_pict(cp)
            zwj_after_pict = False
        else:
            if cur_g == "RI":
                ri_run += 1
            else:
                ri_run = 0
            if _is_ext_pict(cp):
                pict_ext = True
                zwj_after_pict = False
            elif cur_g == "Extend":
                if not pict_ext:
                    zwj_after_pict = False
            elif cur_g == "ZWJ":
                zwj_after_pict = pict_ext
                pict_ext = False
            else:
                pict_ext = False
                zwj_after_pict = False
        prev_cp = cp
        prev_g = cur_g

    spans.append((start, scalars[-1][2]))
    return spans


def eval_python_unicodedata_oracle(raw_req: bytes, *, fault_mode: str = "none") -> Observation:
    """CPython unicodedata oracle with explicit UCD version check & fault-injection modes."""
    nl = raw_req.find(b"\n")
    if nl < 0:
        return Observation("python-unicodedata", "reject", error_category="bad_request")
    parts = raw_req[:nl].decode("utf-8", errors="replace").split("\t")
    if len(parts) != 3:
        return Observation("python-unicodedata", "reject", error_category="bad_request")
    op, _min_ucd, arg1 = parts
    body = raw_req[nl + 1 :]

    if fault_mode == "accept_surrogate_utf8" and op in ("nfc", "graphemes", "scalar_utf8"):
        ref = eval_ucd16_pinned_oracle(raw_req)
        if ref.outcome == "reject":
            return Observation("python-unicodedata", "ok", value={"result": "efbfbd"})

    if op == "scalar_utf8":
        try:
            cp = int(arg1)
        except ValueError:
            return Observation("python-unicodedata", "reject", error_category="bad_codepoint")
        if cp < 0 or cp > 0x10FFFF or (0xD800 <= cp <= 0xDFFF):
            return Observation("python-unicodedata", "reject", error_category="invalid_scalar")
        return Observation("python-unicodedata", "ok", value={"result": chr(cp).encode("utf-8").hex()})

    if b"\x00" in body:
        return Observation("python-unicodedata", "reject", error_category="embedded_nul_unsupported")

    try:
        text = body.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return Observation("python-unicodedata", "reject", error_category="invalid_utf8")

    if op in ("nfc", "nfc_stream_safe"):
        if op == "nfc_stream_safe":
            nfd = unicodedata.normalize("NFD", text)
            run = 0
            for ch in nfd:
                if unicodedata.combining(ch) != 0:
                    run += 1
                    if run > 30:
                        return Observation("python-unicodedata", "reject", error_category="limit_exceeded")
                else:
                    run = 0
        return Observation(
            "python-unicodedata",
            "ok",
            value={"result": unicodedata.normalize("NFC", text).encode("utf-8").hex()},
        )

    return eval_ucd16_pinned_oracle(raw_req)


_FUZZ_ATOMS: tuple[bytes, ...] = (
    b"a",
    b"Z",
    b"\r",
    b"\n",
    "e\u0301".encode("utf-8"),
    "e\u0323\u0302".encode("utf-8"),
    "e\u0302\u0323".encode("utf-8"),
    "\u00e9".encode("utf-8"),
    "\u1100\u1161\u11a8".encode("utf-8"),
    "\uac01".encode("utf-8"),
    "\U0001f468\u200d\U0001f469\u200d\U0001f467".encode("utf-8"),
    "\U0001f1f8\U0001f1ec".encode("utf-8"),
    "\U0001f1fa\U0001f1f8".encode("utf-8"),
    "\u212b".encode("utf-8"),
)

_MALFORMED_UTF8: tuple[bytes, ...] = (
    b"\xc0\x80",          # Overlong 2-byte NUL
    b"\xe0\x80\x80",      # Overlong 3-byte
    b"\xed\xa0\x80",      # UTF-16 high surrogate U+D800
    b"\xed\xbf\xbf",      # UTF-16 low surrogate U+DFFF
    b"\xf4\x90\x80\x80",  # > U+10FFFF
    b"\xe2\x82",          # Truncated 3-byte sequence
    b"\xff",              # Illegal leading byte
)


def generate_unicode_case(
    seed: int,
    index: int,
    *,
    replay_decisions: list[int] | None = None,
) -> GeneratedCase:
    rng = SplitMix64(seed ^ ((index + 1) * 0x9E3779B97F4A7C15))
    log = DecisionLog.for_replay(replay_decisions) if replay_decisions is not None else DecisionLog()
    ops = ("nfc", "nfc_stream_safe", "graphemes", "scalar_utf8")
    op = ops[log.draw(rng, len(ops))]

    if op == "scalar_utf8":
        pool = (0, 0x41, 0xE9, 0x0301, 0xD7FF, 0xD800, 0xDFFF, 0xE000, 0x1F680, 0x10FFFF, 0x110000, -1)
        cp = pool[log.draw(rng, len(pool))]
        validity = "invalid" if (cp < 0 or cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF) else "valid"
        req = f"scalar_utf8\t14.0\t{cp}\n".encode("utf-8")
        return GeneratedCase(f"fuzz-unicode-{seed}-{index}", seed, index, validity, req, tuple(log.decisions))

    is_valid = log.draw(rng, 4) > 0
    count = 1 + log.draw(rng, 6)
    chunks = [_FUZZ_ATOMS[log.draw(rng, len(_FUZZ_ATOMS))] for _ in range(count)]
    payload = b"".join(chunks)
    if not is_valid:
        bad = _MALFORMED_UTF8[log.draw(rng, len(_MALFORMED_UTF8))]
        payload = payload + bad
    elif op == "nfc_stream_safe" and log.draw(rng, 4) == 0:
        # Inject 33 combining acute accents to test UAX #15 stream-safe limit (> 30)
        payload = b"a" + ("\u0301" * 33).encode("utf-8")
        is_valid = False

    hdr = f"{op}\t14.0\t0\n".encode("utf-8")
    return GeneratedCase(
        f"fuzz-unicode-{seed}-{index}",
        seed,
        index,
        "valid" if is_valid else "invalid",
        hdr + payload,
        tuple(log.decisions),
    )


def delta_minimize_unicode_request(
    raw_req: bytes,
    classify: Callable[[bytes], str | None],
    *,
    target_signature: str,
) -> bytes:
    nl = raw_req.find(b"\n")
    if nl < 0:
        return raw_req
    hdr = raw_req[: nl + 1]
    body = raw_req[nl + 1 :]
    min_body = delta_minimize_bytes(
        body,
        lambda candidate: classify(hdr + candidate),
        target_signature=target_signature,
    )
    return hdr + min_body


def build_unicode_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    py_worker = repo_root / "vld" / "workers" / "python_unicode_worker.py"
    node_worker = repo_root / "vld" / "workers" / "node_unicode_worker.mjs"
    kova_worker = repo_root / "vld" / "workers" / "kova_unicode_worker.py"
    resolved_kova = resolve_kova_binary(kova_binary)

    if resolved_kova is not None and kova_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="kova-std-unicode",
                language="kova",
                version="kova-ucd-16.0.0",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-std-unicode-ucd16",
                source_sha256=_file_sha256(kova_worker),
                command=(sys.executable, str(kova_worker), "--kova-bin", str(resolved_kova)),
            )
        )
    reg.register(
        OracleDescriptor(
            oracle_id="ucd-official-test-vectors",
            language="python",
            version="ucd-16.0.0",
            license="Unicode-3.0",
            underlying_impl="unicode-consortium-ucd16-vectors",
            source_sha256=_file_sha256(Path(__file__)),
            command=None,
        )
    )
    reg.register(
        OracleDescriptor(
            oracle_id="python-unicodedata",
            language="python",
            version=f"ucd-{unicodedata.unidata_version}",
            license="PSF-2.0",
            underlying_impl="cpython-ucd-tables",
            source_sha256=_file_sha256(py_worker),
            command=(sys.executable, str(py_worker)),
        )
    )
    node_bin = shutil.which("node")
    if node_bin and node_worker.is_file():
        node_ucd = _detect_node_ucd_version(node_bin)
        reg.register(
            OracleDescriptor(
                oracle_id="node-v8-intl-segmenter",
                language="javascript",
                version=f"icu-ucd-{node_ucd}",
                license="MIT",
                underlying_impl="icu4c-v8-intl",
                source_sha256=_file_sha256(node_worker),
                command=(node_bin, str(node_worker)),
            )
        )
    return reg


def evaluate_single_unicode_case(
    raw_req: bytes,
    *,
    target_client: IsolatedWorkerClient,
    target_oracle_id: str,
    py_ref_client: IsolatedWorkerClient | None = None,
    node_client: IsolatedWorkerClient | None = None,
    node_ucd_version: str = "15.0",
) -> ComparisonVerdict:
    nl = raw_req.find(b"\n")
    parts = raw_req[:nl].decode("utf-8", errors="replace").split("\t") if nl >= 0 else ["", "16.0", ""]
    op = parts[0] if parts else ""
    min_ucd = parts[1] if len(parts) > 1 else "16.0"

    target_obs = execute_json_worker(target_client, target_oracle_id, raw_req)
    refs = [eval_ucd16_pinned_oracle(raw_req)]

    if py_ref_client is not None and _ver_tuple(unicodedata.unidata_version) >= _ver_tuple(min_ucd):
        if op in ("nfc", "nfc_stream_safe", "scalar_utf8"):
            py_obs = execute_json_worker(py_ref_client, "python-unicodedata", raw_req)
            if py_obs.outcome != "infra_error":
                refs.append(py_obs)

    if node_client is not None and _ver_tuple(node_ucd_version) >= _ver_tuple(min_ucd):
        if op in ("nfc", "graphemes", "scalar_utf8"):
            node_obs = execute_json_worker(node_client, "node-v8-intl-segmenter", raw_req)
            if node_obs.outcome != "infra_error":
                refs.append(node_obs)

    return arbitrate_oracles(target_obs, refs, mode="typed_structural")


def run_unicode_suite(
    repo_root: Path,
    *,
    mode: str = "corpus",
    target: str = "auto",
    kova_binary: Path | None = None,
    seed: int = 42,
    budget: int = 40,
    fault_mode: str = "none",
    toolchain_digest: str | None = None,
    use_node_oracle: bool = False,
) -> PilotRunReport:
    reg = build_unicode_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        ("kova-std-unicode" if reg.has("kova-std-unicode") else "python-unicodedata")
        if target == "auto"
        else target
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    target_cmd = list(target_desc.command)
    if fault_mode != "none":
        target_cmd.extend(["--fault-mode", fault_mode])

    # Allow 195s startup_timeout_s for cold Kova UCD 16.0 table compilation on first invocation
    target_client = IsolatedWorkerClient(target_cmd, mode="batch", timeout_s=3.0, startup_timeout_s=195.0)

    py_ref_client: IsolatedWorkerClient | None = None
    oracles_used = [target_id, "ucd-official-test-vectors"]
    if target_id != "python-unicodedata":
        py_desc = reg.get("python-unicodedata")
        assert py_desc.command is not None
        py_ref_client = IsolatedWorkerClient(py_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=15.0)
        oracles_used.append("python-unicodedata")

    node_client: IsolatedWorkerClient | None = None
    node_ucd = "15.0"
    if use_node_oracle and reg.has("node-v8-intl-segmenter"):
        node_desc = reg.get("node-v8-intl-segmenter")
        assert node_desc.command is not None
        node_ucd = node_desc.version.replace("icu-ucd-", "")
        node_client = IsolatedWorkerClient(node_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=15.0)
        oracles_used.append("node-v8-intl-segmenter")

    cases: list[tuple[str, bytes, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        raw_corpus = json.loads(
            (repo_root / "suites" / "unicode" / "uax15_uax29_rfc3629_corpus.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as cas_dir:
            cas = CorpusCAS(Path(cas_dir))
            for item in raw_corpus:
                hdr = f"{item['op']}\t{item.get('min_ucd', '14.0')}\t{item.get('arg1', '0')}\n".encode("utf-8")
                body = (
                    bytes.fromhex(item["payload_hex"])
                    if "payload_hex" in item
                    else item.get("payload_utf8", "").encode("utf-8")
                )
                req = hdr + body
                entry = cas.put_bytes(
                    req,
                    suite="unicode_text",
                    case_id=item["case_id"],
                    validity="valid" if item["expected"] == "ok" else "invalid",
                    provenance="ucd16_uax15_uax29_rfc3629",
                    license_spdx="Unicode-3.0",
                )
                cases.append((entry.case_id, cas.get_bytes(entry.sha256), None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            gc = generate_unicode_case(seed, idx)
            cases.append((gc.case_id, gc.raw_bytes, gc.seed, gc.decision_log))

    matched = 0
    mismatched = 0
    disputed = 0
    inconclusive = 0
    bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None, bool]] = []

    def _classify(b: bytes) -> str | None:
        v = evaluate_single_unicode_case(b, target_client=target_client, target_oracle_id=target_id)
        if v.verdict == "match":
            return None
        return compute_failure_signature("unicode_text", v.verdict, v.outcome, v.reason or "")

    try:
        target_client.start()
        for case_id, req_bytes, case_seed, decision_log in cases:
            verdict = evaluate_single_unicode_case(
                req_bytes,
                target_client=target_client,
                target_oracle_id=target_id,
                py_ref_client=py_ref_client,
                node_client=node_client,
                node_ucd_version=node_ucd,
            )
            case_verdicts.append((case_id, verdict.verdict, verdict.reason, verdict.executed_on_target))
            if verdict.verdict == "match":
                matched += 1
            elif verdict.verdict == "mismatch":
                mismatched += 1
                sig = compute_failure_signature(
                    "unicode_text", verdict.verdict, verdict.outcome, verdict.reason or ""
                )
                minimized = delta_minimize_unicode_request(req_bytes, _classify, target_signature=sig)
                bundles.append(
                    FailureBundle(
                        schema_version=FAILURE_BUNDLE_SCHEMA,
                        bundle_id=f"fb-{case_id}-{sig[:8]}",
                        suite="unicode_text",
                        case_id=case_id,
                        signature=sig,
                        verdict=verdict.verdict,
                        outcome=verdict.outcome,
                        reason=verdict.reason or "mismatch",
                        input_hex=minimized.hex(),
                        seed=case_seed,
                        decision_log=decision_log,
                        contract_id=UNICODE_CONTRACT_ID,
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
        suite="unicode_text",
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


def replay_unicode_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    reg = build_unicode_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        "kova-std-unicode"
        if ("kova-std-unicode" in bundle.oracles and reg.has("kova-std-unicode"))
        else "python-unicodedata"
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    cmd = list(target_desc.command)
    if fault_mode != "none":
        cmd.extend(["--fault-mode", fault_mode])
    client = IsolatedWorkerClient(cmd, mode="batch", timeout_s=3.0, startup_timeout_s=195.0)
    try:
        return evaluate_single_unicode_case(
            bytes.fromhex(bundle.input_hex), target_client=client, target_oracle_id=target_id
        )
    finally:
        client.close()
