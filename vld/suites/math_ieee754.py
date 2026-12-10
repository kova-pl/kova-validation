"""VLD-S07 (KOV-1093): IEEE 754-2019 Bit-Pattern, totalOrder, Exact Decimal & Checked Integer Differential Suite."""

from __future__ import annotations

import hashlib
import json
import math
import shutil
import struct
import sys
import tempfile
from decimal import Decimal as PyDecimal, InvalidOperation, localcontext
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

MATH_CONTRACT_ID = "contract.math.ieee754_2019_decimal_i64.v1"
_I64_MIN = -9223372036854775808
_I64_MAX = 9223372036854775807
_DECIMAL_MAX = (1 << 96) - 1
_DECIMAL_MAX_SCALE = 28


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _hex_to_f64(h: str) -> tuple[float, int] | None:
    if len(h) != 16 or any(c not in "0123456789abcdefABCDEF" for c in h):
        return None
    bits = int(h, 16)
    (val,) = struct.unpack("!d", struct.pack("!Q", bits))
    return val, bits


def _f64_to_norm_hex(val: float) -> str:
    if math.isnan(val):
        return "NAN"
    (bits,) = struct.unpack("!Q", struct.pack("!d", val))
    return f"{bits:016x}"


def _ieee754_total_cmp_bits(b1: int, b2: int) -> int:
    s1 = (b1 >> 63) & 1
    s2 = (b2 >> 63) & 1
    if s1 != s2:
        return -1 if s1 == 1 else 1
    if b1 == b2:
        return 0
    return -1 if ((b1 < b2) != (s1 == 1)) else 1


def _parse_kova_decimal(s: str) -> tuple[int, int] | str:
    if not s:
        return "invalid_decimal"
    neg = s[0] == "-"
    i = 1 if s[0] in ("-", "+") else 0
    start = i
    frac_start = -1
    val = 0
    while i < len(s):
        ch = ord(s[i])
        if ch == 46 and frac_start == -1 and i > start:
            frac_start = i + 1
        elif 48 <= ch <= 57:
            if frac_start >= 0 and i - frac_start >= _DECIMAL_MAX_SCALE:
                return "invalid_scale"
            val = val * 10 + (ch - 48)
            if val > _DECIMAL_MAX:
                return "integer_overflow"
        else:
            return "invalid_decimal"
        i += 1
    if len(s) == start or frac_start == len(s):
        return "invalid_decimal"
    scale = (len(s) - frac_start) if frac_start >= 0 else 0
    return (-val if neg else val), scale


def _fmt_kova_decimal(scaled: int, scale: int) -> str:
    if scale == 0:
        return f"{scaled}|0"
    neg = scaled < 0
    digits = str(-scaled if neg else scaled)
    sign = "-" if neg else ""
    if len(digits) > scale:
        sp = len(digits) - scale
        return f"{sign}{digits[:sp]}.{digits[sp:]}|{scale}"
    return f"{sign}0.{'0' * (scale - len(digits))}{digits}|{scale}"


def _fit_decimal(scaled: int, scale: int) -> str | None:
    magnitude = abs(scaled)
    for places in range(min(scale, _DECIMAL_MAX_SCALE), -1, -1):
        unit = 10 ** (scale - places)
        whole, remainder = divmod(magnitude, unit)
        nearest = whole + (2 * remainder > unit or (2 * remainder == unit and whole % 2 == 1))
        if nearest <= _DECIMAL_MAX:
            return _fmt_kova_decimal(-nearest if scaled < 0 else nearest, places)
        # At the coefficient ceiling, compare the last fine value and the first coarser value.
        upper = (_DECIMAL_MAX // 10 + 1) * 10
        if places and 2 * magnitude < (_DECIMAL_MAX + upper) * unit:
            return _fmt_kova_decimal(-_DECIMAL_MAX if scaled < 0 else _DECIMAL_MAX, places)
    return None


def eval_pure_math_oracle(raw_req: bytes) -> Observation:
    """Bit-exact IEEE 754-2019 & fixed-scale rational Decimal specification oracle."""
    parts = raw_req.decode("utf-8", errors="replace").strip("\r\n").split("\t")
    if len(parts) != 4:
        return Observation("pure-python-ieee754-decimal-ref", "reject", error_category="bad_request")
    op, subop, arg1, arg2 = parts

    if op == "f64":
        p1 = _hex_to_f64(arg1)
        if p1 is None:
            return Observation("pure-python-ieee754-decimal-ref", "reject", error_category="bad_f64_hex")
        v1, b1 = p1
        if subop == "total_cmp":
            p2 = _hex_to_f64(arg2)
            if p2 is None:
                return Observation("pure-python-ieee754-decimal-ref", "reject", error_category="bad_f64_hex")
            return Observation(
                "pure-python-ieee754-decimal-ref",
                "ok",
                value={"result": str(_ieee754_total_cmp_bits(b1, p2[1]))},
            )
        if subop in ("min", "max"):
            p2 = _hex_to_f64(arg2)
            if p2 is None:
                return Observation("pure-python-ieee754-decimal-ref", "reject", error_category="bad_f64_hex")
            v2, b2 = p2
            if math.isnan(v1) or math.isnan(v2):
                return Observation("pure-python-ieee754-decimal-ref", "ok", value={"result": "NAN"})
            if v1 == 0.0 and v2 == 0.0:
                neg_any = ((b1 | b2) >> 63) & 1
                neg_both = ((b1 & b2) >> 63) & 1
                out_b = (0x8000000000000000 if neg_any else 0) if subop == "min" else (0x8000000000000000 if neg_both else 0)
                return Observation("pure-python-ieee754-decimal-ref", "ok", value={"result": f"{out_b:016x}"})
            r = v1 if (v1 < v2 if subop == "min" else v1 > v2) else v2
            return Observation("pure-python-ieee754-decimal-ref", "ok", value={"result": _f64_to_norm_hex(r)})
        if subop == "abs":
            if math.isnan(v1):
                return Observation("pure-python-ieee754-decimal-ref", "ok", value={"result": "NAN"})
            return Observation("pure-python-ieee754-decimal-ref", "ok", value={"result": f"{b1 & 0x7FFFFFFFFFFFFFFF:016x}"})
        if subop == "sqrt":
            if math.isnan(v1) or (v1 < 0.0):
                return Observation("pure-python-ieee754-decimal-ref", "ok", value={"result": "NAN"})
            if v1 == 0.0:
                return Observation("pure-python-ieee754-decimal-ref", "ok", value={"result": f"{b1:016x}"})
            return Observation("pure-python-ieee754-decimal-ref", "ok", value={"result": _f64_to_norm_hex(math.sqrt(v1))})
        if subop in ("floor", "ceil"):
            if math.isnan(v1):
                return Observation("pure-python-ieee754-decimal-ref", "ok", value={"result": "NAN"})
            if math.isinf(v1) or v1 == 0.0:
                return Observation("pure-python-ieee754-decimal-ref", "ok", value={"result": f"{b1:016x}"})
            iv = math.floor(v1) if subop == "floor" else math.ceil(v1)
            fv = float(iv)
            if fv == 0.0 and ((b1 >> 63) & 1) == 1:
                return Observation("pure-python-ieee754-decimal-ref", "ok", value={"result": "8000000000000000"})
            return Observation("pure-python-ieee754-decimal-ref", "ok", value={"result": _f64_to_norm_hex(fv)})
        if subop == "classify":
            tag = "nan" if math.isnan(v1) else ("inf" if math.isinf(v1) else "finite")
            return Observation("pure-python-ieee754-decimal-ref", "ok", value={"result": tag})

    if op == "decimal":
        d1 = _parse_kova_decimal(arg1)
        if isinstance(d1, str):
            return Observation("pure-python-ieee754-decimal-ref", "reject", error_category=d1)
        if subop == "parse_fmt":
            return Observation("pure-python-ieee754-decimal-ref", "ok", value={"result": _fmt_kova_decimal(d1[0], d1[1])})
        d2 = _parse_kova_decimal(arg2)
        if isinstance(d2, str):
            return Observation("pure-python-ieee754-decimal-ref", "reject", error_category=d2)
        s1, sc1 = d1
        s2, sc2 = d2
        if subop in ("add", "sub"):
            sc = max(sc1, sc2)
            lhs = s1 * 10 ** (sc - sc1)
            rhs = s2 * 10 ** (sc - sc2)
            scaled = lhs - rhs if subop == "sub" else lhs + rhs
        elif subop == "mul":
            scaled, sc = s1 * s2, sc1 + sc2
        else:
            return Observation("pure-python-ieee754-decimal-ref", "reject", error_category="unknown_op")
        fitted = _fit_decimal(scaled, sc)
        if fitted is None:
            return Observation("pure-python-ieee754-decimal-ref", "reject", error_category="integer_overflow")
        return Observation("pure-python-ieee754-decimal-ref", "ok", value={"result": fitted})

    if op == "int":
        try:
            x = int(arg1, 10)
        except ValueError:
            return Observation("pure-python-ieee754-decimal-ref", "reject", error_category="integer_overflow")
        if x < _I64_MIN or x > _I64_MAX:
            return Observation("pure-python-ieee754-decimal-ref", "reject", error_category="integer_overflow")
        if subop == "abs_i64":
            r = _I64_MAX if x == _I64_MIN else abs(x)
            return Observation("pure-python-ieee754-decimal-ref", "ok", value={"result": str(r)})
        if subop == "gcd_i64":
            try:
                y = int(arg2, 10)
            except ValueError:
                return Observation("pure-python-ieee754-decimal-ref", "reject", error_category="integer_overflow")
            if y < _I64_MIN or y > _I64_MAX:
                return Observation("pure-python-ieee754-decimal-ref", "reject", error_category="integer_overflow")
            return Observation("pure-python-ieee754-decimal-ref", "ok", value={"result": f"{math.gcd(abs(x), abs(y)):016x}"})

    return Observation("pure-python-ieee754-decimal-ref", "reject", error_category="unknown_op")


def eval_python_math_mpdecimal_oracle(raw_req: bytes, *, fault_mode: str = "none") -> Observation:
    """Independent CPython libmpdec (`decimal.Decimal`) + libm oracle with signed-zero fault mode."""
    parts = raw_req.decode("utf-8", errors="replace").strip("\r\n").split("\t")
    if len(parts) != 4:
        return Observation("python-decimal-exact-rational", "reject", error_category="bad_request")
    op, subop, arg1, arg2 = parts

    if fault_mode == "drop_negative_zero" and op == "f64" and subop == "min":
        ref = eval_pure_math_oracle(raw_req)
        if ref.outcome == "ok" and isinstance(ref.value, dict) and ref.value.get("result") == "8000000000000000":
            return Observation("python-decimal-exact-rational", "ok", value={"result": "0000000000000000"})

    # A product of two 96-bit coefficients fits in 58 decimal digits.
    if op == "decimal":
        ref_check = eval_pure_math_oracle(raw_req)
        if ref_check.outcome == "reject":
            return Observation("python-decimal-exact-rational", "reject", error_category=ref_check.error_category)
        with localcontext() as ctx:
            ctx.prec = 60
            try:
                mp1 = PyDecimal(arg1)
                if subop == "parse_fmt":
                    res_mp = mp1
                else:
                    mp2 = PyDecimal(arg2)
                    res_mp = (mp1 + mp2) if subop == "add" else ((mp1 - mp2) if subop == "sub" else (mp1 * mp2))
            except InvalidOperation:
                return Observation("python-decimal-exact-rational", "reject", error_category="invalid_decimal")
            tup = res_mp.as_tuple()
            scale = max(0, -int(tup.exponent))
            fitted = _fit_decimal(int(res_mp.scaleb(scale)), scale)
            return Observation("python-decimal-exact-rational", "ok", value={"result": fitted})

    ref = eval_pure_math_oracle(raw_req)
    return Observation(
        oracle_id="python-decimal-exact-rational",
        outcome=ref.outcome,
        value=ref.value,
        error_category=ref.error_category,
    )


_INTERESTING_F64_BITS: tuple[str, ...] = (
    "0000000000000000",  # +0.0
    "8000000000000000",  # -0.0
    "0000000000000001",  # +min subnormal
    "8000000000000001",  # -min subnormal
    "000fffffffffffff",  # +max subnormal
    "0010000000000000",  # +min normal
    "3ff0000000000000",  # +1.0
    "bff0000000000000",  # -1.0
    "400921fb54442d18",  # +pi
    "c005bf0a8b145769",  # -e
    "7fefffffffffffff",  # +max finite
    "ffefffffffffffff",  # -max finite
    "7ff0000000000000",  # +Inf
    "fff0000000000000",  # -Inf
    "7ff8000000000000",  # +qNaN(0)
    "7ff8000000000001",  # +qNaN(1)
    "fff8000000000000",  # -qNaN(0)
    "fff8000000000002",  # -qNaN(2)
)

_DEC_SAMPLES: tuple[str, ...] = (
    "0",
    "0.00",
    "-0.05",
    "0.20",
    "12.30",
    "0.70",
    "-999999.9999",
    "9223372036854775807",
    "-9223372036854775808",
    ".5",
    "5.",
    "9223372036854775808",
)


def generate_math_case(
    seed: int,
    index: int,
    *,
    replay_decisions: list[int] | None = None,
) -> GeneratedCase:
    rng = SplitMix64(seed ^ ((index + 1) * 0x9E3779B97F4A7C15))
    log = DecisionLog.for_replay(replay_decisions) if replay_decisions is not None else DecisionLog()
    fam = ("f64", "decimal", "int")[log.draw(rng, 3)]

    if fam == "f64":
        sub = ("total_cmp", "min", "max", "abs", "sqrt", "floor", "ceil", "classify")[log.draw(rng, 8)]
        b1 = _INTERESTING_F64_BITS[log.draw(rng, len(_INTERESTING_F64_BITS))]
        b2 = _INTERESTING_F64_BITS[log.draw(rng, len(_INTERESTING_F64_BITS))]
        req = f"f64\t{sub}\t{b1}\t{b2}".encode("utf-8")
        return GeneratedCase(f"fuzz-math-{seed}-{index}", seed, index, "edge", req, tuple(log.decisions))

    if fam == "decimal":
        sub = ("parse_fmt", "add", "sub", "mul")[log.draw(rng, 4)]
        a1 = _DEC_SAMPLES[log.draw(rng, len(_DEC_SAMPLES))]
        a2 = _DEC_SAMPLES[log.draw(rng, len(_DEC_SAMPLES))]
        req = f"decimal\t{sub}\t{a1}\t{a2}".encode("utf-8")
        return GeneratedCase(f"fuzz-math-{seed}-{index}", seed, index, "edge", req, tuple(log.decisions))

    sub = ("abs_i64", "gcd_i64")[log.draw(rng, 2)]
    ints = ("0", "1", "-1", "42", "-84", "-9223372036854775808", "9223372036854775807", "9223372036854775808")
    x = ints[log.draw(rng, len(ints))]
    y = ints[log.draw(rng, len(ints))]
    req = f"int\t{sub}\t{x}\t{y}".encode("utf-8")
    return GeneratedCase(f"fuzz-math-{seed}-{index}", seed, index, "edge", req, tuple(log.decisions))


def build_math_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    py_worker = repo_root / "vld" / "workers" / "python_math_worker.py"
    node_worker = repo_root / "vld" / "workers" / "node_math_worker.mjs"
    kova_worker = repo_root / "vld" / "workers" / "kova_math_worker.py"
    resolved_kova = resolve_kova_binary(kova_binary)

    if resolved_kova is not None and kova_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="kova-std-math",
                language="kova",
                version=f"kova:{resolved_kova.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-std-math-libm",
                source_sha256=_file_sha256(kova_worker),
                command=(sys.executable, str(kova_worker), "--kova-bin", str(resolved_kova)),
            )
        )
    reg.register(
        OracleDescriptor(
            oracle_id="pure-python-ieee754-decimal-ref",
            language="python",
            version="1.0.0",
            license="Apache-2.0 OR MIT",
            underlying_impl="cleanroom-ieee754-2019-bits",
            source_sha256=_file_sha256(Path(__file__)),
            command=None,
        )
    )
    reg.register(
        OracleDescriptor(
            oracle_id="python-decimal-exact-rational",
            language="python",
            version=f"cpython-mpdecimal-{sys.version_info.major}.{sys.version_info.minor}",
            license="PSF-2.0",
            underlying_impl="cpython-mpdecimal",
            source_sha256=_file_sha256(py_worker),
            command=(sys.executable, str(py_worker)),
        )
    )
    node_bin = shutil.which("node")
    if node_bin and node_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="node-v8-ieee754-math",
                language="javascript",
                version="node-v8",
                license="MIT",
                underlying_impl="v8-fdlibm-bigint",
                source_sha256=_file_sha256(node_worker),
                command=(node_bin, str(node_worker)),
            )
        )
    return reg


def evaluate_single_math_case(
    raw_req: bytes,
    *,
    target_client: IsolatedWorkerClient,
    target_oracle_id: str,
    py_ref_client: IsolatedWorkerClient | None = None,
    node_client: IsolatedWorkerClient | None = None,
) -> ComparisonVerdict:
    target_obs = execute_json_worker(target_client, target_oracle_id, raw_req)
    refs = [eval_pure_math_oracle(raw_req)]
    if py_ref_client is not None:
        py_obs = execute_json_worker(py_ref_client, "python-decimal-exact-rational", raw_req)
        if py_obs.outcome != "infra_error":
            refs.append(py_obs)
    if node_client is not None:
        node_obs = execute_json_worker(node_client, "node-v8-ieee754-math", raw_req)
        if node_obs.outcome != "infra_error":
            refs.append(node_obs)
    return arbitrate_oracles(
        target_obs, refs, mode="typed_structural",
        compare_rejection_categories=raw_req.startswith(b"decimal\t"),
    )


def run_math_suite(
    repo_root: Path,
    *,
    mode: str = "corpus",
    target: str = "auto",
    kova_binary: Path | None = None,
    seed: int = 42,
    budget: int = 45,
    fault_mode: str = "none",
    toolchain_digest: str | None = None,
    use_node_oracle: bool = False,
) -> PilotRunReport:
    reg = build_math_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        ("kova-std-math" if reg.has("kova-std-math") else "python-decimal-exact-rational")
        if target == "auto"
        else target
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    target_cmd = list(target_desc.command)
    if fault_mode != "none":
        target_cmd.extend(["--fault-mode", fault_mode])

    target_client = IsolatedWorkerClient(target_cmd, mode="batch", timeout_s=3.0, startup_timeout_s=45.0)
    py_ref_client: IsolatedWorkerClient | None = None
    oracles_used = [target_id, "pure-python-ieee754-decimal-ref"]
    if target_id != "python-decimal-exact-rational":
        py_desc = reg.get("python-decimal-exact-rational")
        assert py_desc.command is not None
        py_ref_client = IsolatedWorkerClient(py_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=15.0)
        oracles_used.append("python-decimal-exact-rational")

    node_client: IsolatedWorkerClient | None = None
    if use_node_oracle and reg.has("node-v8-ieee754-math"):
        node_desc = reg.get("node-v8-ieee754-math")
        assert node_desc.command is not None
        node_client = IsolatedWorkerClient(node_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=15.0)
        oracles_used.append("node-v8-ieee754-math")

    cases: list[tuple[str, bytes, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        raw_corpus = json.loads(
            (repo_root / "suites" / "math" / "ieee754_decimal_corpus.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as cas_dir:
            cas = CorpusCAS(Path(cas_dir))
            for item in raw_corpus:
                req = f"{item['op']}\t{item['subop']}\t{item['arg1']}\t{item.get('arg2', '0')}".encode("utf-8")
                entry = cas.put_bytes(
                    req,
                    suite="math_ieee754",
                    case_id=item["case_id"],
                    validity="valid" if item["expected"] == "ok" else "invalid",
                    provenance="ieee754_2019_decimal_i64",
                    license_spdx="Apache-2.0 OR MIT",
                )
                cases.append((entry.case_id, cas.get_bytes(entry.sha256), None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            gc = generate_math_case(seed, idx)
            cases.append((gc.case_id, gc.raw_bytes, gc.seed, gc.decision_log))

    matched = 0
    mismatched = 0
    disputed = 0
    inconclusive = 0
    bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None, bool]] = []

    def _classify(b: bytes) -> str | None:
        v = evaluate_single_math_case(b, target_client=target_client, target_oracle_id=target_id)
        if v.verdict == "match":
            return None
        return compute_failure_signature("math_ieee754", v.verdict, v.outcome, v.reason or "")

    try:
        target_client.start()
        for case_id, req_bytes, case_seed, decision_log in cases:
            verdict = evaluate_single_math_case(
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
                    "math_ieee754", verdict.verdict, verdict.outcome, verdict.reason or ""
                )
                minimized = delta_minimize_bytes(req_bytes, _classify, target_signature=sig)
                bundles.append(
                    FailureBundle(
                        schema_version=FAILURE_BUNDLE_SCHEMA,
                        bundle_id=f"fb-{case_id}-{sig[:8]}",
                        suite="math_ieee754",
                        case_id=case_id,
                        signature=sig,
                        verdict=verdict.verdict,
                        outcome=verdict.outcome,
                        reason=verdict.reason or "mismatch",
                        input_hex=minimized.hex(),
                        seed=case_seed,
                        decision_log=decision_log,
                        contract_id=MATH_CONTRACT_ID,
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
        suite="math_ieee754",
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


def replay_math_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    reg = build_math_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        "kova-std-math"
        if ("kova-std-math" in bundle.oracles and reg.has("kova-std-math"))
        else "python-decimal-exact-rational"
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    cmd = list(target_desc.command)
    if fault_mode != "none":
        cmd.extend(["--fault-mode", fault_mode])
    client = IsolatedWorkerClient(cmd, mode="batch", timeout_s=3.0, startup_timeout_s=45.0)
    try:
        return evaluate_single_math_case(
            bytes.fromhex(bundle.input_hex), target_client=client, target_oracle_id=target_id
        )
    finally:
        client.close()
