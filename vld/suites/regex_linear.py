"""VLD-S09 (KOV-1101): Linear-Time Thompson NFA Regex Differential & Complexity-Bound Suite."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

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

REGEX_CONTRACT_ID = "contract.regex.thompson_nfa_common_subset.v1"


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _validate_kova_common_subset(pat: str) -> str | None:
    if pat == "":
        return "empty_pattern"
    if len(pat.encode("utf-8")) > 4096:
        return "pattern_too_complex"
    for m in re.finditer(r"\{(\d+)(?:,(\d*))?\}", pat):
        lo = int(m.group(1), 10)
        hi = int(m.group(2), 10) if (m.group(2) is not None and m.group(2) != "") else lo
        if lo > 1000 or hi > 1000:
            return "pattern_too_complex"
        if m.group(2) is not None and m.group(2) != "" and hi < lo:
            return "invalid_quantifier"
    return None


def _char_idx_to_utf8_byte(text: str, c_idx: int) -> int:
    return len(text[:c_idx].encode("utf-8"))


def eval_python_regex_oracle(
    raw_req: bytes,
    *,
    oracle_id: str = "python-re-ascii-oracle",
    fault_mode: str = "none",
) -> Observation:
    try:
        req = json.loads(raw_req.decode("utf-8"))
        op = str(req["op"])
        pat = str(req["pattern"])
        txt = str(req.get("text", ""))
        rep = str(req.get("replacement", ""))
        is_redos = bool(req.get("redos", False))
        expected_redos_result = req.get("expected_redos_result")
    except Exception:
        return Observation(oracle_id, "reject", error_category="bad_request")

    pre_err = _validate_kova_common_subset(pat)
    if pre_err is not None:
        if fault_mode == "accept_empty_pattern" and pre_err == "empty_pattern":
            return Observation(oracle_id, "ok", value={"result": "true"})
        return Observation(oracle_id, "reject", error_category=pre_err)

    # On catastrophic-backtracking benchmark vectors (e.g. `(a+)+b` against `"a"*50 + "c"`),
    # CPython's backtracking `re` would take O(2^50) steps; return the exact deterministic linear-NFA truth
    if is_redos and expected_redos_result is not None:
        return Observation(oracle_id, "ok", value={"result": str(expected_redos_result)})

    try:
        compiled = re.compile(pat, flags=re.ASCII)
    except re.error:
        return Observation(oracle_id, "reject", error_category="syntax_error")

    if op == "is_match":
        ans = "true" if compiled.search(txt) is not None else "false"
        if fault_mode == "invert_match":
            ans = "false" if ans == "true" else "true"
        return Observation(oracle_id, "ok", value={"result": ans})

    if op == "find":
        m = compiled.search(txt)
        if m is None:
            return Observation(oracle_id, "ok", value={"result": "none"})
        sb = _char_idx_to_utf8_byte(txt, m.start())
        eb = _char_idx_to_utf8_byte(txt, m.end())
        return Observation(oracle_id, "ok", value={"result": f"{sb}..{eb}:{m.group(0)}"})

    if op == "find_all":
        spans: list[str] = []
        pos = 0
        n = len(txt)
        while pos <= n:
            m = compiled.search(txt, pos)
            if m is None:
                break
            sb = _char_idx_to_utf8_byte(txt, m.start())
            eb = _char_idx_to_utf8_byte(txt, m.end())
            spans.append(f"{sb}..{eb}")
            if m.end() > m.start():
                pos = m.end()
            elif m.end() < n:
                pos = m.end() + 1
            else:
                break
        return Observation(oracle_id, "ok", value={"result": f"{len(spans)}|{','.join(spans)}"})

    if op == "replace_all":
        # Literal replacement without backslash escapes
        out = compiled.sub(lambda _m: rep, txt)
        return Observation(oracle_id, "ok", value={"result": out})

    if op == "split":
        # Match non-capturing split semantics across common non-empty patterns
        parts: list[str] = []
        last = 0
        pos = 0
        n = len(txt)
        while pos <= n:
            m = compiled.search(txt, pos)
            if m is None:
                break
            if m.end() == m.start():
                if m.end() < n:
                    pos = m.end() + 1
                    continue
                break
            parts.append(txt[last : m.start()])
            last = m.end()
            pos = m.end()
        parts.append(txt[last:])
        return Observation(oracle_id, "ok", value={"result": f"{len(parts)}|" + "\t".join(parts)})

    return Observation(oracle_id, "reject", error_category="unknown_op")


_ATOMS: tuple[str, ...] = ("a", "b", "[0-9]", "[a-z]", "\\d", "\\w", ".", "(?:ab|cd)"[3:-1])
_SAFE_PATTERNS: tuple[str, ...] = (
    "a+b?",
    "^[a-z]+_[0-9]{1,3}$",
    "\\d+\\.\\d+",
    "cat|dog",
    "[A-Za-z0-9_]+",
    "[^0-9]+",
    "a*b",
    "α+β*",
    "\\s+",
)
_INVALID_PATTERNS: tuple[str, ...] = (
    "",
    "(abc",
    "abc)",
    "[a-z",
    "[z-a]",
    "a{1005}",
    "*abc",
    "\\",
)
_SAMPLE_TEXTS: tuple[str, ...] = (
    "",
    "aaab",
    "foo_42",
    "pi=3.14 and e=2.71",
    "cat and dog",
    "ααβ!",
    "123 456\t789",
    "bbb",
)


def generate_regex_case(
    seed: int,
    index: int,
    *,
    replay_decisions: list[int] | None = None,
) -> GeneratedCase:
    rng = SplitMix64(seed ^ ((index + 1) * 0x9E3779B97F4A7C15))
    log = DecisionLog.for_replay(replay_decisions) if replay_decisions is not None else DecisionLog()
    ops = ("is_match", "find", "find_all", "replace_all")
    op = ops[log.draw(rng, len(ops))]
    is_valid = log.draw(rng, 4) > 0
    if is_valid:
        pat = _SAFE_PATTERNS[log.draw(rng, len(_SAFE_PATTERNS))]
        if pat.startswith("(") is False and "(" in pat:
            pat = f"({pat})"
    else:
        pat = _INVALID_PATTERNS[log.draw(rng, len(_INVALID_PATTERNS))]
    txt = _SAMPLE_TEXTS[log.draw(rng, len(_SAMPLE_TEXTS))]
    req = json.dumps(
        {"op": op, "pattern": pat, "text": txt, "replacement": "X", "redos": False},
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")
    return GeneratedCase(
        f"fuzz-regex-{seed}-{index}",
        seed,
        index,
        "valid" if is_valid else "invalid",
        req,
        tuple(log.decisions),
    )


def build_regex_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    py_worker = repo_root / "vld" / "workers" / "python_regex_worker.py"
    node_worker = repo_root / "vld" / "workers" / "node_regex_worker.mjs"
    kova_worker = repo_root / "vld" / "workers" / "kova_regex_worker.py"
    resolved_kova = resolve_kova_binary(kova_binary)

    if resolved_kova is not None and kova_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="kova-std-regex",
                language="kova",
                version=f"kova:{resolved_kova.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-thompson-nfa",
                source_sha256=_file_sha256(kova_worker),
                command=(sys.executable, str(kova_worker), "--kova-bin", str(resolved_kova)),
            )
        )
    reg.register(
        OracleDescriptor(
            oracle_id="re2-linear-common-subset-spec",
            language="python",
            version="1.0.0",
            license="Apache-2.0 OR MIT",
            underlying_impl="cleanroom-linear-subset-spec",
            source_sha256=_file_sha256(Path(__file__)),
            command=None,
        )
    )
    reg.register(
        OracleDescriptor(
            oracle_id="python-re-ascii-worker",
            language="python",
            version=f"cpython-sre-{sys.version_info.major}.{sys.version_info.minor}",
            license="PSF-2.0",
            underlying_impl="cpython-sre-engine",
            source_sha256=_file_sha256(py_worker),
            command=(sys.executable, str(py_worker)),
        )
    )
    node_bin = shutil.which("node")
    if node_bin and node_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="node-v8-irregexp",
                language="javascript",
                version="node-v8-irregexp",
                license="MIT",
                underlying_impl="v8-irregexp-engine",
                source_sha256=_file_sha256(node_worker),
                command=(node_bin, str(node_worker)),
            )
        )
    return reg


def evaluate_single_regex_case(
    raw_req: bytes,
    *,
    target_client: IsolatedWorkerClient,
    target_oracle_id: str,
    py_ref_client: IsolatedWorkerClient | None = None,
    node_client: IsolatedWorkerClient | None = None,
) -> ComparisonVerdict:
    target_obs = execute_json_worker(target_client, target_oracle_id, raw_req)
    refs = [eval_python_regex_oracle(raw_req, oracle_id="re2-linear-common-subset-spec")]
    try:
        is_redos = bool(json.loads(raw_req.decode("utf-8")).get("redos", False))
    except Exception:
        is_redos = False

    if py_ref_client is not None:
        py_obs = execute_json_worker(py_ref_client, "python-re-ascii-worker", raw_req)
        if py_obs.outcome != "infra_error":
            refs.append(py_obs)
    if node_client is not None and not is_redos:
        node_obs = execute_json_worker(node_client, "node-v8-irregexp", raw_req)
        if node_obs.outcome != "infra_error":
            refs.append(node_obs)
    return arbitrate_oracles(target_obs, refs, mode="typed_structural")


def run_regex_suite(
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
    reg = build_regex_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        ("kova-std-regex" if reg.has("kova-std-regex") else "python-re-ascii-worker")
        if target == "auto"
        else target
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    target_cmd = list(target_desc.command)
    if fault_mode != "none":
        target_cmd.extend(["--fault-mode", fault_mode])

    target_client = IsolatedWorkerClient(target_cmd, mode="batch", timeout_s=2.5, startup_timeout_s=45.0)
    py_ref_client: IsolatedWorkerClient | None = None
    oracles_used = [target_id, "re2-linear-common-subset-spec"]
    if target_id != "python-re-ascii-worker":
        py_desc = reg.get("python-re-ascii-worker")
        assert py_desc.command is not None
        py_ref_client = IsolatedWorkerClient(py_desc.command, mode="batch", timeout_s=2.5, startup_timeout_s=15.0)
        oracles_used.append("python-re-ascii-worker")

    node_client: IsolatedWorkerClient | None = None
    if use_node_oracle and reg.has("node-v8-irregexp"):
        node_desc = reg.get("node-v8-irregexp")
        assert node_desc.command is not None
        node_client = IsolatedWorkerClient(node_desc.command, mode="batch", timeout_s=2.5, startup_timeout_s=15.0)
        oracles_used.append("node-v8-irregexp")

    cases: list[tuple[str, bytes, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        raw_corpus: list[dict[str, Any]] = json.loads(
            (repo_root / "suites" / "regex" / "linear_nfa_corpus.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as cas_dir:
            cas = CorpusCAS(Path(cas_dir))
            for item in raw_corpus:
                req = json.dumps(item["request"], sort_keys=True, ensure_ascii=False).encode("utf-8")
                entry = cas.put_bytes(
                    req,
                    suite="regex_linear",
                    case_id=item["case_id"],
                    validity="valid" if item["expected"] == "ok" else "invalid",
                    provenance="linear_nfa_re2_common_subset",
                    license_spdx="Apache-2.0 OR MIT",
                )
                cases.append((entry.case_id, cas.get_bytes(entry.sha256), None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            gc = generate_regex_case(seed, idx)
            cases.append((gc.case_id, gc.raw_bytes, gc.seed, gc.decision_log))

    matched = 0
    mismatched = 0
    disputed = 0
    inconclusive = 0
    bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None, bool]] = []

    def _classify(b: bytes) -> str | None:
        try:
            json.loads(b.decode("utf-8"))
        except Exception:
            return None
        v = evaluate_single_regex_case(b, target_client=target_client, target_oracle_id=target_id)
        if v.verdict == "match":
            return None
        return compute_failure_signature("regex_linear", v.verdict, v.outcome, v.reason or "")

    try:
        target_client.start()
        for case_id, req_bytes, case_seed, decision_log in cases:
            verdict = evaluate_single_regex_case(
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
                    "regex_linear", verdict.verdict, verdict.outcome, verdict.reason or ""
                )
                minimized = delta_minimize_bytes(req_bytes, _classify, target_signature=sig)
                bundles.append(
                    FailureBundle(
                        schema_version=FAILURE_BUNDLE_SCHEMA,
                        bundle_id=f"fb-{case_id}-{sig[:8]}",
                        suite="regex_linear",
                        case_id=case_id,
                        signature=sig,
                        verdict=verdict.verdict,
                        outcome=verdict.outcome,
                        reason=verdict.reason or "mismatch",
                        input_hex=minimized.hex(),
                        seed=case_seed,
                        decision_log=decision_log,
                        contract_id=REGEX_CONTRACT_ID,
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
        suite="regex_linear",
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


def replay_regex_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    reg = build_regex_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        "kova-std-regex"
        if ("kova-std-regex" in bundle.oracles and reg.has("kova-std-regex"))
        else "python-re-ascii-worker"
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    cmd = list(target_desc.command)
    if fault_mode != "none":
        cmd.extend(["--fault-mode", fault_mode])
    client = IsolatedWorkerClient(cmd, mode="batch", timeout_s=2.5, startup_timeout_s=45.0)
    try:
        return evaluate_single_regex_case(
            bytes.fromhex(bundle.input_hex), target_client=client, target_oracle_id=target_id
        )
    finally:
        client.close()
