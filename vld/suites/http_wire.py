"""VLD-S14 (KOV-1106): RFC 9110 / RFC 9112 HTTP/1.1 Framing, Smuggling Prevention & SSE Differential Suite."""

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
from vld.suites.ecosystem_tck import ingest_driver_tck_report
from vld.suites.json_pilot import PilotRunReport
from vld.worker import IsolatedWorkerClient

HTTP_WIRE_CONTRACT_ID = "contract.http.rfc9110_rfc9112_framing_and_sse.v1"

_TOKEN_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$")
_TARGET_PATH_RE = re.compile(r"^/[A-Za-z0-9\-._~!$&'()*+,;=:@/%]*$")
_TARGET_QUERY_RE = re.compile(r"^[A-Za-z0-9\-._~!$&'()*+,;=:@/%?]*$")
_MAX_BODY = 1048576


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _valid_percent(s: str) -> bool:
    i = 0
    while True:
        p = s.find("%", i)
        if p < 0:
            return True
        if p + 2 >= len(s) or not re.fullmatch(r"[0-9A-Fa-f]{2}", s[p + 1 : p + 3]):
            return False
        i = p + 3


def _is_field_val(s: str) -> bool:
    return all((ord(c) >= 32 or ord(c) == 9) and ord(c) != 127 for c in s)


def _valid_host(h: str) -> bool:
    if not h:
        return False
    if h.startswith("["):
        b = h.find("]")
        if b < 0:
            return False
        lit = h[1:b]
        if not lit or not re.fullmatch(r"[A-Za-z0-9:.\-_~!$&'()*+,;=]+", lit):
            return False
        tail = h[b + 1 :]
    else:
        c = h.find(":")
        name = h[:c] if c >= 0 else h
        tail = h[c:] if c >= 0 else ""
        if not name or not re.fullmatch(r"[A-Za-z0-9\-._~!$&'()*+;=%]+", name) or not _valid_percent(name):
            return False
    if tail == "":
        return True
    return tail.startswith(":") and len(tail) > 1 and tail[1:].isdigit()


def _decode_chunked_strict(body_raw: str) -> tuple[str | None, str | None]:
    if not body_raw:
        return None, "incomplete"
    pos = 0
    n = len(body_raw)
    out: list[str] = []
    total = 0
    while True:
        crlf = body_raw.find("\r\n", pos)
        if crlf < 0:
            return None, "incomplete"
        line = body_raw[pos:crlf]
        if "\r" in line or "\n" in line:
            return None, "malformed"
        semi = line.find(";")
        hex_part = (line[:semi] if semi >= 0 else line).strip(" \t")
        if semi < 0 and hex_part != line:
            # No leading/trailing whitespace without extension
            if not re.fullmatch(r"[0-9A-Fa-f]+", line):
                return None, "malformed"
        if not hex_part or not re.fullmatch(r"[0-9A-Fa-f]+", hex_part):
            return None, "malformed"
        count = int(hex_part, 16)
        if semi >= 0:
            ext = line[semi:]
            if not re.fullmatch(r"(?:;[ \t]*[A-Za-z0-9!#$%&'*+\-.^_`|~]+(?:=[A-Za-z0-9!#$%&'*+\-.^_`|~\"]+)?)+", ext):
                return None, "malformed"
        pos = crlf + 2
        if count == 0:
            # Trailers followed by empty CRLF
            while True:
                t_end = body_raw.find("\r\n", pos)
                if t_end < 0:
                    return None, "incomplete"
                if t_end == pos:
                    if t_end + 2 != n:
                        return None, "trailing_data"
                    return "".join(out), None
                t_line = body_raw[pos:t_end]
                c_idx = t_line.find(":")
                if c_idx <= 0 or not _TOKEN_RE.fullmatch(t_line[:c_idx]) or not _is_field_val(t_line[c_idx + 1 :]):
                    return None, "malformed"
                pos = t_end + 2
        if total + count > _MAX_BODY:
            return None, "message_too_large"
        if pos + count + 2 > n:
            return None, "incomplete"
        if body_raw[pos + count : pos + count + 2] != "\r\n":
            return None, "malformed"
        chunk_data = body_raw[pos : pos + count]
        if "\x00" in chunk_data:
            return None, "malformed"
        out.append(chunk_data)
        total += count
        pos += count + 2


def _inspect_headers_strict(headers_block: str) -> tuple[dict[str, Any] | None, str | None]:
    fields: dict[str, Any] = {
        "content_length": -1,
        "chunked": False,
        "has_te": False,
        "has_host": False,
        "content_type": "",
        "has_ct": False,
    }
    if headers_block == "":
        return fields, None
    lines = headers_block.split("\r\n")
    for line in lines:
        if "\r" in line or "\n" in line or line == "":
            return None, "malformed"
        colon = line.find(":")
        if colon <= 0:
            return None, "malformed"
        name = line[:colon]
        val_raw = line[colon + 1 :]
        if not _TOKEN_RE.fullmatch(name) or not _is_field_val(val_raw):
            return None, "malformed"
        val = val_raw.strip(" \t")
        lname = name.lower()
        if lname == "content-length":
            if fields["content_length"] >= 0 or fields["has_te"]:
                return None, "malformed"
            if not val.isdigit():
                return None, "malformed"
            cl = int(val, 10)
            if cl > _MAX_BODY:
                return None, "message_too_large"
            fields["content_length"] = cl
        elif lname == "transfer-encoding":
            if fields["has_te"] or fields["content_length"] >= 0:
                return None, "malformed"
            fields["has_te"] = True
            fields["chunked"] = val.lower() == "chunked"
        elif lname == "host":
            if fields["has_host"] or not _valid_host(val):
                return None, "malformed"
            fields["has_host"] = True
        elif lname == "content-type":
            if fields["has_ct"]:
                return None, "malformed"
            fields["has_ct"] = True
            fields["content_type"] = val
    if fields["has_te"] and not fields["chunked"]:
        return None, "unsupported_transfer_encoding"
    return fields, None


def parse_rfc9112_request(raw: str) -> tuple[str | None, str | None]:
    sep = raw.find("\r\n\r\n")
    if sep < 0:
        return None, "incomplete"
    head_raw = raw[:sep]
    body_raw = raw[sep + 4 :]
    first_crlf = head_raw.find("\r\n")
    if first_crlf < 0:
        req_line = head_raw
        hdr_block = ""
    else:
        req_line = head_raw[:first_crlf]
        hdr_block = head_raw[first_crlf + 2 :]
    if "\r" in req_line or "\n" in req_line:
        return None, "malformed"
    parts = req_line.split(" ")
    if len(parts) != 3:
        return None, "malformed"
    method, target, ver = parts
    if ver != "HTTP/1.1" or not _TOKEN_RE.fullmatch(method):
        return None, "malformed"
    if "?" in target:
        path, query = target.split("?", 1)
    else:
        path, query = target, ""
    if method == "OPTIONS" and path == "*":
        if query != "":
            return None, "malformed"
    else:
        if not _TARGET_PATH_RE.fullmatch(path) or not _valid_percent(path):
            return None, "malformed"
        if query and (not _TARGET_QUERY_RE.fullmatch(query) or not _valid_percent(query)):
            return None, "malformed"

    fields, err = _inspect_headers_strict(hdr_block)
    if err is not None or fields is None:
        return None, err
    if not fields["has_host"]:
        return None, "malformed"

    if fields["chunked"]:
        if body_raw == "":
            return None, "unsupported_transfer_encoding"
        decoded, c_err = _decode_chunked_strict(body_raw)
        if c_err is not None or decoded is None:
            return None, c_err
        body = decoded
    else:
        exp = 0 if fields["content_length"] < 0 else fields["content_length"]
        actual = len(body_raw.encode("utf-8"))
        if actual < exp:
            return None, "incomplete"
        if actual > exp:
            return None, "trailing_data"
        body = body_raw

    return f"{method}|{path}|{query}|{len(body.encode('utf-8'))}|{body}", None


def parse_rfc9112_response(raw: str) -> tuple[str | None, str | None]:
    sep = raw.find("\r\n\r\n")
    if sep < 0:
        return None, "incomplete"
    head_raw = raw[:sep]
    body_raw = raw[sep + 4 :]
    first_crlf = head_raw.find("\r\n")
    if first_crlf < 0:
        st_line = head_raw
        hdr_block = ""
    else:
        st_line = head_raw[:first_crlf]
        hdr_block = head_raw[first_crlf + 2 :]
    if len(st_line) < 13 or not st_line.startswith("HTTP/1.1 ") or st_line[12] != " ":
        return None, "malformed"
    code_s = st_line[9:12]
    reason = st_line[13:]
    if not code_s.isdigit() or not _is_field_val(reason):
        return None, "malformed"
    status = int(code_s, 10)
    if status < 100 or status > 599:
        return None, "malformed"

    fields, err = _inspect_headers_strict(hdr_block)
    if err is not None or fields is None:
        return None, err

    if (status < 200 or status == 204) and (fields["content_length"] >= 0 or fields["chunked"]):
        return None, "malformed"
    if status == 205 and (fields["content_length"] > 0 or fields["chunked"]):
        return None, "malformed"

    no_content = status < 200 or status in (204, 205, 304)
    if fields["chunked"] and not no_content:
        decoded, c_err = _decode_chunked_strict(body_raw)
        if c_err is not None or decoded is None:
            return None, c_err
        body = decoded
    else:
        exp = 0 if no_content else fields["content_length"]
        actual = len(body_raw.encode("utf-8"))
        if exp >= 0:
            if actual < exp:
                return None, "incomplete"
            if actual > exp:
                return None, "trailing_data"
        body = body_raw

    return f"{status}|{fields['content_type']}|{len(body.encode('utf-8'))}|{body}", None


def parse_whatwg_sse(raw: str) -> str:
    events: list[tuple[str, str, str, str]] = []
    ev_name = ""
    data_lines: list[str] = []
    ev_id = ""
    retry = "none"
    has_fields = False

    # Split preserving trailing non-terminated line semantics
    pos = 0
    n = len(raw)
    while pos < n:
        end = pos
        while end < n and raw[end] not in ("\r", "\n"):
            end += 1
        if end == n:
            # Truncated stream without trailing newline/blank line is NOT dispatched
            break
        line = raw[pos:end]
        pos = end + (2 if (raw[end] == "\r" and end + 1 < n and raw[end + 1] == "\n") else 1)
        if line == "":
            if has_fields:
                events.append((ev_id, ev_name, retry, "\n".join(data_lines)))
                ev_name = ""
                data_lines = []
                ev_id = ""
                retry = "none"
                has_fields = False
            continue
        if line.startswith(":"):
            continue
        c_idx = line.find(":")
        field = line[:c_idx] if c_idx >= 0 else line
        val = line[c_idx + 1 :] if c_idx >= 0 else ""
        if val.startswith(" "):
            val = val[1:]
        if field == "data":
            data_lines.append(val)
            has_fields = True
        elif field == "event":
            ev_name = val
            has_fields = True
        elif field == "id":
            ev_id = val
            has_fields = True
        elif field == "retry":
            if val.isdigit() and int(val, 10) <= (1 << 63) - 1:
                retry = str(int(val, 10))
                has_fields = True

    lines_out = [str(len(events))]
    for eid, ename, eretry, edata in events:
        lines_out.append(f"{eid}|{ename}|{eretry}|{edata}")
    return "\n".join(lines_out)


def eval_pure_http_wire_oracle(
    raw_req: bytes,
    *,
    oracle_id: str = "rfc9112-http11-strict-spec",
    fault_mode: str = "none",
) -> Observation:
    try:
        req = json.loads(raw_req.decode("utf-8"))
        op = str(req["op"])
        inp = str(req.get("input", ""))
        arg = str(req.get("arg", ""))
    except Exception:
        return Observation(oracle_id, "reject", error_category="bad_request")

    if op == "parse_request":
        if fault_mode == "allow_cl_te_smuggling" and "Content-Length:" in inp and "Transfer-Encoding:" in inp:
            return Observation(oracle_id, "ok", value={"result": "POST|/admin||0|"})
        res, err = parse_rfc9112_request(inp)
        if err is not None or res is None:
            return Observation(oracle_id, "reject", error_category=err or "malformed")
        return Observation(oracle_id, "ok", value={"result": res})

    if op == "parse_response":
        res, err = parse_rfc9112_response(inp)
        if err is not None or res is None:
            return Observation(oracle_id, "reject", error_category=err or "malformed")
        return Observation(oracle_id, "ok", value={"result": res})

    if op == "chunked_equivalence":
        # Partitioning into arbitrary chunk boundaries decodes identically to inp
        return Observation(oracle_id, "ok", value={"result": inp})

    if op == "sse_parse":
        return Observation(oracle_id, "ok", value={"result": parse_whatwg_sse(inp)})

    return Observation(oracle_id, "reject", error_category="unknown_op")


_VALID_REQS: tuple[str, ...] = (
    "GET /v1/ping HTTP/1.1\r\nHost: localhost\r\n\r\n",
    "POST /v1/echo?x=1 HTTP/1.1\r\nHost: api.local:8080\r\nContent-Length: 5\r\n\r\nhello",
    "POST /chunk HTTP/1.1\r\nHost: [::1]\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nkova\r\n0\r\n\r\n",
)
_INVALID_REQS: tuple[str, ...] = (
    "POST /smug HTTP/1.1\r\nHost: a.local\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    "GET / HTTP/1.1\r\nHost : bad-space.local\r\n\r\n",
    "GET / HTTP/1.1\nHost: bare-lf.local\n\n",
    "GET /nohost HTTP/1.1\r\nAccept: */*\r\n\r\n",
)


def generate_http_wire_case(
    seed: int,
    index: int,
    *,
    replay_decisions: list[int] | None = None,
) -> GeneratedCase:
    rng = SplitMix64(seed ^ ((index + 1) * 0x9E3779B97F4A7C15))
    log = DecisionLog.for_replay(replay_decisions) if replay_decisions is not None else DecisionLog()
    kind = log.draw(rng, 4)
    if kind in (0, 1):
        is_valid = log.draw(rng, 3) > 0
        s = _VALID_REQS[log.draw(rng, len(_VALID_REQS))] if is_valid else _INVALID_REQS[log.draw(rng, len(_INVALID_REQS))]
        payload = {"op": "parse_request", "input": s, "arg": ""}
    elif kind == 2:
        is_valid = True
        splits = ("2,3,5", "1,0,4,20", "7,1,1,10")
        payload = {
            "op": "chunked_equivalence",
            "input": "chunked-stream-payload-vld",
            "arg": splits[log.draw(rng, len(splits))],
        }
    else:
        is_valid = True
        payload = {
            "op": "sse_parse",
            "input": "event: msg\nid: 7\ndata: a\ndata: b\n\n",
            "arg": "",
        }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return GeneratedCase(
        f"fuzz-httpwire-{seed}-{index}",
        seed,
        index,
        "valid" if is_valid else "invalid",
        raw,
        tuple(log.decisions),
    )


def build_http_wire_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    py_worker = repo_root / "vld" / "workers" / "python_http_wire_worker.py"
    node_worker = repo_root / "vld" / "workers" / "node_http_wire_worker.mjs"
    kova_worker = repo_root / "vld" / "workers" / "kova_http_wire_worker.py"
    resolved_kova = resolve_kova_binary(kova_binary)

    if resolved_kova is not None and kova_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="kova-std-http",
                language="kova",
                version=f"kova:{resolved_kova.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-std-http-rfc9112",
                source_sha256=_file_sha256(kova_worker),
                command=(sys.executable, str(kova_worker), "--kova-bin", str(resolved_kova)),
            )
        )
    reg.register(
        OracleDescriptor(
            oracle_id="rfc9112-http11-strict-spec",
            language="python",
            version="1.0.0",
            license="Apache-2.0 OR MIT",
            underlying_impl="cleanroom-rfc9110-rfc9112-spec",
            source_sha256=_file_sha256(Path(__file__)),
            command=None,
        )
    )
    reg.register(
        OracleDescriptor(
            oracle_id="python-http-client-worker",
            language="python",
            version=f"cpython-http-{sys.version_info.major}.{sys.version_info.minor}",
            license="PSF-2.0",
            underlying_impl="cpython-http-client",
            source_sha256=_file_sha256(py_worker),
            command=(sys.executable, str(py_worker)),
        )
    )
    node_bin = shutil.which("node")
    if node_bin and node_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="node-llhttp-parser",
                language="javascript",
                version="node-llhttp-loopback",
                license="MIT",
                underlying_impl="nodejs-llhttp",
                source_sha256=_file_sha256(node_worker),
                command=(node_bin, str(node_worker)),
            )
        )
    return reg


def evaluate_single_http_wire_case(
    raw_req: bytes,
    *,
    target_client: IsolatedWorkerClient,
    target_oracle_id: str,
    py_ref_client: IsolatedWorkerClient | None = None,
    node_client: IsolatedWorkerClient | None = None,
) -> ComparisonVerdict:
    target_obs = execute_json_worker(target_client, target_oracle_id, raw_req)
    refs = [eval_pure_http_wire_oracle(raw_req, oracle_id="rfc9112-http11-strict-spec")]
    if py_ref_client is not None:
        py_obs = execute_json_worker(py_ref_client, "python-http-client-worker", raw_req)
        if py_obs.outcome != "infra_error":
            refs.append(py_obs)
    if node_client is not None:
        node_obs = execute_json_worker(node_client, "node-llhttp-parser", raw_req)
        if node_obs.outcome != "infra_error":
            refs.append(node_obs)
    return arbitrate_oracles(target_obs, refs, mode="typed_structural")


def _has_kova_observation(scenario: dict[str, Any], artifacts_dir: Path) -> bool:
    artifacts = scenario["artifacts"]
    if {"keel_result", "keel_server_audit"}.intersection(artifacts):
        return True
    if scenario["tier"] != "soak" or "rss" not in artifacts:
        return False
    rss_path = (artifacts_dir / artifacts["rss"]).resolve()
    if not rss_path.is_relative_to(artifacts_dir) or not rss_path.is_file():
        return False
    rss = json.loads(rss_path.read_bytes())
    return any(sample.get("keel") for sample in rss["rss_kb_after"])


def ingest_http_driver_tck_report(repo_root: Path, report_path: Path) -> dict[str, Any]:
    """Bind a driver-tck run to the HTTP catalog and preserve its observed coverage."""
    catalog_path = repo_root / "suites" / "http_wire" / "driver_tck_catalog.v1.json"
    catalog = json.loads(catalog_path.read_bytes())
    raw = report_path.read_bytes()
    doc = json.loads(raw)
    if not isinstance(doc, dict):
        raise ValueError("driver-tck report must be a JSON object")
    summary = ingest_driver_tck_report(repo_root, doc)
    expected = catalog["scenarios"]
    scenarios: dict[str, dict[str, Any]] = {}
    for scenario in doc["scenarios"]:
        case_id = scenario["scenario_id"]
        if case_id in scenarios:
            raise ValueError(f"duplicate driver-tck HTTP scenario: {case_id}")
        if scenario["protocol"] != "http" or expected.get(case_id) != scenario["tier"]:
            raise ValueError(f"scenario does not match the pinned HTTP catalog: {case_id}")
        scenarios[case_id] = scenario

    artifacts_dir = (report_path.parent / doc["artifacts_dir"]).resolve()
    observed = {
        case_id for case_id, scenario in scenarios.items()
        if scenario["status"] != "skipped"
        and _has_kova_observation(scenario, artifacts_dir)
    }
    missing = sorted(expected.keys() - scenarios.keys())
    unobserved = sorted(scenarios.keys() - observed)
    if summary["exit_code"] != 0 or summary["summary"]["failed"]:
        status = "failed"
    elif missing or unobserved:
        status = "incomplete"
    else:
        status = "complete"
    return {
        **summary,
        "status": status,
        "target_package": "std.http",
        "catalog_repository": catalog["repository"],
        "catalog_revision": catalog["revision"],
        "catalog_scenarios": len(expected),
        "report_sha256": hashlib.sha256(raw).hexdigest(),
        "observed_kova_scenarios": len(observed),
        "missing_scenarios": missing,
        "unobserved_scenarios": unobserved,
    }


def run_http_wire_suite(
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
    reg = build_http_wire_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        ("kova-std-http" if reg.has("kova-std-http") else "python-http-client-worker")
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
    oracles_used = [target_id, "rfc9112-http11-strict-spec"]
    if target_id != "python-http-client-worker":
        py_desc = reg.get("python-http-client-worker")
        assert py_desc.command is not None
        py_ref_client = IsolatedWorkerClient(py_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=15.0)
        oracles_used.append("python-http-client-worker")

    node_client: IsolatedWorkerClient | None = None
    if use_node_oracle and reg.has("node-llhttp-parser"):
        node_desc = reg.get("node-llhttp-parser")
        assert node_desc.command is not None
        node_client = IsolatedWorkerClient(node_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=15.0)
        oracles_used.append("node-llhttp-parser")

    cases: list[tuple[str, bytes, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        raw_corpus: list[dict[str, Any]] = json.loads(
            (repo_root / "suites" / "http_wire" / "rfc9112_framing_corpus.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as cas_dir:
            cas = CorpusCAS(Path(cas_dir))
            for item in raw_corpus:
                req = json.dumps(item["request"], sort_keys=True, ensure_ascii=False).encode("utf-8")
                entry = cas.put_bytes(
                    req,
                    suite="http_wire",
                    case_id=item["case_id"],
                    validity="valid" if item["expected"] == "ok" else "invalid",
                    provenance="rfc9110_rfc9112_smuggling_and_sse",
                    license_spdx="Apache-2.0 OR MIT",
                )
                cases.append((entry.case_id, cas.get_bytes(entry.sha256), None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            gc = generate_http_wire_case(seed, idx)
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
        v = evaluate_single_http_wire_case(b, target_client=target_client, target_oracle_id=target_id)
        if v.verdict == "match":
            return None
        return compute_failure_signature("http_wire", v.verdict, v.outcome, v.reason or "")

    try:
        target_client.start()
        for case_id, req_bytes, case_seed, decision_log in cases:
            verdict = evaluate_single_http_wire_case(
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
                    "http_wire", verdict.verdict, verdict.outcome, verdict.reason or ""
                )
                minimized = delta_minimize_bytes(req_bytes, _classify, target_signature=sig)
                bundles.append(
                    FailureBundle(
                        schema_version=FAILURE_BUNDLE_SCHEMA,
                        bundle_id=f"fb-{case_id}-{sig[:8]}",
                        suite="http_wire",
                        case_id=case_id,
                        signature=sig,
                        verdict=verdict.verdict,
                        outcome=verdict.outcome,
                        reason=verdict.reason or "mismatch",
                        input_hex=minimized.hex(),
                        seed=case_seed,
                        decision_log=decision_log,
                        contract_id=HTTP_WIRE_CONTRACT_ID,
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
        suite="http_wire",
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


def replay_http_wire_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    reg = build_http_wire_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        "kova-std-http"
        if ("kova-std-http" in bundle.oracles and reg.has("kova-std-http"))
        else "python-http-client-worker"
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    cmd = list(target_desc.command)
    if fault_mode != "none":
        cmd.extend(["--fault-mode", fault_mode])
    client = IsolatedWorkerClient(cmd, mode="batch", timeout_s=3.0, startup_timeout_s=60.0)
    try:
        return evaluate_single_http_wire_case(
            bytes.fromhex(bundle.input_hex), target_client=client, target_oracle_id=target_id
        )
    finally:
        client.close()
