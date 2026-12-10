"""VLD-S13 (KOV-1105): JSON Schema Draft 2020-12 Offline Differential & Keyword-Matrix Suite."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sys
import tempfile
from decimal import Decimal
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

JSON_SCHEMA_CONTRACT_ID = "contract.json_schema.draft2020_12_offline.v1"

SUPPORTED_DIALECTS = frozenset((
    "https://json-schema.org/draft/2020-12/schema",
    "https://json-schema.org/draft/2020-12/schema#",
))
SUPPORTED_VOCABS = frozenset((
    "https://json-schema.org/draft/2020-12/vocab/core",
    "https://json-schema.org/draft/2020-12/vocab/applicator",
    "https://json-schema.org/draft/2020-12/vocab/validation",
    "https://json-schema.org/draft/2020-12/vocab/unevaluated",
    "https://json-schema.org/draft/2020-12/vocab/meta-data",
    "https://json-schema.org/draft/2020-12/vocab/content",
    "https://json-schema.org/draft/2020-12/vocab/format-annotation",
))


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class SchemaEngineError(Exception):
    def __init__(self, category: str) -> None:
        super().__init__(category)
        self.category = category


def _is_json_number(v: Any) -> bool:
    return not isinstance(v, bool) and isinstance(v, (int, Decimal, float))


def _to_decimal(v: Any) -> Decimal:
    if isinstance(v, Decimal):
        return v
    if isinstance(v, int):
        return Decimal(v)
    return Decimal(str(v))


def _is_json_integer(v: Any) -> bool:
    if not _is_json_number(v):
        return False
    d = _to_decimal(v)
    return d == d.to_integral_value()


def _json_math_eq(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a is b
    if _is_json_number(a) and _is_json_number(b):
        return _to_decimal(a) == _to_decimal(b)
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(_json_math_eq(x, y) for x, y in zip(a, b))
    if isinstance(a, dict):
        return set(a.keys()) == set(b.keys()) and all(_json_math_eq(a[k], b[k]) for k in a)
    return a == b


def _check_type(inst: Any, tname: str) -> bool:
    if tname == "null":
        return inst is None
    if tname == "boolean":
        return isinstance(inst, bool)
    if tname == "integer":
        return _is_json_integer(inst)
    if tname == "number":
        return _is_json_number(inst)
    if tname == "string":
        return isinstance(inst, str)
    if tname == "array":
        return isinstance(inst, list)
    if tname == "object":
        return isinstance(inst, dict)
    raise SchemaEngineError("invalid_type_keyword")


def _check_schema_meta(doc: Any) -> None:
    if isinstance(doc, bool):
        return
    if not isinstance(doc, dict):
        raise SchemaEngineError("invalid_schema")
    if "$schema" in doc:
        if not isinstance(doc["$schema"], str):
            raise SchemaEngineError("invalid_schema")
        if doc["$schema"] not in SUPPORTED_DIALECTS:
            raise SchemaEngineError("unsupported_dialect")
    if "$vocabulary" in doc:
        vocab = doc["$vocabulary"]
        if not isinstance(vocab, dict):
            raise SchemaEngineError("invalid_schema")
        for uri, req in vocab.items():
            if not isinstance(req, bool):
                raise SchemaEngineError("invalid_schema")
            if req and uri not in SUPPORTED_VOCABS:
                raise SchemaEngineError("unknown_required_vocabulary")


def _resolve_pointer(doc: Any, fragment: str) -> Any:
    if fragment in ("", "/"):
        if fragment == "":
            return doc
    if not fragment.startswith("/"):
        raise SchemaEngineError("unresolved_anchor_or_pointer")
    cur = doc
    for raw_tok in fragment[1:].split("/"):
        tok = raw_tok.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and tok in cur:
            cur = cur[tok]
        elif isinstance(cur, list) and tok.isdigit() and int(tok, 10) < len(cur):
            cur = cur[int(tok, 10)]
        else:
            raise SchemaEngineError("unresolved_ref")
    return cur


def evaluate_draft2020_12_offline(
    schema_text: str,
    instance_text: str,
    remotes: dict[str, str],
    *,
    max_ref_depth: int = 32,
) -> bool:
    try:
        root_doc = json.loads(schema_text, parse_float=Decimal)
        inst = json.loads(instance_text, parse_float=Decimal)
        remote_docs = {uri: json.loads(txt, parse_float=Decimal) for uri, txt in remotes.items()}
    except Exception as exc:
        raise SchemaEngineError("invalid_json") from exc

    _check_schema_meta(root_doc)
    for rdoc in remote_docs.values():
        _check_schema_meta(rdoc)

    root_base = root_doc.get("$id", "urn:vld:root") if isinstance(root_doc, dict) else "urn:vld:root"
    resources: dict[str, Any] = {root_base: root_doc}
    for uri, rdoc in remote_docs.items():
        resources[uri] = rdoc
        if isinstance(rdoc, dict) and isinstance(rdoc.get("$id"), str):
            resources[rdoc["$id"]] = rdoc

    def resolve_ref(base_uri: str, ref_str: str) -> tuple[str, Any]:
        if "#" in ref_str:
            uri_part, frag = ref_str.split("#", 1)
        else:
            uri_part, frag = ref_str, ""
        target_uri = uri_part if uri_part else base_uri
        if target_uri not in resources:
            raise SchemaEngineError("unresolved_ref")
        target_doc = resources[target_uri]
        return target_uri, _resolve_pointer(target_doc, frag)

    def eval_node(
        schema: Any,
        base_uri: str,
        val: Any,
        ref_depth: int,
    ) -> tuple[bool, set[str], set[int]]:
        if ref_depth > max_ref_depth:
            raise SchemaEngineError("ref_cycle_or_limit")
        if isinstance(schema, bool):
            return schema, set(), set()
        if not isinstance(schema, dict):
            raise SchemaEngineError("invalid_schema")

        if isinstance(schema.get("$id"), str) and schema["$id"]:
            base_uri = schema["$id"]
            resources.setdefault(base_uri, schema)

        valid = True
        ev_props: set[str] = set()
        ev_items: set[int] = set()

        if "$ref" in schema:
            if not isinstance(schema["$ref"], str):
                raise SchemaEngineError("invalid_schema")
            t_uri, t_node = resolve_ref(base_uri, schema["$ref"])
            r_ok, r_props, r_items = eval_node(t_node, t_uri, val, ref_depth + 1)
            if r_ok:
                ev_props |= r_props
                ev_items |= r_items
            else:
                valid = False

        if "type" in schema:
            t_spec = schema["type"]
            if isinstance(t_spec, str):
                if not _check_type(val, t_spec):
                    valid = False
            elif isinstance(t_spec, list):
                if not any(_check_type(val, t) for t in t_spec):
                    valid = False
            else:
                raise SchemaEngineError("invalid_schema")

        if "const" in schema and not _json_math_eq(val, schema["const"]):
            valid = False
        if "enum" in schema:
            if not isinstance(schema["enum"], list):
                raise SchemaEngineError("invalid_schema")
            if not any(_json_math_eq(val, opt) for opt in schema["enum"]):
                valid = False

        if _is_json_number(val):
            dv = _to_decimal(val)
            if "multipleOf" in schema:
                dm = _to_decimal(schema["multipleOf"])
                if dm <= 0:
                    raise SchemaEngineError("invalid_schema")
                if dv % dm != 0:
                    valid = False
            if "minimum" in schema and dv < _to_decimal(schema["minimum"]):
                valid = False
            if "exclusiveMinimum" in schema and dv <= _to_decimal(schema["exclusiveMinimum"]):
                valid = False
            if "maximum" in schema and dv > _to_decimal(schema["maximum"]):
                valid = False
            if "exclusiveMaximum" in schema and dv >= _to_decimal(schema["exclusiveMaximum"]):
                valid = False

        if isinstance(val, str):
            cp_len = len(val)
            if "minLength" in schema and cp_len < int(schema["minLength"]):
                valid = False
            if "maxLength" in schema and cp_len > int(schema["maxLength"]):
                valid = False
            if "pattern" in schema:
                try:
                    rx = re.compile(str(schema["pattern"]))
                except re.error as exc:
                    raise SchemaEngineError("invalid_pattern") from exc
                if rx.search(val) is None:
                    valid = False

        if isinstance(val, list):
            if "minItems" in schema and len(val) < int(schema["minItems"]):
                valid = False
            if "maxItems" in schema and len(val) > int(schema["maxItems"]):
                valid = False
            if schema.get("uniqueItems") is True:
                for i in range(len(val)):
                    for j in range(i + 1, len(val)):
                        if _json_math_eq(val[i], val[j]):
                            valid = False
                            break
            pref = schema.get("prefixItems")
            pref_len = 0
            if isinstance(pref, list):
                pref_len = len(pref)
                for idx, sub in enumerate(pref):
                    if idx < len(val):
                        s_ok, _, _ = eval_node(sub, base_uri, val[idx], ref_depth)
                        ev_items.add(idx)
                        if not s_ok:
                            valid = False
            if "items" in schema:
                for idx in range(pref_len, len(val)):
                    s_ok, _, _ = eval_node(schema["items"], base_uri, val[idx], ref_depth)
                    ev_items.add(idx)
                    if not s_ok:
                        valid = False
            if "contains" in schema:
                hit_indices: list[int] = []
                for idx, elem in enumerate(val):
                    c_ok, _, _ = eval_node(schema["contains"], base_uri, elem, ref_depth)
                    if c_ok:
                        hit_indices.append(idx)
                        ev_items.add(idx)
                min_c = int(schema.get("minContains", 1))
                if len(hit_indices) < min_c:
                    valid = False
                if "maxContains" in schema and len(hit_indices) > int(schema["maxContains"]):
                    valid = False

        if isinstance(val, dict):
            if "minProperties" in schema and len(val) < int(schema["minProperties"]):
                valid = False
            if "maxProperties" in schema and len(val) > int(schema["maxProperties"]):
                valid = False
            if "required" in schema:
                for rk in schema["required"]:
                    if rk not in val:
                        valid = False
            if "dependentRequired" in schema:
                for dk, req_list in schema["dependentRequired"].items():
                    if dk in val and any(r not in val for r in req_list):
                        valid = False
            local_props: set[str] = set()
            if isinstance(schema.get("properties"), dict):
                for pk, p_sub in schema["properties"].items():
                    if pk in val:
                        local_props.add(pk)
                        ev_props.add(pk)
                        p_ok, _, _ = eval_node(p_sub, base_uri, val[pk], ref_depth)
                        if not p_ok:
                            valid = False
            if isinstance(schema.get("patternProperties"), dict):
                for pat, p_sub in schema["patternProperties"].items():
                    rx = re.compile(pat)
                    for k, v_prop in val.items():
                        if rx.search(k):
                            local_props.add(k)
                            ev_props.add(k)
                            if not eval_node(p_sub, base_uri, v_prop, ref_depth)[0]:
                                valid = False
            if "additionalProperties" in schema:
                for k, v_prop in val.items():
                    if k not in local_props:
                        ev_props.add(k)
                        if not eval_node(schema["additionalProperties"], base_uri, v_prop, ref_depth)[0]:
                            valid = False

        if "allOf" in schema:
            for sub in schema["allOf"]:
                s_ok, s_p, s_i = eval_node(sub, base_uri, val, ref_depth)
                if s_ok:
                    ev_props |= s_p
                    ev_items |= s_i
                else:
                    valid = False
        if "anyOf" in schema:
            any_ok = False
            for sub in schema["anyOf"]:
                s_ok, s_p, s_i = eval_node(sub, base_uri, val, ref_depth)
                if s_ok:
                    any_ok = True
                    ev_props |= s_p
                    ev_items |= s_i
            if not any_ok:
                valid = False
        if "oneOf" in schema:
            hits = 0
            hit_p: set[str] = set()
            hit_i: set[int] = set()
            for sub in schema["oneOf"]:
                s_ok, s_p, s_i = eval_node(sub, base_uri, val, ref_depth)
                if s_ok:
                    hits += 1
                    hit_p |= s_p
                    hit_i |= s_i
            if hits == 1:
                ev_props |= hit_p
                ev_items |= hit_i
            else:
                valid = False
        if "not" in schema:
            if eval_node(schema["not"], base_uri, val, ref_depth)[0]:
                valid = False
        if "if" in schema:
            if_ok, if_p, if_i = eval_node(schema["if"], base_uri, val, ref_depth)
            if if_ok:
                ev_props |= if_p
                ev_items |= if_i
                if "then" in schema:
                    t_ok, t_p, t_i = eval_node(schema["then"], base_uri, val, ref_depth)
                    if t_ok:
                        ev_props |= t_p
                        ev_items |= t_i
                    else:
                        valid = False
            elif "else" in schema:
                e_ok, e_p, e_i = eval_node(schema["else"], base_uri, val, ref_depth)
                if e_ok:
                    ev_props |= e_p
                    ev_items |= e_i
                else:
                    valid = False

        if isinstance(val, dict) and "unevaluatedProperties" in schema:
            for k, v_prop in val.items():
                if k not in ev_props:
                    ev_props.add(k)
                    if not eval_node(schema["unevaluatedProperties"], base_uri, v_prop, ref_depth)[0]:
                        valid = False
        if isinstance(val, list) and "unevaluatedItems" in schema:
            for idx, elem in enumerate(val):
                if idx not in ev_items:
                    ev_items.add(idx)
                    if not eval_node(schema["unevaluatedItems"], base_uri, elem, ref_depth)[0]:
                        valid = False

        return valid, ev_props, ev_items

    return eval_node(root_doc, root_base, inst, 0)[0]


def eval_pure_json_schema_oracle(
    raw_req: bytes,
    *,
    oracle_id: str = "json-schema-official-suite",
    fault_mode: str = "none",
) -> Observation:
    try:
        req = json.loads(raw_req.decode("utf-8"))
        schema_s = str(req["schema"])
        inst_s = str(req["instance"])
        remotes = {str(k): str(v) for k, v in (req.get("remotes") or {}).items()}
    except Exception:
        return Observation(oracle_id, "reject", error_category="bad_request")

    if fault_mode == "treat_unsupported_dialect_as_valid" and "draft-07" in schema_s:
        return Observation(oracle_id, "ok", value={"valid": True})

    try:
        ok = evaluate_draft2020_12_offline(schema_s, inst_s, remotes)
    except SchemaEngineError as exc:
        return Observation(oracle_id, "reject", error_category=exc.category)
    return Observation(oracle_id, "ok", value={"valid": ok})


_SCHEMAS_AND_INSTANCES: tuple[tuple[str, str, bool], ...] = (
    ('{"type":"integer","minimum":0,"maximum":100}', "50", True),
    ('{"type":"integer","minimum":0,"maximum":100}', "150", True),
    ('{"type":"integer"}', "2.0", True),
    ('{"type":"string","minLength":2,"pattern":"^[a-z]+$"}', '"kova"', True),
    ('{"type":"array","prefixItems":[{"type":"integer"}],"items":false}', "[1, 2]", True),
    ('{"allOf":[{"properties":{"x":{"type":"integer"}}}],"unevaluatedProperties":false}', '{"x":1,"y":2}', True),
    ('{"$schema":"http://json-schema.org/draft-07/schema#"}', "1", False),
    ('{"$ref":"https://missing.kova.local/none.json"}', "{}", False),
)


def generate_json_schema_case(
    seed: int,
    index: int,
    *,
    replay_decisions: list[int] | None = None,
) -> GeneratedCase:
    rng = SplitMix64(seed ^ ((index + 1) * 0x9E3779B97F4A7C15))
    log = DecisionLog.for_replay(replay_decisions) if replay_decisions is not None else DecisionLog()
    sch, inst, is_valid_schema = _SCHEMAS_AND_INSTANCES[log.draw(rng, len(_SCHEMAS_AND_INSTANCES))]
    payload = {"schema": sch, "instance": inst, "remotes": {}}
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return GeneratedCase(
        f"fuzz-jsonschema-{seed}-{index}",
        seed,
        index,
        "valid" if is_valid_schema else "invalid",
        raw,
        tuple(log.decisions),
    )


def build_json_schema_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    py_worker = repo_root / "vld" / "workers" / "python_json_schema_worker.py"
    node_worker = repo_root / "vld" / "workers" / "node_json_schema_worker.mjs"
    kova_worker = repo_root / "vld" / "workers" / "kova_json_schema_worker.py"
    resolved_kova = resolve_kova_binary(kova_binary)

    if resolved_kova is not None and kova_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="kova-std-json-schema",
                language="kova",
                version=f"kova:{resolved_kova.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-std-schema-json2020",
                source_sha256=_file_sha256(kova_worker),
                command=(sys.executable, str(kova_worker), "--kova-bin", str(resolved_kova)),
            )
        )
    reg.register(
        OracleDescriptor(
            oracle_id="json-schema-official-suite",
            language="python",
            version="2020-12",
            license="Apache-2.0 OR MIT",
            underlying_impl="json-schema-org-test-suite",
            source_sha256=_file_sha256(Path(__file__)),
            command=None,
        )
    )
    reg.register(
        OracleDescriptor(
            oracle_id="python-jsonschema2020-worker",
            language="python",
            version=f"cpython-decimal-schema-{sys.version_info.major}.{sys.version_info.minor}",
            license="PSF-2.0",
            underlying_impl="cpython-decimal-draft2020-12",
            source_sha256=_file_sha256(py_worker),
            command=(sys.executable, str(py_worker)),
        )
    )
    node_bin = shutil.which("node")
    if node_bin and node_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="node-jsonschema2020-worker",
                language="javascript",
                version="node-draft2020-12",
                license="MIT",
                underlying_impl="v8-js-draft2020-12-validator",
                source_sha256=_file_sha256(node_worker),
                command=(node_bin, str(node_worker)),
            )
        )
    return reg


def evaluate_single_json_schema_case(
    raw_req: bytes,
    *,
    target_client: IsolatedWorkerClient,
    target_oracle_id: str,
    py_ref_client: IsolatedWorkerClient | None = None,
    node_client: IsolatedWorkerClient | None = None,
) -> ComparisonVerdict:
    target_obs = execute_json_worker(target_client, target_oracle_id, raw_req)
    refs = [eval_pure_json_schema_oracle(raw_req, oracle_id="json-schema-official-suite")]
    if py_ref_client is not None:
        py_obs = execute_json_worker(py_ref_client, "python-jsonschema2020-worker", raw_req)
        if py_obs.outcome != "infra_error":
            refs.append(py_obs)
    if node_client is not None:
        node_obs = execute_json_worker(node_client, "node-jsonschema2020-worker", raw_req)
        if node_obs.outcome != "infra_error":
            refs.append(node_obs)
    return arbitrate_oracles(target_obs, refs, mode="typed_structural")


def run_json_schema_suite(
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
    reg = build_json_schema_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        ("kova-std-json-schema" if reg.has("kova-std-json-schema") else "python-jsonschema2020-worker")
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
    oracles_used = [target_id, "json-schema-official-suite"]
    if target_id != "python-jsonschema2020-worker":
        py_desc = reg.get("python-jsonschema2020-worker")
        assert py_desc.command is not None
        py_ref_client = IsolatedWorkerClient(py_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=15.0)
        oracles_used.append("python-jsonschema2020-worker")

    node_client: IsolatedWorkerClient | None = None
    if use_node_oracle and reg.has("node-jsonschema2020-worker"):
        node_desc = reg.get("node-jsonschema2020-worker")
        assert node_desc.command is not None
        node_client = IsolatedWorkerClient(node_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=15.0)
        oracles_used.append("node-jsonschema2020-worker")

    cases: list[tuple[str, bytes, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        raw_corpus: list[dict[str, Any]] = json.loads(
            (repo_root / "suites" / "json_schema" / "draft2020_12_corpus.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as cas_dir:
            cas = CorpusCAS(Path(cas_dir))
            for item in raw_corpus:
                req = json.dumps(item["request"], sort_keys=True, ensure_ascii=False).encode("utf-8")
                entry = cas.put_bytes(
                    req,
                    suite="json_schema",
                    case_id=item["case_id"],
                    validity="valid" if item["expected"] == "ok" else "invalid",
                    provenance="json_schema_2020_12_official_style",
                    license_spdx="Apache-2.0 OR MIT",
                )
                cases.append((entry.case_id, cas.get_bytes(entry.sha256), None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            gc = generate_json_schema_case(seed, idx)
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
        v = evaluate_single_json_schema_case(b, target_client=target_client, target_oracle_id=target_id)
        if v.verdict == "match":
            return None
        return compute_failure_signature("json_schema", v.verdict, v.outcome, v.reason or "")

    try:
        target_client.start()
        for case_id, req_bytes, case_seed, decision_log in cases:
            verdict = evaluate_single_json_schema_case(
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
                    "json_schema", verdict.verdict, verdict.outcome, verdict.reason or ""
                )
                minimized = delta_minimize_bytes(req_bytes, _classify, target_signature=sig)
                bundles.append(
                    FailureBundle(
                        schema_version=FAILURE_BUNDLE_SCHEMA,
                        bundle_id=f"fb-{case_id}-{sig[:8]}",
                        suite="json_schema",
                        case_id=case_id,
                        signature=sig,
                        verdict=verdict.verdict,
                        outcome=verdict.outcome,
                        reason=verdict.reason or "mismatch",
                        input_hex=minimized.hex(),
                        seed=case_seed,
                        decision_log=decision_log,
                        contract_id=JSON_SCHEMA_CONTRACT_ID,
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
        suite="json_schema",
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


def replay_json_schema_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    reg = build_json_schema_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        "kova-std-json-schema"
        if ("kova-std-json-schema" in bundle.oracles and reg.has("kova-std-json-schema"))
        else "python-jsonschema2020-worker"
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    cmd = list(target_desc.command)
    if fault_mode != "none":
        cmd.extend(["--fault-mode", fault_mode])
    client = IsolatedWorkerClient(cmd, mode="batch", timeout_s=3.0, startup_timeout_s=60.0)
    try:
        return evaluate_single_json_schema_case(
            bytes.fromhex(bundle.input_hex), target_client=client, target_oracle_id=target_id
        )
    finally:
        client.close()
