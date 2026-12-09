"""VLD-F02 (KOV-1068): Versioned Typed Case Model, 9-State Outcome Taxonomy & Declarative Semantic Contract v1."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

TYPED_CASE_SCHEMA_VERSION = "kova.vld.typed_case.v1"
SEMANTIC_CONTRACT_SCHEMA_VERSION = "kova.vld.semantic_contract.v1"

VALID_DIFF_OUTCOMES = frozenset(
    {
        "ok",
        "reject",
        "trap",
        "crash",
        "timeout",
        "resource_limit",
        "unsupported",
        "oracle_disagreement",
        "infra_error",
    }
)

VALID_VALUE_KINDS = frozenset(
    {
        "bytes",
        "int",
        "float_bits",
        "unicode",
        "operation_trace",
        "program_graph",
    }
)

VALID_INT_WIDTHS = frozenset(
    {"i8", "i16", "i32", "i64", "i128", "u8", "u16", "u32", "u64", "u128"}
)

VALID_FLOAT_WIDTHS = frozenset({"f32", "f64"})

VALID_COMPARATOR_MODES = frozenset(
    {
        "exact",
        "typed_structural",
        "unordered",
        "error_category",
        "numeric_ulp",
        "roundtrip_interop",
        "invariant_allowed_outcomes",
    }
)


def validate_typed_value(raw: dict[str, Any]) -> dict[str, Any]:
    """Validate a typed value payload so JSON big-int, NaN, and duplicate-key ambiguities are avoided."""
    if not isinstance(raw, dict):
        raise ValueError("typed value must be an object")
    kind = raw.get("kind")
    if kind not in VALID_VALUE_KINDS:
        raise ValueError(f"unsupported typed value kind: {kind!r}")

    if kind == "bytes":
        hex_str = raw.get("hex")
        if not isinstance(hex_str, str):
            raise ValueError("bytes value requires string 'hex'")
        try:
            bytes.fromhex(hex_str)
        except ValueError as exc:
            raise ValueError(f"invalid hex payload: {exc}") from exc
        return {"kind": "bytes", "hex": hex_str.lower()}

    if kind == "int":
        width = raw.get("width")
        if width not in VALID_INT_WIDTHS:
            raise ValueError(f"invalid integer width: {width!r}")
        decimal = raw.get("decimal")
        if not isinstance(decimal, str) or not decimal.strip():
            raise ValueError("int value requires decimal string to preserve arbitrary precision")
        val = int(decimal, 10)
        bits = int(width[1:])
        if width.startswith("u"):
            if val < 0 or val >= (1 << bits):
                raise ValueError(f"value {val} out of range for {width}")
        else:
            lo, hi = -(1 << (bits - 1)), (1 << (bits - 1)) - 1
            if val < lo or val > hi:
                raise ValueError(f"value {val} out of range for {width}")
        return {"kind": "int", "width": width, "decimal": str(val)}

    if kind == "float_bits":
        width = raw.get("width")
        if width not in VALID_FLOAT_WIDTHS:
            raise ValueError(f"invalid float width: {width!r}")
        bits_hex = raw.get("bits_hex")
        expected_len = 8 if width == "f32" else 16
        if not isinstance(bits_hex, str) or len(bits_hex) != expected_len:
            raise ValueError(f"{width} float_bits requires {expected_len}-char hex string")
        try:
            int(bits_hex, 16)
        except ValueError as exc:
            raise ValueError(f"invalid float_bits hex: {exc}") from exc
        return {"kind": "float_bits", "width": width, "bits_hex": bits_hex.lower()}

    if kind == "unicode":
        cps = raw.get("codepoints")
        if not isinstance(cps, list) or not all(isinstance(cp, int) and 0 <= cp <= 0x10FFFF for cp in cps):
            raise ValueError("unicode value requires list of integer codepoints in [0, 0x10FFFF]")
        return {"kind": "unicode", "codepoints": list(cps)}

    if kind == "operation_trace":
        ops = raw.get("ops")
        if not isinstance(ops, list) or not ops:
            raise ValueError("operation_trace requires non-empty 'ops' list")
        for idx, op in enumerate(ops):
            if not isinstance(op, dict) or not isinstance(op.get("op"), str) or not op["op"]:
                raise ValueError(f"operation_trace ops[{idx}] must have non-empty string 'op'")
        return {"kind": "operation_trace", "ops": ops}

    # program_graph
    nodes = raw.get("nodes")
    if not isinstance(nodes, list) or not nodes:
        raise ValueError("program_graph requires non-empty 'nodes' list")
    return {"kind": "program_graph", "nodes": nodes, "entry": raw.get("entry", 0)}


@dataclass(frozen=True)
class SemanticContract:
    contract_id: str
    schema_version: str
    comparator_mode: str
    comparator_version: str
    spec_source: str
    version_range: str
    preconditions: tuple[str, ...] = ()
    allowed_differences: tuple[str, ...] = ()
    error_categories: tuple[str, ...] = ()
    evidence_schema: str = "kova.vld.evidence.v1"

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "SemanticContract":
        if not isinstance(raw, dict):
            raise ValueError("semantic contract must be an object")
        sv = raw.get("schema_version")
        if sv != SEMANTIC_CONTRACT_SCHEMA_VERSION:
            raise ValueError(f"unsupported semantic contract schema_version: {sv!r}")
        mode = raw.get("comparator_mode")
        if mode not in VALID_COMPARATOR_MODES:
            raise ValueError(f"unsupported comparator_mode: {mode!r}")
        spec_source = raw.get("spec_source")
        if not isinstance(spec_source, str) or not spec_source.strip():
            raise ValueError("semantic contract requires non-empty 'spec_source'")
        comp_ver = raw.get("comparator_version")
        if not isinstance(comp_ver, str) or not comp_ver.strip():
            raise ValueError("semantic contract requires non-empty 'comparator_version'")
        ver_range = raw.get("version_range")
        if not isinstance(ver_range, str) or not ver_range.strip():
            raise ValueError("semantic contract requires non-empty 'version_range'")
        return cls(
            contract_id=str(raw["contract_id"]),
            schema_version=sv,
            comparator_mode=mode,
            comparator_version=comp_ver,
            spec_source=spec_source,
            version_range=ver_range,
            preconditions=tuple(raw.get("preconditions", ())),
            allowed_differences=tuple(raw.get("allowed_differences", ())),
            error_categories=tuple(raw.get("error_categories", ())),
            evidence_schema=str(raw.get("evidence_schema", "kova.vld.evidence.v1")),
        )


@dataclass(frozen=True)
class TypedCase:
    schema_version: str
    case_id: str
    suite: str
    contract: SemanticContract
    input_payload: dict[str, Any]
    expected_outcomes: tuple[str, ...]
    required_capabilities: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "TypedCase":
        if not isinstance(raw, dict):
            raise ValueError("typed case must be an object")
        sv = raw.get("schema_version")
        if sv != TYPED_CASE_SCHEMA_VERSION:
            raise ValueError(f"unsupported typed case schema_version: {sv!r}")
        case_id = raw.get("case_id")
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError("typed case requires non-empty 'case_id'")
        suite = raw.get("suite")
        if not isinstance(suite, str) or not suite.strip():
            raise ValueError("typed case requires non-empty 'suite'")
        contract = SemanticContract.from_dict(raw["contract"])
        payload = validate_typed_value(raw["input"])
        exp = raw.get("expected_outcomes")
        if not isinstance(exp, list) or not exp:
            raise ValueError("typed case requires non-empty 'expected_outcomes' list")
        for outcome in exp:
            if outcome not in VALID_DIFF_OUTCOMES:
                raise ValueError(f"unsupported outcome state: {outcome!r}")
        return cls(
            schema_version=sv,
            case_id=case_id,
            suite=suite,
            contract=contract,
            input_payload=payload,
            expected_outcomes=tuple(exp),
            required_capabilities=tuple(raw.get("required_capabilities", ())),
            metadata=dict(raw.get("metadata", {})),
        )
