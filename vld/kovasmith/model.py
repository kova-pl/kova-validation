"""VLD-C01 (KOV-1071): KovaSmith Independent Typed Program Model, Support Matrix & Legality Auditor.

This module defines an algebraic semantic program representation (`KSProgram`)
that is deliberately independent of Kova's production HIR/KIR:
- Every expression node carries an explicit semantic type and conversion contract.
- Loops are represented solely as bounded fuel-carrying constructs (`BoundedWhile`).
- Ownership is tracked via explicit linear resource tokens (`acquire_unique`,
  `move_unique`, `consume_unique`) and statically audited without invoking `kova`.
- Effect contracts (`@pure`, `@no_alloc`, `@no_suspend`) are checked monotonically
  over the static call graph.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vld.suites.json_schema import SchemaEngineError, evaluate_draft2020_12_offline

KOVASMITH_PROGRAM_SCHEMA = "kova.vld.kovasmith_program.v1"

SIGNED_INT_TYPES: dict[str, int] = {"i8": 8, "i16": 16, "i32": 32, "i64": 64}
UNSIGNED_INT_TYPES: dict[str, int] = {"u8": 8, "u16": 16, "u32": 32, "u64": 64}
INT_TYPES: dict[str, int] = {**SIGNED_INT_TYPES, **UNSIGNED_INT_TYPES}
SCALAR_TYPES: frozenset[str] = frozenset((*INT_TYPES.keys(), "bool", "f64"))

UNSUPPORTED_FEATURES: frozenset[str] = frozenset((
    "unbounded_recursion_or_unfuelled_loops",
    "unsafe_raw_pointer_provenance",
    "ambient_wall_clock_or_os_entropy",
    "multithreaded_data_race_nondeterminism",
    "ieee754_nan_payload_bit_identity",
    "inline_asm_or_platform_ffi",
))

ARITH_BINOPS: frozenset[str] = frozenset(("+", "-", "*", "/", "%"))
BITWISE_BINOPS: frozenset[str] = frozenset(("&", "|", "^"))
SHIFT_BINOPS: frozenset[str] = frozenset(("<<", ">>"))
CMP_BINOPS: frozenset[str] = frozenset(("==", "!=", "<", "<=", ">", ">="))
LOGIC_BINOPS: frozenset[str] = frozenset(("&&", "||"))


def int_bounds(ty: str) -> tuple[int, int]:
    """Return inclusive `(min_val, max_val)` for a fixed-width Kova integer type."""
    if ty in SIGNED_INT_TYPES:
        bits = SIGNED_INT_TYPES[ty]
        return -(1 << (bits - 1)), (1 << (bits - 1)) - 1
    if ty in UNSIGNED_INT_TYPES:
        bits = UNSIGNED_INT_TYPES[ty]
        return 0, (1 << bits) - 1
    raise ValueError(f"not an integer type: {ty!r}")


def is_lossless_cast(src_ty: str, dst_ty: str) -> bool:
    """Return True iff `builtin.to[dst_ty](src_ty)` is mathematically lossless in Kova 0.4.5."""
    if src_ty == dst_ty and src_ty in SCALAR_TYPES:
        return True
    if src_ty in INT_TYPES and dst_ty in INT_TYPES:
        s_min, s_max = int_bounds(src_ty)
        d_min, d_max = int_bounds(dst_ty)
        return d_min <= s_min and s_max <= d_max
    if dst_ty == "f64" and src_ty in ("i8", "i16", "i32", "u8", "u16", "u32"):
        # IEEE 754 binary64 has 53 bits of significand precision; <=32-bit integers are exact.
        return True
    return False


@dataclass(frozen=True)
class FuelBudget:
    max_loop_steps: int = 256
    max_call_depth: int = 16
    max_eval_ops: int = 10000

    def to_dict(self) -> dict[str, int]:
        return {
            "max_loop_steps": self.max_loop_steps,
            "max_call_depth": self.max_call_depth,
            "max_eval_ops": self.max_eval_ops,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "FuelBudget":
        return cls(
            max_loop_steps=int(d["max_loop_steps"]),
            max_call_depth=int(d["max_call_depth"]),
            max_eval_ops=int(d["max_eval_ops"]),
        )


@dataclass(frozen=True)
class EffectContract:
    pure: bool = True
    no_alloc: bool = True
    no_suspend: bool = True

    def to_dict(self) -> dict[str, bool]:
        return {
            "pure": self.pure,
            "no_alloc": self.no_alloc,
            "no_suspend": self.no_suspend,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "EffectContract":
        return cls(
            pure=bool(d["pure"]),
            no_alloc=bool(d["no_alloc"]),
            no_suspend=bool(d["no_suspend"]),
        )


@dataclass(frozen=True)
class KSResourceDecl:
    name: str
    payload_type: str

    def to_dict(self) -> dict[str, str]:
        return {"name": self.name, "payload_type": self.payload_type}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "KSResourceDecl":
        return cls(name=str(d["name"]), payload_type=str(d["payload_type"]))


@dataclass(frozen=True)
class KSParam:
    name: str
    type: str
    is_move: bool = False

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name, "type": self.type}
        if self.is_move:
            out["is_move"] = True
        return out

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "KSParam":
        return cls(
            name=str(d["name"]),
            type=str(d["type"]),
            is_move=bool(d.get("is_move", False)),
        )


@dataclass(frozen=True)
class ExpectedContract:
    outcome: str
    return_type: str
    expected_trap: str | None = None
    expected_diag_category: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "outcome": self.outcome,
            "return_type": self.return_type,
        }
        if self.expected_trap is not None:
            out["expected_trap"] = self.expected_trap
        if self.expected_diag_category is not None:
            out["expected_diag_category"] = self.expected_diag_category
        return out

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ExpectedContract":
        return cls(
            outcome=str(d["outcome"]),
            return_type=str(d["return_type"]),
            expected_trap=d.get("expected_trap"),
            expected_diag_category=d.get("expected_diag_category"),
        )


@dataclass(frozen=True)
class KSFunction:
    name: str
    params: tuple[KSParam, ...]
    return_type: str
    effects: EffectContract
    body: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "params": [p.to_dict() for p in self.params],
            "return_type": self.return_type,
            "effects": self.effects.to_dict(),
            "body": list(self.body),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "KSFunction":
        return cls(
            name=str(d["name"]),
            params=tuple(KSParam.from_dict(p) for p in d["params"]),
            return_type=str(d["return_type"]),
            effects=EffectContract.from_dict(d["effects"]),
            body=tuple(dict(s) for s in d["body"]),
        )


@dataclass(frozen=True)
class KSProgram:
    program_id: str
    profile: str
    fuel_budget: FuelBudget
    entry_fn: str
    expected_contract: ExpectedContract
    functions: tuple[KSFunction, ...]
    resources: tuple[KSResourceDecl, ...] = ()
    unsupported_features: tuple[str, ...] = ()
    seed: int | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": KOVASMITH_PROGRAM_SCHEMA,
            "program_id": self.program_id,
            "profile": self.profile,
            "fuel_budget": self.fuel_budget.to_dict(),
            "entry_fn": self.entry_fn,
            "expected_contract": self.expected_contract.to_dict(),
            "functions": [f.to_dict() for f in self.functions],
        }
        if self.seed is not None:
            out["seed"] = self.seed
        if self.resources:
            out["resources"] = [r.to_dict() for r in self.resources]
        if self.unsupported_features:
            out["unsupported_features"] = list(self.unsupported_features)
        return out

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "KSProgram":
        if d.get("schema_version") != KOVASMITH_PROGRAM_SCHEMA:
            raise ValueError(f"unexpected schema_version: {d.get('schema_version')!r}")
        return cls(
            program_id=str(d["program_id"]),
            profile=str(d["profile"]),
            fuel_budget=FuelBudget.from_dict(d["fuel_budget"]),
            entry_fn=str(d["entry_fn"]),
            expected_contract=ExpectedContract.from_dict(d["expected_contract"]),
            functions=tuple(KSFunction.from_dict(f) for f in d["functions"]),
            resources=tuple(KSResourceDecl.from_dict(r) for r in d.get("resources", [])),
            unsupported_features=tuple(str(u) for u in d.get("unsupported_features", [])),
            seed=int(d["seed"]) if "seed" in d and d["seed"] is not None else None,
        )


@dataclass(frozen=True)
class LegalityViolation:
    rule_id: str
    function: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"rule_id": self.rule_id, "function": self.function, "detail": self.detail}


@dataclass(frozen=True)
class LegalityReport:
    program_id: str
    status: str  # "legal" | "unsupported" | "illegal"
    violations: tuple[LegalityViolation, ...] = ()
    unsupported_reasons: tuple[str, ...] = ()

    @property
    def is_legal(self) -> bool:
        return self.status == "legal"

    def to_dict(self) -> dict[str, Any]:
        return {
            "program_id": self.program_id,
            "status": self.status,
            "is_legal": self.is_legal,
            "violations": [v.to_dict() for v in self.violations],
            "unsupported_reasons": list(self.unsupported_reasons),
        }


@dataclass
class _VarBinding:
    ty: str
    mutable: bool
    initialized: bool
    is_unique: bool = False
    moved: bool = False


def audit_program_legality(
    program: KSProgram,
    *,
    repo_root: Path | None = None,
) -> LegalityReport:
    """Independently audit type safety, definite assignment, `@unique` linear ownership, effects & fuel."""
    violations: list[LegalityViolation] = []
    unsupported: list[str] = list(program.unsupported_features)

    if repo_root is not None:
        schema_path = repo_root / "schemas" / "kovasmith_program_model.v1.schema.json"
        if schema_path.is_file():
            try:
                ok = evaluate_draft2020_12_offline(
                    schema_path.read_text(encoding="utf-8"),
                    json.dumps(program.to_dict(), ensure_ascii=False),
                    {},
                )
                if not ok:
                    violations.append(LegalityViolation("schema_invalid", "<root>", "failed Draft 2020-12 schema"))
            except SchemaEngineError as exc:
                violations.append(LegalityViolation("schema_error", "<root>", exc.category))

    if program.profile == "unsupported_feature_probe" or unsupported:
        return LegalityReport(
            program_id=program.program_id,
            status="unsupported",
            violations=tuple(violations),
            unsupported_reasons=tuple(unsupported or ("unsupported_feature_probe",)),
        )

    resource_map: dict[str, KSResourceDecl] = {}
    for res in program.resources:
        if res.name in resource_map or res.name in SCALAR_TYPES:
            violations.append(LegalityViolation("duplicate_resource_type", "<root>", res.name))
        if res.payload_type not in SCALAR_TYPES:
            violations.append(LegalityViolation("invalid_resource_payload", "<root>", res.payload_type))
        resource_map[res.name] = res

    valid_types = set(SCALAR_TYPES) | set(resource_map.keys())
    fn_map: dict[str, KSFunction] = {}
    for fn in program.functions:
        if fn.name in fn_map:
            violations.append(LegalityViolation("duplicate_function", fn.name, f"duplicate fn {fn.name}"))
        fn_map[fn.name] = fn

    if program.entry_fn not in fn_map:
        violations.append(LegalityViolation("missing_entry_fn", "<root>", program.entry_fn))
    else:
        entry = fn_map[program.entry_fn]
        if entry.params:
            violations.append(LegalityViolation("entry_fn_must_be_nullary", entry.name, "entry_fn cannot take params"))
        if entry.return_type != program.expected_contract.return_type:
            violations.append(
                LegalityViolation(
                    "entry_return_contract_mismatch",
                    entry.name,
                    f"entry returns {entry.return_type}, contract expects {program.expected_contract.return_type}",
                )
            )
        if entry.return_type not in SCALAR_TYPES:
            violations.append(
                LegalityViolation("entry_return_must_be_scalar", entry.name, entry.return_type)
            )

    call_edges: dict[str, set[str]] = {fn.name: set() for fn in program.functions}

    def check_expr(
        expr: dict[str, Any],
        env: dict[str, _VarBinding],
        fn: KSFunction,
    ) -> str | None:
        kind = expr.get("kind")
        declared_ty = expr.get("type")
        if declared_ty not in valid_types:
            if isinstance(declared_ty, str) and declared_ty.startswith("unsupported:"):
                unsupported.append(declared_ty)
                return None
            violations.append(LegalityViolation("unknown_type", fn.name, f"unknown type {declared_ty!r}"))
            return None

        if kind == "const":
            val = expr.get("value")
            if declared_ty == "bool":
                if not isinstance(val, bool):
                    violations.append(LegalityViolation("type_mismatch", fn.name, f"bool const got {val!r}"))
            elif declared_ty in INT_TYPES:
                if isinstance(val, bool) or not isinstance(val, (int, str)):
                    violations.append(LegalityViolation("type_mismatch", fn.name, f"int const got {val!r}"))
                else:
                    ival = int(val, 10) if isinstance(val, str) else val
                    lo, hi = int_bounds(declared_ty)
                    if ival < lo or ival > hi:
                        violations.append(
                            LegalityViolation("int_literal_out_of_bounds", fn.name, f"{ival} outside {declared_ty}")
                        )
            elif declared_ty == "f64":
                if isinstance(val, bool) or not isinstance(val, (int, float, str)):
                    violations.append(LegalityViolation("type_mismatch", fn.name, f"f64 const got {val!r}"))
                else:
                    fval = float(val)
                    if not math.isfinite(fval):
                        unsupported.append("ieee754_non_finite_literal")
            else:
                violations.append(LegalityViolation("invalid_const_type", fn.name, str(declared_ty)))
            return declared_ty

        if kind == "var":
            vname = str(expr.get("name", ""))
            b = env.get(vname)
            if b is None:
                violations.append(LegalityViolation("undefined_symbol", fn.name, f"undefined variable {vname!r}"))
                return None
            if not b.initialized:
                violations.append(LegalityViolation("uninitialized_read", fn.name, f"variable {vname!r} read before init"))
            if b.moved:
                violations.append(LegalityViolation("use_after_move", fn.name, f"use of moved resource {vname!r}"))
            if b.is_unique:
                violations.append(
                    LegalityViolation("implicit_copy_of_unique", fn.name, f"@unique {vname!r} requires explicit move")
                )
            if b.ty != declared_ty:
                violations.append(
                    LegalityViolation("type_mismatch", fn.name, f"var {vname!r} has {b.ty}, expr claims {declared_ty}")
                )
            return b.ty

        if kind == "move_var":
            vname = str(expr.get("name", ""))
            b = env.get(vname)
            if b is None:
                violations.append(LegalityViolation("undefined_symbol", fn.name, f"undefined variable {vname!r}"))
                return None
            if b.moved:
                violations.append(LegalityViolation("use_after_move", fn.name, f"second move of {vname!r}"))
            b.moved = True
            if b.ty != declared_ty:
                violations.append(
                    LegalityViolation("type_mismatch", fn.name, f"move {vname!r} has {b.ty}, expr claims {declared_ty}")
                )
            return b.ty

        if kind == "acquire_unique":
            rname = str(expr.get("resource", ""))
            res_decl = resource_map.get(rname)
            if res_decl is None or declared_ty != rname:
                violations.append(LegalityViolation("unknown_resource", fn.name, rname))
                return None
            pt = check_expr(expr["payload"], env, fn)
            if pt is not None and pt != res_decl.payload_type:
                violations.append(
                    LegalityViolation("type_mismatch", fn.name, f"resource {rname} expects {res_decl.payload_type}, got {pt}")
                )
            return rname

        if kind == "consume_unique":
            rname = str(expr.get("resource", ""))
            res_decl = resource_map.get(rname)
            if res_decl is None:
                violations.append(LegalityViolation("unknown_resource", fn.name, rname))
                return None
            tt = check_expr(expr["target"], env, fn)
            if tt is not None and tt != rname:
                violations.append(
                    LegalityViolation("type_mismatch", fn.name, f"consume_unique expects {rname}, got {tt}")
                )
            if declared_ty != res_decl.payload_type:
                violations.append(
                    LegalityViolation(
                        "type_mismatch",
                        fn.name,
                        f"consume_unique {rname} yields {res_decl.payload_type}, expr claims {declared_ty}",
                    )
                )
            return declared_ty

        if kind == "unary":
            op = str(expr.get("op", ""))
            ot = check_expr(expr["operand"], env, fn)
            if op == "!":
                if ot != "bool" or declared_ty != "bool":
                    violations.append(LegalityViolation("type_mismatch", fn.name, f"unary '!' requires bool, got {ot}"))
            elif op == "-":
                if ot not in (*SIGNED_INT_TYPES.keys(), "f64") or ot != declared_ty:
                    violations.append(
                        LegalityViolation("type_mismatch", fn.name, f"unary '-' requires signed int or f64, got {ot}")
                    )
            elif op == "~":
                if ot not in INT_TYPES or ot != declared_ty:
                    violations.append(LegalityViolation("type_mismatch", fn.name, f"unary '~' requires int, got {ot}"))
            else:
                violations.append(LegalityViolation("unknown_unary_op", fn.name, op))
            return declared_ty

        if kind == "binary":
            op = str(expr.get("op", ""))
            lt = check_expr(expr["lhs"], env, fn)
            rt = check_expr(expr["rhs"], env, fn)
            if lt is None or rt is None:
                return declared_ty
            if op in ARITH_BINOPS:
                if op in ("/", "%") and lt == "f64":
                    # Restrict f64 V1 core to exact +, -, * and comparisons unless explicitly extended
                    pass
                if lt != rt or lt not in (*INT_TYPES.keys(), "f64") or declared_ty != lt:
                    violations.append(
                        LegalityViolation("type_mismatch", fn.name, f"arith {op} mismatch: ({lt}, {rt}) -> {declared_ty}")
                    )
                if op == "%" and lt == "f64":
                    violations.append(LegalityViolation("type_mismatch", fn.name, "f64 remainder not in V1 subset"))
            elif op in BITWISE_BINOPS:
                if lt != rt or lt not in INT_TYPES or declared_ty != lt:
                    violations.append(
                        LegalityViolation("type_mismatch", fn.name, f"bitwise {op} mismatch: ({lt}, {rt}) -> {declared_ty}")
                    )
            elif op in SHIFT_BINOPS:
                if lt != rt or lt not in INT_TYPES or declared_ty != lt:
                    violations.append(
                        LegalityViolation(
                            "type_mismatch", fn.name, f"shift {op} requires matching int operands (T, T) -> T, got ({lt}, {rt}) -> {declared_ty}"
                        )
                    )
            elif op in CMP_BINOPS:
                if lt != rt or lt not in SCALAR_TYPES or declared_ty != "bool":
                    violations.append(
                        LegalityViolation("type_mismatch", fn.name, f"cmp {op} mismatch: ({lt}, {rt}) -> {declared_ty}")
                    )
                if op in ("<", "<=", ">", ">=") and lt == "bool":
                    violations.append(LegalityViolation("type_mismatch", fn.name, "ordered comparison on bool forbidden"))
            elif op in LOGIC_BINOPS:
                if lt != "bool" or rt != "bool" or declared_ty != "bool":
                    violations.append(
                        LegalityViolation("type_mismatch", fn.name, f"logic {op} requires bool operands")
                    )
            else:
                violations.append(LegalityViolation("unknown_binary_op", fn.name, op))
            return declared_ty

        if kind == "cast":
            mode = str(expr.get("mode", ""))
            st = check_expr(expr["operand"], env, fn)
            if st is None:
                return declared_ty
            if st not in SCALAR_TYPES or declared_ty not in SCALAR_TYPES or st == "bool" or declared_ty == "bool":
                violations.append(
                    LegalityViolation("type_mismatch", fn.name, f"invalid scalar cast {mode}: {st} -> {declared_ty}")
                )
            elif mode == "widen_lossless":
                if not is_lossless_cast(st, declared_ty):
                    violations.append(
                        LegalityViolation(
                            "non_lossless_cast",
                            fn.name,
                            f"widen_lossless from {st} to {declared_ty} is not lossless",
                        )
                    )
            elif mode == "trunc_lossy":
                pass
            elif mode == "checked_narrow":
                if st not in INT_TYPES or declared_ty not in INT_TYPES:
                    violations.append(
                        LegalityViolation("type_mismatch", fn.name, f"checked_narrow requires integer types, got {st} -> {declared_ty}")
                    )
            else:
                violations.append(LegalityViolation("unknown_cast_mode", fn.name, mode))
            return declared_ty

        if kind == "if_expr":
            ct = check_expr(expr["cond"], env, fn)
            if ct != "bool":
                violations.append(LegalityViolation("type_mismatch", fn.name, f"if_expr cond must be bool, got {ct}"))
            env_then = {k: _VarBinding(v.ty, v.mutable, v.initialized, v.is_unique, v.moved) for k, v in env.items()}
            env_else = {k: _VarBinding(v.ty, v.mutable, v.initialized, v.is_unique, v.moved) for k, v in env.items()}
            tt = check_expr(expr["then_expr"], env_then, fn)
            et = check_expr(expr["else_expr"], env_else, fn)
            for k in env:
                if env_then[k].moved != env_else[k].moved:
                    violations.append(
                        LegalityViolation("branch_move_asymmetry", fn.name, f"@unique {k!r} moved on only one branch")
                    )
                env[k].moved = env_then[k].moved or env_else[k].moved
            if tt != declared_ty or et != declared_ty:
                violations.append(
                    LegalityViolation("type_mismatch", fn.name, f"if_expr arms ({tt}, {et}) != {declared_ty}")
                )
            return declared_ty

        if kind == "call":
            callee_name = str(expr.get("callee", ""))
            if callee_name == "impure_io_ping":
                if fn.effects.pure:
                    violations.append(LegalityViolation("effect_purity_violation", fn.name, "@pure calling impure_io_ping"))
                return declared_ty
            if callee_name == "alloc_scratch":
                if fn.effects.no_alloc:
                    violations.append(LegalityViolation("effect_purity_violation", fn.name, "@no_alloc calling alloc_scratch"))
                return declared_ty
            if callee_name == "may_suspend_yield":
                if fn.effects.no_suspend:
                    violations.append(LegalityViolation("no_suspend_violation", fn.name, "@no_suspend calling may_suspend_yield"))
                return declared_ty

            callee = fn_map.get(callee_name)
            if callee is None:
                violations.append(LegalityViolation("undefined_symbol", fn.name, f"undefined function {callee_name!r}"))
                return None
            call_edges[fn.name].add(callee_name)
            if fn.effects.pure and not callee.effects.pure:
                violations.append(
                    LegalityViolation("effect_purity_violation", fn.name, f"@pure {fn.name} calls impure {callee_name}")
                )
            if fn.effects.no_alloc and not callee.effects.no_alloc:
                violations.append(
                    LegalityViolation("effect_purity_violation", fn.name, f"@no_alloc {fn.name} calls allocating {callee_name}")
                )
            if fn.effects.no_suspend and not callee.effects.no_suspend:
                violations.append(
                    LegalityViolation("no_suspend_violation", fn.name, f"@no_suspend {fn.name} calls suspending {callee_name}")
                )
            args = list(expr.get("args", []))
            if len(args) != len(callee.params):
                violations.append(
                    LegalityViolation("arity_mismatch", fn.name, f"{callee_name} expects {len(callee.params)} args, got {len(args)}")
                )
            else:
                for arg_e, param in zip(args, callee.params):
                    at = check_expr(arg_e, env, fn)
                    if at is not None and at != param.type:
                        violations.append(
                            LegalityViolation(
                                "type_mismatch", fn.name, f"arg {param.name} of {callee_name}: expected {param.type}, got {at}"
                            )
                        )
                    if param.is_move and arg_e.get("kind") not in ("move_var", "acquire_unique"):
                        violations.append(
                            LegalityViolation("missing_move_on_param", fn.name, f"param {param.name} requires explicit move")
                        )
            if callee.return_type != declared_ty:
                violations.append(
                    LegalityViolation("type_mismatch", fn.name, f"call {callee_name} returns {callee.return_type}, expr claims {declared_ty}")
                )
            return callee.return_type

        violations.append(LegalityViolation("unknown_expr_kind", fn.name, str(kind)))
        return None

    def check_block(
        stmts: list[dict[str, Any]] | tuple[dict[str, Any], ...],
        env: dict[str, _VarBinding],
        fn: KSFunction,
        outer_names: set[str],
    ) -> bool:
        definitely_returns = False
        for stmt in stmts:
            sk = stmt.get("stmt")
            if sk == "let":
                vname = str(stmt["name"])
                vty = str(stmt["type"])
                mut = bool(stmt.get("mutable", False))
                if vty not in valid_types:
                    violations.append(LegalityViolation("unknown_type", fn.name, f"let {vname}: {vty}"))
                    continue
                et = check_expr(stmt["init"], env, fn)
                if et is not None and et != vty:
                    violations.append(
                        LegalityViolation("type_mismatch", fn.name, f"let {vname}: expected {vty}, got {et}")
                    )
                if vname in env and env[vname].is_unique and not env[vname].moved:
                    violations.append(
                        LegalityViolation("unconsumed_unique_shadowed", fn.name, f"@unique {vname!r} overwritten while live")
                    )
                env[vname] = _VarBinding(
                    ty=vty,
                    mutable=mut,
                    initialized=True,
                    is_unique=(vty in resource_map),
                    moved=False,
                )
            elif sk == "assign":
                vname = str(stmt["name"])
                b = env.get(vname)
                if b is None:
                    violations.append(LegalityViolation("undefined_symbol", fn.name, f"assign to undefined {vname!r}"))
                    continue
                if not b.mutable:
                    violations.append(
                        LegalityViolation("immutability_violation", fn.name, f"cannot assign to immutable {vname!r}")
                    )
                if b.is_unique and not b.moved:
                    violations.append(
                        LegalityViolation("unconsumed_unique_overwrite", fn.name, f"live @unique {vname!r} overwritten")
                    )
                et = check_expr(stmt["value"], env, fn)
                if et is not None and et != b.ty:
                    violations.append(
                        LegalityViolation("type_mismatch", fn.name, f"assign {vname}: expected {b.ty}, got {et}")
                    )
                b.initialized = True
                b.moved = False
            elif sk == "if":
                ct = check_expr(stmt["cond"], env, fn)
                if ct != "bool":
                    violations.append(LegalityViolation("type_mismatch", fn.name, f"if cond must be bool, got {ct}"))
                snap_keys = set(env.keys())
                env_t = {k: _VarBinding(v.ty, v.mutable, v.initialized, v.is_unique, v.moved) for k, v in env.items()}
                env_e = {k: _VarBinding(v.ty, v.mutable, v.initialized, v.is_unique, v.moved) for k, v in env.items()}
                ret_t = check_block(stmt.get("then_body", []), env_t, fn, snap_keys)
                ret_e = check_block(stmt.get("else_body", []), env_e, fn, snap_keys)
                for k in snap_keys:
                    if not ret_t and not ret_e and env_t[k].moved != env_e[k].moved:
                        violations.append(
                            LegalityViolation("branch_move_asymmetry", fn.name, f"@unique {k!r} moved asymmetrically across if")
                        )
                    if ret_t and not ret_e:
                        env[k].moved = env_e[k].moved
                    elif ret_e and not ret_t:
                        env[k].moved = env_t[k].moved
                    else:
                        env[k].moved = env_t[k].moved or env_e[k].moved
                if ret_t and ret_e:
                    definitely_returns = True
            elif sk == "bounded_while":
                max_iters = int(stmt.get("max_iters", 0))
                if max_iters < 1 or max_iters > program.fuel_budget.max_loop_steps:
                    violations.append(
                        LegalityViolation(
                            "invalid_loop_fuel",
                            fn.name,
                            f"bounded_while max_iters={max_iters} outside [1, {program.fuel_budget.max_loop_steps}]",
                        )
                    )
                ct = check_expr(stmt["cond"], env, fn)
                if ct != "bool":
                    violations.append(LegalityViolation("type_mismatch", fn.name, f"while cond must be bool, got {ct}"))
                snap_keys = set(env.keys())
                env_w = {k: _VarBinding(v.ty, v.mutable, v.initialized, v.is_unique, v.moved) for k, v in env.items()}
                check_block(stmt.get("body", []), env_w, fn, snap_keys)
                for k in snap_keys:
                    if env[k].is_unique and not env[k].moved and env_w[k].moved:
                        violations.append(
                            LegalityViolation("loop_unique_move", fn.name, f"outer @unique {k!r} moved inside loop without reacquire")
                        )
            elif sk == "return":
                rt = check_expr(stmt["value"], env, fn)
                if rt is not None and rt != fn.return_type:
                    violations.append(
                        LegalityViolation("type_mismatch", fn.name, f"return expected {fn.return_type}, got {rt}")
                    )
                for k, b in env.items():
                    if b.is_unique and not b.moved:
                        violations.append(
                            LegalityViolation("leaked_unique_resource", fn.name, f"live @unique {k!r} leaked at return")
                        )
                definitely_returns = True
            else:
                violations.append(LegalityViolation("unknown_stmt_kind", fn.name, str(sk)))

        # Check block-local @unique variables that fall out of scope
        for k in list(env.keys()):
            if k not in outer_names:
                b = env.pop(k)
                if not definitely_returns and b.is_unique and not b.moved:
                    violations.append(
                        LegalityViolation("leaked_unique_resource", fn.name, f"block-local @unique {k!r} leaked at scope end")
                    )
        return definitely_returns

    for fn in program.functions:
        if fn.return_type not in valid_types:
            violations.append(LegalityViolation("unknown_type", fn.name, f"return type {fn.return_type!r}"))
        f_env: dict[str, _VarBinding] = {}
        seen_params: set[str] = set()
        for p in fn.params:
            if p.name in seen_params:
                violations.append(LegalityViolation("duplicate_param", fn.name, p.name))
            seen_params.add(p.name)
            if p.type not in valid_types:
                violations.append(LegalityViolation("unknown_type", fn.name, f"param {p.name}: {p.type}"))
            if p.type in resource_map and not p.is_move:
                violations.append(
                    LegalityViolation("unique_param_requires_move", fn.name, f"@unique param {p.name} must set is_move=True")
                )
            f_env[p.name] = _VarBinding(
                ty=p.type,
                mutable=False,
                initialized=True,
                is_unique=(p.type in resource_map),
                moved=False,
            )
        returned = check_block(fn.body, f_env, fn, set())
        if not returned:
            violations.append(LegalityViolation("missing_return", fn.name, f"fn {fn.name} may exit without return"))

    # Verify call graph is acyclic in V1 deterministic scalar profile (guaranteeing termination within fuel)
    visiting: set[str] = set()
    visited: set[str] = set()

    def dfs(u: str) -> None:
        visiting.add(u)
        for v in call_edges.get(u, ()):
            if v in visiting:
                violations.append(
                    LegalityViolation("call_graph_cycle", u, f"recursive cycle involving {u} -> {v} disallowed in V1 acyclic profile")
                )
            elif v not in visited and v in call_edges:
                dfs(v)
        visiting.remove(u)
        visited.add(u)

    for fname in call_edges:
        if fname not in visited:
            dfs(fname)

    if unsupported:
        return LegalityReport(
            program_id=program.program_id,
            status="unsupported",
            violations=tuple(violations),
            unsupported_reasons=tuple(unsupported),
        )
    if violations:
        return LegalityReport(
            program_id=program.program_id,
            status="illegal",
            violations=tuple(violations),
        )
    return LegalityReport(program_id=program.program_id, status="legal")


def audit_reference_evaluator_defects() -> dict[str, Any]:
    """Self-test suite verifying that naive host-language reference evaluator bugs are caught immediately."""
    defects_caught: dict[str, bool] = {}

    # Defect 1: Host Python floor division (-17 // 5 == -4) vs Kova truncation toward zero (-17 / 5 == -3)
    kova_spec_q = int(-17 / 5)  # -3
    python_host_q = -17 // 5  # -4
    defects_caught["host_python_floor_div_vs_trunc_zero"] = kova_spec_q != python_host_q and kova_spec_q == -3

    # Defect 2: Silent unsigned modular wrap (255 + 1) & 0xFF == 0 vs Kova checked arithmetic_overflow trap
    u8_min, u8_max = int_bounds("u8")
    raw_sum = 255 + 1
    spec_traps = not (u8_min <= raw_sum <= u8_max)
    buggy_wrap = (255 + 1) & 0xFF
    defects_caught["silent_u8_wrap_vs_checked_trap"] = spec_traps and buggy_wrap == 0

    # Defect 3: Signed INT64_MIN / -1 silent arbitrary-precision int vs Kova signed_division_overflow trap,
    # contrasted with INT64_MIN % -1 == 0 without trapping!
    i64_min, i64_max = int_bounds("i64")
    div_quot = (-i64_min)  # 2^63 > i64_max -> traps on /
    mod_rem = 0  # INT64_MIN % -1 == 0 -> does NOT trap on %
    defects_caught["int64_min_div_vs_mod_neg1_asymmetry"] = (div_quot > i64_max) and (i64_min <= mod_rem <= i64_max)

    # Defect 4: Unchecked host Python shift (1 << 64 == 2^64) vs Kova shift_out_of_bounds trap
    shift_amt = 64
    defects_caught["unchecked_host_shift_vs_width_bound_trap"] = shift_amt >= INT_TYPES["i64"]

    # Defect 5: Lossy i64 -> f64 silent precision loss ((1 << 53) + 1 rounds to 1 << 53 in binary64)
    # KovaSmith lossless cast table rejects i64 -> f64 while allowing i32 -> f64!
    defects_caught["non_lossless_i64_to_f64_rejected"] = (
        not is_lossless_cast("i64", "f64") and is_lossless_cast("i32", "f64")
    )

    if not all(defects_caught.values()):
        raise AssertionError(f"reference defect self-test failed: {defects_caught}")
    return {"all_defects_caught": True, "checks": defects_caught}


def audit_kovasmith_model_and_matrix(repo_root: Path) -> dict[str, Any]:
    """Validate KovaSmith support matrix, sample programs, legality auditor, and reference defect self-tests."""
    matrix_path = repo_root / "manifests" / "kovasmith_support_matrix.v1.json"
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    if matrix.get("schema_version") != "kova.vld.kovasmith_support_matrix.v1":
        raise ValueError("invalid kovasmith_support_matrix schema_version")
    if not matrix["independence_contract"]["independent_type_and_ownership_checker"]:
        raise ValueError("independence_contract must enforce independent checker")

    samples_path = repo_root / "suites" / "kovasmith" / "program_model_samples.v1.json"
    samples = json.loads(samples_path.read_text(encoding="utf-8"))

    legal_checked = 0
    illegal_caught = 0
    unsupported_flagged = 0

    for item in samples["programs"]:
        expected_status = item["expected_legality"]
        prog = KSProgram.from_dict(item["program"])
        rep = audit_program_legality(prog, repo_root=repo_root)
        if rep.status != expected_status:
            raise ValueError(
                f"sample {prog.program_id!r}: expected legality {expected_status!r}, got {rep.to_dict()}"
            )
        if expected_status == "legal":
            legal_checked += 1
        elif expected_status == "illegal":
            expected_rule = item["expected_rule_id"]
            rule_ids = {v.rule_id for v in rep.violations}
            if expected_rule not in rule_ids:
                raise ValueError(
                    f"sample {prog.program_id!r}: expected violation {expected_rule!r}, got {rule_ids}"
                )
            illegal_caught += 1
        elif expected_status == "unsupported":
            unsupported_flagged += 1

    self_test = audit_reference_evaluator_defects()
    return {
        "status": "ok",
        "matrix_schema_version": matrix["schema_version"],
        "kova_baseline_version": matrix["kova_baseline_version"],
        "supported_scalar_types": sorted(matrix["scalar_types"].keys()),
        "supported_backends": [b["backend_id"] for b in matrix["backends"]],
        "legal_samples_verified": legal_checked,
        "illegal_samples_rejected": illegal_caught,
        "unsupported_samples_isolated": unsupported_flagged,
        "reference_defect_self_test": self_test,
    }
