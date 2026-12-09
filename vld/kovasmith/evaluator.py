"""VLD-C02 (KOV-1082): Independent Deterministic Scalar Reference Evaluator.

Implements a clean-room fixed-width scalar semantics interpreter for `KSProgram`
that is 100% independent of Kova's HIR/KIR lowering, optimization passes, and
host Python arithmetic defaults:
- Fixed-width signed (`i8`, `i16`, `i32`, `i64`) and unsigned (`u8`, `u16`, `u32`, `u64`)
  domains with explicit checked overflow trapping (`arithmetic_overflow`).
- Truncation-toward-zero integer `/` and `%` with `division_by_zero` and
  `signed_division_overflow` (`INT_MIN / -1` traps, whereas `INT_MIN % -1 == 0`).
- Checked shift counts `[0, width - 1]` trapping with `shift_out_of_bounds`,
  two's-complement bit-width masking on `<<`, arithmetic `>>` on signed integers,
  and logical zero-fill `>>` on unsigned integers.
- Short-circuit `&&` and `||` that strictly avoid evaluating RHS traps when short-circuited.
- Explicit IEEE-754 binary64 round-ties-to-even (`struct.pack('>d', ...)`) deterministic
  finite `f64` subset.
- Linear `@unique` token lifetime verification and explicit loop/call/op fuel accounting.
"""

from __future__ import annotations

import json
import math
import shutil
import struct
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vld.kovasmith.model import (
    INT_TYPES,
    SCALAR_TYPES,
    SIGNED_INT_TYPES,
    UNSIGNED_INT_TYPES,
    KSFunction,
    KSProgram,
    audit_program_legality,
    int_bounds,
    is_lossless_cast,
)


class RuntimeTrapError(Exception):
    def __init__(self, trap_kind: str, detail: str = "") -> None:
        super().__init__(f"{trap_kind}: {detail}" if detail else trap_kind)
        self.trap_kind = trap_kind
        self.detail = detail


@dataclass(frozen=True)
class EvalResult:
    outcome: str  # "Pass" | "RuntimeTrap" | "CompileReject" | "Unsupported"
    return_type: str
    value: Any = None
    value_str: str | None = None
    trap: str | None = None
    steps_used: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "return_type": self.return_type,
            "value_str": self.value_str,
            "trap": self.trap,
            "steps_used": self.steps_used,
        }


def canonical_f64(val: float | int) -> float:
    """Round a number to exact IEEE-754 binary64 precision (roundTiesToEven)."""
    f = float(val)
    if not math.isfinite(f):
        raise RuntimeTrapError("unsupported_non_finite_f64", repr(f))
    packed = struct.pack(">d", f)
    out = struct.unpack(">d", packed)[0]
    return 0.0 if out == 0.0 else out


def format_observable_scalar(ty: str, val: Any) -> str:
    """Render a typed scalar return value into its canonical deterministic string."""
    if ty == "bool":
        return "true" if bool(val) else "false"
    if ty in INT_TYPES:
        return str(int(val))
    if ty == "f64":
        f = canonical_f64(float(val))
        # Canonical fixed-scale micro-unit + IEEE hex representation or exact integer/6-decimal string
        # Matches Kova emitter observable formatting (`f64_scaled_i64` or exact hex bits).
        bits = struct.unpack(">Q", struct.pack(">d", f))[0]
        return f"f64:0x{bits:016x}"
    raise ValueError(f"cannot format non-scalar type {ty!r}")


def _to_twos_complement_unsigned(val: int, bits: int) -> int:
    return val & ((1 << bits) - 1)


def _from_twos_complement_bits(uval: int, ty: str) -> int:
    bits = INT_TYPES[ty]
    masked = uval & ((1 << bits) - 1)
    if ty in UNSIGNED_INT_TYPES:
        return masked
    sign_bit = 1 << (bits - 1)
    if masked & sign_bit:
        return masked - (1 << bits)
    return masked


def _check_int_range(val: int, ty: str, *, fault_mode: str) -> int:
    lo, hi = int_bounds(ty)
    if lo <= val <= hi:
        return val
    if fault_mode == "silent_wrap_overflow":
        return _from_twos_complement_bits(val, ty)
    raise RuntimeTrapError("arithmetic_overflow", f"{val} overflows {ty} [{lo}, {hi}]")


def _trunc_div_rem(lhs: int, rhs: int, ty: str, *, op: str, fault_mode: str) -> int:
    if rhs == 0:
        raise RuntimeTrapError("division_by_zero", f"{lhs} {op} 0")
    lo, _ = int_bounds(ty)
    if ty in SIGNED_INT_TYPES and lhs == lo and rhs == -1:
        if op == "/":
            if fault_mode == "silent_wrap_overflow":
                return lo
            raise RuntimeTrapError("signed_division_overflow", f"{ty}.MIN / -1")
        # Verified Kova 0.4.5 runtime semantics: INT_MIN % -1 == 0 without trapping!
        return 0
    if fault_mode == "python_floor_div":
        return (lhs // rhs) if op == "/" else (lhs % rhs)
    neg = (lhs < 0) ^ (rhs < 0)
    q_mag = abs(lhs) // abs(rhs)
    q = -q_mag if neg else q_mag
    if op == "/":
        return q
    return lhs - q * rhs


@dataclass
class _UniqueToken:
    token_id: int
    resource_name: str
    payload_ty: str
    payload_val: Any
    consumed: bool = False


@dataclass
class _ReturnSignal(Exception):
    ty: str
    val: Any


def evaluate_program(
    program: KSProgram,
    *,
    repo_root: Path | None = None,
    fault_mode: str = "none",
    skip_static_audit: bool = False,
) -> EvalResult:
    """Deterministically evaluate `program` under independent fixed-width scalar semantics."""
    if not skip_static_audit:
        legality = audit_program_legality(program, repo_root=repo_root)
        if legality.status == "unsupported":
            return EvalResult(outcome="Unsupported", return_type=program.expected_contract.return_type)
        if legality.status == "illegal":
            return EvalResult(outcome="CompileReject", return_type=program.expected_contract.return_type)

    fn_map: dict[str, KSFunction] = {f.name: f for f in program.functions}
    res_map = {r.name: r for r in program.resources}
    max_ops = program.fuel_budget.max_eval_ops
    max_loop_total = program.fuel_budget.max_loop_steps
    max_depth = program.fuel_budget.max_call_depth

    ops_used = 0
    loops_used = 0
    next_token_id = 1
    live_tokens: dict[int, _UniqueToken] = {}

    def charge_op() -> None:
        nonlocal ops_used
        ops_used += 1
        if ops_used > max_ops:
            raise RuntimeTrapError("fuel_exhausted", f"exceeded max_eval_ops={max_ops}")

    def eval_expr(expr: dict[str, Any], env: dict[str, tuple[str, Any]], depth: int) -> tuple[str, Any]:
        nonlocal next_token_id
        charge_op()
        kind = expr["kind"]
        ty = str(expr["type"])

        if kind == "const":
            raw = expr["value"]
            if ty == "bool":
                return "bool", bool(raw)
            if ty in INT_TYPES:
                ival = int(raw, 10) if isinstance(raw, str) else int(raw)
                return ty, _check_int_range(ival, ty, fault_mode="none")
            if ty == "f64":
                return "f64", canonical_f64(float(raw))
            raise ValueError(f"unsupported const type {ty!r}")

        if kind == "var":
            vname = str(expr["name"])
            vty, val = env[vname]
            if isinstance(val, _UniqueToken):
                raise RuntimeTrapError("ownership_fault", f"copied @unique {vname!r}")
            return vty, val

        if kind == "move_var":
            vname = str(expr["name"])
            vty, val = env[vname]
            if isinstance(val, _UniqueToken):
                if val.consumed:
                    raise RuntimeTrapError("ownership_fault", f"double move of @unique {vname!r}")
                env[vname] = (vty, None)
                return vty, val
            if val is None:
                raise RuntimeTrapError("ownership_fault", f"use after move of {vname!r}")
            return vty, val

        if kind == "acquire_unique":
            rname = str(expr["resource"])
            rdecl = res_map[rname]
            pty, pval = eval_expr(expr["payload"], env, depth)
            assert pty == rdecl.payload_type
            tok = _UniqueToken(
                token_id=next_token_id,
                resource_name=rname,
                payload_ty=pty,
                payload_val=pval,
            )
            live_tokens[next_token_id] = tok
            next_token_id += 1
            return rname, tok

        if kind == "consume_unique":
            rname = str(expr["resource"])
            tty, tok = eval_expr(expr["target"], env, depth)
            if tty != rname or not isinstance(tok, _UniqueToken) or tok.consumed:
                raise RuntimeTrapError("ownership_fault", f"invalid consume_unique on {rname}")
            tok.consumed = True
            live_tokens.pop(tok.token_id, None)
            return tok.payload_ty, tok.payload_val

        if kind == "unary":
            op = str(expr["op"])
            oty, oval = eval_expr(expr["operand"], env, depth)
            if op == "!":
                return "bool", (not bool(oval))
            if op == "-":
                if oty == "f64":
                    return "f64", canonical_f64(-float(oval))
                return oty, _check_int_range(-int(oval), oty, fault_mode=fault_mode)
            if op == "~":
                bits = INT_TYPES[oty]
                u = _to_twos_complement_unsigned(int(oval), bits)
                return oty, _from_twos_complement_bits(~u, oty)
            raise ValueError(f"unknown unary op {op!r}")

        if kind == "binary":
            op = str(expr["op"])
            # Short-circuit boolean operators unless fault_mode == "eager_short_circuit"
            if op in ("&&", "||") and fault_mode != "eager_short_circuit":
                _, lval = eval_expr(expr["lhs"], env, depth)
                lb = bool(lval)
                if op == "&&":
                    if not lb:
                        return "bool", False
                    _, rval = eval_expr(expr["rhs"], env, depth)
                    return "bool", bool(rval)
                if lb:
                    return "bool", True
                _, rval = eval_expr(expr["rhs"], env, depth)
                return "bool", bool(rval)

            lty, lval = eval_expr(expr["lhs"], env, depth)
            rty, rval = eval_expr(expr["rhs"], env, depth)
            if op == "&&":
                return "bool", bool(lval) and bool(rval)
            if op == "||":
                return "bool", bool(lval) or bool(rval)

            if op in ("==", "!=", "<", "<=", ">", ">="):
                if lty == "bool":
                    res = (bool(lval) == bool(rval)) if op == "==" else (bool(lval) != bool(rval))
                    return "bool", res
                lv = float(lval) if lty == "f64" else int(lval)
                rv = float(rval) if rty == "f64" else int(rval)
                if op == "==":
                    return "bool", lv == rv
                if op == "!=":
                    return "bool", lv != rv
                if op == "<":
                    return "bool", lv < rv
                if op == "<=":
                    return "bool", lv <= rv
                if op == ">":
                    return "bool", lv > rv
                return "bool", lv >= rv

            if lty == "f64":
                lf, rf = float(lval), float(rval)
                if op == "+":
                    return "f64", canonical_f64(lf + rf)
                if op == "-":
                    return "f64", canonical_f64(lf - rf)
                if op == "*":
                    return "f64", canonical_f64(lf * rf)
                if op == "/":
                    if rf == 0.0:
                        raise RuntimeTrapError("division_by_zero", "f64 / 0.0")
                    return "f64", canonical_f64(lf / rf)
                raise ValueError(f"unsupported f64 binary op {op!r}")

            li, ri = int(lval), int(rval)
            if op == "+":
                return lty, _check_int_range(li + ri, lty, fault_mode=fault_mode)
            if op == "-":
                return lty, _check_int_range(li - ri, lty, fault_mode=fault_mode)
            if op == "*":
                return lty, _check_int_range(li * ri, lty, fault_mode=fault_mode)
            if op in ("/", "%"):
                return lty, _trunc_div_rem(li, ri, lty, op=op, fault_mode=fault_mode)
            if op in ("&", "|", "^"):
                bits = INT_TYPES[lty]
                lu = _to_twos_complement_unsigned(li, bits)
                ru = _to_twos_complement_unsigned(ri, bits)
                res_u = (lu & ru) if op == "&" else ((lu | ru) if op == "|" else (lu ^ ru))
                return lty, _from_twos_complement_bits(res_u, lty)
            if op in ("<<", ">>"):
                bits = INT_TYPES[lty]
                if fault_mode != "unchecked_shift":
                    if ri < 0 or ri >= bits:
                        raise RuntimeTrapError("shift_out_of_bounds", f"shift {ri} outside [0, {bits - 1}]")
                sh = ri & (bits - 1) if fault_mode == "unchecked_shift" else ri
                if op == "<<":
                    lu = _to_twos_complement_unsigned(li, bits)
                    return lty, _from_twos_complement_bits(lu << sh, lty)
                if lty in SIGNED_INT_TYPES:
                    return lty, li >> sh
                lu = _to_twos_complement_unsigned(li, bits)
                return lty, lu >> sh
            raise ValueError(f"unknown binary op {op!r}")

        if kind == "cast":
            mode = str(expr["mode"])
            sty, sval = eval_expr(expr["operand"], env, depth)
            if mode == "widen_lossless":
                assert is_lossless_cast(sty, ty)
                if ty == "f64":
                    return "f64", canonical_f64(float(int(sval)))
                return ty, int(sval) if ty in INT_TYPES else sval
            if mode == "trunc_lossy":
                if ty == "f64":
                    return "f64", canonical_f64(float(sval))
                if sty == "f64":
                    trunc_i = int(math.trunc(float(sval)))
                    return ty, _from_twos_complement_bits(trunc_i, ty)
                return ty, _from_twos_complement_bits(int(sval), ty)
            if mode == "checked_narrow":
                ival = int(sval)
                lo, hi = int_bounds(ty)
                if ival < lo or ival > hi:
                    raise RuntimeTrapError("narrow_out_of_range", f"{ival} outside {ty} [{lo}, {hi}]")
                return ty, ival
            raise ValueError(f"unknown cast mode {mode!r}")

        if kind == "if_expr":
            _, cval = eval_expr(expr["cond"], env, depth)
            if bool(cval):
                return eval_expr(expr["then_expr"], env, depth)
            return eval_expr(expr["else_expr"], env, depth)

        if kind == "call":
            callee = fn_map[str(expr["callee"])]
            arg_vals = [eval_expr(a, env, depth) for a in expr.get("args", [])]
            return call_function(callee, arg_vals, depth + 1)

        raise ValueError(f"unknown expr kind {kind!r}")

    def exec_block(stmts: list[dict[str, Any]] | tuple[dict[str, Any], ...], env: dict[str, tuple[str, Any]], depth: int, outer_keys: set[str]) -> None:
        nonlocal loops_used
        try:
            for stmt in stmts:
                charge_op()
                sk = stmt["stmt"]
                if sk == "let":
                    vname = str(stmt["name"])
                    ity, ival = eval_expr(stmt["init"], env, depth)
                    env[vname] = (ity, ival)
                elif sk == "assign":
                    vname = str(stmt["name"])
                    vty, vval = eval_expr(stmt["value"], env, depth)
                    env[vname] = (vty, vval)
                elif sk == "if":
                    _, cval = eval_expr(stmt["cond"], env, depth)
                    snap = set(env.keys())
                    if bool(cval):
                        exec_block(stmt.get("then_body", []), env, depth, snap)
                    else:
                        exec_block(stmt.get("else_body", []), env, depth, snap)
                elif sk == "bounded_while":
                    max_iters = int(stmt["max_iters"])
                    local_iters = 0
                    while True:
                        _, cval = eval_expr(stmt["cond"], env, depth)
                        if not bool(cval):
                            break
                        local_iters += 1
                        loops_used += 1
                        if local_iters > max_iters or loops_used > max_loop_total:
                            raise RuntimeTrapError(
                                "fuel_exhausted",
                                f"loop iterations exceeded fuel (local={local_iters}/{max_iters}, total={loops_used}/{max_loop_total})",
                            )
                        snap = set(env.keys())
                        exec_block(stmt.get("body", []), env, depth, snap)
                elif sk == "return":
                    rty, rval = eval_expr(stmt["value"], env, depth)
                    raise _ReturnSignal(rty, rval)
                else:
                    raise ValueError(f"unknown stmt {sk!r}")
        finally:
            for k in list(env.keys()):
                if k not in outer_keys:
                    env.pop(k, None)

    def call_function(fn: KSFunction, args: list[tuple[str, Any]], depth: int) -> tuple[str, Any]:
        if depth > max_depth:
            raise RuntimeTrapError("fuel_exhausted", f"call depth {depth} > {max_depth}")
        f_env: dict[str, tuple[str, Any]] = {}
        for p, (aty, aval) in zip(fn.params, args):
            f_env[p.name] = (aty, aval)
        try:
            exec_block(fn.body, f_env, depth, set())
        except _ReturnSignal as ret:
            return ret.ty, ret.val
        raise RuntimeTrapError("missing_return_at_runtime", fn.name)

    entry_fn = fn_map[program.entry_fn]
    try:
        rty, rval = call_function(entry_fn, [], 1)
        if live_tokens:
            raise RuntimeTrapError("ownership_fault", f"{len(live_tokens)} @unique tokens leaked")
        assert rty in SCALAR_TYPES
        return EvalResult(
            outcome="Pass",
            return_type=rty,
            value=rval,
            value_str=format_observable_scalar(rty, rval),
            steps_used=ops_used,
        )
    except RuntimeTrapError as trap_exc:
        return EvalResult(
            outcome="RuntimeTrap",
            return_type=entry_fn.return_type,
            trap=trap_exc.trap_kind,
            steps_used=ops_used,
        )


def evaluate_program_with_node_ref(
    repo_root: Path,
    program: KSProgram,
) -> EvalResult:
    """Cross-check `program` using the independent Node.js BigInt/Float64 reference evaluator."""
    node_bin = shutil.which("node")
    if not node_bin:
        raise RuntimeError("node binary not available for external reference cross-check")
    worker = repo_root / "vld" / "workers" / "node_kovasmith_scalar_ref.mjs"
    proc = subprocess.run(
        [node_bin, str(worker)],
        input=json.dumps(program.to_dict(), ensure_ascii=False).encode("utf-8"),
        capture_output=True,
        timeout=5.0,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"node_kovasmith_scalar_ref failed: {proc.stderr.decode('utf-8', 'replace')}")
    resp = json.loads(proc.stdout.decode("utf-8"))
    return EvalResult(
        outcome=str(resp["outcome"]),
        return_type=str(resp["return_type"]),
        value_str=resp.get("value_str"),
        trap=resp.get("trap"),
        steps_used=int(resp.get("steps_used", 0)),
    )
