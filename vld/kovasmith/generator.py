"""VLD-C03 (KOV-1095): Type-Directed KovaSmith Legal Program Generator, Campaign Auditor & Counterexample Shrinker."""

from __future__ import annotations

import copy
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from vld.generator import DecisionLog, SplitMix64
from vld.kovasmith.emitter import compile_and_run_kova_program, emit_kova_source
from vld.kovasmith.evaluator import evaluate_program, evaluate_program_with_node_ref
from vld.kovasmith.model import (
    INT_TYPES,
    SIGNED_INT_TYPES,
    EffectContract,
    ExpectedContract,
    FuelBudget,
    KSFunction,
    KSParam,
    KSProgram,
    KSResourceDecl,
    audit_program_legality,
    int_bounds,
    is_lossless_cast,
)

GEN_INT_TYPES: tuple[str, ...] = ("i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64")
GEN_SCALAR_TYPES: tuple[str, ...] = (*GEN_INT_TYPES, "bool", "f64")
DYADIC_F64_POOL: tuple[float, ...] = (-4.0, -2.5, -1.25, -0.5, 0.0, 0.25, 0.5, 1.5, 2.25, 3.75, 8.0)


@dataclass
class _GenVar:
    name: str
    ty: str
    mutable: bool


def _draw_safe_int_const(log: DecisionLog, rng: SplitMix64, ty: str, *, small: bool = False) -> int:
    lo, hi = int_bounds(ty)
    if small:
        s_lo = max(lo, -15)
        s_hi = min(hi, 15)
        return s_lo + log.draw(rng, s_hi - s_lo + 1)
    # Mix boundary values and medium values to exercise edge arithmetic & deliberate traps
    choice = log.draw(rng, 6)
    if choice == 0:
        return 0
    if choice == 1:
        return min(hi, 1)
    if choice == 2 and lo < 0:
        return -1
    s_lo = max(lo, -60)
    s_hi = min(hi, 60)
    return s_lo + log.draw(rng, s_hi - s_lo + 1)


def _const_node(ty: str, val: Any) -> dict[str, Any]:
    return {"kind": "const", "type": ty, "value": val}


def _gen_typed_expr(
    log: DecisionLog,
    rng: SplitMix64,
    target_ty: str,
    scope_vars: list[_GenVar],
    callable_fns: list[KSFunction],
    depth: int,
    features: dict[str, int],
) -> dict[str, Any]:
    features[f"type:{target_ty}"] = features.get(f"type:{target_ty}", 0) + 1
    matching_vars = [v for v in scope_vars if v.ty == target_ty]

    if depth <= 0:
        if matching_vars and log.draw(rng, 2) == 0:
            v = matching_vars[log.draw(rng, len(matching_vars))]
            return {"kind": "var", "name": v.name, "type": target_ty}
        if target_ty == "bool":
            return _const_node("bool", log.draw(rng, 2) == 1)
        if target_ty == "f64":
            return _const_node("f64", DYADIC_F64_POOL[log.draw(rng, len(DYADIC_F64_POOL))])
        return _const_node(target_ty, _draw_safe_int_const(log, rng, target_ty, small=True))

    matching_callees = [
        f for f in callable_fns if f.return_type == target_ty and all(p.type in GEN_SCALAR_TYPES for p in f.params)
    ]

    roll = log.draw(rng, 7)
    if roll == 0 and matching_vars:
        v = matching_vars[log.draw(rng, len(matching_vars))]
        return {"kind": "var", "name": v.name, "type": target_ty}

    if roll == 1 and matching_callees:
        callee = matching_callees[log.draw(rng, len(matching_callees))]
        features["function_calls"] = features.get("function_calls", 0) + 1
        args = [
            _gen_typed_expr(log, rng, p.type, scope_vars, [], depth - 1, features)
            for p in callee.params
        ]
        return {"kind": "call", "callee": callee.name, "type": target_ty, "args": args}

    if roll == 2:
        features["if_expr"] = features.get("if_expr", 0) + 1
        cond = _gen_typed_expr(log, rng, "bool", scope_vars, callable_fns, depth - 1, features)
        t_arm = _gen_typed_expr(log, rng, target_ty, scope_vars, callable_fns, depth - 1, features)
        e_arm = _gen_typed_expr(log, rng, target_ty, scope_vars, callable_fns, depth - 1, features)
        return {"kind": "if_expr", "type": target_ty, "cond": cond, "then_expr": t_arm, "else_expr": e_arm}

    if roll == 3 and target_ty in (*GEN_INT_TYPES, "f64"):
        # Generate a lossless widening or lossy truncation cast
        lossless_sources = [st for st in GEN_INT_TYPES if st != target_ty and is_lossless_cast(st, target_ty)]
        if lossless_sources and log.draw(rng, 2) == 0:
            src_ty = lossless_sources[log.draw(rng, len(lossless_sources))]
            features["cast_widen_lossless"] = features.get("cast_widen_lossless", 0) + 1
            inner = _gen_typed_expr(log, rng, src_ty, scope_vars, callable_fns, depth - 1, features)
            return {"kind": "cast", "mode": "widen_lossless", "type": target_ty, "operand": inner}
        src_ty = GEN_INT_TYPES[log.draw(rng, len(GEN_INT_TYPES))]
        features["cast_trunc_lossy"] = features.get("cast_trunc_lossy", 0) + 1
        inner = _gen_typed_expr(log, rng, src_ty, scope_vars, callable_fns, depth - 1, features)
        return {"kind": "cast", "mode": "trunc_lossy", "type": target_ty, "operand": inner}

    if target_ty == "bool":
        b_kind = log.draw(rng, 3)
        if b_kind == 0:
            features["short_circuit_logic"] = features.get("short_circuit_logic", 0) + 1
            op = "&&" if log.draw(rng, 2) == 0 else "||"
            lhs = _gen_typed_expr(log, rng, "bool", scope_vars, callable_fns, depth - 1, features)
            rhs = _gen_typed_expr(log, rng, "bool", scope_vars, callable_fns, depth - 1, features)
            return {"kind": "binary", "op": op, "type": "bool", "lhs": lhs, "rhs": rhs}
        if b_kind == 1:
            cmp_ty = GEN_INT_TYPES[log.draw(rng, len(GEN_INT_TYPES))]
            ops = ("==", "!=", "<", "<=", ">", ">=")
            op = ops[log.draw(rng, len(ops))]
            lhs = _gen_typed_expr(log, rng, cmp_ty, scope_vars, callable_fns, depth - 1, features)
            rhs = _gen_typed_expr(log, rng, cmp_ty, scope_vars, callable_fns, depth - 1, features)
            return {"kind": "binary", "op": op, "type": "bool", "lhs": lhs, "rhs": rhs}
        inner = _gen_typed_expr(log, rng, "bool", scope_vars, callable_fns, depth - 1, features)
        return {"kind": "unary", "op": "!", "type": "bool", "operand": inner}

    if target_ty == "f64":
        ops = ("+", "-", "*")
        op = ops[log.draw(rng, len(ops))]
        lhs = _gen_typed_expr(log, rng, "f64", scope_vars, callable_fns, 0, features)
        rhs = _gen_typed_expr(log, rng, "f64", scope_vars, callable_fns, 0, features)
        return {"kind": "binary", "op": op, "type": "f64", "lhs": lhs, "rhs": rhs}

    # Integer binary / unary operations
    int_op_kind = log.draw(rng, 5)
    if int_op_kind == 0:
        ops = ("&", "|", "^")
        op = ops[log.draw(rng, len(ops))]
        features["bitwise_ops"] = features.get("bitwise_ops", 0) + 1
        lhs = _gen_typed_expr(log, rng, target_ty, scope_vars, callable_fns, depth - 1, features)
        rhs = _gen_typed_expr(log, rng, target_ty, scope_vars, callable_fns, depth - 1, features)
        return {"kind": "binary", "op": op, "type": target_ty, "lhs": lhs, "rhs": rhs}
    if int_op_kind == 1:
        op = "<<" if log.draw(rng, 2) == 0 else ">>"
        features["shift_ops"] = features.get("shift_ops", 0) + 1
        bits = INT_TYPES[target_ty]
        sh_amt = log.draw(rng, min(bits, 5))
        lhs = _gen_typed_expr(log, rng, target_ty, scope_vars, callable_fns, depth - 1, features)
        return {"kind": "binary", "op": op, "type": target_ty, "lhs": lhs, "rhs": _const_node(target_ty, sh_amt)}
    if int_op_kind == 2:
        op = "/" if log.draw(rng, 2) == 0 else "%"
        features["div_rem_ops"] = features.get("div_rem_ops", 0) + 1
        lhs = _gen_typed_expr(log, rng, target_ty, scope_vars, callable_fns, 0, features)
        # Non-zero small divisor (>=2 so INT_MIN / -1 only happens when explicitly chosen)
        div_val = 2 + log.draw(rng, 5)
        if target_ty in SIGNED_INT_TYPES and log.draw(rng, 2) == 0:
            div_val = -div_val
        return {"kind": "binary", "op": op, "type": target_ty, "lhs": lhs, "rhs": _const_node(target_ty, div_val)}
    if int_op_kind == 3:
        features["bitwise_ops"] = features.get("bitwise_ops", 0) + 1
        inner = _gen_typed_expr(log, rng, target_ty, scope_vars, callable_fns, depth - 1, features)
        return {"kind": "unary", "op": "~", "type": target_ty, "operand": inner}

    # Checked `+` or `-` on small leaves or guarded bounds
    op = "+" if log.draw(rng, 2) == 0 else "-"
    features["arith_ops"] = features.get("arith_ops", 0) + 1
    lhs = _gen_typed_expr(log, rng, target_ty, scope_vars, callable_fns, 0, features)
    rhs = _const_node(target_ty, _draw_safe_int_const(log, rng, target_ty, small=True))
    return {"kind": "binary", "op": op, "type": target_ty, "lhs": lhs, "rhs": rhs}


def generate_kovasmith_program(
    seed: int,
    index: int,
    *,
    replay_decisions: list[int] | None = None,
) -> tuple[KSProgram, tuple[int, ...], dict[str, int]]:
    """Type-directed generator producing a statically legal `KSProgram` with recorded DecisionLog."""
    rng = SplitMix64(seed ^ ((index + 1) * 0x9E3779B97F4A7C15))
    log = DecisionLog.for_replay(replay_decisions) if replay_decisions is not None else DecisionLog()
    features: dict[str, int] = {}

    ret_ty = GEN_SCALAR_TYPES[log.draw(rng, len(GEN_SCALAR_TYPES))]
    use_unique = log.draw(rng, 2) == 0
    resources: list[KSResourceDecl] = []
    functions: list[KSFunction] = []

    # Helper function 1: scalar pure helper
    h0_param_ty = GEN_INT_TYPES[log.draw(rng, len(GEN_INT_TYPES))]
    h0_ret_ty = GEN_INT_TYPES[log.draw(rng, len(GEN_INT_TYPES))]
    h0_vars = [_GenVar("p0", h0_param_ty, False)]
    h0_expr = _gen_typed_expr(log, rng, h0_ret_ty, h0_vars, [], 2, features)
    fn_helper0 = KSFunction(
        name="ks_helper_0",
        params=(KSParam("p0", h0_param_ty),),
        return_type=h0_ret_ty,
        effects=EffectContract(pure=True, no_alloc=True, no_suspend=True),
        body=({"stmt": "return", "value": h0_expr},),
    )
    functions.append(fn_helper0)

    # Optional Helper function 2: `@unique` linear resource consumer
    if use_unique:
        features["unique_handoffs"] = features.get("unique_handoffs", 0) + 1
        res_payload_ty = "i32"
        resources.append(KSResourceDecl(name="KsToken", payload_type=res_payload_ty))
        fn_unbox = KSFunction(
            name="ks_consume_token",
            params=(KSParam("tok", "KsToken", is_move=True),),
            return_type="i64",
            effects=EffectContract(pure=True, no_alloc=True, no_suspend=True),
            body=(
                {
                    "stmt": "let",
                    "name": "v",
                    "type": "i32",
                    "mutable": False,
                    "init": {
                        "kind": "consume_unique",
                        "resource": "KsToken",
                        "type": "i32",
                        "target": {"kind": "move_var", "name": "tok", "type": "KsToken"},
                    },
                },
                {
                    "stmt": "return",
                    "value": {
                        "kind": "cast",
                        "mode": "widen_lossless",
                        "type": "i64",
                        "operand": {"kind": "var", "name": "v", "type": "i32"},
                    },
                },
            ),
        )
        functions.append(fn_unbox)

    # Entry function `ks_entry`: typed locals + conditional branch + bounded loop + optional @unique handoff
    entry_stmts: list[dict[str, Any]] = []
    entry_vars: list[_GenVar] = []

    v0_ty = GEN_INT_TYPES[log.draw(rng, len(GEN_INT_TYPES))]
    entry_stmts.append(
        {
            "stmt": "let",
            "name": "v0",
            "type": v0_ty,
            "mutable": True,
            "init": _gen_typed_expr(log, rng, v0_ty, entry_vars, [fn_helper0], 1, features),
        }
    )
    entry_vars.append(_GenVar("v0", v0_ty, True))

    entry_stmts.append(
        {
            "stmt": "let",
            "name": "acc",
            "type": "i64",
            "mutable": True,
            "init": _const_node("i64", _draw_safe_int_const(log, rng, "i64", small=True)),
        }
    )
    entry_vars.append(_GenVar("acc", "i64", True))

    # Structured `if` statement
    features["if_branches"] = features.get("if_branches", 0) + 1
    if_cond = _gen_typed_expr(log, rng, "bool", entry_vars, [fn_helper0], 1, features)
    entry_stmts.append(
        {
            "stmt": "if",
            "cond": if_cond,
            "then_body": [
                {
                    "stmt": "assign",
                    "name": "acc",
                    "value": {
                        "kind": "binary",
                        "op": "+",
                        "type": "i64",
                        "lhs": {"kind": "var", "name": "acc", "type": "i64"},
                        "rhs": _const_node("i64", 3),
                    },
                }
            ],
            "else_body": [
                {
                    "stmt": "assign",
                    "name": "acc",
                    "value": {
                        "kind": "binary",
                        "op": "-",
                        "type": "i64",
                        "lhs": {"kind": "var", "name": "acc", "type": "i64"},
                        "rhs": _const_node("i64", 2),
                    },
                }
            ],
        }
    )

    # Guaranteed-terminating `bounded_while` loop with monotone induction variable
    features["bounded_loops"] = features.get("bounded_loops", 0) + 1
    trip_count = 1 + log.draw(rng, 6)
    entry_stmts.append({"stmt": "let", "name": "iv", "type": "i64", "mutable": True, "init": _const_node("i64", 0)})
    entry_vars.append(_GenVar("iv", "i64", True))
    step_delta = 1 + log.draw(rng, 4)
    entry_stmts.append(
        {
            "stmt": "bounded_while",
            "max_iters": 16,
            "cond": {
                "kind": "binary",
                "op": "<",
                "type": "bool",
                "lhs": {"kind": "var", "name": "iv", "type": "i64"},
                "rhs": _const_node("i64", trip_count),
            },
            "body": [
                {
                    "stmt": "assign",
                    "name": "acc",
                    "value": {
                        "kind": "binary",
                        "op": "+",
                        "type": "i64",
                        "lhs": {"kind": "var", "name": "acc", "type": "i64"},
                        "rhs": _const_node("i64", step_delta),
                    },
                },
                {
                    "stmt": "assign",
                    "name": "iv",
                    "value": {
                        "kind": "binary",
                        "op": "+",
                        "type": "i64",
                        "lhs": {"kind": "var", "name": "iv", "type": "i64"},
                        "rhs": _const_node("i64", 1),
                    },
                },
            ],
        }
    )

    if use_unique:
        tok_payload = _draw_safe_int_const(log, rng, "i32", small=True)
        entry_stmts.append(
            {
                "stmt": "let",
                "name": "tok0",
                "type": "KsToken",
                "mutable": False,
                "init": {
                    "kind": "acquire_unique",
                    "resource": "KsToken",
                    "type": "KsToken",
                    "payload": _const_node("i32", tok_payload),
                },
            }
        )
        entry_stmts.append(
            {
                "stmt": "assign",
                "name": "acc",
                "value": {
                    "kind": "binary",
                    "op": "+",
                    "type": "i64",
                    "lhs": {"kind": "var", "name": "acc", "type": "i64"},
                    "rhs": {
                        "kind": "call",
                        "callee": "ks_consume_token",
                        "type": "i64",
                        "args": [{"kind": "move_var", "name": "tok0", "type": "KsToken"}],
                    },
                },
            }
        )

    ret_expr = _gen_typed_expr(log, rng, ret_ty, entry_vars, [fn_helper0], 2, features)
    entry_stmts.append({"stmt": "return", "value": ret_expr})

    fn_entry = KSFunction(
        name="ks_entry",
        params=(),
        return_type=ret_ty,
        effects=EffectContract(pure=True, no_alloc=True, no_suspend=True),
        body=tuple(entry_stmts),
    )
    functions.append(fn_entry)

    program = KSProgram(
        program_id=f"ks-gen-s{seed}-i{index}",
        profile="v1_deterministic_scalar",
        fuel_budget=FuelBudget(max_loop_steps=128, max_call_depth=8, max_eval_ops=10000),
        entry_fn="ks_entry",
        expected_contract=ExpectedContract(outcome="Pass", return_type=ret_ty),
        functions=tuple(functions),
        resources=tuple(resources),
        seed=seed,
    )
    legality = audit_program_legality(program)
    if not legality.is_legal:
        raise AssertionError(f"generator produced illegal program: {legality.to_dict()}")
    return program, tuple(log.decisions), features


def _program_stmt_count(prog: KSProgram) -> int:
    def count_block(stmts: Any) -> int:
        total = 0
        for s in stmts:
            total += 1
            if s["stmt"] == "if":
                total += count_block(s.get("then_body", ())) + count_block(s.get("else_body", ()))
            elif s["stmt"] == "bounded_while":
                total += count_block(s.get("body", ()))
        return total

    return sum(count_block(f.body) for f in prog.functions)


def shrink_kovasmith_program(
    program: KSProgram,
    predicate: Callable[[KSProgram], bool],
    *,
    repo_root: Path | None = None,
) -> KSProgram:
    """Structure-aware AST reducer preserving static legality (`audit_program_legality`) and `predicate`."""
    current = program
    changed = True
    while changed:
        changed = False
        cur_dict = current.to_dict()

        # Pass 0: Linear-type-aware return projection (`lhs op rhs` -> `lhs` or `rhs`, atomically pruning coupled `@unique` acquires)
        def _collect_moved_vars(e: dict) -> set[str]:
            out: set[str] = set()
            if e.get("kind") == "move_var":
                out.add(str(e["name"]))
            for v in e.values():
                if isinstance(v, dict):
                    out |= _collect_moved_vars(v)
                elif isinstance(v, list):
                    for item in v:
                        if isinstance(item, dict):
                            out |= _collect_moved_vars(item)
            return out

        for f_idx, fn_d in enumerate(cur_dict["functions"]):
            body = fn_d["body"]
            if body and body[-1].get("stmt") == "return":
                rv = body[-1]["value"]
                if rv.get("kind") == "binary" and rv.get("type") == fn_d["return_type"]:
                    for keep_key, drop_key in (("lhs", "rhs"), ("rhs", "lhs")):
                        arm = rv[keep_key]
                        if arm.get("type") == fn_d["return_type"]:
                            dropped_moves = _collect_moved_vars(rv[drop_key])
                            cand_dict = copy.deepcopy(cur_dict)
                            new_body = [
                                st for st in cand_dict["functions"][f_idx]["body"][:-1]
                                if not (st.get("stmt") == "let" and st.get("name") in dropped_moves)
                            ]
                            new_body.append({"stmt": "return", "value": arm})
                            cand_dict["functions"][f_idx]["body"] = new_body
                            cand = KSProgram.from_dict(cand_dict)
                            if audit_program_legality(cand, repo_root=repo_root).is_legal and predicate(cand):
                                current = cand
                                changed = True
                                break
                if changed:
                    break
        if changed:
            continue

        # Pass 1: Try dropping non-return statements in each function body (back-to-front or front-to-back)
        for f_idx, fn_d in enumerate(cur_dict["functions"]):
            body = fn_d["body"]
            if len(body) <= 1:
                continue
            for s_idx in range(len(body) - 1):
                cand_dict = copy.deepcopy(cur_dict)
                del cand_dict["functions"][f_idx]["body"][s_idx]
                cand = KSProgram.from_dict(cand_dict)
                if audit_program_legality(cand, repo_root=repo_root).is_legal and predicate(cand):
                    current = cand
                    changed = True
                    break
            if changed:
                break
        if changed:
            continue

        # Pass 2: Try removing unused non-entry helper functions
        if len(cur_dict["functions"]) > 1:
            for f_idx, fn_d in enumerate(cur_dict["functions"]):
                if fn_d["name"] == current.entry_fn:
                    continue
                cand_dict = copy.deepcopy(cur_dict)
                del cand_dict["functions"][f_idx]
                cand = KSProgram.from_dict(cand_dict)
                if audit_program_legality(cand, repo_root=repo_root).is_legal and predicate(cand):
                    current = cand
                    changed = True
                    break
        if changed:
            continue

        # Pass 3: Try dropping unused `@unique` resource declarations
        if cur_dict.get("resources"):
            for r_idx in range(len(cur_dict["resources"])):
                cand_dict = copy.deepcopy(cur_dict)
                del cand_dict["resources"][r_idx]
                if not cand_dict["resources"]:
                    cand_dict.pop("resources", None)
                cand = KSProgram.from_dict(cand_dict)
                if audit_program_legality(cand, repo_root=repo_root).is_legal and predicate(cand):
                    current = cand
                    changed = True
                    break

    return current


def measure_generation_campaign(
    repo_root: Path,
    *,
    seed: int = 42,
    count: int = 16,
    kova_binary: Path | None = None,
    use_node_ref: bool = True,
) -> dict[str, Any]:
    """Run a fixed-seed KovaSmith generation campaign measuring legality rate, feature distribution & differential agreement."""
    static_legal = 0
    compiler_accepted = 0
    runtime_matched = 0
    agg_features: dict[str, int] = {}
    mismatches: list[dict[str, Any]] = []

    for idx in range(count):
        prog, _, feats = generate_kovasmith_program(seed, idx)
        for fk, fv in feats.items():
            agg_features[fk] = agg_features.get(fk, 0) + fv

        leg = audit_program_legality(prog, repo_root=repo_root)
        if leg.is_legal:
            static_legal += 1

        ref_res = evaluate_program(prog, repo_root=repo_root)
        if use_node_ref:
            node_res = evaluate_program_with_node_ref(repo_root, prog)
            if (node_res.outcome, node_res.value_str, node_res.trap) != (
                ref_res.outcome,
                ref_res.value_str,
                ref_res.trap,
            ):
                mismatches.append({"program_id": prog.program_id, "kind": "oracle_dispute"})
                continue

        if kova_binary is not None:
            kova_res = compile_and_run_kova_program(kova_binary, prog, backend_flags=("-O0",))
            if kova_res.outcome != "CompileReject":
                compiler_accepted += 1
            if (kova_res.outcome, kova_res.value_str, kova_res.trap) == (
                ref_res.outcome,
                ref_res.value_str,
                ref_res.trap,
            ):
                runtime_matched += 1
            else:
                mismatches.append(
                    {
                        "program_id": prog.program_id,
                        "ref": ref_res.to_dict(),
                        "kova": kova_res.to_dict(),
                        "emitted_source": emit_kova_source(prog),
                    }
                )
        else:
            runtime_matched += 1

    return {
        "seed": seed,
        "generated_count": count,
        "static_legal_count": static_legal,
        "static_legality_rate": static_legal / max(1, count),
        "compiler_accepted_count": compiler_accepted if kova_binary is not None else None,
        "compiler_legality_rate": (compiler_accepted / max(1, count)) if kova_binary is not None else None,
        "differential_matched_count": runtime_matched,
        "feature_distribution": dict(sorted(agg_features.items())),
        "mismatches": mismatches,
        "initial_stmt_count_sample": _program_stmt_count(generate_kovasmith_program(seed, 0)[0]),
    }
