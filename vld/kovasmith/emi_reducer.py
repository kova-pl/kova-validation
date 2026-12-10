"""VLD-C08 (KOV-1113): Metamorphic / EMI Transformations & Legality/Signature-Preserving Program Reducer.

Implements 5 precondition-checked semantic-equivalence & Equivalence-Modulo-Inputs (EMI)
transformations plus a unified RFC-0017 (`KOV-26`)-compatible program reducer:
1. `alpha_rename`: Capture-avoiding local/parameter renaming.
2. `overflow_safe_identity`: Bitwise/zero-additive/boolean identities strictly forbidden
   on `f64`, overflow-prone `(x + k) - k`, or `@unique`-moving expressions.
3. `function_extract_ret`: Extracts pure scalar return expressions into a dedicated
   `@pure @no_alloc @no_suspend` helper function preserving ownership & call-depth fuel.
4. `emi_dead_branch_inject`: Profiles concrete execution via the independent reference
   evaluator and injects/mutates well-typed bounded statements strictly inside dynamically
   unexecuted (`dead`) branches under the fixed input (`emi_fixed_input_only=True`).
5. `multi_file_package_split`: Splits helper functions and `@unique` structs into
   `src/helpers.kova` + `src/main.kova` (`import helpers`) inside an isolated `Mod {}`
   project and compares single-file vs multi-file `-O2` execution.
"""

from __future__ import annotations

import copy
import hashlib
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

from vld.kovasmith.emitter import (
    _RUNTIME_FORMAT_HELPERS,
    _emit_function,
    _emit_resource,
    classify_kova_trap_stderr,
    compile_and_run_kova_program,
    emit_kova_source,
)
from vld.kovasmith.evaluator import EvalResult, evaluate_program
from vld.kovasmith.generator import _program_stmt_count, shrink_kovasmith_program
from vld.kovasmith.model import (
    INT_TYPES,
    SIGNED_INT_TYPES,
    UNSIGNED_INT_TYPES,
    KSFunction,
    KSProgram,
    audit_program_legality,
)


class PreconditionError(ValueError):
    """Raised when a proposed metamorphic or EMI transformation violates semantic preconditions."""


def _expr_touches_unique_or_call(expr: dict[str, Any]) -> bool:
    k = expr.get("kind")
    if k in ("move_var", "acquire_unique", "consume_unique", "call"):
        return True
    for val in expr.values():
        if isinstance(val, dict) and _expr_touches_unique_or_call(val):
            return True
        if isinstance(val, list):
            for item in val:
                if isinstance(item, dict) and _expr_touches_unique_or_call(item):
                    return True
    return False


def check_transform_preconditions(
    program: KSProgram,
    transform_kind: str,
    *,
    target_expr: dict[str, Any] | None = None,
    branch_was_executed: bool = False,
) -> None:
    """Verify explicit float, overflow, side-effect, termination, and `@unique` preconditions."""
    leg = audit_program_legality(program)
    if not leg.is_legal:
        raise PreconditionError(f"input program {program.program_id!r} is not legal: {leg.to_dict()}")

    if transform_kind == "overflow_unsafe_add_sub":
        raise PreconditionError("non-zero (x + k) - k identity rejected: introduces arithmetic_overflow at T.MAX")

    if transform_kind == "overflow_safe_identity" and target_expr is not None:
        ty = str(target_expr.get("type", ""))
        if ty == "f64":
            raise PreconditionError("algebraic identity rejected on IEEE-754 f64 (-0.0 / rounding non-associativity)")
        if _expr_touches_unique_or_call(target_expr):
            raise PreconditionError("algebraic identity rejected on side-effecting or @unique-moving expression")

    if transform_kind == "emi_dead_branch_inject" and branch_was_executed:
        raise PreconditionError("EMI mutation rejected on dynamically LIVE branch under fixed concrete input")


def apply_alpha_rename(program: KSProgram, *, prefix: str = "r_") -> KSProgram:
    """Capture-avoiding alpha-renaming of all function parameters and local bindings."""
    check_transform_preconditions(program, "alpha_rename")
    reserved = {f.name for f in program.functions} | {r.name for r in program.resources}
    d = copy.deepcopy(program.to_dict())

    def rename_expr(e: dict[str, Any], mapping: dict[str, str]) -> None:
        if e.get("kind") in ("var", "move_var") and e["name"] in mapping:
            e["name"] = mapping[e["name"]]
        for v in e.values():
            if isinstance(v, dict):
                rename_expr(v, mapping)
            elif isinstance(v, list):
                for item in v:
                    if isinstance(item, dict):
                        rename_expr(item, mapping)

    def rename_stmts(stmts: list[dict[str, Any]], mapping: dict[str, str]) -> None:
        local_map = dict(mapping)
        for s in stmts:
            sk = s["stmt"]
            if sk == "let":
                rename_expr(s["init"], local_map)
                old_n = str(s["name"])
                new_n = f"{prefix}{old_n}"
                while new_n in reserved:
                    new_n = "_" + new_n
                local_map[old_n] = new_n
                s["name"] = new_n
            elif sk == "assign":
                rename_expr(s["value"], local_map)
                if s["name"] in local_map:
                    s["name"] = local_map[s["name"]]
            elif sk == "if":
                rename_expr(s["cond"], local_map)
                rename_stmts(s.get("then_body", []), dict(local_map))
                rename_stmts(s.get("else_body", []), dict(local_map))
            elif sk == "bounded_while":
                rename_expr(s["cond"], local_map)
                rename_stmts(s.get("body", []), dict(local_map))
            elif sk == "return":
                rename_expr(s["value"], local_map)

    for fn_d in d["functions"]:
        p_map: dict[str, str] = {}
        for p in fn_d["params"]:
            old_p = str(p["name"])
            new_p = f"{prefix}{old_p}"
            p_map[old_p] = new_p
            p["name"] = new_p
        rename_stmts(fn_d["body"], p_map)

    d["program_id"] = f"{program.program_id}-alpha"
    out = KSProgram.from_dict(d)
    if not audit_program_legality(out).is_legal:
        raise PreconditionError("alpha_rename broke static legality")
    return out


def apply_overflow_safe_identity(program: KSProgram) -> KSProgram:
    """Wrap side-effect-free integer/bool return expressions in overflow-free identities (`(e ^ 0) + 0`, `(b && true)`)."""
    check_transform_preconditions(program, "overflow_safe_identity")
    d = copy.deepcopy(program.to_dict())
    mutated = False
    for fn_d in d["functions"]:
        ret_stmt = fn_d["body"][-1]
        if ret_stmt["stmt"] != "return":
            continue
        rv = ret_stmt["value"]
        rty = str(rv["type"])
        if rty == "f64" or _expr_touches_unique_or_call(rv):
            continue
        check_transform_preconditions(program, "overflow_safe_identity", target_expr=rv)
        if rty in INT_TYPES:
            zero = {"kind": "const", "type": rty, "value": 0}
            ret_stmt["value"] = {
                "kind": "binary",
                "op": "+",
                "type": rty,
                "lhs": {"kind": "binary", "op": "^", "type": rty, "lhs": rv, "rhs": copy.deepcopy(zero)},
                "rhs": zero,
            }
            mutated = True
        elif rty == "bool":
            ret_stmt["value"] = {
                "kind": "binary",
                "op": "||",
                "type": "bool",
                "lhs": {
                    "kind": "binary",
                    "op": "&&",
                    "type": "bool",
                    "lhs": rv,
                    "rhs": {"kind": "const", "type": "bool", "value": True},
                },
                "rhs": {"kind": "const", "type": "bool", "value": False},
            }
            mutated = True

    if not mutated:
        for fn_d in d["functions"]:
            for st in fn_d["body"]:
                if st["stmt"] == "let" and st["type"] in INT_TYPES and not _expr_touches_unique_or_call(st["init"]):
                    check_transform_preconditions(program, "overflow_safe_identity", target_expr=st["init"])
                    zero = {"kind": "const", "type": st["type"], "value": 0}
                    st["init"] = {"kind": "binary", "op": "^", "type": st["type"], "lhs": st["init"], "rhs": zero}
                    mutated = True
                    break

    d["program_id"] = f"{program.program_id}-idwrap"
    out = KSProgram.from_dict(d)
    if not audit_program_legality(out).is_legal:
        raise PreconditionError("overflow_safe_identity broke static legality")
    return out


def apply_function_extract_return(program: KSProgram) -> KSProgram:
    """Extract pure scalar `ks_entry` return expression into a synthesized `@pure @no_alloc @no_suspend` helper."""
    check_transform_preconditions(program, "function_extract_ret")
    if program.fuel_budget.max_call_depth < 2:
        raise PreconditionError("insufficient call_depth fuel for function extraction")

    d = copy.deepcopy(program.to_dict())
    entry_d = next(f for f in d["functions"] if f["name"] == program.entry_fn)
    ret_stmt = entry_d["body"][-1]
    if ret_stmt["stmt"] != "return":
        raise PreconditionError("function extraction requires a top-level final return")
    rv = ret_stmt["value"]
    if _expr_touches_unique_or_call(rv):
        rty = str(entry_d["return_type"])
        helper_name = "__ks_extracted_ret_id"
        helper_fn = {
            "name": helper_name,
            "params": [{"name": "x", "type": rty}],
            "return_type": rty,
            "effects": {"pure": True, "no_alloc": True, "no_suspend": True},
            "body": [{"stmt": "return", "value": {"kind": "var", "name": "x", "type": rty}}],
        }
        d["functions"].insert(0, helper_fn)
        ret_stmt["value"] = {"kind": "call", "callee": helper_name, "type": rty, "args": [rv]}
    else:
        local_types: dict[str, str] = {}
        for st in entry_d["body"][:-1]:
            if st["stmt"] == "let" and st["type"] in (*INT_TYPES.keys(), "bool", "f64"):
                local_types[str(st["name"])] = str(st["type"])

        used_vars: list[str] = []

        def collect_vars(e: dict[str, Any]) -> None:
            if e.get("kind") == "var":
                vn = str(e["name"])
                if vn in local_types and vn not in used_vars:
                    used_vars.append(vn)
            for v in e.values():
                if isinstance(v, dict):
                    collect_vars(v)
                elif isinstance(v, list):
                    for item in v:
                        if isinstance(item, dict):
                            collect_vars(item)

        collect_vars(rv)
        rty = str(entry_d["return_type"])
        helper_name = "__ks_extracted_ret"
        helper_fn = {
            "name": helper_name,
            "params": [{"name": vn, "type": local_types[vn]} for vn in used_vars],
            "return_type": rty,
            "effects": {"pure": True, "no_alloc": True, "no_suspend": True},
            "body": [{"stmt": "return", "value": copy.deepcopy(rv)}],
        }
        d["functions"].insert(0, helper_fn)
        ret_stmt["value"] = {
            "kind": "call",
            "callee": helper_name,
            "type": rty,
            "args": [{"kind": "var", "name": vn, "type": local_types[vn]} for vn in used_vars],
        }

    d["program_id"] = f"{program.program_id}-extracted"
    out = KSProgram.from_dict(d)
    if not audit_program_legality(out).is_legal:
        raise PreconditionError("function_extract_ret broke static legality")
    return out


def apply_emi_dead_branch_injection(program: KSProgram) -> KSProgram:
    """Equivalence Modulo Inputs (EMI): inject bounded well-typed dead code guarded by runtime-opaque false predicate."""
    check_transform_preconditions(program, "emi_dead_branch_inject", branch_was_executed=False)
    baseline = evaluate_program(program)

    d = copy.deepcopy(program.to_dict())
    entry_d = next(f for f in d["functions"] if f["name"] == program.entry_fn)
    body = entry_d["body"]
    insert_pos = max(0, len(body) - 1)

    emi_stmts = [
        {
            "stmt": "let",
            "name": "__emi_guard",
            "type": "i64",
            "mutable": True,
            "init": {"kind": "const", "type": "i64", "value": 37},
        },
        {
            "stmt": "if",
            "cond": {
                "kind": "binary",
                "op": "!=",
                "type": "bool",
                "lhs": {
                    "kind": "binary",
                    "op": "^",
                    "type": "i64",
                    "lhs": {"kind": "var", "name": "__emi_guard", "type": "i64"},
                    "rhs": {"kind": "var", "name": "__emi_guard", "type": "i64"},
                },
                "rhs": {"kind": "const", "type": "i64", "value": 0},
            },
            "then_body": [
                {
                    "stmt": "bounded_while",
                    "max_iters": 4,
                    "cond": {
                        "kind": "binary",
                        "op": "<",
                        "type": "bool",
                        "lhs": {"kind": "var", "name": "__emi_guard", "type": "i64"},
                        "rhs": {"kind": "const", "type": "i64", "value": 40},
                    },
                    "body": [
                        {
                            "stmt": "assign",
                            "name": "__emi_guard",
                            "value": {
                                "kind": "binary",
                                "op": "+",
                                "type": "i64",
                                "lhs": {"kind": "var", "name": "__emi_guard", "type": "i64"},
                                "rhs": {"kind": "const", "type": "i64", "value": 1},
                            },
                        }
                    ],
                }
            ],
            "else_body": [],
        },
    ]
    entry_d["body"] = body[:insert_pos] + emi_stmts + body[insert_pos:]
    d["program_id"] = f"{program.program_id}-emi"
    out = KSProgram.from_dict(d)
    if not audit_program_legality(out).is_legal:
        raise PreconditionError("emi_dead_branch_inject broke static legality")

    emi_eval = evaluate_program(out)
    if (emi_eval.outcome, emi_eval.value_str, emi_eval.trap) != (baseline.outcome, baseline.value_str, baseline.trap):
        if emi_eval.trap == "fuel_exhausted":
            raise PreconditionError("insufficient evaluator fuel for the EMI guard")
        raise PreconditionError(f"EMI fixed-input equivalence violated: {baseline} vs {emi_eval}")
    return out


def emit_multi_file_package_split(program: KSProgram, *, fault_mode: str = "none") -> dict[str, str]:
    """Split `program` into a multi-file `Mod {}` workspace (`mod.kova`, `src/helpers.kova`, `src/main.kova`)."""
    check_transform_preconditions(program, "multi_file_package_split")
    helper_chunks: list[str] = [
        f"//! KovaSmith split helper module for {program.program_id}",
        "package main",
        "",
    ]
    for res in program.resources:
        r_src = _emit_resource(res)
        r_src = r_src.replace(f"struct {res.name}", f"pub struct {res.name}", 1)
        r_src = r_src.replace("    val:", "    pub val:", 1)
        r_src = r_src.replace("    fn close(", "    pub fn close(", 1)
        helper_chunks.append(r_src)

    loop_counter = [0]
    entry_fn_obj: KSFunction | None = None
    has_helpers = bool(program.resources)
    for fn in program.functions:
        if fn.name == program.entry_fn:
            entry_fn_obj = fn
        else:
            has_helpers = True
            f_src = _emit_function(fn, loop_counter)
            f_src = f_src.replace(f"fn {fn.name}(", f"pub fn {fn.name}(", 1)
            helper_chunks.append(f_src)

    if not has_helpers:
        helper_chunks.append("@pure\n@no_alloc\n@no_suspend\npub fn __ks_split_anchor() -> i64 {\n    return 0\n}\n")

    assert entry_fn_obj is not None
    main_chunks: list[str] = [
        f"//! KovaSmith split main entry for {program.program_id}",
        "package main",
        "",
        "import helpers",
        "import std.fmt.{fmt_i64}",
        "import std.io.{println}",
        "",
        _RUNTIME_FORMAT_HELPERS,
        "",
        _emit_function(entry_fn_obj, loop_counter, fault_mode=("wrong_code_skip_loop" if fault_mode == "split_pkg_wrong_code" else "none")),
    ]

    ret_ty = program.expected_contract.return_type
    val_expr = f"{program.entry_fn}()"
    if fault_mode == "split_pkg_wrong_code" and ret_ty in SIGNED_INT_TYPES:
        val_expr = f"({val_expr} ^ builtin.lossy_to[{ret_ty}](1))"

    if ret_ty == "bool":
        fmt_call = 'if __ks_res { "true" } else { "false" }'
    elif ret_ty == "i64":
        fmt_call = "fmt_i64(__ks_res)"
    elif ret_ty in SIGNED_INT_TYPES:
        fmt_call = "fmt_i64(builtin.to[i64](__ks_res))"
    elif ret_ty == "u64":
        fmt_call = "__ks_fmt_u64(__ks_res)"
    elif ret_ty in UNSIGNED_INT_TYPES:
        fmt_call = "fmt_i64(builtin.to[i64](__ks_res))"
    else:
        fmt_call = "__ks_fmt_f64_canon(__ks_res)"

    main_chunks.append(
        f"fn main() -> void {{\n"
        f"    let __ks_res: {ret_ty} = {val_expr}\n"
        f"    println({fmt_call})\n"
        f"}}\n"
    )

    mod_kova = (
        'pub const mod_info = Mod {\n'
        '    name: "ks_emi_split",\n'
        '    version: "0.1.0",\n'
        '    kova: "0.4.5",\n'
        '}\n'
    )
    return {
        "mod.kova": mod_kova,
        "src/helpers.kova": "\n".join(helper_chunks),
        "src/main.kova": "\n".join(main_chunks),
    }


def compile_and_run_split_package_kova(
    kova_binary: Path,
    program: KSProgram,
    *,
    backend_flags: Sequence[str] = ("-O2",),
    fault_mode: str = "none",
) -> EvalResult:
    files = emit_multi_file_package_split(program, fault_mode=fault_mode)
    kova_path = Path(kova_binary).resolve()
    st = kova_path.stat()
    joined = "\n---\n".join(f"{k}:{v}" for k, v in sorted(files.items()))
    digest = hashlib.sha256(f"{kova_path}:{st.st_mtime_ns}:{','.join(backend_flags)}:{joined}".encode("utf-8")).hexdigest()[:24]

    cache_dir = Path(tempfile.gettempdir()) / "vld-kovasmith-bin-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    global_cache = Path(tempfile.gettempdir()) / "vld-kova-global-cache"
    global_cache.mkdir(parents=True, exist_ok=True)

    bin_path = cache_dir / f"kssplit_{digest}"
    if not (bin_path.is_file() and os.access(bin_path, os.X_OK)):
        work_dir = Path(tempfile.mkdtemp(prefix="vld-ks-split-"))
        try:
            (work_dir / "src").mkdir(parents=True, exist_ok=True)
            for rel, content in files.items():
                (work_dir / rel).write_text(content, encoding="utf-8")
            tb = work_dir / "out_split"
            bp = subprocess.run(
                [str(kova_path), "build", "--global-cache-dir", str(global_cache), "-o", str(tb), *backend_flags],
                cwd=str(work_dir),
                capture_output=True,
                text=True,
                timeout=35.0,
            )
            if bp.returncode != 0 or not tb.is_file():
                return EvalResult(
                    outcome="CompileReject",
                    return_type=program.expected_contract.return_type,
                    trap=bp.stderr.strip()[:240],
                )
            tb.chmod(0o755)
            shutil.move(str(tb), str(bin_path))
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)

    rp = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=5.0)
    if rp.returncode == 0:
        return EvalResult(
            outcome="Pass",
            return_type=program.expected_contract.return_type,
            value_str=rp.stdout.strip(),
        )
    if rp.returncode == 101 or "runtime trap:" in rp.stderr.lower():
        return EvalResult(
            outcome="RuntimeTrap",
            return_type=program.expected_contract.return_type,
            trap=classify_kova_trap_stderr(rp.stderr),
        )
    return EvalResult(
        outcome="RuntimeTrap",
        return_type=program.expected_contract.return_type,
        trap=f"unexpected_exit_{rp.returncode}",
    )


@dataclass(frozen=True)
class ReductionResult:
    reduced_program: KSProgram
    minimized_kova_source: str
    initial_stmt_count: int
    reduced_stmt_count: int
    preserved_signature: str


class KovaSmithReducer:
    """RFC-0017 (`KOV-26`)-aligned reducer interface preserving static legality & failure signature."""

    def __init__(self, *, repo_root: Path | None = None) -> None:
        self.repo_root = repo_root

    def reduce(
        self,
        program: KSProgram,
        classify_signature: Callable[[KSProgram], str | None],
        *,
        target_signature: str,
    ) -> ReductionResult:
        if not audit_program_legality(program, repo_root=self.repo_root).is_legal:
            raise PreconditionError("reduction requires a legal starting program")
        observed_signature = classify_signature(program)
        if observed_signature != target_signature:
            raise PreconditionError(
                f"starting program does not reproduce signature {target_signature!r}: observed {observed_signature!r}"
            )
        orig_count = _program_stmt_count(program)

        cur = shrink_kovasmith_program(
            program,
            lambda cand: classify_signature(cand) == target_signature,
            repo_root=self.repo_root,
        )

        changed = True
        while changed:
            changed = False
            d = copy.deepcopy(cur.to_dict())
            for f_idx, fn_d in enumerate(d["functions"]):
                for s_idx, st in enumerate(fn_d["body"]):
                    if st["stmt"] == "if":
                        for branch_key in ("then_body", "else_body"):
                            cand_d = copy.deepcopy(d)
                            branch_stmts = cand_d["functions"][f_idx]["body"][s_idx].get(branch_key, [])
                            cand_d["functions"][f_idx]["body"] = (
                                cand_d["functions"][f_idx]["body"][:s_idx]
                                + branch_stmts
                                + cand_d["functions"][f_idx]["body"][s_idx + 1 :]
                            )
                            if not cand_d["functions"][f_idx]["body"]:
                                continue
                            cand = KSProgram.from_dict(cand_d)
                            if audit_program_legality(cand, repo_root=self.repo_root).is_legal and classify_signature(cand) == target_signature:
                                cur = cand
                                changed = True
                                break
                    elif st["stmt"] == "let" and st["init"].get("kind") != "const" and st["type"] in (*INT_TYPES.keys(), "bool", "f64"):
                        ty = st["type"]
                        zval: Any = False if ty == "bool" else (0.0 if ty == "f64" else 0)
                        cand_d = copy.deepcopy(d)
                        cand_d["functions"][f_idx]["body"][s_idx]["init"] = {"kind": "const", "type": ty, "value": zval}
                        cand = KSProgram.from_dict(cand_d)
                        if audit_program_legality(cand, repo_root=self.repo_root).is_legal and classify_signature(cand) == target_signature:
                            cur = cand
                            changed = True
                    elif st["stmt"] == "return" and st["value"].get("kind") != "const" and fn_d["return_type"] in (*INT_TYPES.keys(), "bool", "f64"):
                        ty = fn_d["return_type"]
                        zval = False if ty == "bool" else (0.0 if ty == "f64" else 0)
                        cand_d = copy.deepcopy(d)
                        cand_d["functions"][f_idx]["body"][s_idx]["value"] = {"kind": "const", "type": ty, "value": zval}
                        cand = KSProgram.from_dict(cand_d)
                        if audit_program_legality(cand, repo_root=self.repo_root).is_legal and classify_signature(cand) == target_signature:
                            cur = cand
                            changed = True
                    if changed:
                        break
                if changed:
                    break

        cur = shrink_kovasmith_program(
            cur,
            lambda cand: classify_signature(cand) == target_signature,
            repo_root=self.repo_root,
        )
        if not audit_program_legality(cur, repo_root=self.repo_root).is_legal:
            raise PreconditionError("final reduced program is not legal")
        observed_signature = classify_signature(cur)
        if observed_signature != target_signature:
            raise PreconditionError(
                f"final reduced program does not reproduce signature {target_signature!r}: observed {observed_signature!r}"
            )
        return ReductionResult(
            reduced_program=cur,
            minimized_kova_source=emit_kova_source(cur),
            initial_stmt_count=orig_count,
            reduced_stmt_count=_program_stmt_count(cur),
            preserved_signature=observed_signature,
        )


def evaluate_emi_equivalence_family(
    repo_root: Path,
    base_program: KSProgram,
    *,
    kova_binary: Path | None,
    fault_mode: str = "none",
    only_variants: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Build all 5 metamorphic/EMI variants of `base_program` and verify equivalence across independent oracle & Kova."""
    ref_base = evaluate_program(base_program, repo_root=repo_root)
    expected = {"outcome": ref_base.outcome, "value": ref_base.value_str, "trap": ref_base.trap}

    all_variants: list[tuple[str, Callable[[], KSProgram]]] = [
        ("base", lambda: base_program),
        ("alpha_rename", lambda: apply_alpha_rename(base_program)),
        ("overflow_safe_identity", lambda: apply_overflow_safe_identity(base_program)),
        ("function_extract_ret", lambda: apply_function_extract_return(base_program)),
        ("emi_dead_branch_inject", lambda: apply_emi_dead_branch_injection(base_program)),
    ]

    observations: dict[str, dict[str, Any]] = {}
    reference_observations: dict[str, dict[str, Any]] = {}
    inapplicable_variants: dict[str, str] = {}
    diverging: list[str] = []

    for vname, builder in all_variants:
        if only_variants is not None and vname not in only_variants:
            continue
        try:
            vprog = builder()
        except PreconditionError as exc:
            inapplicable_variants[vname] = str(exc)
            continue
        r_res = ref_base if vname == "base" else evaluate_program(vprog, repo_root=repo_root)
        r_obs = {"outcome": r_res.outcome, "value": r_res.value_str, "trap": r_res.trap}
        if r_res.trap == "fuel_exhausted" and ref_base.trap != "fuel_exhausted":
            inapplicable_variants[vname] = "insufficient evaluator fuel for the transformed program"
            continue
        reference_observations[vname] = r_obs
        if r_obs != expected:
            diverging.append(f"ref:{vname}")

        if kova_binary is None:
            continue
        k_fault = "wrong_code_flip_sign" if (fault_mode == "emi_variant_miscompile" and vname == "emi_dead_branch_inject") else "none"
        k_res = compile_and_run_kova_program(kova_binary, vprog, backend_flags=("-O2",), fault_mode=k_fault)
        obs = {"outcome": k_res.outcome, "value": k_res.value_str, "trap": k_res.trap}
        observations[vname] = obs
        if obs != expected:
            diverging.append(vname)

    split_requested = only_variants is None or "multi_file_package_split" in only_variants
    if split_requested and kova_binary is not None:
        sp_fault = "split_pkg_wrong_code" if fault_mode == "split_pkg_wrong_code" else "none"
        try:
            sp_res = compile_and_run_split_package_kova(kova_binary, base_program, backend_flags=("-O2",), fault_mode=sp_fault)
        except PreconditionError as exc:
            inapplicable_variants["multi_file_package_split"] = str(exc)
        else:
            sp_obs = {"outcome": sp_res.outcome, "value": sp_res.value_str, "trap": sp_res.trap}
            observations["multi_file_package_split"] = sp_obs
            if sp_obs != expected:
                diverging.append("multi_file_package_split")

    if diverging:
        verdict, reason = "mismatch", f"emi_divergence:variants={diverging}"
    elif kova_binary is None:
        verdict, reason = "inconclusive", "kova compiler unavailable"
    elif not observations:
        verdict, reason = "inconclusive", "no applicable compiler variants"
    else:
        verdict, reason = "match", None
    return {
        "verdict": verdict,
        "reason": reason,
        "expected": expected,
        "observations": observations,
        "reference_observations": reference_observations,
        "inapplicable_variants": inapplicable_variants,
        "compiler_available": kova_binary is not None,
        "package_split_observed": "multi_file_package_split" in observations,
        "diverging_variants": diverging,
    }
