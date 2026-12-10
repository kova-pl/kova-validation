"""VLD-C05 (KOV-1110): KovaSmith Extension — Generics, Trait Dispatch, Pattern Matching & `@repr(.c)` Aggregate Layout.

Provides independent reference semantics, type-directed generation, readable Kova
source emission, and legality-preserving reduction for:
1. `@repr(.c)` aggregate structs (including nested `@repr(.c)` structs) with independent
   SysV/C ABI `sizeof[T]()` & `alignof[T]()` reference computation and field projection.
2. Generic structs (`PairBox[A, B]`) and generic functions monomorphized across multiple
   distinct scalar width pairs in the same compilation unit.
3. Algebraic payload `enum`s and exhaustive/wildcard `match` arm evaluation.
4. `trait` definitions, multiple concrete `impl Trait for Struct` implementations, and
   bounded generic trait dispatch (`fn dispatch[T: Trait](x: T) -> i64`).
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

from vld.generator import DecisionLog, SplitMix64
from vld.kovasmith.evaluator import EvalResult, _from_twos_complement_bits
from vld.kovasmith.model import INT_TYPES, int_bounds

KOVASMITH_POLY_AGG_SCHEMA = "kova.vld.kovasmith_poly_agg.v1"

SCALAR_SIZE_ALIGN: dict[str, tuple[int, int]] = {
    "bool": (1, 1),
    "i8": (1, 1),
    "u8": (1, 1),
    "i16": (2, 2),
    "u16": (2, 2),
    "i32": (4, 4),
    "u32": (4, 4),
    "i64": (8, 8),
    "u64": (8, 8),
    "f64": (8, 8),
}


def _align_up(offset: int, align: int) -> int:
    rem = offset % align
    return offset if rem == 0 else offset + (align - rem)


def compute_c_abi_layout(
    struct_name: str,
    structs_by_name: dict[str, dict[str, Any]],
    *,
    ignore_tail_padding_fault: bool = False,
) -> tuple[int, int, dict[str, int]]:
    """Independently compute `(sizeof, alignof, field_offsets)` for a `@repr(.c)` struct."""
    sdef = structs_by_name[struct_name]
    if not sdef.get("repr_c", False):
        raise ValueError(f"layout query requires repr_c=True on {struct_name!r}")
    offset = 0
    max_align = 1
    field_offsets: dict[str, int] = {}
    for f in sdef["fields"]:
        fty = str(f["type"])
        if fty in SCALAR_SIZE_ALIGN:
            fsz, fal = SCALAR_SIZE_ALIGN[fty]
        elif fty in structs_by_name:
            fsz, fal, _ = compute_c_abi_layout(
                fty, structs_by_name, ignore_tail_padding_fault=ignore_tail_padding_fault
            )
        else:
            raise ValueError(f"unsupported C-layout field type {fty!r}")
        max_align = max(max_align, fal)
        offset = _align_up(offset, fal)
        field_offsets[str(f["name"])] = offset
        offset += fsz
    total_size = offset if ignore_tail_padding_fault else _align_up(offset, max_align)
    return max(1, total_size), max_align, field_offsets


@dataclass(frozen=True)
class KSPolyAggProgram:
    program_id: str
    c_structs: tuple[dict[str, Any], ...]
    trait_impls: tuple[dict[str, Any], ...]
    enum_spec: dict[str, Any]
    monomorph_pairs: tuple[dict[str, Any], ...]
    enum_invocations: tuple[dict[str, Any], ...]
    trait_invocations: tuple[dict[str, Any], ...]
    layout_checks: tuple[str, ...]
    seed: int | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": KOVASMITH_POLY_AGG_SCHEMA,
            "program_id": self.program_id,
            "c_structs": list(self.c_structs),
            "trait_impls": list(self.trait_impls),
            "enum_spec": dict(self.enum_spec),
            "monomorph_pairs": list(self.monomorph_pairs),
            "enum_invocations": list(self.enum_invocations),
            "trait_invocations": list(self.trait_invocations),
            "layout_checks": list(self.layout_checks),
        }
        if self.seed is not None:
            out["seed"] = self.seed
        return out

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "KSPolyAggProgram":
        if d.get("schema_version") != KOVASMITH_POLY_AGG_SCHEMA:
            raise ValueError(f"unexpected schema_version: {d.get('schema_version')!r}")
        return cls(
            program_id=str(d["program_id"]),
            c_structs=tuple(dict(x) for x in d["c_structs"]),
            trait_impls=tuple(dict(x) for x in d["trait_impls"]),
            enum_spec=dict(d["enum_spec"]),
            monomorph_pairs=tuple(dict(x) for x in d["monomorph_pairs"]),
            enum_invocations=tuple(dict(x) for x in d["enum_invocations"]),
            trait_invocations=tuple(dict(x) for x in d["trait_invocations"]),
            layout_checks=tuple(str(x) for x in d["layout_checks"]),
            seed=int(d["seed"]) if d.get("seed") is not None else None,
        )


def _audit_poly_agg_structure(prog: KSPolyAggProgram) -> list[str]:
    errs: list[str] = []
    structs_by_name: dict[str, dict[str, Any]] = {}
    for cs in prog.c_structs:
        sname = str(cs.get("name", ""))
        if not sname or sname in structs_by_name:
            errs.append(f"invalid or duplicate c_struct {sname!r}")
            continue
        if not cs.get("fields"):
            errs.append(f"empty fields in c_struct {sname!r}")
        for f in cs.get("fields", []):
            fty = str(f.get("type", ""))
            if fty not in SCALAR_SIZE_ALIGN and fty not in structs_by_name:
                errs.append(f"c_struct {sname} references unknown/forward field type {fty!r}")
        structs_by_name[sname] = cs

    for lc in prog.layout_checks:
        if lc not in structs_by_name:
            errs.append(f"layout_check references unknown struct {lc!r}")

    impl_map: dict[str, dict[str, Any]] = {}
    for ti in prog.trait_impls:
        tname = str(ti.get("struct_name", ""))
        if not tname or tname in impl_map or tname in structs_by_name:
            errs.append(f"duplicate or invalid trait struct {tname!r}")
        impl_map[tname] = ti

    for inv in prog.trait_invocations:
        st = str(inv.get("struct_name", ""))
        if st not in impl_map:
            errs.append(f"trait_invocation references unknown impl {st!r}")

    variants = {str(v["name"]): v for v in prog.enum_spec.get("variants", [])}
    if len(variants) < 2:
        errs.append("enum_spec must define at least 2 variants")
    for einv in prog.enum_invocations:
        vname = str(einv.get("variant", ""))
        if vname not in variants:
            errs.append(f"enum_invocation references unknown variant {vname!r}")
            continue
        vspec = variants[vname]
        arity = len(vspec.get("payload_types", []))
        args = list(einv.get("args", []))
        if len(args) != arity:
            errs.append(f"variant {vname} expects {arity} payload values, got {len(args)}")
        else:
            for val, pty in zip(args, vspec.get("payload_types", [])):
                lo, hi = int_bounds(pty)
                if not (lo <= int(val) <= hi):
                    errs.append(f"variant {vname} arg {val} out of bounds for {pty}")

    for mp in prog.monomorph_pairs:
        for tk, vk in (("type_a", "val_a"), ("type_b", "val_b")):
            ty = str(mp.get(tk, ""))
            if ty not in INT_TYPES:
                errs.append(f"monomorph pair type {ty!r} must be integer")
            else:
                lo, hi = int_bounds(ty)
                if not (lo <= int(mp[vk]) <= hi):
                    errs.append(f"monomorph pair val {mp[vk]} out of bounds for {ty}")

    return errs


def audit_poly_agg_legality(prog: KSPolyAggProgram) -> tuple[bool, list[str]]:
    """Check structure and all arithmetic executed by the emitted program."""
    errs = _audit_poly_agg_structure(prog)
    if not errs:
        try:
            _poly_agg_digest(prog, fault_mode="none")
        except OverflowError as exc:
            errs.append(str(exc))
    return not errs, errs


def _i64(value: int) -> int:
    lo, hi = int_bounds("i64")
    if not lo <= value <= hi:
        raise OverflowError(f"{value} overflows i64")
    return value


def _as_i64(ty: str, value: Any) -> int:
    if ty == "bool":
        return int(bool(value))
    if ty == "i64":
        return _i64(int(value))
    # The initializer narrows to its declared type. A u64 is then
    # reinterpreted as signed when the emitter converts it back to i64.
    return _from_twos_complement_bits(int(value), "i64" if ty == "u64" else ty)


def evaluate_poly_agg_reference(
    prog: KSPolyAggProgram,
    *,
    fault_mode: str = "none",
) -> EvalResult:
    """Independent reference evaluator for `@repr(.c)` layout, generics, enum/match & trait dispatch."""
    errs = _audit_poly_agg_structure(prog)
    if errs:
        return EvalResult(outcome="CompileReject", return_type="String", trap=";".join(errs))
    try:
        digest = _poly_agg_digest(prog, fault_mode=fault_mode)
    except OverflowError as exc:
        return EvalResult(outcome="CompileReject", return_type="String", trap=str(exc))
    return EvalResult(outcome="Pass", return_type="String", value_str=digest)


def _poly_agg_digest(prog: KSPolyAggProgram, *, fault_mode: str) -> str:
    structs_by_name = {str(s["name"]): s for s in prog.c_structs}
    parts: list[str] = []

    # 1. `@repr(.c)` layout observable digest: `L:<sz>:<al>:<field_sum>`
    layout_acc = 0
    for sname in prog.layout_checks:
        sz, al, _ = compute_c_abi_layout(sname, structs_by_name)
        if fault_mode == "wrong_layout_ignore_tail_pad":
            sz = _i64(sz - 1)
        sdef = structs_by_name[sname]
        fsum = 0
        for f in sdef["fields"]:
            fty = str(f["type"])
            if fty == "bool" or fty in INT_TYPES:
                fsum = _i64(fsum + _as_i64(fty, f["sample_val"]))
            elif fty in structs_by_name:
                for nf in structs_by_name[fty]["fields"]:
                    nfty = str(nf["type"])
                    if nfty in INT_TYPES:
                        fsum = _i64(fsum + _as_i64(nfty, nf["sample_val"]))
        parts.append(f"{sname}={sz}:{al}:{fsum}")
        layout_acc = _i64(layout_acc + _i64(sz * 100))
        layout_acc = _i64(layout_acc + _i64(al * 10))
        layout_acc = _i64(layout_acc + fsum)

    # 2. Monomorphized generic `PairBox[A, B]` + generic `fold_pair_box[A, B]`
    mono_acc = 0
    for mp in prog.monomorph_pairs:
        va = _as_i64(str(mp["type_a"]), mp["val_a"])
        vb = _as_i64(str(mp["type_b"]), mp["val_b"])
        weight = _i64(int(mp.get("weight", 3)))
        mono_acc = _i64(mono_acc + _i64(va * weight))
        mono_acc = _i64(mono_acc + vb)
    parts.append(f"mono={mono_acc}")

    # 3. Algebraic payload `enum` + pattern `match`
    variants = {str(v["name"]): v for v in prog.enum_spec["variants"]}
    enum_acc = 0
    for einv in prog.enum_invocations:
        vname = str(einv["variant"])
        vspec = variants[vname]
        args = [_as_i64(ty, val) for ty, val in zip(vspec.get("payload_types", []), einv.get("args", []))]
        op = str(vspec["arm_op"])
        bias = _i64(int(vspec.get("bias", 0)))
        if fault_mode == "wrong_match_arm_fallthrough":
            arm_val = 0
        elif op == "const":
            arm_val = bias
        elif op == "unary_scale":
            arm_val = _i64(args[0] * bias)
        elif op == "linear_comb":
            arm_val = _i64(_i64(args[0] * bias) + args[1])
        else:
            raise ValueError(f"unknown arm_op {op!r}")
        enum_acc = _i64(enum_acc + arm_val)
    parts.append(f"enum={enum_acc}")

    # 4. Bounded generic `trait` dispatch (`T: KsScorable`)
    impls = {str(t["struct_name"]): t for t in prog.trait_impls}
    trait_acc = 0
    for tinv in prog.trait_invocations:
        impl = impls[str(tinv["struct_name"])]
        x = _i64(int(tinv["x"]))
        y = _i64(int(tinv["y"]))
        scale = _i64(int(tinv.get("repeat_scale", 1)))
        if fault_mode == "wrong_trait_dispatch_zero":
            score = 0
        else:
            x_term = _i64(x * _i64(int(impl["mul_x"])))
            y_term = _i64(y * _i64(int(impl["add_y"])))
            score = _i64(_i64(x_term + y_term) + _i64(int(impl["bias"])))
        trait_acc = _i64(trait_acc + _i64(score * scale))
    parts.append(f"trait={trait_acc}")

    total = _i64(_i64(_i64(layout_acc + mono_acc) + enum_acc) + trait_acc)
    parts.append(f"total={total}")
    return "|".join(parts)


def _kova_int_lit(ty: str, val: Any) -> str:
    if ty == "bool":
        return "true" if bool(val) else "false"
    iv = int(val)
    arg = f"({iv})" if iv < 0 else str(iv)
    return arg if ty == "i64" else f"builtin.lossy_to[{ty}]({arg})"


def _kova_to_i64(ty: str, expr: str) -> str:
    if ty == "i64":
        return expr
    if ty == "bool":
        return f"(if {expr} {{ 1 }} else {{ 0 }})"
    if ty == "u64":
        return f"builtin.lossy_to[i64]({expr})"
    return f"builtin.to[i64]({expr})"


def emit_poly_agg_kova(prog: KSPolyAggProgram, *, fault_mode: str = "none") -> str:
    """Emit a clean, minimal Kova source file exercising `@repr(.c)`, generics, enum/match & trait dispatch."""
    structs_by_name = {str(s["name"]): s for s in prog.c_structs}
    lines: list[str] = [
        f"//! KovaSmith C05 Polymorphic & Aggregate Layout program: {prog.program_id}",
        "package main",
        "",
        "import std.fmt.{fmt_i64}",
        "import std.io.{println}",
        "",
        "trait KsScorable {",
        "    fn eval_score(self) -> i64",
        "}",
        "",
        "struct PairBox[A, B] {",
        "    first: A,",
        "    second: B,",
        "}",
        "",
        "impl[A, B] PairBox[A, B] {",
        "    fn swap(self) -> PairBox[B, A] {",
        "        return PairBox[B, A] { first: self.second, second: self.first }",
        "    }",
        "}",
        "",
        "fn dispatch_score[T: KsScorable](item: T, scale: i64) -> i64 {",
        "    return item.eval_score() * scale",
        "}",
        "",
    ]

    # Emit `@repr(.c)` structs
    for cs in prog.c_structs:
        if cs.get("repr_c", True):
            lines.append("@repr(.c)")
        lines.append(f"struct {cs['name']} {{")
        for f in cs["fields"]:
            lines.append(f"    {f['name']}: {f['type']},")
        lines.append("}")
        lines.append("")

    # Emit trait-implementing structs
    for ti in prog.trait_impls:
        sname = ti["struct_name"]
        lines.extend([
            f"struct {sname} {{",
            "    x: i64,",
            "    y: i64,",
            "}",
            "",
            f"impl KsScorable for {sname} {{",
            "    fn eval_score(self) -> i64 {",
        ])
        if fault_mode == "wrong_trait_dispatch_zero":
            lines.append("        return 0")
        else:
            lines.append(f"        return (self.x * ({ti['mul_x']})) + (self.y * ({ti['add_y']})) + ({ti['bias']})")
        lines.extend(["    }", "}", ""])

    # Emit algebraic payload enum + match evaluator
    ename = str(prog.enum_spec["name"])
    lines.append(f"enum {ename} {{")
    for v in prog.enum_spec["variants"]:
        ptys = v.get("payload_types", [])
        if ptys:
            lines.append(f"    {v['name']}({', '.join(ptys)}),")
        else:
            lines.append(f"    {v['name']},")
    lines.extend(["}", "", f"fn eval_enum_{ename}(node: {ename}) -> i64 {{"])
    if fault_mode == "wrong_match_arm_fallthrough":
        lines.append("    return 0")
    else:
        lines.append("    return match node {")
        for v in prog.enum_spec["variants"]:
            vname = v["name"]
            ptys = v.get("payload_types", [])
            op = v["arm_op"]
            bias = int(v.get("bias", 0))
            if op == "const" and not ptys:
                lines.append(f"        {ename}.{vname} => ({bias}),")
            elif op == "unary_scale" and len(ptys) == 1:
                a0 = _kova_to_i64(ptys[0], "a0")
                lines.append(f"        {ename}.{vname}(a0) => ({a0} * ({bias})),")
            elif op == "linear_comb" and len(ptys) == 2:
                a0 = _kova_to_i64(ptys[0], "a0")
                a1 = _kova_to_i64(ptys[1], "a1")
                lines.append(f"        {ename}.{vname}(a0, a1) => (({a0} * ({bias})) + {a1}),")
            else:
                raise ValueError(f"unsupported variant shape {v}")
        lines.append("    }")
    lines.extend(["}", ""])

    # Helper to construct a `@repr(.c)` struct literal recursively
    def emit_c_struct_init(sname: str) -> str:
        sdef = structs_by_name[sname]
        f_inits: list[str] = []
        for f in sdef["fields"]:
            fty = str(f["type"])
            if fty in structs_by_name:
                f_inits.append(f"{f['name']}: {emit_c_struct_init(fty)}")
            else:
                f_inits.append(f"{f['name']}: {_kova_int_lit(fty, f['sample_val'])}")
        return f"{sname} {{ {', '.join(f_inits)} }}"

    # Entry `main()` assembling deterministic observable digest
    lines.extend([
        "fn main() -> void {",
        '    let mut parts: String = ""',
        "    let mut layout_acc: i64 = 0",
    ])
    for idx, sname in enumerate(prog.layout_checks):
        vvar = f"cs_{idx}"
        lines.append(f"    let {vvar}: {sname} = {emit_c_struct_init(sname)}")
        sz_expr = f"sizeof[{sname}]()"
        if fault_mode == "wrong_layout_ignore_tail_pad":
            sz_expr = f"({sz_expr} - 1)"
        al_expr = f"alignof[{sname}]()"
        sum_terms: list[str] = []
        for f in structs_by_name[sname]["fields"]:
            fty = str(f["type"])
            fname = f["name"]
            if fty in structs_by_name:
                for nf in structs_by_name[fty]["fields"]:
                    nfty = str(nf["type"])
                    if nfty in INT_TYPES:
                        sum_terms.append(_kova_to_i64(nfty, f"{vvar}.{fname}.{nf['name']}"))
            else:
                sum_terms.append(_kova_to_i64(fty, f"{vvar}.{fname}"))
        fsum_expr = " + ".join(sum_terms) if sum_terms else "0"
        lines.extend([
            f"    let sz_{idx}: i64 = {sz_expr}",
            f"    let al_{idx}: i64 = {al_expr}",
            f"    let fs_{idx}: i64 = {fsum_expr}",
            f'    parts = parts + "{sname}=" + fmt_i64(sz_{idx}) + ":" + fmt_i64(al_{idx}) + ":" + fmt_i64(fs_{idx}) + "|"',
            f"    layout_acc = layout_acc + (sz_{idx} * 100) + (al_{idx} * 10) + fs_{idx}",
        ])

    lines.append("    let mut mono_acc: i64 = 0")
    for idx, mp in enumerate(prog.monomorph_pairs):
        ta, tb = str(mp["type_a"]), str(mp["type_b"])
        va_lit = _kova_int_lit(ta, mp["val_a"])
        vb_lit = _kova_int_lit(tb, mp["val_b"])
        w = int(mp.get("weight", 3))
        pvar = f"pb_{idx}"
        svar = f"ps_{idx}"
        lines.extend([
            f"    let {pvar} = PairBox[{ta}, {tb}] {{ first: {va_lit}, second: {vb_lit} }}",
            f"    let {svar}: PairBox[{tb}, {ta}] = {pvar}.swap()",
            f"    mono_acc = mono_acc + ({_kova_to_i64(ta, svar + '.second')} * ({w})) + {_kova_to_i64(tb, svar + '.first')}",
        ])
    lines.append('    parts = parts + "mono=" + fmt_i64(mono_acc) + "|"')

    lines.append("    let mut enum_acc: i64 = 0")
    variants_map = {str(v["name"]): v for v in prog.enum_spec["variants"]}
    for idx, einv in enumerate(prog.enum_invocations):
        vname = str(einv["variant"])
        ptys = variants_map[vname].get("payload_types", [])
        args = list(einv.get("args", []))
        if ptys:
            arg_lits = ", ".join(_kova_int_lit(pt, av) for pt, av in zip(ptys, args))
            ctor = f"{ename}.{vname}({arg_lits})"
        else:
            ctor = f"{ename}.{vname}"
        lines.append(f"    enum_acc = enum_acc + eval_enum_{ename}({ctor})")
    lines.append('    parts = parts + "enum=" + fmt_i64(enum_acc) + "|"')

    lines.append("    let mut trait_acc: i64 = 0")
    for tinv in prog.trait_invocations:
        st = tinv["struct_name"]
        sc = int(tinv.get("repeat_scale", 1))
        lines.append(
            f"    trait_acc = trait_acc + dispatch_score[{st}]({st} {{ x: ({tinv['x']}), y: ({tinv['y']}) }}, ({sc}))"
        )
    lines.extend([
        '    parts = parts + "trait=" + fmt_i64(trait_acc) + "|"',
        "    let total: i64 = layout_acc + mono_acc + enum_acc + trait_acc",
        '    parts = parts + "total=" + fmt_i64(total)',
        "    println(parts)",
        "}",
        "",
    ])
    return "\n".join(lines)


def compile_and_run_poly_agg_kova(
    kova_binary: Path,
    prog: KSPolyAggProgram,
    *,
    backend_flags: Sequence[str] = ("-O0",),
    fault_mode: str = "none",
) -> EvalResult:
    ok, errs = audit_poly_agg_legality(prog)
    if not ok:
        return EvalResult(outcome="CompileReject", return_type="String", trap=";".join(errs))
    src = emit_poly_agg_kova(prog, fault_mode=fault_mode)
    kova_path = Path(kova_binary).resolve()
    st = kova_path.stat()
    digest = hashlib.sha256(f"{kova_path}:{st.st_mtime_ns}:{','.join(backend_flags)}:{src}".encode("utf-8")).hexdigest()[:24]
    cache_dir = Path(tempfile.gettempdir()) / "vld-kovasmith-bin-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    global_cache = Path(tempfile.gettempdir()) / "vld-kova-global-cache"
    global_cache.mkdir(parents=True, exist_ok=True)

    bin_path = cache_dir / f"kspoly_{digest}"
    if not (bin_path.is_file() and os.access(bin_path, os.X_OK)):
        work_dir = Path(tempfile.mkdtemp(prefix="vld-kspoly-"))
        try:
            sf = work_dir / "main.kova"
            sf.write_text(src, encoding="utf-8")
            tb = work_dir / "out"
            bp = subprocess.run(
                [str(kova_path), "build", "--global-cache-dir", str(global_cache), str(sf), "-o", str(tb), *backend_flags],
                capture_output=True,
                text=True,
                timeout=35.0,
            )
            if bp.returncode != 0 or not tb.is_file():
                return EvalResult(outcome="CompileReject", return_type="String", trap=bp.stderr.strip()[:240])
            tb.chmod(0o755)
            shutil.move(str(tb), str(bin_path))
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)

    rp = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=5.0)
    if rp.returncode == 0:
        return EvalResult(outcome="Pass", return_type="String", value_str=rp.stdout.strip())
    return EvalResult(outcome="RuntimeTrap", return_type="String", trap=rp.stderr.strip()[:160])


_LAYOUT_FIELD_TYPES: tuple[str, ...] = ("u8", "i8", "u16", "i16", "u32", "i32", "i64", "bool")


def generate_poly_agg_program(
    seed: int,
    index: int,
    *,
    replay_decisions: list[int] | None = None,
) -> tuple[KSPolyAggProgram, tuple[int, ...]]:
    rng = SplitMix64(seed ^ ((index + 1) * 0x94D049BB133111EB))
    log = DecisionLog.for_replay(replay_decisions) if replay_decisions is not None else DecisionLog()

    # 1. Inner + outer `@repr(.c)` structs exercising alignment & tail padding
    inner_fields = []
    for f_i in range(2 + log.draw(rng, 2)):
        fty = _LAYOUT_FIELD_TYPES[log.draw(rng, len(_LAYOUT_FIELD_TYPES))]
        val: Any = (log.draw(rng, 2) == 1) if fty == "bool" else (1 + log.draw(rng, 25))
        inner_fields.append({"name": f"f{f_i}", "type": fty, "sample_val": val})
    c_inner = {"name": "CInner", "repr_c": True, "fields": inner_fields}

    outer_fields = [
        {"name": "lead", "type": "u8", "sample_val": 1 + log.draw(rng, 15)},
        {"name": "nested", "type": "CInner", "sample_val": 0},
        {"name": "tail", "type": _LAYOUT_FIELD_TYPES[log.draw(rng, 7)], "sample_val": 2 + log.draw(rng, 30)},
    ]
    c_outer = {"name": "COuter", "repr_c": True, "fields": outer_fields}

    # 2. Two concrete `KsScorable` trait implementations
    trait_impls = (
        {
            "struct_name": "LinearMetricA",
            "mul_x": 2 + log.draw(rng, 5),
            "add_y": 1 + log.draw(rng, 4),
            "bias": -5 + log.draw(rng, 11),
        },
        {
            "struct_name": "LinearMetricB",
            "mul_x": -3 + log.draw(rng, 7),
            "add_y": 2 + log.draw(rng, 5),
            "bias": 10 + log.draw(rng, 10),
        },
    )

    # 3. Payload enum with unit, 1-tuple, and 2-tuple variants
    t_u = ("i8", "i16", "i32", "u8", "u16")[log.draw(rng, 5)]
    t_p1 = ("i16", "i32", "i64")[log.draw(rng, 3)]
    t_p2 = ("u8", "i32", "i64")[log.draw(rng, 3)]
    enum_spec = {
        "name": "KsAstNode",
        "variants": [
            {"name": "Empty", "payload_types": [], "arm_op": "const", "bias": 7},
            {"name": "Single", "payload_types": [t_u], "arm_op": "unary_scale", "bias": 3},
            {"name": "Combine", "payload_types": [t_p1, t_p2], "arm_op": "linear_comb", "bias": 4},
        ],
    }

    # 4. Multiple distinct generic monomorphizations
    mono_types = ("i8", "u8", "i16", "u16", "i32", "u32", "i64")
    monomorph_pairs = []
    for _ in range(2 + log.draw(rng, 2)):
        ta = mono_types[log.draw(rng, len(mono_types))]
        tb = mono_types[log.draw(rng, len(mono_types))]
        monomorph_pairs.append({
            "type_a": ta,
            "val_a": 1 + log.draw(rng, 20),
            "type_b": tb,
            "val_b": 2 + log.draw(rng, 20),
            "weight": 2 + log.draw(rng, 4),
        })

    enum_invocations = [
        {"variant": "Empty", "args": []},
        {"variant": "Single", "args": [3 + log.draw(rng, 12)]},
        {"variant": "Combine", "args": [2 + log.draw(rng, 15), 5 + log.draw(rng, 20)]},
    ]

    trait_invocations = [
        {"struct_name": "LinearMetricA", "x": 2 + log.draw(rng, 10), "y": 3 + log.draw(rng, 10), "repeat_scale": 2},
        {"struct_name": "LinearMetricB", "x": 4 + log.draw(rng, 10), "y": 1 + log.draw(rng, 10), "repeat_scale": 3},
    ]

    prog = KSPolyAggProgram(
        program_id=f"ks-poly-s{seed}-i{index}",
        c_structs=(c_inner, c_outer),
        trait_impls=trait_impls,
        enum_spec=enum_spec,
        monomorph_pairs=tuple(monomorph_pairs),
        enum_invocations=tuple(enum_invocations),
        trait_invocations=tuple(trait_invocations),
        layout_checks=("CInner", "COuter"),
        seed=seed,
    )
    ok, errs = audit_poly_agg_legality(prog)
    if not ok:
        raise AssertionError(f"illegal generated KSPolyAggProgram: {errs}")
    return prog, tuple(log.decisions)


def shrink_poly_agg_program(
    prog: KSPolyAggProgram,
    predicate: Callable[[KSPolyAggProgram], bool],
) -> KSPolyAggProgram:
    """Structure-aware shrinker pruning monomorph pairs, enum/trait invocations & layout checks while preserving legality & `predicate`."""
    cur = prog
    changed = True
    while changed:
        changed = False
        d = cur.to_dict()
        for list_key, min_len in (
            ("monomorph_pairs", 0),
            ("enum_invocations", 0),
            ("trait_invocations", 0),
            ("layout_checks", 0),
        ):
            items = d[list_key]
            if len(items) <= min_len:
                continue
            for idx in range(len(items)):
                cand_d = copy.deepcopy(d)
                del cand_d[list_key][idx]
                cand = KSPolyAggProgram.from_dict(cand_d)
                ok, _ = audit_poly_agg_legality(cand)
                if ok and predicate(cand):
                    cur = cand
                    changed = True
                    break
            if changed:
                break
    return cur
