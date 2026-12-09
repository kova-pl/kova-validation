"""VLD-C03 (KOV-1095): Readable Kova Source Emitter & Black-Box Compiler Runner for KovaSmith."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Sequence

from vld.kovasmith.evaluator import EvalResult
from vld.kovasmith.model import (
    INT_TYPES,
    SIGNED_INT_TYPES,
    UNSIGNED_INT_TYPES,
    KSFunction,
    KSProgram,
    KSResourceDecl,
)

TRAP_STDERR_MAP: tuple[tuple[str, str], ...] = (
    ("division by zero", "division_by_zero"),
    ("signed division overflow", "signed_division_overflow"),
    ("arithmetic overflow", "arithmetic_overflow"),
    ("shift count out of bounds", "shift_out_of_bounds"),
    ("numeric narrow out of range", "narrow_out_of_range"),
)


def _emit_const(ty: str, raw_val: Any) -> str:
    if ty == "bool":
        return "true" if bool(raw_val) else "false"
    if ty == "f64":
        f = float(raw_val)
        s = repr(f)
        if "." not in s and "e" not in s and "E" not in s:
            s += ".0"
        return f"({s})" if f < 0 else s
    if ty in INT_TYPES:
        ival = int(raw_val, 10) if isinstance(raw_val, str) else int(raw_val)
        if ty == "i64":
            if ival == -(1 << 63):
                return "(-9223372036854775807 - 1)"
            return f"({ival})" if ival < 0 else str(ival)
        if ty == "u64":
            if ival <= (1 << 63) - 1:
                return f"builtin.lossy_to[u64]({ival})"
            hi = ival >> 32
            lo = ival & 0xFFFFFFFF
            return f"((builtin.lossy_to[u64]({hi}) << builtin.lossy_to[u64](32)) | builtin.lossy_to[u64]({lo}))"
        # Sub-64-bit signed/unsigned constants: explicit lossy_to from exact in-bounds i64 literal
        arg = f"({ival})" if ival < 0 else str(ival)
        return f"builtin.lossy_to[{ty}]({arg})"
    raise ValueError(f"unsupported const type {ty!r}")


def _emit_expr(expr: dict[str, Any]) -> str:
    k = expr["kind"]
    ty = str(expr["type"])
    if k == "const":
        return _emit_const(ty, expr["value"])
    if k == "var":
        return str(expr["name"])
    if k == "move_var":
        return f"move {expr['name']}"
    if k == "acquire_unique":
        rname = str(expr["resource"])
        payload = _emit_expr(expr["payload"])
        return f"{rname} {{ val: {payload} }}"
    if k == "consume_unique":
        target = expr["target"]
        if target["kind"] == "move_var":
            return f"{target['name']}.close()"
        return f"({_emit_expr(target)}).close()"
    if k == "unary":
        op = str(expr["op"])
        inner = _emit_expr(expr["operand"])
        return f"({op}({inner}))"
    if k == "binary":
        op = str(expr["op"])
        lhs = _emit_expr(expr["lhs"])
        rhs = _emit_expr(expr["rhs"])
        return f"({lhs} {op} {rhs})"
    if k == "cast":
        mode = str(expr["mode"])
        inner = _emit_expr(expr["operand"])
        if mode == "widen_lossless":
            return f"builtin.to[{ty}]({inner})"
        if mode == "trunc_lossy":
            return f"builtin.lossy_to[{ty}]({inner})"
        if mode == "checked_narrow":
            return f"builtin.narrow[{ty}]({inner})"
        raise ValueError(f"unknown cast mode {mode!r}")
    if k == "if_expr":
        c = _emit_expr(expr["cond"])
        t = _emit_expr(expr["then_expr"])
        e = _emit_expr(expr["else_expr"])
        return f"(if {c} {{ {t} }} else {{ {e} }})"
    if k == "call":
        args = ", ".join(_emit_expr(a) for a in expr.get("args", []))
        return f"{expr['callee']}({args})"
    raise ValueError(f"unknown expr kind {k!r}")


def _emit_stmts(
    stmts: Sequence[dict[str, Any]],
    indent: int,
    loop_counter: list[int],
    *,
    fault_mode: str = "none",
) -> list[str]:
    pad = "    " * indent
    lines: list[str] = []
    for s in stmts:
        sk = s["stmt"]
        if sk == "let":
            mut_kw = "mut " if s.get("mutable") else ""
            lines.append(f"{pad}let {mut_kw}{s['name']}: {s['type']} = {_emit_expr(s['init'])}")
        elif sk == "assign":
            lines.append(f"{pad}{s['name']} = {_emit_expr(s['value'])}")
        elif sk == "if":
            lines.append(f"{pad}if {_emit_expr(s['cond'])} {{")
            lines.extend(_emit_stmts(s.get("then_body", ()), indent + 1, loop_counter, fault_mode=fault_mode))
            else_body = s.get("else_body", ())
            if else_body:
                lines.append(f"{pad}}} else {{")
                lines.extend(_emit_stmts(else_body, indent + 1, loop_counter, fault_mode=fault_mode))
            lines.append(f"{pad}}}")
        elif sk == "bounded_while":
            loop_counter[0] += 1
            lid = loop_counter[0]
            fuel_var = f"__ks_loop_fuel_{lid}"
            max_iters = int(s["max_iters"])
            if fault_mode == "wrong_code_skip_loop":
                continue
            lines.append(f"{pad}let mut {fuel_var}: i64 = 0")
            lines.append(f"{pad}while ({_emit_expr(s['cond'])}) && ({fuel_var} < {max_iters}) {{")
            lines.append(f"{pad}    {fuel_var} = {fuel_var} + 1")
            lines.extend(_emit_stmts(s.get("body", ()), indent + 1, loop_counter, fault_mode=fault_mode))
            lines.append(f"{pad}}}")
        elif sk == "return":
            lines.append(f"{pad}return {_emit_expr(s['value'])}")
        else:
            raise ValueError(f"unknown stmt {sk!r}")
    return lines


def _emit_resource(res: KSResourceDecl) -> str:
    return (
        f"@unique\n"
        f"struct {res.name} {{\n"
        f"    val: {res.payload_type},\n"
        f"}}\n\n"
        f"impl {res.name} {{\n"
        f"    @pure\n"
        f"    @no_alloc\n"
        f"    @no_suspend\n"
        f"    fn close(move self) -> {res.payload_type} {{\n"
        f"        let out: {res.payload_type} = self.val\n"
        f"        self.destroy()\n"
        f"        return out\n"
        f"    }}\n\n"
        f"    @pure\n"
        f"    @no_alloc\n"
        f"    @no_suspend\n"
        f"    fn destroy(self) -> void {{}}\n"
        f"}}\n"
    )


def _emit_function(fn: KSFunction, loop_counter: list[int], *, fault_mode: str = "none") -> str:
    ann: list[str] = []
    if fn.effects.pure:
        ann.append("@pure")
    if fn.effects.no_alloc:
        ann.append("@no_alloc")
    if fn.effects.no_suspend:
        ann.append("@no_suspend")
    params_str = ", ".join(
        f"{'move ' if p.is_move else ''}{p.name}: {p.type}" for p in fn.params
    )
    header = ("\n".join(ann) + "\n" if ann else "") + f"fn {fn.name}({params_str}) -> {fn.return_type} {{"
    body_lines = _emit_stmts(fn.body, 1, loop_counter, fault_mode=fault_mode)
    return header + "\n" + "\n".join(body_lines) + "\n}\n"


_RUNTIME_FORMAT_HELPERS = """
fn __ks_fmt_u64(v: u64) -> String {
    if v == builtin.lossy_to[u64](0) { return "0" }
    let digits = "0123456789"
    let ten = builtin.lossy_to[u64](10)
    let mut x = v
    let mut out = ""
    while x > builtin.lossy_to[u64](0) {
        let d = builtin.lossy_to[i64](x % ten)
        out = digits[d..d + 1] + out
        x = x / ten
    }
    return out
}

fn __ks_fmt_u64_hex16(v: u64) -> String {
    let hex = "0123456789abcdef"
    let mask = builtin.lossy_to[u64](15)
    let sh = builtin.lossy_to[u64](4)
    let mut x = v
    let mut out = ""
    let mut i: i64 = 0
    while i < 16 {
        let nib = builtin.lossy_to[i64](x & mask)
        out = hex[nib..nib + 1] + out
        x = x >> sh
        i = i + 1
    }
    return out
}

fn __ks_fmt_f64_canon(v: f64) -> String {
    if v == 0.0 {
        return "f64:0x0000000000000000"
    }
    let sign_bit: u64 = if v < 0.0 {
        builtin.lossy_to[u64](1) << builtin.lossy_to[u64](63)
    } else {
        builtin.lossy_to[u64](0)
    }
    let mut mag: f64 = if v < 0.0 { -v } else { v }
    let mut exp: i64 = 1023
    while mag >= 2.0 && exp < 2047 {
        mag = mag * 0.5
        exp = exp + 1
    }
    while mag < 1.0 && exp > 0 {
        mag = mag * 2.0
        exp = exp - 1
    }
    let mant_f: f64 = (mag - 1.0) * 4503599627370496.0
    let mant: u64 = builtin.lossy_to[u64](mant_f + 0.5)
    let exp_u: u64 = builtin.lossy_to[u64](exp) << builtin.lossy_to[u64](52)
    let bits: u64 = sign_bit | exp_u | mant
    return "f64:0x" + __ks_fmt_u64_hex16(bits)
}
""".strip()


def emit_kova_source(program: KSProgram, *, fault_mode: str = "none") -> str:
    """Emit a self-contained, deterministic Kova `package main` source file for `program`."""
    chunks: list[str] = [
        f"//! KovaSmith generated program: {program.program_id}",
        "package main",
        "",
        "import std.fmt.{fmt_i64}",
        "import std.io.{println}",
        "",
        _RUNTIME_FORMAT_HELPERS,
        "",
    ]
    for res in program.resources:
        chunks.append(_emit_resource(res))
    loop_counter = [0]
    for fn in program.functions:
        chunks.append(_emit_function(fn, loop_counter, fault_mode=fault_mode))

    ret_ty = program.expected_contract.return_type
    val_expr = f"{program.entry_fn}()"
    if fault_mode == "wrong_code_flip_sign" and ret_ty in SIGNED_INT_TYPES:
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
    elif ret_ty == "f64":
        fmt_call = "__ks_fmt_f64_canon(__ks_res)"
    else:
        raise ValueError(f"unsupported entry return type {ret_ty!r}")

    chunks.append(
        f"fn main() -> void {{\n"
        f"    let __ks_res: {ret_ty} = {val_expr}\n"
        f"    println({fmt_call})\n"
        f"}}\n"
    )
    return "\n".join(chunks)


def classify_kova_trap_stderr(stderr_text: str) -> str:
    lower = stderr_text.lower()
    for needle, trap_kind in TRAP_STDERR_MAP:
        if needle in lower:
            return trap_kind
    return "unknown_runtime_trap"


def compile_and_run_kova_program(
    kova_binary: Path,
    program: KSProgram,
    *,
    backend_flags: Sequence[str] = ("-O0",),
    fault_mode: str = "none",
    timeout_s: float = 30.0,
) -> EvalResult:
    """Compile emitted Kova source with `kova build` (cached by SHA-256) and observe its outcome."""
    src_text = emit_kova_source(program, fault_mode=fault_mode)
    kova_path = Path(kova_binary).resolve()
    st = kova_path.stat()
    flags_key = ",".join(backend_flags)
    key_bytes = f"{kova_path}:{st.st_size}:{st.st_mtime_ns}:{flags_key}:{src_text}".encode("utf-8")
    digest = hashlib.sha256(key_bytes).hexdigest()[:24]

    cache_dir = Path(tempfile.gettempdir()) / "vld-kovasmith-bin-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    global_cache = Path(tempfile.gettempdir()) / "vld-kova-global-cache"
    global_cache.mkdir(parents=True, exist_ok=True)

    bin_path = cache_dir / f"ks_{digest}"
    if not (bin_path.is_file() and os.access(bin_path, os.X_OK)):
        work_dir = Path(tempfile.mkdtemp(prefix="vld-ks-build-"))
        try:
            src_file = work_dir / "main.kova"
            src_file.write_text(src_text, encoding="utf-8")
            tmp_bin = work_dir / "ks_out"
            build_cmd = [
                str(kova_path),
                "build",
                "--global-cache-dir",
                str(global_cache),
                str(src_file),
                "-o",
                str(tmp_bin),
                *backend_flags,
            ]
            bproc = subprocess.run(
                build_cmd,
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
            if bproc.returncode != 0 or not tmp_bin.is_file():
                return EvalResult(
                    outcome="CompileReject",
                    return_type=program.expected_contract.return_type,
                    trap=bproc.stderr.strip()[:240],
                )
            tmp_bin.chmod(0o755)
            shutil.move(str(tmp_bin), str(bin_path))
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)

    rproc = subprocess.run(
        [str(bin_path)],
        capture_output=True,
        text=True,
        timeout=5.0,
    )
    if rproc.returncode == 0:
        return EvalResult(
            outcome="Pass",
            return_type=program.expected_contract.return_type,
            value_str=rproc.stdout.strip(),
        )
    if rproc.returncode == 101 or "runtime trap:" in rproc.stderr.lower():
        return EvalResult(
            outcome="RuntimeTrap",
            return_type=program.expected_contract.return_type,
            trap=classify_kova_trap_stderr(rproc.stderr),
        )
    return EvalResult(
        outcome="RuntimeTrap",
        return_type=program.expected_contract.return_type,
        trap=f"unexpected_exit_{rproc.returncode}",
    )
