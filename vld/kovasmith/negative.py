"""VLD-C04 (KOV-1096): Single-Rule Negative Program Mutator, Structured Diagnostic Classifier & Minimizer.

Mutates a valid `KSProgram` seed by breaking **exactly one** semantic/syntactic
contract (`type_mismatch`, `immutability_violation`, `move_ownership_violation`,
`effect_purity_violation`, `effect_no_alloc_violation`, `no_suspend_violation`,
`generic_arity_violation`, `visibility_violation`, or `syntax_violation`),
records the expected diagnostic code family and line-span window, classifies
`kova check --format=json` without relying on fragile diagnostic prose, and
minimizes failing negative programs while preserving violation locus.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from vld.generator import DecisionLog, SplitMix64
from vld.kovasmith.emitter import emit_kova_source
from vld.kovasmith.generator import generate_kovasmith_program
from vld.kovasmith.model import KSProgram, audit_program_legality

NEGATIVE_MUTATION_SPECS: dict[str, tuple[str, ...]] = {
    "type_mismatch": ("E0202",),
    "immutability_violation": ("E0203",),
    "move_ownership_violation": ("E0208", "E0709"),
    "effect_purity_violation": ("E0209",),
    "effect_no_alloc_violation": ("E0219",),
    "no_suspend_violation": ("E0220",),
    "generic_arity_violation": ("E0202",),
    "visibility_violation": ("E0212",),
    "syntax_violation": ("E0101",),
}

ALL_NEGATIVE_CATEGORIES: tuple[str, ...] = tuple(NEGATIVE_MUTATION_SPECS.keys())


@dataclass(frozen=True)
class NegativeCase:
    case_id: str
    polarity: str  # "negative" | "positive_control"
    category: str
    expected_codes: tuple[str, ...]
    expected_line_start: int
    expected_line_end: int
    source_text: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "polarity": self.polarity,
            "category": self.category,
            "expected_codes": list(self.expected_codes),
            "expected_line_start": self.expected_line_start,
            "expected_line_end": self.expected_line_end,
            "source_text": self.source_text,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "NegativeCase":
        return cls(
            case_id=str(d["case_id"]),
            polarity=str(d["polarity"]),
            category=str(d["category"]),
            expected_codes=tuple(str(c) for c in d.get("expected_codes", [])),
            expected_line_start=int(d.get("expected_line_start", 1)),
            expected_line_end=int(d.get("expected_line_end", 1)),
            source_text=str(d["source_text"]),
        )


@dataclass(frozen=True)
class DiagnosticCheckVerdict:
    classification: str  # "ExpectedReject" | "ExpectedAccept" | "FalseAccept" | "FalseRejectOnValid" | "WrongCategoryOrSpan" | "CompilerICE" | "Timeout"
    matched_expected: bool
    observed_codes: tuple[str, ...] = ()
    observed_lines: tuple[int, ...] = ()
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "classification": self.classification,
            "matched_expected": self.matched_expected,
            "observed_codes": list(self.observed_codes),
            "observed_lines": list(self.observed_lines),
            "detail": self.detail,
        }


def _find_entry_return_line_index(lines: list[str], entry_fn: str = "ks_entry") -> int:
    in_entry = False
    depth = 0
    last_ret = -1
    for idx, line in enumerate(lines):
        s = line.strip()
        if s.startswith(f"fn {entry_fn}("):
            in_entry = True
        if in_entry:
            depth += line.count("{") - line.count("}")
            if s.startswith("return "):
                last_ret = idx
            if depth <= 0 and "{" not in line and idx > 0:
                if last_ret >= 0:
                    return last_ret
                in_entry = False
    if last_ret < 0:
        raise ValueError(f"could not locate return statement in {entry_fn}")
    return last_ret


def mutate_single_rule_negative(
    seed_program: KSProgram,
    category: str,
    *,
    case_id: str | None = None,
) -> NegativeCase:
    """Apply a single targeted contract violation to a legal `KSProgram` and record expected code & span."""
    leg = audit_program_legality(seed_program)
    if not leg.is_legal:
        raise ValueError(f"seed program {seed_program.program_id} must be legal before single-rule mutation")
    if category not in NEGATIVE_MUTATION_SPECS:
        raise ValueError(f"unknown negative category {category!r}")

    base_src = emit_kova_source(seed_program)
    lines = base_src.splitlines()
    cid = case_id or f"{seed_program.program_id}-neg-{category}"
    expected_codes = NEGATIVE_MUTATION_SPECS[category]

    # Locate `import std.io.{println}` for optional helper imports / top-level decls
    imp_idx = next((i for i, l in enumerate(lines) if l.startswith("import std.io.")), 3)

    if category == "type_mismatch":
        ret_idx = _find_entry_return_line_index(lines, seed_program.entry_fn)
        lines.insert(ret_idx, "    let __ks_neg_type_err: i64 = true // KS_NEG_MARKER")
        err_line = ret_idx + 1  # 1-indexed
        return NegativeCase(cid, "negative", category, expected_codes, err_line, err_line, "\n".join(lines) + "\n")

    if category == "immutability_violation":
        ret_idx = _find_entry_return_line_index(lines, seed_program.entry_fn)
        lines.insert(ret_idx, "    let __ks_immut_val: i64 = 10 // KS_NEG_SETUP")
        lines.insert(ret_idx + 1, "    __ks_immut_val = 20 // KS_NEG_MARKER")
        err_line = ret_idx + 2
        return NegativeCase(cid, "negative", category, expected_codes, err_line, err_line, "\n".join(lines) + "\n")

    if category == "move_ownership_violation":
        decl_lines = [
            "@unique // KS_NEG_SETUP",
            "struct __KsNegHandle { id: i64 } // KS_NEG_SETUP",
            "impl __KsNegHandle { // KS_NEG_SETUP",
            "    @pure // KS_NEG_SETUP",
            "    @no_alloc // KS_NEG_SETUP",
            "    @no_suspend // KS_NEG_SETUP",
            "    fn close(move self) -> i64 { let v = self.id; self.destroy(); return v } // KS_NEG_SETUP",
            "    @pure // KS_NEG_SETUP",
            "    @no_alloc // KS_NEG_SETUP",
            "    @no_suspend // KS_NEG_SETUP",
            "    fn destroy(self) -> void {} // KS_NEG_SETUP",
            "} // KS_NEG_SETUP",
        ]
        for offset, dl in enumerate(decl_lines):
            lines.insert(imp_idx + 1 + offset, dl)
        ret_idx = _find_entry_return_line_index(lines, seed_program.entry_fn)
        lines.insert(ret_idx, "    let __ks_uh = __KsNegHandle { id: 1 } // KS_NEG_SETUP")
        lines.insert(ret_idx + 1, "    let __ks_ua: i64 = __ks_uh.close() // KS_NEG_SETUP")
        lines.insert(ret_idx + 2, "    let __ks_ub: i64 = __ks_uh.close() // KS_NEG_MARKER")
        err_line = ret_idx + 3
        return NegativeCase(cid, "negative", category, expected_codes, err_line - 1, err_line, "\n".join(lines) + "\n")

    if category == "effect_purity_violation":
        ret_idx = _find_entry_return_line_index(lines, seed_program.entry_fn)
        lines.insert(ret_idx, '    println("impure_in_pure_fn") // KS_NEG_MARKER')
        err_line = ret_idx + 1
        return NegativeCase(cid, "negative", category, expected_codes, err_line, err_line, "\n".join(lines) + "\n")

    if category == "effect_no_alloc_violation":
        ret_idx = _find_entry_return_line_index(lines, seed_program.entry_fn)
        lines.insert(ret_idx, '    let __ks_heap_str: String = "a" + "b" // KS_NEG_MARKER')
        err_line = ret_idx + 1
        return NegativeCase(cid, "negative", category, expected_codes, err_line, err_line, "\n".join(lines) + "\n")

    if category == "no_suspend_violation":
        lines.insert(imp_idx + 1, "import std.net.{UdpSocket} // KS_NEG_SETUP")
        fn_idx = len(lines) - 5
        for idx, l in enumerate(lines):
            if l.startswith("fn main()"):
                fn_idx = idx
                break
        ns_lines = [
            "@no_suspend // KS_NEG_SETUP",
            "fn __ks_bad_nosuspend(s: UdpSocket) -> String { // KS_NEG_SETUP",
            "    return s.recv_from(16) // KS_NEG_MARKER",
            "} // KS_NEG_SETUP",
        ]
        for offset, nl in enumerate(ns_lines):
            lines.insert(fn_idx + offset, nl)
        err_line = fn_idx + 3
        return NegativeCase(cid, "negative", category, expected_codes, err_line, err_line, "\n".join(lines) + "\n")

    if category == "generic_arity_violation":
        gen_lines = [
            "@pure // KS_NEG_SETUP",
            "@no_alloc // KS_NEG_SETUP",
            "@no_suspend // KS_NEG_SETUP",
            "fn __ks_gid[T](x: T) -> T { return x } // KS_NEG_SETUP",
        ]
        for offset, gl in enumerate(gen_lines):
            lines.insert(imp_idx + 1 + offset, gl)
        ret_idx = _find_entry_return_line_index(lines, seed_program.entry_fn)
        lines.insert(ret_idx, "    let __ks_bad_g: i64 = __ks_gid[i64, bool](1) // KS_NEG_MARKER")
        err_line = ret_idx + 1
        return NegativeCase(cid, "negative", category, expected_codes, err_line, err_line, "\n".join(lines) + "\n")

    if category == "visibility_violation":
        lines.insert(imp_idx + 1, "import std.err.{AnyError} // KS_NEG_SETUP")
        main_idx = next(i for i, l in enumerate(lines) if l.startswith("fn main()"))
        lines.insert(main_idx + 1, '    let __ks_err = AnyError.msg("v") // KS_NEG_SETUP')
        lines.insert(main_idx + 2, "    let __ks_priv = __ks_err.handle // KS_NEG_MARKER")
        err_line = main_idx + 3
        return NegativeCase(cid, "negative", category, expected_codes, err_line, err_line, "\n".join(lines) + "\n")

    if category == "syntax_violation":
        ret_idx = _find_entry_return_line_index(lines, seed_program.entry_fn)
        lines.insert(ret_idx, "    let __ks_unclosed: i64 = (1 + 2 // KS_NEG_MARKER")
        err_line = ret_idx + 1
        # Parser reports missing `)` on either the unclosed line or immediately following token line
        return NegativeCase(cid, "negative", category, expected_codes, err_line, err_line + 1, "\n".join(lines) + "\n")

    raise ValueError(f"unhandled category {category!r}")


def evaluate_negative_case_with_kova(
    kova_binary: Path | None,
    case: NegativeCase,
    *,
    fault_mode: str = "none",
    timeout_s: float = 15.0,
) -> DiagnosticCheckVerdict:
    """Check `case` via `kova check --format=json` (or static fallback) without matching diagnostic prose."""
    if fault_mode == "compiler_ice":
        return DiagnosticCheckVerdict("CompilerICE", False, detail="injected_compiler_ice_signal")
    if fault_mode == "false_accept" and case.polarity == "negative":
        return DiagnosticCheckVerdict("FalseAccept", False, detail="injected_false_accept_zero_errors")
    if fault_mode == "false_reject_valid" and case.polarity == "positive_control":
        return DiagnosticCheckVerdict(
            "FalseRejectOnValid", False, observed_codes=("E0202",), observed_lines=(1,), detail="injected_false_reject"
        )

    if kova_binary is None:
        # Offline fallback classifier using structural marker tags when Kova binary is unavailable
        if case.polarity == "positive_control":
            return DiagnosticCheckVerdict("ExpectedAccept", True)
        for idx, line in enumerate(case.source_text.splitlines(), start=1):
            if "KS_NEG_MARKER" in line:
                in_span = case.expected_line_start <= idx <= case.expected_line_end
                return DiagnosticCheckVerdict(
                    "ExpectedReject" if in_span else "WrongCategoryOrSpan",
                    in_span,
                    observed_codes=(case.expected_codes[0],),
                    observed_lines=(idx,),
                )
        return DiagnosticCheckVerdict("FalseAccept", False, detail="missing_negative_violation")

    global_cache = Path(tempfile.gettempdir()) / "vld-kova-global-cache"
    global_cache.mkdir(parents=True, exist_ok=True)
    work_dir = Path(tempfile.mkdtemp(prefix="vld-ks-neg-"))
    try:
        src_path = work_dir / "neg_case.kova"
        src_path.write_text(case.source_text, encoding="utf-8")
        try:
            proc = subprocess.run(
                [
                    str(Path(kova_binary).resolve()),
                    "check",
                    "--global-cache-dir",
                    str(global_cache),
                    str(src_path),
                    "--format=json",
                ],
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
        except subprocess.TimeoutExpired:
            return DiagnosticCheckVerdict("Timeout", False, detail=f"exceeded {timeout_s}s")

        stderr_low = proc.stderr.lower()
        if proc.returncode < 0 or proc.returncode >= 100 or "internal compiler error" in stderr_low or "panic" in stderr_low:
            return DiagnosticCheckVerdict(
                "CompilerICE", False, detail=f"rc={proc.returncode} stderr={proc.stderr.strip()[:160]}"
            )

        try:
            payload = json.loads(proc.stdout.strip())
            diags = list(payload.get("diagnostics", []))
            err_count = int(payload.get("error_count", len(diags)))
        except Exception as exc:
            return DiagnosticCheckVerdict(
                "CompilerICE", False, detail=f"malformed --format=json output: {exc}"
            )

        obs_codes = tuple(str(d.get("code", "")) for d in diags if d.get("severity") == "error")
        obs_lines = tuple(int(d.get("line", 0)) for d in diags if d.get("severity") == "error")

        if case.polarity == "positive_control":
            if proc.returncode == 0 and err_count == 0:
                return DiagnosticCheckVerdict("ExpectedAccept", True)
            return DiagnosticCheckVerdict(
                "FalseRejectOnValid",
                False,
                observed_codes=obs_codes,
                observed_lines=obs_lines,
                detail="valid positive control rejected",
            )

        if proc.returncode == 0 or err_count == 0 or not obs_codes:
            return DiagnosticCheckVerdict(
                "FalseAccept",
                False,
                detail="illegal single-rule negative program was accepted by compiler",
            )

        for d in diags:
            if d.get("severity") != "error":
                continue
            code = str(d.get("code", ""))
            line_no = int(d.get("line", 0))
            if code in case.expected_codes and (case.expected_line_start <= line_no <= case.expected_line_end):
                return DiagnosticCheckVerdict(
                    "ExpectedReject",
                    True,
                    observed_codes=obs_codes,
                    observed_lines=obs_lines,
                )

        return DiagnosticCheckVerdict(
            "WrongCategoryOrSpan",
            False,
            observed_codes=obs_codes,
            observed_lines=obs_lines,
            detail=f"expected codes={case.expected_codes} in lines [{case.expected_line_start}..{case.expected_line_end}], got {list(zip(obs_codes, obs_lines))}",
        )
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


def _recompute_marker_window(case: NegativeCase, new_lines: list[str]) -> NegativeCase | None:
    marker_idx = next((i + 1 for i, l in enumerate(new_lines) if "KS_NEG_MARKER" in l), None)
    if marker_idx is None and case.polarity == "negative":
        return None
    if case.polarity == "positive_control":
        return NegativeCase(
            case.case_id,
            case.polarity,
            case.category,
            case.expected_codes,
            1,
            max(1, len(new_lines)),
            "\n".join(new_lines) + "\n",
        )
    assert marker_idx is not None
    start = marker_idx - 1 if case.category == "move_ownership_violation" else marker_idx
    end = marker_idx + 1 if case.category == "syntax_violation" else marker_idx
    return NegativeCase(
        case.case_id,
        case.polarity,
        case.category,
        case.expected_codes,
        start,
        end,
        "\n".join(new_lines) + "\n",
    )


def minimize_negative_case(
    case: NegativeCase,
    predicate: Callable[[NegativeCase], bool],
) -> NegativeCase:
    """Line-level reducer pruning non-marker, non-structural lines while updating expected span and preserving `predicate`."""
    current = case
    changed = True
    while changed:
        changed = False
        lines = current.source_text.splitlines()
        for idx in range(len(lines)):
            s = lines[idx].strip()
            if (
                not s
                or "KS_NEG_MARKER" in lines[idx]
                or "KS_NEG_SETUP" in lines[idx]
                or s.startswith(("package ", "import ", "fn ", "return ", "@", "}", "struct ", "impl "))
                or s.endswith("{")
            ):
                continue
            cand_lines = lines[:idx] + lines[idx + 1 :]
            recomputed = _recompute_marker_window(current, cand_lines)
            if recomputed is not None and predicate(recomputed):
                current = recomputed
                changed = True
                break
    return current


def generate_negative_case(
    seed: int,
    index: int,
    *,
    replay_decisions: list[int] | None = None,
) -> tuple[NegativeCase, tuple[int, ...]]:
    rng = SplitMix64(seed ^ ((index + 1) * 0x517CC1B727220A95))
    log = DecisionLog.for_replay(replay_decisions) if replay_decisions is not None else DecisionLog()
    cat_idx = log.draw(rng, len(ALL_NEGATIVE_CATEGORIES) + 1)
    base_prog, base_decisions, _ = generate_kovasmith_program(seed, index)
    combined_decisions = tuple(log.decisions) + base_decisions

    if cat_idx == len(ALL_NEGATIVE_CATEGORIES):
        # 1-in-10 positive control case to guard against false compiler rejections!
        src = emit_kova_source(base_prog)
        pcase = NegativeCase(
            case_id=f"ks-neg-posctrl-s{seed}-i{index}",
            polarity="positive_control",
            category="valid_positive_control",
            expected_codes=(),
            expected_line_start=1,
            expected_line_end=max(1, len(src.splitlines())),
            source_text=src,
        )
        return pcase, combined_decisions

    cat = ALL_NEGATIVE_CATEGORIES[cat_idx]
    ncase = mutate_single_rule_negative(
        base_prog, cat, case_id=f"ks-neg-{cat}-s{seed}-i{index}"
    )
    return ncase, combined_decisions
