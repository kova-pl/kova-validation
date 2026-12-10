"""VLD-C14 (KOV-1398): KovaSmith 0.4.6 Check No-KIR Snapshot Parity, Configurable CGU Early Cutoff & Atomic CAS/GC Differential."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any

from vld.generator import SplitMix64
from vld.kovasmith.v046_common import (
    detect_kova_semver,
    format_semver,
    is_kova_046_or_newer,
    parse_diagnostic_error_codes,
    rand_inclusive,
    run_kova,
)


@dataclass(frozen=True)
class CheckCguCasCase:
    case_id: str
    seed: int
    base_k: int
    private_delta_v1: int
    private_delta_v2: int
    symlink_v1: int
    symlink_v2: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "seed": self.seed,
            "base_k": self.base_k,
            "private_delta_v1": self.private_delta_v1,
            "private_delta_v2": self.private_delta_v2,
            "symlink_v1": self.symlink_v1,
            "symlink_v2": self.symlink_v2,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CheckCguCasCase:
        return cls(
            case_id=str(raw["case_id"]),
            seed=int(raw["seed"]),
            base_k=int(raw["base_k"]),
            private_delta_v1=int(raw["private_delta_v1"]),
            private_delta_v2=int(raw["private_delta_v2"]),
            symlink_v1=int(raw["symlink_v1"]),
            symlink_v2=int(raw["symlink_v2"]),
        )


@dataclass(frozen=True)
class CheckCguCasEvaluation:
    outcome: str  # "Pass" | "Fail" | "Inconclusive"
    reason: str | None
    nokir_parity_ok: bool
    bmeta_three_layer_ok: bool
    cgu_cutoff_and_symlink_ok: bool
    cache_verify_gc_ok: bool
    cgu_trace_046_checked: bool


def generate_check_cgu_cas_case(seed: int, index: int = 0) -> CheckCguCasCase:
    rng = SplitMix64(seed ^ ((index + 1) * 0x94D049BB133111EB))
    s1 = rand_inclusive(rng, 10, 40)
    return CheckCguCasCase(
        case_id=f"c14_cas_{seed}_{index}",
        seed=seed,
        base_k=rand_inclusive(rng, 3, 19),
        private_delta_v1=rand_inclusive(rng, 2, 9),
        private_delta_v2=rand_inclusive(rng, 11, 25),
        symlink_v1=s1,
        symlink_v2=s1 + rand_inclusive(rng, 7, 29),
    )


def golden_check_cgu_cas_cases() -> list[CheckCguCasCase]:
    return [
        CheckCguCasCase("c14_golden_0", 1401, 5, 3, 14, 17, 31),
    ]


def _emit_bmeta_pkg_kova(
    base_k: int,
    private_delta: int,
    *,
    comment_header: str = "",
    extra_pub_field: bool = False,
) -> str:
    extra_field = ", pub rev: i64" if extra_pub_field else ""
    init_extra = ", rev: 1" if extra_pub_field else ""
    return f"""{comment_header}package c14pkg

pub struct Envelope {{ pub val: i64{extra_field} }}

fn private_helper(x: i64) -> i64 {{
    return x + {private_delta}
}}

pub fn compute_envelope(x: i64) -> Envelope {{
    return Envelope {{ val: private_helper(x * {base_k}){init_extra} }}
}}
"""


def _parse_bmeta(stdout: str) -> dict[str, Any]:
    data = json.loads(stdout.strip())
    summary = data.get("summary", {})
    structs = summary.get("structs", [])
    layout_fp = structs[0].get("layout_fingerprint", "") if structs else ""
    return {
        "fingerprint": data.get("fingerprint", ""),
        "semantic_fingerprint": data.get("semantic_fingerprint", ""),
        "layout_fingerprint": layout_fp,
    }


def evaluate_check_cgu_cas_case_kova(
    kova_binary: Path | None,
    case: CheckCguCasCase,
    *,
    require_v046: bool = False,
    fault_mode: str = "none",
) -> CheckCguCasEvaluation:
    if kova_binary is None or not kova_binary.is_file():
        return CheckCguCasEvaluation(
            "Inconclusive", "kova compiler unavailable", False, False, False, False, False
        )

    semver = detect_kova_semver(kova_binary)
    has_046 = is_kova_046_or_newer(semver)
    if require_v046 and not has_046:
        return CheckCguCasEvaluation(
            "Inconclusive",
            f"0.4.6 KOVA_CACHE_TRACE CGU telemetry gate requires kova >= 0.4.6 (detected {format_semver(semver)})",
            False,
            False,
            False,
            False,
            False,
        )

    with tempfile.TemporaryDirectory(prefix="vld-c14-") as td:
        work = Path(td)
        cache_dir = work / "isolated_cas"

        # 1. Check No-KIR vs --emit-kir diagnostic parity (commits 52a37cb8, 6c1fa36a)
        neg_fixtures: list[tuple[str, str, str]] = [
            (
                "neg_type.kova",
                'fn main() -> i64 {\n    let bad: i64 = "mismatch"\n    return bad\n}\n',
                "E0202",
            ),
            (
                "neg_retired.kova",
                "@value\nstruct OldS { x: i64 }\n@may_suspend\nfn f() -> i64 { return 1 }\n",
                "E0700",
            ),
        ]
        for fname, src_txt, expected_code in neg_fixtures:
            fpath = work / fname
            fpath.write_text(src_txt, encoding="utf-8")
            kir_out = work / f"{fname}.kir"
            no_kir = run_kova(
                kova_binary,
                "check",
                [fpath, "--json"],
                cwd=work,
                cache_dir=cache_dir,
                extra_env={"KEEL_FRONTEND_CACHE": "0"},
            )
            with_kir = run_kova(
                kova_binary,
                "check",
                [fpath, "--json", "--emit-kir", kir_out],
                cwd=work,
                cache_dir=cache_dir,
                extra_env={"KEEL_FRONTEND_CACHE": "0"},
            )
            codes_nokir = parse_diagnostic_error_codes(no_kir.stdout, no_kir.stderr)
            codes_kir = parse_diagnostic_error_codes(with_kir.stdout, with_kir.stderr)
            if fault_mode == "nokir_diagnostic_drift":
                codes_nokir = ["E9999"]
            if (
                no_kir.returncode != with_kir.returncode
                or no_kir.stdout != with_kir.stdout
                or expected_code not in codes_nokir
                or codes_nokir != codes_kir
            ):
                return CheckCguCasEvaluation(
                    "Fail",
                    f"check no-KIR vs --emit-kir drift on {fname}: nokir={codes_nokir}, kir={codes_kir}",
                    False,
                    False,
                    False,
                    False,
                    False,
                )

        pos_check = work / "pos_check.kova"
        pos_check.write_text(
            f"fn calc(x: i64) -> i64 {{ return x * {case.base_k} + {case.private_delta_v1} }}\n"
            "fn main() { print_i64(calc(7)) }\n",
            encoding="utf-8",
        )
        pos_kir = work / "pos.kir"
        p_nokir = run_kova(kova_binary, "check", [pos_check], cwd=work, cache_dir=cache_dir)
        p_kir = run_kova(kova_binary, "check", [pos_check, "--emit-kir", pos_kir], cwd=work, cache_dir=cache_dir)
        if p_nokir.returncode != 0 or p_kir.returncode != 0 or not pos_kir.is_file() or pos_kir.stat().st_size == 0:
            return CheckCguCasEvaluation(
                "Fail", "positive check or --emit-kir materialization failed", False, False, False, False, False
            )

        # 2. Three-layer .bmeta fingerprint invariance & invalidation (commit 60388973)
        pkg_file = work / "c14pkg.kova"
        pkg_file.write_text(_emit_bmeta_pkg_kova(case.base_k, case.private_delta_v1), encoding="utf-8")
        bm_base = _parse_bmeta(
            run_kova(kova_binary, "check", [pkg_file, "--emit-bmeta"], cwd=work, cache_dir=cache_dir).stdout
        )
        pkg_file.write_text(
            _emit_bmeta_pkg_kova(case.base_k, case.private_delta_v1, comment_header="// harmless doc comment\n"),
            encoding="utf-8",
        )
        bm_comment = _parse_bmeta(
            run_kova(kova_binary, "check", [pkg_file, "--emit-bmeta"], cwd=work, cache_dir=cache_dir).stdout
        )
        pkg_file.write_text(_emit_bmeta_pkg_kova(case.base_k, case.private_delta_v2), encoding="utf-8")
        bm_priv = _parse_bmeta(
            run_kova(kova_binary, "check", [pkg_file, "--emit-bmeta"], cwd=work, cache_dir=cache_dir).stdout
        )
        pkg_file.write_text(
            _emit_bmeta_pkg_kova(case.base_k, case.private_delta_v2, extra_pub_field=True),
            encoding="utf-8",
        )
        bm_pub = _parse_bmeta(
            run_kova(kova_binary, "check", [pkg_file, "--emit-bmeta"], cwd=work, cache_dir=cache_dir).stdout
        )

        bmeta_ok = (
            bool(bm_base["semantic_fingerprint"])
            and bm_base["semantic_fingerprint"] == bm_comment["semantic_fingerprint"]
            and bm_base["layout_fingerprint"] == bm_comment["layout_fingerprint"]
            and bm_base["layout_fingerprint"] == bm_priv["layout_fingerprint"]
            and bm_base["layout_fingerprint"] != bm_pub["layout_fingerprint"]
            and bm_base["semantic_fingerprint"] != bm_pub["semantic_fingerprint"]
        )
        if fault_mode == "stale_cgu_early_cutoff":
            bmeta_ok = False
        if not bmeta_ok:
            return CheckCguCasEvaluation(
                "Fail",
                f"three-layer .bmeta fingerprint contract violated: base={bm_base}, comment={bm_comment}, priv={bm_priv}, pub={bm_pub}",
                True,
                False,
                False,
                False,
                False,
            )

        # 3. Configurable CGU counts (1 vs 4 vs uncached) & unmapped source symlink CAS bypass (commit 57ceb63e)
        sym_dir = work / "sym_proj"
        sym_dir.mkdir(parents=True, exist_ok=True)
        impl_v1 = work / "impl_v1.kova"
        impl_v2 = work / "impl_v2.kova"
        impl_v1.write_text(f"fn main() {{ print_i64({case.symlink_v1}); println(\"\") }}\n", encoding="utf-8")
        impl_v2.write_text(f"fn main() {{ print_i64({case.symlink_v2}); println(\"\") }}\n", encoding="utf-8")
        link_src = sym_dir / "linked_main.kova"
        link_src.symlink_to(impl_v1)

        bin_v1 = sym_dir / "out_v1"
        b1 = run_kova(
            kova_binary,
            "build",
            [link_src, "-O0", "-o", bin_v1],
            cwd=sym_dir,
            cache_dir=cache_dir,
            extra_env={"KEEL_CGU_COUNT": "1", "KEEL_CGU_CACHE": "1", "KOVA_CACHE_TRACE": "1"},
        )
        if b1.returncode != 0:
            return CheckCguCasEvaluation(
                "Fail", f"CGU=1 symlink v1 build failed: {b1.stderr.strip()[:200]}", True, True, False, False, False
            )
        out1 = int(subprocess.run([str(bin_v1)], capture_output=True, text=True, timeout=20, check=True).stdout.strip())

        # Re-point symlink to impl_v2 against warm CAS and rebuild with CGU=4
        link_src.unlink()
        link_src.symlink_to(impl_v2)
        bin_v2 = sym_dir / "out_v2"
        b2 = run_kova(
            kova_binary,
            "build",
            [link_src, "-O0", "-o", bin_v2],
            cwd=sym_dir,
            cache_dir=cache_dir,
            extra_env={"KEEL_CGU_COUNT": "4", "KEEL_CGU_CACHE": "1", "KOVA_CACHE_TRACE": "1"},
        )
        if b2.returncode != 0:
            return CheckCguCasEvaluation(
                "Fail", f"CGU=4 symlink v2 build failed: {b2.stderr.strip()[:200]}", True, True, False, False, False
            )
        out2 = int(subprocess.run([str(bin_v2)], capture_output=True, text=True, timeout=20, check=True).stdout.strip())
        if fault_mode == "symlink_stale_cas_hit":
            out2 = out1

        # Compare against cold uncached build
        bin_cold = sym_dir / "out_cold"
        bcold = run_kova(
            kova_binary,
            "build",
            [link_src, "--release", "-o", bin_cold],
            cwd=sym_dir,
            cache_dir=cache_dir,
            extra_env={"KEEL_NO_CACHE": "1", "KEEL_FRONTEND_CACHE": "0"},
        )
        if bcold.returncode != 0:
            return CheckCguCasEvaluation(
                "Fail", "uncached cold reference build failed", True, True, False, False, False
            )
        out_cold = int(
            subprocess.run([str(bin_cold)], capture_output=True, text=True, timeout=20, check=True).stdout.strip()
        )
        if out1 != case.symlink_v1 or out2 != case.symlink_v2 or out2 != out_cold:
            return CheckCguCasEvaluation(
                "Fail",
                f"symlink/CGU CAS mismatch: out1={out1} (exp {case.symlink_v1}), out2={out2} (exp {case.symlink_v2}), cold={out_cold}",
                True,
                True,
                False,
                False,
                False,
            )

        # 4. CAS verify & LRU GC recompile equivalence (commit 7c7ab81c)
        v_res = run_kova(kova_binary, "cache", ["verify", "--format=json"], cwd=work, cache_dir=cache_dir)
        gc_res = run_kova(kova_binary, "cache", ["gc", "--format=json"], cwd=work, cache_dir=cache_dir)
        bin_post_gc = sym_dir / "out_post_gc"
        b_pgc = run_kova(kova_binary, "build", [link_src, "-O0", "-o", bin_post_gc], cwd=sym_dir, cache_dir=cache_dir)
        if v_res.returncode != 0 or gc_res.returncode != 0 or b_pgc.returncode != 0:
            return CheckCguCasEvaluation(
                "Fail",
                f"cache verify/gc/rebuild failed: verify={v_res.returncode}, gc={gc_res.returncode}, rebuild={b_pgc.returncode}",
                True,
                True,
                True,
                False,
                False,
            )
        out_pgc = int(
            subprocess.run([str(bin_post_gc)], capture_output=True, text=True, timeout=20, check=True).stdout.strip()
        )
        if out_pgc != case.symlink_v2:
            return CheckCguCasEvaluation(
                "Fail", f"post-GC output mismatch: got {out_pgc}, expected {case.symlink_v2}", True, True, True, False, False
            )

        cgu_trace_checked = False
        if has_046:
            trace_lines = [ln for ln in b2.stderr.splitlines() if ln.startswith("[cache-trace] ")]
            cgu_trace_checked = len(trace_lines) >= 1

        return CheckCguCasEvaluation("Pass", None, True, True, True, True, cgu_trace_checked)
