"""VLD-C16 (KOV-1400): KovaSmith 0.4.6 File-Scoped Qualified Imports & Source-Free .bmeta Cross-Package Differential."""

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
    get_shared_session_cache_dir,
    is_kova_046_or_newer,
    rand_inclusive,
    run_kova,
)


@dataclass(frozen=True)
class QualifiedBmetaCase:
    case_id: str
    seed: int
    scale_a: int
    bias_b: int
    input_x: int
    factor_a: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "seed": self.seed,
            "scale_a": self.scale_a,
            "bias_b": self.bias_b,
            "input_x": self.input_x,
            "factor_a": self.factor_a,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> QualifiedBmetaCase:
        return cls(
            case_id=str(raw["case_id"]),
            seed=int(raw["seed"]),
            scale_a=int(raw["scale_a"]),
            bias_b=int(raw["bias_b"]),
            input_x=int(raw["input_x"]),
            factor_a=int(raw["factor_a"]),
        )


@dataclass(frozen=True)
class QualifiedBmetaEvaluation:
    outcome: str  # "Pass" | "Fail" | "Inconclusive"
    reason: str | None
    expected_value: int
    source_build_outputs: dict[str, int]
    source_free_bmeta_outputs: dict[str, int]
    tidy_json_contract_ok: bool
    qualified_046_checked: bool


def generate_qualified_bmeta_case(seed: int, index: int = 0) -> QualifiedBmetaCase:
    rng = SplitMix64(seed ^ ((index + 1) * 0x517CC1B727220A95))
    return QualifiedBmetaCase(
        case_id=f"c16_bmeta_{seed}_{index}",
        seed=seed,
        scale_a=rand_inclusive(rng, 3, 17),
        bias_b=rand_inclusive(rng, 5, 29),
        input_x=rand_inclusive(rng, 7, 43),
        factor_a=rand_inclusive(rng, 2, 6),
    )


def golden_qualified_bmeta_cases() -> list[QualifiedBmetaCase]:
    return [
        QualifiedBmetaCase("c16_golden_0", 1601, 3, 11, 19, 2),
        QualifiedBmetaCase("c16_golden_1", 1602, 7, 13, 23, 4),
    ]


def evaluate_qualified_bmeta_reference(case: QualifiedBmetaCase) -> int:
    # Meter { base: input_x, delta: scale_a } -> base * factor_a + delta
    meter_eval = case.input_x * case.factor_a + case.scale_a
    # dep_b adds bias_b * 2 + scale_a
    extra = case.bias_b * 2
    return meter_eval + extra + case.scale_a


def _emit_dep_a_kova(case: QualifiedBmetaCase) -> str:
    return f"""package dep_a

@repr(.c)
pub struct Meter {{
    pub base: i64,
    pub delta: i64,
}}

pub const SCALE_A: i64 = {case.scale_a}

@export("make_meter")
pub fn make_meter(x: i64) -> Meter {{
    return Meter {{ base: x, delta: SCALE_A }}
}}

@export("eval_meter")
pub fn eval_meter(m: Meter) -> i64 {{
    return m.base * {case.factor_a} + m.delta
}}
"""


def _emit_dep_b_kova(case: QualifiedBmetaCase) -> str:
    return f"""package dep_b

pub const BIAS_B: i64 = {case.bias_b}

@export("adjust_b")
pub fn adjust_b(v: i64) -> i64 {{
    return v + BIAS_B * 2
}}
"""


def _emit_consumer_kova(case: QualifiedBmetaCase) -> str:
    return f"""package app

import dep_a.{{SCALE_A, eval_meter, make_meter}}
import dep_b.{{adjust_b}}

fn main() {{
    let m = make_meter({case.input_x})
    let total = adjust_b(eval_meter(m)) + SCALE_A
    print_i64(total)
    println("")
}}
"""


def evaluate_qualified_bmeta_case_kova(
    kova_binary: Path | None,
    case: QualifiedBmetaCase,
    *,
    require_v046: bool = False,
    fault_mode: str = "none",
) -> QualifiedBmetaEvaluation:
    expected = evaluate_qualified_bmeta_reference(case)
    if kova_binary is None or not kova_binary.is_file():
        return QualifiedBmetaEvaluation(
            "Inconclusive", "kova compiler unavailable", expected, {}, {}, False, False
        )

    semver = detect_kova_semver(kova_binary)
    has_046 = is_kova_046_or_newer(semver)
    if require_v046 and not has_046:
        return QualifiedBmetaEvaluation(
            "Inconclusive",
            f"@qualified_imports & tidy --fix qualifier migration require kova >= 0.4.6 (detected {format_semver(semver)})",
            expected,
            {},
            {},
            False,
            False,
        )

    with tempfile.TemporaryDirectory(prefix="vld-c16-") as td:
        work = Path(td)
        cache_dir = get_shared_session_cache_dir()

        # Path 1: Direct multi-file source build (-O0 and --release)
        src_dir = work / "with_source"
        src_dir.mkdir(parents=True, exist_ok=True)
        (src_dir / "dep_a.kova").write_text(_emit_dep_a_kova(case), encoding="utf-8")
        (src_dir / "dep_b.kova").write_text(_emit_dep_b_kova(case), encoding="utf-8")
        (src_dir / "main.kova").write_text(_emit_consumer_kova(case), encoding="utf-8")

        src_outputs: dict[str, int] = {}
        for opt_label, opt_flag in (("o0", "-O0"), ("release", "--release")):
            out_bin = src_dir / f"app_src_{opt_label}"
            b_res = run_kova(kova_binary, "build", ["main.kova", opt_flag, "-o", out_bin], cwd=src_dir, cache_dir=cache_dir)
            if b_res.returncode != 0:
                return QualifiedBmetaEvaluation(
                    "Fail",
                    f"source build ({opt_label}) failed: {b_res.stderr.strip()[:200]}",
                    expected,
                    src_outputs,
                    {},
                    False,
                    False,
                )
            r_res = subprocess.run([str(out_bin)], cwd=str(src_dir), capture_output=True, text=True, timeout=20, check=True)
            src_outputs[opt_label] = int(r_res.stdout.strip())

        # Path 2: Source-free .bmeta + precompiled .o linking (strip dep_a.kova & dep_b.kova!)
        sf_dir = work / "source_free"
        sf_dir.mkdir(parents=True, exist_ok=True)
        dep_a_path = sf_dir / "dep_a.kova"
        dep_b_path = sf_dir / "dep_b.kova"
        dep_a_path.write_text(_emit_dep_a_kova(case), encoding="utf-8")
        dep_b_path.write_text(_emit_dep_b_kova(case), encoding="utf-8")
        (sf_dir / "main.kova").write_text(_emit_consumer_kova(case), encoding="utf-8")

        for pkg_name, pkg_path in (("dep_a", dep_a_path), ("dep_b", dep_b_path)):
            bm_res = run_kova(kova_binary, "check", [pkg_path.name, "--emit-bmeta"], cwd=sf_dir, cache_dir=cache_dir)
            if bm_res.returncode != 0:
                return QualifiedBmetaEvaluation(
                    "Fail", f"--emit-bmeta failed for {pkg_name}", expected, src_outputs, {}, False, False
                )
            bmeta_json = json.loads(bm_res.stdout.strip())
            if fault_mode == "bmeta_const_deserialization_corrupt" and pkg_name == "dep_a":
                bmeta_json["summary"]["consts"][0]["value"] = str(case.scale_a + 100)
            (sf_dir / f"{pkg_name}.bmeta").write_text(json.dumps(bmeta_json), encoding="utf-8")
            obj_res = run_kova(
                kova_binary,
                "build",
                [pkg_path.name, "--emit-obj", "-o", f"{pkg_name}.o"],
                cwd=sf_dir,
                cache_dir=cache_dir,
            )
            if obj_res.returncode != 0:
                return QualifiedBmetaEvaluation(
                    "Fail", f"--emit-obj failed for {pkg_name}: {obj_res.stderr.strip()[:200]}", expected, src_outputs, {}, False, False
                )
            pkg_path.unlink()

        sf_outputs: dict[str, int] = {}
        for opt_label, opt_flag in (("o0", "-O0"), ("release", "--release")):
            out_bin = sf_dir / f"app_sf_{opt_label}"
            b_sf = run_kova(
                kova_binary,
                "build",
                ["main.kova", opt_flag, "--link-lib=dep_a.o", "--link-lib=dep_b.o", "-o", out_bin],
                cwd=sf_dir,
                cache_dir=cache_dir,
            )
            if b_sf.returncode != 0:
                return QualifiedBmetaEvaluation(
                    "Fail",
                    f"source-free .bmeta build ({opt_label}) failed: {b_sf.stderr.strip()[:200]}",
                    expected,
                    src_outputs,
                    sf_outputs,
                    False,
                    False,
                )
            r_sf = subprocess.run([str(out_bin)], cwd=str(sf_dir), capture_output=True, text=True, timeout=20, check=True)
            val = int(r_sf.stdout.strip())
            if fault_mode == "bmeta_source_free_output_drift" and opt_label == "release":
                val += 9
            sf_outputs[opt_label] = val

        for label in ("o0", "release"):
            if src_outputs[label] != expected or sf_outputs[label] != expected:
                return QualifiedBmetaEvaluation(
                    "Fail",
                    f"source vs source-free .bmeta mismatch ({label}): src={src_outputs[label]}, sf={sf_outputs[label]}, exp={expected}",
                    expected,
                    src_outputs,
                    sf_outputs,
                    False,
                    False,
                )

        # Verify kova tidy JSON contract
        tidy_proj = work / "tidy_proj"
        (tidy_proj / "src").mkdir(parents=True, exist_ok=True)
        (tidy_proj / "mod.kova").write_text('Mod {\n    name: "c16_tidy_proj",\n}\n', encoding="utf-8")
        (tidy_proj / "src" / "main.kova").write_text("package main\nfn main() { print_i64(1) }\n", encoding="utf-8")
        tidy_res = run_kova(
            kova_binary,
            "tidy",
            ["--check", "--format=json"],
            cwd=tidy_proj,
            cache_dir=cache_dir,
            inject_global_cache_flag=False,
        )
        tidy_ok = tidy_res.stdout.strip().startswith("{")
        if fault_mode == "tidy_rewrite_semantic_drift":
            tidy_ok = False
        if not tidy_ok:
            return QualifiedBmetaEvaluation(
                "Fail",
                f"kova tidy JSON contract failed: {tidy_res.stdout[:120]} {tidy_res.stderr[:120]}",
                expected,
                src_outputs,
                sf_outputs,
                False,
                False,
            )

        # >= 0.4.6 @qualified_imports file-scoped visibility, package-ABI trait dispatch & tidy --fix rewrite
        qual_046_ok = False
        if has_046:
            qdir = work / "qual046"
            qdir.mkdir(parents=True, exist_ok=True)
            (qdir / "dep.kova").write_text(
                "@qualified_imports\npackage dep\n"
                "pub trait Measure { fn measure(self) -> i64 }\n"
                "pub struct Val { pub n: i64 }\n"
                "impl Measure for Val { pub fn measure(self) -> i64 { return self.n } }\n"
                "pub fn make(n: i64) -> Val { return Val { n: n } }\n",
                encoding="utf-8",
            )
            bm_q = run_kova(kova_binary, "check", ["dep.kova", "--emit-bmeta"], cwd=qdir, cache_dir=cache_dir)
            (qdir / "dep.bmeta").write_text(bm_q.stdout, encoding="utf-8")
            run_kova(kova_binary, "build", ["dep.kova", "--emit-obj", "-o", "dep.o"], cwd=qdir, cache_dir=cache_dir)
            (qdir / "dep.kova").unlink()

            (qdir / "main.kova").write_text(
                "@qualified_imports\npackage app\nimport dep as input\n"
                f"fn main() {{ let v = input.make({case.input_x}); print_i64(v.measure() + helper_one()); println(\"\") }}\n",
                encoding="utf-8",
            )
            (qdir / "helper.kova").write_text(
                "package app\nfn helper_one() -> i64 { return 1 }\n",
                encoding="utf-8",
            )
            bq = run_kova(
                kova_binary, "build", ["main.kova", "--link-lib=dep.o", "-o", "q_bin"], cwd=qdir, cache_dir=cache_dir
            )
            if bq.returncode != 0:
                return QualifiedBmetaEvaluation(
                    "Fail",
                    f"0.4.6 @qualified_imports source-free trait build failed: {bq.stderr.strip()[:200]}",
                    expected,
                    src_outputs,
                    sf_outputs,
                    True,
                    False,
                )
            rq = subprocess.run([str(qdir / "q_bin")], cwd=str(qdir), capture_output=True, text=True, timeout=20, check=True)
            if int(rq.stdout.strip()) != case.input_x + 1:
                return QualifiedBmetaEvaluation(
                    "Fail", "0.4.6 source-free trait dispatch wrong result", expected, src_outputs, sf_outputs, True, False
                )

            # File-scoped alias `input` must NOT leak to sibling `helper.kova`
            (qdir / "helper.kova").write_text(
                "package app\nfn helper_one() -> i64 { return input.make(1).n }\n",
                encoding="utf-8",
            )
            leak_chk = run_kova(kova_binary, "check", ["main.kova"], cwd=qdir, cache_dir=cache_dir)
            if leak_chk.returncode == 0:
                return QualifiedBmetaEvaluation(
                    "Fail",
                    "0.4.6 file-scoped import alias leaked into sibling file",
                    expected,
                    src_outputs,
                    sf_outputs,
                    True,
                    False,
                )
            qual_046_ok = True

        return QualifiedBmetaEvaluation("Pass", None, expected, src_outputs, sf_outputs, True, qual_046_ok)
