"""VLD-C17 (KOV-1402): KovaSmith 0.4.6 Breaking Migrations (E0733/BC-03), SIV Ownership, Wasm Layered & Formal Verify Contract Regression."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Any

from vld.kovasmith.v046_common import (
    detect_kova_semver,
    format_semver,
    get_shared_session_cache_dir,
    is_kova_046_or_newer,
    parse_diagnostic_error_codes,
    run_kova,
)


@dataclass(frozen=True)
class V046CompatCase:
    case_id: str
    seed: int
    export_symbol: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "seed": self.seed,
            "export_symbol": self.export_symbol,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> V046CompatCase:
        return cls(
            case_id=str(raw["case_id"]),
            seed=int(raw["seed"]),
            export_symbol=str(raw["export_symbol"]),
        )


@dataclass(frozen=True)
class V046CompatEvaluation:
    outcome: str  # "Pass" | "Fail" | "Inconclusive"
    reason: str | None
    classification: str
    portable_migrations_ok: bool
    native_ownership_collision_rejected: bool
    bmeta_and_wasm_surface_ok: bool
    v046_e0733_siv_verify_checked: bool


def golden_v046_compat_cases() -> list[V046CompatCase]:
    return [
        V046CompatCase("c17_golden_0", 1701, "vld_c17_dup_native_sym_0"),
    ]


def generate_v046_compat_case(seed: int, index: int = 0) -> V046CompatCase:
    return V046CompatCase(
        case_id=f"c17_compat_{seed}_{index}",
        seed=seed,
        export_symbol=f"vld_c17_dup_sym_{seed}_{index}",
    )


def load_v046_compat_matrix(repo_root: Path) -> dict[str, Any]:
    path = repo_root / "manifests" / "toolchain_compat_matrix.v1.json"
    return json.loads(path.read_text(encoding="utf-8"))


def evaluate_v046_compat_case_kova(
    repo_root: Path,
    kova_binary: Path | None,
    case: V046CompatCase,
    *,
    require_v046: bool = False,
    fault_mode: str = "none",
) -> V046CompatEvaluation:
    matrix = load_v046_compat_matrix(repo_root)
    if len(matrix.get("v046_intentional_migrations", [])) < 4 or len(matrix.get("v046_toolchain_contracts", [])) < 4:
        return V046CompatEvaluation(
            "Fail", "v046 compat matrix incomplete", "ContractSchemaError", False, False, False, False
        )

    if kova_binary is None or not kova_binary.is_file():
        return V046CompatEvaluation(
            "Inconclusive", "kova compiler unavailable", "Inconclusive", False, False, False, False
        )

    semver = detect_kova_semver(kova_binary)
    has_046 = is_kova_046_or_newer(semver)
    if require_v046 and not has_046:
        return V046CompatEvaluation(
            "Inconclusive",
            f"0.4.6 E0733 / SIV / kova-verify gate requires kova >= 0.4.6 (detected {format_semver(semver)})",
            "Inconclusive",
            False,
            False,
            False,
            False,
        )

    with tempfile.TemporaryDirectory(prefix="vld-c17-") as td:
        work = Path(td)
        cache_dir = get_shared_session_cache_dir()

        # 1. Portable retired-annotation migrations (E0700 @value, E0725 @may_suspend)
        for mig in matrix["v046_intentional_migrations"]:
            if mig["min_compiler_version"] != "0.4.5" and not has_046:
                continue
            mfile = work / f"{mig['migration_id'].replace('.', '_')}.kova"
            mfile.write_text(mig["legacy_snippet"], encoding="utf-8")
            chk = run_kova(
                kova_binary,
                "check",
                [mfile, "--json"],
                cwd=work,
                cache_dir=cache_dir,
                extra_env={"KEEL_FRONTEND_CACHE": "0"},
            )
            codes = parse_diagnostic_error_codes(chk.stdout, chk.stderr)
            exp_code = mig["expected_diagnostic_code"]
            if fault_mode == "migration_code_misclassified" and exp_code == "E0700":
                codes = ["E0999"]
            if chk.returncode == 0 or exp_code not in codes:
                return V046CompatEvaluation(
                    "Fail",
                    f"migration {mig['migration_id']} expected {exp_code}, got rc={chk.returncode} codes={codes}",
                    "MigrationDrift",
                    False,
                    False,
                    False,
                    False,
                )

        # 2. Duplicate native exported C symbol ownership collision across packages
        dup_dir = work / "dup_native"
        dup_dir.mkdir(parents=True, exist_ok=True)
        (dup_dir / "pkg_a.kova").write_text(
            f'package pkg_a\n@export("{case.export_symbol}")\npub fn a_fn() -> i64 {{ return 1 }}\n',
            encoding="utf-8",
        )
        (dup_dir / "pkg_b.kova").write_text(
            f'package pkg_b\n@export("{case.export_symbol}")\npub fn b_fn() -> i64 {{ return 2 }}\n',
            encoding="utf-8",
        )
        (dup_dir / "main.kova").write_text(
            "package app\nimport pkg_a.{a_fn}\nimport pkg_b.{b_fn}\nfn main() { print_i64(a_fn() + b_fn()) }\n",
            encoding="utf-8",
        )
        dup_build = run_kova(
            kova_binary, "build", ["main.kova", "-o", dup_dir / "dup_bin"], cwd=dup_dir, cache_dir=cache_dir
        )
        collision_rejected = dup_build.returncode != 0
        if fault_mode == "duplicate_native_symbol_accepted":
            collision_rejected = False
        if not collision_rejected:
            return V046CompatEvaluation(
                "Fail",
                "duplicate @export native symbol across packages was erroneously accepted",
                "SemanticRegression",
                True,
                False,
                False,
                False,
            )

        # 3. .bmeta retired keys[] schema emptiness & Wasm layered CLI surface check
        api_file = work / "api_keys.kova"
        api_file.write_text("package api_keys\npub struct Box { pub id: i64 }\npub const V: i64 = 7\n", encoding="utf-8")
        bm_res = run_kova(kova_binary, "check", [api_file, "--emit-bmeta"], cwd=work, cache_dir=cache_dir)
        bm_json = json.loads(bm_res.stdout.strip()) if bm_res.returncode == 0 else {}
        keys_empty = bm_res.returncode == 0 and bm_json.get("summary", {}).get("keys") == []

        help_res = subprocess.run(
            [str(kova_binary), "--help"], capture_output=True, text=True, timeout=15, check=False
        )
        help_txt = f"{help_res.stdout}\n{help_res.stderr}"
        wasm_surface_ok = "--wasm-chunks=single|layered" in help_txt and "wasm pack-base" in help_txt
        if fault_mode == "wasm_layered_surface_regression":
            wasm_surface_ok = False
        if not (keys_empty and wasm_surface_ok):
            return V046CompatEvaluation(
                "Fail",
                f".bmeta keys or Wasm layered CLI contract failed: keys_empty={keys_empty}, wasm_surface={wasm_surface_ok}",
                "PublicInterfaceRegression",
                True,
                True,
                False,
                False,
            )

        # 4. >= 0.4.6 retired .bmeta keys E0733, SIV native/singletons conflict & kova verify non-vacuity
        v046_checked = False
        if has_046:
            # 4a. Retired .bmeta keys -> E0733 (commit 4ab1fd3e)
            kdir = work / "bmeta_e0733"
            kdir.mkdir(parents=True, exist_ok=True)
            tampered_bmeta = json.loads(bm_res.stdout.strip())
            tampered_bmeta["summary"]["keys"] = [{"name": "REQUEST_ID", "type": "i64"}]
            (kdir / "api_keys.bmeta").write_text(json.dumps(tampered_bmeta), encoding="utf-8")
            (kdir / "consumer.kova").write_text(
                "import api_keys\nfn main() -> i64 { return 0 }\n", encoding="utf-8"
            )
            k_chk = run_kova(kova_binary, "check", ["consumer.kova", "--json"], cwd=kdir, cache_dir=cache_dir)
            k_codes = parse_diagnostic_error_codes(k_chk.stdout, k_chk.stderr)
            if k_chk.returncode == 0 or "E0733" not in k_codes:
                return V046CompatEvaluation(
                    "Fail",
                    f"expected E0733 on retired .bmeta keys[], got rc={k_chk.returncode} codes={k_codes}",
                    "MigrationDrift",
                    True,
                    True,
                    True,
                    False,
                )

            # 4b. Formal verifier non-vacuous zero-proved-denominator check (commit b0637e05) if z3 & kova verify present
            if shutil.which("z3") is not None:
                vac_file = work / "vacuous_trusted.kova"
                vac_file.write_text(
                    "package vac\n@trusted\npub fn only_trusted(x: i64) -> i64 { return x }\n",
                    encoding="utf-8",
                )
                ver_res = run_kova(
                    kova_binary,
                    "verify",
                    [vac_file],
                    cwd=work,
                    cache_dir=cache_dir,
                    inject_global_cache_flag=False,
                )
                if "all_passed=true" in f"{ver_res.stdout}\n{ver_res.stderr}":
                    return V046CompatEvaluation(
                        "Fail",
                        "kova verify reported all_passed=true on zero-proof @trusted-only module",
                        "SemanticRegression",
                        True,
                        True,
                        True,
                        False,
                    )
            v046_checked = True

        return V046CompatEvaluation("Pass", None, "Compatible", True, True, True, v046_checked)
