"""VLD-C09 (KOV-1114): Build Graph, Incremental Compilation, CAS Integrity & Bootstrap Differential.

Exercises Kova's multi-file `Mod {}` dependency DAG, `--emit-depfile` dependency tracking,
edit sequences (no-op, comment, semantic body mutation, file add/rename/delete, signature break/recovery,
environment/cache toggle `KOVA_DISABLE_SHARED_GLOBAL_CACHE=1`), cross-worktree normalized artifact
comparison (separating allowed path/timestamp metadata from semantic outputs), CAS corruption detection
(`kova cache info|verify|clean`), and self-hosted Stage-1 bootstrap pipeline determinism.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Any

from vld.generator import SplitMix64
from vld.toolchain_probe import load_toolchain_lock


_I64_FMT_KOVA_HELPER = """
fn ks_fmt_u64(v: u64) -> String {
    if v == builtin.lossy_to[u64](0) {
        return "0"
    }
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

pub fn ks_fmt_i64(v: i64) -> String {
    if v >= 0 {
        return ks_fmt_u64(builtin.lossy_to[u64](v))
    }
    let pos: u64 = builtin.lossy_to[u64](-(v + 1)) + builtin.lossy_to[u64](1)
    return "-" + ks_fmt_u64(pos)
}
"""


def _rand_inclusive(rng: SplitMix64, lo: int, hi: int) -> int:
    span = hi - lo + 1
    return lo + int(rng.next_u64() % span)


@dataclass(frozen=True)
class BuildGraphSpec:
    """Diamond multi-module `Mod {}` package graph specification."""

    case_id: str
    leaf_a_initial: int
    leaf_a_mutated: int
    leaf_b_const: int
    mid_scale_a: int
    mid_bias: int
    main_addend: int
    extra_module_delta: int = 13

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "leaf_a_initial": self.leaf_a_initial,
            "leaf_a_mutated": self.leaf_a_mutated,
            "leaf_b_const": self.leaf_b_const,
            "mid_scale_a": self.mid_scale_a,
            "mid_bias": self.mid_bias,
            "main_addend": self.main_addend,
            "extra_module_delta": self.extra_module_delta,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> BuildGraphSpec:
        return cls(
            case_id=str(raw["case_id"]),
            leaf_a_initial=int(raw["leaf_a_initial"]),
            leaf_a_mutated=int(raw["leaf_a_mutated"]),
            leaf_b_const=int(raw["leaf_b_const"]),
            mid_scale_a=int(raw["mid_scale_a"]),
            mid_bias=int(raw["mid_bias"]),
            main_addend=int(raw["main_addend"]),
            extra_module_delta=int(raw.get("extra_module_delta", 13)),
        )


def eval_build_graph_reference(
    spec: BuildGraphSpec,
    *,
    use_mutated_leaf_a: bool,
    include_extra_module: bool = False,
) -> int:
    """Independent clean-room arithmetic reference evaluator for the diamond DAG."""
    a_val = spec.leaf_a_mutated if use_mutated_leaf_a else spec.leaf_a_initial
    b_val = spec.leaf_b_const
    mid_left = a_val * spec.mid_scale_a + b_val
    mid_right = (b_val * 3) - a_val + spec.mid_bias
    if include_extra_module:
        mid_right += spec.extra_module_delta
    return mid_left + mid_right + spec.main_addend


def expected_transitive_sources(extra_module_name: str | None = None) -> tuple[str, ...]:
    base = [
        "src/leaf_a.kova",
        "src/leaf_b.kova",
        "src/mid_left.kova",
        "src/mid_right.kova",
        "src/main.kova",
    ]
    if extra_module_name:
        base.append(f"src/{extra_module_name}.kova")
    return tuple(sorted(base))


def generate_build_graph_spec(seed: int, index: int = 0) -> BuildGraphSpec:
    rng = SplitMix64((seed ^ (index * 0x9E3779B97F4A7C15)) & 0xFFFFFFFFFFFFFFFF)
    init_a = _rand_inclusive(rng, -400, 400)
    mut_a = _rand_inclusive(rng, -400, 400)
    if mut_a == init_a:
        mut_a = init_a + 37
    return BuildGraphSpec(
        case_id=f"c09_dag_s{seed}_{index}",
        leaf_a_initial=init_a,
        leaf_a_mutated=mut_a,
        leaf_b_const=_rand_inclusive(rng, -250, 250),
        mid_scale_a=_rand_inclusive(rng, 2, 9),
        mid_bias=_rand_inclusive(rng, -120, 120),
        main_addend=_rand_inclusive(rng, -300, 300),
        extra_module_delta=_rand_inclusive(rng, 7, 59),
    )


def golden_build_graph_specs() -> list[BuildGraphSpec]:
    return [
        BuildGraphSpec(
            case_id="c09_diamond_golden_01",
            leaf_a_initial=17,
            leaf_a_mutated=93,
            leaf_b_const=29,
            mid_scale_a=4,
            mid_bias=11,
            main_addend=-5,
            extra_module_delta=19,
        ),
        BuildGraphSpec(
            case_id="c09_diamond_negative_signed_02",
            leaf_a_initial=-64,
            leaf_a_mutated=128,
            leaf_b_const=-19,
            mid_scale_a=5,
            mid_bias=42,
            main_addend=101,
            extra_module_delta=23,
        ),
        BuildGraphSpec(
            case_id="c09_diamond_zero_crossing_03",
            leaf_a_initial=0,
            leaf_a_mutated=-111,
            leaf_b_const=55,
            mid_scale_a=3,
            mid_bias=-27,
            main_addend=14,
            extra_module_delta=31,
        ),
    ]


def _kova_i64_lit(v: int) -> str:
    return f"({v})" if v < 0 else str(v)


def render_diamond_project_sources(
    spec: BuildGraphSpec,
    *,
    use_mutated_leaf_a: bool = False,
    append_comment: str | None = None,
    break_mid_signature: bool = False,
    extra_module_name: str | None = None,
) -> dict[str, str]:
    a_val = spec.leaf_a_mutated if use_mutated_leaf_a else spec.leaf_a_initial
    expected_val = eval_build_graph_reference(
        spec,
        use_mutated_leaf_a=use_mutated_leaf_a,
        include_extra_module=(extra_module_name is not None),
    )
    comment_tail = f"\n// {append_comment}\n" if append_comment else "\n"

    mod_kova = (
        'pub const mod_info = Mod {\n'
        '    name: "kovasmith_c09_dag",\n'
        '    version: "0.1.0",\n'
        '    kova: "0.4.5",\n'
        '}\n'
    )
    leaf_a = (
        "package main\n\n"
        "pub fn leaf_a_value() -> i64 {\n"
        f"    return {_kova_i64_lit(a_val)}\n"
        "}" + comment_tail
    )
    leaf_b = (
        "package main\n"
        + _I64_FMT_KOVA_HELPER
        + "\npub fn leaf_b_value() -> i64 {\n"
        f"    return {_kova_i64_lit(spec.leaf_b_const)}\n"
        "}\n"
    )
    if break_mid_signature:
        mid_left = (
            "package main\n\n"
            "import leaf_a\n"
            "import leaf_b\n\n"
            "pub fn mid_left_compute(extra_required_arg: i64, second_arg: bool) -> i64 {\n"
            "    if second_arg {\n"
            "        return leaf_a_value() + extra_required_arg\n"
            "    }\n"
            "    return leaf_b_value()\n"
            "}\n"
        )
    else:
        mid_left = (
            "package main\n\n"
            "import leaf_a\n"
            "import leaf_b\n\n"
            "pub fn mid_left_compute() -> i64 {\n"
            f"    return (leaf_a_value() * {_kova_i64_lit(spec.mid_scale_a)}) + leaf_b_value()\n"
            "}\n"
        )

    extra_imp = f"import {extra_module_name}\n" if extra_module_name else ""
    extra_expr = " + extra_bonus_value()" if extra_module_name else ""
    mid_right = (
        "package main\n\n"
        "import leaf_a\n"
        "import leaf_b\n"
        f"{extra_imp}\n"
        "pub fn mid_right_compute() -> i64 {\n"
        f"    return (leaf_b_value() * 3) - leaf_a_value() + {_kova_i64_lit(spec.mid_bias)}{extra_expr}\n"
        "}\n"
    )
    main_kova = (
        "package main\n\n"
        "import leaf_b\n"
        "import mid_left\n"
        "import mid_right\n\n"
        "pub fn dag_entry() -> i64 {\n"
        f"    return mid_left_compute() + mid_right_compute() + {_kova_i64_lit(spec.main_addend)}\n"
        "}\n\n"
        '@test("dag_entry_matches_reference")\n'
        "fn test_dag_entry_matches_reference() {\n"
        f"    assert(dag_entry() == {_kova_i64_lit(expected_val)})\n"
        "}\n\n"
        "fn main() -> void {\n"
        "    println(ks_fmt_i64(dag_entry()))\n"
        "}\n"
    )
    out = {
        "mod.kova": mod_kova,
        "src/leaf_a.kova": leaf_a,
        "src/leaf_b.kova": leaf_b,
        "src/mid_left.kova": mid_left,
        "src/mid_right.kova": mid_right,
        "src/main.kova": main_kova,
    }
    if extra_module_name:
        out[f"src/{extra_module_name}.kova"] = (
            "package main\n\n"
            "pub fn extra_bonus_value() -> i64 {\n"
            f"    return {_kova_i64_lit(spec.extra_module_delta)}\n"
            "}\n"
        )
    return out


def _sync_project_files(proj_dir: Path, files: dict[str, str]) -> None:
    """Apply exact source snapshot (supporting file additions, renames, and deletions)."""
    (proj_dir / "src").mkdir(parents=True, exist_ok=True)
    desired_rels = set(files.keys())
    for existing in list((proj_dir / "src").glob("*.kova")):
        rel = f"src/{existing.name}"
        if rel not in desired_rels:
            existing.unlink()
    for rel, content in files.items():
        target = proj_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def parse_make_depfile(depfile_text: str) -> tuple[str, list[str]]:
    normalized = depfile_text.replace("\\\n", " ").strip()
    if ":" not in normalized:
        return "", []
    lhs, rhs = normalized.split(":", 1)
    deps = [tok for tok in rhs.split() if tok]
    return lhs.strip(), deps


def normalize_build_metadata(
    *,
    depfile_text: str,
    worktree_root: Path,
    test_json: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Strip allowed non-deterministic worktree path prefixes and monotonic clock windows."""
    _, raw_deps = parse_make_depfile(depfile_text)
    wt_prefix = str(worktree_root.resolve()).replace("\\", "/").rstrip("/") + "/"
    wt_raw_prefix = str(worktree_root).replace("\\", "/").rstrip("/") + "/"
    rel_deps: list[str] = []
    for dep in raw_deps:
        norm = dep.replace("\\", "/")
        if norm.startswith(wt_prefix):
            norm = norm[len(wt_prefix) :]
        elif norm.startswith(wt_raw_prefix):
            norm = norm[len(wt_raw_prefix) :]
        rel_deps.append(norm)

    normalized_test: dict[str, Any] | None = None
    if test_json:
        normalized_test = {
            "schema_version": test_json.get("schema_version"),
            "status": test_json.get("status"),
            "exit_code": test_json.get("data", {}).get("exit_code"),
            "output": test_json.get("data", {}).get("output"),
        }
    return {
        "relative_dependencies": sorted(set(rel_deps)),
        "normalized_test_summary": normalized_test,
    }


def _extract_diag_codes(text: str) -> list[str]:
    return sorted(set(re.findall(r"\bE\d{4}\b", text)))


@dataclass(frozen=True)
class BuildCasEvaluation:
    case_id: str
    passed: bool
    reason: str
    initial_expected: str
    mutated_expected: str
    step_outcomes: dict[str, Any] = field(default_factory=dict)
    edit_history: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "passed": self.passed,
            "reason": self.reason,
            "initial_expected": self.initial_expected,
            "mutated_expected": self.mutated_expected,
            "edit_history": list(self.edit_history),
            "step_outcomes": dict(self.step_outcomes),
        }


def _build_and_execute(
    kova_binary: Path,
    proj_dir: Path,
    global_cache_dir: Path,
    *,
    extra_flags: tuple[str, ...] = (),
    depfile_path: Path | None = None,
    disable_shared_cache: bool = False,
    timeout_s: float = 45.0,
) -> tuple[int, str, str]:
    out_bin = proj_dir / f"app_out_{abs(hash((extra_flags, disable_shared_cache))) % 100000}"
    if out_bin.exists():
        out_bin.unlink()
    cmd = [
        str(kova_binary),
        "build",
        "--global-cache-dir",
        str(global_cache_dir),
        "-o",
        str(out_bin),
        *extra_flags,
    ]
    if depfile_path is not None:
        cmd.extend(["--emit-depfile", str(depfile_path)])
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["TZ"] = "UTC"
    if disable_shared_cache:
        env["KOVA_DISABLE_SHARED_GLOBAL_CACHE"] = "1"
    else:
        env.pop("KOVA_DISABLE_SHARED_GLOBAL_CACHE", None)
    bproc = subprocess.run(
        cmd,
        cwd=str(proj_dir),
        capture_output=True,
        text=True,
        timeout=timeout_s,
        env=env,
    )
    if bproc.returncode != 0 or not out_bin.is_file():
        return bproc.returncode or 1, "", (bproc.stdout + "\n" + bproc.stderr).strip()
    out_bin.chmod(0o755)
    rproc = subprocess.run(
        [str(out_bin)],
        cwd=str(proj_dir),
        capture_output=True,
        text=True,
        timeout=5.0,
        env=env,
    )
    return rproc.returncode, rproc.stdout.strip(), rproc.stderr.strip()


def probe_stage0_bootstrap_status(repo_root: Path) -> dict[str, Any]:
    """Inspect pinned Stage-0 metadata in `locks/toolchain-baseline.v1.json` without mutating repository state."""
    lock_path = repo_root / "locks" / "toolchain-baseline.v1.json"
    lock_data, lock_sha = load_toolchain_lock(lock_path)
    return {
        "toolchain_lock_sha256": lock_sha,
        "stage0_release_tag": lock_data.get("stage0_release_tag"),
        "fixed_main_baseline_sha": lock_data.get("fixed_main_baseline_sha"),
        "platforms_locked": sorted(lock_data.get("stage0_artifacts", {}).keys()),
    }


def evaluate_build_graph_cas_case(
    kova_binary: Path,
    spec: BuildGraphSpec,
    *,
    repo_root: Path | None = None,
    fault_mode: str = "none",
    verify_module_add_rename_delete: bool = True,
    verify_cas_corruption: bool = True,
    verify_bootstrap_matrix: bool = True,
) -> BuildCasEvaluation:
    """Execute cold vs warm incremental edit history, worktree normalization, CAS corruption, and Stage-1 differential."""
    init_expected = str(eval_build_graph_reference(spec, use_mutated_leaf_a=False))
    mut_expected = str(eval_build_graph_reference(spec, use_mutated_leaf_a=True))
    extra_expected = str(
        eval_build_graph_reference(spec, use_mutated_leaf_a=True, include_extra_module=True)
    )
    steps: dict[str, Any] = {}
    edit_log: list[str] = []

    tmp_root = Path(tempfile.mkdtemp(prefix=f"vld-c09-{spec.case_id}-"))
    try:
        warm_proj = tmp_root / "worktree_alpha"
        warm_cas = tmp_root / "warm_cas"
        warm_cas.mkdir(parents=True, exist_ok=True)

        # Step 1: Cold initial build + `--emit-depfile` + `kova cache info/verify`
        edit_log.append("step1:init_5file_diamond_dag")
        init_files = render_diamond_project_sources(spec, use_mutated_leaf_a=False)
        _sync_project_files(warm_proj, init_files)
        depfile = warm_proj / "build.d"
        rc1, out1, err1 = _build_and_execute(
            kova_binary, warm_proj, warm_cas, depfile_path=depfile
        )
        if rc1 != 0 or out1 != init_expected:
            return BuildCasEvaluation(
                case_id=spec.case_id,
                passed=False,
                reason=f"step1_cold_initial_mismatch: rc={rc1}, got={out1!r}, expected={init_expected!r}, err={err1[:180]}",
                initial_expected=init_expected,
                mutated_expected=mut_expected,
                step_outcomes=steps,
                edit_history=tuple(edit_log),
            )

        dep_text = depfile.read_text(encoding="utf-8") if depfile.is_file() else ""
        _, dep_entries = parse_make_depfile(dep_text)
        if fault_mode == "depfile_missing_edge":
            dep_entries = [d for d in dep_entries if not d.endswith("leaf_a.kova")]
        missing_deps = [
            rel for rel in expected_transitive_sources()
            if not any(d.replace("\\", "/").endswith(rel) for d in dep_entries)
        ]
        if missing_deps:
            return BuildCasEvaluation(
                case_id=spec.case_id,
                passed=False,
                reason=f"depfile_missing_transitive_sources:{','.join(missing_deps)}",
                initial_expected=init_expected,
                mutated_expected=mut_expected,
                step_outcomes=steps,
                edit_history=tuple(edit_log),
            )

        info_proc = subprocess.run(
            [str(kova_binary), "cache", "info", "--global-cache-dir", str(warm_cas), "--format=json"],
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        cache_info = json.loads(info_proc.stdout) if info_proc.returncode == 0 else {}
        ver_proc = subprocess.run(
            [str(kova_binary), "cache", "verify", "--global-cache-dir", str(warm_cas), "--format=json"],
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        if int(cache_info.get("cas_count", 0)) < 1 or ver_proc.returncode != 0 or "corrupted 0" not in ver_proc.stdout:
            return BuildCasEvaluation(
                case_id=spec.case_id,
                passed=False,
                reason=f"cas_initial_populate_or_verify_failed: info={cache_info}, verify={ver_proc.stdout.strip()!r}",
                initial_expected=init_expected,
                mutated_expected=mut_expected,
                step_outcomes=steps,
                edit_history=tuple(edit_log),
            )
        steps["step1_cold_initial"] = {
            "output": out1,
            "dep_count": len(dep_entries),
            "cas_count": cache_info.get("cas_count"),
        }

        # Step 2: Warm no-op rebuild (`noop-builds-v1` / `link-actions-v2` hit)
        edit_log.append("step2:warm_noop_rebuild")
        rc2, out2, err2 = _build_and_execute(kova_binary, warm_proj, warm_cas)
        if rc2 != 0 or out2 != init_expected:
            return BuildCasEvaluation(
                case_id=spec.case_id,
                passed=False,
                reason=f"step2_warm_noop_mismatch: rc={rc2}, got={out2!r}, expected={init_expected!r}, err={err2[:160]}",
                initial_expected=init_expected,
                mutated_expected=mut_expected,
                step_outcomes=steps,
                edit_history=tuple(edit_log),
            )
        steps["step2_warm_noop"] = {"output": out2}

        # Step 3: Comment/whitespace-only leaf edit -> invariant observable semantics
        edit_log.append("step3:comment_whitespace_edit:src/leaf_a.kova")
        comment_files = render_diamond_project_sources(
            spec, use_mutated_leaf_a=False, append_comment="non-semantic incremental comment probe"
        )
        _sync_project_files(warm_proj, comment_files)
        rc3, out3, err3 = _build_and_execute(kova_binary, warm_proj, warm_cas)
        if rc3 != 0 or out3 != init_expected:
            return BuildCasEvaluation(
                case_id=spec.case_id,
                passed=False,
                reason=f"step3_comment_edit_mismatch: rc={rc3}, got={out3!r}, expected={init_expected!r}, err={err3[:160]}",
                initial_expected=init_expected,
                mutated_expected=mut_expected,
                step_outcomes=steps,
                edit_history=tuple(edit_log),
            )
        steps["step3_comment_edit"] = {"output": out3}

        # Step 4: Semantic leaf mutation -> warm incremental build vs isolated worktree_beta with cache-off env
        edit_log.append("step4:semantic_leaf_mutation_and_cross_worktree_cache_off_compare")
        mut_files = render_diamond_project_sources(spec, use_mutated_leaf_a=True)
        _sync_project_files(warm_proj, mut_files)
        dep_alpha = warm_proj / "alpha_step4.d"
        rc4_warm, out4_warm, err4_warm = _build_and_execute(
            kova_binary, warm_proj, warm_cas, depfile_path=dep_alpha
        )
        if fault_mode == "stale_cas_false_hit":
            out4_warm = init_expected

        wt_beta = tmp_root / "worktree_beta_isolated"
        cas_beta = tmp_root / "clean_cas_beta"
        cas_beta.mkdir(parents=True, exist_ok=True)
        _sync_project_files(wt_beta, mut_files)
        dep_beta = wt_beta / "beta_step4.d"
        rc4_clean, out4_clean, err4_clean = _build_and_execute(
            kova_binary,
            wt_beta,
            cas_beta,
            depfile_path=dep_beta,
            disable_shared_cache=True,
        )
        norm_alpha = normalize_build_metadata(
            depfile_text=dep_alpha.read_text(encoding="utf-8") if dep_alpha.is_file() else "",
            worktree_root=warm_proj,
        )
        norm_beta = normalize_build_metadata(
            depfile_text=dep_beta.read_text(encoding="utf-8") if dep_beta.is_file() else "",
            worktree_root=wt_beta,
        )

        if (
            rc4_warm != 0
            or rc4_clean != 0
            or out4_warm != mut_expected
            or out4_clean != mut_expected
            or norm_alpha["relative_dependencies"] != norm_beta["relative_dependencies"]
        ):
            return BuildCasEvaluation(
                case_id=spec.case_id,
                passed=False,
                reason=(
                    f"step4_semantic_or_worktree_mismatch: warm=({rc4_warm},{out4_warm!r}), "
                    f"beta_nocache=({rc4_clean},{out4_clean!r}), expected={mut_expected!r}, "
                    f"err={err4_warm[:120] or err4_clean[:120]}"
                ),
                initial_expected=init_expected,
                mutated_expected=mut_expected,
                step_outcomes=steps,
                edit_history=tuple(edit_log),
            )
        steps["step4_semantic_and_cross_worktree"] = {
            "warm_output": out4_warm,
            "isolated_worktree_cache_off_output": out4_clean,
            "normalized_relative_deps": norm_alpha["relative_dependencies"],
        }

        # Step 4b: Module add -> rename -> delete edit sequence on warm workspace
        if verify_module_add_rename_delete:
            edit_log.append("step4b:add_module:src/extra_bonus.kova")
            added_files = render_diamond_project_sources(
                spec, use_mutated_leaf_a=True, extra_module_name="extra_bonus"
            )
            _sync_project_files(warm_proj, added_files)
            rc_add, out_add, err_add = _build_and_execute(kova_binary, warm_proj, warm_cas)

            edit_log.append("step4b:rename_module:src/extra_bonus.kova->src/extra_renamed.kova")
            renamed_files = render_diamond_project_sources(
                spec, use_mutated_leaf_a=True, extra_module_name="extra_renamed"
            )
            _sync_project_files(warm_proj, renamed_files)
            dep_ren = warm_proj / "renamed.d"
            rc_ren, out_ren, err_ren = _build_and_execute(
                kova_binary, warm_proj, warm_cas, depfile_path=dep_ren
            )
            ren_norm = normalize_build_metadata(
                depfile_text=dep_ren.read_text(encoding="utf-8") if dep_ren.is_file() else "",
                worktree_root=warm_proj,
            )

            edit_log.append("step4b:delete_module:src/extra_renamed.kova")
            _sync_project_files(warm_proj, mut_files)
            rc_del, out_del, err_del = _build_and_execute(kova_binary, warm_proj, warm_cas)

            if (
                rc_add != 0
                or out_add != extra_expected
                or rc_ren != 0
                or out_ren != extra_expected
                or "src/extra_renamed.kova" not in ren_norm["relative_dependencies"]
                or "src/extra_bonus.kova" in ren_norm["relative_dependencies"]
                or rc_del != 0
                or out_del != mut_expected
            ):
                return BuildCasEvaluation(
                    case_id=spec.case_id,
                    passed=False,
                    reason=(
                        f"step4b_add_rename_delete_mismatch: add=({rc_add},{out_add!r},{err_add[:60]}), "
                        f"ren=({rc_ren},{out_ren!r},{ren_norm['relative_dependencies']},{err_ren[:60]}), "
                        f"del=({rc_del},{out_del!r},{err_del[:60]})"
                    ),
                    initial_expected=init_expected,
                    mutated_expected=mut_expected,
                    step_outcomes=steps,
                    edit_history=tuple(edit_log),
                )
            steps["step4b_add_rename_delete_sequence"] = {
                "added_output": out_add,
                "renamed_output": out_ren,
                "post_delete_output": out_del,
            }

        # Step 5: Signature-breaking dependency edit -> warm vs cold diagnostic parity, then clean recovery
        edit_log.append("step5:break_dependency_signature_and_recover")
        broken_files = render_diamond_project_sources(
            spec, use_mutated_leaf_a=True, break_mid_signature=True
        )
        _sync_project_files(warm_proj, broken_files)
        warm_chk = subprocess.run(
            [str(kova_binary), "check", "--global-cache-dir", str(warm_cas), "--format=json"],
            cwd=str(warm_proj),
            capture_output=True,
            text=True,
            timeout=30.0,
        )
        clean_proj5 = tmp_root / "clean_proj_step5"
        clean_cas5 = tmp_root / "clean_cas_step5"
        clean_cas5.mkdir(parents=True, exist_ok=True)
        _sync_project_files(clean_proj5, broken_files)
        cold_chk = subprocess.run(
            [str(kova_binary), "check", "--global-cache-dir", str(clean_cas5), "--format=json"],
            cwd=str(clean_proj5),
            capture_output=True,
            text=True,
            timeout=30.0,
        )
        warm_codes = _extract_diag_codes(warm_chk.stdout + "\n" + warm_chk.stderr)
        cold_codes = _extract_diag_codes(cold_chk.stdout + "\n" + cold_chk.stderr)
        warm_rc = 0 if fault_mode == "stale_cache_masked_diagnostic" else warm_chk.returncode
        if warm_rc == 0 or cold_chk.returncode == 0 or not warm_codes or warm_codes != cold_codes:
            return BuildCasEvaluation(
                case_id=spec.case_id,
                passed=False,
                reason=(
                    f"step5_broken_signature_diag_mismatch: warm=({warm_rc},{warm_codes}), "
                    f"cold=({cold_chk.returncode},{cold_codes})"
                ),
                initial_expected=init_expected,
                mutated_expected=mut_expected,
                step_outcomes=steps,
                edit_history=tuple(edit_log),
            )

        _sync_project_files(warm_proj, mut_files)
        rc5_rec, out5_rec, _ = _build_and_execute(kova_binary, warm_proj, warm_cas)
        if rc5_rec != 0 or out5_rec != mut_expected:
            return BuildCasEvaluation(
                case_id=spec.case_id,
                passed=False,
                reason=f"step5_recovery_after_diag_failed: rc={rc5_rec}, got={out5_rec!r}, expected={mut_expected!r}",
                initial_expected=init_expected,
                mutated_expected=mut_expected,
                step_outcomes=steps,
                edit_history=tuple(edit_log),
            )
        steps["step5_signature_break_and_recover"] = {
            "diagnostic_codes": warm_codes,
            "recovered_output": out5_rec,
        }

        # Step 6: CAS corruption detection & `kova cache clean` recovery
        if verify_cas_corruption:
            edit_log.append("step6:corrupt_cas_blob_verify_and_clean")
            corrupt_cas = tmp_root / "corrupt_cas"
            shutil.copytree(warm_cas, corrupt_cas)
            cas_blobs = sorted(
                p for p in (corrupt_cas / "cas").rglob("*") if p.is_file()
            ) if (corrupt_cas / "cas").is_dir() else []
            if not cas_blobs:
                return BuildCasEvaluation(
                    case_id=spec.case_id,
                    passed=False,
                    reason="cas_corruption_probe_found_zero_cas_blobs",
                    initial_expected=init_expected,
                    mutated_expected=mut_expected,
                    step_outcomes=steps,
                    edit_history=tuple(edit_log),
                )
            target_blob = cas_blobs[0]
            raw_bytes = bytearray(target_blob.read_bytes())
            raw_bytes[len(raw_bytes) // 2] ^= 0xFF
            target_blob.write_bytes(bytes(raw_bytes))

            cver = subprocess.run(
                [str(kova_binary), "cache", "verify", "--global-cache-dir", str(corrupt_cas), "--format=json"],
                capture_output=True,
                text=True,
                timeout=15.0,
            )
            detected = cver.returncode != 0 and "corrupted 0" not in cver.stdout
            if fault_mode == "cas_corruption_undetected":
                detected = False
            if not detected:
                return BuildCasEvaluation(
                    case_id=spec.case_id,
                    passed=False,
                    reason=f"cas_corruption_not_detected: rc={cver.returncode}, stdout={cver.stdout.strip()!r}",
                    initial_expected=init_expected,
                    mutated_expected=mut_expected,
                    step_outcomes=steps,
                    edit_history=tuple(edit_log),
                )

            cclean = subprocess.run(
                [str(kova_binary), "cache", "clean", "--global-cache-dir", str(corrupt_cas), "--format=json"],
                capture_output=True,
                text=True,
                timeout=15.0,
            )
            cinfo = subprocess.run(
                [str(kova_binary), "cache", "info", "--global-cache-dir", str(corrupt_cas), "--format=json"],
                capture_output=True,
                text=True,
                timeout=15.0,
            )
            cleaned_info = json.loads(cinfo.stdout) if cinfo.returncode == 0 else {"cas_count": -1}
            if cclean.returncode != 0 or int(cleaned_info.get("cas_count", -1)) != 0:
                return BuildCasEvaluation(
                    case_id=spec.case_id,
                    passed=False,
                    reason=f"cas_clean_failed: rc={cclean.returncode}, info={cleaned_info}",
                    initial_expected=init_expected,
                    mutated_expected=mut_expected,
                    step_outcomes=steps,
                    edit_history=tuple(edit_log),
                )
            steps["step6_cas_corruption_and_clean"] = {
                "corrupted_blob_detected": True,
                "post_clean_cas_count": 0,
            }

        # Step 7: Self-hosted Stage-1 pipeline differential (`-O0` vs `--release` vs `--backend=direct -O0` + `kova test --json`)
        if verify_bootstrap_matrix:
            edit_log.append("step7:stage1_pipeline_and_test_metadata_normalization")
            rc_rel, out_rel, err_rel = _build_and_execute(
                kova_binary, warm_proj, warm_cas, extra_flags=("--release",)
            )
            rc_dir, out_dir, err_dir = _build_and_execute(
                kova_binary, warm_proj, warm_cas, extra_flags=("--backend=direct", "-O0")
            )
            tproc_a = subprocess.run(
                [str(kova_binary), "test", "--global-cache-dir", str(warm_cas), "--json"],
                cwd=str(warm_proj),
                capture_output=True,
                text=True,
                timeout=45.0,
            )
            tproc_b = subprocess.run(
                [str(kova_binary), "test", "--global-cache-dir", str(cas_beta), "--json"],
                cwd=str(wt_beta),
                capture_output=True,
                text=True,
                timeout=45.0,
            )
            test_json_a = json.loads(tproc_a.stdout) if tproc_a.returncode == 0 and tproc_a.stdout.strip().startswith("{") else {}
            test_json_b = json.loads(tproc_b.stdout) if tproc_b.returncode == 0 and tproc_b.stdout.strip().startswith("{") else {}
            norm_test_a = normalize_build_metadata(
                depfile_text="", worktree_root=warm_proj, test_json=test_json_a
            )["normalized_test_summary"]
            norm_test_b = normalize_build_metadata(
                depfile_text="", worktree_root=wt_beta, test_json=test_json_b
            )["normalized_test_summary"]

            if (
                rc_rel != 0
                or out_rel != mut_expected
                or rc_dir != 0
                or out_dir != mut_expected
                or tproc_a.returncode != 0
                or test_json_a.get("status") != "ok"
                or norm_test_a != norm_test_b
            ):
                return BuildCasEvaluation(
                    case_id=spec.case_id,
                    passed=False,
                    reason=(
                        f"step7_bootstrap_pipeline_divergence: release=({rc_rel},{out_rel!r},{err_rel[:80]}), "
                        f"direct=({rc_dir},{out_dir!r},{err_dir[:80]}), test_norm_eq={norm_test_a == norm_test_b}"
                    ),
                    initial_expected=init_expected,
                    mutated_expected=mut_expected,
                    step_outcomes=steps,
                    edit_history=tuple(edit_log),
                )
            ver_out = subprocess.run(
                [str(kova_binary), "--version"],
                capture_output=True,
                text=True,
                timeout=10.0,
            ).stdout.strip()
            steps["step7_stage1_pipeline_differential"] = {
                "compiler_version": ver_out,
                "llvm_o0": out5_rec,
                "llvm_release_o3": out_rel,
                "direct_o0": out_dir,
                "test_build_id": test_json_a.get("build_id"),
                "cross_worktree_normalized_test_equal": True,
                "stage0_lock": probe_stage0_bootstrap_status(repo_root) if repo_root is not None else None,
            }

        return BuildCasEvaluation(
            case_id=spec.case_id,
            passed=True,
            reason="build_graph_incremental_cas_worktree_and_stage1_pipeline_matched",
            initial_expected=init_expected,
            mutated_expected=mut_expected,
            step_outcomes=steps,
            edit_history=tuple(edit_log),
        )
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)
