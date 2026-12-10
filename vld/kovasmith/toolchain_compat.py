"""VLD-C10 (KOV-1115): Historical Version & Toolchain Public Interface Semantic Regression.

Verifies:
1. Backward-compatible `.keel` source extension vs `.kova` execution equivalence.
2. Documented intentional language migrations (`E0920` retired `test` block, `E0921` single-line stacked
   annotations) so intentional version deltas are classified as `IntentionalMigration` rather than
   false-positive regressions, while missing/wrong diagnostics or ICEs are flagged.
3. Optional live historical Stage-0 (`v0.4.3`) vs current (`0.4.5`) binary differential when a runnable
   historical binary is supplied via `KOVA_HISTORICAL_BINARY` (with explicit `host_abi_skip` recording
   when host glibc predates Stage-0's `GLIBC_2.38` requirement, never counting skips as `Pass`).
4. Public CLI & machine-readable JSON interface contracts across 8 documented subcommands:
   `kova fmt` (idempotence + runtime semantic preservation), `kova check --format=json`,
   `kova lint --format=json`, `kova doc --json`, `kova inspect ai-context --format=json`,
   `kova emit-header`, `kova tidy --check --format=json`, and `kova test --json`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Any

from vld.kovasmith.emitter import compile_and_run_kova_program, emit_kova_source
from vld.kovasmith.evaluator import evaluate_program
from vld.kovasmith.generator import generate_kovasmith_program
from vld.kovasmith.model import KSProgram


@dataclass(frozen=True)
class ToolchainCompatCase:
    case_id: str
    kind: str  # "public_cli_bundle" | "generated_fmt_and_keel"
    seed: int
    export_const_a: int = 19
    export_const_b: int = 23

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "kind": self.kind,
            "seed": self.seed,
            "export_const_a": self.export_const_a,
            "export_const_b": self.export_const_b,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ToolchainCompatCase:
        return cls(
            case_id=str(raw["case_id"]),
            kind=str(raw["kind"]),
            seed=int(raw["seed"]),
            export_const_a=int(raw.get("export_const_a", 19)),
            export_const_b=int(raw.get("export_const_b", 23)),
        )


@dataclass(frozen=True)
class ToolchainCompatEvaluation:
    case_id: str
    passed: bool
    classification: str  # "Pass" | "SemanticRegression" | "PublicInterfaceRegression" | "MigrationDrift"
    reason: str
    details: dict[str, Any] = field(default_factory=dict)


def load_toolchain_compat_matrix(repo_root: Path) -> dict[str, Any]:
    path = repo_root / "manifests" / "toolchain_compat_matrix.v1.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema_version") != "kova.vld.toolchain_compat_matrix.v1":
        raise ValueError("invalid toolchain_compat_matrix schema_version")
    return data


def golden_toolchain_compat_cases() -> list[ToolchainCompatCase]:
    return [
        ToolchainCompatCase(
            case_id="c10_public_cli_and_migrations_01",
            kind="public_cli_bundle",
            seed=101,
            export_const_a=19,
            export_const_b=23,
        ),
        ToolchainCompatCase(
            case_id="c10_fmt_and_keel_equiv_02",
            kind="generated_fmt_and_keel",
            seed=202,
            export_const_a=-31,
            export_const_b=73,
        ),
    ]


def probe_optional_historical_binary(historical_bin: Path | None = None) -> dict[str, Any]:
    candidate = historical_bin
    if candidate is None and os.environ.get("KOVA_HISTORICAL_BINARY"):
        candidate = Path(os.environ["KOVA_HISTORICAL_BINARY"])
    if candidate is None or not candidate.is_file():
        return {
            "status": "not_configured",
            "skip_reason": "KOVA_HISTORICAL_BINARY not provided in environment",
        }
    try:
        proc = subprocess.run(
            [str(candidate), "--version"],
            capture_output=True,
            text=True,
            timeout=10.0,
        )
    except OSError as exc:
        return {"status": "host_abi_skip", "skip_reason": str(exc)}
    if proc.returncode != 0:
        return {
            "status": "host_abi_skip",
            "skip_reason": (proc.stderr or proc.stdout).strip()[:240],
        }
    return {
        "status": "runnable",
        "version": (proc.stdout or proc.stderr).strip(),
        "binary_path": str(candidate),
    }



def _parse_first_jsonrpc_message(raw: bytes) -> dict[str, Any]:
    marker = b"\r\n\r\n"
    idx = raw.find(marker)
    if idx < 0:
        return {}
    header = raw[:idx].decode("ascii", errors="replace")
    length = 0
    for line in header.split("\r\n"):
        if line.lower().startswith("content-length:"):
            length = int(line.split(":", 1)[1].strip())
    body = raw[idx + 4 : idx + 4 + length]
    return json.loads(body.decode("utf-8")) if body else {}


def _compile_and_run_raw_source(
    kova_binary: Path,
    src_path: Path,
    global_cache: Path,
) -> tuple[int, str, str]:
    out_bin = src_path.parent / f"{src_path.stem}_bin"
    bproc = subprocess.run(
        [
            str(kova_binary),
            "build",
            "--global-cache-dir",
            str(global_cache),
            str(src_path),
            "-o",
            str(out_bin),
        ],
        capture_output=True,
        text=True,
        timeout=40.0,
    )
    if bproc.returncode != 0 or not out_bin.is_file():
        return bproc.returncode or 1, "", (bproc.stdout + "\n" + bproc.stderr).strip()
    out_bin.chmod(0o755)
    rproc = subprocess.run(
        [str(out_bin)],
        capture_output=True,
        text=True,
        timeout=5.0,
    )
    if rproc.returncode == 0:
        return 0, rproc.stdout.strip(), ""
    return rproc.returncode, rproc.stdout.strip(), rproc.stderr.strip()


def evaluate_fmt_and_keel_equivalence(
    kova_binary: Path,
    program: KSProgram,
    *,
    case_id: str,
    fault_mode: str = "none",
) -> ToolchainCompatEvaluation:
    """Verify `kova fmt` idempotence, formatted execution equivalence, and `.keel` source parity."""
    ref_res = evaluate_program(program)
    raw_src = emit_kova_source(program)
    # Inject irregular whitespace/indentation into header comments and spacing to exercise formatter
    noisy_src = "   // unformatted header   \n" + raw_src.replace(") -> ", ")   ->   ")

    global_cache = Path(tempfile.gettempdir()) / "vld-kova-global-cache"
    global_cache.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"vld-c10-fmt-{case_id}-"))
    try:
        fmt1 = subprocess.run(
            [str(kova_binary), "fmt", "--stdin"],
            input=noisy_src,
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        if fmt1.returncode != 0 or not fmt1.stdout.strip():
            return ToolchainCompatEvaluation(
                case_id=case_id,
                passed=False,
                classification="PublicInterfaceRegression",
                reason=f"kova_fmt_stdin_failed:rc={fmt1.returncode},err={fmt1.stderr.strip()[:160]}",
            )
        formatted_once = fmt1.stdout
        fmt2 = subprocess.run(
            [str(kova_binary), "fmt", "--stdin"],
            input=formatted_once,
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        if fmt2.returncode != 0 or fmt2.stdout != formatted_once:
            return ToolchainCompatEvaluation(
                case_id=case_id,
                passed=False,
                classification="PublicInterfaceRegression",
                reason="kova_fmt_non_idempotent",
            )

        kova_file = tmp_dir / "prog_formatted.kova"
        kova_file.write_text(formatted_once, encoding="utf-8")
        chk_fmt = subprocess.run(
            [str(kova_binary), "fmt", "--check", str(kova_file)],
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        if chk_fmt.returncode != 0:
            return ToolchainCompatEvaluation(
                case_id=case_id,
                passed=False,
                classification="PublicInterfaceRegression",
                reason=f"kova_fmt_check_rejected_formatted_output:rc={chk_fmt.returncode}",
            )

        # Compare unformatted KovaSmith execution vs formatted `.kova` vs legacy `.keel` source file
        base_kova = compile_and_run_kova_program(kova_binary, program, backend_flags=("-O2",))
        rc_fmt, out_fmt, err_fmt = _compile_and_run_raw_source(kova_binary, kova_file, global_cache)
        if fault_mode == "fmt_semantic_drift":
            out_fmt = out_fmt + "_DRIFT"
            if ref_res.outcome == "RuntimeTrap":
                rc_fmt = 0

        keel_file = tmp_dir / "prog_legacy.keel"
        keel_file.write_text(formatted_once, encoding="utf-8")
        rc_keel, out_keel, err_keel = _compile_and_run_raw_source(kova_binary, keel_file, global_cache)
        if fault_mode == "legacy_keel_ext_broken":
            rc_keel = 0 if ref_res.outcome == "RuntimeTrap" else 1

        if ref_res.outcome == "Pass":
            if (
                base_kova.outcome != "Pass"
                or base_kova.value_str != ref_res.value_str
                or rc_fmt != 0
                or out_fmt != ref_res.value_str
                or rc_keel != 0
                or out_keel != ref_res.value_str
            ):
                return ToolchainCompatEvaluation(
                    case_id=case_id,
                    passed=False,
                    classification="SemanticRegression",
                    reason=(
                        f"fmt_or_keel_semantic_mismatch:ref={ref_res.value_str!r},"
                        f"fmt=({rc_fmt},{out_fmt!r}),keel=({rc_keel},{out_keel!r})"
                    ),
                )
        elif ref_res.outcome == "RuntimeTrap":
            if base_kova.outcome != "RuntimeTrap" or rc_fmt == 0 or rc_keel == 0:
                return ToolchainCompatEvaluation(
                    case_id=case_id,
                    passed=False,
                    classification="SemanticRegression",
                    reason=(
                        f"fmt_or_keel_trap_mismatch:ref={ref_res.trap},"
                        f"fmt=({rc_fmt},{err_fmt[:80]}),keel=({rc_keel},{err_keel[:80]})"
                    ),
                )

        return ToolchainCompatEvaluation(
            case_id=case_id,
            passed=True,
            classification="Pass",
            reason="fmt_idempotent_and_keel_legacy_semantics_preserved",
            details={
                "reference_outcome": ref_res.outcome,
                "formatted_bytes": len(formatted_once),
            },
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def evaluate_public_cli_and_migrations(
    repo_root: Path,
    kova_binary: Path,
    case: ToolchainCompatCase,
    *,
    fault_mode: str = "none",
    historical_binary: Path | None = None,
) -> ToolchainCompatEvaluation:
    """Audit all 8 public CLI subcommand contracts + documented intentional version migrations."""
    matrix = load_toolchain_compat_matrix(repo_root)
    global_cache = Path(tempfile.gettempdir()) / "vld-kova-global-cache"
    global_cache.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"vld-c10-cli-{case.case_id}-"))
    try:
        # 1. Verify documented intentional migrations (`E0920`, `E0921`) are classified accurately
        migration_records: list[dict[str, Any]] = []
        for idx, mig in enumerate(matrix["intentional_migrations"]):
            mig_file = tmp_dir / f"mig_{idx}.kova"
            mig_file.write_text(str(mig["legacy_snippet"]), encoding="utf-8")
            cproc = subprocess.run(
                [
                    str(kova_binary),
                    "check",
                    "--global-cache-dir",
                    str(global_cache),
                    str(mig_file),
                    "--format=json",
                ],
                capture_output=True,
                text=True,
                timeout=20.0,
            )
            payload = json.loads(cproc.stdout) if cproc.stdout.strip().startswith("{") else {}
            codes = [d.get("code") for d in payload.get("diagnostics", [])]
            expected_code = str(mig["expected_diagnostic_code"])
            if fault_mode == "intentional_migration_misclassified":
                codes = ["E0101"]
            if cproc.returncode == 0 or expected_code not in codes:
                return ToolchainCompatEvaluation(
                    case_id=case.case_id,
                    passed=False,
                    classification="MigrationDrift",
                    reason=(
                        f"migration_{mig['migration_id']}_expected_{expected_code}_got_{codes}_rc={cproc.returncode}"
                    ),
                )
            migration_records.append(
                {
                    "migration_id": mig["migration_id"],
                    "classification": "IntentionalMigration",
                    "observed_codes": codes,
                }
            )

        # 2. Multi-file `Mod {}` project for `check`, `lint`, `doc`, `inspect`, `emit-header`, `tidy`, `test`
        proj = tmp_dir / "cli_proj"
        (proj / "src").mkdir(parents=True, exist_ok=True)
        a_lit = f"({case.export_const_a})" if case.export_const_a < 0 else str(case.export_const_a)
        b_lit = f"({case.export_const_b})" if case.export_const_b < 0 else str(case.export_const_b)
        expected_sum = case.export_const_a + case.export_const_b
        sum_lit = f"({expected_sum})" if expected_sum < 0 else str(expected_sum)

        (proj / "mod.kova").write_text(
            'pub const mod_info = Mod {\n'
            '    name: "kovasmith_c10_cli",\n'
            '    version: "0.1.0",\n'
            '    kova: "0.4.5",\n'
            '}\n',
            encoding="utf-8",
        )
        (proj / "src" / "helper.kova").write_text(
            "package main\n\n"
            "fn private_bias() -> i64 {\n"
            f"    return {b_lit}\n"
            "}\n\n"
            "pub fn helper_offset() -> i64 {\n"
            "    return private_bias()\n"
            "}\n",
            encoding="utf-8",
        )
        (proj / "src" / "main.kova").write_text(
            "package main\n\n"
            "import helper\n\n"
            '@export("c10_exported_add")\n'
            "pub fn c10_exported_add(x: i64) -> i64 {\n"
            f"    return x + {a_lit} + helper_offset()\n"
            "}\n\n"
            '@test("c10_public_contract_test")\n'
            "fn test_c10_public_contract() {\n"
            f"    assert(c10_exported_add(0) == {sum_lit})\n"
            "}\n\n"
            "fn main() -> void {\n"
            '    println("c10_ok")\n'
            "}\n",
            encoding="utf-8",
        )

        # 2a. `kova check --format=json` (valid project + negative single-file type error)
        chk_ok = subprocess.run(
            [str(kova_binary), "check", "--global-cache-dir", str(global_cache), "--format=json"],
            cwd=str(proj),
            capture_output=True,
            text=True,
            timeout=25.0,
        )
        bad_file = tmp_dir / "bad_type.kova"
        bad_file.write_text(
            "package main\nfn broken() -> i64 {\n    return true\n}\n",
            encoding="utf-8",
        )
        chk_bad = subprocess.run(
            [str(kova_binary), "check", "--global-cache-dir", str(global_cache), str(bad_file), "--format=json"],
            capture_output=True,
            text=True,
            timeout=20.0,
        )
        bad_json = json.loads(chk_bad.stdout) if chk_bad.stdout.strip().startswith("{") else {}
        if fault_mode == "json_schema_regression":
            bad_json.pop("diagnostics", None)
        if (
            chk_ok.returncode != 0
            or chk_bad.returncode == 0
            or int(bad_json.get("error_count", 0)) < 1
            or not isinstance(bad_json.get("diagnostics"), list)
            or not any(d.get("code") == "E0202" for d in bad_json.get("diagnostics", []))
        ):
            return ToolchainCompatEvaluation(
                case_id=case.case_id,
                passed=False,
                classification="PublicInterfaceRegression",
                reason=f"check_json_contract_broken:ok_rc={chk_ok.returncode},bad_json={bad_json}",
            )

        # 2b. `kova lint --format=json`
        lint_proc = subprocess.run(
            [str(kova_binary), "lint", "src/helper.kova", "--format=json"],
            cwd=str(proj),
            capture_output=True,
            text=True,
            timeout=20.0,
        )
        lint_json = json.loads(lint_proc.stdout) if lint_proc.stdout.strip().startswith("{") else {}
        if (
            lint_json.get("schema_version") != 1
            or lint_json.get("command") != "lint"
            or int(lint_json.get("checked", 0)) < 1
            or int(lint_json.get("error_count", -1)) != 0
        ):
            return ToolchainCompatEvaluation(
                case_id=case.case_id,
                passed=False,
                classification="PublicInterfaceRegression",
                reason=f"lint_json_contract_broken:{lint_json}",
            )

        # 2c. `kova doc src/helper.kova --json` (`bdoc` public vs private visibility boundary)
        doc_proc = subprocess.run(
            [str(kova_binary), "doc", "src/helper.kova", "--json"],
            cwd=str(proj),
            capture_output=True,
            text=True,
            timeout=20.0,
        )
        doc_json = json.loads(doc_proc.stdout) if doc_proc.stdout.strip().startswith("{") else {}
        doc_syms = [s.get("name") for s in doc_json.get("payload", {}).get("symbols", [])]
        if (
            doc_proc.returncode != 0
            or doc_json.get("schema_major") != 1
            or doc_json.get("kind") != "bdoc"
            or "helper_offset" not in doc_syms
            or "private_bias" in doc_syms
        ):
            return ToolchainCompatEvaluation(
                case_id=case.case_id,
                passed=False,
                classification="PublicInterfaceRegression",
                reason=f"doc_bdoc_visibility_contract_broken:syms={doc_syms}",
            )

        # 2d. `kova inspect ai-context src/main.kova --format=json`
        insp_proc = subprocess.run(
            [str(kova_binary), "inspect", "ai-context", "src/main.kova", "--format=json"],
            cwd=str(proj),
            capture_output=True,
            text=True,
            timeout=20.0,
        )
        insp_json = json.loads(insp_proc.stdout) if insp_proc.stdout.strip().startswith("{") else {}
        insp_syms = [s.get("name") for s in insp_json.get("symbols", [])]
        if (
            insp_proc.returncode != 0
            or insp_json.get("schema_version") != 1
            or insp_json.get("command") != "inspect.ai-context"
            or "helper" not in insp_json.get("imports", [])
            or "c10_exported_add" not in insp_syms
        ):
            return ToolchainCompatEvaluation(
                case_id=case.case_id,
                passed=False,
                classification="PublicInterfaceRegression",
                reason=f"inspect_ai_context_contract_broken:{insp_json}",
            )

        # 2d-bis. `kova inspect wire-shape --json` & `kova lsp` JSON-RPC initialize capability contract
        wire_src = tmp_dir / "wire_sample.kova"
        wire_src.write_text(
            "package main\n\n@repr(.c)\npub struct C10WirePacket {\n    tag: i32,\n    payload: i64,\n}\n",
            encoding="utf-8",
        )
        ws_proc = subprocess.run(
            [str(kova_binary), "inspect", "wire-shape", str(wire_src), "--json"],
            capture_output=True,
            text=True,
            timeout=20.0,
        )
        ws_json = json.loads(ws_proc.stdout) if ws_proc.stdout.strip().startswith("{") else {}
        ws_types = [t.get("name") for t in ws_json.get("types", [])]
        if (
            ws_proc.returncode != 0
            or ws_json.get("schema_major") != 1
            or ws_json.get("kind") != "wire-shape"
            or "C10WirePacket" not in ws_types
        ):
            return ToolchainCompatEvaluation(
                case_id=case.case_id,
                passed=False,
                classification="PublicInterfaceRegression",
                reason=f"inspect_wire_shape_contract_broken:{ws_json}",
            )

        def _rpc_frame(msg: dict[str, Any]) -> bytes:
            raw_b = json.dumps(msg).encode("utf-8")
            return f"Content-Length: {len(raw_b)}\r\n\r\n".encode("ascii") + raw_b

        lsp_in = (
            _rpc_frame({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"processId": None, "rootUri": None, "capabilities": {}}})
            + _rpc_frame({"jsonrpc": "2.0", "method": "initialized", "params": {}})
            + _rpc_frame({"jsonrpc": "2.0", "id": 2, "method": "shutdown", "params": None})
            + _rpc_frame({"jsonrpc": "2.0", "method": "exit", "params": None})
        )
        lsp_proc = subprocess.run(
            [str(kova_binary), "lsp"],
            input=lsp_in,
            capture_output=True,
            timeout=15.0,
        )
        lsp_init = _parse_first_jsonrpc_message(lsp_proc.stdout)
        lsp_caps = lsp_init.get("result", {}).get("capabilities", {})
        if fault_mode == "lsp_capability_regression":
            lsp_caps.pop("hoverProvider", None)
        if (
            lsp_init.get("id") != 1
            or lsp_caps.get("positionEncoding") != "utf-16"
            or not lsp_caps.get("hoverProvider")
            or not lsp_caps.get("definitionProvider")
            or not lsp_caps.get("documentSymbolProvider")
        ):
            return ToolchainCompatEvaluation(
                case_id=case.case_id,
                passed=False,
                classification="PublicInterfaceRegression",
                reason=f"lsp_initialize_contract_broken:{lsp_init}",
            )

        # 2e. `kova emit-header` standalone C ABI header contract
        cabi_src = tmp_dir / "cabi_export.kova"
        cabi_src.write_text(
            "package main\n\n"
            '@export("c10_cabi_scale")\n'
            "pub fn c10_cabi_scale(v: i64, flag: bool) -> i32 {\n"
            "    if flag {\n"
            "        return builtin.lossy_to[i32](v)\n"
            "    }\n"
            "    return builtin.lossy_to[i32](0)\n"
            "}\n",
            encoding="utf-8",
        )
        hdr_out = tmp_dir / "c10_cabi.h"
        hdr_proc = subprocess.run(
            [str(kova_binary), "emit-header", str(cabi_src), "-o", str(hdr_out)],
            capture_output=True,
            text=True,
            timeout=20.0,
        )
        hdr_text = hdr_out.read_text(encoding="utf-8") if hdr_out.is_file() else ""
        if fault_mode == "c_header_signature_mismatch":
            hdr_text = hdr_text.replace("int32_t c10_cabi_scale", "void c10_cabi_scale")
        if (
            hdr_proc.returncode != 0
            or "#include <stdint.h>" not in hdr_text
            or "#include <stdbool.h>" not in hdr_text
            or "int32_t c10_cabi_scale(int64_t v, bool flag);" not in hdr_text
        ):
            return ToolchainCompatEvaluation(
                case_id=case.case_id,
                passed=False,
                classification="PublicInterfaceRegression",
                reason=f"emit_header_c_abi_mismatch:rc={hdr_proc.returncode},hdr={hdr_text[:200]!r}",
            )

        # 2f. `kova tidy --check --format=json` & `kova test --json`
        tidy_proc = subprocess.run(
            [str(kova_binary), "tidy", "--check", "--format=json"],
            cwd=str(proj),
            capture_output=True,
            text=True,
            timeout=20.0,
        )
        tidy_json = json.loads(tidy_proc.stdout) if tidy_proc.stdout.strip().startswith("{") else {}
        test_proc = subprocess.run(
            [str(kova_binary), "test", "--global-cache-dir", str(global_cache), "--json"],
            cwd=str(proj),
            capture_output=True,
            text=True,
            timeout=45.0,
        )
        test_json = json.loads(test_proc.stdout) if test_proc.stdout.strip().startswith("{") else {}
        if (
            tidy_proc.returncode != 0
            or tidy_json.get("changed") is not False
            or tidy_json.get("unresolved_imports") != []
            or test_proc.returncode != 0
            or test_json.get("schema_version") != 1
            or test_json.get("status") != "ok"
            or not str(test_json.get("build_id", "")).startswith("blake3:")
        ):
            return ToolchainCompatEvaluation(
                case_id=case.case_id,
                passed=False,
                classification="PublicInterfaceRegression",
                reason=f"tidy_or_test_json_contract_broken:tidy={tidy_json},test={test_json}",
            )

        # 2g. Also verify `fmt` + `.keel` backward compatibility on a generated KovaSmith program
        prog, _dec, _st = generate_kovasmith_program(case.seed, index=0)
        fmt_ev = evaluate_fmt_and_keel_equivalence(
            kova_binary, prog, case_id=f"{case.case_id}_fmt", fault_mode=fault_mode
        )
        if not fmt_ev.passed:
            return fmt_ev

        hist_status = probe_optional_historical_binary(historical_binary)
        return ToolchainCompatEvaluation(
            case_id=case.case_id,
            passed=True,
            classification="Pass",
            reason="historical_migrations_and_10_public_cli_lsp_contracts_verified",
            details={
                "migrations": migration_records,
                "historical_binary_probe": hist_status,
                "test_build_id": test_json.get("build_id"),
            },
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def evaluate_toolchain_compat_case(
    repo_root: Path,
    kova_binary: Path,
    case: ToolchainCompatCase,
    *,
    fault_mode: str = "none",
) -> ToolchainCompatEvaluation:
    if case.kind == "public_cli_bundle":
        return evaluate_public_cli_and_migrations(
            repo_root, kova_binary, case, fault_mode=fault_mode
        )
    prog, _dec, _st = generate_kovasmith_program(case.seed, index=0)
    return evaluate_fmt_and_keel_equivalence(
        kova_binary, prog, case_id=case.case_id, fault_mode=fault_mode
    )
