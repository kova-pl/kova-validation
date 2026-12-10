"""Unified CLI for kova-validation (VLD-F01..F03, VLD-F10, VLD-F11, VLD-S01..S17)."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Sequence

from vld.comparator import Observation, arbitrate_oracles
from vld.driver_tck_evidence import run_pinned_driver_tck
from vld.kova_build_inputs import KovaBuildInputs
from vld.oracle import build_default_json_registry, eval_pure_rfc8259, execute_json_worker
from vld.receipt import (
    build_execution_receipt,
    verify_execution_receipt_file,
    write_execution_receipt,
)
from vld.replay import compute_failure_signature, load_failure_bundle, write_failure_bundle
from vld.suites.bytes_encoding_hash import (
    build_bytes_registry,
    eval_pure_bytes_oracle,
    replay_bytes_failure_bundle,
    run_bytes_suite,
)
from vld.suites.collections_pilot import (
    build_collections_registry,
    eval_pure_collections_trace,
    replay_collections_failure_bundle,
    run_collections_pilot,
)
from vld.suites.crypto_wycheproof import (
    build_crypto_registry,
    eval_wycheproof_cleanroom_oracle,
    replay_crypto_failure_bundle,
    run_crypto_suite,
)
from vld.suites.compress_pilot import (
    _evaluate_single_compress_request,
    build_compress_registry,
    replay_compress_failure_bundle,
    run_compress_pilot,
)
from vld.suites.json_pilot import PilotRunReport, replay_json_failure_bundle, run_json_pilot
from vld.suites.std_sql import SQL_SUITE
from vld.suites.std_web import SDK_TARGET, WEB_RUNTIME_SUITE, WEB_SUITE, resolve_web_sdk
from vld.suites.regex_linear import (
    build_regex_registry,
    eval_python_regex_oracle,
    replay_regex_failure_bundle,
    run_regex_suite,
)
from vld.suites.math_ieee754 import (
    build_math_registry,
    eval_pure_math_oracle,
    replay_math_failure_bundle,
    run_math_suite,
)
from vld.suites.unicode_text import (
    build_unicode_registry,
    eval_ucd16_pinned_oracle,
    replay_unicode_failure_bundle,
    run_unicode_suite,
)
from vld.suites.url_path import (
    build_url_path_registry,
    eval_pure_url_path_oracle,
    replay_url_path_failure_bundle,
    run_url_path_suite,
)
from vld.suites.time_semver import (
    build_time_semver_registry,
    eval_pure_time_semver_oracle,
    replay_time_semver_failure_bundle,
    run_time_semver_suite,
)
from vld.suites.csv_toml_yaml import (
    build_csv_toml_yaml_registry,
    eval_pure_csv_toml_yaml_oracle,
    replay_csv_toml_yaml_failure_bundle,
    run_csv_toml_yaml_suite,
)
from vld.suites.json_schema import (
    build_json_schema_registry,
    eval_pure_json_schema_oracle,
    replay_json_schema_failure_bundle,
    run_json_schema_suite,
)
from vld.suites.http_wire import (
    build_http_wire_registry,
    eval_pure_http_wire_oracle,
    ingest_http_driver_tck_report,
    replay_http_wire_failure_bundle,
    run_http_wire_suite,
)
from vld.suites.cache_io_fs import (
    build_cache_io_fs_registry,
    eval_pure_vfs_cache_model,
    replay_cache_io_fs_failure_bundle,
    run_cache_io_fs_suite,
)
from vld.suites.ecosystem_tck import (
    DEFAULT_PINNED_SDK_VERSION,
    audit_ecosystem_registry,
)
from vld.toolchain_probe import (
    build_isolated_execution_env,
    find_kova_sdk_root,
    load_toolchain_lock,
    resolve_build_descriptor,
)
from vld.pilot_eval import evaluate_three_pilots
from vld.kovasmith.model import audit_kovasmith_model_and_matrix
from vld.kovasmith.evaluation import evaluate_kovasmith_v1
from vld.suites.kovasmith_negative import replay_kovasmith_negative_failure_bundle, run_kovasmith_negative_suite
from vld.suites.kovasmith_backends import replay_kovasmith_backends_failure_bundle, run_kovasmith_backends_suite
from vld.suites.kovasmith_emi import replay_kovasmith_emi_failure_bundle, run_kovasmith_emi_suite
from vld.suites.kovasmith_build_cas import (
    replay_kovasmith_build_cas_failure_bundle,
    run_kovasmith_build_cas_suite,
)
from vld.suites.kovasmith_toolchain_compat import (
    replay_kovasmith_toolchain_compat_failure_bundle,
    run_kovasmith_toolchain_compat_suite,
)
from vld.suites.kovasmith_lifecycle import replay_kovasmith_lifecycle_failure_bundle, run_kovasmith_lifecycle_suite
from vld.suites.kovasmith_poly_agg import replay_kovasmith_poly_agg_failure_bundle, run_kovasmith_poly_agg_suite
from vld.suites.kovasmith_scalar import replay_kovasmith_scalar_failure_bundle, run_kovasmith_scalar_suite
from vld.target_matrix import load_and_audit_target_matrix
from vld.typed_case import TypedCase
from vld.worker import IsolatedWorkerClient, ProtocolError

REPO_ROOT = Path(__file__).resolve().parent.parent


def cmd_probe(args: argparse.Namespace) -> int:
    kova_bin = Path(args.toolchain) if args.toolchain else None
    try:
        descriptor, skip_reasons = resolve_build_descriptor(
            channel=args.channel,
            kova_binary=kova_bin,
            expected_digest=args.expected_digest,
            repo_root=REPO_ROOT,
            require_binary=args.require_kova,
        )
    except Exception as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, indent=2))
        return 1

    print(
        json.dumps(
            {
                "status": "ok",
                "build_descriptor": descriptor.to_dict(),
                "skip_reasons": skip_reasons,
            },
            indent=2,
        )
    )
    return 0


def cmd_validate_fixtures(args: argparse.Namespace) -> int:
    valid_raw = json.loads(Path(args.valid).read_text(encoding="utf-8"))
    invalid_raw = json.loads(Path(args.invalid).read_text(encoding="utf-8"))

    validated_ids = [TypedCase.from_dict(item).case_id for item in valid_raw]
    rejected: list[dict[str, str]] = []
    for entry in invalid_raw:
        reason = entry["reason"]
        try:
            TypedCase.from_dict(entry["case"])
        except Exception as exc:
            rejected.append({"reason": reason, "error": str(exc)})
            continue
        print(
            json.dumps(
                {"status": "error", "error": f"negative fixture {reason!r} was unexpectedly accepted"},
                indent=2,
            )
        )
        return 1

    print(
        json.dumps(
            {
                "status": "ok",
                "valid_cases_count": len(validated_ids),
                "valid_case_ids": validated_ids,
                "invalid_cases_rejected": len(rejected),
            },
            indent=2,
        )
    )
    return 0


def cmd_run_or_fuzz(args: argparse.Namespace, *, mode: str) -> int:
    suite_runners = {
        "json_pilot": (run_json_pilot, "kova-std-json"),
        "std_sql": (SQL_SUITE.run, SQL_SUITE.target_id),
        "std_web": (WEB_SUITE.run, WEB_SUITE.target_id),
        "collections_pilot": (run_collections_pilot, "kova-std-collections"),
        "compress_pilot": (run_compress_pilot, "kova-std-compress"),
        "bytes_encoding_hash": (run_bytes_suite, "kova-std-bytes"),
        "unicode_text": (run_unicode_suite, "kova-std-unicode"),
        "math_ieee754": (run_math_suite, "kova-std-math"),
        "crypto_wycheproof": (run_crypto_suite, "kova-std-crypto"),
        "regex_linear": (run_regex_suite, "kova-std-regex"),
        "url_path": (run_url_path_suite, "kova-std-url-path"),
        "time_semver": (run_time_semver_suite, "kova-std-time-semver"),
        "csv_toml_yaml": (run_csv_toml_yaml_suite, "kova-std-csv-toml-yaml"),
        "json_schema": (run_json_schema_suite, "kova-std-json-schema"),
        "http_wire": (run_http_wire_suite, "kova-std-http"),
        "cache_io_fs": (run_cache_io_fs_suite, "kova-std-cache-io-fs"),
        "kovasmith_scalar": (run_kovasmith_scalar_suite, "kova-compiler-scalar-o0"),
        "kovasmith_negative": (run_kovasmith_negative_suite, "kova-check-json-diagnostics"),
        "kovasmith_poly_agg": (run_kovasmith_poly_agg_suite, "kova-compiler-poly-agg"),
        "kovasmith_lifecycle": (run_kovasmith_lifecycle_suite, "kova-compiler-lifecycle"),
        "kovasmith_backends": (run_kovasmith_backends_suite, "kova-5backend-matrix"),
        "kovasmith_emi": (run_kovasmith_emi_suite, "kova-compiler-emi-o2"),
        "kovasmith_build_cas": (run_kovasmith_build_cas_suite, "kova-incremental-cas-builder"),
        "kovasmith_toolchain_compat": (run_kovasmith_toolchain_compat_suite, "kova-public-cli-surface"),
    }
    suite = suite_runners.get(args.suite)
    if suite is None:
        print(json.dumps({"status": "error", "error": f"unsupported suite: {args.suite}"}, indent=2))
        return 2

    runner, kova_target = suite
    require_kova = args.require_kova or args.target.startswith("kova-")
    sdk_only = args.suite == "std_web" and not require_kova
    driver_tck = None
    matrix_build = None
    try:
        if mode == "fuzz" and args.budget <= 0:
            raise ValueError("--budget must be positive")
        if args.sdk_root is not None and not sdk_only:
            raise ValueError("--sdk-root requires a std.web SDK-runtime-only run")
        if (args.driver_tck_report or args.driver_tck_record or args.require_driver_tck) and args.suite != "http_wire":
            raise ValueError("driver-tck options require vld run --suite http_wire")
        if args.driver_tck_record and not args.driver_tck_report:
            raise ValueError("--driver-tck-record requires --driver-tck-report")
        if args.require_driver_tck and not (args.driver_tck_report and args.driver_tck_record):
            raise ValueError("--require-driver-tck requires --driver-tck-report and --driver-tck-record")
        if args.receipt_record_out and (
            not args.receipt_out or args.receipt_record_out.resolve() == args.receipt_out.resolve()
        ):
            raise ValueError("--receipt-record-out requires a distinct --receipt-out path")
        if require_kova and args.target not in ("auto", kova_target):
            raise ValueError(f"{args.suite} requires Kova target {kova_target}")
        requested_target = kova_target if require_kova else args.target
        kova_bin = Path(args.toolchain) if args.toolchain else None
        runner_options = {}
        if sdk_only:
            runner = WEB_RUNTIME_SUITE.run
            runner_options["target_location"] = args.sdk_root or resolve_web_sdk(kova_bin)
        desc, _ = resolve_build_descriptor(
            channel=args.channel,
            kova_binary=kova_bin,
            repo_root=REPO_ROOT,
            require_binary=require_kova,
            probe_binary=not sdk_only,
        )
        resolved_kova = Path(desc.binary_path) if desc.binary_path else kova_bin
        if desc.binary_path and args.suite in (
            "kovasmith_backends", "kovasmith_emi", "kovasmith_lifecycle", "kovasmith_poly_agg",
        ):
            matrix_build = KovaBuildInputs.from_compiler(Path(desc.binary_path))
        if args.driver_tck_report:
            driver_tck = ingest_http_driver_tck_report(REPO_ROOT, args.driver_tck_report, args.driver_tck_record)
            if args.require_driver_tck and driver_tck["status"] != "complete":
                raise ValueError("pinned HTTP driver-tck coverage is incomplete or failed")
        report = runner(
            REPO_ROOT,
            mode=mode,
            target=requested_target,
            kova_binary=resolved_kova,
            seed=args.seed,
            budget=args.budget,
            fault_mode=args.fault_mode,
            toolchain_digest=desc.digest,
            use_node_oracle=args.use_node,
            **runner_options,
        )
        if matrix_build is not None and KovaBuildInputs.from_compiler(matrix_build.compiler) != matrix_build:
            raise RuntimeError("Kova compiler or SDK changed during the run")
    except (OSError, ValueError, RuntimeError, KeyError, EOFError, ProtocolError, subprocess.SubprocessError) as exc:
        result = {"status": "error", "error": str(exc)}
        if driver_tck is not None:
            result["driver_tck"] = driver_tck
        print(json.dumps(result, indent=2))
        return 1

    used_kova = report.target_oracle.startswith("kova-") and desc.digest is not None
    target_lock = report.oracle_lock_manifest.get("oracles", {}).get(report.target_oracle, {})
    target_build = target_lock.get("build")
    if used_kova and matrix_build is not None:
        target_build = matrix_build.metadata()
    target_runtime = target_lock.get("runtime")
    if args.suite == "std_web" and require_kova:
        used_kova = used_kova and bool(target_build and target_build.get("artifact_sha256"))
    if target_build is not None and target_build["compiler_sha256"] != desc.digest:
        print(json.dumps({"status": "error", "error": "Kova build compiler digest differs from the resolved toolchain"}, indent=2))
        return 1
    if require_kova and (not used_kova or requested_target != report.target_oracle):
        print(json.dumps({"status": "error", "error": "requested Kova target did not run"}, indent=2))
        return 1
    if args.bundle_dir and report.failure_bundles:
        out_dir = Path(args.bundle_dir)
        for bundle in report.failure_bundles:
            write_failure_bundle(bundle, out_dir / f"{bundle.bundle_id}.json")

    result = report.to_dict()
    if driver_tck is not None:
        result["driver_tck"] = driver_tck
        if result["exit_code"] == 0 and driver_tck["status"] != "complete":
            result["exit_code"] = 1
    if report.executed_cases == 0:
        result["exit_code"] = result["exit_code"] or 1
        result["error"] = "Target produced no completed case outcomes"
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return result["exit_code"]

    if args.receipt_out:
        lock_data, lock_sha = load_toolchain_lock(REPO_ROOT / "locks" / "toolchain-baseline.v1.json")
        iso_env = build_isolated_execution_env(lock_data, f"vld-{args.suite}-{mode}")
        receipt = build_execution_receipt(
            suite=report.suite,
            mode=report.mode,
            target_oracle=report.target_oracle,
            oracles_used=report.oracles_used,
            oracle_lock_manifest=report.oracle_lock_manifest,
            toolchain_lock_sha256=lock_sha,
            toolchain_digest=desc.digest if used_kova else None,
            toolchain_version=desc.binary_version if used_kova else None,
            target_package=_receipt_target_package(report, used_kova=used_kova),
            validation_sha=desc.validation_sha,
            cache_namespace=iso_env["KOVA_CACHE_NAMESPACE"],
            case_verdicts=list(report.case_verdicts),
            failure_signatures=tuple(b.signature for b in report.failure_bundles),
            platform_isolated_targets=report.platform_isolated_targets,
            driver_tck=driver_tck,
            target_build=target_build,
            target_runtime=target_runtime,
        )
        try:
            write_execution_receipt(receipt, args.receipt_out)
            if args.receipt_record_out:
                args.receipt_record_out.parent.mkdir(parents=True, exist_ok=True)
                args.receipt_record_out.write_text(receipt.receipt_sha256 + "\n", encoding="ascii")
        except OSError as exc:
            print(json.dumps({"status": "error", "error": str(exc)}, indent=2))
            return 1
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return result["exit_code"]


def _receipt_target_package(report: PilotRunReport, *, used_kova: bool) -> str:
    if used_kova:
        matrix = json.loads((REPO_ROOT / "manifests" / "stdlib_target_matrix.v1.json").read_text(encoding="utf-8"))
        for entry in matrix["targets"]:
            if entry["suite"] == report.suite:
                return entry["package"]
    descriptor = report.oracle_lock_manifest.get("oracles", {}).get(report.target_oracle, {})
    return descriptor.get("underlying_impl", report.target_oracle)


def cmd_verify_receipt(args: argparse.Namespace) -> int:
    try:
        expected = args.trusted_run_record.read_text(encoding="ascii").strip()
        if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
            raise ValueError("trusted run record must contain a SHA-256 digest")
        ok, status = verify_execution_receipt_file(Path(args.receipt), expected_sha256=expected)
    except (OSError, ValueError) as exc:
        ok, status = False, f"Invalid trusted run record: {exc}"
    print(
        json.dumps(
            {
                "receipt_path": str(args.receipt),
                "verified": ok,
                "status": status,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0 if ok else 1


def cmd_compare(args: argparse.Namespace) -> int:
    raw = bytes.fromhex(args.input_hex) if args.input_hex else args.input.encode("utf-8")
    kova_bin = Path(args.toolchain) if args.toolchain else None
    desc, _ = resolve_build_descriptor(
        channel="nightly", kova_binary=kova_bin, repo_root=REPO_ROOT, require_binary=False
    )
    resolved_kova = Path(desc.binary_path) if desc.binary_path else kova_bin

    if args.suite == "json_pilot":
        reg = build_default_json_registry(REPO_ROOT, kova_binary=resolved_kova)
        target_id = (
            ("kova-std-json" if reg.has("kova-std-json") else "python-stdlib-json")
            if args.target == "auto"
            else args.target
        )
        target_desc = reg.get(target_id)
        assert target_desc.command is not None
        strict_dup = target_id == "kova-std-json"
        ref_obs = eval_pure_rfc8259(raw, reject_duplicate_keys=strict_dup)
        refs = [ref_obs]
        if args.inject_oracle_conflict:
            refs.append(
                Observation(
                    oracle_id="mock-conflicting-oracle",
                    outcome="reject" if ref_obs.outcome == "ok" else "ok",
                    value="__CONFLICT__",
                    error_category="synthetic_conflict",
                )
            )
        client = IsolatedWorkerClient(target_desc.command, mode="batch", timeout_s=2.0, startup_timeout_s=25.0)
        try:
            target_obs = execute_json_worker(client, target_id, raw)
        finally:
            client.close()
        verdict = arbitrate_oracles(
            target_obs,
            refs,
            mode="typed_structural",
            allowed_differences=("ignore_numeric_lexeme",),
        )
        ref_ids = [r.oracle_id for r in refs]
    elif args.suite == "collections_pilot":
        reg = build_collections_registry(REPO_ROOT, kova_binary=resolved_kova)
        target_id = (
            ("kova-std-collections" if reg.has("kova-std-collections") else "python-stdlib-collections")
            if args.target == "auto"
            else args.target
        )
        target_desc = reg.get(target_id)
        assert target_desc.command is not None
        ref_obs = eval_pure_collections_trace(raw)
        refs = [ref_obs]
        if args.inject_oracle_conflict:
            refs.append(
                Observation(
                    oracle_id="mock-conflicting-oracle",
                    outcome="reject" if ref_obs.outcome == "ok" else "ok",
                    value="__CONFLICT__",
                    error_category="synthetic_conflict",
                )
            )
        client = IsolatedWorkerClient(target_desc.command, mode="batch", timeout_s=2.0, startup_timeout_s=25.0)
        try:
            target_obs = execute_json_worker(client, target_id, raw)
        finally:
            client.close()
        verdict = arbitrate_oracles(target_obs, refs, mode="trace_equivalence")
        ref_ids = [r.oracle_id for r in refs]
    elif args.suite == "bytes_encoding_hash":
        reg = build_bytes_registry(REPO_ROOT, kova_binary=resolved_kova)
        target_id = (
            ("kova-std-bytes" if reg.has("kova-std-bytes") else "python-codecs-binascii")
            if args.target == "auto"
            else args.target
        )
        target_desc = reg.get(target_id)
        assert target_desc.command is not None
        ref_obs = eval_pure_bytes_oracle(raw)
        refs = [ref_obs]
        if args.inject_oracle_conflict:
            refs.append(
                Observation(
                    oracle_id="mock-conflicting-oracle",
                    outcome="reject" if ref_obs.outcome == "ok" else "ok",
                    value="__CONFLICT__",
                    error_category="synthetic_conflict",
                )
            )
        client = IsolatedWorkerClient(target_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=45.0)
        try:
            target_obs = execute_json_worker(client, target_id, raw)
        finally:
            client.close()
        verdict = arbitrate_oracles(target_obs, refs, mode="typed_structural")
        ref_ids = [r.oracle_id for r in refs]
    elif args.suite == "unicode_text":
        reg = build_unicode_registry(REPO_ROOT, kova_binary=resolved_kova)
        target_id = (
            ("kova-std-unicode" if reg.has("kova-std-unicode") else "python-unicodedata")
            if args.target == "auto"
            else args.target
        )
        target_desc = reg.get(target_id)
        assert target_desc.command is not None
        ref_obs = eval_ucd16_pinned_oracle(raw)
        refs = [ref_obs]
        if args.inject_oracle_conflict:
            refs.append(
                Observation(
                    oracle_id="mock-conflicting-oracle",
                    outcome="reject" if ref_obs.outcome == "ok" else "ok",
                    value="__CONFLICT__",
                    error_category="synthetic_conflict",
                )
            )
        client = IsolatedWorkerClient(target_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=195.0)
        try:
            target_obs = execute_json_worker(client, target_id, raw)
        finally:
            client.close()
        verdict = arbitrate_oracles(target_obs, refs, mode="typed_structural")
        ref_ids = [r.oracle_id for r in refs]
    elif args.suite == "math_ieee754":
        reg = build_math_registry(REPO_ROOT, kova_binary=resolved_kova)
        target_id = (
            ("kova-std-math" if reg.has("kova-std-math") else "python-decimal-exact-rational")
            if args.target == "auto"
            else args.target
        )
        target_desc = reg.get(target_id)
        assert target_desc.command is not None
        ref_obs = eval_pure_math_oracle(raw)
        refs = [ref_obs]
        if args.inject_oracle_conflict:
            refs.append(
                Observation(
                    oracle_id="mock-conflicting-oracle",
                    outcome="reject" if ref_obs.outcome == "ok" else "ok",
                    value="__CONFLICT__",
                    error_category="synthetic_conflict",
                )
            )
        client = IsolatedWorkerClient(target_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=45.0)
        try:
            target_obs = execute_json_worker(client, target_id, raw)
        finally:
            client.close()
        verdict = arbitrate_oracles(target_obs, refs, mode="typed_structural")
        ref_ids = [r.oracle_id for r in refs]
    elif args.suite == "crypto_wycheproof":
        reg = build_crypto_registry(REPO_ROOT, kova_binary=resolved_kova)
        target_id = (
            ("kova-std-crypto" if reg.has("kova-std-crypto") else "cleanroom-crypto-worker")
            if args.target == "auto"
            else args.target
        )
        target_desc = reg.get(target_id)
        assert target_desc.command is not None
        ref_obs = eval_wycheproof_cleanroom_oracle(raw)
        refs = [ref_obs]
        if args.inject_oracle_conflict:
            refs.append(
                Observation(
                    oracle_id="mock-conflicting-oracle",
                    outcome="reject" if ref_obs.outcome == "ok" else "ok",
                    value="__CONFLICT__",
                    error_category="synthetic_conflict",
                )
            )
        client = IsolatedWorkerClient(target_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=45.0)
        try:
            target_obs = execute_json_worker(client, target_id, raw)
        finally:
            client.close()
        verdict = arbitrate_oracles(target_obs, refs, mode="typed_structural")
        ref_ids = [r.oracle_id for r in refs]
    elif args.suite == "regex_linear":
        reg = build_regex_registry(REPO_ROOT, kova_binary=resolved_kova)
        target_id = (
            ("kova-std-regex" if reg.has("kova-std-regex") else "python-re-ascii-worker")
            if args.target == "auto"
            else args.target
        )
        target_desc = reg.get(target_id)
        assert target_desc.command is not None
        ref_obs = eval_python_regex_oracle(raw, oracle_id="re2-linear-common-subset-spec")
        refs = [ref_obs]
        if args.inject_oracle_conflict:
            refs.append(
                Observation(
                    oracle_id="mock-conflicting-oracle",
                    outcome="reject" if ref_obs.outcome == "ok" else "ok",
                    value="__CONFLICT__",
                    error_category="synthetic_conflict",
                )
            )
        client = IsolatedWorkerClient(target_desc.command, mode="batch", timeout_s=2.5, startup_timeout_s=45.0)
        try:
            target_obs = execute_json_worker(client, target_id, raw)
        finally:
            client.close()
        verdict = arbitrate_oracles(target_obs, refs, mode="typed_structural")
        ref_ids = [r.oracle_id for r in refs]
    elif args.suite == "url_path":
        reg = build_url_path_registry(REPO_ROOT, kova_binary=resolved_kova)
        target_id = (
            ("kova-std-url-path" if reg.has("kova-std-url-path") else "python-urllib-pathlib")
            if args.target == "auto"
            else args.target
        )
        target_desc = reg.get(target_id)
        assert target_desc.command is not None
        ref_obs = eval_pure_url_path_oracle(raw)
        refs = [ref_obs]
        if args.inject_oracle_conflict:
            refs.append(
                Observation(
                    oracle_id="mock-conflicting-oracle",
                    outcome="reject" if ref_obs.outcome == "ok" else "ok",
                    value="__CONFLICT__",
                    error_category="synthetic_conflict",
                )
            )
        client = IsolatedWorkerClient(target_desc.command, mode="batch", timeout_s=2.5, startup_timeout_s=45.0)
        try:
            target_obs = execute_json_worker(client, target_id, raw)
        finally:
            client.close()
        verdict = arbitrate_oracles(target_obs, refs, mode="typed_structural")
        ref_ids = [r.oracle_id for r in refs]
    elif args.suite == "time_semver":
        reg = build_time_semver_registry(REPO_ROOT, kova_binary=resolved_kova)
        target_id = (
            ("kova-std-time-semver" if reg.has("kova-std-time-semver") else "python-datetime-zoneinfo")
            if args.target == "auto"
            else args.target
        )
        target_desc = reg.get(target_id)
        assert target_desc.command is not None
        ref_obs = eval_pure_time_semver_oracle(raw)
        refs = [ref_obs]
        if args.inject_oracle_conflict:
            refs.append(
                Observation(
                    oracle_id="mock-conflicting-oracle",
                    outcome="reject" if ref_obs.outcome == "ok" else "ok",
                    value="__CONFLICT__",
                    error_category="synthetic_conflict",
                )
            )
        client = IsolatedWorkerClient(target_desc.command, mode="batch", timeout_s=2.5, startup_timeout_s=60.0)
        try:
            target_obs = execute_json_worker(client, target_id, raw)
        finally:
            client.close()
        verdict = arbitrate_oracles(target_obs, refs, mode="typed_structural")
        ref_ids = [r.oracle_id for r in refs]
    elif args.suite == "csv_toml_yaml":
        reg = build_csv_toml_yaml_registry(REPO_ROOT, kova_binary=resolved_kova)
        target_id = (
            ("kova-std-csv-toml-yaml" if reg.has("kova-std-csv-toml-yaml") else "python-csv-tomllib")
            if args.target == "auto"
            else args.target
        )
        target_desc = reg.get(target_id)
        assert target_desc.command is not None
        ref_obs = eval_pure_csv_toml_yaml_oracle(raw)
        refs = [ref_obs]
        if args.inject_oracle_conflict:
            refs.append(
                Observation(
                    oracle_id="mock-conflicting-oracle",
                    outcome="reject" if ref_obs.outcome == "ok" else "ok",
                    value="__CONFLICT__",
                    error_category="synthetic_conflict",
                )
            )
        client = IsolatedWorkerClient(target_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=60.0)
        try:
            target_obs = execute_json_worker(client, target_id, raw)
        finally:
            client.close()
        verdict = arbitrate_oracles(target_obs, refs, mode="typed_structural")
        ref_ids = [r.oracle_id for r in refs]
    elif args.suite == "json_schema":
        reg = build_json_schema_registry(REPO_ROOT, kova_binary=resolved_kova)
        target_id = (
            ("kova-std-json-schema" if reg.has("kova-std-json-schema") else "python-jsonschema2020-worker")
            if args.target == "auto"
            else args.target
        )
        target_desc = reg.get(target_id)
        assert target_desc.command is not None
        ref_obs = eval_pure_json_schema_oracle(raw)
        refs = [ref_obs]
        if args.inject_oracle_conflict:
            refs.append(
                Observation(
                    oracle_id="mock-conflicting-oracle",
                    outcome="reject" if ref_obs.outcome == "ok" else "ok",
                    value="__CONFLICT__",
                    error_category="synthetic_conflict",
                )
            )
        client = IsolatedWorkerClient(target_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=60.0)
        try:
            target_obs = execute_json_worker(client, target_id, raw)
        finally:
            client.close()
        verdict = arbitrate_oracles(target_obs, refs, mode="typed_structural")
        ref_ids = [r.oracle_id for r in refs]
    elif args.suite == "http_wire":
        reg = build_http_wire_registry(REPO_ROOT, kova_binary=resolved_kova)
        target_id = (
            ("kova-std-http" if reg.has("kova-std-http") else "python-http-client-worker")
            if args.target == "auto"
            else args.target
        )
        target_desc = reg.get(target_id)
        assert target_desc.command is not None
        ref_obs = eval_pure_http_wire_oracle(raw)
        refs = [ref_obs]
        if args.inject_oracle_conflict:
            refs.append(
                Observation(
                    oracle_id="mock-conflicting-oracle",
                    outcome="reject" if ref_obs.outcome == "ok" else "ok",
                    value="__CONFLICT__",
                    error_category="synthetic_conflict",
                )
            )
        client = IsolatedWorkerClient(target_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=60.0)
        try:
            target_obs = execute_json_worker(client, target_id, raw)
        finally:
            client.close()
        verdict = arbitrate_oracles(target_obs, refs, mode="typed_structural")
        ref_ids = [r.oracle_id for r in refs]
    elif args.suite == "cache_io_fs":
        reg = build_cache_io_fs_registry(REPO_ROOT, kova_binary=resolved_kova)
        target_id = (
            ("kova-std-cache-io-fs" if reg.has("kova-std-cache-io-fs") else "python-osfs-io-worker")
            if args.target == "auto"
            else args.target
        )
        target_desc = reg.get(target_id)
        assert target_desc.command is not None
        ref_obs = eval_pure_vfs_cache_model(raw)
        refs = [ref_obs]
        if args.inject_oracle_conflict:
            refs.append(
                Observation(
                    oracle_id="mock-conflicting-oracle",
                    outcome="reject" if ref_obs.outcome == "ok" else "ok",
                    value="__CONFLICT__",
                    error_category="synthetic_conflict",
                )
            )
        client = IsolatedWorkerClient(target_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=60.0)
        try:
            target_obs = execute_json_worker(client, target_id, raw)
        finally:
            client.close()
        verdict = arbitrate_oracles(target_obs, refs, mode="trace_equivalence")
        ref_ids = [r.oracle_id for r in refs]
    elif args.suite == "compress_pilot":
        reg = build_compress_registry(REPO_ROOT, kova_binary=resolved_kova)
        target_id = (
            ("kova-std-compress" if reg.has("kova-std-compress") else "python-stdlib-compress")
            if args.target == "auto"
            else args.target
        )
        target_desc = reg.get(target_id)
        assert target_desc.command is not None
        client = IsolatedWorkerClient(target_desc.command, mode="batch", timeout_s=2.0, startup_timeout_s=25.0)
        try:
            verdict = _evaluate_single_compress_request(
                raw, target_client=client, target_oracle_id=target_id
            )
        finally:
            client.close()
        if args.inject_oracle_conflict:
            verdict = arbitrate_oracles(
                Observation(target_id, "ok", value=b""),
                [
                    Observation("inproc-zlib-reference", "ok", value=b""),
                    Observation("mock-conflicting-oracle", "reject", error_category="synthetic_conflict"),
                ],
                mode="roundtrip_interop",
            )
        ref_ids = ["inproc-zlib-reference"]
    else:
        print(json.dumps({"status": "error", "error": f"unsupported suite: {args.suite}"}, indent=2))
        return 2

    print(
        json.dumps(
            {
                "suite": args.suite,
                "target_oracle": target_id,
                "verdict": verdict.verdict,
                "outcome": verdict.outcome,
                "reason": verdict.reason,
                "reference_oracles": ref_ids,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    if verdict.verdict == "match":
        return 0
    if verdict.verdict == "mismatch":
        return 1
    return 2


def cmd_replay(args: argparse.Namespace) -> int:
    bundle = load_failure_bundle(Path(args.bundle))
    kova_bin = Path(args.toolchain) if args.toolchain else None
    replayers = {
        "json_pilot": replay_json_failure_bundle,
        "std_sql": SQL_SUITE.replay,
        "std_web": WEB_RUNTIME_SUITE.replay if SDK_TARGET in bundle.oracles else WEB_SUITE.replay,
        "collections_pilot": replay_collections_failure_bundle,
        "compress_pilot": replay_compress_failure_bundle,
        "bytes_encoding_hash": replay_bytes_failure_bundle,
        "unicode_text": replay_unicode_failure_bundle,
        "math_ieee754": replay_math_failure_bundle,
        "crypto_wycheproof": replay_crypto_failure_bundle,
        "regex_linear": replay_regex_failure_bundle,
        "url_path": replay_url_path_failure_bundle,
        "time_semver": replay_time_semver_failure_bundle,
        "csv_toml_yaml": replay_csv_toml_yaml_failure_bundle,
        "json_schema": replay_json_schema_failure_bundle,
        "http_wire": replay_http_wire_failure_bundle,
        "cache_io_fs": replay_cache_io_fs_failure_bundle,
        "kovasmith_scalar": replay_kovasmith_scalar_failure_bundle,
        "kovasmith_negative": replay_kovasmith_negative_failure_bundle,
        "kovasmith_poly_agg": replay_kovasmith_poly_agg_failure_bundle,
        "kovasmith_lifecycle": replay_kovasmith_lifecycle_failure_bundle,
        "kovasmith_backends": replay_kovasmith_backends_failure_bundle,
        "kovasmith_emi": replay_kovasmith_emi_failure_bundle,
        "kovasmith_build_cas": replay_kovasmith_build_cas_failure_bundle,
        "kovasmith_toolchain_compat": replay_kovasmith_toolchain_compat_failure_bundle,
    }
    replay_fn = replayers.get(bundle.suite)
    if replay_fn is None:
        print(json.dumps({"status": "error", "error": f"unsupported bundle suite: {bundle.suite}"}))
        return 2

    verdict = replay_fn(
        REPO_ROOT, bundle, fault_mode=args.fault_mode, kova_binary=kova_bin
    )
    replayed_sig = (
        compute_failure_signature(bundle.suite, verdict.verdict, verdict.outcome, verdict.reason or "")
        if verdict.verdict != "match"
        else None
    )
    reproduced = replayed_sig == bundle.signature
    print(
        json.dumps(
            {
                "bundle_id": bundle.bundle_id,
                "suite": bundle.suite,
                "expected_signature": bundle.signature,
                "replayed_signature": replayed_sig,
                "replayed_verdict": verdict.verdict,
                "replayed_outcome": verdict.outcome,
                "replayed_reason": verdict.reason,
                "reproduced": reproduced,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    if verdict.verdict == "match":
        return 0
    return 1 if reproduced else 2


def cmd_audit_targets(args: argparse.Namespace) -> int:
    kova_bin = Path(args.toolchain) if args.toolchain else None
    try:
        desc, _ = resolve_build_descriptor(
            channel="nightly", kova_binary=kova_bin, repo_root=REPO_ROOT, require_binary=args.require_kova
        )
        sdk_root = find_kova_sdk_root(Path(desc.binary_path)) if desc.binary_path else None
        if args.require_kova and sdk_root is None:
            raise FileNotFoundError("Kova SDK std directory not found")
        summary = load_and_audit_target_matrix(Path(args.manifest), kova_sdk_root=sdk_root)
    except (OSError, ValueError, RuntimeError) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, indent=2))
        return 1
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


def cmd_audit_ecosystem(args: argparse.Namespace) -> int:
    try:
        summary = audit_ecosystem_registry(
            REPO_ROOT,
            manifest_path=Path(args.manifest),
            sdk_version=args.sdk_version,
            driver_tck_report_path=args.driver_tck_report,
            driver_tck_record_path=args.driver_tck_record,
        )
    except Exception as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, indent=2, ensure_ascii=False))
        return 1
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0 if summary["status"] == "ok" else 1


def cmd_run_driver_tck(args: argparse.Namespace) -> int:
    try:
        compiler = args.toolchain or shutil.which("kova")
        if compiler is None:
            raise FileNotFoundError("Kova compiler required for driver-tck")
        return run_pinned_driver_tck(
            REPO_ROOT, checkout=args.checkout, run_dir=args.run_dir, record_path=args.record_out,
            compiler=Path(compiler), protocol=args.protocol, driver_target=args.driver_target,
        )
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, indent=2))
        return 1


def cmd_audit_kovasmith(args: argparse.Namespace) -> int:
    try:
        summary = audit_kovasmith_model_and_matrix(REPO_ROOT)
    except Exception as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, indent=2, ensure_ascii=False))
        return 1
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


def cmd_evaluate_kovasmith(args: argparse.Namespace) -> int:
    kova_bin = Path(args.toolchain) if args.toolchain else None
    desc, _ = resolve_build_descriptor(
        channel="nightly", kova_binary=kova_bin, repo_root=REPO_ROOT, require_binary=args.require_kova
    )
    resolved_kova = Path(desc.binary_path) if desc.binary_path else kova_bin
    report = evaluate_kovasmith_v1(
        REPO_ROOT,
        seed=args.seed,
        sample_size=args.sample_size,
        kova_binary=resolved_kova,
        use_node_oracle=args.use_node,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["status"] == "ok" else 1


def cmd_evaluate_pilots(args: argparse.Namespace) -> int:
    kova_bin = Path(args.toolchain) if args.toolchain else None
    desc, _ = resolve_build_descriptor(
        channel="nightly", kova_binary=kova_bin, repo_root=REPO_ROOT, require_binary=args.require_kova
    )
    resolved_kova = Path(desc.binary_path) if desc.binary_path else kova_bin
    report = evaluate_three_pilots(
        REPO_ROOT,
        seed=args.seed,
        budget=args.budget,
        kova_binary=resolved_kova,
        use_node_oracle=args.use_node,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["status"] == "ok" else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vld",
        description="Kova independent black-box validation & differential testing CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_probe = sub.add_parser("probe", help="Probe toolchain binary, digest, and environment lock")
    p_probe.add_argument("--channel", default="nightly")
    p_probe.add_argument("--toolchain", default=None)
    p_probe.add_argument("--expected-digest", default=None)
    p_probe.add_argument("--require-kova", action="store_true")
    p_probe.set_defaults(func=cmd_probe)

    p_val = sub.add_parser("validate-fixtures", help="Validate VLD-F02 positive and negative typed case fixtures")
    p_val.add_argument("--valid", default=str(REPO_ROOT / "suites" / "fixtures" / "typed_cases_valid.json"))
    p_val.add_argument("--invalid", default=str(REPO_ROOT / "suites" / "fixtures" / "typed_cases_invalid.json"))
    p_val.set_defaults(func=cmd_validate_fixtures)

    for cmd_name, mode in (("run", "corpus"), ("fuzz", "fuzz")):
        p = sub.add_parser(cmd_name, help=f"Execute validation suite in {mode} mode")
        p.add_argument("--suite", default="json_pilot")
        p.add_argument("--target", default="auto")
        p.add_argument("--workers", type=int, default=1)
        p.add_argument("--channel", default="nightly")
        p.add_argument("--toolchain", default=None)
        p.add_argument("--sdk-root", type=Path, help="SDK root for a std.web runtime-only run")
        p.add_argument("--require-kova", action="store_true", help="Fail unless the suite executes a Kova target")
        p.add_argument("--seed", type=int, default=42)
        p.add_argument("--budget", type=int, default=50)
        p.add_argument("--fault-mode", default="none")
        p.add_argument("--bundle-dir", default=None)
        p.add_argument("--receipt-out", type=Path)
        p.add_argument("--receipt-record-out", type=Path, help="Write the receipt digest to a trusted run record")
        if mode == "corpus":
            p.add_argument("--driver-tck-report", type=Path, help="Ingest HTTP driver-tck results into VLD-S14")
            p.add_argument("--driver-tck-record", type=Path, help="Trusted producer record for the HTTP run")
            p.add_argument("--require-driver-tck", action="store_true", help="Require all pinned HTTP driver-tck scenarios")
        else:
            p.set_defaults(driver_tck_report=None, driver_tck_record=None, require_driver_tck=False)
        p.add_argument("--use-node", action="store_true")
        p.set_defaults(func=lambda a, m=mode: cmd_run_or_fuzz(a, mode=m))

    p_cmp = sub.add_parser("compare", help="Run multi-oracle differential comparison for a single input")
    p_cmp.add_argument("--suite", default="json_pilot")
    p_cmp.add_argument("--input", default="{}")
    p_cmp.add_argument("--input-hex", default=None)
    p_cmp.add_argument("--target", default="auto")
    p_cmp.add_argument("--toolchain", default=None)
    p_cmp.add_argument("--inject-oracle-conflict", action="store_true")
    p_cmp.set_defaults(func=cmd_compare)

    p_rep = sub.add_parser("replay", help="Replay a recorded FailureBundle JSON file")
    p_rep.add_argument("--bundle", required=True)
    p_rep.add_argument("--toolchain", default=None)
    p_rep.add_argument("--fault-mode", default="none")
    p_rep.set_defaults(func=cmd_replay)

    p_rcpt = sub.add_parser("verify-receipt", help="Verify a tamper-evident ExecutionReceipt JSON file")
    p_rcpt.add_argument("--receipt", required=True)
    p_rcpt.add_argument("--trusted-run-record", type=Path, required=True, help="Read the expected digest from a trusted run record")
    p_rcpt.set_defaults(func=cmd_verify_receipt)

    p_aud = sub.add_parser("audit-targets", help="Audit VLD-S01 stdlib, x/* and external ecosystem target matrix")
    p_aud.add_argument("--manifest", default=str(REPO_ROOT / "manifests" / "stdlib_target_matrix.v1.json"))
    p_aud.add_argument("--toolchain", default=None)
    p_aud.add_argument("--require-kova", action="store_true")
    p_aud.set_defaults(func=cmd_audit_targets)

    p_eco = sub.add_parser(
        "audit-ecosystem",
        help="Audit VLD-S16 ecosystem suite registration, public-SDK boundary, and driver-tck report interop",
    )
    p_eco.add_argument("--manifest", default=str(REPO_ROOT / "manifests" / "ecosystem_suite_registry.v1.json"))
    p_eco.add_argument("--sdk-version", default=DEFAULT_PINNED_SDK_VERSION)
    p_eco.add_argument("--driver-tck-report", type=Path, help="Ingest a report from an external TCK run")
    p_eco.add_argument("--driver-tck-record", type=Path, help="Trusted producer record for the external run")
    p_eco.set_defaults(func=cmd_audit_ecosystem)

    p_tck = sub.add_parser("run-driver-tck", help="Run the pinned driver TCK and capture its producer record")
    p_tck.add_argument("--checkout", type=Path, required=True)
    p_tck.add_argument("--run-dir", type=Path, required=True)
    p_tck.add_argument("--record-out", type=Path, required=True)
    p_tck.add_argument("--toolchain", type=Path)
    p_tck.add_argument("--protocol", default="http")
    p_tck.add_argument("--driver-target", default="keel-x")
    p_tck.set_defaults(func=cmd_run_driver_tck)

    p_ks = sub.add_parser(
        "audit-kovasmith",
        help="Audit VLD-C01 KovaSmith Program Model v1, support matrix, legality checker, and reference defect self-tests",
    )
    p_ks.set_defaults(func=cmd_audit_kovasmith)

    p_ev = sub.add_parser("evaluate-pilots", help="Run VLD-S17 three-pilot baseline, mutation score & replay evaluation")
    p_ev.add_argument("--seed", type=int, default=42)
    p_ev.add_argument("--budget", type=int, default=20)
    p_ev.add_argument("--toolchain", default=None)
    p_ev.add_argument("--require-kova", action="store_true")
    p_ev.add_argument("--use-node", action="store_true")
    p_ev.set_defaults(func=cmd_evaluate_pilots)

    p_ksev = sub.add_parser(
        "evaluate-kovasmith",
        help="Run VLD-C11 KovaSmith distribution, EMI soundness, oracle independence & 8-suite mutation study",
    )
    p_ksev.add_argument("--seed", type=int, default=42)
    p_ksev.add_argument("--sample-size", type=int, default=36)
    p_ksev.add_argument("--toolchain", default=None)
    p_ksev.add_argument("--require-kova", action="store_true")
    p_ksev.add_argument("--use-node", action="store_true")
    p_ksev.set_defaults(func=cmd_evaluate_kovasmith)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
