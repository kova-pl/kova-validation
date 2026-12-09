"""VLD-S16 (KOV-1108): Ecosystem Repository Suite Registration, Public-SDK Boundary & Driver-TCK Interop."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

from vld.comparator import ComparisonVerdict, Observation, arbitrate_oracles
from vld.corpus import CorpusCAS
from vld.generator import DecisionLog, GeneratedCase, SplitMix64
from vld.oracle import (
    OracleDescriptor,
    OracleRegistry,
    execute_json_worker,
    resolve_kova_binary,
)
from vld.replay import (
    FAILURE_BUNDLE_SCHEMA,
    FailureBundle,
    compute_failure_signature,
    delta_minimize_bytes,
)
from vld.suites.json_pilot import PilotRunReport
from vld.suites.json_schema import SchemaEngineError, evaluate_draft2020_12_offline
from vld.suites.time_semver import _before_upper, _parse_semver_range_intervals, parse_semver2
from vld.worker import IsolatedWorkerClient

ECOSYSTEM_SQL_PILOT_SUITE_ID = "eco.kova_data.sql_wire_pilot"
ECOSYSTEM_SQL_CONTRACT_ID = "contract.eco.kova_data.sql_quote_bind.v1"
DEFAULT_PINNED_SDK_VERSION = "0.4.5"


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def normalize_kova_sdk_version(raw_version: str) -> str:
    """Normalize a Kova release or nightly toolchain version (e.g. `v0.4.5-nightly.20261209`) to its SemVer SDK core."""
    s = raw_version.strip()
    if s.startswith("v"):
        s = s[1:]
    ver = parse_semver2(s)
    if ver is None:
        return raw_version.strip()
    if ver.prerelease.startswith("nightly"):
        return f"{ver.major}.{ver.minor}.{ver.patch}"
    return ver.without_build().to_str()


def semver_satisfies_range(version_str: str, range_expr: str) -> bool:
    """Return True iff `version_str` satisfies `range_expr` under strict SemVer 2.0.0 interval semantics."""
    ver = parse_semver2(version_str)
    if ver is None:
        return False
    intervals = _parse_semver_range_intervals(range_expr)
    if intervals is None:
        return False
    return any(ver.compare(lo) >= 0 and _before_upper(ver, up) for lo, up in intervals)


def audit_public_sdk_boundary(
    source_text: str,
    forbidden_prefixes: tuple[str, ...] | list[str] = (
        "std.internal",
        "compiler.",
        "rt.private",
        "../kova",
    ),
) -> list[str]:
    """Scan Kova ecosystem harness/adapter source for forbidden private compiler/runtime references."""
    violations: list[str] = []
    for lineno, raw_line in enumerate(source_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        code_part = stripped.split("//", 1)[0]
        for prefix in forbidden_prefixes:
            if prefix in code_part:
                violations.append(f"line {lineno}: forbidden non-public SDK reference {prefix!r} in {code_part.strip()!r}")
        if code_part.startswith("import "):
            imp_target = code_part[len("import ") :].strip()
            root_pkg = re.split(r"[.\s{]", imp_target, maxsplit=1)[0]
            if root_pkg not in ("std", "x"):
                violations.append(
                    f"line {lineno}: non-public root package {root_pkg!r} imported ({code_part.strip()!r})"
                )
    return violations


def validate_ecosystem_registry_dict(
    repo_root: Path,
    registry_dict: dict[str, Any],
) -> None:
    """Validate an ecosystem suite registration manifest against Draft 2020-12 schema and SemVer invariants."""
    schema_path = repo_root / "schemas" / "ecosystem_suite_registration.v1.schema.json"
    schema_text = schema_path.read_text(encoding="utf-8")
    inst_text = json.dumps(registry_dict, ensure_ascii=False)
    try:
        valid = evaluate_draft2020_12_offline(schema_text, inst_text, {})
    except SchemaEngineError as exc:
        raise ValueError(f"ecosystem registry schema error: {exc.category}") from exc
    if not valid:
        raise ValueError("ecosystem registry manifest failed Draft 2020-12 schema validation")

    seen_ids: set[str] = set()
    for entry in registry_dict.get("suites", []):
        sid = entry["suite_id"]
        if sid in seen_ids:
            raise ValueError(f"duplicate ecosystem suite_id: {sid!r}")
        seen_ids.add(sid)
        if parse_semver2(entry["artifact_version"]) is None:
            raise ValueError(f"invalid SemVer artifact_version on {sid}: {entry['artifact_version']!r}")
        if parse_semver2(entry["adapter_version"]) is None:
            raise ValueError(f"invalid SemVer adapter_version on {sid}: {entry['adapter_version']!r}")
        if _parse_semver_range_intervals(entry["kova_sdk_range"]) is None:
            raise ValueError(f"invalid SemVer kova_sdk_range on {sid}: {entry['kova_sdk_range']!r}")
        if entry["status"] == "revoked" and not entry.get("revocation_reason"):
            raise ValueError(f"revoked ecosystem suite {sid!r} must record a non-empty revocation_reason")


def load_ecosystem_registry(
    repo_root: Path,
    *,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    path = manifest_path or (repo_root / "manifests" / "ecosystem_suite_registry.v1.json")
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    validate_ecosystem_registry_dict(repo_root, data)
    return data


def register_ecosystem_suite(
    repo_root: Path,
    registry_dict: dict[str, Any],
    new_suite: dict[str, Any],
) -> dict[str, Any]:
    """Return a validated copy of `registry_dict` with `new_suite` registered."""
    updated = copy.deepcopy(registry_dict)
    updated.setdefault("suites", []).append(copy.deepcopy(new_suite))
    validate_ecosystem_registry_dict(repo_root, updated)
    return updated


def revoke_ecosystem_suite(
    repo_root: Path,
    registry_dict: dict[str, Any],
    suite_id: str,
    *,
    reason: str,
) -> dict[str, Any]:
    """Return a validated copy of `registry_dict` with `suite_id` transitioned to `revoked`."""
    if not reason or not reason.strip():
        raise ValueError("revocation reason must be non-empty")
    updated = copy.deepcopy(registry_dict)
    matched = False
    for entry in updated.get("suites", []):
        if entry.get("suite_id") == suite_id:
            entry["status"] = "revoked"
            entry["revocation_reason"] = reason.strip()
            matched = True
            break
    if not matched:
        raise KeyError(f"unknown ecosystem suite_id: {suite_id!r}")
    validate_ecosystem_registry_dict(repo_root, updated)
    return updated


def attribute_regression_owner(
    suspected_layer: str,
    registry_dict: dict[str, Any],
) -> str:
    """Route a TCK or ecosystem failure's `suspected_layer` to its owning repository."""
    layer = suspected_layer.strip()
    if layer.startswith(("std.", "rt.", "compiler.", "builtin.")):
        return "kova-pl/kova"
    if layer.startswith(("wire_twin.", "tck.", "harness.")):
        return "kova-pl/driver-tck"

    # Prefer primary package-owning repositories (optional_adapter / delegated_owner_repo)
    best_owner: str | None = None
    best_len = -1
    for preferred_modes in (("optional_adapter", "delegated_owner_repo"), ("tck_report_ingest",)):
        for entry in registry_dict.get("suites", []):
            if entry.get("execution_mode") not in preferred_modes:
                continue
            for pkg in entry.get("owned_packages", []):
                if layer == pkg or layer.startswith(pkg + "."):
                    if len(pkg) > best_len:
                        best_len = len(pkg)
                        best_owner = str(entry["regression_owner_repo"])
        if best_owner is not None:
            return best_owner
    return "kova-pl/kova-validation"


def ingest_driver_tck_report(
    repo_root: Path,
    report_dict: dict[str, Any],
    *,
    registry_dict: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate an external `kova-pl/driver-tck` report v1.0 and attribute regressions without test migration."""
    reg = registry_dict if registry_dict is not None else load_ecosystem_registry(repo_root)
    schema_path = repo_root / "suites" / "ecosystem_tck" / "driver_tck_report.v1.schema.json"
    schema_text = schema_path.read_text(encoding="utf-8")
    inst_text = json.dumps(report_dict, ensure_ascii=False)
    try:
        valid = evaluate_draft2020_12_offline(schema_text, inst_text, {})
    except SchemaEngineError as exc:
        raise ValueError(f"driver-tck report schema error: {exc.category}") from exc
    if not valid:
        raise ValueError("driver-tck report failed Draft 2020-12 schema validation")

    scenarios = list(report_dict.get("scenarios", []))
    summary = report_dict["summary"]
    counts = {"passed": 0, "failed": 0, "skipped": 0}
    for sc in scenarios:
        st = sc["status"]
        counts[st] = counts.get(st, 0) + 1
    if (
        counts["passed"] != summary["passed"]
        or counts["failed"] != summary["failed"]
        or counts["skipped"] != summary["skipped"]
    ):
        raise ValueError(
            f"driver-tck summary mismatch: declared={summary}, observed={counts}"
        )

    attributed_failures: list[dict[str, Any]] = []
    owners_hit: dict[str, int] = {}
    for sc in scenarios:
        if sc["status"] != "failed":
            continue
        owner_repo = attribute_regression_owner(sc["suspected_layer"], reg)
        owners_hit[owner_repo] = owners_hit.get(owner_repo, 0) + 1
        attributed_failures.append(
            {
                "scenario_id": sc["scenario_id"],
                "protocol": sc["protocol"],
                "tier": sc["tier"],
                "failure_kind": sc["failure_kind"],
                "suspected_layer": sc["suspected_layer"],
                "owner_repository": owner_repo,
                "repro_cmd": sc["repro_cmd"],
            }
        )

    return {
        "schema_valid": True,
        "run_id": report_dict["run_id"],
        "driver_target": report_dict["driver_target"],
        "exit_code": report_dict["exit_code"],
        "summary": dict(summary),
        "attributed_failures": attributed_failures,
        "failures_by_owner": owners_hit,
    }


def audit_ecosystem_registry(
    repo_root: Path,
    *,
    manifest_path: Path | None = None,
    sdk_version: str = DEFAULT_PINNED_SDK_VERSION,
) -> dict[str, Any]:
    """Audit ecosystem registry schema, public-SDK boundary, SemVer locks, and driver-tck report interop."""
    reg = load_ecosystem_registry(repo_root, manifest_path=manifest_path)
    normalized_sdk = normalize_kova_sdk_version(sdk_version)
    forbidden = tuple(reg["policy"]["forbidden_private_prefixes"])
    harness_path = repo_root / "vld" / "workers" / "kova_eco_sql_pilot_harness.kova"
    violations = audit_public_sdk_boundary(harness_path.read_text(encoding="utf-8"), forbidden)
    if violations:
        raise ValueError(f"public-SDK boundary violation in {harness_path.name}: {violations}")

    active_ids: list[str] = []
    revoked_ids: list[str] = []
    incompatible: list[str] = []
    for entry in reg["suites"]:
        sid = entry["suite_id"]
        if entry["status"] == "revoked":
            revoked_ids.append(sid)
            continue
        active_ids.append(sid)
        if not semver_satisfies_range(normalized_sdk, entry["kova_sdk_range"]):
            incompatible.append(f"{sid} requires {entry['kova_sdk_range']}, got {normalized_sdk}")
    if incompatible:
        raise ValueError(f"SDK version incompatibility: {incompatible}")

    samples_path = repo_root / "suites" / "ecosystem_tck" / "sample_driver_tck_reports.json"
    samples = json.loads(samples_path.read_text(encoding="utf-8"))
    pass_ingest = ingest_driver_tck_report(repo_root, samples["passing_report"], registry_dict=reg)
    fail_ingest = ingest_driver_tck_report(repo_root, samples["failing_multi_layer_report"], registry_dict=reg)

    return {
        "status": "ok",
        "schema_version": reg["schema_version"],
        "sdk_version_checked": normalized_sdk,
        "public_sdk_only": True,
        "no_tck_migration_duplication": True,
        "active_suites": active_ids,
        "revoked_suites": revoked_ids,
        "public_sdk_boundary_violations": 0,
        "driver_tck_interop": {
            "passing_run_id": pass_ingest["run_id"],
            "failing_run_id": fail_ingest["run_id"],
            "attributed_owners": fail_ingest["failures_by_owner"],
        },
    }


def eval_pure_eco_sql_oracle(
    raw_req: bytes,
    *,
    oracle_id: str = "sql99-lexical-bind-spec",
    fault_mode: str = "none",
) -> Observation:
    """Clean-room SQL-99 identifier quoting & positional `$N` lexical binding oracle."""
    try:
        req = json.loads(raw_req.decode("utf-8"))
        op = str(req["op"])
        sql = str(req.get("sql", ""))
        raw_params = req.get("params")
        if raw_params is None:
            params: list[str] = []
        elif isinstance(raw_params, list):
            params = [str(x) for x in raw_params]
        else:
            return Observation(oracle_id, "reject", error_category="bad_params")
    except Exception:
        return Observation(oracle_id, "reject", error_category="bad_request")

    if op == "quote_ident":
        if not sql or "\x00" in sql:
            return Observation(oracle_id, "reject", error_category="invalid_ident")
        escaped = sql.replace('"', '""')
        return Observation(oracle_id, "ok", value={"result": f'"{escaped}"'})

    if op == "bind_positional":
        if not sql or "\x00" in sql:
            return Observation(oracle_id, "reject", error_category="invalid_sql")
        out: list[str] = []
        i = 0
        n = len(sql)
        in_single = False
        in_double = False
        while i < n:
            ch = sql[i]
            if in_single:
                out.append(ch)
                if ch == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        out.append("'")
                        i += 2
                        continue
                    in_single = False
                i += 1
                continue
            if in_double:
                out.append(ch)
                if ch == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        out.append('"')
                        i += 2
                        continue
                    in_double = False
                i += 1
                continue
            if ch == "'":
                in_single = True
                out.append(ch)
                i += 1
                continue
            if ch == '"':
                in_double = True
                out.append(ch)
                i += 1
                continue
            if ch == "$" and i + 1 < n and sql[i + 1].isdigit():
                j = i + 1
                while j < n and sql[j].isdigit():
                    j += 1
                idx = int(sql[i + 1 : j], 10)
                if idx < 1 or idx > len(params):
                    return Observation(oracle_id, "reject", error_category="bind_arity_mismatch")
                pval = params[idx - 1]
                if "\x00" in pval:
                    return Observation(oracle_id, "reject", error_category="nul_in_param")
                if fault_mode == "unescaped_single_quote":
                    out.append(f"'{pval}'")
                else:
                    escaped_p = pval.replace("'", "''")
                    out.append(f"'{escaped_p}'")
                i = j
                continue
            out.append(ch)
            i += 1

        if in_single or in_double:
            return Observation(oracle_id, "reject", error_category="unclosed_sql_quote")
        return Observation(oracle_id, "ok", value={"result": "".join(out)})

    return Observation(oracle_id, "reject", error_category="unknown_op")


_SQL_TEMPLATES: tuple[tuple[str, int], ...] = (
    ("SELECT id, tag FROM items WHERE tag = $1", 1),
    ("SELECT '$1' AS lit, id FROM items WHERE tag = $1 AND owner = $2", 2),
    ("SELECT * FROM orders WHERE tenant_id = $1 AND status = $2", 2),
    ('SELECT "col""$1" FROM users WHERE username = $1', 1),
)
_PARAM_POOL: tuple[str, ...] = (
    "alpha",
    "O'Reilly",
    "admin' OR '1'='1",
    "$2_literal",
    "",
    "quote\"double",
)
_IDENT_POOL: tuple[str, ...] = (
    "users",
    'user"accounts"v2',
    "order_items_2026",
    'a""b',
)


def generate_eco_sql_case(
    seed: int,
    index: int,
    *,
    replay_decisions: list[int] | None = None,
) -> GeneratedCase:
    rng = SplitMix64(seed ^ ((index + 1) * 0x9E3779B97F4A7C15))
    log = DecisionLog.for_replay(replay_decisions) if replay_decisions is not None else DecisionLog()
    kind = log.draw(rng, 5)
    validity = "valid"
    if kind == 0:
        ident = _IDENT_POOL[log.draw(rng, len(_IDENT_POOL))]
        payload = {"op": "quote_ident", "sql": ident, "params": []}
    elif kind == 1:
        validity = "invalid"
        if log.draw(rng, 2) == 0:
            payload = {"op": "quote_ident", "sql": "", "params": []}
        else:
            payload = {
                "op": "bind_positional",
                "sql": "SELECT * FROM orders WHERE tenant_id = $1 AND status = $3",
                "params": ["t1", "open"],
            }
    else:
        tmpl, arity = _SQL_TEMPLATES[log.draw(rng, len(_SQL_TEMPLATES))]
        params = [_PARAM_POOL[log.draw(rng, len(_PARAM_POOL))] for _ in range(arity)]
        payload = {"op": "bind_positional", "sql": tmpl, "params": params}

    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return GeneratedCase(
        f"fuzz-ecosql-{seed}-{index}",
        seed,
        index,
        validity,
        raw,
        tuple(log.decisions),
    )


def build_ecosystem_tck_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    py_worker = repo_root / "vld" / "workers" / "python_eco_sql_pilot_worker.py"
    node_worker = repo_root / "vld" / "workers" / "node_eco_sql_pilot_worker.mjs"
    kova_worker = repo_root / "vld" / "workers" / "kova_eco_sql_pilot_worker.py"
    resolved_kova = resolve_kova_binary(kova_binary)

    if resolved_kova is not None and kova_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="kova-eco-sql-pilot",
                language="kova",
                version=f"kova:{resolved_kova.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-public-sdk-eco-sql-adapter",
                source_sha256=_file_sha256(kova_worker),
                command=(sys.executable, str(kova_worker), "--kova-bin", str(resolved_kova)),
            )
        )
    reg.register(
        OracleDescriptor(
            oracle_id="sql99-lexical-bind-spec",
            language="python",
            version="1.0.0",
            license="Apache-2.0 OR MIT",
            underlying_impl="kova-validation-sql99-spec",
            source_sha256=_file_sha256(Path(__file__)),
            command=None,
        )
    )
    reg.register(
        OracleDescriptor(
            oracle_id="python-sqlite3-sql-worker",
            language="python",
            version=f"cpython-sqlite3-{sys.version_info.major}.{sys.version_info.minor}",
            license="PSF-2.0",
            underlying_impl="sqlite3-c-engine-explain",
            source_sha256=_file_sha256(py_worker),
            command=(sys.executable, str(py_worker)),
        )
    )
    node_bin = shutil.which("node")
    if node_bin and node_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="node-sql-lexical-worker",
                language="javascript",
                version="node-v8-sql-lexical",
                license="MIT",
                underlying_impl="v8-js-sql-scanner",
                source_sha256=_file_sha256(node_worker),
                command=(node_bin, str(node_worker)),
            )
        )
    return reg


def _enforce_suite_registration_gate(
    repo_root: Path,
    *,
    suite_id: str = ECOSYSTEM_SQL_PILOT_SUITE_ID,
    registry_override: dict[str, Any] | None = None,
    sdk_version: str = DEFAULT_PINNED_SDK_VERSION,
) -> dict[str, Any]:
    reg = registry_override if registry_override is not None else load_ecosystem_registry(repo_root)
    if registry_override is not None:
        validate_ecosystem_registry_dict(repo_root, reg)
    normalized_sdk = normalize_kova_sdk_version(sdk_version)
    forbidden = tuple(reg["policy"]["forbidden_private_prefixes"])
    harness_path = repo_root / "vld" / "workers" / "kova_eco_sql_pilot_harness.kova"
    violations = audit_public_sdk_boundary(harness_path.read_text(encoding="utf-8"), forbidden)
    if violations:
        raise PermissionError(f"ecosystem suite {suite_id!r} violated public-SDK boundary: {violations}")

    for entry in reg["suites"]:
        if entry["suite_id"] == suite_id:
            if entry["status"] == "revoked":
                raise PermissionError(
                    f"ecosystem suite {suite_id!r} is revoked: {entry.get('revocation_reason', 'revoked')}"
                )
            if not semver_satisfies_range(normalized_sdk, entry["kova_sdk_range"]):
                raise PermissionError(
                    f"ecosystem suite {suite_id!r} requires SDK {entry['kova_sdk_range']}, got {normalized_sdk}"
                )
            return entry
    raise KeyError(f"ecosystem suite {suite_id!r} is not registered in manifest")


def evaluate_single_ecosystem_tck_case(
    raw_req: bytes,
    *,
    target_client: IsolatedWorkerClient,
    target_oracle_id: str,
    py_ref_client: IsolatedWorkerClient | None = None,
    node_client: IsolatedWorkerClient | None = None,
) -> ComparisonVerdict:
    target_obs = execute_json_worker(target_client, target_oracle_id, raw_req)
    refs = [eval_pure_eco_sql_oracle(raw_req, oracle_id="sql99-lexical-bind-spec")]
    if py_ref_client is not None:
        py_obs = execute_json_worker(py_ref_client, "python-sqlite3-sql-worker", raw_req)
        if py_obs.outcome != "infra_error":
            refs.append(py_obs)
    if node_client is not None:
        node_obs = execute_json_worker(node_client, "node-sql-lexical-worker", raw_req)
        if node_obs.outcome != "infra_error":
            refs.append(node_obs)
    return arbitrate_oracles(target_obs, refs, mode="typed_structural")


def run_ecosystem_tck_suite(
    repo_root: Path,
    *,
    mode: str = "corpus",
    target: str = "auto",
    kova_binary: Path | None = None,
    seed: int = 42,
    budget: int = 30,
    fault_mode: str = "none",
    toolchain_digest: str | None = None,
    use_node_oracle: bool = False,
    registry_override: dict[str, Any] | None = None,
    sdk_version: str = DEFAULT_PINNED_SDK_VERSION,
) -> PilotRunReport:
    suite_meta = _enforce_suite_registration_gate(
        repo_root,
        suite_id=ECOSYSTEM_SQL_PILOT_SUITE_ID,
        registry_override=registry_override,
        sdk_version=sdk_version,
    )
    contract_id = str(suite_meta.get("contract_version", ECOSYSTEM_SQL_CONTRACT_ID))

    reg = build_ecosystem_tck_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        ("kova-eco-sql-pilot" if reg.has("kova-eco-sql-pilot") else "python-sqlite3-sql-worker")
        if target == "auto"
        else target
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    target_cmd = list(target_desc.command)
    if fault_mode != "none":
        target_cmd.extend(["--fault-mode", fault_mode])

    target_client = IsolatedWorkerClient(target_cmd, mode="batch", timeout_s=3.0, startup_timeout_s=60.0)
    py_ref_client: IsolatedWorkerClient | None = None
    oracles_used = [target_id, "sql99-lexical-bind-spec"]
    if target_id != "python-sqlite3-sql-worker":
        py_desc = reg.get("python-sqlite3-sql-worker")
        assert py_desc.command is not None
        py_ref_client = IsolatedWorkerClient(py_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=15.0)
        oracles_used.append("python-sqlite3-sql-worker")

    node_client: IsolatedWorkerClient | None = None
    if use_node_oracle and reg.has("node-sql-lexical-worker"):
        node_desc = reg.get("node-sql-lexical-worker")
        assert node_desc.command is not None
        node_client = IsolatedWorkerClient(node_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=15.0)
        oracles_used.append("node-sql-lexical-worker")

    cases: list[tuple[str, bytes, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        raw_corpus: list[dict[str, Any]] = json.loads(
            (repo_root / "suites" / "ecosystem_tck" / "sql_pilot_corpus.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as cas_dir:
            cas = CorpusCAS(Path(cas_dir))
            for item in raw_corpus:
                req = json.dumps(item["request"], sort_keys=True, ensure_ascii=False).encode("utf-8")
                entry = cas.put_bytes(
                    req,
                    suite="ecosystem_tck",
                    case_id=item["case_id"],
                    validity="valid" if item.get("expected") == "ok" else "invalid",
                    provenance="eco_kova_data_sql_pilot_v1",
                    license_spdx="Apache-2.0 OR MIT",
                )
                cases.append((entry.case_id, cas.get_bytes(entry.sha256), None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            gc = generate_eco_sql_case(seed, idx)
            cases.append((gc.case_id, gc.raw_bytes, gc.seed, gc.decision_log))

    matched = 0
    mismatched = 0
    disputed = 0
    inconclusive = 0
    bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None]] = []

    def _classify(b: bytes) -> str | None:
        v = evaluate_single_ecosystem_tck_case(b, target_client=target_client, target_oracle_id=target_id)
        if v.verdict == "match":
            return None
        return compute_failure_signature("ecosystem_tck", v.verdict, v.outcome, v.reason or "")

    try:
        target_client.start()
        for case_id, req_bytes, case_seed, decision_log in cases:
            verdict = evaluate_single_ecosystem_tck_case(
                req_bytes,
                target_client=target_client,
                target_oracle_id=target_id,
                py_ref_client=py_ref_client,
                node_client=node_client,
            )
            case_verdicts.append((case_id, verdict.verdict, verdict.reason))
            if verdict.verdict == "match":
                matched += 1
            elif verdict.verdict == "mismatch":
                mismatched += 1
                sig = compute_failure_signature(
                    "ecosystem_tck", verdict.verdict, verdict.outcome, verdict.reason or ""
                )
                minimized = delta_minimize_bytes(req_bytes, _classify, target_signature=sig)
                if eval_pure_eco_sql_oracle(minimized).error_category == "bad_request":
                    minimized = req_bytes
                bundles.append(
                    FailureBundle(
                        schema_version=FAILURE_BUNDLE_SCHEMA,
                        bundle_id=f"fb-{case_id}-{sig[:8]}",
                        suite="ecosystem_tck",
                        case_id=case_id,
                        signature=sig,
                        verdict=verdict.verdict,
                        outcome=verdict.outcome,
                        reason=verdict.reason or "mismatch",
                        input_hex=minimized.hex(),
                        seed=case_seed,
                        decision_log=decision_log,
                        contract_id=contract_id,
                        toolchain_digest=toolchain_digest,
                        oracles=tuple(oracles_used),
                        replay_command="python3 -m vld replay --bundle <bundle_path>",
                    )
                )
            elif verdict.verdict == "disputed":
                disputed += 1
            else:
                inconclusive += 1
    finally:
        target_client.close()
        if py_ref_client is not None:
            py_ref_client.close()
        if node_client is not None:
            node_client.close()

    return PilotRunReport(
        suite="ecosystem_tck",
        mode=mode,
        target_oracle=target_id,
        total_cases=len(cases),
        matched=matched,
        mismatched=mismatched,
        disputed=disputed,
        inconclusive=inconclusive,
        oracles_used=tuple(oracles_used),
        failure_bundles=tuple(bundles),
        case_verdicts=tuple(case_verdicts),
        oracle_lock_manifest=reg.lock_manifest(),
    )


def replay_ecosystem_tck_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    reg = build_ecosystem_tck_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        "kova-eco-sql-pilot"
        if ("kova-eco-sql-pilot" in bundle.oracles and reg.has("kova-eco-sql-pilot"))
        else "python-sqlite3-sql-worker"
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    cmd = list(target_desc.command)
    if fault_mode != "none":
        cmd.extend(["--fault-mode", fault_mode])
    client = IsolatedWorkerClient(cmd, mode="batch", timeout_s=3.0, startup_timeout_s=60.0)
    try:
        return evaluate_single_ecosystem_tck_case(
            bytes.fromhex(bundle.input_hex), target_client=client, target_oracle_id=target_id
        )
    finally:
        client.close()
