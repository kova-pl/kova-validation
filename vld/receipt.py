"""VLD-F10 (KOV-1081): Tamper-Evident Outcome & Execution Receipt Protocol."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

OUTCOME_RECEIPT_SCHEMA = "kova.vld.outcome.v1"
EXECUTION_RECEIPT_SCHEMA = "kova.vld.execution_receipt.v1"

VALID_OBSERVED_OUTCOMES = frozenset(
    {
        "Pass",
        "CompileReject",
        "RuntimeTrap",
        "Unsupported",
        "Inconclusive",
        "TamperDetected",
    }
)
def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class OutcomeReceipt:
    """Single-case outcome receipt strictly conforming to schemas/outcome_receipt.v1.schema.json."""

    case_id: str
    observed_outcome: str
    verdict_matched: bool
    toolchain_lock_sha256: str
    cache_namespace: str
    executed_on_target: bool
    observed_diag_code: str | None = None
    observed_diag_tier: str = "D3"
    rejection_reason: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.executed_on_target, bool):
            raise ValueError("executed_on_target must be a boolean")
        if self.observed_outcome not in VALID_OBSERVED_OUTCOMES:
            raise ValueError(f"invalid observed_outcome: {self.observed_outcome!r}")
        if len(self.toolchain_lock_sha256) != 64 or not all(
            c in "0123456789abcdef" for c in self.toolchain_lock_sha256
        ):
            raise ValueError(f"invalid 64-hex toolchain_lock_sha256: {self.toolchain_lock_sha256!r}")
        if not self.cache_namespace or self.cache_namespace in (".keel-cache", ".keel-cache/main"):
            raise ValueError(f"unisolated cache_namespace forbidden in receipt: {self.cache_namespace!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": OUTCOME_RECEIPT_SCHEMA,
            "case_id": self.case_id,
            "observed_outcome": self.observed_outcome,
            "observed_diag_code": self.observed_diag_code,
            "observed_diag_tier": self.observed_diag_tier,
            "verdict_matched": self.verdict_matched,
            "executed_on_target": self.executed_on_target,
            "rejection_reason": self.rejection_reason,
            "toolchain_lock_sha256": self.toolchain_lock_sha256,
            "cache_namespace": self.cache_namespace,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "OutcomeReceipt":
        allowed_keys = {
            "schema_version",
            "case_id",
            "observed_outcome",
            "observed_diag_code",
            "observed_diag_tier",
            "verdict_matched",
            "executed_on_target",
            "rejection_reason",
            "toolchain_lock_sha256",
            "cache_namespace",
        }
        extra = set(raw.keys()) - allowed_keys
        if extra:
            raise ValueError(f"unexpected additionalProperties in OutcomeReceipt: {sorted(extra)}")
        if raw.get("schema_version") != OUTCOME_RECEIPT_SCHEMA:
            raise ValueError(f"invalid OutcomeReceipt schema_version: {raw.get('schema_version')!r}")
        return cls(
            case_id=str(raw["case_id"]),
            observed_outcome=str(raw["observed_outcome"]),
            verdict_matched=bool(raw["verdict_matched"]),
            executed_on_target=raw["executed_on_target"],
            toolchain_lock_sha256=str(raw["toolchain_lock_sha256"]),
            cache_namespace=str(raw["cache_namespace"]),
            observed_diag_code=raw.get("observed_diag_code"),
            observed_diag_tier=str(raw.get("observed_diag_tier", "D3")),
            rejection_reason=raw.get("rejection_reason"),
        )


def compute_outcome_chain_sha256(outcomes: list[OutcomeReceipt]) -> str:
    """Compute a deterministic hash-chain digest over an ordered sequence of OutcomeReceipts."""
    acc = b"kova.vld.outcome_chain.v1"
    for item in outcomes:
        acc = hashlib.sha256(acc + b"|" + _canonical_json_bytes(item.to_dict())).digest()
    return acc.hex()


@dataclass(frozen=True)
class ExecutionReceipt:
    """Tamper-evident suite execution receipt binding toolchain lock, oracle lock, and per-case outcomes."""

    receipt_id: str
    suite: str
    mode: str
    target_oracle: str
    oracles_used: tuple[str, ...]
    oracle_lock_sha256: str
    toolchain_lock_sha256: str
    toolchain_digest: str | None
    validation_sha: str | None
    cache_namespace: str
    total_cases: int
    matched: int
    mismatched: int
    disputed: int
    inconclusive: int
    outcome_chain_sha256: str
    outcome_receipts: tuple[OutcomeReceipt, ...]
    failure_signatures: tuple[str, ...]
    receipt_sha256: str
    toolchain_version: str | None = None
    target_package: str | None = None
    platform_isolated_targets: tuple[dict[str, str], ...] = ()
    driver_tck: dict[str, Any] | None = None
    target_build: dict[str, str] | None = None
    target_runtime: dict[str, Any] | None = None
    provenance_kind: str | None = None

    @property
    def executed_cases(self) -> int:
        return sum(o.executed_on_target for o in self.outcome_receipts)

    def body_without_digest(self) -> dict[str, Any]:
        body = {
            "schema_version": EXECUTION_RECEIPT_SCHEMA,
            "receipt_id": self.receipt_id,
            "suite": self.suite,
            "mode": self.mode,
            "target_oracle": self.target_oracle,
            "oracles_used": list(self.oracles_used),
            "oracle_lock_sha256": self.oracle_lock_sha256,
            "toolchain_lock_sha256": self.toolchain_lock_sha256,
            "toolchain_digest": self.toolchain_digest,
            "toolchain_version": self.toolchain_version,
            "target_package": self.target_package,
            "validation_sha": self.validation_sha,
            "cache_namespace": self.cache_namespace,
            "total_cases": self.total_cases,
            "executed_cases": self.executed_cases,
            "matched": self.matched,
            "mismatched": self.mismatched,
            "disputed": self.disputed,
            "inconclusive": self.inconclusive,
            "outcome_chain_sha256": self.outcome_chain_sha256,
            "outcome_receipts": [r.to_dict() for r in self.outcome_receipts],
            "failure_signatures": list(self.failure_signatures),
        }
        if self.platform_isolated_targets:
            body["platform_isolated_targets"] = list(self.platform_isolated_targets)
        if self.driver_tck is not None:
            body["driver_tck"] = self.driver_tck
        if self.target_build is not None:
            body["target_build"] = self.target_build
        if self.target_runtime is not None:
            body["target_runtime"] = self.target_runtime
        if self.provenance_kind is not None:
            body["provenance_kind"] = self.provenance_kind
        return body

    def to_dict(self) -> dict[str, Any]:
        body = self.body_without_digest()
        body["receipt_sha256"] = self.receipt_sha256
        return body


def verdict_to_observed_outcome(verdict: str) -> str:
    if verdict == "match":
        return "Pass"
    if verdict == "mismatch":
        return "CompileReject"
    if verdict == "unsupported":
        return "Unsupported"
    return "Inconclusive"


def _validate_execution_provenance(raw: dict[str, Any]) -> None:
    kind = raw.get("provenance_kind")
    runtime = raw.get("target_runtime")
    if raw.get("suite") == "std_web" and kind != "sdk_runtime":
        raise ValueError("std_web requires sdk_runtime provenance, never compiler_compiled attestation")
    if kind == "sdk_runtime":
        if raw.get("target_build") is not None or any(
            raw.get(key) is not None for key in ("toolchain_digest", "toolchain_version")
        ):
            raise ValueError("sdk_runtime provenance cannot include compiler attestation")
        if not isinstance(runtime, dict) or runtime.get("kind") != "sdk_runtime":
            raise ValueError("sdk_runtime provenance requires target_runtime metadata")
        modules = runtime.get("module_sha256")
        if not isinstance(modules, dict) or not modules:
            raise ValueError("sdk_runtime provenance requires SDK module digests")
        digests = [runtime.get("node_sha256"), runtime.get("harness_sha256"), *modules.values()]
        if any(not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest) for digest in digests):
            raise ValueError("sdk_runtime provenance requires SHA-256 digests for Node, harness and SDK modules")
        if raw.get("suite") == "std_web":
            if raw.get("target_oracle") != "sdk-std-web":
                raise ValueError("std_web requires the sdk-std-web target")
            if set(modules) != {"esm_runtime.mjs", "host_async_runtime.mjs"}:
                raise ValueError("std_web requires both SDK ES2022 runtime module digests")
            if not re.fullmatch(r"v24\.\d+\.\d+", str(runtime.get("node_version", ""))):
                raise ValueError("std_web requires Node 24")
    elif kind == "compiler_compiled":
        if not raw.get("target_build") or not raw.get("toolchain_digest"):
            raise ValueError("compiler_compiled provenance requires compiler build attestation")
        if isinstance(runtime, dict) and runtime.get("kind") == "sdk_runtime":
            raise ValueError("SDK runtime execution cannot be compiler_compiled")
    elif kind is not None:
        raise ValueError(f"unknown execution provenance: {kind}")


def build_execution_receipt(
    *,
    suite: str,
    mode: str,
    target_oracle: str,
    oracles_used: tuple[str, ...],
    oracle_lock_manifest: dict[str, Any],
    toolchain_lock_sha256: str,
    toolchain_digest: str | None,
    validation_sha: str | None,
    cache_namespace: str,
    case_verdicts: list[tuple[str, str, str | None, bool]],
    toolchain_version: str | None = None,
    target_package: str | None = None,
    failure_signatures: tuple[str, ...] = (),
    platform_isolated_targets: tuple[dict[str, str], ...] = (),
    driver_tck: dict[str, Any] | None = None,
    target_build: dict[str, str] | None = None,
    target_runtime: dict[str, Any] | None = None,
) -> ExecutionReceipt:
    """Materialize and cryptographically seal an ExecutionReceipt from suite case verdicts."""
    outcomes: list[OutcomeReceipt] = []
    matched = 0
    mismatched = 0
    disputed = 0
    inconclusive = 0

    for case_id, verdict, reason, executed_on_target in case_verdicts:
        if verdict == "match":
            matched += 1
        elif verdict == "mismatch":
            mismatched += 1
        elif verdict == "disputed":
            disputed += 1
        else:
            inconclusive += 1

        if verdict == "disputed":
            reason = f"disputed:{reason or verdict}"
        outcomes.append(
            OutcomeReceipt(
                case_id=case_id,
                observed_outcome=verdict_to_observed_outcome(verdict),
                verdict_matched=(verdict == "match"),
                executed_on_target=executed_on_target,
                rejection_reason=None if verdict == "match" else (reason or verdict),
                toolchain_lock_sha256=toolchain_lock_sha256,
                cache_namespace=cache_namespace,
            )
        )

    chain_sha = compute_outcome_chain_sha256(outcomes)
    oracle_lock_sha = _sha256_hex(_canonical_json_bytes(oracle_lock_manifest))
    receipt_id = f"rcpt-{suite}-{mode}-{chain_sha[:12]}"

    provisional = ExecutionReceipt(
        receipt_id=receipt_id,
        suite=suite,
        mode=mode,
        target_oracle=target_oracle,
        oracles_used=oracles_used,
        oracle_lock_sha256=oracle_lock_sha,
        toolchain_lock_sha256=toolchain_lock_sha256,
        toolchain_digest=toolchain_digest,
        toolchain_version=toolchain_version,
        target_package=target_package or target_oracle,
        validation_sha=validation_sha,
        cache_namespace=cache_namespace,
        total_cases=len(outcomes),
        matched=matched,
        mismatched=mismatched,
        disputed=disputed,
        inconclusive=inconclusive,
        outcome_chain_sha256=chain_sha,
        outcome_receipts=tuple(outcomes),
        failure_signatures=failure_signatures,
        receipt_sha256="0" * 64,
        platform_isolated_targets=platform_isolated_targets,
        driver_tck=driver_tck,
        target_build=target_build,
        target_runtime=target_runtime,
        provenance_kind=(
            "sdk_runtime" if target_runtime is not None and target_runtime.get("kind") == "sdk_runtime"
            else "compiler_compiled" if target_build is not None else None
        ),
    )
    _validate_execution_provenance(provisional.body_without_digest())
    digest = _sha256_hex(_canonical_json_bytes(provisional.body_without_digest()))
    return ExecutionReceipt(
        **{**provisional.__dict__, "receipt_sha256": digest}
    )


def write_execution_receipt(receipt: ExecutionReceipt, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(receipt.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def verify_execution_receipt_dict(
    raw: dict[str, Any], *, expected_sha256: str | None = None,
) -> tuple[bool, str]:
    """Check receipt integrity and bind it to a trusted digest when supplied."""
    if raw.get("schema_version") != EXECUTION_RECEIPT_SCHEMA:
        return False, f"TamperDetected:invalid_schema_version:{raw.get('schema_version')!r}"

    claimed_sha = raw.get("receipt_sha256")
    if not isinstance(claimed_sha, str) or len(claimed_sha) != 64:
        return False, "TamperDetected:missing_or_malformed_receipt_sha256"

    try:
        outcomes = [OutcomeReceipt.from_dict(item) for item in raw.get("outcome_receipts", [])]
    except Exception as exc:
        return False, f"TamperDetected:invalid_outcome_receipt:{exc}"

    if len(outcomes) != raw.get("total_cases"):
        return False, "TamperDetected:total_cases_count_mismatch"

    executed = sum(o.executed_on_target for o in outcomes)
    if type(raw.get("executed_cases")) is not int or raw["executed_cases"] != executed:
        return False, "TamperDetected:executed_cases_count_mismatch"
    if executed == 0:
        return False, "TamperDetected:no_executed_cases"

    matched_actual = sum(1 for o in outcomes if o.verdict_matched)
    if matched_actual != raw.get("matched"):
        return False, "TamperDetected:matched_count_mismatch"

    total_other = (
        int(raw.get("mismatched", 0))
        + int(raw.get("disputed", 0))
        + int(raw.get("inconclusive", 0))
    )
    if matched_actual + total_other != len(outcomes):
        return False, "TamperDetected:verdict_accounting_mismatch"

    actual_chain_sha = compute_outcome_chain_sha256(outcomes)
    if actual_chain_sha != raw.get("outcome_chain_sha256"):
        return False, "TamperDetected:outcome_chain_sha256_mismatch"

    body = {k: v for k, v in raw.items() if k != "receipt_sha256"}
    actual_body_sha = _sha256_hex(_canonical_json_bytes(body))
    if actual_body_sha != claimed_sha:
        return False, "TamperDetected:receipt_sha256_mismatch"
    if expected_sha256 is not None and not hmac.compare_digest(actual_body_sha, expected_sha256):
        return False, "TamperDetected:trusted_run_digest_mismatch"

    try:
        _validate_execution_provenance(raw)
    except ValueError as exc:
        return False, f"TamperDetected:invalid_provenance:{exc}"

    return True, "ok"


def verify_execution_receipt_file(
    path: Path, *, expected_sha256: str | None = None,
) -> tuple[bool, str]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, f"TamperDetected:json_parse_error:{exc}"
    if not isinstance(raw, dict):
        return False, "TamperDetected:receipt_root_not_object"
    return verify_execution_receipt_dict(raw, expected_sha256=expected_sha256)
