"""VLD-F02 (KOV-1068): Case Model v1, 5-State Outcome Contract & D3 Diagnostic Validator."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

VALID_OUTCOMES = frozenset({"Pass", "CompileReject", "RuntimeTrap", "Unsupported", "Inconclusive"})
VALID_PHASES = frozenset({"parse", "sema", "hir_facts", "codegen", "runtime"})
VALID_DIAG_TIERS = frozenset(
    {"NONE", "D2_STRUCTURED_FACTS_COUNTEREXAMPLE", "D3_VERIFIED_MINIMAL_REPAIR_HINT"}
)


@dataclass(frozen=True)
class DiagnosticPayload:
    code: str
    violated_hir_fact: str
    counterexample: str
    verified_minimal_repair_hint: str

    def classify_tier(self) -> str:
        if not self.violated_hir_fact or not self.counterexample:
            return "D1_TERSE_CODE_ONLY"
        if not self.verified_minimal_repair_hint:
            return "D2_STRUCTURED_FACTS_COUNTEREXAMPLE"
        return "D3_VERIFIED_MINIMAL_REPAIR_HINT"


@dataclass(frozen=True)
class ValidationCase:
    case_id: str
    contract_id: str
    topic_id: str
    visibility: str
    paired_public_case_id: str | None
    required_capabilities: tuple[str, ...]
    expected_phase: str
    expected_outcome: str
    expected_diag_code: str | None
    required_diag_tier: str
    source_kova: str
    held_out_secret_markers: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "ValidationCase":
        vis = raw["visibility"]
        if vis not in ("public", "held_out"):
            raise ValueError(f"invalid visibility: {vis}")
        phase = raw["expected_phase"]
        if phase not in VALID_PHASES:
            raise ValueError(f"invalid expected_phase: {phase}")
        outcome = raw["expected_outcome"]
        if outcome not in VALID_OUTCOMES:
            raise ValueError(f"invalid expected_outcome: {outcome}")
        diag_tier = raw.get("required_diag_tier", "NONE")
        if diag_tier not in VALID_DIAG_TIERS:
            raise ValueError(f"invalid required_diag_tier: {diag_tier}")
        if outcome == "CompileReject" and not raw.get("expected_diag_code"):
            raise ValueError(f"CompileReject case {raw['case_id']} must specify expected_diag_code")
        if vis == "held_out" and not raw.get("held_out_secret_markers"):
            raise ValueError(f"held_out case {raw['case_id']} must specify held_out_secret_markers")
        return cls(
            case_id=raw["case_id"],
            contract_id=raw["contract_id"],
            topic_id=raw["topic_id"],
            visibility=vis,
            paired_public_case_id=raw.get("paired_public_case_id"),
            required_capabilities=tuple(raw["required_capabilities"]),
            expected_phase=phase,
            expected_outcome=outcome,
            expected_diag_code=raw.get("expected_diag_code"),
            required_diag_tier=diag_tier,
            source_kova=raw["source_kova"],
            held_out_secret_markers=tuple(raw.get("held_out_secret_markers", [])),
        )


def evaluate_outcome_contract(
    case: ValidationCase,
    *,
    available_capabilities: set[str],
    observed_outcome: str,
    diagnostic: DiagnosticPayload | None,
    toolchain_lock_sha256: str,
    cache_namespace: str,
) -> dict[str, Any]:
    """Enforces VLD-F02 fail-closed semantics: Unsupported never coerces to Pass, and D1 terse errors fail D3 gate."""
    missing_caps = [c for c in case.required_capabilities if c not in available_capabilities]
    if missing_caps:
        return {
            "schema_version": "kova.vld.outcome.v1",
            "case_id": case.case_id,
            "observed_outcome": "Unsupported",
            "observed_diag_code": None,
            "observed_diag_tier": "NONE",
            "verdict_matched": case.expected_outcome == "Unsupported",
            "rejection_reason": f"missing_capabilities:{','.join(missing_caps)}",
            "toolchain_lock_sha256": toolchain_lock_sha256,
            "cache_namespace": cache_namespace,
        }

    if observed_outcome not in VALID_OUTCOMES:
        raise ValueError(f"unknown observed_outcome: {observed_outcome}")

    obs_code = diagnostic.code if diagnostic else None
    obs_tier = diagnostic.classify_tier() if diagnostic else "NONE"
    rejection_reason: str | None = None
    matched = observed_outcome == case.expected_outcome

    if not matched:
        rejection_reason = f"outcome_mismatch:expected={case.expected_outcome},observed={observed_outcome}"
    elif case.expected_outcome == "CompileReject":
        if obs_code != case.expected_diag_code:
            matched = False
            rejection_reason = f"diag_code_mismatch:expected={case.expected_diag_code},observed={obs_code}"
        elif case.required_diag_tier == "D3_VERIFIED_MINIMAL_REPAIR_HINT" and obs_tier != "D3_VERIFIED_MINIMAL_REPAIR_HINT":
            matched = False
            rejection_reason = f"diag_tier_insufficient:required=D3,observed={obs_tier}"
        elif case.required_diag_tier == "D2_STRUCTURED_FACTS_COUNTEREXAMPLE" and obs_tier == "D1_TERSE_CODE_ONLY":
            matched = False
            rejection_reason = "diag_tier_insufficient:required=D2,observed=D1_TERSE_CODE_ONLY"

    return {
        "schema_version": "kova.vld.outcome.v1",
        "case_id": case.case_id,
        "observed_outcome": observed_outcome,
        "observed_diag_code": obs_code,
        "observed_diag_tier": obs_tier,
        "verdict_matched": matched,
        "rejection_reason": rejection_reason,
        "toolchain_lock_sha256": toolchain_lock_sha256,
        "cache_namespace": cache_namespace,
    }
