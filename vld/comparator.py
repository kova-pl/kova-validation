"""VLD-F06 (KOV-1077): Canonical Comparators & Oracle Disagreement Arbiter."""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass, replace
from typing import Any

COMPARATOR_MODE_ALIASES: dict[str, str] = {
    "exact": "exact",
    "exact_bytes": "exact",
    "trace_equivalence": "exact",
    "typed_structural": "typed_structural",
    "unordered": "unordered",
    "set_unordered": "unordered",
    "error_category": "error_category",
    "diagnostic_category": "error_category",
    "numeric_ulp": "numeric_ulp",
    "float_ulp": "numeric_ulp",
    "roundtrip_interop": "roundtrip_interop",
    "invariant_allowed_outcomes": "invariant_allowed_outcomes",
    "property_only": "invariant_allowed_outcomes",
}


@dataclass(frozen=True)
class Observation:
    oracle_id: str
    outcome: str  # ok | reject | trap | crash | timeout | resource_limit | unsupported | infra_error
    value: Any = None
    error_category: str | None = None
    duplicate_keys_seen: bool = False
    numeric_lexemes: tuple[str, ...] = ()
    detail: str | None = None

    @property
    def executed_on_target(self) -> bool:
        return self.outcome in ("ok", "reject", "trap", "crash", "resource_limit")


@dataclass(frozen=True)
class ComparisonVerdict:
    verdict: str  # match | mismatch | disputed | unsupported | infra_error
    outcome: str  # ok | oracle_disagreement | reject | unsupported | infra_error
    comparator_mode: str
    reason: str | None = None
    executed_on_target: bool = False


def _float_to_ordered_u64(val: float) -> int:
    bits = struct.unpack("!Q", struct.pack("!d", val))[0]
    if bits & (1 << 63):
        return (~bits) & ((1 << 64) - 1)
    return bits | (1 << 63)


def ulp_distance_f64(a: float, b: float) -> int:
    return abs(_float_to_ordered_u64(a) - _float_to_ordered_u64(b))


def compare_pair(
    left: Observation,
    right: Observation,
    *,
    mode: str,
    allowed_differences: tuple[str, ...] = (),
    max_ulp: int = 0,
    allowed_outcomes: tuple[str, ...] = (),
    compare_rejection_categories: bool = False,
) -> ComparisonVerdict:
    """Compare two oracle observations without silently dropping duplicate keys, error categories, or numeric precision."""
    verdict = _compare_pair(
        left, right, mode=mode, allowed_differences=allowed_differences,
        max_ulp=max_ulp, allowed_outcomes=allowed_outcomes,
        compare_rejection_categories=compare_rejection_categories,
    )
    return replace(verdict, executed_on_target=left.executed_on_target)


def _compare_pair(
    left: Observation,
    right: Observation,
    *,
    mode: str,
    allowed_differences: tuple[str, ...],
    max_ulp: int,
    allowed_outcomes: tuple[str, ...],
    compare_rejection_categories: bool,
) -> ComparisonVerdict:
    canonical_mode = COMPARATOR_MODE_ALIASES.get(mode)
    if canonical_mode is None:
        raise ValueError(f"unsupported comparator mode: {mode!r}")

    if left.outcome == "infra_error" or right.outcome == "infra_error":
        return ComparisonVerdict(
            verdict="infra_error",
            outcome="infra_error",
            comparator_mode=mode,
            reason=f"infra_error:{left.oracle_id}={left.outcome},{right.oracle_id}={right.outcome}",
        )
    if left.outcome == "unsupported" or right.outcome == "unsupported":
        return ComparisonVerdict(
            verdict="unsupported",
            outcome="unsupported",
            comparator_mode=mode,
            reason=f"unsupported:{left.oracle_id}={left.outcome},{right.oracle_id}={right.outcome}",
        )

    if canonical_mode == "invariant_allowed_outcomes":
        if left.outcome in allowed_outcomes and right.outcome in allowed_outcomes:
            return ComparisonVerdict("match", "ok", mode)
        return ComparisonVerdict(
            "mismatch",
            "reject",
            mode,
            reason=f"outcome_outside_allowed:{left.outcome},{right.outcome} not in {allowed_outcomes}",
        )

    if left.outcome != right.outcome:
        if (
            "duplicate_key_policy_explicit" in allowed_differences
            and (left.duplicate_keys_seen or right.duplicate_keys_seen)
            and {left.outcome, right.outcome} == {"ok", "reject"}
        ):
            return ComparisonVerdict(
                verdict="disputed",
                outcome="oracle_disagreement",
                comparator_mode=mode,
                reason="explicit_duplicate_key_policy_divergence",
            )
        return ComparisonVerdict(
            verdict="mismatch",
            outcome="reject",
            comparator_mode=mode,
            reason=f"outcome_divergence:{left.oracle_id}={left.outcome} vs {right.oracle_id}={right.outcome}",
        )

    if left.outcome != "ok":
        compare_categories = canonical_mode == "error_category" or (
            compare_rejection_categories and left.outcome == "reject"
        )
        if compare_categories and left.error_category != right.error_category:
            return ComparisonVerdict(
                verdict="mismatch",
                outcome="reject",
                comparator_mode=mode,
                reason=f"error_category_mismatch:{left.error_category} vs {right.error_category}",
            )
        return ComparisonVerdict("match", "ok", mode)

    if (
        left.duplicate_keys_seen != right.duplicate_keys_seen
        and "ignore_duplicate_key_flag" not in allowed_differences
    ):
        return ComparisonVerdict(
            verdict="mismatch",
            outcome="reject",
            comparator_mode=mode,
            reason=f"duplicate_key_flag_mismatch:{left.duplicate_keys_seen} vs {right.duplicate_keys_seen}",
        )

    if canonical_mode == "exact":
        if left.value == right.value and type(left.value) is type(right.value):
            return ComparisonVerdict("match", "ok", mode)
        return ComparisonVerdict(
            "mismatch",
            "reject",
            mode,
            reason=f"exact_mismatch:{left.value!r} vs {right.value!r}",
        )

    if canonical_mode == "typed_structural":
        if left.numeric_lexemes != right.numeric_lexemes and (
            left.numeric_lexemes or right.numeric_lexemes
        ):
            if "ignore_numeric_lexeme" not in allowed_differences:
                return ComparisonVerdict(
                    verdict="mismatch",
                    outcome="reject",
                    comparator_mode=mode,
                    reason=f"numeric_lexeme_mismatch:{left.numeric_lexemes} vs {right.numeric_lexemes}",
                )
        if _typed_equal(left.value, right.value):
            return ComparisonVerdict("match", "ok", mode)
        return ComparisonVerdict(
            "mismatch",
            "reject",
            mode,
            reason=f"typed_structural_mismatch:{left.value!r} vs {right.value!r}",
        )

    if canonical_mode == "unordered":
        if isinstance(left.value, list) and isinstance(right.value, list):
            if sorted(repr(x) for x in left.value) == sorted(repr(x) for x in right.value):
                return ComparisonVerdict("match", "ok", mode)
        return ComparisonVerdict(
            "mismatch",
            "reject",
            mode,
            reason=f"unordered_mismatch:{left.value!r} vs {right.value!r}",
        )

    if canonical_mode == "numeric_ulp":
        if not isinstance(left.value, (int, float)) or not isinstance(right.value, (int, float)):
            return ComparisonVerdict("mismatch", "reject", mode, reason="non_numeric_value")
        lf, rf = float(left.value), float(right.value)
        if math.isnan(lf) and math.isnan(rf):
            return ComparisonVerdict("match", "ok", mode)
        if math.isnan(lf) or math.isnan(rf):
            return ComparisonVerdict("mismatch", "reject", mode, reason="nan_mismatch")
        if lf == 0.0 and rf == 0.0:
            if math.copysign(1.0, lf) != math.copysign(1.0, rf):
                if "ignore_signed_zero" not in allowed_differences:
                    return ComparisonVerdict(
                        "mismatch", "reject", mode, reason="signed_zero_mismatch"
                    )
            return ComparisonVerdict("match", "ok", mode)
        dist = ulp_distance_f64(lf, rf)
        if dist <= max_ulp:
            return ComparisonVerdict("match", "ok", mode)
        return ComparisonVerdict(
            "mismatch", "reject", mode, reason=f"ulp_exceeded:{dist}>{max_ulp}"
        )

    if canonical_mode == "roundtrip_interop":
        if left.value == right.value:
            return ComparisonVerdict("match", "ok", mode)
        return ComparisonVerdict(
            "mismatch",
            "reject",
            mode,
            reason="roundtrip_payload_mismatch",
        )

    # error_category with ok outcomes
    if left.value == right.value:
        return ComparisonVerdict("match", "ok", mode)
    return ComparisonVerdict("mismatch", "reject", mode, reason="value_mismatch")


def arbitrate_oracles(
    target_obs: Observation,
    reference_observations: list[Observation],
    *,
    mode: str,
    allowed_differences: tuple[str, ...] = (),
    max_ulp: int = 0,
    allowed_outcomes: tuple[str, ...] = (),
    compare_rejection_categories: bool = False,
) -> ComparisonVerdict:
    """Arbitrate target observation against >= 1 reference oracles; flag oracle conflicts as disputed."""
    if not reference_observations:
        return ComparisonVerdict("infra_error", "infra_error", mode, reason="no_reference_oracles",
                                 executed_on_target=target_obs.executed_on_target)

    if len(reference_observations) >= 2:
        base_ref = reference_observations[0]
        for other_ref in reference_observations[1:]:
            ref_cmp = _compare_pair(
                base_ref,
                other_ref,
                mode=mode,
                allowed_differences=allowed_differences,
                max_ulp=max_ulp,
                allowed_outcomes=allowed_outcomes,
                compare_rejection_categories=compare_rejection_categories,
            )
            if ref_cmp.verdict != "match":
                return ComparisonVerdict(
                    verdict="disputed",
                    outcome="oracle_disagreement",
                    comparator_mode=mode,
                    reason=f"oracle_conflict:{base_ref.oracle_id}_vs_{other_ref.oracle_id}:{ref_cmp.reason}",
                    executed_on_target=target_obs.executed_on_target,
                )

    return compare_pair(
        target_obs,
        reference_observations[0],
        mode=mode,
        allowed_differences=allowed_differences,
        max_ulp=max_ulp,
        allowed_outcomes=allowed_outcomes,
        compare_rejection_categories=compare_rejection_categories,
    )


def _typed_equal(a: Any, b: Any) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, float):
        if math.isnan(a) and math.isnan(b):
            return True
        if a == 0.0 and b == 0.0:
            return math.copysign(1.0, a) == math.copysign(1.0, b)
        return a == b
    if isinstance(a, list):
        return len(a) == len(b) and all(_typed_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict):
        if list(a.keys()) != list(b.keys()):
            return False
        return all(_typed_equal(a[k], b[k]) for k in a)
    return a == b
