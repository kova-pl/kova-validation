"""VLD-F09 (KOV-1080): Failure Bundle Recording, Offline Replay & Property-Preserving Minimizer."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

FAILURE_BUNDLE_SCHEMA = "kova.vld.failure_bundle.v1"


@dataclass(frozen=True)
class FailureBundle:
    schema_version: str
    bundle_id: str
    suite: str
    case_id: str
    signature: str
    verdict: str
    outcome: str
    reason: str
    input_hex: str
    seed: int | None
    decision_log: tuple[int, ...]
    contract_id: str
    toolchain_digest: str | None
    oracles: tuple[str, ...]
    replay_command: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "bundle_id": self.bundle_id,
            "suite": self.suite,
            "case_id": self.case_id,
            "signature": self.signature,
            "verdict": self.verdict,
            "outcome": self.outcome,
            "reason": self.reason,
            "input_hex": self.input_hex,
            "seed": self.seed,
            "decision_log": list(self.decision_log),
            "contract_id": self.contract_id,
            "toolchain_digest": self.toolchain_digest,
            "oracles": list(self.oracles),
            "replay_command": self.replay_command,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "FailureBundle":
        if raw.get("schema_version") != FAILURE_BUNDLE_SCHEMA:
            raise ValueError(f"unsupported failure bundle schema: {raw.get('schema_version')!r}")
        return cls(
            schema_version=raw["schema_version"],
            bundle_id=raw["bundle_id"],
            suite=raw["suite"],
            case_id=raw["case_id"],
            signature=raw["signature"],
            verdict=raw["verdict"],
            outcome=raw["outcome"],
            reason=raw["reason"],
            input_hex=raw["input_hex"],
            seed=raw.get("seed"),
            decision_log=tuple(raw.get("decision_log", ())),
            contract_id=raw["contract_id"],
            toolchain_digest=raw.get("toolchain_digest"),
            oracles=tuple(raw.get("oracles", ())),
            replay_command=raw["replay_command"],
        )


def compute_failure_signature(suite: str, verdict: str, outcome: str, reason: str) -> str:
    norm = f"{suite}|{verdict}|{outcome}|{reason.split(':', 1)[0]}"
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def write_failure_bundle(bundle: FailureBundle, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(bundle.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def load_failure_bundle(path: Path) -> FailureBundle:
    return FailureBundle.from_dict(json.loads(path.read_text(encoding="utf-8")))


def delta_minimize_bytes(
    raw: bytes,
    classify_fn: Callable[[bytes], str | None],
    *,
    target_signature: str,
    max_steps: int = 200,
) -> bytes:
    """Property-preserving ddmin byte reducer: only accepts reductions keeping the EXACT target_signature.

    This guarantees minimization never turns a semantic mismatch into a crash or timeout.
    """
    current = raw
    n = 2
    steps = 0
    while len(current) >= 2 and steps < max_steps:
        chunk_size = max(1, len(current) // n)
        reduced = False
        for i in range(0, len(current), chunk_size):
            steps += 1
            if steps > max_steps:
                break
            candidate = current[:i] + current[i + chunk_size :]
            if not candidate:
                continue
            sig = classify_fn(candidate)
            if sig == target_signature:
                current = candidate
                n = max(2, n - 1)
                reduced = True
                break
        if not reduced:
            if n >= len(current):
                break
            n = min(len(current), n * 2)
    return current
