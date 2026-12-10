"""Differential suite runner for SDK targets with a process per case."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vld.comparator import ComparisonVerdict, Observation, compare_pair
from vld.generator import GeneratedCase
from vld.oracle import resolve_kova_binary
from vld.replay import FAILURE_BUNDLE_SCHEMA, FailureBundle, compute_failure_signature
from vld.suites.json_pilot import PilotRunReport

Evaluate = Callable[[dict[str, Any]], Observation]


@dataclass(frozen=True)
class BlackBoxSuite:
    name: str
    target_id: str
    oracle_id: str
    contract_id: str
    corpus: tuple[tuple[str, dict[str, Any]], ...]
    generate: Callable[[int, int], GeneratedCase]
    oracle: Evaluate
    target_context: Callable[[Path], AbstractContextManager[tuple[Evaluate, dict[str, Any]]]]

    def _compiler(self, toolchain: Path | None) -> Path:
        compiler = resolve_kova_binary(toolchain)
        if compiler is None:
            raise FileNotFoundError(f"Kova compiler required for {self.target_id}")
        return compiler

    def _compare(self, observe_target: Evaluate, request: dict[str, Any]) -> ComparisonVerdict:
        return compare_pair(observe_target(request), self.oracle(request), mode="error_category")

    def run(
        self, repo_root: Path, *, mode: str = "corpus", target: str = "auto",
        kova_binary: Path | None = None, seed: int = 42, budget: int = 50,
        fault_mode: str = "none", toolchain_digest: str | None = None, use_node_oracle: bool = False,
        target_location: Path | None = None,
    ) -> PilotRunReport:
        if target not in ("auto", self.target_id):
            raise ValueError(f"unsupported target for {self.name}: {target}")
        if fault_mode != "none":
            raise ValueError(f"unsupported fault mode for {self.name}: {fault_mode}")
        location = target_location or self._compiler(kova_binary)
        cases = []
        if mode in ("corpus", "all"):
            cases.extend(
                (case_id, json.dumps(request, ensure_ascii=False).encode("utf-8"), None, ())
                for case_id, request in self.corpus
            )
        if mode in ("fuzz", "all"):
            for index in range(budget):
                case = self.generate(seed, index)
                cases.append((case.case_id, case.raw_bytes, case.seed, case.decision_log))

        verdicts = []
        failures = []
        counts: Counter[str] = Counter()
        oracles = (self.target_id, self.oracle_id)
        with self.target_context(location) as (observe_target, locks):
            for case_id, raw, case_seed, decisions in cases:
                verdict = self._compare(observe_target, json.loads(raw))
                reason = verdict.reason or ""
                verdicts.append((case_id, verdict.verdict, verdict.reason, verdict.executed_on_target))
                counts[verdict.verdict] += 1
                if verdict.verdict == "match":
                    continue
                signature = compute_failure_signature(self.name, verdict.verdict, verdict.outcome, reason)
                failures.append(FailureBundle(
                    FAILURE_BUNDLE_SCHEMA, f"fb-{case_id}-{signature[:8]}", self.name,
                    case_id, signature, verdict.verdict, verdict.outcome, reason, raw.hex(),
                    case_seed, decisions, self.contract_id, toolchain_digest, oracles,
                    "python3 -m vld replay --bundle <bundle_path> --toolchain <kova_path>",
                ))
        return PilotRunReport(
            suite=self.name, mode=mode, target_oracle=self.target_id, total_cases=len(cases),
            matched=counts["match"], mismatched=counts["mismatch"], disputed=counts["disputed"],
            inconclusive=len(cases) - counts["match"] - counts["mismatch"] - counts["disputed"],
            oracles_used=oracles, failure_bundles=tuple(failures), case_verdicts=tuple(verdicts),
            oracle_lock_manifest={"schema_version": "kova.vld.oracle_lock.v1", "oracles": locks},
        )

    def replay(
        self, repo_root: Path, bundle: FailureBundle, *,
        kova_binary: Path | None = None, fault_mode: str = "none",
    ) -> ComparisonVerdict:
        if fault_mode != "none":
            raise ValueError(f"unsupported fault mode for {self.name}: {fault_mode}")
        with self.target_context(self._compiler(kova_binary)) as (observe_target, _):
            return self._compare(observe_target, json.loads(bytes.fromhex(bundle.input_hex)))
