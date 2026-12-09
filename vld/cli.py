"""Unified CLI for kova-validation (VLD-F01..F03, VLD-F11 / KOV-1087): probe, validate-fixtures, run, fuzz, compare, replay."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from vld.oracle import eval_pure_rfc8259
from vld.replay import load_failure_bundle, write_failure_bundle
from vld.suites.json_pilot import replay_json_failure_bundle, run_json_pilot
from vld.toolchain_probe import resolve_build_descriptor
from vld.typed_case import TypedCase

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
    if args.suite != "json_pilot":
        print(json.dumps({"status": "error", "error": f"unsupported suite: {args.suite}"}, indent=2))
        return 2

    desc, _ = resolve_build_descriptor(
        channel=args.channel,
        kova_binary=Path(args.toolchain) if args.toolchain else None,
        repo_root=REPO_ROOT,
        require_binary=False,
    )
    report = run_json_pilot(
        REPO_ROOT,
        mode=mode,
        seed=args.seed,
        budget=args.budget,
        fault_mode=args.fault_mode,
        toolchain_digest=desc.digest,
        use_node_oracle=args.use_node,
    )
    if args.bundle_dir and report.failure_bundles:
        out_dir = Path(args.bundle_dir)
        for bundle in report.failure_bundles:
            write_failure_bundle(bundle, out_dir / f"{bundle.bundle_id}.json")

    print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    return report.exit_code()


def cmd_compare(args: argparse.Namespace) -> int:
    raw = bytes.fromhex(args.input_hex) if args.input_hex else args.input.encode("utf-8")
    obs = eval_pure_rfc8259(raw)
    print(
        json.dumps(
            {
                "oracle_id": obs.oracle_id,
                "outcome": obs.outcome,
                "value": obs.value,
                "duplicate_keys_seen": obs.duplicate_keys_seen,
                "numeric_lexemes": list(obs.numeric_lexemes),
                "error_category": obs.error_category,
                "detail": obs.detail,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0 if obs.outcome in ("ok", "reject") else 2


def cmd_replay(args: argparse.Namespace) -> int:
    bundle = load_failure_bundle(Path(args.bundle))
    verdict = replay_json_failure_bundle(REPO_ROOT, bundle, fault_mode=args.fault_mode)
    reproduced = verdict.verdict != "match"
    print(
        json.dumps(
            {
                "bundle_id": bundle.bundle_id,
                "suite": bundle.suite,
                "expected_signature": bundle.signature,
                "replayed_verdict": verdict.verdict,
                "replayed_outcome": verdict.outcome,
                "replayed_reason": verdict.reason,
                "reproduced": reproduced,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 1 if reproduced else 0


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
        p.add_argument("--channel", default="nightly")
        p.add_argument("--toolchain", default=None)
        p.add_argument("--seed", type=int, default=42)
        p.add_argument("--budget", type=int, default=50)
        p.add_argument("--fault-mode", default="none")
        p.add_argument("--bundle-dir", default=None)
        p.add_argument("--use-node", action="store_true")
        p.set_defaults(func=lambda a, m=mode: cmd_run_or_fuzz(a, mode=m))

    p_cmp = sub.add_parser("compare", help="Inspect independent RFC 8259 oracle verdict for a single input")
    p_cmp.add_argument("--input", default="{}")
    p_cmp.add_argument("--input-hex", default=None)
    p_cmp.set_defaults(func=cmd_compare)

    p_rep = sub.add_parser("replay", help="Replay a recorded FailureBundle JSON file")
    p_rep.add_argument("--bundle", required=True)
    p_rep.add_argument("--fault-mode", default="none")
    p_rep.set_defaults(func=cmd_replay)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
