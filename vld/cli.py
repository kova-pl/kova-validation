"""Minimal V0 CLI entrypoint for kova-validation (VLD-F01 / VLD-F02 / VLD-F03)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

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

    payload = {
        "status": "ok",
        "build_descriptor": descriptor.to_dict(),
        "skip_reasons": skip_reasons,
    }
    print(json.dumps(payload, indent=2))
    return 0


def cmd_validate_fixtures(args: argparse.Namespace) -> int:
    valid_path = Path(args.valid)
    invalid_path = Path(args.invalid)

    valid_raw = json.loads(valid_path.read_text(encoding="utf-8"))
    invalid_raw = json.loads(invalid_path.read_text(encoding="utf-8"))

    validated_ids: list[str] = []
    for item in valid_raw:
        tc = TypedCase.from_dict(item)
        validated_ids.append(tc.case_id)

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
                {
                    "status": "error",
                    "error": f"negative fixture {reason!r} was unexpectedly accepted",
                },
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vld",
        description="Kova independent black-box validation & differential testing CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_probe = sub.add_parser("probe", help="Probe toolchain binary, digest, and environment lock")
    p_probe.add_argument("--channel", default="nightly", help="Build channel (local/pr/main/nightly/release/instrumented)")
    p_probe.add_argument("--toolchain", default=None, help="Explicit path to kova binary")
    p_probe.add_argument("--expected-digest", default=None, help="Expected SHA-256 digest (fail-closed)")
    p_probe.add_argument("--require-kova", action="store_true", help="Fail closed if kova binary is unavailable")
    p_probe.set_defaults(func=cmd_probe)

    p_val = sub.add_parser("validate-fixtures", help="Validate VLD-F02 positive and negative typed case fixtures")
    p_val.add_argument(
        "--valid",
        default=str(REPO_ROOT / "suites" / "fixtures" / "typed_cases_valid.json"),
        help="Path to positive typed case fixtures",
    )
    p_val.add_argument(
        "--invalid",
        default=str(REPO_ROOT / "suites" / "fixtures" / "typed_cases_invalid.json"),
        help="Path to negative typed case fixtures",
    )
    p_val.set_defaults(func=cmd_validate_fixtures)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
