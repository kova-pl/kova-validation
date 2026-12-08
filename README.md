# kova-validation

Independent black-box semantic conformance, held-out anti-leakage oracle, and toolchain capability probe repository for [Kova](https://github.com/kova-pl/kova) (`KOV-1067`–`KOV-1069`, `KOV-1260` / `PSC-04`).

## Governance & Branch Layout

- `main`: Minimal dual-repository root boundary (`ADR-0001`). Production validation gates land on `main` only after `KOV-1307` (`PSC-06`) item-by-item sign-off.
- `exp/vld-f01-f03-psc04-oracle-v1`: Isolated experimental validation foundation implementing:
  - **`VLD-F01` (`KOV-1067`)**: Dual-repository physical isolation ADR and SHA-256 immutable corpus tree lock (`adr/ADR-0001-dual-repo-blackbox-oracle.md`).
  - **`VLD-F02` (`KOV-1068`)**: Case Model v1, 5-state Outcome Contract (`Pass | CompileReject | RuntimeTrap | Unsupported | Inconclusive`), and `D3` structured diagnostic completeness check (`vld/case_model.py`, `schemas/`).
  - **`VLD-F03` (`KOV-1069`)**: Toolchain artifact SHA-256 verification, capability probing, and isolated cache/environment lock (`vld/toolchain_probe.py`, `locks/toolchain-baseline.v1.json`).
  - **`PSC-04` (`KOV-1260`)**: Shared benchmark admission gates, public vs. held-out anti-leakage verification, and SWM read-only worker scheduling protocol (`vld/psc04_scheduler.py`, `contracts/psc04-benchmark-admission-swm-protocol.v1.md`, `suites/`).

## License

Dual-licensed under Apache-2.0 (`LICENSE-APACHE`) and MIT (`LICENSE-MIT`).
