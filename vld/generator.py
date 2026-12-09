"""VLD-F07 (KOV-1078): Deterministic Seed + Bounded DecisionLog Generator & Mutator."""

from __future__ import annotations

from dataclasses import dataclass, field


class SplitMix64:
    """Deterministic 64-bit PRNG independent of Python version or platform."""

    def __init__(self, seed: int) -> None:
        self.state = seed & 0xFFFFFFFFFFFFFFFF

    def next_u64(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        return (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF


@dataclass
class DecisionLog:
    """Bounded decision tape mirroring std.testing.snapshot.prop for cross-version deterministic replay."""

    max_decisions: int = 256
    decisions: list[int] = field(default_factory=list)
    _cursor: int = 0
    _replay: bool = False

    @classmethod
    def for_replay(cls, decisions: list[int], *, max_decisions: int = 256) -> "DecisionLog":
        return cls(
            max_decisions=max_decisions,
            decisions=list(decisions[:max_decisions]),
            _cursor=0,
            _replay=True,
        )

    def draw(self, rng: SplitMix64, upper_exclusive: int) -> int:
        if upper_exclusive <= 1:
            return 0
        if self._replay:
            if self._cursor < len(self.decisions):
                val = self.decisions[self._cursor] % upper_exclusive
                self._cursor += 1
                return val
            return 0
        if len(self.decisions) >= self.max_decisions:
            return 0
        val = rng.next_u64() % upper_exclusive
        self.decisions.append(val)
        return val


@dataclass(frozen=True)
class GeneratedCase:
    case_id: str
    seed: int
    index: int
    validity_class: str  # valid | invalid | edge
    raw_bytes: bytes
    decision_log: tuple[int, ...]


_SAFE_KEYS = ("a", "b", "k", "id", "x", "val", "key_0", "u_escaped")
_EDGE_NUMBERS = ("0", "-0", "1", "-1", "42", "9007199254740993", "1e10", "3.141592653589793", "1e-5")
_INVALID_MUTATIONS = (
    b",",
    b"}",
    b"]",
    b"\x00",
    b"\xff\xfe",
    b"NaN",
    b"Infinity",
    b"01",
    b"\\uD800",
)


def _gen_json_value(rng: SplitMix64, log: DecisionLog, depth: int, max_depth: int) -> str:
    if depth >= max_depth:
        choice = log.draw(rng, 4)
    else:
        choice = log.draw(rng, 6)

    if choice == 0:
        return "null"
    if choice == 1:
        return "true" if log.draw(rng, 2) == 0 else "false"
    if choice == 2:
        return _EDGE_NUMBERS[log.draw(rng, len(_EDGE_NUMBERS))]
    if choice == 3:
        s_kind = log.draw(rng, 4)
        if s_kind == 0:
            return '""'
        if s_kind == 1:
            return f'"{_SAFE_KEYS[log.draw(rng, len(_SAFE_KEYS))]}"'
        if s_kind == 2:
            return '"line1\\nline2\\t\\u0041"'
        return '"\\uD83D\\uDE00"'  # valid surrogate pair (grinning face)
    if choice == 4:
        n = log.draw(rng, 4)
        items = [_gen_json_value(rng, log, depth + 1, max_depth) for _ in range(n)]
        return "[" + ",".join(items) + "]"
    # object (strictly unique keys for valid class)
    n = log.draw(rng, 4)
    used: set[str] = set()
    pairs: list[str] = []
    for _ in range(n):
        key = _SAFE_KEYS[log.draw(rng, len(_SAFE_KEYS))]
        if key in used:
            continue
        used.add(key)
        val = _gen_json_value(rng, log, depth + 1, max_depth)
        pairs.append(f'"{key}":{val}')
    return "{" + ",".join(pairs) + "}"


def mutate_bytes_invalid(raw: bytes, rng: SplitMix64, log: DecisionLog) -> bytes:
    """Apply a deterministic structural or byte-level invalid mutation."""
    kind = log.draw(rng, 4)
    if kind == 0 and len(raw) > 1:
        cut = 1 + log.draw(rng, len(raw) - 1)
        return raw[:cut]
    if kind == 1:
        frag = _INVALID_MUTATIONS[log.draw(rng, len(_INVALID_MUTATIONS))]
        return raw + frag
    if kind == 2:
        return b"{" + b'"dup":1,"dup":2' + b"}"
    return b"[" + raw + b",]"


def generate_json_case(
    seed: int,
    index: int,
    *,
    max_depth: int = 3,
    replay_decisions: list[int] | None = None,
) -> GeneratedCase:
    """Deterministically generate a valid, edge, or invalid JSON test case."""
    rng = SplitMix64(seed ^ ((index + 1) * 0x517CC1B727220A95))
    log = (
        DecisionLog.for_replay(replay_decisions)
        if replay_decisions is not None
        else DecisionLog()
    )
    bucket = log.draw(rng, 10)
    text = _gen_json_value(rng, log, 0, max_depth)
    raw = text.encode("utf-8")

    if bucket < 6:
        validity = "valid"
    elif bucket < 8:
        validity = "edge"
        # Exercise whitespace, nested empty containers, or boundary integers
        edge_kind = log.draw(rng, 3)
        if edge_kind == 0:
            raw = b" \t\n" + raw + b"\r\n "
        elif edge_kind == 1:
            raw = b'{"big":9223372036854775807,"neg":-9223372036854775808}'
        else:
            raw = b'{"nested":[[[{}]]]}'
    else:
        validity = "invalid"
        raw = mutate_bytes_invalid(raw, rng, log)

    return GeneratedCase(
        case_id=f"gen-json-s{seed}-i{index}",
        seed=seed,
        index=index,
        validity_class=validity,
        raw_bytes=raw,
        decision_log=tuple(log.decisions),
    )
