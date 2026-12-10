"""VLD-S11 (KOV-1103): RFC 3339 Civil Time, Pinned TZif v2 DST Gap/Fold & SemVer 2.0.0 Differential Suite."""

from __future__ import annotations

import calendar
import hashlib
import json
import re
import shutil
import struct
import sys
import tempfile
from dataclasses import dataclass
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
from vld.worker import IsolatedWorkerClient

TIME_SEMVER_CONTRACT_ID = "contract.time_semver.rfc3339_pinned_tzdb_and_semver2.v1"

I64_MIN = -(1 << 63)
I64_MAX = (1 << 63) - 1
RFC3339_MIN_EPOCH_S = -62135596800
RFC3339_MAX_EPOCH_S = 253402300799
NANOS_PER_SEC = 1_000_000_000


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_pinned_ny_2024a_tzif_v2() -> bytes:
    """Build deterministic RFC 8536 TZif v2 fixture for America/New_York (2024 transitions + POSIX footer)."""
    abbrs = b"EST\x00EDT\x00"
    transitions = [(1704067200, 0), (1710054000, 1), (1730613600, 0)]
    types = [(-18000, 0, 0), (-14400, 1, 4)]

    def make_block(wide: bool) -> bytes:
        hdr = b"TZif2" + (b"\x00" * 15) + struct.pack(">6I", 0, 0, 0, len(transitions), len(types), len(abbrs))
        t_fmt = ">q" if wide else ">i"
        t_bytes = b"".join(struct.pack(t_fmt, t) for t, _ in transitions)
        idx_bytes = bytes(idx for _, idx in transitions)
        tt_bytes = b"".join(struct.pack(">iBB", off, dst, aidx) for off, dst, aidx in types)
        return hdr + t_bytes + idx_bytes + tt_bytes + abbrs

    return make_block(False) + make_block(True) + b"\nEST5EDT,M3.2.0,M11.1.0\n"


def _is_leap_year(y: int) -> bool:
    return y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)


def _month_len(y: int, m: int) -> int:
    if m == 2:
        return 29 if _is_leap_year(y) else 28
    if m in (4, 6, 9, 11):
        return 30
    return 31


def _civil_to_epoch_days(year: int, month: int, day: int) -> int:
    y = year - (1 if month <= 2 else 0)
    era = y // 400
    yoe = y - era * 400
    mp = month - 3 if month > 2 else month + 9
    doy = (153 * mp + 2) // 5 + day - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def _trunc_div(a: int, b: int) -> int:
    q = abs(a) // abs(b)
    return -q if (a < 0) ^ (b < 0) else q


def _parse_rfc3339_spec(text: str) -> tuple[tuple[int, int] | None, str | None]:
    raw = text.encode("utf-8")
    if len(raw) < 20 or len(raw) > 35:
        return None, "invalid_syntax"
    m = re.fullmatch(
        r"(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?([Zz]|([+-])(\d{2}):(\d{2}))",
        text,
    )
    if m is None:
        if "." in text and re.match(r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}\.\d{10,}", text):
            return None, "invalid_syntax"
        return None, "invalid_syntax"
    yr = int(m.group(1), 10)
    mo = int(m.group(2), 10)
    dy = int(m.group(3), 10)
    hh = int(m.group(4), 10)
    mm = int(m.group(5), 10)
    ss = int(m.group(6), 10)
    frac = m.group(7) or ""
    if yr < 1 or yr > 9999 or mo < 1 or mo > 12 or dy < 1 or dy > _month_len(yr, mo):
        return None, "invalid_date"
    if hh > 23 or mm > 59 or ss > 59:
        return None, "invalid_time"
    nanos = int(frac.ljust(9, "0"), 10) if frac else 0

    tz_part = m.group(8)
    if tz_part in ("Z", "z"):
        offset_s = 0
    else:
        sign = m.group(9)
        oh = int(m.group(10), 10)
        om = int(m.group(11), 10)
        if oh > 23 or om > 59:
            return None, "invalid_offset"
        mag = oh * 3600 + om * 60
        if sign == "-" and mag == 0:
            return None, "unknown_offset"
        offset_s = -mag if sign == "-" else mag

    days = _civil_to_epoch_days(yr, mo, dy)
    epoch_s = days * 86400 + hh * 3600 + mm * 60 + ss - offset_s
    if epoch_s < RFC3339_MIN_EPOCH_S or epoch_s > RFC3339_MAX_EPOCH_S:
        return None, "utc_out_of_range"
    return (epoch_s, nanos), None


def _nth_weekday_of_month_days(year: int, month: int, week: int, sun_weekday: int) -> int:
    # sun_weekday: 0 = Sunday .. 6 = Saturday
    first_days = _civil_to_epoch_days(year, month, 1)
    first_wd = (first_days + 4) % 7
    day = 1 + ((sun_weekday - first_wd) % 7) + (week - 1) * 7
    mlen = _month_len(year, month)
    while day > mlen:
        day -= 7
    return first_days + day - 1


def _ny_2024a_offset_at(unix_s: int) -> int:
    # Pinned TZif v2 transitions:
    # < 1704067200: -18000 (initial_type 0)
    # [1704067200, 1710054000): -18000
    # [1710054000, 1730613600): -14400
    # > 1730613600: POSIX EST5EDT,M3.2.0,M11.1.0 (default 02:00 local)
    if unix_s < 1710054000:
        return -18000
    if unix_s < 1730613600:
        return -14400
    if unix_s == 1730613600:
        return -18000
    # Compute year around unix_s and apply EST5EDT,M3.2.0/2,M11.1.0/2
    approx_year = 1970 + (unix_s // 31556952)
    trans: list[tuple[int, bool]] = []
    for yr in (approx_year - 1, approx_year, approx_year + 1):
        spring_day = _nth_weekday_of_month_days(yr, 3, 2, 0)
        spring_utc = spring_day * 86400 + 7200 - (-18000)
        fall_day = _nth_weekday_of_month_days(yr, 11, 1, 0)
        fall_utc = fall_day * 86400 + 7200 - (-14400)
        trans.append((spring_utc, True))
        trans.append((fall_utc, False))
    trans.sort(key=lambda x: x[0])
    is_dst = False
    for t_s, dst in trans:
        if t_s > unix_s:
            break
        is_dst = dst
    return -14400 if is_dst else -18000


def _resolve_pinned_ny_local(dt_str: str, zone: str) -> tuple[str | None, str | None]:
    if zone not in ("America/New_York", "US/Eastern"):
        return None, "unknown_zone"
    m = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})", dt_str)
    if m is None:
        return None, "invalid_syntax"
    yr, mo, dy, hh, mm, ss = (int(m.group(i), 10) for i in range(1, 7))
    if mo < 1 or mo > 12 or dy < 1 or dy > _month_len(yr, mo) or hh > 23 or mm > 59 or ss > 59:
        return None, "invalid_civil_time"
    nominal = _civil_to_epoch_days(yr, mo, dy) * 86400 + hh * 3600 + mm * 60 + ss
    matches: list[tuple[int, int]] = []
    for cand_off in (-18000, -14400):
        cand_u = nominal - cand_off
        if _ny_2024a_offset_at(cand_u) == cand_off:
            matches.append((cand_u, cand_off))
    if len(matches) == 1:
        u, off = matches[0]
        return f"unique:{u}:{off}", None
    if len(matches) >= 2:
        us = sorted(u for u, _ in matches)
        return f"fold:{us[0]}:{us[-1]}", None
    return "gap", None


@dataclass(frozen=True)
class SemVer2:
    major: int
    minor: int
    patch: int
    prerelease: str = ""
    build: str = ""

    def to_str(self) -> str:
        s = f"{self.major}.{self.minor}.{self.patch}"
        if self.prerelease:
            s += "-" + self.prerelease
        if self.build:
            s += "+" + self.build
        return s

    def without_build(self) -> "SemVer2":
        return SemVer2(self.major, self.minor, self.patch, self.prerelease, "")

    def compare(self, other: "SemVer2") -> int:
        for a, b in ((self.major, other.major), (self.minor, other.minor), (self.patch, other.patch)):
            if a != b:
                return -1 if a < b else 1
        if self.prerelease == other.prerelease:
            return 0
        if self.prerelease == "":
            return 1
        if other.prerelease == "":
            return -1
        a_parts = self.prerelease.split(".")
        b_parts = other.prerelease.split(".")
        for ap, bp in zip(a_parts, b_parts):
            a_num = ap.isdigit()
            b_num = bp.isdigit()
            if a_num != b_num:
                return -1 if a_num else 1
            if a_num:
                ai, bi = int(ap, 10), int(bp, 10)
                if ai != bi:
                    return -1 if ai < bi else 1
            else:
                if ap != bp:
                    return -1 if ap < bp else 1
        if len(a_parts) != len(b_parts):
            return -1 if len(a_parts) < len(b_parts) else 1
        return 0


_SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
)
_RANGE_MIN = SemVer2(0, 0, 0, "0", "")


def parse_semver2(s: str) -> SemVer2 | None:
    m = _SEMVER_RE.fullmatch(s)
    if m is None:
        return None
    maj, mi, pa = int(m.group(1), 10), int(m.group(2), 10), int(m.group(3), 10)
    if maj > I64_MAX or mi > I64_MAX or pa > I64_MAX:
        return None
    return SemVer2(maj, mi, pa, m.group(4) or "", m.group(5) or "")


def _core_floor(maj: int, mi: int, pa: int) -> SemVer2:
    return SemVer2(maj, mi, pa, "0", "")


def _next_core_floor(v: SemVer2, components: int) -> SemVer2 | None:
    if components == 3 and v.patch < I64_MAX:
        return _core_floor(v.major, v.minor, v.patch + 1)
    if components >= 2 and v.minor < I64_MAX:
        return _core_floor(v.major, v.minor + 1, 0)
    if v.major < I64_MAX:
        return _core_floor(v.major + 1, 0, 0)
    return None


def _version_successor(v: SemVer2) -> SemVer2 | None:
    if v.prerelease == "":
        return _next_core_floor(v, 3)
    return SemVer2(v.major, v.minor, v.patch, v.prerelease + ".0", "")


def _cmp_upper(a: SemVer2 | None, b: SemVer2 | None) -> int:
    if a is None and b is None:
        return 0
    if a is None:
        return 1
    if b is None:
        return -1
    return a.compare(b)


def _before_upper(v: SemVer2, upper: SemVer2 | None) -> bool:
    return True if upper is None else v.compare(upper) < 0


def _parse_pattern(tok: str) -> tuple[SemVer2, int] | None:
    if tok == "*":
        return _RANGE_MIN, 0
    m1 = re.fullmatch(r"(0|[1-9]\d*)(?:\.\*)?", tok)
    if m1:
        val = int(m1.group(1), 10)
        return (_core_floor(val, 0, 0), 1) if val <= I64_MAX else None
    m2 = re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)(?:\.\*)?", tok)
    if m2:
        maj, mi = int(m2.group(1), 10), int(m2.group(2), 10)
        return (_core_floor(maj, mi, 0), 2) if (maj <= I64_MAX and mi <= I64_MAX) else None
    v = parse_semver2(tok)
    if v is None:
        return None
    return v.without_build(), 3


def _pattern_end(lower: SemVer2, prec: int) -> SemVer2 | None:
    if prec == 0:
        return None
    if prec == 3:
        return _version_successor(lower)
    return _next_core_floor(lower, prec)


def _compat_end(lower: SemVer2, prec: int) -> SemVer2 | None:
    if prec == 0:
        return None
    if lower.major != 0 or prec == 1:
        return _next_core_floor(lower, 1)
    if lower.minor != 0 or prec == 2:
        return _next_core_floor(lower, 2)
    return _next_core_floor(lower, 3)


def _tilde_end(lower: SemVer2, prec: int) -> SemVer2 | None:
    if prec == 0:
        return None
    return _next_core_floor(lower, 1 if prec == 1 else 2)


def _parse_semver_range_intervals(expr: str) -> list[tuple[SemVer2, SemVer2 | None]] | None:
    if "|" in expr:
        # Must only contain valid `||` union separators
        raw_clauses = expr.split("||")
        if any("|" in c for c in raw_clauses):
            return None
    else:
        raw_clauses = [expr]

    intervals: list[tuple[SemVer2, SemVer2 | None]] = []
    for clause in raw_clauses:
        s = clause.strip()
        if not s:
            return None
        pos = 0
        n = len(s)
        c_low: SemVer2 = _RANGE_MIN
        c_up: SemVer2 | None = None
        first_term = True
        while pos < n:
            while pos < n and s[pos] in " \t\r\n\v\f":
                pos += 1
            if pos >= n:
                break
            if not first_term and pos == 0:
                return None
            op = ""
            if s.startswith(("<=", ">="), pos):
                op = s[pos : pos + 2]
                pos += 2
            elif s[pos] in ("=", "<", ">", "^", "~"):
                op = s[pos]
                pos += 1
            while pos < n and s[pos] in " \t\r\n\v\f":
                pos += 1
            t_start = pos
            while pos < n and s[pos] not in " \t\r\n\v\f|":
                pos += 1
            tok = s[t_start:pos]
            if not tok:
                return None
            pat = _parse_pattern(tok)
            if pat is None:
                return None
            low, prec = pat

            # Check hyphen range `A - B` when bare operator
            save_pos = pos
            while pos < n and s[pos] in " \t\r\n\v\f":
                pos += 1
            if op == "" and pos > save_pos and pos + 1 < n and s[pos] == "-" and s[pos + 1] in " \t\r\n\v\f":
                pos += 1
                while pos < n and s[pos] in " \t\r\n\v\f":
                    pos += 1
                r_start = pos
                while pos < n and s[pos] not in " \t\r\n\v\f|":
                    pos += 1
                rtok = s[r_start:pos]
                rpat = _parse_pattern(rtok)
                if rpat is None:
                    return None
                t_low, t_up = low, _pattern_end(rpat[0], rpat[1])
            else:
                pos = save_pos
                if op in ("", "="):
                    t_low, t_up = low, _pattern_end(low, prec)
                elif op == "<":
                    t_low, t_up = _RANGE_MIN, low
                elif op == "<=":
                    t_low, t_up = _RANGE_MIN, _pattern_end(low, prec)
                elif op == ">=":
                    t_low, t_up = low, None
                elif op == ">":
                    end_v = _pattern_end(low, prec)
                    if end_v is None:
                        t_low, t_up = _RANGE_MIN, _RANGE_MIN
                    else:
                        t_low, t_up = end_v, None
                elif op == "^":
                    t_low, t_up = low, _compat_end(low, prec)
                elif op == "~":
                    t_low, t_up = low, _tilde_end(low, prec)
                else:
                    return None

            if first_term:
                c_low, c_up = t_low, t_up
                first_term = False
            else:
                c_low = t_low if c_low.compare(t_low) < 0 else c_low
                c_up = c_up if _cmp_upper(c_up, t_up) < 0 else t_up

        if _before_upper(c_low, c_up):
            intervals.append((c_low, c_up))

    intervals.sort(key=lambda iv: (iv[0].major, iv[0].minor, iv[0].patch))
    # Sort precisely using SemVer2.compare
    for i in range(len(intervals)):
        for j in range(i + 1, len(intervals)):
            if intervals[j][0].compare(intervals[i][0]) < 0:
                intervals[i], intervals[j] = intervals[j], intervals[i]

    merged: list[tuple[SemVer2, SemVer2 | None]] = []
    for iv in intervals:
        if not merged:
            merged.append(iv)
        else:
            p_low, p_up = merged[-1]
            if _cmp_upper(p_up, iv[0]) < 0:
                merged.append(iv)
            elif _cmp_upper(p_up, iv[1]) < 0:
                merged[-1] = (p_low, iv[1])
    return merged


def _format_canonical_range(intervals: list[tuple[SemVer2, SemVer2 | None]]) -> str:
    if not intervals:
        return "<0.0.0-0"
    parts: list[str] = []
    for low, up in intervals:
        if _cmp_upper(_version_successor(low), up) == 0:
            parts.append("=" + low.to_str())
            continue
        low_s = "" if low.compare(_RANGE_MIN) == 0 else ">=" + low.to_str()
        if up is not None:
            up_s = "<" + up.to_str()
            parts.append(up_s if not low_s else f"{low_s} {up_s}")
        else:
            parts.append("*" if not low_s else low_s)
    return " || ".join(parts)


def eval_pure_time_semver_oracle(
    raw_req: bytes,
    *,
    oracle_id: str = "semver-2-spec-parser",
    fault_mode: str = "none",
) -> Observation:
    try:
        req = json.loads(raw_req.decode("utf-8"))
        op = str(req["op"])
        inp = str(req.get("input", ""))
        arg = str(req.get("arg", ""))
    except Exception:
        return Observation(oracle_id, "reject", error_category="bad_request")

    if op == "rfc3339_add_ns":
        parsed, err = _parse_rfc3339_spec(inp)
        if err is not None or parsed is None:
            if fault_mode == "accept_1900_leap_day" and inp.startswith("1900-02-29"):
                return Observation(oracle_id, "ok", value={"result": "-2203891200:0"})
            return Observation(oracle_id, "reject", error_category=err or "invalid_datetime")
        try:
            delta = int(arg, 10)
        except ValueError:
            return Observation(oracle_id, "reject", error_category="invalid_delta")
        if delta < I64_MIN or delta > I64_MAX:
            return Observation(oracle_id, "reject", error_category="invalid_delta")
        sec_delta = _trunc_div(delta, NANOS_PER_SEC)
        ns_delta = delta - sec_delta * NANOS_PER_SEC
        epoch_s, sub_ns = parsed
        frac = sub_ns + ns_delta
        new_s = epoch_s + sec_delta + (frac // NANOS_PER_SEC)
        new_ns = frac % NANOS_PER_SEC
        if new_s < RFC3339_MIN_EPOCH_S or new_s > RFC3339_MAX_EPOCH_S:
            return Observation(oracle_id, "reject", error_category="utc_out_of_range")
        return Observation(oracle_id, "ok", value={"result": f"{new_s}:{new_ns}"})

    if op == "duration_checked_mul":
        try:
            base_ns = int(inp, 10)
            fac = int(arg, 10)
        except ValueError:
            return Observation(oracle_id, "reject", error_category="invalid_duration")
        prod = base_ns * fac
        if prod < I64_MIN or prod > I64_MAX:
            return Observation(oracle_id, "reject", error_category="overflow")
        ms = _trunc_div(prod, 1_000_000)
        secs = _trunc_div(prod, NANOS_PER_SEC)
        return Observation(oracle_id, "ok", value={"result": f"{prod}|{ms}|{secs}"})

    if op == "tzdb_resolve_local":
        res, err = _resolve_pinned_ny_local(inp, arg)
        if err is not None or res is None:
            return Observation(oracle_id, "reject", error_category=err or "tzdb_error")
        return Observation(oracle_id, "ok", value={"result": res})

    if op == "semver_compare":
        v1 = parse_semver2(inp)
        v2 = parse_semver2(arg)
        if v1 is None or v2 is None:
            return Observation(oracle_id, "reject", error_category="invalid_semver")
        cmp_val = v1.compare(v2)
        if fault_mode == "lexicographic_prerelease":
            cmp_val = -1 if v1.prerelease < v2.prerelease else (1 if v1.prerelease > v2.prerelease else 0)
        return Observation(oracle_id, "ok", value={"result": f"{v1.to_str()}|{v2.to_str()}|{cmp_val}"})

    if op == "semver_range":
        ivs = _parse_semver_range_intervals(inp)
        if ivs is None:
            return Observation(oracle_id, "reject", error_category="invalid_range")
        sat = "true" if bool(ivs) else "false"
        canon = _format_canonical_range(ivs)
        matches: list[str] = []
        for tok in arg.split(","):
            if not tok:
                continue
            cv = parse_semver2(tok)
            if cv is None:
                return Observation(oracle_id, "reject", error_category="invalid_candidate_semver")
            hit = any(cv.compare(lo) >= 0 and _before_upper(cv, up) for lo, up in ivs)
            matches.append("1" if hit else "0")
        return Observation(oracle_id, "ok", value={"result": f"sat={sat}|canon={canon}|matches={','.join(matches)}"})

    return Observation(oracle_id, "reject", error_category="unknown_op")


_VALID_RFC3339: tuple[tuple[str, str], ...] = (
    ("2024-02-29T12:30:00Z", "500000000"),
    ("2026-12-09T11:15:30.123456789+08:00", "-123456789"),
    ("1970-01-01T00:00:00Z", "-1000000000"),
    ("2000-01-01T00:00:00-05:00", "3600000000000"),
)
_INVALID_RFC3339: tuple[str, ...] = (
    "1900-02-29T00:00:00Z",
    "2023-02-29T10:00:00Z",
    "2024-13-01T00:00:00Z",
    "2024-05-01T25:00:00Z",
    "2024-05-01T12:00:00-00:00",
    "2024-05-01 12:00:00",
)
_SEMVER_PAIRS: tuple[tuple[str, str], ...] = (
    ("1.0.0-alpha.1", "1.0.0-alpha.beta"),
    ("1.0.0-beta.2", "1.0.0-beta.11"),
    ("1.0.0-rc.1+build.1", "1.0.0"),
    ("2.1.0+meta.1", "2.1.0+meta.2"),
)
_SEMVER_RANGES: tuple[tuple[str, str], ...] = (
    ("^1.2.3", "1.2.2,1.2.3,1.9.0,2.0.0"),
    ("~0.4.2", "0.4.1,0.4.2,0.4.9,0.5.0"),
    ("1.0.0 - 1.2.0 || >=2.0.0", "0.9.0,1.1.5,1.2.0,1.2.1,2.0.0"),
    ("1.2.*", "1.1.9,1.2.0,1.2.8,1.3.0"),
)


def generate_time_semver_case(
    seed: int,
    index: int,
    *,
    replay_decisions: list[int] | None = None,
) -> GeneratedCase:
    rng = SplitMix64(seed ^ ((index + 1) * 0x9E3779B97F4A7C15))
    log = DecisionLog.for_replay(replay_decisions) if replay_decisions is not None else DecisionLog()
    kind = log.draw(rng, 4)
    if kind == 0:
        is_valid = log.draw(rng, 4) > 0
        if is_valid:
            ts, delta = _VALID_RFC3339[log.draw(rng, len(_VALID_RFC3339))]
        else:
            ts = _INVALID_RFC3339[log.draw(rng, len(_INVALID_RFC3339))]
            delta = "0"
        payload = {"op": "rfc3339_add_ns", "input": ts, "arg": delta}
        validity = "valid" if is_valid else "invalid"
    elif kind == 1:
        durs = (("-750000000", "3"), ("1000000000", "60"), ("5000000000000000000", "2"), ("0", "999"))
        b_ns, fac = durs[log.draw(rng, len(durs))]
        payload = {"op": "duration_checked_mul", "input": b_ns, "arg": fac}
        validity = "invalid" if b_ns.startswith("5000") else "valid"
    elif kind == 2:
        a, b = _SEMVER_PAIRS[log.draw(rng, len(_SEMVER_PAIRS))]
        payload = {"op": "semver_compare", "input": a, "arg": b}
        validity = "valid"
    else:
        expr, cands = _SEMVER_RANGES[log.draw(rng, len(_SEMVER_RANGES))]
        payload = {"op": "semver_range", "input": expr, "arg": cands}
        validity = "valid"

    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return GeneratedCase(
        f"fuzz-timesemver-{seed}-{index}",
        seed,
        index,
        validity,
        raw,
        tuple(log.decisions),
    )


def build_time_semver_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    py_worker = repo_root / "vld" / "workers" / "python_time_semver_worker.py"
    node_worker = repo_root / "vld" / "workers" / "node_time_semver_worker.mjs"
    kova_worker = repo_root / "vld" / "workers" / "kova_time_semver_worker.py"
    resolved_kova = resolve_kova_binary(kova_binary)

    if resolved_kova is not None and kova_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="kova-std-time-semver",
                language="kova",
                version=f"kova:{resolved_kova.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-civil-tzdb-and-semver-kernel",
                source_sha256=_file_sha256(kova_worker),
                command=(sys.executable, str(kova_worker), "--kova-bin", str(resolved_kova)),
            )
        )
    reg.register(
        OracleDescriptor(
            oracle_id="semver-2-spec-parser",
            language="python",
            version="2.0.0",
            license="Apache-2.0 OR MIT",
            underlying_impl="kova-validation-semver2-ref",
            source_sha256=_file_sha256(Path(__file__)),
            command=None,
        )
    )
    reg.register(
        OracleDescriptor(
            oracle_id="python-datetime-zoneinfo",
            language="python",
            version=f"cpython-zoneinfo-{sys.version_info.major}.{sys.version_info.minor}",
            license="PSF-2.0",
            underlying_impl="cpython-zoneinfo",
            source_sha256=_file_sha256(py_worker),
            command=(sys.executable, str(py_worker)),
        )
    )
    node_bin = shutil.which("node")
    if node_bin and node_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="node-v8-time-semver",
                language="javascript",
                version="node-v8-date-semver",
                license="MIT",
                underlying_impl="v8-date-and-semver2-js",
                source_sha256=_file_sha256(node_worker),
                command=(node_bin, str(node_worker)),
            )
        )
    return reg


def evaluate_single_time_semver_case(
    raw_req: bytes,
    *,
    target_client: IsolatedWorkerClient,
    target_oracle_id: str,
    py_ref_client: IsolatedWorkerClient | None = None,
    node_client: IsolatedWorkerClient | None = None,
) -> ComparisonVerdict:
    target_obs = execute_json_worker(target_client, target_oracle_id, raw_req)
    refs = [eval_pure_time_semver_oracle(raw_req, oracle_id="semver-2-spec-parser")]
    if py_ref_client is not None:
        py_obs = execute_json_worker(py_ref_client, "python-datetime-zoneinfo", raw_req)
        if py_obs.outcome != "infra_error":
            refs.append(py_obs)
    if node_client is not None:
        node_obs = execute_json_worker(node_client, "node-v8-time-semver", raw_req)
        if node_obs.outcome != "infra_error":
            refs.append(node_obs)
    return arbitrate_oracles(target_obs, refs, mode="typed_structural")


def run_time_semver_suite(
    repo_root: Path,
    *,
    mode: str = "corpus",
    target: str = "auto",
    kova_binary: Path | None = None,
    seed: int = 42,
    budget: int = 35,
    fault_mode: str = "none",
    toolchain_digest: str | None = None,
    use_node_oracle: bool = False,
) -> PilotRunReport:
    reg = build_time_semver_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        ("kova-std-time-semver" if reg.has("kova-std-time-semver") else "python-datetime-zoneinfo")
        if target == "auto"
        else target
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    target_cmd = list(target_desc.command)
    if fault_mode != "none":
        target_cmd.extend(["--fault-mode", fault_mode])

    target_client = IsolatedWorkerClient(target_cmd, mode="batch", timeout_s=2.5, startup_timeout_s=60.0)
    py_ref_client: IsolatedWorkerClient | None = None
    oracles_used = [target_id, "semver-2-spec-parser"]
    if target_id != "python-datetime-zoneinfo":
        py_desc = reg.get("python-datetime-zoneinfo")
        assert py_desc.command is not None
        py_ref_client = IsolatedWorkerClient(py_desc.command, mode="batch", timeout_s=2.5, startup_timeout_s=15.0)
        oracles_used.append("python-datetime-zoneinfo")

    node_client: IsolatedWorkerClient | None = None
    if use_node_oracle and reg.has("node-v8-time-semver"):
        node_desc = reg.get("node-v8-time-semver")
        assert node_desc.command is not None
        node_client = IsolatedWorkerClient(node_desc.command, mode="batch", timeout_s=2.5, startup_timeout_s=15.0)
        oracles_used.append("node-v8-time-semver")

    cases: list[tuple[str, bytes, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        raw_corpus: list[dict[str, Any]] = json.loads(
            (repo_root / "suites" / "time_semver" / "time_tzdb_semver_corpus.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as cas_dir:
            cas = CorpusCAS(Path(cas_dir))
            for item in raw_corpus:
                if target_id == "kova-std-time-semver" and item.get("blocked_on_kova_by") == "KOV-1377":
                    continue
                req = json.dumps(item["request"], sort_keys=True, ensure_ascii=False).encode("utf-8")
                entry = cas.put_bytes(
                    req,
                    suite="time_semver",
                    case_id=item["case_id"],
                    validity="valid" if item["expected"] == "ok" else "invalid",
                    provenance="rfc3339_pinned_tzdb_semver2",
                    license_spdx="Apache-2.0 OR MIT",
                )
                cases.append((entry.case_id, cas.get_bytes(entry.sha256), None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            gc = generate_time_semver_case(seed, idx)
            cases.append((gc.case_id, gc.raw_bytes, gc.seed, gc.decision_log))

    matched = 0
    mismatched = 0
    disputed = 0
    inconclusive = 0
    bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None, bool]] = []

    def _classify(b: bytes) -> str | None:
        try:
            json.loads(b.decode("utf-8"))
        except Exception:
            return None
        v = evaluate_single_time_semver_case(b, target_client=target_client, target_oracle_id=target_id)
        if v.verdict == "match":
            return None
        return compute_failure_signature("time_semver", v.verdict, v.outcome, v.reason or "")

    try:
        target_client.start()
        for case_id, req_bytes, case_seed, decision_log in cases:
            verdict = evaluate_single_time_semver_case(
                req_bytes,
                target_client=target_client,
                target_oracle_id=target_id,
                py_ref_client=py_ref_client,
                node_client=node_client,
            )
            case_verdicts.append((case_id, verdict.verdict, verdict.reason, verdict.executed_on_target))
            if verdict.verdict == "match":
                matched += 1
            elif verdict.verdict == "mismatch":
                mismatched += 1
                sig = compute_failure_signature(
                    "time_semver", verdict.verdict, verdict.outcome, verdict.reason or ""
                )
                minimized = delta_minimize_bytes(req_bytes, _classify, target_signature=sig)
                bundles.append(
                    FailureBundle(
                        schema_version=FAILURE_BUNDLE_SCHEMA,
                        bundle_id=f"fb-{case_id}-{sig[:8]}",
                        suite="time_semver",
                        case_id=case_id,
                        signature=sig,
                        verdict=verdict.verdict,
                        outcome=verdict.outcome,
                        reason=verdict.reason or "mismatch",
                        input_hex=minimized.hex(),
                        seed=case_seed,
                        decision_log=decision_log,
                        contract_id=TIME_SEMVER_CONTRACT_ID,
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
        suite="time_semver",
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


def replay_time_semver_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    reg = build_time_semver_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        "kova-std-time-semver"
        if ("kova-std-time-semver" in bundle.oracles and reg.has("kova-std-time-semver"))
        else "python-datetime-zoneinfo"
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    cmd = list(target_desc.command)
    if fault_mode != "none":
        cmd.extend(["--fault-mode", fault_mode])
    client = IsolatedWorkerClient(cmd, mode="batch", timeout_s=2.5, startup_timeout_s=60.0)
    try:
        return evaluate_single_time_semver_case(
            bytes.fromhex(bundle.input_hex), target_client=client, target_oracle_id=target_id
        )
    finally:
        client.close()
