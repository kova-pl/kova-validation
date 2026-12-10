"""VLD-S10 (KOV-1102): RFC 3986 URL Profile & OS-Specific Lexical Path Differential Suite."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sys
import tempfile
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

URL_PATH_CONTRACT_ID = "contract.url_path.rfc3986_and_os_lexical_path.v1"

_DEFAULT_PORTS: dict[str, int] = {
    "http": 80,
    "ws": 80,
    "https": 443,
    "wss": 443,
    "postgres": 5432,
    "postgresql": 5432,
    "redis": 6379,
}
_UNRESERVED_BYTES: frozenset[int] = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)
_HEX_BYTES: frozenset[int] = frozenset(b"0123456789ABCDEFabcdef")


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rfc3986_percent_encode(text: str) -> str:
    raw = text.encode("utf-8")
    out: list[str] = []
    for b in raw:
        if b in _UNRESERVED_BYTES:
            out.append(chr(b))
        else:
            out.append(f"%{b:02X}")
    return "".join(out)


def rfc3986_percent_decode(text: str, *, plus_as_space: bool = False) -> str | None:
    raw = text.encode("utf-8")
    buf = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if plus_as_space and ch == 0x2B:
            buf.append(0x20)
            i += 1
        elif ch == 0x25:
            if i + 2 >= n or raw[i + 1] not in _HEX_BYTES or raw[i + 2] not in _HEX_BYTES:
                return None
            val = int(raw[i + 1 : i + 3].decode("ascii"), 16)
            if val == 0:
                return None
            buf.append(val)
            i += 3
        else:
            buf.append(ch)
            i += 1
    try:
        return buf.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None


def rfc3986_query_escape(text: str) -> str:
    raw = text.encode("utf-8")
    out: list[str] = []
    for b in raw:
        if b == 0x20:
            out.append("+")
        elif b in _UNRESERVED_BYTES:
            out.append(chr(b))
        else:
            out.append(f"%{b:02X}")
    return "".join(out)


def _valid_ipv4(s: str) -> bool:
    parts = s.split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not p or len(p) > 3 or not p.isdigit():
            return False
        if len(p) > 1 and p[0] == "0":
            return False
        if int(p, 10) > 255:
            return False
    return True


def _valid_ipv6(s: str) -> bool:
    if len(s) < 2:
        return False
    idx = 0
    n = len(s)
    groups = 0
    compressed = False
    if s[0] == ":":
        if s[1] != ":":
            return False
        compressed = True
        idx = 2
        if idx == n:
            return True
    while idx < n:
        start = idx
        dotted = False
        while idx < n and s[idx] != ":":
            if s[idx] == ".":
                dotted = True
            idx += 1
        seg = s[start:idx]
        if not seg:
            return False
        if dotted:
            if idx < n or not _valid_ipv4(seg):
                return False
            groups += 2
        else:
            if len(seg) > 4 or any(ord(c) not in _HEX_BYTES for c in seg):
                return False
            groups += 1
        if idx == n:
            break
        idx += 1
        if idx < n and s[idx] == ":":
            if compressed:
                return False
            compressed = True
            idx += 1
            if idx == n:
                return True
        elif idx == n:
            return False
    return groups <= 7 if compressed else groups == 8


def _valid_ipvfuture(s: str) -> bool:
    return bool(re.fullmatch(r"[vV][0-9A-Fa-f]+\.[A-Za-z0-9\-._~!$&'()*+,;=:]+", s))


def rfc3986_remove_dot_segments(path: str) -> str:
    inp = path
    out: list[str] = []
    while inp:
        if inp.startswith("../"):
            inp = inp[3:]
        elif inp.startswith("./"):
            inp = inp[2:]
        elif inp.startswith("/./"):
            inp = "/" + inp[3:]
        elif inp == "/.":
            inp = "/"
        elif inp.startswith("/../"):
            inp = "/" + inp[4:]
            if out:
                last = "".join(out)
                slash = last.rfind("/")
                out = [last[:slash]] if slash >= 0 else []
        elif inp == "/..":
            inp = "/"
            if out:
                last = "".join(out)
                slash = last.rfind("/")
                out = [last[:slash]] if slash >= 0 else []
        elif inp in (".", ".."):
            inp = ""
        else:
            start = 1 if inp.startswith("/") else 0
            nxt = inp.find("/", start)
            if nxt < 0:
                out.append(inp)
                inp = ""
            else:
                out.append(inp[:nxt])
                inp = inp[nxt:]
    return "".join(out)


def _parse_rfc3986_url(raw: str) -> tuple[dict[str, Any] | None, str | None]:
    if raw == "":
        return None, "empty_input"
    raw_bytes = raw.encode("utf-8")
    if any(b <= 32 or b == 127 for b in raw_bytes):
        return None, "control_character"
    i = 0
    while i < len(raw_bytes):
        if raw_bytes[i] == 0x25:
            if i + 2 >= len(raw_bytes) or raw_bytes[i + 1] not in _HEX_BYTES or raw_bytes[i + 2] not in _HEX_BYTES:
                return None, "invalid_percent_encoding"
            i += 2
        i += 1

    colon = -1
    for idx, ch in enumerate(raw):
        if ch == ":":
            colon = idx
            break
        if ch in ("/", "?", "#"):
            break
    if colon <= 0:
        return None, "invalid_relative_url"
    scheme_raw = raw[:colon]
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9+\-.]*", scheme_raw):
        return None, "invalid_scheme"
    scheme = scheme_raw.lower()
    rest = raw[colon + 1 :]
    has_authority = rest.startswith("//")
    username = ""
    password: str | None = None
    host = ""
    host_literal = False
    port: int | None = None

    if has_authority:
        after_slashes = rest[2:]
        auth_end = len(after_slashes)
        for idx, ch in enumerate(after_slashes):
            if ch in ("/", "?", "#"):
                auth_end = idx
                break
        auth = after_slashes[:auth_end]
        tail_str = after_slashes[auth_end:]
        if not auth:
            return None, "invalid_host"
        at = auth.rfind("@")
        if at >= 0:
            userinfo = auth[:at]
            hostport = auth[at + 1 :]
            c_idx = userinfo.find(":")
            if c_idx >= 0:
                username = userinfo[:c_idx]
                password = userinfo[c_idx + 1 :]
            else:
                username = userinfo
        else:
            hostport = auth
        port_str: str | None = None
        if hostport.startswith("["):
            close = hostport.find("]")
            if close < 0:
                return None, "invalid_host"
            host = hostport[1:close]
            if not (_valid_ipv6(host) or _valid_ipvfuture(host)):
                return None, "invalid_host"
            host_literal = True
            if close + 1 < len(hostport):
                if hostport[close + 1] != ":":
                    return None, "invalid_host"
                port_str = hostport[close + 2 :]
        else:
            c_idx = hostport.find(":")
            if c_idx >= 0:
                host = hostport[:c_idx]
                port_str = hostport[c_idx + 1 :]
            else:
                host = hostport
        if host == "":
            return None, "invalid_host"
        if port_str is not None:
            if not port_str or not port_str.isdigit():
                return None, "invalid_port"
            pval = int(port_str, 10)
            if pval < 1 or pval > 65535:
                return None, "invalid_port"
            port = pval
    else:
        tail_str = rest

    frag: str | None = None
    h_idx = tail_str.find("#")
    if h_idx >= 0:
        frag = tail_str[h_idx + 1 :]
        tail_str = tail_str[:h_idx]
    has_query = False
    raw_query = ""
    q_idx = tail_str.find("?")
    if q_idx >= 0:
        has_query = True
        raw_query = tail_str[q_idx + 1 :]
        path = tail_str[:q_idx]
    else:
        path = tail_str

    return {
        "scheme": scheme,
        "username": username,
        "password": password,
        "host": host,
        "host_literal": host_literal,
        "port": port,
        "path": path,
        "raw_query": raw_query,
        "has_query": has_query,
        "fragment": frag,
        "has_authority": has_authority,
    }, None


def _format_url_authority(u: dict[str, Any]) -> str:
    parts: list[str] = []
    if u["username"] != "" or u["password"] is not None:
        parts.append(u["username"])
        if u["password"] is not None:
            parts.append(":" + u["password"])
        parts.append("@")
    if u["host_literal"] or ":" in u["host"]:
        parts.append("[" + u["host"] + "]")
    else:
        parts.append(u["host"])
    if u["port"] is not None:
        parts.append(f":{u['port']}")
    return "".join(parts)


def _serialize_url(u: dict[str, Any]) -> str:
    out = [u["scheme"]]
    if u["has_authority"]:
        out.append("://")
        out.append(_format_url_authority(u))
    else:
        out.append(":")
    out.append(u["path"])
    if u["raw_query"] != "" or u["has_query"]:
        out.append("?" + u["raw_query"])
    if u["fragment"] is not None:
        out.append("#" + u["fragment"])
    return "".join(out)


def _join_rfc3986_url(base: dict[str, Any], ref: str) -> tuple[dict[str, Any] | None, str | None]:
    if ref == "":
        res = dict(base)
        res["fragment"] = None
        return res, None
    ref_bytes = ref.encode("utf-8")
    if any(b <= 32 or b == 127 for b in ref_bytes):
        return None, "control_character"
    i = 0
    while i < len(ref_bytes):
        if ref_bytes[i] == 0x25:
            if i + 2 >= len(ref_bytes) or ref_bytes[i + 1] not in _HEX_BYTES or ref_bytes[i + 2] not in _HEX_BYTES:
                return None, "invalid_percent_encoding"
            i += 2
        i += 1
    colon = -1
    for idx, ch in enumerate(ref):
        if ch == ":":
            colon = idx
            break
        if ch in ("/", "?", "#"):
            break
    if colon > 0 and re.fullmatch(r"[A-Za-z][A-Za-z0-9+\-.]*", ref[:colon]):
        abs_u, err = _parse_rfc3986_url(ref)
        if err is not None or abs_u is None:
            return None, err
        abs_u["path"] = rfc3986_remove_dot_segments(abs_u["path"])
        return abs_u, None
    if ref.startswith("//"):
        if not base["has_authority"]:
            return None, "invalid_relative_url"
        auth_u, err = _parse_rfc3986_url(base["scheme"] + ":" + ref)
        if err is not None or auth_u is None:
            return None, err
        auth_u["path"] = rfc3986_remove_dot_segments(auth_u["path"])
        return auth_u, None
    if not base["has_authority"]:
        return None, "invalid_relative_url"

    frag: str | None = None
    tail = ref
    h_idx = tail.find("#")
    if h_idx >= 0:
        frag = tail[h_idx + 1 :]
        tail = tail[:h_idx]
    q_val: str | None = None
    q_idx = tail.find("?")
    if q_idx >= 0:
        q_val = tail[q_idx + 1 :]
        r_path = tail[:q_idx]
    else:
        r_path = tail

    out_path = base["path"]
    out_query = base["raw_query"]
    out_has_query = base["has_query"]
    if r_path != "":
        if r_path.startswith("/"):
            out_path = rfc3986_remove_dot_segments(r_path)
        else:
            b_path = "/" if base["path"] == "" else base["path"]
            slash = b_path.rfind("/")
            prefix = b_path[: slash + 1] if slash >= 0 else ""
            out_path = rfc3986_remove_dot_segments(prefix + r_path)
        out_query = q_val or ""
        out_has_query = q_val is not None
    elif q_val is not None:
        out_query = q_val
        out_has_query = True

    res = dict(base)
    res["path"] = out_path
    res["raw_query"] = out_query
    res["has_query"] = out_has_query
    res["fragment"] = frag
    return res, None


def _scan_lexical_path(text: str, style: str) -> tuple[str | None, bool, list[str]]:
    """Parse path into (canonical_prefix_text_or_None, has_root, components)."""
    is_win = style == "windows"
    seps = ("/", "\\") if is_win else ("/",)
    prefix: str | None = None
    rooted = False
    pos = 0
    n = len(text)

    if is_win:
        if n >= 2 and text[0] in seps and text[1] in seps:
            if n >= 4 and text[2] == "?" and text[3] in seps:
                if n >= 8 and text[4:7].upper() == "UNC" and text[7] in seps:
                    s_start = 8
                    s_end = s_start
                    while s_end < n and text[s_end] not in seps:
                        s_end += 1
                    if s_end < n and s_end > s_start:
                        sh_start = s_end + 1
                        sh_end = sh_start
                        while sh_end < n and text[sh_end] not in seps:
                            sh_end += 1
                        if sh_end > sh_start:
                            prefix = f"\\\\?\\UNC\\{text[s_start:s_end]}\\{text[sh_start:sh_end]}"
                            pos = sh_end
                            rooted = True
                elif n >= 6 and text[4].isalpha() and text[5] == ":" and (n == 6 or text[6] in seps):
                    prefix = f"\\\\?\\{text[4].upper()}:"
                    pos = 6
                if prefix is None:
                    e = 4
                    while e < n and text[e] not in seps:
                        e += 1
                    prefix = f"\\\\?\\{text[4:e]}"
                    pos = e
            elif n >= 4 and text[2] == "." and text[3] in seps:
                e = 4
                while e < n and text[e] not in seps:
                    e += 1
                prefix = f"\\\\.\\{text[4:e]}"
                pos = e
            else:
                s_start = 2
                s_end = s_start
                while s_end < n and text[s_end] not in seps:
                    s_end += 1
                if s_end < n and s_end > s_start:
                    sh_start = s_end + 1
                    sh_end = sh_start
                    while sh_end < n and text[sh_end] not in seps:
                        sh_end += 1
                    if sh_end > sh_start:
                        prefix = f"\\\\{text[s_start:s_end]}\\{text[sh_start:sh_end]}"
                        pos = sh_end
                        rooted = True
        elif n >= 2 and text[0].isalpha() and text[1] == ":":
            prefix = f"{text[0].upper()}:"
            pos = 2

    if not rooted and pos < n and text[pos] in seps:
        rooted = True
        while pos < n and text[pos] in seps:
            pos += 1
    elif rooted:
        while pos < n and text[pos] in seps:
            pos += 1

    started = rooted
    comps: list[str] = []
    while pos < n:
        while pos < n and text[pos] in seps:
            pos += 1
        if pos >= n:
            break
        end = pos
        while end < n and text[end] not in seps:
            end += 1
        tok = text[pos:end]
        pos = end
        if tok == ".":
            if not started:
                started = True
                comps.append(".")
            continue
        started = True
        comps.append(tok)
    return prefix, rooted, comps


def _normalize_lexical_path(text: str, style: str) -> str:
    is_win = style == "windows"
    sep = "\\" if is_win else "/"
    prefix, rooted, comps = _scan_lexical_path(text, style)
    parts: list[str] = []
    for c in comps:
        if c == ".":
            continue
        if c == "..":
            if parts and parts[-1] != "..":
                parts.pop()
            elif not rooted:
                parts.append("..")
        else:
            parts.append(c)

    if not parts and prefix is None and not rooted:
        return "" if text == "" else "."
    out = ""
    if prefix is not None:
        out += prefix
    if rooted:
        out += sep
    if parts:
        first = parts[0]
        if is_win and prefix is None and not rooted and len(first) >= 2 and first[0].isalpha() and first[1] == ":":
            out += f".\\{first}"
        else:
            out += first
        for p in parts[1:]:
            out += sep + p
    return out


def _join_lexical_path(base: str, child: str, style: str) -> str:
    is_win = style == "windows"
    seps = ("/", "\\") if is_win else ("/",)
    sep = "\\" if is_win else "/"
    if child == "":
        return base
    c_pref, c_root, c_comps = _scan_lexical_path(child, style)
    if c_pref is not None:
        return child
    if c_root:
        b_pref, _, _ = _scan_lexical_path(base, style)
        if b_pref is not None:
            body = sep.join(c for c in c_comps if c != ".")
            return f"{b_pref}{sep}{body}" if body else f"{b_pref}{sep}"
        return child
    if base == "":
        return child
    b_pref, b_root, b_comps = _scan_lexical_path(base, style)
    if is_win and b_pref is not None and len(b_pref) == 2 and b_pref[1] == ":" and not b_root and not b_comps:
        return base + child
    if base[-1] in seps:
        return base + child
    return base + sep + child


def eval_pure_url_path_oracle(
    raw_req: bytes,
    *,
    oracle_id: str = "rfc3986-rust-path-spec",
    fault_mode: str = "none",
) -> Observation:
    try:
        req = json.loads(raw_req.decode("utf-8"))
        op = str(req["op"])
        inp = str(req.get("input", ""))
        arg = str(req.get("arg", ""))
        style = str(req.get("style", "posix"))
    except Exception:
        return Observation(oracle_id, "reject", error_category="bad_request")

    if op == "url_parse":
        u, err = _parse_rfc3986_url(inp)
        if err is not None or u is None:
            if fault_mode == "accept_overflow_port" and err == "invalid_port":
                return Observation(oracle_id, "ok", value={"result": "scheme=https"})
            return Observation(oracle_id, "reject", error_category=err or "invalid_url")
        path_val = u["path"]
        if fault_mode == "over_normalize_parse_path":
            path_val = rfc3986_remove_dot_segments(path_val)
        eff_port = u["port"] if u["port"] is not None else _DEFAULT_PORTS.get(u["scheme"])
        eff_str = str(eff_port) if eff_port is not None else "none"
        frag_str = f"some:{u['fragment']}" if u["fragment"] is not None else "none"
        req_path = "/" if path_val == "" else path_val
        req_target = req_path if (u["raw_query"] == "" and not u["has_query"]) else f"{req_path}?{u['raw_query']}"
        u_copy = dict(u)
        u_copy["path"] = path_val
        summary = (
            f"scheme={u['scheme']}\n"
            f"authority={_format_url_authority(u)}\n"
            f"host={u['host']}\n"
            f"effective_port={eff_str}\n"
            f"path={path_val}\n"
            f"raw_query={u['raw_query']}\n"
            f"fragment={frag_str}\n"
            f"request_target={req_target}\n"
            f"serialized={_serialize_url(u_copy)}"
        )
        return Observation(oracle_id, "ok", value={"result": summary})

    if op == "url_join":
        base, err = _parse_rfc3986_url(inp)
        if err is not None or base is None:
            return Observation(oracle_id, "reject", error_category=err or "invalid_url")
        joined, j_err = _join_rfc3986_url(base, arg)
        if j_err is not None or joined is None:
            return Observation(oracle_id, "reject", error_category=j_err or "invalid_relative_url")
        return Observation(oracle_id, "ok", value={"result": _serialize_url(joined)})

    if op == "percent_roundtrip":
        enc = rfc3986_percent_encode(inp)
        dec = rfc3986_percent_decode(enc)
        if dec is None:
            return Observation(oracle_id, "reject", error_category="invalid_percent_encoding")
        return Observation(oracle_id, "ok", value={"result": f"{enc}|{dec}"})

    if op == "percent_decode":
        dec = rfc3986_percent_decode(inp)
        if dec is None:
            return Observation(oracle_id, "reject", error_category="invalid_percent_encoding")
        return Observation(oracle_id, "ok", value={"result": dec})

    if op == "query_params":
        entries: list[tuple[str, str]] = []
        if inp != "":
            for seg in inp.split("&"):
                if seg == "":
                    continue
                eq = seg.find("=")
                k_raw = seg[:eq] if eq >= 0 else seg
                v_raw = seg[eq + 1 :] if eq >= 0 else ""
                k = rfc3986_percent_decode(k_raw, plus_as_space=True)
                v = rfc3986_percent_decode(v_raw, plus_as_space=True)
                if k is None or v is None:
                    return Observation(oracle_id, "reject", error_category="invalid_percent_encoding")
                entries.append((k, v))
        encoded = "&".join(f"{rfc3986_query_escape(k)}={rfc3986_query_escape(v)}" for k, v in entries)
        return Observation(oracle_id, "ok", value={"result": f"{len(entries)}|{encoded}"})

    if op == "path_inspect":
        if "\x00" in inp or "\x00" in arg:
            return Observation(oracle_id, "reject", error_category="embedded_nul")
        prefix, rooted, comps = _scan_lexical_path(inp, style)
        is_abs = (prefix is not None and rooted) if style == "windows" else rooted
        file_name: str | None = None
        for c in comps:
            if c == ".":
                continue
            if c == "..":
                file_name = None
            else:
                file_name = c
        if file_name is None:
            stem: str | None = None
            ext: str | None = None
        else:
            dot = file_name.rfind(".")
            if dot <= 0:
                stem = file_name
                ext = None
            else:
                stem = file_name[:dot]
                ext = file_name[dot + 1 :]
        norm = _normalize_lexical_path(inp, style)
        joined_norm = _normalize_lexical_path(_join_lexical_path(inp, arg, style), style)
        summary = (
            f"abs={'true' if is_abs else 'false'}\n"
            f"root={'true' if rooted else 'false'}\n"
            f"name={f'some:{file_name}' if file_name is not None else 'none'}\n"
            f"stem={f'some:{stem}' if stem is not None else 'none'}\n"
            f"ext={f'some:{ext}' if ext is not None else 'none'}\n"
            f"norm={norm}\n"
            f"joined_norm={joined_norm}"
        )
        return Observation(oracle_id, "ok", value={"result": summary})

    return Observation(oracle_id, "reject", error_category="unknown_op")


_VALID_URLS: tuple[tuple[str, bool], ...] = (
    ("https://api.kova.lang:8443/v1/health?verbose=1#ok", True),
    ("http://example.com/a/b/c?x=1&y=2", True),
    ("postgres://admin@db.local/app", True),
    ("redis://cache.local:6380/0", True),
    ("HTTP:// UpperCase.Example/a/../b", False),  # space -> invalid, Wait: keep valid separate!
)
_CLEAN_VALID_URLS: tuple[tuple[str, bool], ...] = (
    ("https://api.kova.lang:8443/v1/health?verbose=1#ok", True),
    ("http://example.com/a/b/c?x=1&y=2", True),
    ("postgres://admin@db.local/app", True),
    ("redis://cache.local:6380/0", True),
    ("http://Example.ORG:80/raw/../keep", False),
    ("urn:kova:pkg:stdlib", True),
)
_INVALID_URLS: tuple[tuple[str, bool], ...] = (
    ("", True),
    ("/relative/only", True),
    ("https://example.com:99999/x", True),
    ("https://example.com:0/x", False),
    ("https://example.com/bad%2Z", False),
    ("https://[::1/unclosed", True),
)
_POSIX_PATHS: tuple[tuple[str, str], ...] = (
    ("/usr/local/../bin/kova", "../lib/libkova.a"),
    ("src/./parser/../ast/node.kova", "tests/mod.kova"),
    (".clang-format", "sub/dir/file.txt"),
    ("../shared/schema.v1.json", "lock.json"),
)
_WIN_PATHS: tuple[tuple[str, str], ...] = (
    ("C:\\Program Files\\Kova\\..\\Bin\\kova.exe", "..\\Lib\\core.kova"),
    ("C:rel\\..\\pkg\\mod.kova", "sub\\item.kova"),
    ("\\\\buildsrv\\artifacts\\v1\\..\\v2\\app.zip", "manifest.json"),
)


def generate_url_path_case(
    seed: int,
    index: int,
    *,
    replay_decisions: list[int] | None = None,
) -> GeneratedCase:
    rng = SplitMix64(seed ^ ((index + 1) * 0x9E3779B97F4A7C15))
    log = DecisionLog.for_replay(replay_decisions) if replay_decisions is not None else DecisionLog()
    kind = log.draw(rng, 5)
    if kind == 0:
        is_valid = log.draw(rng, 4) > 0
        if is_valid:
            u, compat = _CLEAN_VALID_URLS[log.draw(rng, len(_CLEAN_VALID_URLS))]
        else:
            u, compat = _INVALID_URLS[log.draw(rng, len(_INVALID_URLS))]
        payload = {"op": "url_parse", "input": u, "arg": "", "style": "posix", "whatwg_compatible": compat}
        validity = "valid" if is_valid else "invalid"
    elif kind == 1:
        refs = ("../v2/index.html?ok=1", "/root/./app", "?only=query#frag", "sub/file.kova")
        ref = refs[log.draw(rng, len(refs))]
        payload = {
            "op": "url_join",
            "input": "https://docs.kova.lang/v1/guide/start.html",
            "arg": ref,
            "style": "posix",
            "whatwg_compatible": True,
        }
        validity = "valid"
    elif kind == 2:
        samples = ("hello world 100%", "αβγ/δ?x=1&y=2", "tilde~_.-unreserved")
        s = samples[log.draw(rng, len(samples))]
        payload = {"op": "percent_roundtrip", "input": s, "arg": "", "style": "posix", "whatwg_compatible": True}
        validity = "valid"
    elif kind == 3:
        p, c = _POSIX_PATHS[log.draw(rng, len(_POSIX_PATHS))]
        payload = {"op": "path_inspect", "input": p, "arg": c, "style": "posix", "whatwg_compatible": True}
        validity = "valid"
    else:
        p, c = _WIN_PATHS[log.draw(rng, len(_WIN_PATHS))]
        payload = {"op": "path_inspect", "input": p, "arg": c, "style": "windows", "whatwg_compatible": True}
        validity = "valid"

    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return GeneratedCase(
        f"fuzz-urlpath-{seed}-{index}",
        seed,
        index,
        validity,
        raw,
        tuple(log.decisions),
    )


def build_url_path_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    py_worker = repo_root / "vld" / "workers" / "python_url_path_worker.py"
    node_worker = repo_root / "vld" / "workers" / "node_url_path_worker.mjs"
    kova_worker = repo_root / "vld" / "workers" / "kova_url_path_worker.py"
    resolved_kova = resolve_kova_binary(kova_binary)

    if resolved_kova is not None and kova_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="kova-std-url-path",
                language="kova",
                version=f"kova:{resolved_kova.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-rfc3986-url-and-lexical-path",
                source_sha256=_file_sha256(kova_worker),
                command=(sys.executable, str(kova_worker), "--kova-bin", str(resolved_kova)),
            )
        )
    reg.register(
        OracleDescriptor(
            oracle_id="rfc3986-rust-path-spec",
            language="python",
            version="1.0.0",
            license="Apache-2.0 OR MIT",
            underlying_impl="cleanroom-rfc3986-and-rust-path-spec",
            source_sha256=_file_sha256(Path(__file__)),
            command=None,
        )
    )
    reg.register(
        OracleDescriptor(
            oracle_id="python-urllib-pathlib",
            language="python",
            version=f"cpython-{sys.version_info.major}.{sys.version_info.minor}",
            license="PSF-2.0",
            underlying_impl="cpython-urllib-pathlib",
            source_sha256=_file_sha256(py_worker),
            command=(sys.executable, str(py_worker)),
        )
    )
    node_bin = shutil.which("node")
    if node_bin and node_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="node-whatwg-url",
                language="javascript",
                version="node-ada-url-path",
                license="MIT",
                underlying_impl="ada-url-v8",
                source_sha256=_file_sha256(node_worker),
                command=(node_bin, str(node_worker)),
            )
        )
    return reg


def evaluate_single_url_path_case(
    raw_req: bytes,
    *,
    target_client: IsolatedWorkerClient,
    target_oracle_id: str,
    py_ref_client: IsolatedWorkerClient | None = None,
    node_client: IsolatedWorkerClient | None = None,
) -> ComparisonVerdict:
    target_obs = execute_json_worker(target_client, target_oracle_id, raw_req)
    refs = [eval_pure_url_path_oracle(raw_req, oracle_id="rfc3986-rust-path-spec")]
    try:
        whatwg_compat = bool(json.loads(raw_req.decode("utf-8")).get("whatwg_compatible", True))
    except Exception:
        whatwg_compat = False

    if py_ref_client is not None:
        py_obs = execute_json_worker(py_ref_client, "python-urllib-pathlib", raw_req)
        if py_obs.outcome != "infra_error":
            refs.append(py_obs)
    if node_client is not None and whatwg_compat:
        node_obs = execute_json_worker(node_client, "node-whatwg-url", raw_req)
        if node_obs.outcome != "infra_error":
            refs.append(node_obs)
    return arbitrate_oracles(target_obs, refs, mode="typed_structural")


def run_url_path_suite(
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
    reg = build_url_path_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        ("kova-std-url-path" if reg.has("kova-std-url-path") else "python-urllib-pathlib")
        if target == "auto"
        else target
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    target_cmd = list(target_desc.command)
    if fault_mode != "none":
        target_cmd.extend(["--fault-mode", fault_mode])

    target_client = IsolatedWorkerClient(target_cmd, mode="batch", timeout_s=2.5, startup_timeout_s=45.0)
    py_ref_client: IsolatedWorkerClient | None = None
    oracles_used = [target_id, "rfc3986-rust-path-spec"]
    if target_id != "python-urllib-pathlib":
        py_desc = reg.get("python-urllib-pathlib")
        assert py_desc.command is not None
        py_ref_client = IsolatedWorkerClient(py_desc.command, mode="batch", timeout_s=2.5, startup_timeout_s=15.0)
        oracles_used.append("python-urllib-pathlib")

    node_client: IsolatedWorkerClient | None = None
    if use_node_oracle and reg.has("node-whatwg-url"):
        node_desc = reg.get("node-whatwg-url")
        assert node_desc.command is not None
        node_client = IsolatedWorkerClient(node_desc.command, mode="batch", timeout_s=2.5, startup_timeout_s=15.0)
        oracles_used.append("node-whatwg-url")

    cases: list[tuple[str, bytes, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        raw_corpus: list[dict[str, Any]] = json.loads(
            (repo_root / "suites" / "url_path" / "rfc3986_os_path_corpus.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as cas_dir:
            cas = CorpusCAS(Path(cas_dir))
            for item in raw_corpus:
                req = json.dumps(item["request"], sort_keys=True, ensure_ascii=False).encode("utf-8")
                entry = cas.put_bytes(
                    req,
                    suite="url_path",
                    case_id=item["case_id"],
                    validity="valid" if item["expected"] == "ok" else "invalid",
                    provenance="rfc3986_and_os_path_corpus",
                    license_spdx="Apache-2.0 OR MIT",
                )
                cases.append((entry.case_id, cas.get_bytes(entry.sha256), None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            gc = generate_url_path_case(seed, idx)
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
        v = evaluate_single_url_path_case(b, target_client=target_client, target_oracle_id=target_id)
        if v.verdict == "match":
            return None
        return compute_failure_signature("url_path", v.verdict, v.outcome, v.reason or "")

    try:
        target_client.start()
        for case_id, req_bytes, case_seed, decision_log in cases:
            verdict = evaluate_single_url_path_case(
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
                    "url_path", verdict.verdict, verdict.outcome, verdict.reason or ""
                )
                minimized = delta_minimize_bytes(req_bytes, _classify, target_signature=sig)
                bundles.append(
                    FailureBundle(
                        schema_version=FAILURE_BUNDLE_SCHEMA,
                        bundle_id=f"fb-{case_id}-{sig[:8]}",
                        suite="url_path",
                        case_id=case_id,
                        signature=sig,
                        verdict=verdict.verdict,
                        outcome=verdict.outcome,
                        reason=verdict.reason or "mismatch",
                        input_hex=minimized.hex(),
                        seed=case_seed,
                        decision_log=decision_log,
                        contract_id=URL_PATH_CONTRACT_ID,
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
        suite="url_path",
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


def replay_url_path_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    reg = build_url_path_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        "kova-std-url-path"
        if ("kova-std-url-path" in bundle.oracles and reg.has("kova-std-url-path"))
        else "python-urllib-pathlib"
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    cmd = list(target_desc.command)
    if fault_mode != "none":
        cmd.extend(["--fault-mode", fault_mode])
    client = IsolatedWorkerClient(cmd, mode="batch", timeout_s=2.5, startup_timeout_s=45.0)
    try:
        return evaluate_single_url_path_case(
            bytes.fromhex(bundle.input_hex), target_client=client, target_oracle_id=target_id
        )
    finally:
        client.close()
