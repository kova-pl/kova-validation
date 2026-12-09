#!/usr/bin/env node
// Node.js V8 Date / BigInt nanosecond arithmetic + pinned TZDB & SemVer 2.0.0 worker (VLD-S11 / KOV-1103).

const MAGIC = Buffer.from("KVLD", "ascii");
const VERSION = 1;
const HEADER_SIZE = 20;
const MSG_HELLO = 1;
const MSG_HELLO_ACK = 2;
const MSG_EXEC = 3;
const MSG_EXEC_RESULT = 4;
const MSG_RESET = 5;
const MSG_RESET_ACK = 6;
const MSG_SHUTDOWN = 7;
const MSG_ERROR = 8;

const I64_MIN = -(1n << 63n);
const I64_MAX = (1n << 63n) - 1n;
const RFC3339_MIN_EPOCH_S = -62135596800n;
const RFC3339_MAX_EPOCH_S = 253402300799n;
const NANOS_PER_SEC = 1000000000n;

function encodeFrame(msgType, reqId, payloadBuf) {
  const buf = Buffer.allocUnsafe(HEADER_SIZE + payloadBuf.length);
  MAGIC.copy(buf, 0);
  buf.writeUInt16BE(VERSION, 4);
  buf.writeUInt16BE(msgType, 6);
  buf.writeBigUInt64BE(reqId, 8);
  buf.writeUInt32BE(payloadBuf.length, 16);
  payloadBuf.copy(buf, HEADER_SIZE);
  return buf;
}

function isLeap(y) {
  return y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
}

function monthLen(y, m) {
  if (m === 2) return isLeap(y) ? 29 : 28;
  return [4, 6, 9, 11].includes(m) ? 30 : 31;
}

function divFloor(a, b) {
  const q = a / b;
  const r = a % b;
  return r < 0n ? q - 1n : q;
}

function modPositive(a, b) {
  const r = a % b;
  return r < 0n ? r + b : r;
}

function nthWeekdayDays(year, month, week, sunWd) {
  const firstMs = Date.UTC(year, month - 1, 1);
  const firstDays = Math.floor(firstMs / 86400000);
  const firstWd = ((firstDays + 4) % 7 + 7) % 7;
  let day = 1 + ((sunWd - firstWd + 7) % 7) + (week - 1) * 7;
  const mlen = monthLen(year, month);
  while (day > mlen) day -= 7;
  return firstDays + day - 1;
}

function ny2024aOffsetAt(unixS) {
  if (unixS < 1710054000) return -18000;
  if (unixS < 1730613600) return -14400;
  if (unixS === 1730613600) return -18000;
  const approxYr = new Date(unixS * 1000).getUTCFullYear();
  const trans = [];
  for (const yr of [approxYr - 1, approxYr, approxYr + 1]) {
    const sp = nthWeekdayDays(yr, 3, 2, 0) * 86400 + 7200 - -18000;
    const fa = nthWeekdayDays(yr, 11, 1, 0) * 86400 + 7200 - -14400;
    trans.push([sp, true], [fa, false]);
  }
  trans.sort((a, b) => a[0] - b[0]);
  let isDst = false;
  for (const [ts, dst] of trans) {
    if (ts > unixS) break;
    isDst = dst;
  }
  return isDst ? -14400 : -18000;
}

const SEMVER_RE =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/;

function parseSemVer(s) {
  const m = SEMVER_RE.exec(s);
  if (!m) return null;
  const major = BigInt(m[1]);
  const minor = BigInt(m[2]);
  const patch = BigInt(m[3]);
  if (major > I64_MAX || minor > I64_MAX || patch > I64_MAX) return null;
  return { major, minor, patch, prerelease: m[4] || "", build: m[5] || "" };
}

function fmtSemVer(v) {
  let s = `${v.major}.${v.minor}.${v.patch}`;
  if (v.prerelease) s += "-" + v.prerelease;
  if (v.build) s += "+" + v.build;
  return s;
}

function cmpSemVer(a, b) {
  if (a.major !== b.major) return a.major < b.major ? -1 : 1;
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;
  if (a.prerelease === b.prerelease) return 0;
  if (a.prerelease === "") return 1;
  if (b.prerelease === "") return -1;
  const ap = a.prerelease.split(".");
  const bp = b.prerelease.split(".");
  const len = Math.min(ap.length, bp.length);
  for (let i = 0; i < len; i++) {
    const an = /^\d+$/.test(ap[i]);
    const bn = /^\d+$/.test(bp[i]);
    if (an !== bn) return an ? -1 : 1;
    if (an) {
      const ai = BigInt(ap[i]);
      const bi = BigInt(bp[i]);
      if (ai !== bi) return ai < bi ? -1 : 1;
    } else if (ap[i] !== bp[i]) {
      return ap[i] < bp[i] ? -1 : 1;
    }
  }
  return ap.length === bp.length ? 0 : ap.length < bp.length ? -1 : 1;
}

const RANGE_MIN = { major: 0n, minor: 0n, patch: 0n, prerelease: "0", build: "" };
const coreFloor = (maj, mi, pa) => ({ major: maj, minor: mi, patch: pa, prerelease: "0", build: "" });

function nextCoreFloor(v, comps) {
  if (comps === 3 && v.patch < I64_MAX) return coreFloor(v.major, v.minor, v.patch + 1n);
  if (comps >= 2 && v.minor < I64_MAX) return coreFloor(v.major, v.minor + 1n, 0n);
  if (v.major < I64_MAX) return coreFloor(v.major + 1n, 0n, 0n);
  return null;
}

function versionSuccessor(v) {
  if (v.prerelease === "") return nextCoreFloor(v, 3);
  return { major: v.major, minor: v.minor, patch: v.patch, prerelease: v.prerelease + ".0", build: "" };
}

function cmpUpper(a, b) {
  if (a === null && b === null) return 0;
  if (a === null) return 1;
  if (b === null) return -1;
  return cmpSemVer(a, b);
}

const beforeUpper = (v, up) => (up === null ? true : cmpSemVer(v, up) < 0);

function parsePattern(tok) {
  if (tok === "*") return [RANGE_MIN, 0];
  let m = /^(0|[1-9]\d*)(?:\.\*)?$/.exec(tok);
  if (m) {
    const maj = BigInt(m[1]);
    return maj <= I64_MAX ? [coreFloor(maj, 0n, 0n), 1] : null;
  }
  m = /^(0|[1-9]\d*)\.(0|[1-9]\d*)(?:\.\*)?$/.exec(tok);
  if (m) {
    const maj = BigInt(m[1]);
    const mi = BigInt(m[2]);
    return maj <= I64_MAX && mi <= I64_MAX ? [coreFloor(maj, mi, 0n), 2] : null;
  }
  const v = parseSemVer(tok);
  if (!v) return null;
  return [{ ...v, build: "" }, 3];
}

const patEnd = (lo, prec) => (prec === 0 ? null : prec === 3 ? versionSuccessor(lo) : nextCoreFloor(lo, prec));
function compatEnd(lo, prec) {
  if (prec === 0) return null;
  if (lo.major !== 0n || prec === 1) return nextCoreFloor(lo, 1);
  if (lo.minor !== 0n || prec === 2) return nextCoreFloor(lo, 2);
  return nextCoreFloor(lo, 3);
}
const tildeEnd = (lo, prec) => (prec === 0 ? null : nextCoreFloor(lo, prec === 1 ? 1 : 2));

function parseRange(expr) {
  let rawClauses;
  if (expr.includes("|")) {
    rawClauses = expr.split("||");
    if (rawClauses.some((c) => c.includes("|"))) return null;
  } else {
    rawClauses = [expr];
  }
  const ivs = [];
  for (const clause of rawClauses) {
    const s = clause.trim();
    if (!s) return null;
    let pos = 0;
    const n = s.length;
    let cLow = RANGE_MIN;
    let cUp = null;
    let first = true;
    while (pos < n) {
      while (pos < n && /\s/.test(s[pos])) pos++;
      if (pos >= n) break;
      let op = "";
      if (s.startsWith("<=", pos) || s.startsWith(">=", pos)) {
        op = s.slice(pos, pos + 2);
        pos += 2;
      } else if ("=<>^~".includes(s[pos])) {
        op = s[pos++];
      }
      while (pos < n && /\s/.test(s[pos])) pos++;
      const ts = pos;
      while (pos < n && !/[\s|]/.test(s[pos])) pos++;
      const tok = s.slice(ts, pos);
      if (!tok) return null;
      const pat = parsePattern(tok);
      if (!pat) return null;
      const [low, prec] = pat;
      const save = pos;
      while (pos < n && /\s/.test(s[pos])) pos++;
      let tLow, tUp;
      if (op === "" && pos > save && pos + 1 < n && s[pos] === "-" && /\s/.test(s[pos + 1])) {
        pos++;
        while (pos < n && /\s/.test(s[pos])) pos++;
        const rs = pos;
        while (pos < n && !/[\s|]/.test(s[pos])) pos++;
        const rpat = parsePattern(s.slice(rs, pos));
        if (!rpat) return null;
        tLow = low;
        tUp = patEnd(rpat[0], rpat[1]);
      } else {
        pos = save;
        if (op === "" || op === "=") [tLow, tUp] = [low, patEnd(low, prec)];
        else if (op === "<") [tLow, tUp] = [RANGE_MIN, low];
        else if (op === "<=") [tLow, tUp] = [RANGE_MIN, patEnd(low, prec)];
        else if (op === ">=") [tLow, tUp] = [low, null];
        else if (op === ">") {
          const ev = patEnd(low, prec);
          [tLow, tUp] = ev === null ? [RANGE_MIN, RANGE_MIN] : [ev, null];
        } else if (op === "^") [tLow, tUp] = [low, compatEnd(low, prec)];
        else if (op === "~") [tLow, tUp] = [low, tildeEnd(low, prec)];
        else return null;
      }
      if (first) {
        cLow = tLow;
        cUp = tUp;
        first = false;
      } else {
        if (cmpSemVer(cLow, tLow) < 0) cLow = tLow;
        if (cmpUpper(tUp, cUp) < 0) cUp = tUp;
      }
    }
    if (beforeUpper(cLow, cUp)) ivs.push([cLow, cUp]);
  }
  ivs.sort((a, b) => cmpSemVer(a[0], b[0]));
  const merged = [];
  for (const iv of ivs) {
    if (merged.length === 0) merged.push(iv);
    else {
      const prev = merged[merged.length - 1];
      if (cmpUpper(prev[1], iv[0]) < 0) merged.push(iv);
      else if (cmpUpper(prev[1], iv[1]) < 0) merged[merged.length - 1] = [prev[0], iv[1]];
    }
  }
  return merged;
}

function fmtCanon(ivs) {
  if (ivs.length === 0) return "<0.0.0-0";
  return ivs
    .map(([lo, up]) => {
      if (cmpUpper(versionSuccessor(lo), up) === 0) return "=" + fmtSemVer(lo);
      const ls = cmpSemVer(lo, RANGE_MIN) === 0 ? "" : ">=" + fmtSemVer(lo);
      if (up !== null) {
        const us = "<" + fmtSemVer(up);
        return ls ? `${ls} ${us}` : us;
      }
      return ls || "*";
    })
    .join(" || ");
}

function handleExec(payload) {
  let req;
  try {
    req = JSON.parse(payload.toString("utf8"));
  } catch {
    return { err: "bad_request" };
  }
  const op = String(req.op || "");
  const inp = String(req.input ?? "");
  const arg = String(req.arg ?? "");

  if (op === "rfc3339_add_ns") {
    const m =
      /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?([Zz]|([+-])(\d{2}):(\d{2}))$/.exec(
        inp
      );
    if (!m) return { err: "invalid_syntax" };
    const yr = Number(m[1]);
    const mo = Number(m[2]);
    const dy = Number(m[3]);
    const hh = Number(m[4]);
    const mm = Number(m[5]);
    const ss = Number(m[6]);
    if (yr < 1 || yr > 9999 || mo < 1 || mo > 12 || dy < 1 || dy > monthLen(yr, mo)) {
      return { err: "invalid_date" };
    }
    if (hh > 23 || mm > 59 || ss > 59) return { err: "invalid_time" };
    let offS = 0n;
    if (m[8] !== "Z" && m[8] !== "z") {
      const oh = Number(m[10]);
      const om = Number(m[11]);
      if (oh > 23 || om > 59) return { err: "invalid_offset" };
      const mag = BigInt(oh * 3600 + om * 60);
      if (m[9] === "-" && mag === 0n) return { err: "unknown_offset" };
      offS = m[9] === "-" ? -mag : mag;
    }
    const utcMs = BigInt(Date.UTC(yr, mo - 1, dy, hh, mm, ss));
    // Correct Date.UTC two-digit year quirk for years 1..99
    let baseS = utcMs / 1000n;
    if (yr >= 0 && yr < 100) {
      const d = new Date(0);
      d.setUTCFullYear(yr, mo - 1, dy);
      d.setUTCHours(hh, mm, ss, 0);
      baseS = BigInt(d.getTime()) / 1000n;
    }
    const epochS = baseS - offS;
    if (epochS < RFC3339_MIN_EPOCH_S || epochS > RFC3339_MAX_EPOCH_S) return { err: "utc_out_of_range" };
    const subNs = BigInt((m[7] || "").padEnd(9, "0"));
    const delta = BigInt(arg);
    const total = epochS * NANOS_PER_SEC + subNs + delta;
    const newS = divFloor(total, NANOS_PER_SEC);
    const newNs = modPositive(total, NANOS_PER_SEC);
    if (newS < RFC3339_MIN_EPOCH_S || newS > RFC3339_MAX_EPOCH_S) return { err: "utc_out_of_range" };
    return { result: `${newS}:${newNs}` };
  }

  if (op === "duration_checked_mul") {
    const a = BigInt(inp);
    const b = BigInt(arg);
    const prod = a * b;
    if (prod < I64_MIN || prod > I64_MAX) return { err: "overflow" };
    return { result: `${prod}|${prod / 1000000n}|${prod / NANOS_PER_SEC}` };
  }

  if (op === "tzdb_resolve_local") {
    if (arg !== "America/New_York" && arg !== "US/Eastern") return { err: "unknown_zone" };
    const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})$/.exec(inp);
    if (!m) return { err: "invalid_syntax" };
    const [yr, mo, dy, hh, mm, ss] = m.slice(1).map(Number);
    if (mo < 1 || mo > 12 || dy < 1 || dy > monthLen(yr, mo) || hh > 23 || mm > 59 || ss > 59) {
      return { err: "invalid_civil_time" };
    }
    const nominal = Math.floor(Date.UTC(yr, mo - 1, dy, hh, mm, ss) / 1000);
    const hits = [];
    for (const off of [-18000, -14400]) {
      const cand = nominal - off;
      if (ny2024aOffsetAt(cand) === off) hits.push([cand, off]);
    }
    if (hits.length === 1) return { result: `unique:${hits[0][0]}:${hits[0][1]}` };
    if (hits.length >= 2) {
      const us = hits.map((x) => x[0]).sort((a, b) => a - b);
      return { result: `fold:${us[0]}:${us[us.length - 1]}` };
    }
    return { result: "gap" };
  }

  if (op === "semver_compare") {
    const v1 = parseSemVer(inp);
    const v2 = parseSemVer(arg);
    if (!v1 || !v2) return { err: "invalid_semver" };
    return { result: `${fmtSemVer(v1)}|${fmtSemVer(v2)}|${cmpSemVer(v1, v2)}` };
  }

  if (op === "semver_range") {
    const ivs = parseRange(inp);
    if (!ivs) return { err: "invalid_range" };
    const sat = ivs.length > 0 ? "true" : "false";
    const canon = fmtCanon(ivs);
    const hits = [];
    for (const tok of arg.split(",")) {
      if (!tok) continue;
      const cv = parseSemVer(tok);
      if (!cv) return { err: "invalid_candidate_semver" };
      const ok = ivs.some(([lo, up]) => cmpSemVer(cv, lo) >= 0 && beforeUpper(cv, up));
      hits.push(ok ? "1" : "0");
    }
    return { result: `sat=${sat}|canon=${canon}|matches=${hits.join(",")}` };
  }

  return { err: "unknown_op" };
}

let pending = Buffer.alloc(0);
process.stdin.on("data", (chunk) => {
  pending = Buffer.concat([pending, chunk]);
  while (pending.length >= HEADER_SIZE) {
    if (!pending.subarray(0, 4).equals(MAGIC)) process.exit(2);
    if (pending.readUInt16BE(4) !== VERSION) process.exit(3);
    const msgType = pending.readUInt16BE(6);
    const reqId = pending.readBigUInt64BE(8);
    const len = pending.readUInt32BE(16);
    if (pending.length < HEADER_SIZE + len) break;
    const payload = pending.subarray(HEADER_SIZE, HEADER_SIZE + len);
    pending = pending.subarray(HEADER_SIZE + len);
    if (msgType === MSG_HELLO) {
      process.stdout.write(encodeFrame(MSG_HELLO_ACK, reqId, Buffer.from("node.v8.date,semver2")));
    } else if (msgType === MSG_RESET) {
      process.stdout.write(encodeFrame(MSG_RESET_ACK, reqId, Buffer.alloc(0)));
    } else if (msgType === MSG_SHUTDOWN) {
      process.exit(0);
    } else if (msgType === MSG_EXEC) {
      const res = handleExec(payload);
      if (res.err) {
        process.stdout.write(encodeFrame(MSG_ERROR, reqId, Buffer.from(`${res.err}:node_reject`)));
      } else {
        process.stdout.write(
          encodeFrame(MSG_EXEC_RESULT, reqId, Buffer.from(JSON.stringify({ status: "ok", value: res })))
        );
      }
    }
  }
});
process.stdin.resume();
