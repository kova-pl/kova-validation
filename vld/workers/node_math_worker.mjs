#!/usr/bin/env node
// Node.js V8 IEEE-754 DataView bit-exact, totalOrder, BigInt fixed-scale Decimal & i64 worker (VLD-S07 / KOV-1093).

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

const I64_MIN = -9223372036854775808n;
const I64_MAX = 9223372036854775807n;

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

function bitsToF64(hex16) {
  if (!/^[0-9a-fA-F]{16}$/.test(hex16)) return null;
  const dv = new DataView(new ArrayBuffer(8));
  dv.setBigUint64(0, BigInt("0x" + hex16), false);
  return { val: dv.getFloat64(0, false), bits: BigInt("0x" + hex16) };
}

function f64ToNormHex(val) {
  if (Number.isNaN(val)) return "NAN";
  const dv = new DataView(new ArrayBuffer(8));
  dv.setFloat64(0, val, false);
  return dv.getBigUint64(0, false).toString(16).padStart(16, "0");
}

function totalCmpBits(b1, b2) {
  const s1 = (b1 >> 63n) & 1n;
  const s2 = (b2 >> 63n) & 1n;
  if (s1 !== s2) return s1 === 1n ? -1 : 1;
  if (b1 === b2) return 0;
  const lt = b1 < b2;
  return (lt !== (s1 === 1n)) ? -1 : 1;
}

const DECIMAL_MAX = (1n << 96n) - 1n;
const DECIMAL_MAX_SCALE = 28n;

function parseDecimal(s) {
  if (s.length === 0) return { err: "invalid_decimal" };
  let idx = 0;
  let neg = false;
  if (s[0] === "-" || s[0] === "+") {
    neg = s[0] === "-";
    idx = 1;
  }
  const start = idx;
  let fracStart = -1;
  let val = 0n;
  while (idx < s.length) {
    const ch = s.charCodeAt(idx);
    if (ch === 46 && fracStart === -1 && idx > start) {
      fracStart = idx + 1;
    } else if (ch >= 48 && ch <= 57) {
      if (fracStart >= 0 && idx - fracStart >= DECIMAL_MAX_SCALE) return { err: "invalid_scale" };
      val = val * 10n + BigInt(ch - 48);
      if (val > DECIMAL_MAX) return { err: "integer_overflow" };
    } else {
      return { err: "invalid_decimal" };
    }
    idx++;
  }
  if (s.length === start || fracStart === s.length) return { err: "invalid_decimal" };
  const scale = fracStart >= 0 ? BigInt(s.length - fracStart) : 0n;
  const scaled = neg ? -val : val;
  return { scaled, scale };
}

function formatDecimal(scaled, scale) {
  if (scale === 0n) return `${scaled}|0`;
  const neg = scaled < 0n;
  const digits = (neg ? -scaled : scaled).toString(10);
  const sc = Number(scale);
  if (digits.length > sc) {
    const split = digits.length - sc;
    return `${neg ? "-" : ""}${digits.slice(0, split)}.${digits.slice(split)}|${scale}`;
  }
  return `${neg ? "-" : ""}0.${"0".repeat(sc - digits.length)}${digits}|${scale}`;
}

function fitDecimal(scaled, scale) {
  const neg = scaled < 0n;
  const magnitude = neg ? -scaled : scaled;
  for (let places = scale < DECIMAL_MAX_SCALE ? scale : DECIMAL_MAX_SCALE; places >= 0n; places--) {
    const unit = 10n ** (scale - places);
    const whole = magnitude / unit;
    const twiceRemainder = 2n * (magnitude % unit);
    const increment = twiceRemainder > unit || (twiceRemainder === unit && whole % 2n === 1n);
    const nearest = whole + BigInt(increment);
    if (nearest <= DECIMAL_MAX) return { result: formatDecimal(neg ? -nearest : nearest, places) };
    const upper = (DECIMAL_MAX / 10n + 1n) * 10n;
    if (places > 0n && 2n * magnitude < (DECIMAL_MAX + upper) * unit) {
      return { result: formatDecimal(neg ? -DECIMAL_MAX : DECIMAL_MAX, places) };
    }
  }
  return { err: "integer_overflow" };
}

function handleExec(payload) {
  const parts = payload.toString("utf8").replace(/[\r\n]+$/, "").split("\t");
  if (parts.length !== 4) return { err: "bad_request" };
  const [op, subop, arg1, arg2] = parts;

  if (op === "f64") {
    const f1 = bitsToF64(arg1);
    if (!f1) return { err: "bad_f64_hex" };
    if (subop === "total_cmp") {
      const f2 = bitsToF64(arg2);
      if (!f2) return { err: "bad_f64_hex" };
      return { result: String(totalCmpBits(f1.bits, f2.bits)) };
    }
    if (subop === "min" || subop === "max") {
      const f2 = bitsToF64(arg2);
      if (!f2) return { err: "bad_f64_hex" };
      if (Number.isNaN(f1.val) || Number.isNaN(f2.val)) return { result: "NAN" };
      const r = subop === "min" ? Math.min(f1.val, f2.val) : Math.max(f1.val, f2.val);
      return { result: f64ToNormHex(r) };
    }
    if (subop === "abs") return { result: f64ToNormHex(Math.abs(f1.val)) };
    if (subop === "sqrt") return { result: f64ToNormHex(Math.sqrt(f1.val)) };
    if (subop === "floor") return { result: f64ToNormHex(Math.floor(f1.val)) };
    if (subop === "ceil") return { result: f64ToNormHex(Math.ceil(f1.val)) };
    if (subop === "classify") {
      const tag = Number.isNaN(f1.val) ? "nan" : (!Number.isFinite(f1.val) ? "inf" : "finite");
      return { result: tag };
    }
  }

  if (op === "decimal") {
    const d1 = parseDecimal(arg1);
    if (d1.err) return d1;
    if (subop === "parse_fmt") return { result: formatDecimal(d1.scaled, d1.scale) };
    const d2 = parseDecimal(arg2);
    if (d2.err) return d2;
    if (subop === "add" || subop === "sub") {
      const sc = d1.scale > d2.scale ? d1.scale : d2.scale;
      const lhs = d1.scaled * 10n ** (sc - d1.scale);
      const rhs = d2.scaled * 10n ** (sc - d2.scale);
      return fitDecimal(subop === "sub" ? lhs - rhs : lhs + rhs, sc);
    }
    if (subop === "mul") {
      return fitDecimal(d1.scaled * d2.scaled, d1.scale + d2.scale);
    }
  }

  if (op === "int") {
    let x;
    try { x = BigInt(arg1); } catch { return { err: "integer_overflow" }; }
    if (x < I64_MIN || x > I64_MAX) return { err: "integer_overflow" };
    if (subop === "abs_i64") {
      const r = x === I64_MIN ? I64_MAX : (x < 0n ? -x : x);
      return { result: r.toString(10) };
    }
    if (subop === "gcd_i64") {
      let y;
      try { y = BigInt(arg2); } catch { return { err: "integer_overflow" }; }
      if (y < I64_MIN || y > I64_MAX) return { err: "integer_overflow" };
      let a = x < 0n ? -x : x;
      let b = y < 0n ? -y : y;
      while (b !== 0n) { const t = a % b; a = b; b = t; }
      return { result: a.toString(16).padStart(16, "0") };
    }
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
      process.stdout.write(encodeFrame(MSG_HELLO_ACK, reqId, Buffer.from("node.v8.math,ieee754,decimal,i64")));
    } else if (msgType === MSG_RESET) {
      process.stdout.write(encodeFrame(MSG_RESET_ACK, reqId, Buffer.alloc(0)));
    } else if (msgType === MSG_SHUTDOWN) {
      process.exit(0);
    } else if (msgType === MSG_EXEC) {
      const res = handleExec(payload);
      if (res.err) {
        process.stdout.write(encodeFrame(MSG_ERROR, reqId, Buffer.from(`${res.err}:node_reject`)));
      } else {
        process.stdout.write(encodeFrame(MSG_EXEC_RESULT, reqId, Buffer.from(JSON.stringify({ status: "ok", value: res }))));
      }
    }
  }
});
process.stdin.resume();
