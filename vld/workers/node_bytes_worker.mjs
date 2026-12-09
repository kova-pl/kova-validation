#!/usr/bin/env node
// Node.js V8 Buffer / strict RFC 4648 / CRC-32 / CRC-32C / LEB128 / XXH3 worker (VLD-S05 / KOV-1091).

import zlib from "node:zlib";

process.stdin.resume();

const MSG_HELLO = 1;
const MSG_HELLO_ACK = 2;
const MSG_EXEC = 3;
const MSG_EXEC_RESULT = 4;
const MSG_RESET = 5;
const MSG_RESET_ACK = 6;
const MSG_SHUTDOWN = 7;
const MAGIC = Buffer.from("KVLD", "ascii");
const VERSION = 1;
const HEADER_SIZE = 20;
const MSG_ERROR = 8;

const ALPHABETS = {
  b16_lower: { alpha: "0123456789abcdef", bits: 4, pad: false, caseInsensitiveDecode: true },
  b16_upper: { alpha: "0123456789ABCDEF", bits: 4, pad: false, caseInsensitiveDecode: true },
  b32_pad: { alpha: "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", bits: 5, pad: true, group: 8 },
  b32_nopad: { alpha: "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", bits: 5, pad: false, group: 8 },
  b32hex_pad: { alpha: "0123456789ABCDEFGHIJKLMNOPQRSTUV", bits: 5, pad: true, group: 8 },
  b32hex_nopad: { alpha: "0123456789ABCDEFGHIJKLMNOPQRSTUV", bits: 5, pad: false, group: 8 },
  b64_pad: { alpha: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", bits: 6, pad: true, group: 4 },
  b64_nopad: { alpha: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", bits: 6, pad: false, group: 4 },
  b64url_pad: { alpha: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", bits: 6, pad: true, group: 4 },
  b64url_nopad: { alpha: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", bits: 6, pad: false, group: 4 },
};

function rfc4648Encode(variant, buf) {
  const cfg = ALPHABETS[variant];
  if (!cfg) return { err: "unknown_base" };
  if (cfg.bits === 4) {
    const h = buf.toString("hex");
    return { hex: Buffer.from(variant === "b16_upper" ? h.toUpperCase() : h, "ascii").toString("hex") };
  }
  let out = "";
  let acc = 0;
  let accBits = 0;
  for (const b of buf) {
    acc = (acc << 8) | b;
    accBits += 8;
    while (accBits >= cfg.bits) {
      accBits -= cfg.bits;
      out += cfg.alpha[(acc >> accBits) & ((1 << cfg.bits) - 1)];
    }
  }
  if (accBits > 0) {
    out += cfg.alpha[(acc << (cfg.bits - accBits)) & ((1 << cfg.bits) - 1)];
  }
  if (cfg.pad && out.length % cfg.group !== 0) {
    out += "=".repeat(cfg.group - (out.length % cfg.group));
  }
  return { hex: Buffer.from(out, "ascii").toString("hex") };
}

function rfc4648Decode(variant, buf) {
  const cfg = ALPHABETS[variant];
  if (!cfg) return { err: "unknown_base" };
  const s = buf.toString("latin1");
  if (cfg.bits === 4) {
    if (s.includes("=")) return { err: "invalid_padding" };
    if (!/^[0-9a-fA-F]*$/.test(s)) return { err: "invalid_alphabet" };
    if (s.length % 2 !== 0) return { err: "invalid_length" };
    return { hex: Buffer.from(s, "hex").toString("hex") };
  }
  let seenPad = false;
  let padCount = 0;
  let dataChars = "";
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === "=") {
      if (!cfg.pad) return { err: "invalid_padding" };
      seenPad = true;
      padCount++;
    } else {
      if (seenPad) return { err: "invalid_padding" };
      if (!cfg.alpha.includes(ch)) return { err: "invalid_alphabet" };
      dataChars += ch;
    }
  }
  if (cfg.pad && s.length % cfg.group !== 0) return { err: "invalid_padding" };
  const validRem = cfg.bits === 6 ? [0, 2, 3] : [0, 2, 4, 5, 7];
  const rem = dataChars.length % cfg.group;
  if (!validRem.includes(rem)) return { err: cfg.pad ? "invalid_padding" : "invalid_length" };
  if (cfg.pad && rem === 0 && padCount > 0) return { err: "invalid_padding" };

  let acc = 0;
  let accBits = 0;
  const bytes = [];
  for (let i = 0; i < dataChars.length; i++) {
    acc = (acc << cfg.bits) | cfg.alpha.indexOf(dataChars[i]);
    accBits += cfg.bits;
    if (accBits >= 8) {
      accBits -= 8;
      bytes.push((acc >> accBits) & 0xff);
    }
  }
  if (accBits > 0 && (acc & ((1 << accBits) - 1)) !== 0) {
    return { err: "invalid_trailing_bits" };
  }
  return { hex: Buffer.from(bytes).toString("hex") };
}

function crc32Poly(buf, poly) {
  let rem = 0xffffffff;
  for (const b of buf) {
    rem ^= b;
    for (let i = 0; i < 8; i++) {
      rem = (rem & 1) !== 0 ? ((rem >>> 1) ^ poly) : (rem >>> 1);
    }
  }
  return (~rem) >>> 0;
}

const XXH3_SECRET = Uint8Array.from([
  0xb8,0xfe,0x6c,0x39,0x23,0xa4,0x4b,0xbe,0x7c,0x01,0x81,0x2c,0xf7,0x21,0xad,0x1c,
  0xde,0xd4,0x6d,0xe9,0x83,0x90,0x97,0xdb,0x72,0x40,0xa4,0xa4,0xb7,0xb3,0x67,0x1f,
  0xcb,0x79,0xe6,0x4e,0xcc,0xc0,0xe5,0x78,0x82,0x5a,0xd0,0x7d,0xcc,0xff,0x72,0x21,
  0xb8,0x08,0x46,0x74,0xf7,0x43,0x24,0x8e,0xe0,0x35,0x90,0xe6,0x81,0x3a,0x26,0x4c,
  0x3c,0x28,0x52,0xbb,0x91,0xc3,0x00,0xcb,0x88,0xd0,0x65,0x8b,0x1b,0x53,0x2e,0xa3,
  0x71,0x64,0x48,0x97,0xa2,0x0d,0xf9,0x4e,0x38,0x19,0xef,0x46,0xa9,0xde,0xac,0xd8,
  0xa8,0xfa,0x76,0x3f,0xe3,0x9c,0x34,0x3f,0xf9,0xdc,0xbb,0xc7,0xc7,0x0b,0x4f,0x1d,
  0x8a,0x51,0xe0,0x4b,0xcd,0xb4,0x59,0x31,0xc8,0x9f,0x7e,0xc9,0xd9,0x78,0x73,0x64,
  0xea,0xc5,0xac,0x83,0x34,0xd3,0xeb,0xc3,0xc5,0x81,0xa0,0xff,0xfa,0x13,0x63,0xeb,
  0x17,0x0d,0xdd,0x51,0xb7,0xf0,0xda,0x49,0xd3,0x16,0x55,0x26,0x29,0xd4,0x68,0x9e,
  0x2b,0x16,0xbe,0x58,0x7d,0x47,0xa1,0xfc,0x8f,0xf8,0xb8,0xd1,0x7a,0xd0,0x31,0xce,
  0x45,0xcb,0x3a,0x8f,0x95,0x16,0x04,0x28,0xaf,0xd7,0xfb,0xca,0xbb,0x4b,0x40,0x7e,
]);
const M64 = 0xffffffffffffffffn;
const P32_1 = 0x9e3779b1n, P32_2 = 0x85ebca77n, P32_3 = 0xc2b2ae3dn;
const P64_1 = 0x9e3779b185ebca87n, P64_2 = 0xc2b2ae3d27d4eb4fn, P64_3 = 0x165667b19e3779f9n;
const P64_4 = 0x85ebca77c2b2ae63n, P64_5 = 0x27d4eb2f165667c5n;
const PMX1 = 0x165667919e3779f9n, PMX2 = 0x9fb21c651e98df25n;

function rd32(a, o) {
  return BigInt((a[o]) | (a[o+1]<<8) | (a[o+2]<<16) | ((a[o+3]<<24)>>>0)) & 0xffffffffn;
}
function rd64(a, o) {
  return rd32(a, o) | (rd32(a, o+4) << 32n);
}
function swap32(x) {
  x &= 0xffffffffn;
  return (((x & 0xffn) << 24n) | ((x & 0xff00n) << 8n) | ((x >> 8n) & 0xff00n) | (x >> 24n)) & 0xffffffffn;
}
function swap64(x) {
  let r = 0n;
  for (let i = 0n; i < 8n; i++) r = (r << 8n) | ((x >> (i * 8n)) & 0xffn);
  return r;
}
function mul128fold64(a, b) {
  const p = (a & M64) * (b & M64);
  return ((p & M64) ^ (p >> 64n)) & M64;
}
function av64(h) {
  h = (h ^ (h >> 33n)) & M64;
  h = (h * P64_2) & M64;
  h = (h ^ (h >> 29n)) & M64;
  h = (h * P64_3) & M64;
  return (h ^ (h >> 32n)) & M64;
}
function av3(h) {
  h = (h ^ (h >> 37n)) & M64;
  h = (h * PMX1) & M64;
  return (h ^ (h >> 32n)) & M64;
}
function mix16(inp, io, sec, so, seed) {
  const lo = rd64(inp, io), hi = rd64(inp, io + 8);
  const slo = (rd64(sec, so) + seed) & M64, shi = (rd64(sec, so + 8) - seed) & M64;
  return mul128fold64(lo ^ slo, hi ^ shi);
}
function xxh3_64(buf, seed) {
  const n = buf.length;
  if (n === 0) {
    return av64(seed ^ rd64(XXH3_SECRET, 56) ^ rd64(XXH3_SECRET, 64));
  }
  if (n <= 3) {
    const c1 = BigInt(buf[0]), c2 = BigInt(buf[n >> 1]), c3 = BigInt(buf[n - 1]);
    const comb = ((c1 << 16n) | (c2 << 24n) | c3 | (BigInt(n) << 8n)) & 0xffffffffn;
    const bf = ((rd32(XXH3_SECRET, 0) ^ rd32(XXH3_SECRET, 4)) + seed) & M64;
    return av64(comb ^ bf);
  }
  if (n <= 8) {
    const s = seed ^ (swap32(seed & 0xffffffffn) << 32n);
    const i1 = rd32(buf, 0), i2 = rd32(buf, n - 4);
    const bf = ((rd64(XXH3_SECRET, 8) ^ rd64(XXH3_SECRET, 16)) - s) & M64;
    let x = ((i2 + (i1 << 32n)) & M64) ^ bf;
    x ^= ((x << 49n) | (x >> 15n) ^ ((x << 24n) | (x >> 40n))) & M64;
    x = (x * PMX2) & M64;
    x = (x ^ (((x >> 35n) + BigInt(n)) & M64)) & M64;
    x = (x * PMX2) & M64;
    return (x ^ (x >> 28n)) & M64;
  }
  if (n <= 16) {
    const bf1 = ((rd64(XXH3_SECRET, 24) ^ rd64(XXH3_SECRET, 32)) + seed) & M64;
    const bf2 = ((rd64(XXH3_SECRET, 40) ^ rd64(XXH3_SECRET, 48)) - seed) & M64;
    const lo = rd64(buf, 0) ^ bf1, hi = rd64(buf, n - 8) ^ bf2;
    const acc = (BigInt(n) + swap64(lo) + hi + mul128fold64(lo, hi)) & M64;
    return av3(acc);
  }
  if (n <= 128) {
    let acc = (BigInt(n) * P64_1) & M64;
    if (n > 32) {
      if (n > 64) {
        if (n > 96) {
          acc = (acc + mix16(buf, 48, XXH3_SECRET, 96, seed) + mix16(buf, n - 64, XXH3_SECRET, 112, seed)) & M64;
        }
        acc = (acc + mix16(buf, 32, XXH3_SECRET, 64, seed) + mix16(buf, n - 48, XXH3_SECRET, 80, seed)) & M64;
      }
      acc = (acc + mix16(buf, 16, XXH3_SECRET, 32, seed) + mix16(buf, n - 32, XXH3_SECRET, 48, seed)) & M64;
    }
    acc = (acc + mix16(buf, 0, XXH3_SECRET, 0, seed) + mix16(buf, n - 16, XXH3_SECRET, 16, seed)) & M64;
    return av3(acc);
  }
  if (n <= 240) {
    let acc = (BigInt(n) * P64_1) & M64;
    const nbRounds = Math.floor(n / 16);
    for (let i = 0; i < 8; i++) acc = (acc + mix16(buf, 16 * i, XXH3_SECRET, 16 * i, seed)) & M64;
    acc = av3(acc);
    for (let i = 8; i < nbRounds; i++) acc = (acc + mix16(buf, 16 * i, XXH3_SECRET, 16 * (i - 8) + 3, seed)) & M64;
    acc = (acc + mix16(buf, n - 16, XXH3_SECRET, 119, seed)) & M64;
    return av3(acc);
  }
  const sec = new Uint8Array(XXH3_SECRET);
  if (seed !== 0n) {
    for (let i = 0; i < 12; i++) {
      const lo = (rd64(XXH3_SECRET, i * 16) + seed) & M64;
      const hi = (rd64(XXH3_SECRET, i * 16 + 8) - seed) & M64;
      for (let b = 0; b < 8; b++) {
        sec[i * 16 + b] = Number((lo >> BigInt(b * 8)) & 0xffn);
        sec[i * 16 + 8 + b] = Number((hi >> BigInt(b * 8)) & 0xffn);
      }
    }
  }
  const acc = [P32_3, P64_1, P64_2, P64_3, P64_4, P32_2, P64_5, P32_1];
  const accStripe = (inOff, secOff) => {
    for (let i = 0; i < 8; i++) {
      const dv = rd64(buf, inOff + i * 8);
      const dk = dv ^ rd64(sec, secOff + i * 8);
      acc[i ^ 1] = (acc[i ^ 1] + dv) & M64;
      acc[i] = (acc[i] + ((dk & 0xffffffffn) * (dk >> 32n))) & M64;
    }
  };
  const nbBlocks = Math.floor((n - 1) / 1024);
  for (let b = 0; b < nbBlocks; b++) {
    for (let s = 0; s < 16; s++) accStripe(b * 1024 + s * 64, s * 8);
    for (let i = 0; i < 8; i++) {
      let x = (acc[i] ^ (acc[i] >> 47n) ^ rd64(sec, 128 + i * 8)) & M64;
      acc[i] = (x * P32_1) & M64;
    }
  }
  const nbStripes = Math.floor((n - 1 - nbBlocks * 1024) / 64);
  for (let s = 0; s < nbStripes; s++) accStripe(nbBlocks * 1024 + s * 64, s * 8);
  accStripe(n - 64, 121);
  let res = (BigInt(n) * P64_1) & M64;
  for (let i = 0; i < 4; i++) {
    res = (res + mul128fold64(acc[2 * i] ^ rd64(sec, 11 + 16 * i), acc[2 * i + 1] ^ rd64(sec, 19 + 16 * i))) & M64;
  }
  return av3(res);
}

function handleExec(payload) {
  const nl = payload.indexOf(0x0a);
  if (nl < 0) return { err: "bad_request" };
  const [op, variant] = payload.subarray(0, nl).toString("utf8").split("\t");
  const body = payload.subarray(nl + 1);

  if (op === "base_encode") return rfc4648Encode(variant, body);
  if (op === "base_decode") return rfc4648Decode(variant, body);
  if (op === "varint") {
    if (variant === "u64_dec" || variant === "i64_dec") {
      if (body.length === 0) return { err: "invalid_varint" };
      let val = 0n;
      for (let i = 0; i < body.length; i++) {
        const b = BigInt(body[i]);
        if (i === 9 && b > 1n) return { err: "invalid_varint" };
        if (i > 9) return { err: "invalid_varint" };
        val |= (b & 0x7fn) << BigInt(i * 7);
        if (b < 0x80n) {
          if (i !== body.length - 1 || (i !== 0 && b === 0n)) return { err: "invalid_varint" };
          let re = [];
          let tmp = val;
          while (tmp >= 128n) { re.push(Number((tmp & 127n) | 128n)); tmp >>= 7n; }
          re.push(Number(tmp));
          const reHex = Buffer.from(re).toString("hex");
          if (variant === "u64_dec") {
            return { result: val.toString(16).padStart(16, "0") + ":" + reHex };
          }
          const half = val >> 1n;
          const signed = (val & 1n) === 0n ? half : -(half + 1n);
          return { result: signed.toString(10) + ":" + reHex };
        }
      }
      return { err: "invalid_varint" };
    }
    const widths = { u16_be: [2, false], u16_le: [2, true], u32_be: [4, false], u32_le: [4, true], u64_be: [8, false], u64_le: [8, true] };
    const cfg = widths[variant];
    if (!cfg || body.length !== cfg[0]) return { err: "invalid_len" };
    const [w, le] = cfg;
    const reHex = body.toString("hex");
    if (w === 2) {
      const v = le ? body.readUInt16LE(0) : body.readUInt16BE(0);
      return { result: String(v) + ":" + reHex };
    }
    if (w === 4) {
      const v = le ? body.readUInt32LE(0) : body.readUInt32BE(0);
      return { result: v.toString(16).padStart(8, "0") + ":" + reHex };
    }
    const v = le ? body.readBigUInt64LE(0) : body.readBigUInt64BE(0);
    return { result: v.toString(16).padStart(16, "0") + ":" + reHex };
  }
  if (op === "hash") {
    if (variant === "crc32_ieee") {
      const c = typeof zlib.crc32 === "function" ? zlib.crc32(body) : crc32Poly(body, 0xedb88320);
      return { result: (c >>> 0).toString(16).padStart(8, "0") };
    }
    if (variant === "crc32c") {
      return { result: crc32Poly(body, 0x82f63b78).toString(16).padStart(8, "0") };
    }
    if (variant === "xxh3_64" || variant === "xxh3_64_seeded") {
      const seed = variant === "xxh3_64_seeded" ? 0x9e3779b185ebca87n : 0n;
      return { result: xxh3_64(body, seed).toString(16).padStart(16, "0") };
    }
  }
  return { err: "unsupported" };
}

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
      process.stdout.write(encodeFrame(MSG_HELLO_ACK, reqId, Buffer.from("node.v8.bytes,rfc4648,crc,xxh3")));
    } else if (msgType === MSG_RESET) {
      process.stdout.write(encodeFrame(MSG_RESET_ACK, reqId, Buffer.alloc(0)));
    } else if (msgType === MSG_SHUTDOWN) {
      process.exit(0);
    } else if (msgType === MSG_EXEC) {
      const res = handleExec(payload);
      if (res.err) {
        process.stdout.write(encodeFrame(MSG_ERROR, reqId, Buffer.from(res.err + ":node_reject")));
      } else {
        process.stdout.write(encodeFrame(MSG_EXEC_RESULT, reqId, Buffer.from(JSON.stringify({ status: "ok", value: res }))));
      }
    }
  }
});
