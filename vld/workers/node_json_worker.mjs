#!/usr/bin/env node
// Binary-framed JSON oracle worker (Node.js V8) proving multi-language VLD-F04/F05 contract interoperability.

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

function hasLoneSurrogateString(s) {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= s.length) return true;
      const next = s.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function hasLoneSurrogate(val) {
  if (typeof val === "string") return hasLoneSurrogateString(val);
  if (Array.isArray(val)) return val.some(hasLoneSurrogate);
  if (val !== null && typeof val === "object") {
    for (const [k, v] of Object.entries(val)) {
      if (hasLoneSurrogateString(k) || hasLoneSurrogate(v)) return true;
    }
  }
  return false;
}

function encodeFrame(msgType, reqId, payload) {
  const buf = Buffer.allocUnsafe(HEADER_SIZE + payload.length);
  MAGIC.copy(buf, 0);
  buf.writeUInt16BE(VERSION, 4);
  buf.writeUInt16BE(msgType, 6);
  buf.writeBigUInt64BE(reqId, 8);
  buf.writeUInt32BE(payload.length, 16);
  payload.copy(buf, HEADER_SIZE);
  return buf;
}

let pending = Buffer.alloc(0);

process.stdin.on("data", (chunk) => {
  pending = Buffer.concat([pending, chunk]);
  while (pending.length >= HEADER_SIZE) {
    if (!pending.subarray(0, 4).equals(MAGIC)) {
      process.exit(2);
    }
    const version = pending.readUInt16BE(4);
    if (version !== VERSION) {
      process.exit(3);
    }
    const msgType = pending.readUInt16BE(6);
    const reqId = pending.readBigUInt64BE(8);
    const payloadLen = pending.readUInt32BE(16);
    if (pending.length < HEADER_SIZE + payloadLen) {
      break;
    }
    const payload = pending.subarray(HEADER_SIZE, HEADER_SIZE + payloadLen);
    pending = pending.subarray(HEADER_SIZE + payloadLen);

    if (msgType === MSG_HELLO) {
      process.stdout.write(encodeFrame(MSG_HELLO_ACK, reqId, Buffer.from("std.json,reset,batch", "utf8")));
    } else if (msgType === MSG_RESET) {
      process.stdout.write(encodeFrame(MSG_RESET_ACK, reqId, Buffer.alloc(0)));
    } else if (msgType === MSG_SHUTDOWN) {
      process.exit(0);
    } else if (msgType === MSG_EXEC) {
      try {
        const text = new TextDecoder("utf-8", { fatal: true }).decode(payload);
        const val = JSON.parse(text);
        if (hasLoneSurrogate(val)) {
          const errBuf = Buffer.from("lone_surrogate:unpaired UTF-16 surrogate forbidden in strict RFC 8259", "utf8");
          process.stdout.write(encodeFrame(MSG_ERROR, reqId, errBuf));
          continue;
        }
        const out = Buffer.from(
          JSON.stringify({ status: "ok", value: val, duplicate_keys_seen: false, numeric_lexemes: [] }),
          "utf8"
        );
        process.stdout.write(encodeFrame(MSG_EXEC_RESULT, reqId, out));
      } catch (err) {
        const errBuf = Buffer.from(`syntax_error:${String(err.message || err)}`, "utf8");
        process.stdout.write(encodeFrame(MSG_ERROR, reqId, errBuf));
      }
    }
  }
});
process.stdin.resume();
