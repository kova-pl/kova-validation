#!/usr/bin/env node
// Binary-framed Node.js V8 collections state-machine oracle worker (VLD-S03 / KOV-1089).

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

function cmpAscii(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function evalTrace(text) {
  const rawLines = text.split(/\r?\n/);
  if (rawLines.length === 0 || !rawLines[0].trim()) {
    throw new Error("empty_trace:empty");
  }
  const hdr = rawLines[0].trim().split("\t");
  if (hdr.length < 3 || hdr[0] !== "KIND") {
    throw new Error("invalid_header:missing KIND");
  }
  const kind = hdr[1];
  const cap = Number.parseInt(hdr[2], 10);
  if (Number.isNaN(cap)) {
    throw new Error("invalid_capacity:NaN");
  }
  const out = [];

  if (kind === "hashmap" || kind === "btreemap") {
    const m = new Map();
    for (let i = 1; i < rawLines.length; i++) {
      const s = rawLines[i].trim();
      if (!s) continue;
      const cols = s.split("\t");
      const op = cols[0];
      const k = cols[1] || "";
      const v = cols[2] || "";
      if (op === "insert") {
        const prev = m.has(k) ? `some:${m.get(k)}` : "none";
        m.set(k, v);
        out.push(prev);
      } else if (op === "get") {
        out.push(m.has(k) ? `some:${m.get(k)}` : "none");
      } else if (op === "contains") {
        out.push(m.has(k) ? "true" : "false");
      } else if (op === "remove") {
        if (m.has(k)) {
          const prev = m.get(k);
          m.delete(k);
          out.push(`some:${prev}`);
        } else {
          out.push("none");
        }
      } else if (op === "len") {
        out.push(`len:${m.size}`);
      } else if (op === "clear") {
        m.clear();
        out.push("cleared");
      } else if (kind === "btreemap" && op === "first_key") {
        const sk = Array.from(m.keys()).sort(cmpAscii);
        out.push(sk.length > 0 ? `some:${sk[0]}` : "none");
      } else if (kind === "btreemap" && op === "last_key") {
        const sk = Array.from(m.keys()).sort(cmpAscii);
        out.push(sk.length > 0 ? `some:${sk[sk.length - 1]}` : "none");
      } else if (kind === "btreemap" && op === "keys") {
        const sk = Array.from(m.keys()).sort(cmpAscii);
        out.push(`keys:${sk.join(",")}`);
      } else {
        throw new Error(`unknown_op:${op}`);
      }
    }
    return out;
  }

  if (kind === "ringbuf") {
    if (cap <= 0) throw new Error("invalid_capacity:non_positive");
    const rb = [];
    for (let i = 1; i < rawLines.length; i++) {
      const s = rawLines[i].trim();
      if (!s) continue;
      const cols = s.split("\t");
      const op = cols[0];
      const v = cols[1] || "";
      if (op === "try_push_back") {
        if (rb.length >= cap) {
          out.push("false");
        } else {
          rb.push(v);
          out.push("true");
        }
      } else if (op === "try_push_front") {
        if (rb.length >= cap) {
          out.push("false");
        } else {
          rb.unshift(v);
          out.push("true");
        }
      } else if (op === "push_overwrite") {
        let evicted = null;
        if (rb.length >= cap) {
          evicted = rb.shift();
        }
        rb.push(v);
        out.push(evicted !== null ? `some:${evicted}` : "none");
      } else if (op === "pop_front") {
        out.push(rb.length > 0 ? `some:${rb.shift()}` : "none");
      } else if (op === "pop_back") {
        out.push(rb.length > 0 ? `some:${rb.pop()}` : "none");
      } else if (op === "peek_front") {
        out.push(rb.length > 0 ? `some:${rb[0]}` : "none");
      } else if (op === "peek_back") {
        out.push(rb.length > 0 ? `some:${rb[rb.length - 1]}` : "none");
      } else if (op === "len") {
        out.push(`len:${rb.length}`);
      } else if (op === "clear") {
        rb.length = 0;
        out.push("cleared");
      } else {
        throw new Error(`unknown_op:${op}`);
      }
    }
    return out;
  }

  throw new Error(`unknown_kind:${kind}`);
}

let pending = Buffer.alloc(0);

process.stdin.on("data", (chunk) => {
  pending = Buffer.concat([pending, chunk]);
  while (pending.length >= HEADER_SIZE) {
    if (!pending.subarray(0, 4).equals(MAGIC)) process.exit(2);
    if (pending.readUInt16BE(4) !== VERSION) process.exit(3);
    const msgType = pending.readUInt16BE(6);
    const reqId = pending.readBigUInt64BE(8);
    const payloadLen = pending.readUInt32BE(16);
    if (pending.length < HEADER_SIZE + payloadLen) break;
    const payload = pending.subarray(HEADER_SIZE, HEADER_SIZE + payloadLen);
    pending = pending.subarray(HEADER_SIZE + payloadLen);

    if (msgType === MSG_HELLO) {
      process.stdout.write(encodeFrame(MSG_HELLO_ACK, reqId, Buffer.from("std.collections,reset,batch", "utf8")));
    } else if (msgType === MSG_RESET) {
      process.stdout.write(encodeFrame(MSG_RESET_ACK, reqId, Buffer.alloc(0)));
    } else if (msgType === MSG_SHUTDOWN) {
      process.exit(0);
    } else if (msgType === MSG_EXEC) {
      try {
        const text = new TextDecoder("utf-8", { fatal: true }).decode(payload);
        const steps = evalTrace(text);
        const out = Buffer.from(JSON.stringify({ status: "ok", value: steps }), "utf8");
        process.stdout.write(encodeFrame(MSG_EXEC_RESULT, reqId, out));
      } catch (err) {
        process.stdout.write(encodeFrame(MSG_ERROR, reqId, Buffer.from(String(err.message || err), "utf8")));
      }
    }
  }
});
process.stdin.resume();
