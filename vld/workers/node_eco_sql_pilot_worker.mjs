#!/usr/bin/env node
// Node.js independent SQL lexical quoting & positional binding worker (VLD-S16 / KOV-1108).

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

function handleExec(payload) {
  let req;
  try { req = JSON.parse(payload.toString("utf8")); } catch { return { err: "bad_request" }; }
  const op = String(req.op || "");
  const sql = String(req.sql ?? "");
  const params = Array.isArray(req.params) ? req.params.map(String) : [];

  if (op === "quote_ident") {
    if (!sql || sql.includes("\u0000")) return { err: "invalid_ident" };
    return { result: `"${sql.replace(/"/g, '""')}"` };
  }
  if (op === "bind_positional") {
    if (!sql || sql.includes("\u0000")) return { err: "invalid_sql" };
    let out = "";
    let i = 0;
    const n = sql.length;
    let inS = false;
    let inD = false;
    while (i < n) {
      const c = sql[i];
      if (inS) {
        out += c;
        if (c === "'") {
          if (i + 1 < n && sql[i + 1] === "'") { out += "'"; i += 2; continue; }
          inS = false;
        }
        i++; continue;
      }
      if (inD) {
        out += c;
        if (c === '"') {
          if (i + 1 < n && sql[i + 1] === '"') { out += '"'; i += 2; continue; }
          inD = false;
        }
        i++; continue;
      }
      if (c === "'") { inS = true; out += c; i++; continue; }
      if (c === '"') { inD = true; out += c; i++; continue; }
      if (c === "$" && i + 1 < n && /\d/.test(sql[i + 1])) {
        let j = i + 1;
        while (j < n && /\d/.test(sql[j])) j++;
        const idx = Number.parseInt(sql.slice(i + 1, j), 10);
        if (idx < 1 || idx > params.length) return { err: "bind_arity_mismatch" };
        const pv = params[idx - 1];
        if (pv.includes("\u0000")) return { err: "nul_in_param" };
        out += `'${pv.replace(/'/g, "''")}'`;
        i = j;
        continue;
      }
      out += c;
      i++;
    }
    if (inS || inD) return { err: "unclosed_sql_quote" };
    return { result: out };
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
      process.stdout.write(encodeFrame(MSG_HELLO_ACK, reqId, Buffer.from("node.sql.lexical")));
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
