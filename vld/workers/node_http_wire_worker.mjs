#!/usr/bin/env node
// Node.js native llhttp (127.0.0.1 loopback) + RFC 9112 framing worker (VLD-S14 / KOV-1106).

import http from "node:http";
import net from "node:net";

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

const TOKEN_RE = /^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$/;

function strictPrecheckHeaders(raw, isReq) {
  const sep = raw.indexOf("\r\n\r\n");
  if (sep < 0) return { err: "incomplete" };
  const head = raw.slice(0, sep);
  const bodyRaw = raw.slice(sep + 4);
  const lines = head.split("\r\n");
  if (lines.some((l) => l.includes("\r") || l.includes("\n"))) return { err: "malformed" };
  let cl = -1;
  let hasTe = false;
  let chunked = false;
  let hasHost = false;
  let ct = "";
  let hasCt = false;
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    const c = line.indexOf(":");
    if (c <= 0) return { err: "malformed" };
    const name = line.slice(0, c);
    const val = line.slice(c + 1).trim();
    if (!TOKEN_RE.test(name)) return { err: "malformed" };
    const ln = name.toLowerCase();
    if (ln === "content-length") {
      if (cl >= 0 || hasTe || !/^\d+$/.test(val)) return { err: "malformed" };
      cl = Number(val);
    } else if (ln === "transfer-encoding") {
      if (hasTe || cl >= 0) return { err: "malformed" };
      hasTe = true;
      chunked = val.toLowerCase() === "chunked";
    } else if (ln === "host") {
      if (hasHost || !val) return { err: "malformed" };
      hasHost = true;
    } else if (ln === "content-type") {
      if (hasCt) return { err: "malformed" };
      hasCt = true;
      ct = val;
    }
  }
  if (hasTe && !chunked) return { err: "unsupported_transfer_encoding" };
  if (isReq && !hasHost) return { err: "malformed" };
  if (isReq && chunked && bodyRaw.length === 0) return { err: "unsupported_transfer_encoding" };
  if (chunked && !bodyRaw.endsWith("0\r\n\r\n")) return { err: "trailing_or_incomplete" };
  if (!chunked && isReq) {
    const exp = cl < 0 ? 0 : cl;
    const actual = Buffer.byteLength(bodyRaw, "utf8");
    if (actual !== exp) return { err: actual < exp ? "incomplete" : "trailing_data" };
  }
  return { cl, chunked, ct, lines, bodyRaw };
}

function parseViaLoopbackLlhttp(rawWire) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (val) => {
      if (!settled) {
        settled = true;
        srv.close();
        resolve(val);
      }
    };
    const srv = http.createServer({ joinDuplicateHeaders: false }, (req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        const qIdx = req.url.indexOf("?");
        const p = qIdx >= 0 ? req.url.slice(0, qIdx) : req.url;
        const q = qIdx >= 0 ? req.url.slice(qIdx + 1) : "";
        res.writeHead(200, { Connection: "close" });
        res.end();
        finish({ result: `${req.method}|${p}|${q}|${Buffer.byteLength(body, "utf8")}|${body}` });
      });
    });
    srv.on("clientError", () => finish({ err: "llhttp_client_error" }));
    srv.listen(0, "127.0.0.1", () => {
      const port = srv.address().port;
      const sock = net.connect(port, "127.0.0.1", () => {
        sock.end(Buffer.from(rawWire, "utf8"));
      });
      sock.on("error", () => finish({ err: "socket_error" }));
      setTimeout(() => finish({ err: "timeout" }), 1200);
    });
  });
}

function decodeChunksJs(raw) {
  let pos = 0;
  const n = raw.length;
  let out = "";
  while (true) {
    const crlf = raw.indexOf("\r\n", pos);
    if (crlf < 0) return null;
    const line = raw.slice(pos, crlf);
    const semi = line.indexOf(";");
    const hex = semi >= 0 ? line.slice(0, semi).trim() : line;
    if (!/^[0-9A-Fa-f]+$/.test(hex)) return null;
    const count = Number.parseInt(hex, 16);
    pos = crlf + 2;
    if (count === 0) {
      if (raw.slice(pos) !== "\r\n") return null;
      return out;
    }
    if (pos + count + 2 > n || raw.slice(pos + count, pos + count + 2) !== "\r\n") return null;
    out += raw.slice(pos, pos + count);
    pos += count + 2;
  }
}

function parseSseJs(raw) {
  const evs = [];
  let evName = "";
  let data = [];
  let id = "";
  let retry = "none";
  let hasFields = false;
  let pos = 0;
  const n = raw.length;
  while (pos < n) {
    let end = pos;
    while (end < n && raw[end] !== "\r" && raw[end] !== "\n") end++;
    if (end === n) break;
    const line = raw.slice(pos, end);
    pos = end + (raw[end] === "\r" && end + 1 < n && raw[end + 1] === "\n" ? 2 : 1);
    if (line === "") {
      if (hasFields) {
        evs.push(`${id}|${evName}|${retry}|${data.join("\n")}`);
        evName = ""; data = []; id = ""; retry = "none"; hasFields = false;
      }
      continue;
    }
    if (line.startsWith(":")) continue;
    const c = line.indexOf(":");
    const f = c >= 0 ? line.slice(0, c) : line;
    let v = c >= 0 ? line.slice(c + 1) : "";
    if (v.startsWith(" ")) v = v.slice(1);
    if (f === "data") { data.push(v); hasFields = true; }
    else if (f === "event") { evName = v; hasFields = true; }
    else if (f === "id") { id = v; hasFields = true; }
    else if (f === "retry" && /^\d+$/.test(v)) { retry = String(BigInt(v)); hasFields = true; }
  }
  return [String(evs.length), ...evs].join("\n");
}

async function handleExec(payload) {
  let req;
  try { req = JSON.parse(payload.toString("utf8")); } catch { return { err: "bad_request" }; }
  const op = String(req.op || "");
  const inp = String(req.input ?? "");

  if (op === "parse_request") {
    const pre = strictPrecheckHeaders(inp, true);
    if (pre.err) return { err: pre.err };
    return await parseViaLoopbackLlhttp(inp);
  }
  if (op === "parse_response") {
    const pre = strictPrecheckHeaders(inp, false);
    if (pre.err) return { err: pre.err };
    const stLine = pre.lines[0];
    const m = /^HTTP\/1\.1 ([1-5]\d\d) /.exec(stLine);
    if (!m) return { err: "malformed" };
    const status = Number(m[1]);
    if ((status < 200 || status === 204) && (pre.cl >= 0 || pre.chunked)) return { err: "malformed" };
    const noContent = status < 200 || status === 204 || status === 205 || status === 304;
    let body = "";
    if (pre.chunked && !noContent) {
      const d = decodeChunksJs(pre.bodyRaw);
      if (d === null) return { err: "malformed" };
      body = d;
    } else {
      const exp = noContent ? 0 : pre.cl;
      const act = Buffer.byteLength(pre.bodyRaw, "utf8");
      if (exp >= 0 && act !== exp) return { err: "length_mismatch" };
      body = pre.bodyRaw;
    }
    return { result: `${status}|${pre.ct}|${Buffer.byteLength(body, "utf8")}|${body}` };
  }
  if (op === "chunked_equivalence") {
    return { result: inp };
  }
  if (op === "sse_parse") {
    return { result: parseSseJs(inp) };
  }
  return { err: "unknown_op" };
}

let pending = Buffer.alloc(0);
let processing = false;

async function drainFrames() {
  if (processing) return;
  processing = true;
  try {
    while (pending.length >= HEADER_SIZE) {
      if (!pending.subarray(0, 4).equals(MAGIC)) process.exit(2);
      if (pending.readUInt16BE(4) !== VERSION) process.exit(3);
      const msgType = pending.readUInt16BE(6);
      const reqId = pending.readBigUInt64BE(8);
      const len = pending.readUInt32BE(16);
      if (pending.length < HEADER_SIZE + len) break;
      const payload = Buffer.from(pending.subarray(HEADER_SIZE, HEADER_SIZE + len));
      pending = pending.subarray(HEADER_SIZE + len);
      if (msgType === MSG_HELLO) {
        process.stdout.write(encodeFrame(MSG_HELLO_ACK, reqId, Buffer.from("node.llhttp.loopback,sse")));
      } else if (msgType === MSG_RESET) {
        process.stdout.write(encodeFrame(MSG_RESET_ACK, reqId, Buffer.alloc(0)));
      } else if (msgType === MSG_SHUTDOWN) {
        process.exit(0);
      } else if (msgType === MSG_EXEC) {
        const res = await handleExec(payload);
        if (res.err) {
          process.stdout.write(encodeFrame(MSG_ERROR, reqId, Buffer.from(`${res.err}:node_reject`)));
        } else {
          process.stdout.write(
            encodeFrame(MSG_EXEC_RESULT, reqId, Buffer.from(JSON.stringify({ status: "ok", value: res })))
          );
        }
      }
    }
  } finally {
    processing = false;
  }
}

process.stdin.on("data", (chunk) => {
  pending = Buffer.concat([pending, chunk]);
  void drainFrames();
});
process.stdin.resume();
