#!/usr/bin/env node
// Node.js V8 RegExp (Unicode scalar /u with ASCII \d\w\s translation & UTF-8 byte-span conversion) worker (VLD-S09 / KOV-1101).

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

function validateKovaCommonSubset(pat) {
  if (pat.length === 0) return "empty_pattern";
  if (Buffer.byteLength(pat, "utf8") > 4096) return "pattern_too_complex";
  // Check bounded repeat > 1000
  const repRe = /\{(\d+)(?:,(\d*))?\}/g;
  let m;
  while ((m = repRe.exec(pat)) !== null) {
    const lo = Number.parseInt(m[1], 10);
    const hi = m[2] !== undefined && m[2] !== "" ? Number.parseInt(m[2], 10) : lo;
    if (lo > 1000 || hi > 1000 || (m[2] !== undefined && m[2] !== "" && hi < lo)) {
      return lo > 1000 || hi > 1000 ? "pattern_too_complex" : "invalid_quantifier";
    }
  }
  return null;
}

function utf16IdxToUtf8Byte(str, u16Idx) {
  return Buffer.byteLength(str.slice(0, u16Idx), "utf8");
}

function translateAsciiClassesForUnicodeMode(pat) {
  // In JS /u mode, \s matches Unicode spaces and . excludes \r; replace \d\w\s\D\W\S and unescaped . to match Kova's exact ASCII class + `code != \n` contract
  let out = "";
  let inClass = false;
  for (let i = 0; i < pat.length; i++) {
    const c = pat[i];
    if (c === "\\") {
      if (i + 1 >= pat.length) return null;
      const nxt = pat[++i];
      if (nxt === "d") out += inClass ? "0-9" : "[0-9]";
      else if (nxt === "D") out += inClass ? "\\D" : "[^0-9]";
      else if (nxt === "w") out += inClass ? "A-Za-z0-9_" : "[A-Za-z0-9_]";
      else if (nxt === "W") out += inClass ? "\\W" : "[^A-Za-z0-9_]";
      else if (nxt === "s") out += inClass ? " \\t-\\r" : "[ \\t-\\r]";
      else if (nxt === "S") out += inClass ? "\\S" : "[^ \\t-\\r]";
      else out += "\\" + nxt;
    } else if (c === "[" && !inClass) {
      inClass = true;
      out += "[";
    } else if (c === "]" && inClass) {
      inClass = false;
      out += "]";
    } else if (c === "." && !inClass) {
      out += "[^\\n]";
    } else {
      out += c;
    }
  }
  if (inClass) return null;
  return out;
}

function handleExec(payload) {
  let req;
  try { req = JSON.parse(payload.toString("utf8")); } catch { return { err: "bad_request" }; }
  const op = String(req.op || "");
  const pat = String(req.pattern ?? "");
  const txt = String(req.text ?? "");
  const rep = String(req.replacement ?? "");

  const preErr = validateKovaCommonSubset(pat);
  if (preErr) return { err: preErr };

  const jsPat = translateAsciiClassesForUnicodeMode(pat);
  if (jsPat === null) return { err: "syntax_error" };

  let rxSingle, rxGlobal;
  try {
    rxSingle = new RegExp(jsPat, "u");
    rxGlobal = new RegExp(jsPat, "gu");
  } catch {
    return { err: "syntax_error" };
  }

  if (op === "is_match") {
    return { result: rxSingle.test(txt) ? "true" : "false" };
  }
  if (op === "find") {
    const m = rxSingle.exec(txt);
    if (!m) return { result: "none" };
    const sByte = utf16IdxToUtf8Byte(txt, m.index);
    const eByte = utf16IdxToUtf8Byte(txt, m.index + m[0].length);
    return { result: `${sByte}..${eByte}:${m[0]}` };
  }
  if (op === "find_all") {
    const spans = [];
    let m;
    while ((m = rxGlobal.exec(txt)) !== null) {
      const sByte = utf16IdxToUtf8Byte(txt, m.index);
      const eByte = utf16IdxToUtf8Byte(txt, m.index + m[0].length);
      spans.push(`${sByte}..${eByte}`);
      if (m[0].length === 0) {
        if (rxGlobal.lastIndex >= txt.length) break;
        const cp = txt.codePointAt(rxGlobal.lastIndex);
        rxGlobal.lastIndex += cp > 0xffff ? 2 : 1;
      }
    }
    return { result: `${spans.length}|${spans.join(",")}` };
  }
  if (op === "replace_all") {
    // Literal replacement (no $-group interpolation in Kova replace_all)
    return { result: txt.replace(rxGlobal, () => rep) };
  }
  if (op === "split") {
    const parts = txt.split(rxSingle);
    return { result: `${parts.length}|${parts.join("\t")}` };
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
      process.stdout.write(encodeFrame(MSG_HELLO_ACK, reqId, Buffer.from("node.v8.regexp,common_subset")));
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
