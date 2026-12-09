#!/usr/bin/env node
// Node.js V8 ICU String.prototype.normalize("NFC") + Intl.Segmenter("en", { granularity: "grapheme" }) + TextDecoder("utf-8", { fatal: true }) worker (VLD-S06 / KOV-1092).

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

const utf8Fatal = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const graphemeSeg = new Intl.Segmenter("en", { granularity: "grapheme" });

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
  const nl = payload.indexOf(0x0a);
  if (nl < 0) return { err: "bad_request" };
  const [op, _minUcd, arg1] = payload.subarray(0, nl).toString("utf8").split("\t");
  const body = payload.subarray(nl + 1);

  if (op === "scalar_utf8") {
    const cp = Number.parseInt(arg1, 10);
    if (Number.isNaN(cp) || cp < 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
      return { err: "invalid_scalar" };
    }
    return { result: Buffer.from(String.fromCodePoint(cp), "utf8").toString("hex") };
  }

  if (body.includes(0x00)) {
    return { err: "embedded_nul_unsupported" };
  }
  let text;
  try {
    text = utf8Fatal.decode(body);
  } catch {
    return { err: "invalid_utf8" };
  }

  if (op === "nfc") {
    const norm = text.normalize("NFC");
    return { result: Buffer.from(norm, "utf8").toString("hex") };
  }

  if (op === "graphemes") {
    const spans = [];
    let byteOff = 0;
    for (const seg of graphemeSeg.segment(text)) {
      const segBytes = Buffer.byteLength(seg.segment, "utf8");
      spans.push(`${byteOff}..${byteOff + segBytes}`);
      byteOff += segBytes;
    }
    return { result: `${spans.length}|${spans.join(",")}` };
  }

  return { err: "unsupported_in_node" };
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
      process.stdout.write(encodeFrame(MSG_HELLO_ACK, reqId, Buffer.from(`node.icu.${process.versions.unicode},uax15,uax29,rfc3629`)));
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
