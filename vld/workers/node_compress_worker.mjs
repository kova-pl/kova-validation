#!/usr/bin/env node
// Binary-framed Node.js node:zlib & archive safe-path oracle worker (VLD-S04 / KOV-1090).

import zlib from "node:zlib";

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

function compressBytes(codecCode, body) {
  if (codecCode === 1) return zlib.deflateRawSync(body);
  if (codecCode === 2) return zlib.deflateSync(body);
  if (codecCode === 3) return zlib.gzipSync(body);
  throw new Error(`unknown_codec:${codecCode}`);
}

function decompressBytes(codecCode, body, maxOut) {
  if (body.length === 0) {
    throw new Error("malformed:empty_stream");
  }
  const opts = { finishFlush: zlib.constants.Z_FINISH, maxOutputLength: maxOut };
  let res;
  if (codecCode === 1) {
    res = zlib.inflateRawSync(body, { ...opts, info: true });
  } else if (codecCode === 2) {
    res = zlib.inflateSync(body, { ...opts, info: true });
  } else if (codecCode === 3) {
    res = zlib.gunzipSync(body, { ...opts, info: true });
  } else {
    throw new Error(`unknown_codec:${codecCode}`);
  }
  if (res.engine.bytesWritten !== body.length) {
    throw new Error("malformed:trailing_bytes");
  }
  return res.buffer;
}

function validateSafeArchivePath(body) {
  if (body.length === 0) throw new Error("unsafe_path:empty");
  for (let i = 0; i < body.length; i++) {
    const b = body[i];
    if (b <= 31 || b === 127 || b === 58 || b === 92) {
      throw new Error("unsafe_path:forbidden_char");
    }
  }
  const text = new TextDecoder("utf-8", { fatal: true }).decode(body);
  const segs = text.split("/");
  for (const seg of segs) {
    if (!seg || seg === "." || seg === "..") {
      throw new Error("unsafe_path:traversal");
    }
  }
  return Buffer.from(text, "utf8");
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
      process.stdout.write(encodeFrame(MSG_HELLO_ACK, reqId, Buffer.from("node.zlib,deflate,zlib,gzip,archive_path", "utf8")));
    } else if (msgType === MSG_RESET) {
      process.stdout.write(encodeFrame(MSG_RESET_ACK, reqId, Buffer.alloc(0)));
    } else if (msgType === MSG_SHUTDOWN) {
      process.exit(0);
    } else if (msgType === MSG_EXEC) {
      if (payload.length < 6) {
        process.stdout.write(encodeFrame(MSG_ERROR, reqId, Buffer.from("bad_request:short", "utf8")));
        continue;
      }
      const opCode = payload.readUInt8(0);
      const codecCode = payload.readUInt8(1);
      const maxOut = payload.readUInt32BE(2);
      const body = payload.subarray(6);
      try {
        if (opCode === 1) {
          const out = compressBytes(codecCode, body);
          process.stdout.write(encodeFrame(MSG_EXEC_RESULT, reqId, out));
        } else if (opCode === 2) {
          const out = decompressBytes(codecCode, body, maxOut);
          process.stdout.write(encodeFrame(MSG_EXEC_RESULT, reqId, out));
        } else if (opCode === 3) {
          const out = validateSafeArchivePath(body);
          process.stdout.write(encodeFrame(MSG_EXEC_RESULT, reqId, out));
        } else {
          process.stdout.write(encodeFrame(MSG_ERROR, reqId, Buffer.from("bad_request:op", "utf8")));
        }
      } catch (err) {
        const msg = String(err.code || err.message || err);
        const cat = msg.includes("ERR_BUFFER_TOO_LARGE")
          ? "quota_exceeded"
          : msg.startsWith("unsafe_path")
          ? "unsafe_path"
          : "malformed";
        process.stdout.write(encodeFrame(MSG_ERROR, reqId, Buffer.from(`${cat}:${msg}`, "utf8")));
      }
    }
  }
});
process.stdin.resume();
