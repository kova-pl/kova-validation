#!/usr/bin/env node
// Node.js OpenSSL libcrypto reference worker for pure-Kova SHA-256, HMAC-SHA256, Ed25519 & cross-check primitives (VLD-S08 / KOV-1094).

import crypto from "node:crypto";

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

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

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
  try {
    req = JSON.parse(payload.toString("utf8"));
  } catch {
    return { err: "bad_request" };
  }
  const op = String(req.op || "");
  const b1 = Buffer.from(req.b1 || "", "hex");
  const b2 = Buffer.from(req.b2 || "", "hex");
  const b3 = Buffer.from(req.b3 || "", "hex");
  const b4 = Buffer.from(req.b4 || "", "hex");
  const arg4 = String(req.arg4 || "0");

  if (op === "sha256") {
    return { result: crypto.createHash("sha256").update(b1).digest("hex") };
  }
  if (op === "hmac_sha256") {
    return { result: crypto.createHmac("sha256", b1).update(b2).digest("hex") };
  }
  if (op === "hkdf_sha256") {
    const outLen = Number.parseInt(arg4, 10);
    if (Number.isNaN(outLen) || outLen < 0 || outLen > 8160) return { err: "invalid_argument" };
    try {
      const okm = Buffer.from(crypto.hkdfSync("sha256", b2, b1, b3, outLen));
      return { result: okm.toString("hex") };
    } catch {
      return { err: "invalid_argument" };
    }
  }
  if (op === "aead_seal") {
    if (b1.length !== 32 || b2.length !== 12) return { err: "invalid_argument" };
    const cipher = crypto.createCipheriv("chacha20-poly1305", b1, b2, { authTagLength: 16 });
    cipher.setAAD(b3, { plaintextLength: b4.length });
    const ct = Buffer.concat([cipher.update(b4), cipher.final(), cipher.getAuthTag()]);
    return { result: ct.toString("hex") };
  }
  if (op === "aead_open") {
    if (b1.length !== 32 || b2.length !== 12 || b4.length < 16) return { err: "invalid_argument" };
    try {
      const tag = b4.subarray(b4.length - 16);
      const body = b4.subarray(0, b4.length - 16);
      const decipher = crypto.createDecipheriv("chacha20-poly1305", b1, b2, { authTagLength: 16 });
      decipher.setAAD(b3, { plaintextLength: body.length });
      decipher.setAuthTag(tag);
      const pt = Buffer.concat([decipher.update(body), decipher.final()]);
      return { result: pt.toString("hex") };
    } catch {
      return { err: "auth_tag_mismatch" };
    }
  }
  if (op === "ed25519_sign") {
    if (b1.length !== 32) return { err: "invalid_argument" };
    const priv = crypto.createPrivateKey({ key: Buffer.concat([ED25519_PKCS8_PREFIX, b1]), format: "der", type: "pkcs8" });
    const pub = crypto.createPublicKey(priv).export({ format: "der", type: "spki" }).subarray(12);
    const sig = crypto.sign(null, b2, priv);
    return { result: `${pub.toString("hex")}:${sig.toString("hex")}` };
  }
  if (op === "ed25519_verify") {
    if (b1.length !== 32 || b3.length !== 64) return { err: "invalid_signature" };
    try {
      const pub = crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, b1]), format: "der", type: "spki" });
      const ok = crypto.verify(null, b2, pub, b3);
      return ok ? { result: "verified" } : { err: "invalid_signature" };
    } catch {
      return { err: "invalid_signature" };
    }
  }
  return { err: "unsupported" };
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
      process.stdout.write(encodeFrame(MSG_HELLO_ACK, reqId, Buffer.from(`node.openssl.${process.versions.openssl},sha256,hkdf,chacha20poly1305,ed25519`)));
    } else if (msgType === MSG_RESET) {
      process.stdout.write(encodeFrame(MSG_RESET_ACK, reqId, Buffer.alloc(0)));
    } else if (msgType === MSG_SHUTDOWN) {
      process.exit(0);
    } else if (msgType === MSG_EXEC) {
      const res = handleExec(payload);
      if (res.err) {
        process.stdout.write(encodeFrame(MSG_ERROR, reqId, Buffer.from(`${res.err}:openssl_reject`)));
      } else {
        process.stdout.write(encodeFrame(MSG_EXEC_RESULT, reqId, Buffer.from(JSON.stringify({ status: "ok", value: res }))));
      }
    }
  }
});
process.stdin.resume();
