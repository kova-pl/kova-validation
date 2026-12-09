#!/usr/bin/env node
// Node.js libuv fs sandbox + Buffer stream + V8 Map LRU-TTL state-machine worker (VLD-S15 / KOV-1107).

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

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

function validRelPath(p) {
  if (!p || p.startsWith("/") || p.includes("\u0000")) return false;
  return !p.split("/").some((seg) => seg === "..");
}

function handleExec(payload) {
  let req;
  try { req = JSON.parse(payload.toString("utf8")); } catch { return { err: "bad_request" }; }
  const domain = String(req.domain || "");
  const steps = Array.isArray(req.steps) ? req.steps : [];
  const trace = [];

  if (domain === "cache_lru_ttl") {
    const cap = Math.max(0, Number(req.capacity || 0));
    const map = new Map(); // JS Map iterates in insertion order (LRU -> MRU)
    let hits = 0;
    let misses = 0;
    let evictions = 0;

    const sweep = (nowNs) => {
      for (const [k, ent] of [...map.entries()]) {
        if (nowNs - ent.ins >= ent.ttl) map.delete(k);
      }
    };

    for (const st of steps) {
      const op = String(st.op || "");
      const k = String(st.k ?? "");
      const v = String(st.v ?? "");
      const now = Number(st.now ?? 0);
      const ttl = Number(st.ttl ?? 0);
      let res = "void";
      if (op === "put") {
        sweep(now);
        if (ttl <= 0) {
          map.delete(k);
        } else if (cap > 0) {
          if (map.has(k)) {
            map.delete(k);
            map.set(k, { v, ins: now, ttl });
          } else {
            if (map.size === cap) {
              const lruKey = map.keys().next().value;
              map.delete(lruKey);
              evictions++;
            }
            map.set(k, { v, ins: now, ttl });
          }
        }
        res = "ok";
      } else if (op === "get") {
        sweep(now);
        if (!map.has(k)) {
          misses++;
          res = "miss";
        } else {
          const ent = map.get(k);
          map.delete(k);
          map.set(k, ent);
          hits++;
          res = `hit:${ent.v}`;
        }
      } else return { err: "unknown_cache_op" };
      trace.push(`${res}|len=${map.size}|h=${hits}|m=${misses}|ev=${evictions}`);
    }
    return { trace };
  }

  if (domain === "io_stream") {
    const buf = Buffer.from(String(req.initial ?? ""), "utf8");
    let cursor = 0;
    let wChunks = [];
    for (const st of steps) {
      const op = String(st.op || "");
      const nVal = Number(st.n ?? 0);
      const sVal = String(st.s ?? "");
      let res = "";
      if (op === "read") {
        if (nVal < 0) res = "err:invalid_input";
        else {
          const cnt = Math.min(nVal, buf.length - cursor);
          const sl = buf.subarray(cursor, cursor + cnt);
          cursor += cnt;
          wChunks.push(Buffer.from(sl));
          res = `read:${cnt}:${sl.toString("utf8")}`;
        }
      } else if (op === "reset") {
        cursor = 0;
        res = "reset";
      } else if (op === "clear_writer") {
        wChunks = [];
        res = "cleared";
      } else if (op === "write") {
        const b = Buffer.from(sVal, "utf8");
        wChunks.push(b);
        res = `wrote:${b.length}`;
      } else return { err: "unknown_io_op" };
      trace.push(`${res}|pos=${cursor}|rem=${buf.length - cursor}|w=${Buffer.concat(wChunks).toString("utf8")}`);
    }
    return { trace };
  }

  if (domain === "io_limited") {
    const buf = Buffer.from(String(req.initial ?? ""), "utf8");
    let cursor = 0;
    let remLim = Math.max(0, Number(req.limit ?? 0));
    for (const st of steps) {
      const nVal = Number(st.n ?? 0);
      let res = "";
      if (nVal < 0) res = "err:invalid_input";
      else if (remLim === 0) res = "read:0:";
      else {
        const cnt = Math.min(nVal, remLim, buf.length - cursor);
        const sl = buf.subarray(cursor, cursor + cnt);
        cursor += cnt;
        remLim -= cnt;
        res = `read:${cnt}:${sl.toString("utf8")}`;
      }
      trace.push(`${res}|lrem=${remLim}`);
    }
    return { trace };
  }

  if (domain === "sandbox_osfs") {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "vld-node-osfs-"));
    try {
      for (const st of steps) {
        const op = String(st.op || "");
        const p = String(st.p ?? "");
        const c = String(st.c ?? "");
        const mx = Number(st.max ?? 0);
        if (["exists", "is_file", "is_dir"].includes(op)) {
          if (!validRelPath(p)) { trace.push("bool:false"); continue; }
          const tgt = path.join(root, p);
          let hit = false;
          if (fs.existsSync(tgt)) {
            const stat = fs.statSync(tgt);
            hit = op === "exists" ? true : op === "is_file" ? stat.isFile() : stat.isDirectory();
          }
          trace.push(hit ? "bool:true" : "bool:false");
          continue;
        }
        if (!validRelPath(p)) { trace.push("err:permission_denied"); continue; }
        const tgt = path.join(root, p);
        if (op === "mkdir_all") {
          try { fs.mkdirSync(tgt, { recursive: true }); trace.push("ok"); }
          catch { trace.push("err:other"); }
        } else if (op === "write_atomic") {
          const par = path.dirname(tgt);
          if (!fs.existsSync(par) || !fs.statSync(par).isDirectory()) trace.push("err:not_found");
          else if (fs.existsSync(tgt) && fs.statSync(tgt).isDirectory()) trace.push("err:other");
          else { fs.writeFileSync(tgt, c, "utf8"); trace.push("ok"); }
        } else if (op === "read_str") {
          if (mx < 0) trace.push("err:limit_exceeded");
          else if (!fs.existsSync(tgt)) trace.push("err:not_found");
          else if (fs.statSync(tgt).isDirectory()) trace.push("err:other");
          else {
            const b = fs.readFileSync(tgt);
            trace.push(b.length > mx ? "err:limit_exceeded" : `ok:${b.toString("utf8")}`);
          }
        } else if (op === "remove") {
          if (!fs.existsSync(tgt)) trace.push("err:not_found");
          else if (fs.statSync(tgt).isDirectory()) {
            try { fs.rmdirSync(tgt); trace.push("ok"); } catch { trace.push("err:other"); }
          } else { fs.unlinkSync(tgt); trace.push("ok"); }
        } else return { err: "unknown_fs_op" };
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
    return { trace };
  }

  return { err: "unknown_domain" };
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
      process.stdout.write(encodeFrame(MSG_HELLO_ACK, reqId, Buffer.from("node.libuv.fs,v8.map.lru")));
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
          encodeFrame(MSG_EXEC_RESULT, reqId, Buffer.from(JSON.stringify({ status: "ok", value: { trace: res.trace } })))
        );
      }
    }
  }
});
process.stdin.resume();
