#!/usr/bin/env node
// Node.js WHATWG URL (ada-url) & node:path (posix / win32) worker (VLD-S10 / KOV-1102).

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

const DEFAULT_PORTS = {
  http: 80,
  ws: 80,
  https: 443,
  wss: 443,
  postgres: 5432,
  postgresql: 5432,
  redis: 6379,
};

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

function rfc3986EncodeURIComponent(str) {
  return encodeURIComponent(str).replace(
    /[!'()*]/g,
    (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase()
  );
}

function upperDrive(p) {
  if (p.length >= 2 && /[a-zA-Z]/.test(p[0]) && p[1] === ":") {
    return p[0].toUpperCase() + p.slice(1);
  }
  return p;
}

function handleExec(payload) {
  let req;
  try {
    req = JSON.parse(payload.toString("utf8"));
  } catch {
    return { err: "bad_request" };
  }
  const op = String(req.op || "");
  const inp = String(req.input ?? "");
  const arg = String(req.arg ?? "");
  const style = String(req.style ?? "posix");

  if (op === "url_parse") {
    if (inp.length === 0) return { err: "empty_input" };
    let u;
    try {
      u = new URL(inp);
    } catch {
      return { err: "invalid_url" };
    }
    const scheme = u.protocol.slice(0, -1);
    const hasAuth = inp.slice(u.protocol.length).startsWith("//");
    const rawHost =
      u.hostname.startsWith("[") && u.hostname.endsWith("]")
        ? u.hostname.slice(1, -1)
        : u.hostname;
    let authority = "";
    if (hasAuth) {
      if (u.username !== "" || inp.includes(":@") || u.password !== "") {
        authority += u.username;
        if (u.password !== "") authority += ":" + u.password;
        authority += "@";
      }
      authority += u.host;
    }
    const portNum = u.port !== "" ? Number.parseInt(u.port, 10) : null;
    const effPort =
      portNum !== null
        ? String(portNum)
        : DEFAULT_PORTS[scheme] !== undefined
        ? String(DEFAULT_PORTS[scheme])
        : "none";
    const pathVal = u.pathname;
    const rawQuery = u.search.startsWith("?") ? u.search.slice(1) : "";
    const hasQuery = inp.split("#")[0].includes("?");
    const frag = inp.includes("#") ? "some:" + inp.slice(inp.indexOf("#") + 1) : "none";
    const reqPath = pathVal === "" ? "/" : pathVal;
    const reqTarget = rawQuery === "" && !hasQuery ? reqPath : `${reqPath}?${rawQuery}`;
    const serialized = u.href;
    const summary =
      `scheme=${scheme}\n` +
      `authority=${authority}\n` +
      `host=${rawHost}\n` +
      `effective_port=${effPort}\n` +
      `path=${pathVal}\n` +
      `raw_query=${rawQuery}\n` +
      `fragment=${frag}\n` +
      `request_target=${reqTarget}\n` +
      `serialized=${serialized}`;
    return { result: summary };
  }

  if (op === "url_join") {
    try {
      const joined = new URL(arg, inp);
      return { result: joined.href };
    } catch {
      return { err: "invalid_url" };
    }
  }

  if (op === "percent_roundtrip") {
    const enc = rfc3986EncodeURIComponent(inp);
    const dec = decodeURIComponent(enc);
    if (dec.includes("\u0000")) return { err: "invalid_percent_encoding" };
    return { result: `${enc}|${dec}` };
  }

  if (op === "query_params") {
    const sp = new URLSearchParams(inp);
    let count = 0;
    for (const [k, v] of sp.entries()) {
      if (k.includes("\u0000") || v.includes("\u0000")) {
        return { err: "invalid_percent_encoding" };
      }
      count++;
    }
    const encoded = sp.toString().replace(/\*/g, "%2A");
    return { result: `${count}|${encoded}` };
  }

  if (op === "path_inspect") {
    if (inp.includes("\u0000") || arg.includes("\u0000")) {
      return { err: "embedded_nul" };
    }
    const pmod = style === "windows" ? path.win32 : path.posix;
    const parsed = pmod.parse(inp);
    const isAbs = pmod.isAbsolute(inp);
    const hasRoot =
      style === "windows"
        ? parsed.root.endsWith("\\") || parsed.root.endsWith("/")
        : parsed.root.startsWith("/");
    const rawTokens = (style === "windows" ? inp.replace(/\//g, "\\").split("\\") : inp.split("/")).filter(
      (t) => t.length > 0 && t !== "."
    );
    const endsParent = rawTokens.length > 0 && rawTokens[rawTokens.length - 1] === "..";
    const baseName = !parsed.base || endsParent ? null : parsed.base;
    let stem = null;
    let ext = null;
    if (baseName !== null) {
      const dot = baseName.lastIndexOf(".");
      if (dot <= 0) {
        stem = baseName;
        ext = null;
      } else {
        stem = baseName.slice(0, dot);
        ext = baseName.slice(dot + 1);
      }
    }
    const norm = inp === "" ? "" : upperDrive(pmod.normalize(inp));
    const joinedNorm =
      inp === "" && arg === ""
        ? ""
        : upperDrive(pmod.normalize(arg === "" ? inp : pmod.join(inp, arg)));
    const summary =
      `abs=${isAbs ? "true" : "false"}\n` +
      `root=${hasRoot ? "true" : "false"}\n` +
      `name=${baseName !== null ? "some:" + baseName : "none"}\n` +
      `stem=${stem !== null ? "some:" + stem : "none"}\n` +
      `ext=${ext !== null ? "some:" + ext : "none"}\n` +
      `norm=${norm}\n` +
      `joined_norm=${joinedNorm}`;
    return { result: summary };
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
      process.stdout.write(encodeFrame(MSG_HELLO_ACK, reqId, Buffer.from("node.whatwg.url,node.path")));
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
