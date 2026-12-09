#!/usr/bin/env node
// Node.js independent RFC 4180 CSV, TOML v1.0 subset & Safe YAML 1.2 Core Schema worker (VLD-S12 / KOV-1104).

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

function parseRfc4180(text, maxFields) {
  const n = text.length;
  let pos = 0;
  const records = [];
  while (pos < n) {
    if (text[pos] === "\n") { pos++; continue; }
    if (text[pos] === "\r") { pos += pos + 1 < n && text[pos + 1] === "\n" ? 2 : 1; continue; }
    const row = [];
    while (true) {
      if (pos < n && text[pos] === '"') {
        pos++;
        let s = "";
        let closed = false;
        while (pos < n) {
          if (text[pos] === '"') {
            if (pos + 1 < n && text[pos + 1] === '"') { s += '"'; pos += 2; }
            else { pos++; closed = true; break; }
          } else { s += text[pos++]; }
        }
        if (!closed) return { err: "unclosed_quote" };
        if (pos < n && text[pos] !== "," && text[pos] !== "\r" && text[pos] !== "\n") {
          return { err: "unexpected_char_after_quote" };
        }
        row.push(s);
      } else {
        const start = pos;
        while (pos < n && text[pos] !== "," && text[pos] !== "\r" && text[pos] !== "\n") {
          if (text[pos] === '"') return { err: "bare_quote" };
          pos++;
        }
        row.push(text.slice(start, pos));
      }
      if (row.length > maxFields) return { err: "too_many_fields" };
      if (pos < n && text[pos] === ",") { pos++; continue; }
      if (pos < n && text[pos] === "\r") pos += pos + 1 < n && text[pos + 1] === "\n" ? 2 : 1;
      else if (pos < n && text[pos] === "\n") pos++;
      break;
    }
    records.push(row);
  }
  if (records.length === 0) return { err: "missing_header_row" };
  const headers = records[0];
  const rows = records.slice(1);
  for (const r of rows) {
    if (r.length !== headers.length) return { err: "ragged_row" };
  }
  return { val: { headers, rows } };
}

function safeCsvEscape(val) {
  const protect = val.length > 0 && "=+-@\t\r".includes(val[0]);
  const payload = protect ? "'" + val : val;
  const needsQuotes = protect || /[,"\n\r]/.test(payload);
  return needsQuotes ? `"${payload.replace(/"/g, '""')}"` : payload;
}

function splitTopCommas(inner) {
  const out = [];
  let depth = 0;
  let inQ = null;
  let start = 0;
  for (let i = 0; i < inner.length; i++) {
    const c = inner[i];
    if (inQ) {
      if (c === "\\" && inQ === '"' && i + 1 < inner.length) { i++; continue; }
      if (c === inQ) inQ = null;
    } else {
      if (c === '"' || c === "'") inQ = c;
      else if (c === "[" || c === "{") depth++;
      else if (c === "]" || c === "}") { depth--; if (depth < 0) throw new Error("unexpected_token"); }
      else if (c === "," && depth === 0) { out.push(inner.slice(start, i).trim()); start = i + 1; }
    }
  }
  if (inQ || depth !== 0) throw new Error("unexpected_token");
  const tail = inner.slice(start).trim();
  if (tail) out.push(tail);
  return out;
}

const SEALED = Symbol("sealed_inline");
const EXPLICIT = Symbol("explicit_keys");

function makeTomlTbl(sealed = false) {
  const obj = {};
  Object.defineProperty(obj, SEALED, { value: sealed, enumerable: false });
  Object.defineProperty(obj, EXPLICIT, { value: new Set(), enumerable: false });
  return obj;
}

function parseTomlVal(raw, depth, maxDepth) {
  if (depth > maxDepth) throw new Error("max_depth_exceeded");
  const s = raw.trim();
  if (!s) throw new Error("empty_val");
  if (s.startsWith('"')) {
    if (s.length < 2 || !s.endsWith('"')) throw new Error("unterminated_quote");
    return JSON.parse(s);
  }
  if (s.startsWith("'")) {
    if (s.length < 2 || !s.endsWith("'")) throw new Error("unterminated_quote");
    return s.slice(1, -1);
  }
  if (s === "true") return true;
  if (s === "false") return false;
  if (s.startsWith("[")) {
    if (!s.endsWith("]")) throw new Error("unclosed_array");
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return splitTopCommas(inner).map((x) => parseTomlVal(x, depth + 1, maxDepth));
  }
  if (s.startsWith("{")) {
    if (!s.endsWith("}")) throw new Error("unclosed_inline_table");
    const inner = s.slice(1, -1).trim();
    const tbl = makeTomlTbl(true);
    if (!inner) return tbl;
    for (const part of splitTopCommas(inner)) {
      const eq = part.indexOf("=");
      if (eq <= 0) throw new Error("bad_inline_kv");
      const k = part.slice(0, eq).trim();
      const v = parseTomlVal(part.slice(eq + 1), depth + 1, maxDepth);
      setDottedKey(tbl, k.split(".").map((p) => p.trim()), v);
    }
    return tbl;
  }
  if (/^0x[0-9a-fA-F_]+$/.test(s)) return Number(BigInt(s.replace(/_/g, "")));
  if (/^[+-]?(?:0|[1-9][0-9_]*)$/.test(s)) {
    const clean = s.replace(/_/g, "");
    return Number(BigInt(clean));
  }
  if (/^[+-]?0\d+$/.test(s)) throw new Error("leading_zero_int");
  if (/^[+-]?\d+\.\d+(?:[eE][+-]?\d+)?$/.test(s)) return Number(s);
  throw new Error("invalid_toml_value");
}

function setDottedKey(target, parts, val) {
  let cur = target;
  for (let i = 0; i < parts.length - 1; i++) {
    const k = parts[i];
    if (!(k in cur)) {
      cur[k] = makeTomlTbl(false);
    } else if (typeof cur[k] !== "object" || Array.isArray(cur[k]) || cur[k][SEALED]) {
      throw new Error("key_conflict");
    }
    cur = cur[k];
  }
  const leaf = parts[parts.length - 1];
  if (leaf in cur) throw new Error("duplicate_key");
  cur[EXPLICIT].add(leaf);
  cur[leaf] = val;
}

function stripComment(line) {
  let inQ = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (inQ) {
      if (c === "\\" && inQ === '"') { i++; continue; }
      if (c === inQ) inQ = null;
    } else {
      if (c === '"' || c === "'") inQ = c;
      else if (c === "#") return line.slice(0, i).trim();
    }
  }
  return line.trim();
}

function parseTomlDoc(text, maxDepth) {
  let bDepth = 0;
  let inQ = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inQ) {
      if (c === "\\" && inQ === '"') { i++; continue; }
      if (c === inQ) inQ = null;
    } else {
      if (c === "#") { while (i < text.length && text[i] !== "\n") i++; continue; }
      if (c === '"' || c === "'") inQ = c;
      else if (c === "[" || c === "{") { bDepth++; if (bDepth > maxDepth) throw new Error("max_depth_exceeded"); }
      else if (c === "]" || c === "}") bDepth = Math.max(0, bDepth - 1);
    }
  }
  const root = makeTomlTbl(false);
  let cur = root;
  const definedTables = new Set();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = stripComment(rawLine);
    if (!line) continue;
    if (line.startsWith("[[") && line.endsWith("]]")) {
      const pathParts = line.slice(2, -2).split(".").map((s) => s.trim());
      let p = root;
      for (let i = 0; i < pathParts.length - 1; i++) {
        const k = pathParts[i];
        if (!(k in p)) p[k] = makeTomlTbl(false);
        p = Array.isArray(p[k]) ? p[k][p[k].length - 1] : p[k];
        if (p[SEALED]) throw new Error("sealed_table");
      }
      const leaf = pathParts[pathParts.length - 1];
      if (!(leaf in p)) p[leaf] = [];
      else if (!Array.isArray(p[leaf])) throw new Error("aot_conflict");
      const fresh = makeTomlTbl(false);
      p[leaf].push(fresh);
      cur = fresh;
      continue;
    }
    if (line.startsWith("[") && line.endsWith("]")) {
      const hdrKey = line.slice(1, -1).trim();
      if (definedTables.has(hdrKey)) throw new Error("duplicate_table");
      definedTables.add(hdrKey);
      const pathParts = hdrKey.split(".").map((s) => s.trim());
      let p = root;
      for (const k of pathParts) {
        if (!(k in p)) p[k] = makeTomlTbl(false);
        else if (typeof p[k] !== "object" || Array.isArray(p[k]) || p[k][SEALED]) {
          throw new Error("sealed_or_conflict");
        }
        p = p[k];
      }
      cur = p;
      continue;
    }
    const eq = line.indexOf("=");
    if (eq <= 0) throw new Error("syntax_error");
    const keyParts = line.slice(0, eq).split(".").map((s) => s.trim());
    const val = parseTomlVal(line.slice(eq + 1), 1, maxDepth);
    setDottedKey(cur, keyParts, val);
  }
  return JSON.parse(JSON.stringify(root));
}

function resolveYamlScalar(raw, anchors, state, maxAliases) {
  const s = raw.trim();
  if (!s) return null;
  if (s.startsWith("&")) {
    const sp = s.search(/\s/);
    const name = sp < 0 ? s.slice(1) : s.slice(1, sp);
    const rest = sp < 0 ? "" : s.slice(sp + 1);
    const val = resolveYamlScalar(rest, anchors, state, maxAliases);
    anchors.set(name, structuredClone(val));
    return val;
  }
  if (s.startsWith("*")) {
    const name = s.slice(1);
    if (!anchors.has(name)) throw new Error("undefined_anchor");
    state.aliases++;
    if (state.aliases > maxAliases) throw new Error("alias_expansion_limit");
    return structuredClone(anchors.get(name));
  }
  if (s.startsWith("!")) throw new Error("forbidden_tag");
  if (s.startsWith('"')) {
    if (s.length < 2 || !s.endsWith('"')) throw new Error("unterminated_quote");
    return JSON.parse(s);
  }
  if (s.startsWith("'")) {
    if (s.length < 2 || !s.endsWith("'")) throw new Error("unterminated_quote");
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s.startsWith("[")) {
    if (!s.endsWith("]")) throw new Error("unexpected_token");
    const inner = s.slice(1, -1).trim();
    return inner ? splitTopCommas(inner).map((t) => resolveYamlScalar(t, anchors, state, maxAliases)) : [];
  }
  if (s.startsWith("{")) {
    if (!s.endsWith("}")) throw new Error("unexpected_token");
    const inner = s.slice(1, -1).trim();
    const out = {};
    if (!inner) return out;
    for (const item of splitTopCommas(inner)) {
      const c = item.indexOf(":");
      if (c <= 0) throw new Error("unexpected_token");
      const k = item.slice(0, c).trim().replace(/^['"]|['"]$/g, "");
      if (Object.prototype.hasOwnProperty.call(out, k)) throw new Error("duplicate_key");
      out[k] = resolveYamlScalar(item.slice(c + 1), anchors, state, maxAliases);
    }
    return out;
  }
  if (["null", "Null", "NULL", "~"].includes(s)) return null;
  if (["true", "True", "TRUE"].includes(s)) return true;
  if (["false", "False", "FALSE"].includes(s)) return false;
  if (/^[+-]?(?:0|[1-9]\d*)$/.test(s)) return Number(s);
  if (/^[+-]?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?$/.test(s)) return Number(s);
  return s;
}

function parseYaml12CoreSafe(text, maxAliases) {
  const lines = [];
  for (const rl of text.split(/\r?\n/)) {
    const leadLen = rl.length - rl.trimStart().length;
    if (rl.slice(0, leadLen).includes("\t")) throw new Error("tab_indentation");
    const cleaned = stripComment(rl);
    if (!cleaned) continue;
    const indent = rl.search(/\S/);
    lines.push([indent, cleaned]);
  }
  if (lines.length === 0) return null;
  const anchors = new Map();
  const state = { aliases: 0 };

  function parseBlock(idx, expIndent) {
    const [indent, content] = lines[idx];
    if (indent < expIndent) throw new Error("invalid_indentation");
    if (content === "-" || content.startsWith("- ")) {
      const seq = [];
      while (idx < lines.length) {
        const [ind, cnt] = lines[idx];
        if (ind < indent) break;
        if (ind !== indent || !(cnt === "-" || cnt.startsWith("- "))) throw new Error("invalid_indentation");
        const rest = cnt.startsWith("- ") ? cnt.slice(2).trim() : "";
        idx++;
        if (!rest) {
          if (idx < lines.length && lines[idx][0] > indent) {
            const [sub, nIdx] = parseBlock(idx, lines[idx][0]);
            seq.push(sub);
            idx = nIdx;
          } else seq.push(null);
        } else {
          seq.push(resolveYamlScalar(rest, anchors, state, maxAliases));
        }
      }
      return [seq, idx];
    }
    const mp = {};
    const explicit = new Set();
    const merged = {};
    while (idx < lines.length) {
      const [ind, cnt] = lines[idx];
      if (ind < indent) break;
      if (ind !== indent) throw new Error("invalid_indentation");
      const c = cnt.indexOf(":");
      if (c <= 0) throw new Error("unexpected_token");
      const key = cnt.slice(0, c).trim();
      let rest = cnt.slice(c + 1).trim();
      idx++;
      let pendAnc = null;
      if (rest.startsWith("&") && !/[\s[{]/.test(rest)) {
        pendAnc = rest.slice(1);
        rest = "";
      }
      let val;
      if (!rest) {
        if (idx < lines.length && lines[idx][0] > indent) {
          [val, idx] = parseBlock(idx, lines[idx][0]);
        } else val = null;
      } else {
        val = resolveYamlScalar(rest, anchors, state, maxAliases);
      }
      if (pendAnc) anchors.set(pendAnc, structuredClone(val));
      if (key === "<<") {
        if (!val || typeof val !== "object" || Array.isArray(val)) throw new Error("invalid_merge");
        for (const [mk, mv] of Object.entries(val)) {
          if (!Object.prototype.hasOwnProperty.call(merged, mk)) merged[mk] = mv;
        }
      } else {
        if (explicit.has(key)) throw new Error("duplicate_key");
        explicit.add(key);
        mp[key] = val;
      }
    }
    for (const [mk, mv] of Object.entries(merged)) {
      if (!Object.prototype.hasOwnProperty.call(mp, mk)) mp[mk] = mv;
    }
    return [mp, idx];
  }

  const [root, endIdx] = parseBlock(0, lines[0][0]);
  if (endIdx !== lines.length) throw new Error("unexpected_token");
  return root;
}

function sortMapKeys(obj) {
  if (Array.isArray(obj)) return obj.map(sortMapKeys);
  if (obj !== null && typeof obj === "object") {
    const out = {};
    for (const k of Object.keys(obj).sort()) {
      out[k] = sortMapKeys(obj[k]);
    }
    return out;
  }
  return obj;
}

function handleExec(payload) {
  let req;
  try { req = JSON.parse(payload.toString("utf8")); } catch { return { err: "bad_request" }; }
  const op = String(req.op || "");
  const inp = String(req.input ?? "");
  const maxLim = Number(req.max_limit ?? 64);

  if (op === "csv_table") {
    const r = parseRfc4180(inp, maxLim);
    return r.err ? { err: r.err } : { val: { typed: r.val } };
  }
  if (op === "csv_safe_escape") {
    return { val: { typed: safeCsvEscape(inp) } };
  }
  if (op === "toml_parse") {
    try {
      return { val: { typed: sortMapKeys(parseTomlDoc(inp, maxLim)) } };
    } catch (e) {
      return { err: e.message || "toml_error" };
    }
  }
  if (op === "yaml_parse_safe") {
    try {
      return { val: { typed: sortMapKeys(parseYaml12CoreSafe(inp, maxLim)) } };
    } catch (e) {
      return { err: e.message || "yaml_error" };
    }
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
      process.stdout.write(encodeFrame(MSG_HELLO_ACK, reqId, Buffer.from("node.csv.toml.yaml")));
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
          encodeFrame(MSG_EXEC_RESULT, reqId, Buffer.from(JSON.stringify({ status: "ok", value: res.val })))
        );
      }
    }
  }
});
process.stdin.resume();
