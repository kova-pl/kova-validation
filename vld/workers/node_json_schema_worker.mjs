#!/usr/bin/env node
// Node.js independent JSON Schema Draft 2020-12 offline validator worker (VLD-S13 / KOV-1105).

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

const SUPPORTED_DIALECTS = new Set([
  "https://json-schema.org/draft/2020-12/schema",
  "https://json-schema.org/draft/2020-12/schema#",
]);
const SUPPORTED_VOCABS = new Set([
  "https://json-schema.org/draft/2020-12/vocab/core",
  "https://json-schema.org/draft/2020-12/vocab/applicator",
  "https://json-schema.org/draft/2020-12/vocab/validation",
  "https://json-schema.org/draft/2020-12/vocab/unevaluated",
  "https://json-schema.org/draft/2020-12/vocab/meta-data",
  "https://json-schema.org/draft/2020-12/vocab/content",
  "https://json-schema.org/draft/2020-12/vocab/format-annotation",
]);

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

function isPlainObj(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function jsonEqual(a, b) {
  if (typeof a === "number" && typeof b === "number") return a === b;
  if (typeof a !== typeof b) return false;
  if (a === null || b === null) return a === b;
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    return a.every((x, i) => jsonEqual(x, b[i]));
  }
  if (isPlainObj(a)) {
    const ka = Object.keys(a);
    const kb = Object.keys(b);
    if (ka.length !== kb.length) return false;
    return ka.every((k) => Object.prototype.hasOwnProperty.call(b, k) && jsonEqual(a[k], b[k]));
  }
  return a === b;
}

function exactMultipleOf(val, mult) {
  if (mult <= 0) throw new Error("invalid_schema");
  const vs = String(val);
  const ms = String(mult);
  const vDec = (vs.split(".")[1] || "").length;
  const mDec = (ms.split(".")[1] || "").length;
  const scale = Math.max(vDec, mDec);
  const factor = 10n ** BigInt(scale);
  const vInt = BigInt(Math.round(val * Number(factor)));
  const mInt = BigInt(Math.round(mult * Number(factor)));
  return vInt % mInt === 0n;
}

function checkType(val, t) {
  if (t === "null") return val === null;
  if (t === "boolean") return typeof val === "boolean";
  if (t === "integer") return typeof val === "number" && Number.isInteger(val);
  if (t === "number") return typeof val === "number";
  if (t === "string") return typeof val === "string";
  if (t === "array") return Array.isArray(val);
  if (t === "object") return isPlainObj(val);
  throw new Error("invalid_type");
}

function checkMeta(doc) {
  if (typeof doc === "boolean") return;
  if (!isPlainObj(doc)) throw new Error("invalid_schema");
  if ("$schema" in doc) {
    if (typeof doc.$schema !== "string" || !SUPPORTED_DIALECTS.has(doc.$schema)) {
      throw new Error("unsupported_dialect");
    }
  }
  if ("$vocabulary" in doc) {
    if (!isPlainObj(doc.$vocabulary)) throw new Error("invalid_schema");
    for (const [uri, req] of Object.entries(doc.$vocabulary)) {
      if (typeof req !== "boolean") throw new Error("invalid_schema");
      if (req && !SUPPORTED_VOCABS.has(uri)) throw new Error("unknown_required_vocabulary");
    }
  }
}

function resolvePointer(doc, frag) {
  if (frag === "") return doc;
  if (!frag.startsWith("/")) throw new Error("unresolved_ref");
  let cur = doc;
  for (const raw of frag.slice(1).split("/")) {
    const tok = raw.replace(/~1/g, "/").replace(/~0/g, "~");
    if (isPlainObj(cur) && Object.prototype.hasOwnProperty.call(cur, tok)) cur = cur[tok];
    else if (Array.isArray(cur) && /^\d+$/.test(tok) && Number(tok) < cur.length) cur = cur[Number(tok)];
    else throw new Error("unresolved_ref");
  }
  return cur;
}

function validate2020(schemaText, instText, remotes) {
  const rootDoc = JSON.parse(schemaText);
  const inst = JSON.parse(instText);
  checkMeta(rootDoc);
  const rootBase = isPlainObj(rootDoc) && typeof rootDoc.$id === "string" ? rootDoc.$id : "urn:vld:root";
  const resources = new Map([[rootBase, rootDoc]]);
  for (const [uri, rText] of Object.entries(remotes || {})) {
    const rDoc = JSON.parse(rText);
    checkMeta(rDoc);
    resources.set(uri, rDoc);
    if (isPlainObj(rDoc) && typeof rDoc.$id === "string") resources.set(rDoc.$id, rDoc);
  }

  function resolveRef(baseUri, refStr) {
    const h = refStr.indexOf("#");
    const uPart = h >= 0 ? refStr.slice(0, h) : refStr;
    const frag = h >= 0 ? refStr.slice(h + 1) : "";
    const targetUri = uPart || baseUri;
    if (!resources.has(targetUri)) throw new Error("unresolved_ref");
    return [targetUri, resolvePointer(resources.get(targetUri), frag)];
  }

  function evalNode(schema, baseUri, val, depth) {
    if (depth > 32) throw new Error("ref_cycle_or_limit");
    if (typeof schema === "boolean") return [schema, new Set(), new Set()];
    if (!isPlainObj(schema)) throw new Error("invalid_schema");
    if (typeof schema.$id === "string" && schema.$id) {
      baseUri = schema.$id;
      if (!resources.has(baseUri)) resources.set(baseUri, schema);
    }
    let valid = true;
    const evProps = new Set();
    const evItems = new Set();

    if ("$ref" in schema) {
      const [tUri, tNode] = resolveRef(baseUri, schema.$ref);
      const [rok, rp, ri] = evalNode(tNode, tUri, val, depth + 1);
      if (rok) { rp.forEach((p) => evProps.add(p)); ri.forEach((i) => evItems.add(i)); }
      else valid = false;
    }
    if ("type" in schema) {
      const ts = Array.isArray(schema.type) ? schema.type : [schema.type];
      if (!ts.some((t) => checkType(val, t))) valid = false;
    }
    if ("const" in schema && !jsonEqual(val, schema.const)) valid = false;
    if ("enum" in schema && !schema.enum.some((o) => jsonEqual(val, o))) valid = false;

    if (typeof val === "number") {
      if ("multipleOf" in schema && !exactMultipleOf(val, schema.multipleOf)) valid = false;
      if ("minimum" in schema && val < schema.minimum) valid = false;
      if ("exclusiveMinimum" in schema && val <= schema.exclusiveMinimum) valid = false;
      if ("maximum" in schema && val > schema.maximum) valid = false;
      if ("exclusiveMaximum" in schema && val >= schema.exclusiveMaximum) valid = false;
    }
    if (typeof val === "string") {
      const cpLen = [...val].length;
      if ("minLength" in schema && cpLen < schema.minLength) valid = false;
      if ("maxLength" in schema && cpLen > schema.maxLength) valid = false;
      if ("pattern" in schema && !new RegExp(schema.pattern, "u").test(val)) valid = false;
    }
    if (Array.isArray(val)) {
      if ("minItems" in schema && val.length < schema.minItems) valid = false;
      if ("maxItems" in schema && val.length > schema.maxItems) valid = false;
      if (schema.uniqueItems === true) {
        for (let i = 0; i < val.length; i++) {
          for (let j = i + 1; j < val.length; j++) {
            if (jsonEqual(val[i], val[j])) valid = false;
          }
        }
      }
      let pLen = 0;
      if (Array.isArray(schema.prefixItems)) {
        pLen = schema.prefixItems.length;
        schema.prefixItems.forEach((sub, idx) => {
          if (idx < val.length) {
            evItems.add(idx);
            if (!evalNode(sub, baseUri, val[idx], depth)[0]) valid = false;
          }
        });
      }
      if ("items" in schema) {
        for (let idx = pLen; idx < val.length; idx++) {
          evItems.add(idx);
          if (!evalNode(schema.items, baseUri, val[idx], depth)[0]) valid = false;
        }
      }
      if ("contains" in schema) {
        let hits = 0;
        val.forEach((elem, idx) => {
          if (evalNode(schema.contains, baseUri, elem, depth)[0]) {
            hits++;
            evItems.add(idx);
          }
        });
        const minC = schema.minContains !== undefined ? schema.minContains : 1;
        if (hits < minC) valid = false;
        if (schema.maxContains !== undefined && hits > schema.maxContains) valid = false;
      }
    }
    if (isPlainObj(val)) {
      const keys = Object.keys(val);
      if ("minProperties" in schema && keys.length < schema.minProperties) valid = false;
      if ("maxProperties" in schema && keys.length > schema.maxProperties) valid = false;
      if (Array.isArray(schema.required) && schema.required.some((k) => !Object.prototype.hasOwnProperty.call(val, k))) {
        valid = false;
      }
      if (isPlainObj(schema.dependentRequired)) {
        for (const [dk, reqs] of Object.entries(schema.dependentRequired)) {
          if (Object.prototype.hasOwnProperty.call(val, dk) && reqs.some((r) => !Object.prototype.hasOwnProperty.call(val, r))) {
            valid = false;
          }
        }
      }
      const localProps = new Set();
      if (isPlainObj(schema.properties)) {
        for (const [pk, pSub] of Object.entries(schema.properties)) {
          if (Object.prototype.hasOwnProperty.call(val, pk)) {
            localProps.add(pk);
            evProps.add(pk);
            if (!evalNode(pSub, baseUri, val[pk], depth)[0]) valid = false;
          }
        }
      }
      if ("additionalProperties" in schema) {
        for (const k of keys) {
          if (!localProps.has(k)) {
            evProps.add(k);
            if (!evalNode(schema.additionalProperties, baseUri, val[k], depth)[0]) valid = false;
          }
        }
      }
    }
    if (Array.isArray(schema.allOf)) {
      for (const sub of schema.allOf) {
        const [sok, sp, si] = evalNode(sub, baseUri, val, depth);
        if (sok) { sp.forEach((p) => evProps.add(p)); si.forEach((i) => evItems.add(i)); }
        else valid = false;
      }
    }
    if (Array.isArray(schema.anyOf)) {
      let anyOk = false;
      for (const sub of schema.anyOf) {
        const [sok, sp, si] = evalNode(sub, baseUri, val, depth);
        if (sok) { anyOk = true; sp.forEach((p) => evProps.add(p)); si.forEach((i) => evItems.add(i)); }
      }
      if (!anyOk) valid = false;
    }
    if (Array.isArray(schema.oneOf)) {
      let hits = 0;
      const hp = new Set();
      const hi = new Set();
      for (const sub of schema.oneOf) {
        const [sok, sp, si] = evalNode(sub, baseUri, val, depth);
        if (sok) { hits++; sp.forEach((p) => hp.add(p)); si.forEach((i) => hi.add(i)); }
      }
      if (hits === 1) { hp.forEach((p) => evProps.add(p)); hi.forEach((i) => evItems.add(i)); }
      else valid = false;
    }
    if ("not" in schema && evalNode(schema.not, baseUri, val, depth)[0]) valid = false;
    if ("if" in schema) {
      const [iok, ip, ii] = evalNode(schema.if, baseUri, val, depth);
      if (iok) {
        ip.forEach((p) => evProps.add(p)); ii.forEach((i) => evItems.add(i));
        if ("then" in schema) {
          const [tok, tp, ti] = evalNode(schema.then, baseUri, val, depth);
          if (tok) { tp.forEach((p) => evProps.add(p)); ti.forEach((i) => evItems.add(i)); }
          else valid = false;
        }
      } else if ("else" in schema) {
        const [eok, ep, ei] = evalNode(schema.else, baseUri, val, depth);
        if (eok) { ep.forEach((p) => evProps.add(p)); ei.forEach((i) => evItems.add(i)); }
        else valid = false;
      }
    }
    if (isPlainObj(val) && "unevaluatedProperties" in schema) {
      for (const k of Object.keys(val)) {
        if (!evProps.has(k)) {
          evProps.add(k);
          if (!evalNode(schema.unevaluatedProperties, baseUri, val[k], depth)[0]) valid = false;
        }
      }
    }
    return [valid, evProps, evItems];
  }

  return evalNode(rootDoc, rootBase, inst, 0)[0];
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
      process.stdout.write(encodeFrame(MSG_HELLO_ACK, reqId, Buffer.from("node.jsonschema.2020_12")));
    } else if (msgType === MSG_RESET) {
      process.stdout.write(encodeFrame(MSG_RESET_ACK, reqId, Buffer.alloc(0)));
    } else if (msgType === MSG_SHUTDOWN) {
      process.exit(0);
    } else if (msgType === MSG_EXEC) {
      try {
        const req = JSON.parse(payload.toString("utf8"));
        const ok = validate2020(String(req.schema), String(req.instance), req.remotes || {});
        process.stdout.write(
          encodeFrame(MSG_EXEC_RESULT, reqId, Buffer.from(JSON.stringify({ status: "ok", value: { valid: ok } })))
        );
      } catch (e) {
        process.stdout.write(encodeFrame(MSG_ERROR, reqId, Buffer.from(`${e.message || "schema_err"}:node_reject`)));
      }
    }
  }
});
process.stdin.resume();
