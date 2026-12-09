#!/usr/bin/env node
// VLD-C02 (KOV-1082): Independent Node.js BigInt & IEEE-754 DataView reference evaluator for KovaSmith Program Model v1.

import fs from "node:fs";

const SIGNED_BITS = { i8: 8n, i16: 16n, i32: 32n, i64: 64n };
const UNSIGNED_BITS = { u8: 8n, u16: 16n, u32: 32n, u64: 64n };
const INT_BITS = { ...SIGNED_BITS, ...UNSIGNED_BITS };

function intBounds(ty) {
  if (ty in SIGNED_BITS) {
    const b = SIGNED_BITS[ty];
    return [-(1n << (b - 1n)), (1n << (b - 1n)) - 1n];
  }
  if (ty in UNSIGNED_BITS) {
    const b = UNSIGNED_BITS[ty];
    return [0n, (1n << b) - 1n];
  }
  throw new Error(`not int: ${ty}`);
}

function toTwosUnsigned(v, bits) {
  return BigInt.asUintN(Number(bits), v);
}

function fromTwosBits(v, ty) {
  const bits = Number(INT_BITS[ty]);
  return ty in UNSIGNED_BITS ? BigInt.asUintN(bits, v) : BigInt.asIntN(bits, v);
}

function trap(kind) {
  const e = new Error(kind);
  e.trapKind = kind;
  throw e;
}

function checkRange(v, ty) {
  const [lo, hi] = intBounds(ty);
  if (v < lo || v > hi) trap("arithmetic_overflow");
  return v;
}

function canonicalF64(x) {
  const buf = new ArrayBuffer(8);
  const dv = new DataView(buf);
  dv.setFloat64(0, Number(x), false);
  const out = dv.getFloat64(0, false);
  if (!Number.isFinite(out)) trap("unsupported_non_finite_f64");
  return Object.is(out, -0) ? 0 : out;
}

function formatScalar(ty, val) {
  if (ty === "bool") return val ? "true" : "false";
  if (ty in INT_BITS) return val.toString(10);
  if (ty === "f64") {
    const f = canonicalF64(val);
    const buf = new ArrayBuffer(8);
    const dv = new DataView(buf);
    dv.setFloat64(0, f, false);
    const bits = dv.getBigUint64(0, false);
    return `f64:0x${bits.toString(16).padStart(16, "0")}`;
  }
  throw new Error(`bad scalar ${ty}`);
}

function evaluateProgram(prog) {
  const fnMap = new Map(prog.functions.map((f) => [f.name, f]));
  const maxOps = prog.fuel_budget.max_eval_ops;
  const maxLoops = prog.fuel_budget.max_loop_steps;
  const maxDepth = prog.fuel_budget.max_call_depth;
  let ops = 0;
  let loops = 0;

  function charge() {
    ops += 1;
    if (ops > maxOps) trap("fuel_exhausted");
  }

  function evalExpr(expr, env, depth) {
    charge();
    const k = expr.kind;
    const ty = expr.type;
    if (k === "const") {
      if (ty === "bool") return [ty, Boolean(expr.value)];
      if (ty in INT_BITS) return [ty, checkRange(BigInt(expr.value), ty)];
      if (ty === "f64") return ["f64", canonicalF64(Number(expr.value))];
    }
    if (k === "var") {
      return env.get(expr.name);
    }
    if (k === "move_var") {
      const cur = env.get(expr.name);
      env.set(expr.name, [cur[0], null]);
      return cur;
    }
    if (k === "acquire_unique") {
      const [pty, pval] = evalExpr(expr.payload, env, depth);
      return [ty, { unique: expr.resource, pty, pval, consumed: false }];
    }
    if (k === "consume_unique") {
      const [, tok] = evalExpr(expr.target, env, depth);
      if (!tok || tok.consumed) trap("ownership_fault");
      tok.consumed = true;
      return [tok.pty, tok.pval];
    }
    if (k === "unary") {
      const [oty, oval] = evalExpr(expr.operand, env, depth);
      if (expr.op === "!") return ["bool", !oval];
      if (expr.op === "-") {
        if (oty === "f64") return ["f64", canonicalF64(-oval)];
        return [oty, checkRange(-oval, oty)];
      }
      if (expr.op === "~") {
        const b = INT_BITS[oty];
        return [oty, fromTwosBits(~toTwosUnsigned(oval, b), oty)];
      }
    }
    if (k === "binary") {
      const op = expr.op;
      if (op === "&&") {
        const [, lv] = evalExpr(expr.lhs, env, depth);
        if (!lv) return ["bool", false];
        const [, rv] = evalExpr(expr.rhs, env, depth);
        return ["bool", Boolean(rv)];
      }
      if (op === "||") {
        const [, lv] = evalExpr(expr.lhs, env, depth);
        if (lv) return ["bool", true];
        const [, rv] = evalExpr(expr.rhs, env, depth);
        return ["bool", Boolean(rv)];
      }
      const [lty, lv] = evalExpr(expr.lhs, env, depth);
      const [, rv] = evalExpr(expr.rhs, env, depth);
      if (["==", "!=", "<", "<=", ">", ">="].includes(op)) {
        if (op === "==") return ["bool", lv === rv];
        if (op === "!=") return ["bool", lv !== rv];
        if (op === "<") return ["bool", lv < rv];
        if (op === "<=") return ["bool", lv <= rv];
        if (op === ">") return ["bool", lv > rv];
        return ["bool", lv >= rv];
      }
      if (lty === "f64") {
        if (op === "+") return ["f64", canonicalF64(lv + rv)];
        if (op === "-") return ["f64", canonicalF64(lv - rv)];
        if (op === "*") return ["f64", canonicalF64(lv * rv)];
        if (op === "/") {
          if (rv === 0) trap("division_by_zero");
          return ["f64", canonicalF64(lv / rv)];
        }
      }
      if (op === "+") return [lty, checkRange(lv + rv, lty)];
      if (op === "-") return [lty, checkRange(lv - rv, lty)];
      if (op === "*") return [lty, checkRange(lv * rv, lty)];
      if (op === "/" || op === "%") {
        if (rv === 0n) trap("division_by_zero");
        const [lo] = intBounds(lty);
        if (lty in SIGNED_BITS && lv === lo && rv === -1n) {
          if (op === "/") trap("signed_division_overflow");
          return [lty, 0n];
        }
        // BigInt `/` and `%` in ECMAScript truncate toward zero!
        return [lty, op === "/" ? lv / rv : lv % rv];
      }
      if (op === "&" || op === "|" || op === "^") {
        const b = INT_BITS[lty];
        const lu = toTwosUnsigned(lv, b);
        const ru = toTwosUnsigned(rv, b);
        const u = op === "&" ? lu & ru : op === "|" ? lu | ru : lu ^ ru;
        return [lty, fromTwosBits(u, lty)];
      }
      if (op === "<<" || op === ">>") {
        const b = INT_BITS[lty];
        if (rv < 0n || rv >= b) trap("shift_out_of_bounds");
        if (op === "<<") return [lty, fromTwosBits(toTwosUnsigned(lv, b) << rv, lty)];
        if (lty in SIGNED_BITS) return [lty, lv >> rv];
        return [lty, toTwosUnsigned(lv, b) >> rv];
      }
    }
    if (k === "cast") {
      const [sty, sv] = evalExpr(expr.operand, env, depth);
      if (expr.mode === "widen_lossless") {
        if (ty === "f64") return ["f64", canonicalF64(Number(sv))];
        return [ty, BigInt(sv)];
      }
      if (expr.mode === "trunc_lossy") {
        if (ty === "f64") return ["f64", canonicalF64(Number(sv))];
        if (sty === "f64") return [ty, fromTwosBits(BigInt(Math.trunc(sv)), ty)];
        return [ty, fromTwosBits(sv, ty)];
      }
      if (expr.mode === "checked_narrow") {
        const [lo, hi] = intBounds(ty);
        if (sv < lo || sv > hi) trap("narrow_out_of_range");
        return [ty, sv];
      }
    }
    if (k === "if_expr") {
      const [, cv] = evalExpr(expr.cond, env, depth);
      return cv ? evalExpr(expr.then_expr, env, depth) : evalExpr(expr.else_expr, env, depth);
    }
    if (k === "call") {
      const callee = fnMap.get(expr.callee);
      const args = (expr.args || []).map((a) => evalExpr(a, env, depth));
      return callFn(callee, args, depth + 1);
    }
    throw new Error(`unknown expr ${k}`);
  }

  function execBlock(stmts, env, depth, outerKeys) {
    try {
      for (const s of stmts) {
        charge();
        if (s.stmt === "let" || s.stmt === "assign") {
          const val = evalExpr(s.stmt === "let" ? s.init : s.value, env, depth);
          env.set(s.name, val);
        } else if (s.stmt === "if") {
          const [, cv] = evalExpr(s.cond, env, depth);
          const snap = new Set(env.keys());
          execBlock(cv ? s.then_body || [] : s.else_body || [], env, depth, snap);
        } else if (s.stmt === "bounded_while") {
          let local = 0;
          while (true) {
            const [, cv] = evalExpr(s.cond, env, depth);
            if (!cv) break;
            local += 1;
            loops += 1;
            if (local > s.max_iters || loops > maxLoops) trap("fuel_exhausted");
            const snap = new Set(env.keys());
            execBlock(s.body || [], env, depth, snap);
          }
        } else if (s.stmt === "return") {
          const rv = evalExpr(s.value, env, depth);
          throw { isReturn: true, rv };
        }
      }
    } finally {
      for (const k of Array.from(env.keys())) {
        if (!outerKeys.has(k)) env.delete(k);
      }
    }
  }

  function callFn(fn, args, depth) {
    if (depth > maxDepth) trap("fuel_exhausted");
    const env = new Map();
    fn.params.forEach((p, idx) => env.set(p.name, args[idx]));
    try {
      execBlock(fn.body, env, depth, new Set());
    } catch (sig) {
      if (sig && sig.isReturn) return sig.rv;
      throw sig;
    }
    trap("missing_return_at_runtime");
  }

  const entry = fnMap.get(prog.entry_fn);
  try {
    const [rty, rval] = callFn(entry, [], 1);
    return { outcome: "Pass", return_type: rty, value_str: formatScalar(rty, rval), trap: null, steps_used: ops };
  } catch (err) {
    if (err && err.trapKind) {
      return { outcome: "RuntimeTrap", return_type: entry.return_type, value_str: null, trap: err.trapKind, steps_used: ops };
    }
    throw err;
  }
}

const raw = fs.readFileSync(0, "utf8");
const prog = JSON.parse(raw);
process.stdout.write(JSON.stringify(evaluateProgram(prog)));
