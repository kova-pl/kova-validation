import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const root = process.argv[2];
const esm = await import(pathToFileURL(join(root, "esm_runtime.mjs")));
const asyncRuntime = await import(pathToFileURL(join(root, "host_async_runtime.mjs")));

async function observe(req) {
  switch (req.op) {
    case "add":
      return esm.i64Add(req.a, req.b).toString();
    case "div":
      return esm.i64Div(req.a, req.b).toString();
    case "slice":
      return esm.utf8Slice(req.text, BigInt(req.start), BigInt(req.end));
    case "clone": {
      const input = { values: req.values };
      const vec = esm.vecNew([input]);
      input.values.push(700);
      const firstRead = esm.vecGet(vec, 0n);
      firstRead.values.push(701);
      return esm.vecGet(vec, 0n).values;
    }
    case "scope": {
      const cleanups = [];
      const parent = new AbortController();
      const box = new asyncRuntime.SingleWriterBox(req.value);
      const result = await asyncRuntime.runStructuredAsync({ parentSignal: parent.signal }, async (scope) => {
        scope.defer(() => cleanups.push("first"));
        scope.errdefer(() => cleanups.push("error"));
        scope.defer(() => cleanups.push("last"));
        if (req.exit === "error") return esm.Err("test error");
        return box.withMut(scope, async (value) => {
          await Promise.resolve();
          if (req.exit === "cancel") parent.abort();
          return value + 1;
        });
      });
      return {
        exit: result.exitKind,
        cleanups,
        value: box.readSnapshot(),
        suppressed: result.suppressedLateWrites,
      };
    }
    default:
      throw new Error(`Unknown operation ${req.op}`);
  }
}

const req = JSON.parse(readFileSync(0, "utf8"));
try {
  const value = await observe(req);
  process.stdout.write(JSON.stringify({ value }));
} catch (err) {
  if (!(err instanceof esm.KovaTrapError)) throw err;
  process.stdout.write(JSON.stringify({ trap: err.trapCode }));
}
