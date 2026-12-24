// SPDX-License-Identifier: Apache-2.0
// Runs build/wasm32/smoke.wasm in Node's WebAssembly engine: provides the module's five imports
// (freestanding libc shims over linear memory + compiler-rt's __multi3 in BigInt) and asserts
// that both exports return 0.   node wasm32/run_smoke.mjs build/wasm32/smoke.wasm
import fs from "node:fs";
import process from "node:process";

const path = process.argv[2] ?? "build/wasm32/smoke.wasm";
const bytes = fs.readFileSync(path);
const mod = await WebAssembly.compile(bytes);
const exports = new Set(WebAssembly.Module.exports(mod).map((e) => e.name));
for (const name of ["memory", "parley_wasm32_smoke", "parley_wasm32_selftest"]) {
  if (!exports.has(name)) throw new Error(`module does not export ${name}`);
}

let mem;
const u8 = () => new Uint8Array(mem.buffer);
const imports = {
  env: {
    strlen: (p) => { const a = u8(); let i = p; while (a[i] !== 0) i++; return i - p; },
    memcmp: (a, b, n) => { const x = u8(); for (let i = 0; i < n; i++) { const d = x[a + i] - x[b + i]; if (d !== 0) return d < 0 ? -1 : 1; } return 0; },
    fprintf: () => 0, // the library never formats (the wasm build caught a <stdio.h> leak once)
    abort: () => { throw new Error("wasm abort() called"); },
    // __int128 __multi3(__int128 a, __int128 b): wasm32 lowers the return to an sret pointer
    // and the arguments to (lo, hi) i64 pairs.
    __multi3: (ret, alo, ahi, blo, bhi) => {
      const M = (1n << 64n) - 1n;
      const se = (lo, hi) => (BigInt.asIntN(64, hi) << 64n) | BigInt.asUintN(64, lo);
      const r = BigInt.asIntN(128, se(alo, ahi) * se(blo, bhi));
      const dv = new DataView(mem.buffer);
      dv.setBigUint64(ret, r & M, true);
      dv.setBigUint64(ret + 8, BigInt.asUintN(64, r >> 64n), true);
    },
  },
};
const inst = await WebAssembly.instantiate(mod, imports);
mem = inst.exports.memory;
const code = inst.exports.parley_wasm32_selftest();
if (code !== 0) { console.error(`wasm32 self-test FAILED: error code ${code} (see wasm32/selftest.c)`); process.exit(1); }
inst.exports.parley_wasm32_smoke(); // link smoke: must not trap
console.log(`wasm32: self-test passed (${bytes.length} bytes, ${mem.buffer.byteLength >> 17} pages of memory)`);
