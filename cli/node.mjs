// Runs the page's own modules inside Node: same parsers, same decompiler, same
// emulator. Nothing here opens a network connection.
import fs from 'node:fs';
import vm from 'node:vm';
import zlib from 'node:zlib';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const root = new URL('../', import.meta.url);
export const read = (p) => fs.readFileSync(new URL(p, root));
globalThis.fetch = async (u) => {
  if (!String(u).startsWith('file:')) throw new Error('binkeep does not use the network');
  return new Response(fs.readFileSync(new URL(String(u))), { headers: { 'content-type': 'application/wasm' } });
};

const { describeProgram } = await import('../js/decomp/program.js');
const { loadTypes } = await import('../js/decomp/types.js');

export function startEngine() {
  const waiting = new Map();
  const self = { postMessage: (m) => { const f = waiting.get(m.id); waiting.delete(m.id); f(structuredClone(m)); } };
  const ctx = vm.createContext({ self, BinkeepEngine: createRequire(import.meta.url)('../vendor/ghidra/engine.js'), WebAssembly, BigInt, Number, Float64Array, BigUint64Array, Error, RangeError, Object, Uint8Array, String });
  vm.runInContext(read('js/decomp/worker.js').toString() + '\n' + read('js/decomp/emulator.js'), ctx);
  let id = 0;
  return (msg) => new Promise((resolve) => { waiting.set(++id, resolve); self.onmessage({ data: { ...msg, id } }); });
}

export async function openProgram(input) {
  await loadTypes(input.model.format.startsWith('PE'), [...(input.model.iat?.values() || [])].map((k) => k.slice(k.indexOf('!') + 1)));
  const program = describeProgram(input);
  const ask = startEngine();
  const v = (n) => read('vendor/ghidra/' + n);
  const info = await ask({ ...program.message, type: 'open', wasm: v('engine.wasm'), sla: v(program.cpu.sla), pspec: v(program.cpu.pspec).toString(), cspec: v(program.cpu.cspec).toString() });
  return { program, info, decompile: (va) => ask({ type: 'decompile', va }), emulate: (va, args, o = {}) => ask({ type: 'emulate', va, args, ...o }) };
}

let yara;
// Known malware families, see js/families.worker.js for the page's version.
export async function scanFamilies(parts) {
  yara ||= await createRequire(import.meta.url)(fileURLToPath(new URL('vendor/yara/libyara-wasm.js', root)))();
  const list = (v) => Array.from({ length: v.size() }, (_, i) => v.get(i)), found = [];
  for (const name of ['families', 'certificates']) {
    const rules = zlib.gunzipSync(read(`vendor/families/${name}.yar.gz`)).toString();
    for (const { bytes, inside } of parts) {
      const r = yara.run(bytes, rules), bad = list(r.compileErrors).find((x) => !x.warning);
      if (bad) throw new Error(`Rule line ${bad.lineNumber}: ${bad.message}`);
      for (const m of list(r.matchedRules)) {
        const meta = Object.fromEntries(list(m.metadata).map((x) => [x.identifier, x.data]));
        if (!found.some((f) => f.rule === m.ruleName)) found.push({ rule: m.ruleName, inside, name: meta.tc_detection_name || meta.malware || '', type: meta.tc_detection_type || (name === 'certificates' ? 'Certificate' : ''), about: meta.description || '' });
      }
    }
  }
  return found;
}
