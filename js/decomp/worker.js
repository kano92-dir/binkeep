// Runs inside an isolated worker, appended to vendor/ghidra/engine.js.
// Everything arrives by message. The network functions are removed first.
/* global BinkeepEngine, emulate */
for (const k of ['fetch', 'XMLHttpRequest', 'WebSocket', 'EventSource', 'WebTransport', 'importScripts', 'indexedDB', 'caches', 'BroadcastChannel', 'Worker']) {
  try { Object.defineProperty(self, k, { value: undefined, writable: false, configurable: false }); } catch { /* not present */ }
}

let M = null, machine = null;
const call = (fn, types, args) => {
  const r = M.UTF8ToString(M.ccall(fn, 'number', types, args));
  if (r[0] === '!') throw new Error(r.slice(1));
  return r;
};
const withBytes = (bytes, fn) => {
  const p = M._malloc(bytes.length || 1);
  if (!p) throw new Error('Out of memory');
  M.HEAPU8.set(bytes, p);
  try { return fn(p); } finally { M._free(p); }
};

async function open(m) {
  // Compile here, from verified bytes, so the engine never looks for a file itself.
  M = await new Promise((resolve, reject) => {
    BinkeepEngine({
      print() {},
      printErr() {},
      instantiateWasm(imports, done) {
        WebAssembly.instantiate(m.wasm, imports).then((r) => done(r.instance, r.module), reject);
        return {};
      },
    }).then(resolve, reject);
  });
  machine = m.machine;
  M._bk_init();
  for (const c of m.chunks) withBytes(c.bytes, (p) => M._bk_chunk(c.va, p, c.bytes.length, c.readonly ? 1 : 0));
  // Constants declared as an enum are 32 bits wide, also in 64-bit programs.
  const cspec = m.cspec.replace(/<\/data_organization>/, '$&<enum size="4" signed="false"/>');
  withBytes(m.sla, (p) => call('bk_open', ['number', 'number', 'string', 'string', 'number', 'number'], [p, m.sla.length, m.pspec, cspec, m.externBase, m.foldConstants ? 1 : 0]));
  // One bad name or type must not lose the whole file, so these are best effort.
  let skipped = 0;
  const soft = (...a) => { try { call(...a); } catch { skipped++; } };
  for (const c of m.context) soft('bk_context', ['string', 'number', 'number', 'number'], c);
  for (const c of m.known) soft('bk_track', ['string', 'number', 'number', 'number'], c);
  for (const [va, name] of m.functions) soft('bk_function', ['number', 'string'], [va, name]);
  for (const [va, name] of m.imports) soft('bk_import', ['number', 'string'], [va, name]);
  for (const [va, chars, wide] of m.strings) soft('bk_string', ['number', 'number', 'number', 'string'], [va, chars, wide, 's_' + va.toString(16)]);
  const failed = [];
  for (const d of m.declarations) { try { call('bk_declare', ['string'], [d]); } catch (e) { failed.push(d + ' // ' + e.message); } }
  for (const n of m.noReturn) soft('bk_noreturn', ['string'], [n]);
  return { skipped, failed };
}

function decompile(va) {
  call('bk_function', ['number', 'string'], [va, 'sub_' + va.toString(16)]); // no effect when it exists
  return call('bk_decompile', ['number'], [va]);
}

self.onmessage = async ({ data: m }) => {
  try {
    const result = m.type === 'open' ? await open(m) : m.type === 'emulate' ? emulate(m, machine) : decompile(m.va);
    self.postMessage({ id: m.id, result, heap: M.HEAPU8.length });
  } catch (e) {
    // Anything that is not a clean engine error leaves the engine in an unknown state.
    self.postMessage({ id: m.id, error: String(e?.message || e).slice(0, 500), fatal: !(e instanceof Error) || e instanceof WebAssembly.RuntimeError || e instanceof RangeError });
  }
};
