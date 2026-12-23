// Owns the decompiler worker: loads and verifies the engine, applies limits,
// and starts over with a clean worker after a timeout, a crash or heavy memory use.
import { cpuOf, describeProgram } from './program.js';
import { loadTypes } from './types.js';
import { parseMarkup } from './markup.js';

const BASE = new URL('../../vendor/ghidra/', import.meta.url);
const OPEN_MS = 60000, CALL_MS = 20000, RECYCLE_BYTES = 600 * 1048576;
let manifestPromise = null;
const files = new Map();

async function sha256(buf) {
  return [...new Uint8Array(await crypto.subtle.digest('SHA-256', buf))].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function manifest() {
  manifestPromise ??= fetch(new URL('manifest.json', BASE)).then((r) => { if (!r.ok) throw new Error('Could not load the decompiler'); return r.json(); });
  manifestPromise.catch(() => { manifestPromise = null; });
  return manifestPromise;
}

function file(name) {
  if (!files.has(name)) {
    const p = (async () => {
      const want = (await manifest()).files[name];
      const r = await fetch(new URL(name, BASE));
      if (!want || !r.ok) throw new Error(`Could not load ${name}`);
      const buf = await r.arrayBuffer();
      if (await sha256(buf) !== want.sha256) throw new Error(`${name} does not match its checksum. Reload the page and try again.`);
      return buf;
    })();
    files.set(name, p);
    p.catch(() => files.delete(name));
  }
  return files.get(name);
}
const text = async (name) => new TextDecoder().decode(await file(name));

async function startWorker() {
  const [own, emulator] = await Promise.all(['worker.js', 'emulator.js'].map((f) => fetch(new URL(f, import.meta.url)).then((r) => { if (!r.ok) throw new Error('Could not load the decompiler'); return r.text(); })));
  const url = URL.createObjectURL(new Blob([await text('engine.js'), '\n', own, '\n', emulator], { type: 'text/javascript' }));
  try { return new Worker(url); } finally { setTimeout(() => URL.revokeObjectURL(url), 10000); }
}

export class Decompiler {
  constructor(input) {
    if (!cpuOf(input.model)) throw new Error(`No decompiler support for ${input.model.arch}`);
    this.input = input;
    this.program = null; // ready once a request has finished
    this.session = null;
    this.tail = Promise.resolve();
    this.closed = false;
    this.cache = new Map();
  }

  async #open() {
    if (!this.program) {
      const names = [...this.input.model.iat.values()].map((k) => k.slice(k.indexOf('!') + 1));
      try { await loadTypes(this.input.model.format.startsWith('PE'), names); } catch (e) { console.warn(e); } // names still work without types
      this.program = describeProgram(this.input);
    }
    const { cpu, message } = this.program;
    const [wasm, sla, pspec, cspec, worker] = await Promise.all([file('engine.wasm'), file(cpu.sla), text(cpu.pspec), text(cpu.cspec), startWorker()]);
    if (this.closed) { worker.terminate(); throw new DOMException('Closed', 'AbortError'); }
    const s = { worker, wait: null, heap: 0, seq: 0 };
    this.session = s;
    worker.onmessage = ({ data }) => { if (s.wait?.id === data.id) { s.heap = data.heap || s.heap; s.wait.done(data); } };
    worker.onerror = (e) => { e.preventDefault(); s.wait?.done({ error: 'The decompiler stopped unexpectedly', fatal: true }); };
    const info = await this.#ask(s, { ...message, type: 'open', wasm, sla: new Uint8Array(sla), pspec, cspec }, OPEN_MS);
    this.openInfo = info;
    return s;
  }

  // Stops whatever is running. The next request opens a fresh worker.
  cancel() {
    if (this.session?.wait) this.session.wait.done({ aborted: true, fatal: true });
  }

  #ask(s, msg, ms) {
    return new Promise((resolve, reject) => {
      const id = ++s.seq;
      const timer = setTimeout(() => s.wait?.done({ error: `Stopped after ${ms / 1000} seconds.`, timeout: true, fatal: true }), ms);
      s.wait = {
        id,
        done: (r) => {
          clearTimeout(timer);
          s.wait = null;
          if (r.fatal || (r.error && msg.type === 'open')) this.#drop(s);
          if (r.aborted || (r.error && this.closed)) reject(new DOMException('Stopped', 'AbortError'));
          else if (r.error) reject(Object.assign(new Error(r.error), { timeout: !!r.timeout }));
          else resolve(r.result);
        },
      };
      s.worker.postMessage({ ...msg, id });
    });
  }

  #drop(s) {
    s.worker.terminate();
    if (this.session === s) this.session = null;
  }

  // Resolves to lines of tokens (see markup.js). Calls run one at a time.
  decompile(va, ms = CALL_MS) {
    if (this.cache.has(va)) return Promise.resolve(this.cache.get(va));
    const job = this.tail.then(async () => {
      if (this.closed) throw new DOMException('Closed', 'AbortError');
      const s = this.session || await this.#open();
      const lines = parseMarkup(await this.#ask(s, { type: 'decompile', va }, ms));
      if (s.heap > RECYCLE_BYTES) this.#drop(s);
      if (this.cache.size > 200) this.cache.delete(this.cache.keys().next().value);
      this.cache.set(va, lines);
      return lines;
    });
    this.tail = job.catch(() => {});
    return job;
  }

  // Runs a function in the emulator (see emulator.js). args come from parseArgs.
  emulate(va, args, { limit, ms = 15000, harvest = false } = {}) {
    const job = this.tail.then(async () => {
      if (this.closed) throw new DOMException('Closed', 'AbortError');
      const s = this.session || await this.#open();
      return this.#ask(s, { type: 'emulate', va, args, limit, ms, harvest }, ms + 10000);
    });
    this.tail = job.catch(() => {});
    return job;
  }

  close() {
    this.closed = true;
    const s = this.session;
    if (s) { s.wait?.done({ error: 'Closed' }); this.#drop(s); }
  }
}
