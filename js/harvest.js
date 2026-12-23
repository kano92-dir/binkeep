// Text that only exists while the program runs: every function is run for a
// moment in the emulator, and readable text it builds in memory is collected.
import { Decompiler } from './decomp/client.js';

const MAX_FUNCTIONS = 1500, TOTAL_MS = 20000;

export function looksDecoded(text) {
  const s = text.trim();
  if (s.length < 5 || new Set(s).size < 4 || /(.)\1{4}/.test(s)) return false;
  const letters = (s.match(/[a-z]/gi) || []).length, odd = (s.match(/[^\w\s.:/\\\-%@,'"()=&?+*<>[\]{}|;!#$]/g) || []).length;
  return letters >= s.length * 0.5 && odd <= s.length * 0.05 && (/[a-z]{4}|[A-Z]{4}/.test(s));
}

const needle = (s) => [...s.slice(0, 12)].map((c) => c.charCodeAt(0));
// Is the start of the text in the file as it is (plain or UTF-16)?
export function inFile(bytes, text) {
  const n = needle(text);
  for (const step of [1, 2]) for (let i = bytes.indexOf(n[0]); i >= 0; i = bytes.indexOf(n[0], i + 1)) {
    let k = 1;
    while (k < n.length && bytes[i + k * step] === n[k] && (step === 1 || bytes[i + k * step - 1] === 0)) k++;
    if (k === n.length) return true;
  }
  return false;
}

export async function collect(results, bytes, out = new Map()) {
  for (const { va, texts } of results) for (const t of texts || []) if (looksDecoded(t) && !out.has(t) && !inFile(bytes, t)) out.set(t, va);
  return out;
}

export async function harvestStrings({ input, functions, signal, onProgress }) {
  const engine = new Decompiler(input), found = new Map(), started = performance.now();
  const stop = () => engine.close();
  signal?.addEventListener('abort', stop);
  let ran = 0;
  try {
    const list = functions.slice(0, MAX_FUNCTIONS);
    for (const f of list) {
      if (signal?.aborted) throw new DOMException('aborted', 'AbortError');
      if (performance.now() - started > TOTAL_MS) break;
      try { await collect([{ va: f.va, texts: (await engine.emulate(f.va, [], { limit: 200000, ms: 400, harvest: true })).texts }], input.bytes, found); } catch (e) { if (e.name === 'AbortError') throw e; }
      onProgress?.(++ran / list.length);
    }
  } finally { signal?.removeEventListener('abort', stop); engine.close(); }
  return { found: [...found].map(([text, va]) => ({ text, va, how: 'run' })), ran, total: functions.length };
}
