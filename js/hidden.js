// Text that a plain string search misses: strings built on the stack one piece
// at a time, and strings hidden with a one-byte XOR key.
import { classify } from './disasm.js';

const CHUNK = 0x2000;
const printable = (c) => c >= 0x20 && c < 0x7f;

// Pieces written next to each other on the stack, in address order.
function assemble(writes) {
  const out = [];
  const at = [...writes.keys()].sort((a, b) => a - b);
  for (let i = 0; i < at.length;) {
    let j = i;
    while (j + 1 < at.length && at[j + 1] === at[j] + 1) j++;
    const b = at.slice(i, j + 1).map((o) => writes.get(o).v), va = Math.min(...at.slice(i, j + 1).map((o) => writes.get(o).va));
    out.push(...texts(b).map((text) => ({ text, va })));
    i = j + 1;
  }
  return out;
}

function texts(b) {
  const out = [];
  let s = '';
  const wide = b.length >= 8 && b.filter((c, i) => i % 2 && c === 0).length > b.length * 0.4;
  for (let i = 0; i <= b.length; i += wide ? 2 : 1) {
    if (i < b.length && printable(b[i]) && (!wide || !b[i + 1])) s += String.fromCharCode(b[i]);
    else { if (s.length >= 5 && /[a-z]{3}|[A-Z]{3}|\d{2}\./i.test(s) && new Set(s).size > 2) out.push(s); s = ''; }
  }
  return out;
}

export async function stackStrings({ model, bytes, code, engine, signal }) {
  if (engine.family !== 'x86') return [];
  const found = [];
  let last = performance.now();
  for (const f of code.functions) {
    if (f.size < 16 || f.thunk) continue;
    if (signal?.aborted) throw new DOMException('aborted', 'AbortError');
    if (performance.now() - last > 24) { await new Promise((r) => setTimeout(r, 0)); last = performance.now(); }
    const end = f.va + Math.min(f.size, 0x20000);
    let writes = new Map(), regs = new Map();
    const flush = () => { if (writes.size >= 5) for (const s of assemble(writes)) found.push({ ...s, fn: f.va, how: 'stack' }); writes = new Map(); };
    for (let va = f.va; va < end;) {
      const o = model.vaToOff(va);
      if (o < 0) break;
      let got = [];
      try { got = engine.disasm(bytes.subarray(o, o + Math.min(CHUNK, end - va)), va, 0); } catch { /* data */ }
      if (!got.length) { va++; continue; }
      if (got.length > 1 && end - va > CHUNK) got.pop();
      for (const i of got) {
        const kind = classify('x86', i);
        if (kind) { flush(); if (kind === 'call') regs = new Map(); continue; }
        if (!/^mov(abs)?$/.test(i.mnemonic)) continue;
        const m = i.opStr.match(/^(.+?), (-?)(?:0x([0-9a-f]+)|(\d+))$/);
        const mem = i.opStr.match(/^(byte|word|dword|qword) ptr \[([er]?[sb]p)(?: ([+-]) (?:0x([0-9a-f]+)|(\d+)))?\], (.+)$/);
        if (mem) {
          const size = { byte: 1, word: 2, dword: 4, qword: 8 }[mem[1]];
          const off = (mem[3] === '-' ? -1 : 1) * (mem[4] ? parseInt(mem[4], 16) : Number(mem[5] || 0)) + (/sp$/.test(mem[2]) ? 1e6 : 0);
          let v = m && !m[2] ? (m[3] ?? Number(m[4]).toString(16)) : regs.get(widen(mem[6]));
          if (v == null) { for (let k = 0; k < size; k++) writes.delete(off + k); continue; }
          v = v.padStart(16, '0').match(/../g).map((h) => parseInt(h, 16)).reverse();
          for (let k = 0; k < size; k++) writes.set(off + k, { v: v[k], va: i.address });
        } else if (m && /^\w+$/.test(m[1])) { if (m[2]) regs.delete(widen(m[1])); else regs.set(widen(m[1]), m[3] ?? Number(m[4]).toString(16)); }
        else { const r = i.opStr.match(/^(\w+),/); if (r) regs.delete(widen(r[1])); }
      }
      const z = got[got.length - 1];
      va = z.address + z.size;
    }
    flush();
  }
  const seen = new Set();
  return found.filter((x) => { const k = `${x.fn} ${x.text}`; return seen.has(k) ? false : seen.add(k); });
}

const widen = (r) => r.replace(/^[er]?([abcd])[xl]$/, '$1').replace(/^[er]?(si|di)l?$/, '$1').replace(/^(r\d+)[dwb]$/, '$1');

// Words that give away hidden text. The XOR of two neighbouring bytes does not
// depend on the key, so one pass over the file is enough for all 255 keys.
const WORDS = ['http://', 'https://', 'This program', 'kernel32', 'ntdll', 'cmd.exe', 'powershell', 'Software\\', 'SOFTWARE\\', 'CreateProcess', 'VirtualAlloc', 'LoadLibrary', 'GetProcAddress', 'Mozilla/', 'User-Agent', 'password', '/bin/sh', 'AppData', '.onion'];

export async function xorStrings(bytes, { max = 200, limit = 64 * 1048576, signal } = {}) {
  const words = WORDS.map((w) => { const b = [...w].map((c) => c.charCodeAt(0)); return { b, d: b.slice(1).map((c, i) => c ^ b[i]) }; });
  const byFirst = new Map();
  for (const w of words) { if (!byFirst.has(w.d[0])) byFirst.set(w.d[0], []); byFirst.get(w.d[0]).push(w); }
  const out = [];
  let skipTo = 0, last = performance.now();
  const n = Math.min(bytes.length, limit) - 16;
  for (let i = 0; i < n && out.length < max; i++) {
    if (!(i & 0xfffff) && performance.now() - last > 24) { if (signal?.aborted) throw new DOMException('aborted', 'AbortError'); await new Promise((r) => setTimeout(r, 0)); last = performance.now(); }
    const c = byFirst.get(bytes[i] ^ bytes[i + 1]);
    if (!c || i < skipTo) continue;
    for (const w of c) {
      const key = bytes[i] ^ w.b[0];
      if (!key || key === 0x20) continue; // plain text, or the same text in the other case
      let k = 1;
      while (k < w.d.length && (bytes[i + k] ^ bytes[i + k + 1]) === w.d[k]) k++;
      if (k < w.d.length) continue;
      let a = i, b = i + w.b.length;
      while (a > 0 && i - a < 200 && printable(bytes[a - 1] ^ key)) a--;
      while (b < bytes.length && b - i < 400 && printable(bytes[b] ^ key)) b++;
      out.push({ text: String.fromCharCode(...bytes.subarray(a, b).map((x) => x ^ key)), off: a, key, how: 'xor' });
      skipTo = b;
      break;
    }
  }
  return out;
}
