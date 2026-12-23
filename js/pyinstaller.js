// Lists and unpacks the files inside a program made with PyInstaller.
// Layout: [bootloader][packed files][table of contents][cookie], all big-endian.
// Python modules sit in an inner archive (PYZ) whose table is a marshal list.

const MAGIC = [0x4d, 0x45, 0x49, 0x0c, 0x0b, 0x0a, 0x0b, 0x0e]; // "MEI" 0c 0b 0a 0b 0e
const MAX_ENTRIES = 20000, MAX_OUT = 512 * 1048576;

function findCookie(b) {
  // Signed programs have the certificate after the cookie.
  for (let i = b.length - 24, stop = Math.max(0, b.length - 4 * 1048576); i >= stop; i--) {
    if (b[i] === MAGIC[0] && MAGIC.every((x, k) => b[i + k] === x)) return i;
  }
  return -1;
}

async function inflate(data) {
  const reader = new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate')).getReader();
  const parts = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.length;
    if (n > MAX_OUT) { reader.cancel().catch(() => {}); throw new Error('The unpacked file is too large'); }
    parts.push(value);
  }
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

const KINDS = { s: 'Python script', M: 'Python package', m: 'Python module', z: 'module archive', b: 'library', x: 'data', Z: 'archive', d: 'dependency', o: 'option', l: 'splash screen' };

// Returns { python, entries } or null when the file is not a PyInstaller program.
// Entries look like the ones from zip.js and carry their own read().
export async function openPyInstaller(bytes) {
  const c = findCookie(bytes);
  if (c < 0) return null;
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const length = v.getUint32(c + 8), toc = v.getUint32(c + 12), tocLen = v.getUint32(c + 16), py = v.getUint32(c + 20);
  // The cookie is 88 bytes since version 2.1 and 24 before.
  const start = [88, 24].map((n) => c + n - length).find((s) => s >= 0 && s + toc + tocLen <= bytes.length && plausible(v, s + toc, tocLen));
  if (start == null) return null;
  const entries = [];
  const end = start + toc + tocLen;
  for (let p = start + toc; p + 18 <= end && entries.length < MAX_ENTRIES;) {
    const size = v.getUint32(p);
    if (size < 18 || p + size > end) break;
    const at = start + v.getUint32(p + 4), csize = v.getUint32(p + 8), usize = v.getUint32(p + 12), packed = bytes[p + 16], type = String.fromCharCode(bytes[p + 17]);
    const raw = new TextDecoder().decode(bytes.subarray(p + 18, p + size)).replace(/\0.*$/s, '');
    p += size;
    if (type === 'o' || type === 'd' || !raw || at + csize > bytes.length) continue;
    const name = /[sMm]/.test(type) && !/\.pyc?$/.test(raw) ? `${raw}.pyc` : raw;
    const data = bytes.subarray(at, at + csize);
    entries.push({ name, csize, usize, encrypted: false, kind: KINDS[type] || 'data', read: async () => (packed ? inflate(data) : data) });
  }
  if (!entries.length) return null;
  for (const e of entries.filter((x) => x.kind === 'module archive')) {
    try { entries.push(...listModules(await e.read()).slice(0, MAX_ENTRIES)); } catch { /* encrypted or damaged: the archive itself stays listed */ }
  }
  // The author's own code first: scripts, then modules that are not from Python itself.
  const rank = (e) => (e.kind === 'Python script' ? (/^py(iboot|imod)|^pyi_/.test(e.name) ? 2 : 0) : e.kind === 'library' ? 3 : e.kind === 'Python module' ? 4 : 1);
  entries.sort((a, b) => rank(a) - rank(b));
  return { python: py >= 100 ? `${Math.floor(py / 100)}.${py % 100}` : `${Math.floor(py / 10)}.${py % 10}`, entries };
}

function plausible(v, p, len) {
  if (len < 18) return false;
  const size = v.getUint32(p);
  return size >= 18 && size <= len && size < 4096;
}

function listModules(b) {
  if (String.fromCharCode(...b.subarray(0, 3)) !== 'PYZ') return [];
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const toc = unmarshal(b, v.getUint32(8));
  const out = [];
  for (const it of toc) {
    const [name, info] = Array.isArray(it) ? it : [];
    if (typeof name !== 'string' || !Array.isArray(info)) continue;
    const [pkg, at, size] = info;
    if (!(at >= 0 && size > 0 && at + size <= b.length)) continue;
    const data = b.subarray(at, at + size);
    out.push({ name: `${name.replace(/\./g, '/')}${pkg === 1 ? '/__init__' : ''}.pyc`, csize: size, usize: size, encrypted: false, kind: 'Python module', read: () => inflate(data) });
  }
  return out;
}

// Only the types a table of contents uses.
function unmarshal(b, p) {
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength), refs = [], td = new TextDecoder();
  const read = (depth) => {
    if (depth > 8) throw new Error('Unexpected table');
    const code = b[p++], t = String.fromCharCode(code & 0x7f);
    const slot = code & 0x80 ? refs.push(null) - 1 : -1;
    const keep = (x) => { if (slot >= 0) refs[slot] = x; return x; };
    const str = (n) => { const s = td.decode(b.subarray(p, p + n)); p += n; return keep(s); };
    const seq = (n) => { if (n > 200000 || n > b.length - p) throw new Error('Unexpected table'); const a = keep([]); for (let i = 0; i < n; i++) a.push(read(depth + 1)); return a; };
    if (t === 'i') { p += 4; return keep(v.getInt32(p - 4, true)); }
    if (t === 'l') { let n = v.getInt32(p, true), x = 0; p += 4; for (let i = 0; i < Math.abs(n); i++, p += 2) x += v.getUint16(p, true) * 2 ** (15 * i); return keep(n < 0 ? -x : x); }
    if (t === 'z' || t === 'Z') return str(b[p++]);
    if (t === 'a' || t === 'A' || t === 'u' || t === 't' || t === 's') { p += 4; return str(v.getUint32(p - 4, true)); }
    if (t === ')') return seq(b[p++]);
    if (t === '(' || t === '[') { p += 4; return seq(v.getUint32(p - 4, true)); }
    if (t === 'r') { p += 4; return refs[v.getUint32(p - 4, true)]; }
    if (t === 'N') return keep(null);
    if (t === 'T') return keep(1);
    if (t === 'F') return keep(0);
    if (t === '{') { const a = keep([]); for (;;) { if (b[p] === 0x30) { p++; return a; } a.push([read(depth + 1), read(depth + 1)]); } }
    throw new Error('Unexpected table');
  };
  const r = read(0);
  if (!Array.isArray(r)) throw new Error('Unexpected table');
  return r;
}
