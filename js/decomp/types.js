// Declarations for the decompiler, taken from vendor/types (see tools/types):
// Windows functions with their structures and constants, COM interfaces, and the
// C library. Only what a program uses is turned into C and sent to the engine.
import { baseTypes, handMade, NO_RETURN } from './winapi.js';

const lines = (text) => {
  const m = new Map();
  for (const l of text.split('\n')) { const i = l.indexOf('|'); if (i > 0) m.set(l.slice(0, i), l.slice(i + 1)); }
  return m;
};

const db = { functions: null, types: null, com: null, crt: null, unix: null };
let loading = {};
const once = (key, run) => (loading[key] ??= run().catch((e) => { delete loading[key]; throw e; }));
const get = async (name) => { const r = await fetch(new URL(`../../vendor/types/${name}`, import.meta.url)); if (!r.ok) throw new Error(`Could not load ${name}`); return r.text(); };

// Loads what a program needs. names: its imports, to decide about COM.
export async function loadTypes(windows, names = []) {
  if (!windows) { await once('unix', async () => { db.unix = lines(await get('unix.txt')); }); return; }
  await once('windows', async () => {
    const [win, crt] = await Promise.all([get('windows.txt'), get('crt.txt')]);
    const split = win.indexOf('\n\n');
    db.types = lines(win.slice(split));
    db.crt = lines(crt);
    db.functions = lines(win.slice(0, split));
  });
  if (names.some((n) => usesCom(db.functions.get(n)))) await once('com', async () => { db.com = lines(await get('com.txt')); });
}
const usesCom = (l) => !!l && (l.match(/\b[A-Z]\w+(?= \*)/g) || []).some((t) => db.types.get(t) === 'p');

let guids = null;
// Names of the known class and interface identifiers that lie in read-only data.
export async function findGuids(model, bytes) {
  if (!model.format.startsWith('PE')) return new Map();
  guids ??= await once('guids', async () => {
    const m = new Map();
    for (const l of (await get('guids.txt')).split('\n')) if (l.length > 32 && !/^(0{20}|f{20})/.test(l)) { const k = parseInt(l.slice(0, 8), 16); if (!m.has(k)) m.set(k, []); m.get(k).push(l); }
    return m;
  });
  const out = new Map(), hex = (o) => { let s = ''; for (let i = 0; i < 16; i++) s += bytes[o + i].toString(16).padStart(2, '0'); return s; };
  for (const s of model.sections) {
    if (s.x && !/^\.(text|rdata)/.test(s.name)) continue;
    const end = Math.min(s.off + s.size, bytes.length) - 16;
    for (let o = s.off + (-s.va & 3); o <= end; o += 4) {
      const list = guids.get(((bytes[o] << 24) | (bytes[o + 1] << 16) | (bytes[o + 2] << 8) | bytes[o + 3]) >>> 0);
      if (!list) continue;
      const h = hex(o), hit = list.find((l) => l.startsWith(h));
      if (hit) { const n = hit.slice(32); out.set(s.va + o - s.off, /^I[A-Z][a-z]/.test(n) ? `IID_${n}` : n); }
    }
  }
  return out;
}

const PLAIN = new Set(['void', 'bool', 'char', 'byte', 'short', 'ushort', 'int', 'uint', 'longlong', 'ulonglong', 'float', 'double', 'wchar_t', 'SIZE_T', 'INT_PTR', 'LONGWORD', 'ULONGWORD', 'WINT']);

// names: engine names in the program. bits: 32 or 64.
export function declare(names, bits, windows) {
  const { list, defined } = baseTypes(bits, windows);
  const known = new Set(), argc = Object.create(null), stdcall = [];
  const busy = new Set(), failed = new Set();
  const pick = (map, n) => map && ((bits === 32 && map.get(`${n}@86`)) || map.get(n));

  // "TYPE **name[4]" -> C text with every type it needs declared before it, or null.
  function use(text, depth) {
    const m = /^(\w+)( ?\**)(.*)$/.exec(text);
    if (!m) return null;
    const [, core, stars, tail] = m;
    // A name that is also a type would confuse the parser.
    const rest = tail.replace(/^\w+/, (n) => (n === 'code' || PLAIN.has(n) || defined.has(n) || db.types?.has(n) ? `${n}_` : n));
    if (type(core, depth, stars.includes('*'))) return core + stars + rest;
    return stars.includes('*') ? `void ${stars.trim()}${rest}` : null;
  }
  function type(n, depth, pointer) {
    if (PLAIN.has(n) || defined.has(n)) return true;
    if (busy.has(n) || failed.has(n)) return false;
    const line = pick(db.types, n);
    if (!line || (pointer && depth <= 0 && line[0] !== 'e' && line[0] !== 't')) return false;
    busy.add(n);
    const c = body(n, line, depth - (pointer ? 1 : 0));
    busy.delete(n);
    if (!c) { if (depth > 0) failed.add(n); return false; }
    list.push(c);
    defined.add(n);
    return true;
  }
  function body(n, line, depth) {
    const p = line.split('|');
    if (p[0] === 'f') return `typedef void *${n};`;
    if (p[0] === 't') { const t = use(p[1], depth); return t && `typedef ${t}${t.endsWith('*') ? '' : ' '}${n};`; }
    if (p[0] === 'p') return iface(n, depth);
    if (p[0] === 'e') {
      const seen = new Set(), v = [];
      for (const x of p.slice(2)) { const [k, h] = x.split('='); if (!seen.has(h)) { seen.add(h); v.push(`${k}=0x${h}`); } }
      return v.length && !/^u?(short|longlong)|byte/.test(p[1]) ? `enum ${n} { ${v.join(',\n')} };` : `typedef ${p[1]} ${n};`;
    }
    if ((p[1] === '1' || p[1] === '2') || (p[1] === '4' && bits === 64)) return null; // packed: the engine would place the fields wrongly
    const f = p.slice(2).map((x) => use(x, depth));
    return f.includes(null) || !f.length ? null : `${p[0] === 'u' ? 'union' : 'struct'} ${n} { ${f.join(';\n')}; };`;
  }
  function iface(n, depth) {
    if (!db.com?.has(n)) return null;
    const chain = [], methods = [];
    for (let i = n; i && chain.length < 12; i = db.com.get(i)?.split('|')[0]) chain.unshift(i);
    for (const i of chain) for (const x of db.com.get(i)?.split('|').slice(1) || []) {
      const o = x.indexOf('('), [ret, ...ps] = x.slice(o + 1, -1).split(',');
      let name = x.slice(0, o);
      while (methods.some((q) => q[0] === name)) name += '_';
      const r = use(`${ret}${ret.endsWith('*') ? '' : ' '}`, depth - 1), a = ps.map((t) => use(t, depth - 1));
      methods.push([name, r === null || a.includes(null) ? `void *${name}` : `${r}(*${name})(${['void *This', ...a].join(', ')})`]);
    }
    if (!methods.length) return null;
    list.push(`struct ${n}Vtbl { ${methods.map((q) => q[1]).join(';\n')}; };`);
    return `struct ${n} { ${n}Vtbl *lpVtbl; };`;
  }
  const slots = (t) => (bits === 64 || t.includes('*') ? 1 : /^(longlong|ulonglong|double|LARGE_INTEGER|ULARGE_INTEGER|POINT|SIZE|COORDF)\b/.test(t) ? 2 : /^(VARIANT|GUID|RECT)\b/.test(t) ? 4 : 1);

  const hand = handMade(windows);
  for (const n of names) {
    if (n === 'syscall') continue; // a calling convention to the parser
    const api = windows && pick(db.functions, n), old = hand.get(n);
    const lib = !old && (windows ? db.crt : db.unix);
    const from = api ? api.slice(api.indexOf('|') + 1) : lib && (lib.get(n) || lib.get(n.replace(/^_/, '')));
    if (from) {
      let [ret, ...ps] = from.split('|');
      if (/^CreateFile(A|W|Transacted[AW])$/.test(n)) { access(); ps = ps.map((p) => p.replace(/^uint (?=dwDesiredAccess)/, 'FILE_ACCESS ')); }
      const r = use(`${ret}${ret.endsWith('*') ? '' : ' '}`, 2), a = ps.map((p) => (p === '...' ? p : use(p, 3)));
      if (r !== null && !a.includes(null)) {
        argc[n] = ps.filter((p) => p !== '...').reduce((s, p) => s + slots(p), 0);
        known.add(n);
        const std = api && !ps.includes('...');
        if (std && bits === 32) stdcall.push(n);
        list.push(`extern ${windows && bits === 32 && !std ? '__cdecl ' : ''}${r}${n}(${a.join(',\n') || 'void'});`);
        continue;
      }
    }
    if (!old) continue;
    const inside = old.line.slice(old.line.indexOf('(') + 1, old.line.lastIndexOf(')')).trim();
    argc[n] = inside && inside !== 'void' ? inside.split(',').filter((x) => !x.includes('...')).length : 0;
    known.add(n);
    if (old.api && bits === 32 && !inside.includes('...')) stdcall.push(n);
    list.push(`extern ${!old.api && windows && bits === 32 ? '__cdecl ' : ''}${old.line};`);
  }
  // The access mask of CreateFile mixes general and file rights.
  function access() {
    if (defined.has('FILE_ACCESS')) return;
    defined.add('FILE_ACCESS');
    const seen = new Set(), v = [];
    for (const t of ['GENERIC_ACCESS_RIGHTS', 'FILE_ACCESS_RIGHTS']) for (const x of (db.types.get(t) || '').split('|').slice(2)) { const [k, h] = x.split('='); if (!seen.has(h)) { seen.add(h); v.push(`${k}=0x${h}`); } }
    list.push(v.length ? `enum FILE_ACCESS { ${v.join(',\n')} };` : 'typedef uint FILE_ACCESS;');
  }
  return { list, known, argc, stdcall, noReturn: names.filter((n) => NO_RETURN.has(n)) };
}

export const isDeclared = (n, windows) => handMade(windows).has(n) || !!(windows ? db.functions?.has(n) || db.crt?.has(n) : db.unix?.has(n));
export const typeCounts = () => ({ functions: db.functions?.size || 0, types: db.types?.size || 0 });
