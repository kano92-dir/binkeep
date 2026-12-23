// 7z reader: lists and unpacks archives in the browser, including encrypted
// ones and encrypted file lists. Written from the 7zFormat description.
import { lzma, lzma2 } from './lzma.js';
import { crc32 } from './zip.js';

const MAX_OUT = 1 << 30;
export const is7z = (b) => b.length > 32 && b[0] === 0x37 && b[1] === 0x7a && b[2] === 0xbc && b[3] === 0xaf && b[4] === 0x27 && b[5] === 0x1c;
const needPassword = () => Object.assign(new Error('Password needed'), { code: 'password' });
const wrongPassword = () => Object.assign(new Error('Wrong password'), { code: 'password' });

class Reader {
  constructor(b) { this.b = b; this.p = 0; }
  byte() { if (this.p >= this.b.length) throw new Error('The archive header is damaged'); return this.b[this.p++]; }
  take(n) { if (!(n >= 0) || this.p + n > this.b.length) throw new Error('The archive header is damaged'); return this.b.subarray(this.p, this.p += n); }
  u32() { const t = this.take(4); return (t[0] | (t[1] << 8) | (t[2] << 16) | (t[3] << 24)) >>> 0; }
  num() {
    const first = this.byte();
    let v = 0;
    for (let i = 0, mask = 0x80; i < 8; i++, mask >>= 1) {
      if (!(first & mask)) return v + (first & (mask - 1)) * 2 ** (8 * i);
      v += this.byte() * 2 ** (8 * i);
    }
    if (v > Number.MAX_SAFE_INTEGER) throw new Error('The archive header is damaged');
    return v;
  }
  count(max = 1e6) { const n = this.num(); if (n > max) throw new Error('The archive header is damaged'); return n; }
  bits(n) { const out = []; for (let i = 0, b = 0; i < n; i++) { if (i % 8 === 0) b = this.byte(); out.push(!!(b & (0x80 >> (i % 8)))); } return out; }
  allOr(n) { return this.byte() ? Array(n).fill(true) : this.bits(n); }
  digests(n) { return this.allOr(n).map((d) => (d ? this.u32() : null)); }
}

function readFolder(r) {
  const coders = [];
  let ins = 0, outs = 0;
  for (let i = 0, n = r.count(32); i < n; i++) {
    const f = r.byte();
    const id = [...r.take(f & 15)].map((x) => x.toString(16).padStart(2, '0')).join('');
    const nIn = f & 0x10 ? r.count(32) : 1, nOut = f & 0x10 ? r.count(32) : 1;
    coders.push({ id, nIn, nOut, firstIn: ins, firstOut: outs, props: f & 0x20 ? r.take(r.num()).slice() : new Uint8Array(0) });
    ins += nIn;
    outs += nOut;
  }
  const binds = [];
  for (let i = 1; i < outs; i++) binds.push([r.count(64), r.count(64)]);
  const free = [];
  for (let i = 0; i < ins; i++) if (!binds.some((b) => b[0] === i)) free.push(i);
  const packed = free.length > 1 ? free.map(() => r.count(64)) : free;
  return { coders, binds, packed, outs, sizes: [], crc: null, files: 1 };
}

function readStreams(r) {
  const s = { pos: 0, packSizes: [], folders: [], subs: null };
  for (let id = r.byte(); id; id = r.byte()) {
    if (id === 6) {
      s.pos = r.num();
      const n = r.count();
      for (let t = r.byte(); t; t = r.byte()) {
        if (t === 9) for (let i = 0; i < n; i++) s.packSizes.push(r.num());
        else if (t === 10) r.digests(n);
        else throw new Error('The archive header is damaged');
      }
    } else if (id === 7) {
      if (r.byte() !== 11) throw new Error('The archive header is damaged');
      const n = r.count();
      if (r.byte()) throw new Error('This kind of 7z header is not supported');
      for (let i = 0; i < n; i++) s.folders.push(readFolder(r));
      if (r.byte() !== 12) throw new Error('The archive header is damaged');
      for (const f of s.folders) for (let i = 0; i < f.outs; i++) f.sizes.push(r.num());
      for (let t = r.byte(); t; t = r.byte()) { if (t !== 10) throw new Error('The archive header is damaged'); r.digests(n).forEach((c, i) => { s.folders[i].crc = c; }); }
    } else if (id === 8) {
      let t = r.byte();
      if (t === 13) { for (const f of s.folders) f.files = r.count(); t = r.byte(); }
      s.subs = [];
      const sized = t === 9;
      for (const f of s.folders) {
        const total = f.sizes[mainOut(f)], list = [];
        for (let i = 1, left = total; i <= f.files; i++) { const n = i < f.files && sized ? r.num() : left; left -= n; list.push({ size: n, crc: null }); }
        if (f.files === 1) list[0].crc = f.crc;
        s.subs.push(list);
      }
      if (sized) t = r.byte();
      for (; t; t = r.byte()) {
        if (t !== 10) throw new Error('The archive header is damaged');
        const open = s.subs.flat().filter((x) => x.crc == null), d = r.digests(open.length);
        open.forEach((x, i) => { x.crc = d[i]; });
      }
    } else throw new Error('The archive header is damaged');
  }
  s.subs ??= s.folders.map((f) => [{ size: f.sizes[mainOut(f)], crc: f.crc }]);
  let at = s.pos, k = 0;
  for (const f of s.folders) { f.packs = f.packed.map(() => { const size = s.packSizes[k++] ?? 0, from = at; at += size; return [32 + from, size]; }); }
  return s;
}
const mainOut = (f) => { for (let i = f.outs - 1; i >= 0; i--) if (!f.binds.some((b) => b[1] === i)) return i; return 0; };

/* ---------- Decoders ---------- */

async function aesKey(password, salt, cycles) {
  const pw = new Uint8Array(password.length * 2);
  for (let i = 0; i < password.length; i++) { const c = password.charCodeAt(i); pw[i * 2] = c; pw[i * 2 + 1] = c >> 8; }
  if (cycles === 0x3f) { const k = new Uint8Array(32); k.set([...salt, ...pw].slice(0, 32)); return k; }
  if (cycles > 22 || password.length > 128) throw new Error('This archive asks for too much work to open');
  const step = salt.length + pw.length + 8, rounds = 2 ** cycles;
  const all = new Uint8Array(step * rounds);
  for (let i = 0, o = 0; i < rounds; i++, o += step) {
    all.set(salt, o);
    all.set(pw, o + salt.length);
    for (let k = 0, v = i; v; k++, v = Math.floor(v / 256)) all[o + step - 8 + k] = v & 255;
  }
  return new Uint8Array(await crypto.subtle.digest('SHA-256', all));
}
const keys = new Map();

async function aes(data, props, password) {
  if (!password) throw needPassword();
  const a = props[0] ?? 0, b = props[1] ?? 0;
  const saltLen = a & 0xc0 ? ((a >> 7) & 1) + (b >> 4) : 0, ivLen = a & 0xc0 ? ((a >> 6) & 1) + (b & 15) : 0, at = a & 0xc0 ? 2 : 1;
  const salt = props.subarray(at, at + saltLen), iv = new Uint8Array(16);
  iv.set(props.subarray(at + saltLen, at + saltLen + ivLen));
  const id = `${a & 0x3f}|${salt}|${password}`;
  if (!keys.has(id)) { if (keys.size > 8) keys.clear(); keys.set(id, await aesKey(password, salt, a & 0x3f)); }
  const key = await crypto.subtle.importKey('raw', keys.get(id), 'AES-CBC', false, ['encrypt', 'decrypt']);
  // WebCrypto insists on padding and 7z has none, so add a valid last block.
  const n = data.length & ~15;
  if (!n) return new Uint8Array(0);
  const pad = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv: data.slice(n - 16, n) }, key, new Uint8Array(0)));
  const all = new Uint8Array(n + 16);
  all.set(data.subarray(0, n));
  all.set(pad, n);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CBC', iv }, key, all));
}

// Branch filters: turn absolute addresses in code back into relative ones.
function bcjX86(b) {
  const MASK = [true, true, true, false, true, false, false, false], BITS = [0, 1, 2, 2, 3, 3, 3, 3], isEnd = (x) => x === 0 || x === 0xff;
  let prev = -5, mask = 0;
  for (let i = 0; i + 5 <= b.length;) {
    if ((b[i] & 0xfe) !== 0xe8) { i++; continue; }
    const gap = i - prev;
    prev = i;
    if (gap > 4) mask = 0;
    else {
      mask = (mask << (gap - 1)) & 7;
      if (mask && (!MASK[mask] || isEnd(b[i + 4 - BITS[mask]]))) { mask = (mask << 1) | 1; i++; continue; }
    }
    if (!isEnd(b[i + 4])) { mask = (mask << 1) | 1; i++; continue; }
    let v = (b[i + 1] | (b[i + 2] << 8) | (b[i + 3] << 16) | (b[i + 4] << 24)) >>> 0;
    for (;;) {
      v = (v - (i + 5)) >>> 0;
      if (!mask) break;
      const k = BITS[mask] * 8;
      if (!isEnd((v >>> (24 - k)) & 255)) break;
      v = (v ^ (2 ** (32 - k) - 1)) >>> 0;
    }
    b[i + 1] = v; b[i + 2] = v >>> 8; b[i + 3] = v >>> 16; b[i + 4] = v & 0x1000000 ? 0xff : 0;
    mask = 0;
    i += 5;
    prev = i - 5;
  }
  return b;
}
function bcjArm(b) { for (let i = 0; i + 4 <= b.length; i += 4) if (b[i + 3] === 0xeb) { const v = (((b[i] | (b[i + 1] << 8) | (b[i + 2] << 16)) << 2) - (i + 8)) >> 2; b[i] = v; b[i + 1] = v >> 8; b[i + 2] = v >> 16; } return b; }
function bcjThumb(b) {
  for (let i = 0; i + 4 <= b.length; i += 2) if ((b[i + 1] & 0xf8) === 0xf0 && (b[i + 3] & 0xf8) === 0xf8) {
    let v = ((b[i + 1] & 7) << 19) | (b[i] << 11) | ((b[i + 3] & 7) << 8) | b[i + 2];
    v = ((v << 1) - (i + 4)) >> 1;
    b[i + 1] = 0xf0 | ((v >> 19) & 7); b[i] = v >> 11; b[i + 3] = 0xf8 | ((v >> 8) & 7); b[i + 2] = v;
    i += 2;
  }
  return b;
}
function bcjArm64(b) {
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  for (let i = 0; i + 4 <= b.length; i += 4) {
    let w = v.getUint32(i, true);
    if (w >>> 26 === 0x25) v.setUint32(i, (0x94000000 | ((w - (i >>> 2)) & 0x03ffffff)) >>> 0, true);
    else if (((w & 0x9f000000) >>> 0) === 0x90000000) {
      let a = ((w >>> 29) & 3) | ((w >>> 3) & 0x1ffffc);
      if ((a + 0x20000) & 0x1c0000) continue;
      a = (a - (i >>> 12)) >>> 0;
      w = (w & 0x9000001f) | ((a & 3) << 29) | ((a & 0x3fffc) << 3) | (-(a & 0x20000) & 0xe00000);
      v.setUint32(i, w >>> 0, true);
    }
  }
  return b;
}
function delta(b, d) { for (let i = d; i < b.length; i++) b[i] += b[i - d]; return b; }

function bcj2([main, call, jump, rc], size) {
  const out = new Uint8Array(size), probs = new Uint16Array(258).fill(1024);
  let range = 0xffffffff, code = 0, mp = 0, cp = 0, jp = 0, rp = 5, prev = 0;
  for (let i = 0; i < 5; i++) code = ((code << 8) | rc[i]) >>> 0;
  for (let o = 0; o < size;) {
    const b = main[mp++];
    if (b === undefined) throw new Error('Damaged data');
    out[o++] = b;
    const jcc = prev === 0x0f && (b & 0xf0) === 0x80;
    if ((b & 0xfe) !== 0xe8 && !jcc) { prev = b; continue; }
    if (o === size) break;
    const i = b === 0xe8 ? prev : b === 0xe9 ? 256 : 257, bound = (range >>> 11) * probs[i];
    let hit;
    if (code < bound) { range = bound; probs[i] += (2048 - probs[i]) >>> 5; hit = 0; } else { range -= bound; code -= bound; probs[i] -= probs[i] >>> 5; hit = 1; }
    if (range < 0x1000000) { range = (range << 8) >>> 0; code = ((code << 8) | rc[rp++]) >>> 0; }
    if (!hit) { prev = b; continue; }
    let v;
    if (b === 0xe8) { v = ((call[cp] << 24) | (call[cp + 1] << 16) | (call[cp + 2] << 8) | call[cp + 3]) >>> 0; cp += 4; } else { v = ((jump[jp] << 24) | (jump[jp + 1] << 16) | (jump[jp + 2] << 8) | jump[jp + 3]) >>> 0; jp += 4; }
    v = (v - (o + 4)) >>> 0;
    for (let k = 0; k < 4 && o < size; k++, v >>>= 8) out[o++] = v;
    prev = out[o - 1];
  }
  return out;
}

function bzip2(src, size) {
  const out = new Uint8Array(size);
  let sp = 0, buf = 0, have = 0, op = 0;
  const bits = (n) => { let v = 0; while (n) { if (!have) { if (sp >= src.length) throw new Error('The compressed data ends too early'); buf = src[sp++]; have = 8; } const k = Math.min(n, have); v = v * 2 ** k + ((buf >> (have - k)) & ((1 << k) - 1)); have -= k; n -= k; } return v; };
  while (op < size) {
    if (bits(24) !== 0x425a68) throw new Error('Damaged data');
    const limit = (bits(8) - 48) * 100000;
    for (;;) {
      const magic = bits(24), tail = bits(24);
      if (magic === 0x177245 && tail === 0x385090) { bits(32); have = 0; break; }
      if (magic !== 0x314159 || tail !== 0x265359) throw new Error('Damaged data');
      bits(32);
      if (bits(1)) throw new Error('This old kind of bzip2 is not supported');
      const orig = bits(24), used = bits(16), syms = [];
      for (let i = 0; i < 16; i++) if (used & (0x8000 >> i)) { const m = bits(16); for (let j = 0; j < 16; j++) if (m & (0x8000 >> j)) syms.push(i * 16 + j); }
      const groups = bits(3), nSel = bits(15), mtf = [...Array(groups).keys()], sel = [];
      for (let i = 0; i < nSel; i++) { let j = 0; while (bits(1)) if (++j >= groups) throw new Error('Damaged data'); const v = mtf.splice(j, 1)[0]; mtf.unshift(v); sel.push(v); }
      const tables = [];
      for (let g = 0; g < groups; g++) {
        const lens = [];
        let l = bits(5);
        for (let i = 0; i < syms.length + 2; i++) { while (bits(1)) l += bits(1) ? -1 : 1; if (l < 1 || l > 20) throw new Error('Damaged data'); lens.push(l); }
        const count = new Int32Array(22), first = new Int32Array(22), start = new Int32Array(22), list = [];
        for (const x of lens) count[x]++;
        for (let n = 1, c = 0, k = 0; n <= 20; n++) { first[n] = c; start[n] = k; for (let i = 0; i < lens.length; i++) if (lens[i] === n) list.push(i); k += count[n]; c = (c + count[n]) << 1; }
        tables.push({ count, first, start, list });
      }
      const tt = new Uint32Array(limit), end = syms.length + 1, counts = new Int32Array(256);
      let n = 0, run = 0, weight = 1, s = -1, left = 0, t = null;
      for (;;) {
        if (!left) { t = tables[sel[++s]]; left = 50; if (!t) throw new Error('Damaged data'); }
        left--;
        let len = 1, code = bits(1);
        while (code - t.first[len] >= t.count[len] || code < t.first[len]) { if (++len > 20) throw new Error('Damaged data'); code = code * 2 + bits(1); }
        const sym = t.list[t.start[len] + code - t.first[len]];
        if (sym < 2) { run += weight << sym; weight <<= 1; continue; }
        if (run) { if (n + run > limit) throw new Error('Damaged data'); tt.fill(syms[0], n, n + run); counts[syms[0]] += run; n += run; run = 0; weight = 1; }
        if (sym === end) break;
        const v = syms.splice(sym - 1, 1)[0];
        syms.unshift(v);
        if (n >= limit) throw new Error('Damaged data');
        tt[n++] = v;
        counts[v]++;
      }
      const at = new Int32Array(256);
      for (let i = 0, c = 0; i < 256; i++) { at[i] = c; c += counts[i]; }
      for (let i = 0; i < n; i++) tt[at[tt[i] & 255]++] |= i << 8;
      let p = tt[orig] >>> 8, same = 0, last = -1;
      for (let i = 0; i < n; i++) {
        const e = tt[p], v = e & 255;
        p = e >>> 8;
        if (same === 4) { for (let k = 0; k < v && op < size; k++) out[op++] = last; same = 0; last = -1; continue; }
        same = v === last ? same + 1 : 1;
        last = v;
        if (op < size) out[op++] = v;
      }
    }
  }
  return out;
}

async function inflateRaw(data, size) {
  const reader = new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader(), out = new Uint8Array(size);
  for (let n = 0; n < size;) { const { done, value } = await reader.read(); if (done) throw new Error('The compressed data ends too early'); out.set(value.subarray(0, size - n), n); n += value.length; if (n >= size) reader.cancel().catch(() => {}); }
  return out;
}

const NAMES = { '030401': 'PPMd', '040109': 'Deflate64', '04f71101': 'Zstandard', '04f71104': 'LZ4' };
async function decode(c, inputs, size, password) {
  if (size > MAX_OUT) throw new Error('The unpacked data is too large');
  const [src] = inputs;
  switch (c.id) {
    case '00': return src;
    case '21': return lzma2(src, c.props[0], size);
    case '030101': return lzma(src, c.props, size);
    case '040108': return inflateRaw(src, size);
    case '040202': return bzip2(src, size);
    case '06f10701': return (await aes(src, c.props, password)).subarray(0, size);
    case '03': return delta(src.slice(), (c.props[0] ?? 0) + 1);
    case '03030103': case '04': return bcjX86(src.slice());
    case '03030501': case '07': return bcjArm(src.slice());
    case '03030701': case '08': return bcjThumb(src.slice());
    case '0a': return bcjArm64(src.slice());
    case '0303011b': return bcj2(inputs, size);
    default: throw new Error(`Compression method ${NAMES[c.id] || c.id} is not supported`);
  }
}

async function unfold(bytes, f, password) {
  const locked = f.coders.some((c) => c.id === '06f10701');
  const output = async (i, depth) => {
    if (depth > 16) throw new Error('The archive header is damaged');
    const c = f.coders.find((x) => i >= x.firstOut && i < x.firstOut + x.nOut);
    const inputs = [];
    for (let k = c.firstIn; k < c.firstIn + c.nIn; k++) {
      const b = f.binds.find((x) => x[0] === k);
      if (b) { inputs.push(await output(b[1], depth + 1)); continue; }
      const [at, size] = f.packs[f.packed.indexOf(k)];
      if (at + size > bytes.length) throw new Error('The archive is cut off');
      inputs.push(bytes.subarray(at, at + size));
    }
    return decode(c, inputs, f.sizes[i], password);
  };
  let out;
  try { out = await output(mainOut(f), 0); } catch (e) { if (locked && !e.code && password && !/not supported|too much|too large/.test(e.message)) throw wrongPassword(); throw e; }
  if (f.crc != null && crc32(out) !== f.crc) throw locked ? wrongPassword() : new Error('CRC mismatch: the archive is damaged');
  return out;
}

/* ---------- The archive ---------- */

// Entries look like the ones from zip.js and carry their own read(password).
// An encrypted file list throws { code: 'password' } until the right one is given.
export async function open7z(bytes, password = '') {
  const seen = { locked: false };
  try { return await readArchive(bytes, password, seen); } catch (e) {
    // Without a checksum a wrong password shows up as a list that makes no sense.
    if (seen.locked && password && /damaged|too early|Damaged/.test(e.message)) throw wrongPassword();
    throw e;
  }
}

async function readArchive(bytes, password, seen) {
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const at = 32 + Number(v.getBigUint64(12, true)), size = Number(v.getBigUint64(20, true));
  if (!size) return [];
  if (at + size > bytes.length) throw new Error('The archive is cut off');
  let head = bytes.subarray(at, at + size);
  if (crc32(head) !== v.getUint32(28, true)) throw new Error('The archive header is damaged');
  let r = new Reader(head), id = r.byte();
  for (let i = 0; id === 0x17 && i < 4; i++) {
    const s = readStreams(r);
    if (!s.folders.length) throw new Error('The archive header is damaged');
    seen.locked ||= s.folders[0].coders.some((c) => c.id === '06f10701');
    head = await unfold(bytes, s.folders[0], password);
    r = new Reader(head);
    id = r.byte();
  }
  if (id !== 1) throw new Error('The archive header is damaged');
  let streams = { folders: [], subs: [] }, files = [];
  for (id = r.byte(); id; id = r.byte()) {
    if (id === 2) { while ((id = r.byte())) r.take(r.num()); } else if (id === 4) streams = readStreams(r);
    else if (id === 5) {
      files = Array.from({ length: r.count() }, () => ({ name: '', stream: true, dir: false }));
      let empty = [];
      for (let t = r.byte(); t; t = r.byte()) {
        const p = new Reader(r.take(r.num()));
        if (t === 14) { const e = p.bits(files.length); files.forEach((f, i) => { f.stream = !e[i]; f.dir = e[i]; }); empty = files.filter((f) => !f.stream); } else if (t === 15) p.bits(empty.length).forEach((isFile, i) => { empty[i].dir = !isFile; });
        else if (t === 17 && !p.byte()) for (const f of files) { const c = []; for (;;) { const u = p.byte() | (p.byte() << 8); if (!u) break; c.push(u); } f.name = c.length < 4096 ? String.fromCharCode(...c) : 'very long name'; }
      }
    } else throw new Error('The archive header is damaged');
  }
  // Several files can share one compressed block: keep the last one unpacked.
  let cached = { f: null, pw: '', data: null };
  const folderData = async (f, pw) => { if (cached.f !== f || cached.pw !== pw) cached = { f, pw, data: await unfold(bytes, f, pw) }; return cached.data; };
  const where = [];
  streams.folders.forEach((f, i) => { let o = 0; for (const s of streams.subs[i]) { where.push({ f, at: o, ...s }); o += s.size; } });
  let k = 0;
  return files.map((x) => {
    const w = x.stream ? where[k++] : null;
    if (x.dir || (x.stream && !w)) return null;
    const encrypted = !!w && w.f.coders.some((c) => c.id === '06f10701');
    return {
      name: x.name.replace(/\\/g, '/'), usize: w?.size || 0, csize: w && w.f.files === 1 ? w.f.packs.reduce((n, p) => n + p[1], 0) : 0, encrypted, dir: false,
      read: async (pw = '') => {
        if (!w) return new Uint8Array(0);
        const out = (await folderData(w.f, encrypted ? pw : '')).slice(w.at, w.at + w.size);
        if (w.crc != null && crc32(out) !== w.crc) throw encrypted ? wrongPassword() : new Error('CRC mismatch: the archive is damaged');
        return out;
      },
    };
  }).filter(Boolean);
}
