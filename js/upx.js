// UPX unpacker. Nothing is run: the packed data is decompressed and the
// original program is put back together, with its imports, exports, resources
// and relocations. Works for Windows (PE) and Linux (ELF) programs.
// Written for binkeep from the layout of packed files.
import { Lzma } from './lzma.js';

const MAX_OUT = 1 << 29;
const fail = (m) => { throw new Error(m); };
const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const u16 = (b, o) => b[o] | (b[o + 1] << 8);
const be32 = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const put32 = (b, o, v) => { b[o] = v; b[o + 1] = v >>> 8; b[o + 2] = v >>> 16; b[o + 3] = v >>> 24; };
const align = (v, a) => Math.ceil(v / a) * a;

function adler(b, sum = 1) {
  let lo = sum & 0xffff, hi = sum >>> 16;
  for (let i = 0; i < b.length;) { for (const end = Math.min(b.length, i + 5000); i < end; i++) { lo += b[i]; hi += lo; } lo %= 65521; hi %= 65521; }
  return ((hi << 16) | lo) >>> 0;
}

/* ---------- Decompression ---------- */

// The three NRV formats, each with bits stored in 32, 8 or 16 bit groups.
function nrv(src, size, kind, width) {
  const out = new Uint8Array(size), far = kind === 'b' ? 0xd00 : 0x500;
  let ip = 0, op = 0, buf = 0, have = 0, last = 1;
  const bit = () => {
    if (!have) {
      if (ip >= src.length) fail('The packed data ends too early');
      if (width === 32) { buf = u32(src, ip); ip += 4; } else if (width === 16) { buf = u16(src, ip); ip += 2; } else buf = src[ip++];
      have = width;
    }
    return (buf >>> --have) & 1;
  };
  const grow = (v) => { do { v = v * 2 + bit(); if (v > size) fail('Damaged packed data'); } while (!bit()); return v; };
  for (;;) {
    while (bit()) { if (op >= size) fail('Damaged packed data'); out[op++] = src[ip++]; }
    let off = 1, len;
    for (;;) {
      off = off * 2 + bit();
      if (off > 0x1000002) fail('Damaged packed data');
      if (bit()) break;
      if (kind !== 'b') off = (off - 1) * 2 + bit();
    }
    if (off === 2) { off = last; len = kind === 'b' ? 0 : bit(); } else {
      off = (off - 3) * 256 + src[ip++];
      if (off === 0xffffffff) break;
      if (kind === 'b') len = 0; else { len = (off & 1) ^ 1; off = Math.floor(off / 2); }
      last = ++off;
    }
    if (kind === 'e') len = len ? 1 + bit() : bit() ? 3 + bit() : grow(1) + 3;
    else { len = (kind === 'b' ? bit() : len) * 2 + bit(); if (!len) len = grow(1) + 2; }
    len += (off > far ? 1 : 0) + 1;
    if (off > op || op + len > size) fail('Damaged packed data');
    for (; len; len--, op++) out[op] = out[op - off];
  }
  if (op !== size) fail('Damaged packed data');
  return out;
}

function unpackBlock(src, size, method) {
  if (size > MAX_OUT) fail('The unpacked program is too large');
  if (method >= 2 && method <= 10) return nrv(src, size, 'bde'[Math.floor((method - 2) / 3)], [32, 8, 16][(method - 2) % 3]);
  if (method === 14) {
    const d = new Lzma(0xffffffff), out = new Uint8Array(size);
    d.props((src[0] & 7) * 45 + (src[1] >> 4) * 9 + (src[1] & 15));
    d.run(src, 2, src.length, out, 0, size, 0, true);
    if (d.pos !== size) fail('Damaged packed data');
    return out;
  }
  return fail(method === 16 ? 'It is packed with Zstandard, which is not supported yet' : `Unknown compression method ${method}`);
}

/* ---------- Code filters ---------- */

// UPX rewrites call and jump targets before packing. This puts them back.
function unfilter(b, id, cto, add = 0) {
  if (!id) return;
  const top = cto << 24, end = b.length - 5;
  if (id >= 0x11 && id <= 0x19) {
    const which = (id - 0x11) % 3, form = Math.floor((id - 0x11) / 3);
    for (let i = 0; i < end; i++) if ((b[i] === 0xe8 && which !== 1) || (b[i] === 0xe9 && which !== 0)) { put32(b, i + 1, (form === 1 ? be32(b, i + 1) : u32(b, i + 1)) - i - 1 - add); if (form === 2) fail('Unknown code filter'); i += 4; }
  } else if ([0x24, 0x25, 0x26, 0x36, 0x46, 0x49].includes(id)) {
    let last = 0;
    for (let i = 0; i < end; i++) {
      const hit = (b[i] === 0xe8 && id !== 0x25) || (b[i] === 0xe9 && id !== 0x24) || (id === 0x49 && last !== i && i > 0 && b[i - 1] === 0x0f && b[i] >= 0x80 && b[i] <= 0x8f);
      if (hit && b[i + 1] === cto) { put32(b, i + 1, be32(b, i + 1) - i - 1 - add - top); i += 4; last = i + 1; }
    }
  } else if (id >= 0x80 && id <= 0x87) recentTargets(b, id, cto, end);
  else if (id === 0x50 || id === 0x51) {
    const be = id === 0x51;
    for (let i = 0; i + 4 <= b.length; i += 4) if ((b[be ? i : i + 3] & 15) === 11) {
      const v = (be ? (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3] : b[i] | (b[i + 1] << 8) | (b[i + 2] << 16)) - i / 4 - add;
      if (be) { b[i + 1] = v >> 16; b[i + 2] = v >> 8; b[i + 3] = v; } else { b[i] = v; b[i + 1] = v >> 8; b[i + 2] = v >> 16; }
    }
  } else if (id === 0x52 || id === 0x53) {
    for (let i = 0; i + 4 <= b.length; i += 4) {
      const v = u32(b, i), field = (mask, by) => put32(b, i, ((v & ~(mask << by)) | ((((v >>> by) - i / 4) & mask) << by)) >>> 0);
      if (((v >>> 26) & 31) === 5) put32(b, i, ((v & 0xfc000000) | ((v - i / 4 - add) & 0x3ffffff)) >>> 0);
      else if (id === 0x53) { if (v >>> 24 === 0x54 || ((v >>> 25) & 63) === 0x1a) field(0x7ffff, 5); else if (((v >>> 25) & 63) === 0x1b) field(0x3fff, 5); }
    }
  } else fail(`Unknown code filter 0x${id.toString(16)}`);
}

// Filters 0x80 to 0x87 also remember the last 32 targets.
function recentTargets(b, id, cto, end) {
  const n = 1 + (id & 15), calls = n % 3, jumps = Math.floor(n / 3) % 3, mru = new Uint32Array(32), top = cto << 24;
  let hand = 0, tail = 0, last = 0;
  for (let i = 0; i < end; i++) {
    const jcc = last !== i && i > 0 && b[i] === 0x0f && b[i - 1] >= 0x80 && b[i - 1] <= 0x8f;
    const mode = b[i] === 0xe8 ? calls : b[i] === 0xe9 || jcc ? jumps : -1;
    if (mode < 0 || b[i + 1] !== cto) continue;
    if (!mode) continue;
    let v = (be32(b, i + 1) - top) >>> 0;
    if (mode === 2) {
      const fresh = v & 1;
      v >>>= 1;
      if (fresh) { hand = (hand + 31) & 31; mru[hand] = v; } else {
        if (v > 31) fail('Damaged packed data');
        const at = (v + hand) & 31;
        v = mru[at];
        hand = (hand + 31) & 31;
        if (mru[hand]) mru[at] = mru[hand]; else { tail = (tail + 31) & 31; const t = mru[tail]; mru[tail] = 0; mru[at] = t; }
        mru[hand] = v;
      }
    }
    put32(b, i + 1, v - i - 1);
    if (jcc) { b[i] = b[i - 1]; b[i - 1] = 0x0f; }
    i += 4;
    last = i + 1;
  }
}

/* ---------- The header UPX leaves behind ---------- */

function packHeader(b, at) {
  const version = b[at + 4], format = b[at + 5], big = format >= 128, get = big ? be32 : u32;
  if (at + 32 > b.length || version < 8 || version === 255) return null;
  const f = big ? [get(b, at + 16), get(b, at + 20), get(b, at + 8), get(b, at + 12)] : [get(b, at + 8), get(b, at + 12), get(b, at + 16), get(b, at + 20)];
  const size = version >= 10 ? 32 : 28;
  if (size === 32) { let sum = 0; for (let i = 4; i < 31; i++) sum += b[at + i]; if (sum % 251 !== b[at + 31]) return null; }
  return { at, size, version, format, method: b[at + 6], uAdler: f[0], cAdler: f[1], uLen: f[2], cLen: f[3], fileSize: get(b, at + 24), filter: version >= 10 ? b[at + 28] : b[at + 7] & 128 ? 0x26 : 0, cto: b[at + 29] };
}

function findHeaders(b, from, to) {
  const out = [];
  for (let i = b.indexOf(0x55, from); i >= 0 && i < to; i = b.indexOf(0x55, i + 1)) if (b[i + 1] === 0x50 && b[i + 2] === 0x58 && b[i + 3] === 0x21) { const h = packHeader(b, i); if (h) out.push(h); }
  return out;
}

/* ---------- Windows ---------- */

function unpackPE(b) {
  const pe = u32(b, 0x3c), sections = (at, n) => Array.from({ length: n }, (_, i) => { const o = at + 40 * i; return { vsize: u32(b, o + 8), va: u32(b, o + 12), size: u32(b, o + 16), off: u32(b, o + 20) }; });
  const plus = u16(b, pe + 24) === 0x20b, inSec = sections(pe + 24 + u16(b, pe + 20), u16(b, pe + 6));
  if (inSec.length < 2) fail('This does not look like a program packed with UPX');
  // Packed data is in the second section, right behind the header.
  const main = inSec[1], h = findHeaders(b, Math.max(0, main.off - 64), main.off + 1024).find((x) => x.format === 9 || x.format === 36 || x.format === 43 || x.format === 21);
  if (!h) fail('The UPX header is missing or was changed on purpose');
  const src = b.subarray(h.at + h.size, h.at + h.size + h.cLen);
  const damaged = adler(src) !== h.cAdler;
  const mem = unpackBlock(src, h.uLen, h.method);
  if (adler(mem) !== h.uAdler) fail('The unpacked data does not match its checksum');
  const v = new DataView(mem.buffer), need = (at, n) => { if (!(at >= 0) || at + n > mem.length) fail('The unpacked program is damaged'); return at; };

  // The original headers sit near the end of the unpacked data.
  let x = need(u32(mem, h.uLen - 4), 256);
  const nDirs = 16, headLen = (plus ? 136 : 120) + nDirs * 8, head = mem.slice(x, need(x, headLen) + headLen);
  x += headLen;
  const n = u16(head, 6);
  if (u32(head, 0) !== 0x4550 || !n || n > 96) fail('The unpacked program is damaged');
  const table = mem.slice(x, need(x, 40 * n) + 40 * n);
  x += 40 * n;
  const secs = Array.from({ length: n }, (_, i) => ({ va: u32(table, 40 * i + 12), size: u32(table, 40 * i + 16), off: u32(table, 40 * i + 20) }));
  const base = secs[0].va, dirAt = (i) => (plus ? 136 : 120) + 8 * i, dir = (i) => [u32(head, dirAt(i)), u32(head, dirAt(i) + 4)], setDir = (i, va, size) => { put32(head, dirAt(i), va); put32(head, dirAt(i) + 4, size); };
  const inDir = (i) => u32(b, pe + dirAt(i)), fileAlign = u32(head, 60) || 512, exact = h.version === 14;
  if (exact) fail('It was packed with a new UPX option that is not supported yet');

  if (h.filter) { const code = u32(head, 44) - base, len = u32(head, 28); need(code, len); unfilter(mem.subarray(code, code + len), h.filter, h.cto, code); }

  // Names that Windows needs to see were left in the third section.
  const at = (rva) => { const s = inSec.find((q, i) => i >= 2 && rva >= q.va && rva < q.va + q.size); if (!s) fail('The import table is damaged'); return s.off + rva - s.va; };
  const cstr = (buf, o) => { let e = o; while (e < buf.length && buf[e]) e++; return buf.subarray(o, e + 1); };
  const store = (bytes, o) => { need(o, bytes.length); mem.set(bytes, o); };

  if (dir(1)[0] && dir(1)[1] > 20) {
    const list = need(u32(mem, x), 4), names = u32(mem, x + 4), imports = inDir(1);
    x += 8;
    const w = plus ? 8 : 4, dlls = [];
    let p = list, nameRoom = 0;
    while (u32(mem, need(p, 4))) {
      const dll = cstr(b, at(imports + u32(mem, p))), fns = [], iat = u32(mem, p + 4);
      nameRoom += dll.length;
      for (p += 8; mem[need(p, 1)];) {
        if (mem[p] === 1) { const s = cstr(mem, p + 1).slice(); fns.push({ name: s }); p += 1 + s.length; } else if (mem[p] === 0xff) { fns.push({ ord: u16(mem, p + 1) }); p += 3; } else { const o = at(imports + u32(mem, p + 1)); fns.push({ raw: b.subarray(o, o + w) }); p += 5; }
        if (fns.length > 65536) fail('The import table is damaged');
      }
      p++;
      dlls.push({ dll, iat, fns });
    }
    let dllAt = names, fnAt = names + align(nameRoom, 2), desc = dir(1)[0] - base;
    const fn0 = fnAt;
    for (const d of dlls) {
      need(desc, 20);
      if (names) { store(d.dll, dllAt - base); put32(mem, desc + 12, dllAt); dllAt += d.dll.length; } else store(d.dll, u32(mem, desc + 12) - base);
      put32(mem, desc + 16, d.iat + base);
      let slot = need(d.iat, (d.fns.length + 1) * w);
      const write = (lo, hi) => { put32(mem, slot, lo); if (plus) put32(mem, slot + 4, hi); };
      for (const f of d.fns) {
        if (f.raw) mem.set(f.raw, slot);
        else if (f.ord != null) write(plus ? f.ord : (f.ord | 0x80000000) >>> 0, 0x80000000);
        else if (names) { if ((fnAt - fn0) & 1) fnAt--; store(f.name, fnAt + 2 - base); write(fnAt, 0); fnAt += 2 + f.name.length; } else store(f.name, u32(mem, slot) + 2 - base);
        slot += w;
      }
      write(0, 0);
      desc += 20;
    }
  }

  const stripped = !!(u16(b, pe + 22) & 1);
  if (stripped) { head[22] |= 1; setDir(5, 0, 0); }
  if (dir(5)[0] && dir(5)[1] && !(u16(head, 22) & 1)) {
    const o = dir(5)[0] - base;
    if (dir(5)[1] === 8) store(new Uint8Array([0, 0, 0, 0, 8, 0, 0, 0]), o);
    else {
      let p = u32(mem, x);
      const big = mem[x + 4], rel = [], w = plus ? 8 : 4;
      x += 5;
      const image = plus ? new DataView(head.buffer).getBigUint64(48, true) : BigInt(u32(head, 52));
      for (let pc = -4; mem[need(p, 1)];) {
        let d = mem[p];
        if (d < 0xf0) p++; else { d = (d & 15) * 65536 + u16(mem, p + 1); p += 3; if (!d) { d = u32(mem, p); p += 4; } }
        pc += d;
        need(pc, w);
        // Pointers were stored high byte first, relative to the first section.
        if (plus) v.setBigUint64(pc, BigInt.asUintN(64, v.getBigUint64(pc) + image + BigInt(base)), true);
        else v.setUint32(pc, (v.getUint32(pc) + Number(image) + base) >>> 0, true);
        rel.push([pc + base, plus ? 10 : 3]);
      }
      p++;
      for (const [flag, type] of big & 6 ? [[4, 2], [2, 1]] : []) if (big & flag) { for (; u32(mem, need(p, 4)); p += 4) rel.push([u32(mem, p) + base, type]); p += 4; }
      const t = relocTable(rel);
      store(t, o);
      setDir(5, dir(5)[0], t.length);
    }
  }

  if (dir(0)[1] && dir(0)[0] !== inDir(0) && inDir(0)) moveExports(b, at, inDir(0), u32(b, pe + dirAt(0) + 4), store, dir(0)[0], base);

  if (dir(2)[1] && inDir(2)) {
    const icons = u16(mem, x), from = inDir(2), to = dir(2)[0] - base, start = at(from), room = b.length - start;
    let treeEnd = 0, first = icons;
    const moved = [];
    const walk = (o, depth, type) => {
      if (depth > 3 || o + 16 > room) return;
      const count = u16(b, start + o + 12) + u16(b, start + o + 14);
      treeEnd = Math.max(treeEnd, o + 16 + 8 * count);
      for (let i = 0; i < count && o + 24 + 8 * i <= room; i++) {
        const name = u32(b, start + o + 16 + 8 * i), child = u32(b, start + o + 20 + 8 * i), k = depth ? type : name;
        if (name & 0x80000000) { const s = name & 0x7fffffff; if (s + 2 <= room) treeEnd = Math.max(treeEnd, s + 2 + 2 * u16(b, start + s)); }
        if (child & 0x80000000) walk(child & 0x7fffffff, depth + 1, k);
        else if (child + 16 <= room) { treeEnd = Math.max(treeEnd, child + 16); moved.push([child, u32(b, start + child), u32(b, start + child + 4), k]); }
      }
    };
    walk(0, 0, 0);
    const tree = b.slice(start, start + treeEnd);
    for (const [leaf, rva, size, type] of moved) {
      if (rva <= from) continue;
      const o = at(rva), home = u32(b, o - 4), data = b.slice(o, o + size);
      if (type === 14 && first && data.length > 5) { data[4] = first; data[5] = first >> 8; first = 0; }
      store(data, home - base);
      put32(tree, leaf, home);
    }
    if (tree.length && !u32(mem, need(to, 16) + 12)) store(tree, to);
  }

  setDir(12, 0, 0);
  setDir(11, 0, 0);
  put32(head, 88, 0);
  const headEnd = pe + headLen + 40 * n, firstRaw = Math.min(...secs.filter((s) => s.off).map((s) => s.off));
  if (!Number.isFinite(firstRaw)) fail('The unpacked program is damaged');
  if (headEnd > firstRaw) fail('The unpacked program is damaged');
  put32(head, 84, align(headEnd, fileAlign));
  const lastIn = inSec[inSec.length - 1], over = b.subarray(Math.min(b.length, align(lastIn.off + lastIn.size, u32(b, pe + 60) || 512)));
  const total = Math.max(...secs.map((s) => (s.off ? s.off + align(s.size, fileAlign) : 0)));
  if (total + over.length > MAX_OUT) fail('The unpacked program is too large');
  const out = new Uint8Array(total + over.length);
  out.set(b.subarray(0, pe));
  out.set(head, pe);
  out.set(table, pe + headLen);
  for (const s of secs) if (s.off) out.set(mem.subarray(s.va - base, s.va - base + align(s.size, fileAlign)), s.off);
  out.set(over, total);
  return { bytes: out, damaged, version: h.version };
}

function relocTable(rel) {
  rel.sort((a, b) => a[0] - b[0]);
  const out = [];
  for (let i = 0; i < rel.length;) {
    const page = Math.floor(rel[i][0] / 4096) * 4096, items = [];
    while (i < rel.length && rel[i][0] < page + 4096) { items.push((rel[i][1] << 12) | (rel[i][0] - page)); i++; }
    if (items.length & 1) items.push(0);
    const block = new Uint8Array(8 + items.length * 2);
    put32(block, 0, page);
    put32(block, 4, block.length);
    items.forEach((v, k) => { block[8 + k * 2] = v; block[9 + k * 2] = v >> 8; });
    out.push(block);
  }
  const all = new Uint8Array(out.reduce((s, x) => s + x.length, 0));
  let o = 0;
  for (const x of out) { all.set(x, o); o += x.length; }
  return all;
}

// Exports were moved next to the import names. Write the table at its old place.
function moveExports(b, at, from, size, store, to, base) {
  const o = at(from), d = b.slice(o, o + 40), nf = u32(d, 20), nn = u32(d, 24);
  if (nf > 65536 || nn > 65536) fail('The export table is damaged');
  const str = (rva) => { const s = at(rva); let e = s; while (b[e]) e++; return b.subarray(s, e + 1); };
  let pos = to + 40;
  const place = (bytes) => { const rva = pos; store(bytes, rva - base); pos += bytes.length; return rva; };
  const fns = nf ? b.slice(at(u32(d, 28)), at(u32(d, 28)) + 4 * nf) : new Uint8Array(0);
  const ptrs = new Uint8Array(4 * nn), ords = nn ? b.slice(at(u32(d, 36)), at(u32(d, 36)) + 2 * nn) : new Uint8Array(0);
  const fnAt = pos, ptrAt = fnAt + fns.length, ordAt = ptrAt + ptrs.length;
  pos = ordAt + ords.length;
  put32(d, 12, place(str(u32(d, 12))));
  if (nn) { const list = at(u32(d, 32)); for (let i = 0; i < nn; i++) put32(ptrs, 4 * i, place(str(u32(b, list + 4 * i)))); }
  // A forwarded export points at text inside the old table.
  for (let i = 0; i < nf; i++) { const rva = u32(fns, 4 * i); if (rva > from && rva < from + size) put32(fns, 4 * i, place(str(rva))); }
  put32(d, 28, fnAt);
  put32(d, 32, ptrAt);
  put32(d, 36, ordAt);
  store(d, to - base);
  store(fns, fnAt - base);
  store(ptrs, ptrAt - base);
  store(ords, ordAt - base);
}

/* ---------- Linux ---------- */

function unpackELF(b) {
  const big = b[5] === 2, wide = b[4] === 2, get = big ? be32 : u32;
  const magic = (i) => b[i] === 0x55 && b[i + 1] === 0x50 && b[i + 2] === 0x58 && b[i + 3] === 0x21;
  // Loader info, then program info, then the blocks.
  let p = -1, fileSize = 0, blockSize = 0;
  for (let i = 0x34; i < Math.min(b.length - 40, 0x2000); i += 4) {
    if (!magic(i)) continue;
    fileSize = get(b, i + 12);
    blockSize = get(b, i + 16);
    if (get(b, i + 8) === 0 && fileSize && blockSize && blockSize <= Math.max(fileSize, 1 << 20) && fileSize <= MAX_OUT) { p = i + 20; break; }
  }
  if (p < 0) fail('The UPX header is missing or was changed on purpose');
  const out = new Uint8Array(fileSize), info = (o) => (o + 12 <= b.length ? { u: get(b, o), c: get(b, o + 4), method: b[o + 8], filter: b[o + 9], cto: b[o + 10] } : fail('The packed data ends too early'));
  const block = (o) => {
    const i = info(o);
    if (!i.u || !i.c || i.c > i.u || i.u > fileSize || o + 12 + i.c > b.length) fail('The packed data is damaged');
    const src = b.subarray(o + 12, o + 12 + i.c), data = i.c < i.u ? unpackBlock(src, i.u, i.method) : src.slice();
    if (i.c < i.u) unfilter(data, i.filter, i.cto);
    return { data, next: o + 12 + i.c };
  };
  const head = block(p).data;
  if (head[0] !== 0x7f || head[1] !== 0x45) fail('Packed shared libraries are not supported yet');
  const N = (o) => (wide ? (big ? be32(head, o) * 2 ** 32 + be32(head, o + 4) : u32(head, o) + u32(head, o + 4) * 2 ** 32) : get(head, o)), H = (o) => (big ? (head[o] << 8) | head[o + 1] : u16(head, o));
  const count = H(wide ? 56 : 44), loads = [];
  for (let i = 0; i < count; i++) {
    const o = (wide ? 64 + 56 * i : 52 + 32 * i);
    if (get(head, o) === 1) loads.push(wide ? { off: N(o + 8), size: N(o + 32) } : { off: N(o + 4), size: N(o + 16) });
  }
  const extent = (from, off, size) => {
    for (let done = 0; done < size;) { const { data, next } = block(from); if (off + done + data.length > fileSize) fail('The packed data is damaged'); out.set(data, off + done); done += data.length; from = next; }
    return from;
  };
  for (const l of loads) p = extent(p, l.off, l.size);

  // What lies between and after the loaded parts (section headers, symbols)
  // was packed too, behind UPX's own loader.
  const gaps = [];
  const real = loads.filter((l) => l.size);
  for (const l of real) {
    const end = l.off + l.size, next = Math.min(fileSize, ...real.filter((q) => q.off >= end).map((q) => q.off));
    if (next > end && !real.some((q) => q.off <= end && q.off + q.size > end)) gaps.push([end, next - end]);
  }
  let missing = 0;
  for (const [off, size] of gaps) {
    let found = false;
    for (let q = p; q + 12 < b.length && !found; q++) {
      if (get(b, q) !== Math.min(size, blockSize) && get(b, q) !== size) continue;
      try { p = extent(q, off, size); found = true; } catch { /* not a block after all */ }
    }
    if (!found) missing += size;
  }
  const h = findHeaders(b, Math.max(0, b.length - 256), b.length).pop();
  return { bytes: out, damaged: missing > 0, missing, version: h?.version };
}

/* ---------- Entry ---------- */

export function unpackUpx(b) {
  if (b[0] === 0x4d && b[1] === 0x5a) return unpackPE(b);
  if (b[0] === 0x7f && b[1] === 0x45) return unpackELF(b);
  return fail('Only Windows and Linux programs can be unpacked');
}
