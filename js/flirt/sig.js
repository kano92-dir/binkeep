// Reads IDA FLIRT signature files (.sig, version 7 to 10) and matches them
// against functions. Written from the public descriptions of the format.
//
// A signature is the first 32 bytes of a function with wildcards, a CRC of the
// bytes after them, its length, and the functions it calls. Many programs share
// a start, so a match is only used when size and calls agree too.

export async function readSig(buf) {
  const h = new Uint8Array(buf), v = new DataView(buf);
  if (String.fromCharCode(...h.subarray(0, 6)) !== 'IDASGN') throw new Error('Not a signature file');
  const version = h[6];
  if (version < 7 || version > 10) throw new Error(`Signature version ${version} is not supported`);
  const packed = v.getUint16(16, true) & 0x10;
  const start = 37 + 4 + (version >= 8 ? 2 : 0) + (version >= 10 ? 2 : 0) + h[34];
  let data = h.subarray(start);
  if (packed) data = new Uint8Array(await new Response(new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate'))).arrayBuffer());
  return parseTree(data, version);
}

function parseTree(d, version) {
  let p = 0;
  const u8 = () => { if (p >= d.length) throw new Error('Signature file is cut off'); return d[p++]; };
  const u16 = () => (u8() << 8) | u8();
  const short = () => { const b = u8(); return b & 0x80 ? ((b & 0x7f) << 8) | u8() : b; };
  const long = () => {
    const b = u8();
    if (!(b & 0x80)) return b;
    if ((b & 0xc0) !== 0xc0) return ((b & 0x7f) << 8) | u8();
    if ((b & 0xe0) !== 0xe0) return (((b & 0x3f) << 24) | (u8() << 16) | u16()) >>> 0;
    return ((u16() * 65536) + u16()) >>> 0;
  };
  const num = version >= 9 ? long : short;
  const text = (n) => { let s = ''; for (let i = 0; i < n; i++) s += String.fromCharCode(u8()); return s; };

  function leaf() {
    const out = [];
    let flags;
    do {
      const crcLen = u8(), crc = u16();
      do {
        const m = { crcLen, crc, size: num(), names: [], tail: [], refs: [] };
        let off = 0;
        do {
          off += num();
          let c = u8(), kind = 0;
          if (c < 0x20) { kind = c; c = u8(); }
          let name = '';
          for (; c >= 0x20; c = u8()) name += String.fromCharCode(c);
          flags = c;
          m.names.push({ off, name, local: !!(kind & 2), clash: !!(kind & 8) });
        } while (flags & 1);
        if (flags & 2) for (let n = version >= 8 ? u8() : 1; n > 0; n--) m.tail.push([num(), u8()]);
        if (flags & 4) {
          for (let n = version >= 8 ? u8() : 1; n > 0; n--) {
            const at = num();
            const len = u8() || long();
            const name = text(len);
            m.refs.push(name.endsWith('\0') ? { at: -at, name: name.slice(0, -1) } : { at, name });
          }
        }
        out.push(m);
      } while (flags & 8);
    } while (flags & 16);
    return out;
  }

  function node(root) {
    const n = { bytes: null, kids: null, modules: null };
    if (!root) {
      const len = u8(), bytes = new Int16Array(len);
      let hi = 0, lo = 0;
      if (len < 0x10) lo = short(); else if (len <= 0x20) lo = long(); else { hi = long(); lo = long(); }
      for (let i = 0; i < len; i++) {
        const bit = len - 1 - i;
        const wild = bit >= 32 ? (hi >>> (bit - 32)) & 1 : (lo >>> bit) & 1;
        bytes[i] = wild ? -1 : u8();
      }
      n.bytes = bytes;
    }
    const kids = long();
    if (!kids) n.modules = leaf();
    else { n.kids = []; for (let i = 0; i < kids; i++) n.kids.push(node(false)); }
    return n;
  }
  return node(true);
}

function crc16(b, from, len) {
  let crc = 0xffff;
  for (let i = from; i < from + len; i++) {
    let x = b[i];
    for (let k = 0; k < 8; k++) { crc = (crc ^ x) & 1 ? (crc >> 1) ^ 0x8408 : crc >> 1; x >>= 1; }
  }
  crc = ~crc & 0xffff;
  return ((crc << 8) | (crc >> 8)) & 0xffff;
}

// Every module whose bytes fit. `fixed` counts the bytes that were really compared.
export function candidates(tree, b) {
  const out = [];
  const walk = (n, at, fixed) => {
    if (n.bytes) {
      if (at + n.bytes.length > b.length + 32) return;
      for (let i = 0; i < n.bytes.length; i++) if (n.bytes[i] >= 0) { if (b[at + i] !== n.bytes[i]) return; fixed++; }
      at += n.bytes.length;
    }
    if (n.kids) { for (const k of n.kids) walk(k, at, fixed); return; }
    for (const m of n.modules) {
      if (m.crcLen && (at + m.crcLen > b.length || crc16(b, at, m.crcLen) !== m.crc)) continue;
      if (m.tail.some(([o, x]) => b[at + m.crcLen + o] !== x)) continue;
      out.push({ m, fixed: fixed + m.crcLen });
    }
  };
  walk(tree, 0, 0);
  return out;
}

// functions: [{ va, size, bytes }], callee(va, offset) -> address called there or null.
// known: Map(address -> name) of imports and symbols. Returns Map(address -> name).
export function identify(trees, functions, callee, known = new Map()) {
  const cand = new Map();
  for (const f of functions) {
    const fits = [];
    for (const t of trees) {
      for (const c of candidates(t, f.bytes)) {
        // Code after the function's end is not part of it. Padding is.
        const spare = f.size - c.m.size;
        if (spare < 0 || spare > 16 || c.fixed < 12) continue;
        const name = c.m.names.find((n) => n.off === 0 && !n.local) || c.m.names.find((n) => n.off === 0);
        if (name && name.name !== '?' && !name.clash) fits.push({ ...c, name: name.name });
      }
    }
    if (fits.length) cand.set(f.va, fits);
  }
  const same = (a, b) => a.replace(/^(__imp_)?_*/, '') === b.replace(/^(__imp_)?_*/, '').replace(/@\d+$/, '');
  const found = new Map();
  const nameAt = (va) => found.get(va) || known.get(va);
  for (let round = 0; round < 8; round++) {
    let more = false;
    for (const [va, fits] of cand) {
      if (found.has(va)) continue;
      const good = fits.filter((c) => {
        let proof = 0;
        for (const r of c.m.refs) {
          if (r.at < 0 || r.name === '.') continue;
          const to = callee(va, r.at);
          if (to == null) continue; // a reference to data
          const n = nameAt(to);
          if (n) { if (!same(n, r.name)) return false; proof += 16; }
          else if (cand.has(to)) { if (!cand.get(to).some((x) => same(x.name, r.name))) return false; proof += 8; }
          else proof -= 8;
        }
        return c.fixed + proof >= 28;
      });
      const names = new Set(good.map((c) => c.name));
      if (names.size === 1) { found.set(va, good[0].name); more = true; }
    }
    if (!more) break;
  }
  return found;
}

// The readable part of a Microsoft C++ name. Anything complex stays as it is.
export function plainName(n) {
  let m;
  if ((m = /^\?\?([01])(\w+)@@/.exec(n))) return `${m[2]}::${m[1] === '1' ? '~' : ''}${m[2]}`;
  if ((m = /^\?\?([01])(\w+)@(\w+)@@/.exec(n))) return `${m[3]}::${m[2]}::${m[1] === '1' ? '~' : ''}${m[2]}`;
  if ((m = /^\?(\w+)@@/.exec(n))) return m[1];
  if ((m = /^\?(\w+)@(\w+)@@/.exec(n))) return `${m[2]}::${m[1]}`;
  if ((m = /^\?(\w+)@(\w+)@(\w+)@@/.exec(n))) return `${m[3]}::${m[2]}::${m[1]}`;
  return n.replace(/^_(?=[a-z]\w*(?:@\d+)?$)/, '').replace(/@\d+$/, '');
}
