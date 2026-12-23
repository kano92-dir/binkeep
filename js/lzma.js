// LZMA and LZMA2 decoder, written from the format description in the public
// domain LZMA specification. Used for 7z archives.

const START = 1024;

export class Lzma {
  constructor(dictSize) {
    this.dict = Math.max(dictSize >>> 0, 4096);
    this.probs = null;
  }

  props(byte) {
    if (byte >= 225) throw new Error('Damaged LZMA header');
    this.lc = byte % 9;
    this.lp = Math.floor(byte / 9) % 5;
    this.pb = Math.floor(byte / 45);
    this.resetState();
  }

  resetState() {
    this.probs = new Uint16Array(1984 + (0x300 << (this.lc + this.lp))).fill(START);
    this.state = 0;
    this.rep = [0, 0, 0, 0];
  }

  // Decodes from src into out[pos..end). Matches may reach back to out[floor].
  // Returns the source position after the last byte used.
  run(src, sp, send, out, pos, end, floor, allowMarker) {
    const { probs, lc, lp, pb } = this;
    let [rep0, rep1, rep2, rep3] = this.rep, state = this.state;
    let range = 0xffffffff, code = 0;
    if (sp + 5 > send) throw new Error('The compressed data ends too early');
    sp++;
    for (let i = 0; i < 4; i++) code = ((code << 8) | src[sp++]) >>> 0;

    const bit = (i) => {
      const p = probs[i], bound = (range >>> 11) * p;
      let b;
      if (code < bound) { range = bound; probs[i] = p + ((2048 - p) >>> 5); b = 0; } else { range -= bound; code -= bound; probs[i] = p - (p >>> 5); b = 1; }
      if (range < 0x1000000) { range = (range << 8) >>> 0; code = ((code << 8) | src[sp++]) >>> 0; }
      return b;
    };
    const tree = (at, bits) => { let m = 1; for (let i = 0; i < bits; i++) m = (m << 1) | bit(at + m); return m - (1 << bits); };
    const reverse = (at, bits) => { let m = 1, v = 0; for (let i = 0; i < bits; i++) { const b = bit(at + m); m = (m << 1) | b; v |= b << i; } return v; };
    const direct = (bits) => { let v = 0; for (; bits; bits--) { range >>>= 1; const b = code >= range ? 1 : 0; if (b) code -= range; v = v * 2 + b; if (range < 0x1000000) { range = (range << 8) >>> 0; code = ((code << 8) | src[sp++]) >>> 0; } } return v; };
    // Layout of the probabilities
    const IS_MATCH = 0, IS_REP = 192, REP_G0 = 204, REP_G1 = 216, REP_G2 = 228, REP0_LONG = 240, SLOT = 432, SPECIAL = 688, ALIGN = 816, LEN = 832, REP_LEN = 1346, LITERAL = 1984;
    const length = (at, ps) => (!bit(at) ? tree(at + 2 + (ps << 3), 3) : !bit(at + 1) ? 8 + tree(at + 130 + (ps << 3), 3) : 16 + tree(at + 258, 8));

    while (pos < end) {
      if (sp > send + 4) throw new Error('The compressed data ends too early');
      const ps = (pos - floor) & ((1 << pb) - 1);
      if (!bit(IS_MATCH + (state << 4) + ps)) {
        const prev = pos > floor ? out[pos - 1] : 0;
        const at = LITERAL + 0x300 * ((((pos - floor) & ((1 << lp) - 1)) << lc) + (prev >>> (8 - lc)));
        let sym = 1;
        if (state >= 7) {
          if (pos - rep0 - 1 < floor) throw new Error('Damaged data');
          let match = out[pos - rep0 - 1];
          do { const mb = (match >>> 7) & 1; match <<= 1; const b = bit(at + ((1 + mb) << 8) + sym); sym = (sym << 1) | b; if (mb !== b) break; } while (sym < 0x100);
        }
        while (sym < 0x100) sym = (sym << 1) | bit(at + sym);
        out[pos++] = sym;
        state = state < 4 ? 0 : state < 10 ? state - 3 : state - 6;
        continue;
      }
      let len;
      if (bit(IS_REP + state)) {
        if (pos === floor) throw new Error('Damaged data');
        if (!bit(REP_G0 + state)) {
          if (!bit(REP0_LONG + (state << 4) + ps)) {
            if (pos - rep0 - 1 < floor) throw new Error('Damaged data');
            state = state < 7 ? 9 : 11;
            out[pos] = out[pos - rep0 - 1];
            pos++;
            continue;
          }
        } else {
          let d;
          if (!bit(REP_G1 + state)) d = rep1;
          else { if (!bit(REP_G2 + state)) d = rep2; else { d = rep3; rep3 = rep2; } rep2 = rep1; }
          rep1 = rep0;
          rep0 = d;
        }
        len = length(REP_LEN, ps);
        state = state < 7 ? 8 : 11;
      } else {
        rep3 = rep2; rep2 = rep1; rep1 = rep0;
        len = length(LEN, ps);
        state = state < 7 ? 7 : 10;
        const slot = tree(SLOT + (Math.min(len, 3) << 6), 6);
        if (slot < 4) rep0 = slot;
        else {
          const n = (slot >>> 1) - 1, base = (2 | (slot & 1)) * 2 ** n;
          if (slot < 14) rep0 = base + reverse(SPECIAL + base - slot, n);
          else rep0 = base + direct(n - 4) * 16 + reverse(ALIGN, 4);
          if (rep0 === 0xffffffff) { if (allowMarker) { end = pos; break; } throw new Error('Damaged data'); }
        }
      }
      len += 2;
      let from = pos - rep0 - 1;
      if (from < floor || rep0 >= this.dict) throw new Error('Damaged data');
      if (len > end - pos) len = end - pos;
      for (const stop = pos + len; pos < stop;) out[pos++] = out[from++];
    }
    this.rep = [rep0, rep1, rep2, rep3];
    this.state = state;
    this.pos = pos;
    return sp;
  }
}

export function lzma(src, props, size) {
  const d = new Lzma(props[1] | (props[2] << 8) | (props[3] << 16) | (props[4] << 24));
  d.props(props[0]);
  const out = new Uint8Array(size);
  d.run(src, 0, src.length, out, 0, size, 0, true);
  if (d.pos !== size) throw new Error('The compressed data ends too early');
  return out;
}

export function lzma2(src, prop, size) {
  const d = new Lzma(prop >= 40 ? 0xffffffff : (2 | (prop & 1)) * 2 ** ((prop >> 1) + 11));
  const out = new Uint8Array(size);
  let sp = 0, pos = 0, floor = 0;
  while (pos < size) {
    const c = src[sp++];
    if (c === undefined) throw new Error('The compressed data ends too early');
    if (c === 0) break;
    if (c < 0x80) {
      if (c > 2) throw new Error('Damaged data');
      const n = ((src[sp] << 8) | src[sp + 1]) + 1;
      sp += 2;
      if (c === 1) floor = pos;
      if (pos + n > size || sp + n > src.length) throw new Error('Damaged data');
      out.set(src.subarray(sp, sp + n), pos);
      sp += n;
      pos += n;
      continue;
    }
    const n = ((c & 0x1f) << 16 | (src[sp] << 8) | src[sp + 1]) + 1, packed = ((src[sp + 2] << 8) | src[sp + 3]) + 1, mode = (c >> 5) & 3;
    sp += 4;
    if (mode === 3) floor = pos;
    if (mode >= 2) d.props(src[sp++]);
    else if (mode === 1) d.resetState();
    if (!d.probs || pos + n > size) throw new Error('Damaged data');
    d.run(src, sp, sp + packed, out, pos, pos + n, floor, false);
    sp += packed;
    pos += n;
  }
  if (pos !== size) throw new Error('The compressed data ends too early');
  return out;
}
