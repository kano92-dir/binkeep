// Go keeps a table of every function and its name (pclntab) for stack traces.
// It survives stripping. Found by section name or by its magic header.

const cache = new WeakMap();

// Returns Map(address -> name), empty when the file is not a Go program.
export function goFunctions(m, bytes) {
  let found = cache.get(m);
  if (!found) cache.set(m, (found = search(m, bytes)));
  return found;
}

function search(m, bytes) {
  const sec = m.sections.find((s) => /gopclntab/.test(s.name) && s.size);
  const starts = [];
  if (sec) { const off = m.vaToOff(sec.va); if (off >= 0) starts.push(off); }
  if (!starts.length) {
    // Only scan files that look like Go: a Go section, or the build info marker.
    const sig = [0xff, 0x20, 0x47, 0x6f, 0x20, 0x62, 0x75, 0x69, 0x6c, 0x64, 0x69, 0x6e, 0x66, 0x3a]; // "\xff Go buildinf:"
    if (!m.sections.some((s) => /go\.buildinfo|gosymtab/.test(s.name)) && !hasBytes(bytes, sig)) return new Map();
    for (let i = 0; i + 16 < bytes.length && starts.length < 8; i += 4) {
      if (bytes[i + 1] !== 0xff || bytes[i + 2] !== 0xff || bytes[i + 3] !== 0xff) continue;
      if (![0xfb, 0xfa, 0xf0, 0xf1].includes(bytes[i]) || bytes[i + 4] || bytes[i + 5]) continue;
      if (![1, 2, 4].includes(bytes[i + 6]) || ![4, 8].includes(bytes[i + 7])) continue;
      starts.push(i);
    }
  }
  for (const t of starts) {
    try { const out = readTable(m, bytes, t); if (out.size) return out; } catch { /* not a pclntab */ }
  }
  return new Map();
}

function readTable(m, bytes, t) {
  const out = new Map();
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magic = dv.getUint32(t, true), ps = bytes[t + 7];
  const code = m.sections.filter((s) => s.x);
  const word = (o) => (ps === 8 ? Number(dv.getBigUint64(o, true)) : dv.getUint32(o, true));
  const add = (va, o) => {
    let e = o;
    while (e < bytes.length && bytes[e] && e - o < 200) e++;
    if (e > o && code.some((s) => va >= s.va && va < s.va + s.size)) out.set(va, new TextDecoder().decode(bytes.subarray(o, e)));
  };
  const hdr = (k) => word(t + 8 + k * ps);
  const nfunc = hdr(0);
  if (!nfunc || nfunc > 1e6) return out;
  if (magic === 0xfffffff0 || magic === 0xfffffff1) { // Go 1.18+
    let text = hdr(2);
    const names = t + hdr(3), pcln = t + hdr(7);
    if (!text) text = (m.sections.find((s) => /^(\.text|__TEXT,__text|__text)$/.test(s.name)) || {}).va || 0;
    for (let k = 0; k < nfunc; k++) {
      const f = pcln + dv.getUint32(pcln + k * 8 + 4, true);
      add(text + dv.getUint32(f, true), names + dv.getInt32(f + 4, true));
    }
  } else if (magic === 0xfffffffa) { // Go 1.16 / 1.17
    const names = t + hdr(2), pcln = t + hdr(6);
    for (let k = 0; k < nfunc; k++) {
      const f = pcln + word(pcln + (2 * k + 1) * ps);
      add(word(f), names + dv.getInt32(f + ps, true));
    }
  } else if (magic === 0xfffffffb) { // Go 1.2 - 1.15
    const tab = t + 8 + ps;
    for (let k = 0; k < nfunc; k++) {
      const f = t + word(tab + (2 * k + 1) * ps);
      add(word(f), t + dv.getInt32(f + ps, true));
    }
  }
  return out;
}

function hasBytes(bytes, sig) {
  outer: for (let i = bytes.indexOf(sig[0]); i >= 0 && i + sig.length <= bytes.length; i = bytes.indexOf(sig[0], i + 1)) {
    for (let k = 1; k < sig.length; k++) if (bytes[i + k] !== sig[k]) continue outer;
    return true;
  }
  return false;
}
