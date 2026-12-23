// Reads the argument line of the emulator:
//   "text"  L"wide text"  123  -1  0x40  'A'  hex:DE AD BE EF  buffer:64
export function parseArgs(line) {
  const out = [];
  const re = /\s*(?:(L)?"((?:[^"\\]|\\[^])*)"|'(\\.|[^'\\])'|hex:([0-9a-f\s]*)|buffer:(\d+)|(-?0x[0-9a-f]+|-?\d+))\s*(,|$)/iy;
  const un = (s) => s.replace(/\\(x[0-9a-f]{2}|[^])/gi, (_, c) => ({ n: '\n', r: '\r', t: '\t', 0: '\0' })[c] ?? (c.length === 3 ? String.fromCharCode(parseInt(c.slice(1), 16)) : c));
  let at = 0;
  if (!line.trim()) return out;
  for (;;) {
    re.lastIndex = at;
    const m = re.exec(line);
    if (!m) throw new Error(`Cannot read argument ${out.length + 1}: ${line.slice(at).trim().slice(0, 30) || '(empty)'}`);
    if (m[2] !== undefined) out.push({ kind: m[1] ? 'wide' : 'text', value: un(m[2]) });
    else if (m[3] !== undefined) out.push({ kind: 'number', value: String(un(m[3]).charCodeAt(0)) });
    else if (m[4] !== undefined) {
      const h = m[4].replace(/\s/g, '');
      if (h.length % 2) throw new Error(`Argument ${out.length + 1} has an odd number of hex digits`);
      out.push({ kind: 'bytes', value: Uint8Array.from(h.match(/../g) || [], (x) => parseInt(x, 16)) });
    } else if (m[5] !== undefined) {
      if (Number(m[5]) > 1 << 20) throw new Error('A buffer can be 1 MB at most');
      out.push({ kind: 'buffer', value: Number(m[5]) });
    } else out.push({ kind: 'number', value: (m[6][0] === '-' ? -BigInt(m[6].slice(1)) : BigInt(m[6])).toString() });
    at = re.lastIndex;
    if (!m[7]) return out;
    if (out.length > 16) throw new Error('At most 16 arguments');
  }
}
