// Turns the engine's markup into lines of tokens the view can draw.
// Token: { text, kind, va, fn, brace }. Kinds follow Ghidra's highlight colors.

const KINDS = ['keyword', 'comment', 'type', 'func', 'var', 'const', 'param', 'global', '', 'error', 'special'];
// Only these hold source text. Whitespace anywhere else is XML formatting.
const LEAF = new Set(['syntax', 'op', 'variable', 'funcname', 'type', 'field', 'bitfield', 'comment', 'label', 'value']);
const ENT = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" };
const unesc = (s) => s.replace(/&(?:#x([0-9a-f]+)|#(\d+)|(\w+));/gi, (m, h, d, n) => {
  if (n) return ENT[n] ?? m;
  const c = parseInt(h || d, h ? 16 : 10);
  return c > 0 && c <= 0x10ffff ? String.fromCodePoint(c) : '';
});

export function parseMarkup(raw) {
  const cut = raw.indexOf('\x01');
  const xml = cut < 0 ? raw : raw.slice(0, cut);
  const addrOf = new Map();
  if (cut >= 0) {
    for (const p of raw.slice(cut + 1).split(' ')) {
      const i = p.indexOf(':');
      if (i > 0) addrOf.set(parseInt(p.slice(0, i), 16), parseInt(p.slice(i + 1), 16));
    }
  }

  const lines = [];
  let line = { indent: 0, tokens: [], vas: new Set() };
  const flush = () => { lines.push({ indent: line.indent, tokens: line.tokens, vas: [...line.vas] }); };
  const stack = [];
  const re = /<(\/?)([\w-]+)((?:\s+[\w-]+="[^"]*")*)\s*(\/?)>|([^<]+)/g;
  let m;
  while ((m = re.exec(xml))) {
    if (m[5] != null) {
      const top = stack[stack.length - 1];
      if (!top || !LEAF.has(top.name)) continue;
      const text = unesc(m[5]);
      let va = top.op;
      for (let i = stack.length - 1; va == null && i >= 0; i--) if (stack[i].name === 'statement') { va = stack[i].op; break; }
      line.tokens.push({ text, kind: KINDS[top.color] || '', va: va ?? null, name: top.name === 'funcname' });
      if (va != null) line.vas.add(va);
      continue;
    }
    if (m[1]) { stack.pop(); continue; }
    const attrs = {};
    for (const a of m[3].matchAll(/([\w-]+)="([^"]*)"/g)) attrs[a[1]] = unesc(a[2]);
    if (m[2] === 'break') {
      flush();
      line = { indent: Math.max(0, Math.min(200, Number(attrs.indent) || 0)), tokens: [], vas: new Set() };
      if (!m[4]) stack.push({ name: 'break', color: 8, op: null });
      continue;
    }
    if (m[4]) continue;
    stack.push({
      name: m[2],
      color: attrs.color != null ? Number(attrs.color) : 8,
      op: attrs.opref != null ? addrOf.get(Number(attrs.opref)) ?? null : null,
    });
  }
  flush();
  while (lines.length && !lines[0].tokens.some((t) => t.text.trim())) lines.shift();
  while (lines.length && !lines[lines.length - 1].tokens.some((t) => t.text.trim())) lines.pop();
  return lines;
}

export const linesToText = (lines, nameOf = (t) => t.text) =>
  lines.map((l) => ' '.repeat(l.indent) + l.tokens.map(nameOf).join('')).join('\n').replace(/[ \t]+$/gm, '') + '\n';
