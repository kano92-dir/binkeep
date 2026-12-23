// Draws decompiled lines. Everything in them can come from the file, so the
// view is built from text nodes only, never from HTML strings.

const HKEYS = ['HKEY_CLASSES_ROOT', 'HKEY_CURRENT_USER', 'HKEY_LOCAL_MACHINE', 'HKEY_USERS', 'HKEY_PERFORMANCE_DATA', 'HKEY_CURRENT_CONFIG'];

// Friendlier names for what the engine generates. Returns { text, va, what }.
// what: 'func' opens a function, 'data' opens the hex view, 'var' can be renamed.
export function describeToken(t, names) {
  const s = t.text;
  if (t.name) {
    const f = names.func(s);
    return { text: f.text, va: f.va, what: f.va != null ? 'func' : 'api', title: f.title };
  }
  let m;
  if ((m = /^code_r0x0*([0-9a-f]+)$/.exec(s))) return { text: 'label_' + m[1], va: null };
  if ((m = /^sub_([0-9a-f]+)$/.exec(s))) { const f = names.func(s); return { text: f.text, va: f.va, what: 'func' }; }
  if ((m = /^[a-z]+Ram0*([0-9a-f]+)$/i.exec(s))) {
    const va = parseInt(m[1], 16);
    return { text: names.variable('data_' + m[1]), va, what: 'data', key: 'data_' + m[1] };
  }
  if ((m = /^s_([0-9a-f]+)$/.exec(s))) { const va = parseInt(m[1], 16); return { text: s, va, what: 'data', title: names.string(va) }; }
  if ((m = /^0xffffffff8000000([0-5])$/.exec(s))) return { text: HKEYS[+m[1]], va: null, title: s };
  if (t.kind === 'const' && (m = /^0x([0-9a-f]{4,})$/.exec(s))) {
    const va = parseInt(m[1], 16), fn = names.funcAt(va);
    if (fn) return { text: fn, va, what: 'func', title: s };
    const label = names.variable('data_' + m[1]);
    if (label !== 'data_' + m[1]) return { text: label, va, what: 'data', title: s };
    if (names.hasBytes(va)) return { text: s, va, what: 'data', title: names.string(va) };
  }
  if (t.kind === 'var' || t.kind === 'param') return { text: names.variable(s), va: null, what: 'var', key: s };
  return { text: s, va: null };
}

export function renderCode(root, lines, names) {
  const frag = document.createDocumentFragment();
  lines.forEach((l, i) => {
    const row = document.createElement('div');
    row.className = 'c-line';
    row.dataset.i = i;
    if (l.vas.length) row.classList.add('linked');
    const no = document.createElement('span');
    no.className = 'c-no';
    no.textContent = i + 1;
    const src = document.createElement('span');
    src.className = 'c-src';
    src.append(' '.repeat(l.indent));
    for (const t of l.tokens) {
      const d = describeToken(t, names);
      if (!t.kind && !d.what) { src.append(d.text); continue; }
      const link = d.what === 'func' || (d.what === 'data' && names.hasBytes(d.va));
      const el = document.createElement(link ? 'button' : 'span');
      if (link) el.type = 'button';
      el.className = `c-${d.what === 'api' ? 'api' : t.kind || 'plain'}${link ? ' c-link' : ''}`;
      if (link) { el.dataset.what = d.what; el.dataset.va = d.va; }
      if (d.key) el.dataset.key = d.key;
      if (d.title) el.title = d.title;
      el.textContent = d.text;
      src.append(el);
    }
    const note = l.vas.map(names.comment).filter(Boolean).join(' / ');
    if (note) {
      const c = document.createElement('span');
      c.className = 'c-comment c-user';
      c.textContent = '  // ' + note;
      src.append(c);
    }
    row.append(no, src);
    frag.append(row);
  });
  root.replaceChildren(frag);
}

export const codeText = (lines, names) => lines
  .map((l) => (' '.repeat(l.indent) + l.tokens.map((t) => describeToken(t, names).text).join('')).trimEnd()).join('\n') + '\n';
