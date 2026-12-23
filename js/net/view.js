// The C# view of the .NET tab. Everything shown can come from the file, so it
// is built from text nodes only.
const WORDS = 'abstract as base bool break byte case catch char checked class const continue decimal default delegate do double else enum event explicit extern false finally fixed float for foreach goto if implicit in int interface internal is lock long namespace new null object operator out override params private protected public readonly ref return sbyte sealed short sizeof stackalloc static string struct switch this throw true try typeof uint ulong unchecked unsafe ushort using virtual void volatile while get set add remove where'.split(' ');
const KEY = new Set(WORDS), PRIM = new Set('bool byte char decimal double float int long object sbyte short string uint ulong ushort void'.split(' '));
const TOKEN = /(\/\/.*|\/\*.*?\*\/)|("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(\b(?:0x[0-9A-Fa-f]+|\d[\d.]*(?:e[-+]?\d+)?)[uULlfF]*\b)|(@?[A-Za-z_\u00c0-\u024f][\w\u00c0-\u024f]*)|([^\w"'/@]+|.)/g;

// Cuts one line into [text, kind] pairs.
export function colour(line, il) {
  const out = [];
  if (line.length > 4000) return [[line, '']];
  for (const m of line.matchAll(TOKEN)) {
    const [s, comment, text, num, word] = m;
    let kind = '';
    if (il && word) kind = /IL_[0-9a-f]+: +$/i.test(line.slice(0, m.index)) || /^ *\.$/.test(line.slice(0, m.index)) ? 'keyword' : PRIM.has(word) ? 'type' : '';
    else    if (comment) kind = 'comment'; else if (text || num) kind = 'const'; else if (word) {
      const next = line.slice(m.index + s.length).match(/^\s*(\(|<[\w<>, .[\]?]*>\()/), before = line[m.index - 1];
      if (PRIM.has(word)) kind = 'type'; else if (KEY.has(word)) kind = 'keyword'; else if (next && !/\bnew [\w.]*$/.test(line.slice(0, m.index))) kind = 'func'; else if (/^[A-Z]/.test(word) && before !== '.') kind = 'type'; else kind = 'var';
    }
    out.push([s, kind]);
  }
  return out;
}

export class NetClient {
  constructor(bytes) { this.bytes = bytes; this.n = 0; this.wait = new Map(); this.texts = new Map(); }
  start() {
    this.w = new Worker(new URL('./worker.js', import.meta.url), { type: 'module' });
    this.w.onmessage = (e) => { const p = this.wait.get(e.data.id); if (!p) return; this.wait.delete(e.data.id); clearTimeout(p.timer); if (e.data.error) p.no(new Error(e.data.error)); else p.yes(e.data); };
    this.w.onerror = (e) => this.stop(new Error(e.message || 'The C# view did not start'));
    this.ready = this.send({ open: this.bytes }, 60000);
    return this.ready;
  }
  // A worker that ran out of time is gone; the next question starts a new one.
  stop(err = new Error('Stopped')) { this.w?.terminate(); this.w = null; this.ready = null; for (const p of this.wait.values()) { clearTimeout(p.timer); p.no(err); } this.wait.clear(); }
  send(q, ms) { return new Promise((yes, no) => { const id = ++this.n; this.wait.set(id, { yes, no, timer: setTimeout(() => this.stop(new Error('This took too long and was stopped')), ms) }); this.w.postMessage({ id, ...q }); }); }
  async ask(q, ms = 20000) { await (this.ready || this.start()); return this.send(q, ms); }
  async text(row, how) { const k = `${how}${row}`; if (!this.texts.has(k)) { const { text } = await this.ask({ [how]: row }); if (this.texts.size > 60) this.texts.clear(); this.texts.set(k, text); } return this.texts.get(k); }
}

const LIMIT = 6000;
function draw(root, text, il) {
  const lines = text.split('\n'), frag = document.createDocumentFragment();
  lines.slice(0, LIMIT).forEach((l, i) => {
    const row = document.createElement('div'), no = document.createElement('span'), src = document.createElement('span');
    row.className = 'c-line'; no.className = 'c-no'; src.className = 'c-src';
    no.textContent = i + 1;
    for (const [s, k] of colour(l, il)) { if (!k) { src.append(s); continue; } const e = document.createElement('span'); e.className = `c-${k}`; e.textContent = s; src.append(e); }
    row.append(no, src);
    frag.append(row);
  });
  if (lines.length > LIMIT) { const p = document.createElement('p'); p.className = 'muted small'; p.textContent = `Showing the first ${LIMIT.toLocaleString('en')} of ${lines.length.toLocaleString('en')} lines. Copy or save to get all of them.`; frag.append(p); }
  root.replaceChildren(frag);
  root.scrollTop = 0;
}

// Fills the card. `save(name, text)` starts a download, `say(text)` shows a short message.
export function wireSource(root, client, { save, say, file }) {
  const $ = (s) => root.querySelector(s), list = $('#dnList'), code = $('#dnCode'), find = $('#dnFind');
  let types = [], row = 0, how = 'cs', text = '', turn = 0;
  const problem = (e) => { const p = document.createElement('p'); p.className = 'muted'; p.textContent = e.message; code.replaceChildren(p); };
  const items = () => {
    const q = find.value.trim().toLowerCase(), hit = types.filter((t) => t.name.toLowerCase().includes(q)), frag = document.createDocumentFragment();
    for (const t of hit.slice(0, 1500)) {
      const b = document.createElement('button'), n = document.createElement('span'), k = document.createElement('span');
      b.type = 'button'; b.className = 'dn-item'; b.dataset.row = t.row;
      if (t.row === row) b.setAttribute('aria-current', 'true');
      n.className = 'mono'; n.textContent = t.name; n.title = t.name;
      k.className = 'muted small'; k.textContent = t.kind;
      b.append(n, k); frag.append(b);
    }
    const p = document.createElement('p'); p.className = 'muted small';
    p.textContent = !hit.length ? 'No type matches.' : hit.length > 1500 ? `Showing 1,500 of ${hit.length.toLocaleString('en')}. Type to narrow it down.` : '';
    if (p.textContent) frag.append(p);
    list.replaceChildren(frag);
  };
  const show = async () => {
    const mine = ++turn;
    root.querySelectorAll('[data-dn-how]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.dnHow === how)));
    list.querySelectorAll('.dn-item').forEach((b) => (Number(b.dataset.row) === row ? b.setAttribute('aria-current', 'true') : b.removeAttribute('aria-current')));
    if (!row) return;
    const t = types.find((x) => x.row === row);
    $('#dnName').textContent = t?.name || '';
    try { const s = await client.text(row, how); if (mine === turn) { text = s; draw(code, s, how === 'il'); } } catch (e) { if (mine === turn) { text = ''; problem(e); } }
  };
  list.addEventListener('click', (e) => { const b = e.target.closest('.dn-item'); if (b) { row = Number(b.dataset.row); show(); } });
  find.addEventListener('input', items);
  root.addEventListener('click', async (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    if (b.dataset.dnHow) { how = b.dataset.dnHow; show(); }
    if (b.id === 'dnCopy' && text) { try { await navigator.clipboard.writeText(text); say('Copied'); } catch { say('Copying was blocked by the browser'); } }
    if (b.id === 'dnSave') { b.disabled = true; say('Turning every type into C#'); try { save(`${file.replace(/\.\w+$/, '')}.cs`, (await client.ask({ all: true }, 90000)).text); } catch (err) { say(err.message); } b.disabled = false; }
  });
  return client.start().then((r) => { types = r.types; row = r.entry || types.find((t) => t.kind === 'class' && t.methods)?.row || types[0]?.row || 0; $('#dnCount').textContent = `${types.length.toLocaleString('en')} types`; items(); return show(); }).catch(problem);
}
