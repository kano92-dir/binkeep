// The Behaviour tab: which capa rules match, where, and how the program gets there.
import { TACTIC_ORDER, attackUrl } from './capabilities.js';

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

export function groupHits(hits) {
  const groups = new Map();
  for (const h of hits) {
    if (/^internal\//.test(h.ns)) continue;
    const m = /^([^:]+)::/.exec(h.attack[0] || '');
    const g = m ? m[1] : 'Other behaviour';
    if (!groups.has(g)) groups.set(g, []);
    groups.get(g).push(h);
  }
  const rank = (g) => { const i = TACTIC_ORDER.indexOf(g); return i < 0 ? (g === 'Other behaviour' ? 99 : 50) : i; };
  return [...groups].sort((a, b) => rank(a[0]) - rank(b[0])).map(([name, list]) => ({ name, list: list.sort((a, b) => a.name.localeCompare(b.name)) }));
}

const KIND = { api: 'calls', string: 'text', number: 'constant', characteristic: '', mnemonic: 'instruction', offset: 'offset', import: 'imports', section: 'section', export: 'exports', bytes: 'known bytes', 'function-name': 'function' };
export function evidenceText(key) {
  const i = key.indexOf(':');
  const kind = (i < 0 ? key : key.slice(0, i)).replace(/^operand\[\d\]\./, ''), v = i < 0 ? '' : key.slice(i + 1);
  if (kind === 'match') return v.includes('/') ? null : ['also', v];
  if (kind === 'basic block' || kind === 'mnemonic' || kind === 'offset') return null;
  return [KIND[kind] ?? kind, kind === 'number' ? `0x${v}` : v.length > 90 ? `${v.slice(0, 90)}...` : v];
}

// The most telling address of a match: an API call or a text, else where it matched.
export function bestAddress(at) {
  for (const kind of ['api:', 'string:', 'number:']) { const e = at.ev.find(([k, vas]) => k.startsWith(kind) && vas[0]); if (e) return e[1][0]; }
  return at.va;
}

export function behaviourHtml(hits, { nameOf, where }) {
  const groups = groupHits(hits);
  const card = (h) => {
    const ids = h.attack.map((a) => /\[(T[\d.]+)\]/.exec(a)?.[1]).filter(Boolean);
    const fns = [];
    for (const a of h.at) if (!fns.some((x) => x.fn === a.fn)) fns.push(a);
    const evs = [], seen = new Set();
    for (const a of h.at) for (const [k] of a.ev) { const e = evidenceText(k); if (e && !seen.has(e.join()) && evs.length < 8) { seen.add(e.join()); evs.push(e); } }
    return `<li class="cap beh"><div class="cap-main"><b>${esc(h.name)}</b>${ids.map((id) => `<a class="chip info attack" href="${attackUrl(id)}" target="_blank" rel="noopener noreferrer">${id}</a>`).join('')}</div>
      ${h.description ? `<p class="muted small beh-desc">${esc(h.description)}</p>` : ''}
      ${evs.length ? `<div class="cap-evs">${evs.map(([k, v]) => `<span class="cap-ev"><span class="muted">${esc(k)}</span> <code>${esc(v)}</code></span>`).join('')}</div>` : ''}
      <div class="beh-where">${fns.slice(0, 8).map((a) => (a.fn == null
    ? '<span class="muted small">found in the file itself</span>'
    : `<span class="beh-fn"><button class="chip" type="button" data-beh="${bestAddress(a)}" title="Open the C code at this place">${esc(nameOf(a.fn))}</button><button class="link small" type="button" data-path="${a.fn}" title="How the program gets here">path</button></span>`)).join('')}
      ${fns.length > 8 ? `<span class="muted small">and ${fns.length - 8} more function${fns.length > 9 ? 's' : ''}</span>` : ''}</div><div class="beh-path" hidden></div></li>`;
  };
  return groups.map((g) => `<section class="card"><div class="card-head"><h2>${esc(g.name)}</h2><span class="muted small">${g.list.length}</span></div><ul class="caps">${g.list.map(card).join('')}</ul></section>`).join('') || where;
}
