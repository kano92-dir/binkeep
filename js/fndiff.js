// Matches the functions of two programs and says which ones changed.
//
// Every function is reduced to its instructions with everything that moves
// between builds masked (branch targets, addresses), plus the names, imports
// and strings it refers to. Matching goes from certain to likely, and a
// function that fits several others equally well is left unmatched.
import { classify, operandTarget } from './disasm.js';

const CHUNK = 0x2000, MAX_FUNCTION = 0x20000;

function hash(list) {
  let a = 0x811c9dc5, b = 0x1b873593;
  for (const s of list) {
    for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); a = Math.imul(a ^ c, 0x01000193); b = Math.imul(b ^ c, 0x5bd1e995); }
    a = Math.imul(a ^ 10, 0x01000193); b = Math.imul(b ^ (b >>> 15), 0x5bd1e995);
  }
  return `${(a >>> 0).toString(36)}${(b >>> 0).toString(36)}`;
}

// { va, size, name, shape, content, refs:Set, calls:[va], grams:Set, n }
export async function fingerprint({ model, bytes, code, engine, strings, signal, onProgress }) {
  const thunk = new Map(code.functions.filter((f) => f.thunk).map((f) => [f.va, f.thunk]));
  const text = new Map(strings.map((s) => [s.off, s.text]));
  const out = [];
  let last = performance.now();
  const list = code.functions.filter((f) => f.size > 0 && !f.thunk);
  for (let n = 0; n < list.length; n++) {
    if (signal?.aborted) throw new DOMException('aborted', 'AbortError');
    if (performance.now() - last > 24) { onProgress?.(n / list.length); await new Promise((r) => setTimeout(r, 0)); last = performance.now(); }
    const f = list[n], rows = [], refs = new Set(), calls = [], grams = new Set(), mnem = [];
    const end = f.va + Math.min(f.size, MAX_FUNCTION);
    for (let va = f.va; va < end;) {
      const o = model.vaToOff(va);
      if (o < 0) break;
      const len = Math.min(CHUNK, end - va);
      let got = [];
      try { got = engine.disasm(bytes.subarray(o, o + len), va, 0); } catch { /* data */ }
      if (!got.length) { va += engine.step; continue; }
      if (len === CHUNK && got.length > 1) got.pop();
      for (const i of got) {
        if (/^(int3|nop)/.test(i.mnemonic)) continue; // padding
        const row = maskRow(engine.family, model, i);
        rows.push(row.text);
        mnem.push(i.mnemonic);
        if (row.target != null) {
          const api = model.iat.get(row.target) || thunk.get(row.target);
          const s = text.get(model.vaToOff(row.target));
          if (api) refs.add(`api ${api}`);
          else if (row.kind === 'call') calls.push(row.target);
          else if (s && row.kind !== 'jump') refs.add(`"${s.slice(0, 200)}"`);
        }
      }
      va = got[got.length - 1].address + got[got.length - 1].size;
    }
    if (!rows.length) continue;
    for (let i = 0; i + 2 < mnem.length; i++) grams.add(`${mnem[i]} ${mnem[i + 1]} ${mnem[i + 2]}`);
    const name = model.labels.get(f.va);
    const shape = hash(rows);
    out.push({ va: f.va, size: f.size, name: name && name !== 'entry' ? name : '', shape, content: hash([shape, ...refs]), refs, calls, grams, n: rows.length });
  }
  onProgress?.(1);
  return out;
}

export function maskRow(family, model, i) {
  const t = operandTarget(family, i), kind = classify(family, i);
  const moves = t && (t.direct || model.vaToOff(t.va) >= 0 || model.iat.has(t.va) || model.sections.some((s) => t.va >= s.va && t.va < s.va + s.vsize));
  const isAddress = moves && (kind || t.mem || t.va > 0xffff);
  return { kind, target: isAddress ? t.va : null, text: `${i.mnemonic} ${isAddress ? i.opStr.replace(/(rip [+-] )?#?0x[0-9a-f]+(?!.*0x)/i, '@') : i.opStr}` };
}

const shared = (a, b) => { let n = 0; const [s, l] = a.size < b.size ? [a, b] : [b, a]; for (const x of s) if (l.has(x)) n++; return n; };
export function similarity(a, b) {
  const g = a.grams.size + b.grams.size, r = a.refs.size + b.refs.size;
  const grams = g ? (2 * shared(a.grams, b.grams)) / g : a.shape === b.shape ? 1 : 0;
  const size = Math.min(a.n, b.n) / Math.max(a.n, b.n);
  return r ? 0.55 * grams + 0.3 * ((2 * shared(a.refs, b.refs)) / r) + 0.15 * size : 0.8 * grams + 0.2 * size;
}

export function matchFunctions(A, B) {
  const toB = new Map(), toA = new Map(), how = new Map();
  const pair = (a, b, why) => { toB.set(a, b); toA.set(b, a); how.set(a, why); };
  const freeA = () => A.filter((f) => !toB.has(f)), freeB = () => B.filter((f) => !toA.has(f));
  const unique = (key, why, ok = () => true) => {
    const count = (list) => { const m = new Map(); for (const f of list) { const k = key(f); if (k) m.set(k, m.has(k) ? null : f); } return m; };
    const a = count(freeA()), b = count(freeB());
    for (const [k, f] of a) { const g = f && b.get(k); if (g && ok(f, g)) pair(f, g, why); }
  };
  unique((f) => f.content, 'same code');
  unique((f) => f.name, 'same name', (a, b) => similarity(a, b) > 0.3);
  unique((f) => (f.n >= 6 ? f.shape : ''), 'same instructions');
  const vaA = new Map(A.map((f) => [f.va, f])), vaB = new Map(B.map((f) => [f.va, f]));
  const callersOf = (list, by) => { const m = new Map(); for (const f of list) for (const c of f.calls) { const t = by.get(c); if (t) { if (!m.has(t)) m.set(t, new Set()); m.get(t).add(f); } } return m; };
  const inA = callersOf(A, vaA), inB = callersOf(B, vaB);
  for (let round = 0; round < 6; round++) {
    const before = toB.size;
    // Neighbours of matched functions in the call graph.
    const near = (f, by, callers) => [...new Set(f.calls.map((c) => by.get(c)).filter(Boolean))].concat([...(callers.get(f) || [])]);
    for (const [a, b] of [...toB]) best(near(a, vaA, inA).filter((f) => !toB.has(f)), near(b, vaB, inB).filter((f) => !toA.has(f)), 0.5, 'same callers');
    // Anything left that shares unusual strings or imports.
    const byRef = new Map();
    for (const g of freeB()) for (const r of g.refs) { if (!byRef.has(r)) byRef.set(r, []); byRef.get(r).push(g); }
    for (const f of freeA()) {
      const c = new Set();
      for (const r of f.refs) { const l = byRef.get(r); if (l && l.length <= 12) for (const g of l) if (!toA.has(g)) c.add(g); }
      if (c.size) best([f], [...c].slice(0, 40), 0.6, 'similar code');
    }
    if (toB.size === before) break;
  }
  // Identical small functions: paired in order, since they are the same anyway.
  const groups = new Map();
  for (const g of freeB()) { if (!groups.has(g.content)) groups.set(g.content, []); groups.get(g.content).push(g); }
  for (const f of freeA()) { const g = groups.get(f.content)?.shift(); if (g) pair(f, g, 'same code'); }

  function best(as, bs, min, why) {
    for (const a of as) {
      if (toB.has(a)) continue;
      const s = bs.filter((b) => !toA.has(b)).map((b) => [similarity(a, b), b]).sort((x, y) => y[0] - x[0]);
      if (!s.length || s[0][0] < min || (s[1] && s[0][0] - s[1][0] < 0.05)) continue;
      const b = s[0][1];
      const rival = as.some((x) => x !== a && !toB.has(x) && similarity(x, b) >= s[0][0] - 0.05);
      if (!rival) pair(a, b, why);
    }
  }

  const changed = [], same = [];
  for (const [a, b] of toB) {
    // Same instructions, but a call now goes somewhere else, is a change too.
    const moved = a.calls.length !== b.calls.length || a.calls.some((c, i) => { const x = vaA.get(c), y = vaB.get(b.calls[i]); return x && y && toB.get(x) !== y; });
    if (a.content === b.content && !moved) { same.push({ a, b }); continue; }
    changed.push({
      a, b, why: how.get(a), score: a.content === b.content ? 1 : similarity(a, b), redirected: a.content === b.content,
      added: [...b.refs].filter((r) => !a.refs.has(r)), removed: [...a.refs].filter((r) => !b.refs.has(r)),
    });
  }
  // Changed imports and strings say more than changed instructions.
  const weight = (c) => [...c.added, ...c.removed].reduce((n, r) => n + (r.startsWith('api ') ? 3 : 1), 0) * 10 + (1 - c.score) * 5;
  changed.sort((x, y) => weight(y) - weight(x));
  return { changed, same, added: freeB().sort((x, y) => y.n - x.n), removed: freeA().sort((x, y) => y.n - x.n) };
}

// Line diff: [[' ' | '-' | '+', text, index in a, index in b]]. Past the limit
// the middle is shown as fully replaced instead of taking forever.
export function lineDiff(a, b, limit = 4e6) {
  let s = 0, ea = a.length, eb = b.length;
  while (s < ea && s < eb && a[s] === b[s]) s++;
  while (ea > s && eb > s && a[ea - 1] === b[eb - 1]) { ea--; eb--; }
  const out = [];
  for (let i = 0; i < s; i++) out.push([' ', a[i], i, i]);
  const n = ea - s, m = eb - s;
  if (n * m > limit || !n || !m) {
    for (let i = s; i < ea; i++) out.push(['-', a[i], i, null]);
    for (let j = s; j < eb; j++) out.push(['+', b[j], null, j]);
  } else {
    const w = m + 1, L = new Uint16Array((n + 1) * w);
    for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) L[i * w + j] = a[s + i] === b[s + j] ? L[(i + 1) * w + j + 1] + 1 : Math.max(L[(i + 1) * w + j], L[i * w + j + 1]);
    let i = 0, j = 0;
    while (i < n || j < m) {
      if (i < n && j < m && a[s + i] === b[s + j]) { out.push([' ', a[s + i], s + i, s + j]); i++; j++; }
      else if (i < n && (j >= m || L[(i + 1) * w + j] >= L[i * w + j + 1])) { out.push(['-', a[s + i], s + i, null]); i++; }
      else { out.push(['+', b[s + j], null, s + j]); j++; }
    }
  }
  for (let k = 0; ea + k < a.length; k++) out.push([' ', a[ea + k], ea + k, eb + k]);
  return out;
}

// C text for comparing: names that only hold an address, and the numbers of
// generated variables, are evened out so that only real differences show.
export function evenOut(lines, pairName) {
  const seen = new Map(), count = new Map();
  return lines.map((l) => l
    .replace(/\bsub_([0-9a-f]+)\b/g, (all, h) => pairName(parseInt(h, 16)) || all)
    .replace(/\b(?:data|s)_[0-9a-f]{5,}\b|\blabel_[0-9a-f]+\b/g, (x) => `${x.slice(0, x.indexOf('_'))}_*`)
    .replace(/\b([a-z]{1,4}(?:Var|Stack_?))([0-9a-f]+)\b/g, (all, kind) => {
      if (!seen.has(all)) { const n = (count.get(kind) || 0) + 1; count.set(kind, n); seen.set(all, `${kind}${n}`); }
      return seen.get(all);
    }));
}
