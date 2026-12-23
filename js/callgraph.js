import { REF } from './codeanalysis.js';

// Who calls whom, from the code pass, plus the part of it that is worth drawing.
// Functions stored as pointers in data (command tables, vtables) belong to the
// code that uses the nearest address before them. That is a guess, so those
// links are kept apart from real calls.
const TABLE_REACH = 0x2000;

export function buildCallGraph(code, model, bytes) {
  const out = new Map(), into = new Map(), apis = new Map(), pointed = new Map();
  const owner = (x) => { const i = code.funcIndexOf(Math.floor(x / 4)); return i < 0 ? null : code.functions[i].va; };
  const link = (map, a, b) => { let s = map.get(a); if (!s) map.set(a, (s = new Set())); s.add(b); };
  for (const f of code.functions) {
    if (f.thunk) continue;
    for (const x of code.xrefs.get(f.va) || []) {
      const from = owner(x);
      if (from == null || from === f.va || x % 4 === REF.api) continue;
      if (x % 4 === REF.data) { link(pointed, f.va, from); continue; }
      // A jump to another function's start is a call too (tail call).
      link(out, from, f.va);
      link(into, f.va, from);
    }
  }
  for (const [api, refs] of code.apiRefs) for (const x of refs) { const from = owner(x); if (from != null) link(apis, from, api.slice(api.indexOf('!') + 1)); }
  if (model && bytes) tables(code, model, bytes, (fn, user) => { if (fn !== user) link(pointed, fn, user); }, owner);
  return { out, into, apis, pointed };
}

function tables(code, model, bytes, link, owner) {
  const starts = new Map(code.functions.map((f) => [f.va, f]));
  const used = [...code.xrefs.keys()].filter((va) => !starts.has(va)).sort((a, b) => a - b);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength), big = model.bits === 64;
  const step = big ? 8 : 4;
  for (const s of model.sections) {
    if (s.x || !s.size || !s.va) continue;
    const end = Math.min(s.off + s.size, bytes.length) - step;
    let u = 0;
    for (let o = s.off + ((step - (s.va % step)) % step); o <= end; o += step) {
      const v = big ? view.getUint32(o, true) + view.getUint32(o + 4, true) * 4294967296 : view.getUint32(o, true);
      if (!v || !starts.has(v)) continue;
      const at = s.va + o - s.off;
      while (u < used.length && used[u] <= at) u++;
      const base = used[u - 1];
      if (base == null || base < s.va || at - base > TABLE_REACH) continue;
      for (const x of code.xrefs.get(base)) { const user = owner(x); if (user != null) link(v, user); }
    }
  }
}

// Shortest way from any of the roots to a function, as [root, ..., target], or
// null. Real calls are tried first. `loose` holds the steps through a pointer.
export function callPath(graph, roots, target) {
  const straight = search((v) => graph.into.get(v) || [], roots, target);
  if (straight) return { path: straight, loose: new Set() };
  const path = search((v) => [...(graph.into.get(v) || []), ...(graph.pointed.get(v) || [])], roots, target);
  return path && { path, loose: new Set(path.filter((v, i) => i && !graph.into.get(v)?.has(path[i - 1]))) };
}

function search(callers, roots, target) {
  const from = new Map([[target, null]]), queue = [target], want = new Set(roots);
  for (let i = 0; i < queue.length; i++) {
    const v = queue[i];
    if (want.has(v)) { const path = []; for (let x = v; x != null; x = from.get(x)) path.push(x); return path; }
    for (const p of callers(v)) if (!from.has(p)) { from.set(p, v); queue.push(p); }
  }
  return null;
}

// Functions around one function. Interesting ones first when there are too many.
export function neighbourhood(graph, root, { up = 1, down = 2, max = 36, perNode = 10, score = () => 0 } = {}) {
  const nodes = [root], index = new Map([[root, 0]]), hidden = new Map();
  const grow = (map, depth) => {
    let level = [root];
    for (let d = 0; d < depth; d++) {
      const next = [];
      for (const v of level) {
        const all = [...(map.get(v) || [])].sort((a, b) => score(b) - score(a) || a - b);
        let shown = 0;
        for (const w of all) {
          if (index.has(w)) continue;
          if (shown >= perNode || nodes.length >= max) { hidden.set(v, (hidden.get(v) || 0) + 1); continue; }
          index.set(w, nodes.length);
          nodes.push(w);
          next.push(w);
          shown++;
        }
      }
      level = next;
    }
  };
  grow(graph.into, up);
  grow(graph.out, down);
  const blocks = nodes.map((v, id) => ({ id, va: v, more: hidden.get(v) || 0, succ: [...(graph.out.get(v) || [])].filter((w) => index.has(w)).map((w) => ({ to: index.get(w), kind: 'jmp' })) }));
  return { blocks, index };
}
