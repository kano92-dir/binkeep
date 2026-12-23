// Matches capa rules (https://github.com/mandiant/capa-rules) against features
// collected by features.js. An independent implementation: no capa code is used.
//
// A scope's features: { map: Map(key -> [addresses]), strings: Map, bytes: [{ data, va }] }

export const SCOPE = { insn: 0, block: 1, func: 2, file: 3 };

const WEIGHT = { api: 1, string: 1, export: 1, import: 1, section: 1, 'function-name': 1, match: 2, number: 3, characteristic: 4, offset: 5, mnemonic: 8 };
const kindOf = (key) => key.slice(0, key.indexOf(':')).replace(/^operand\[\d\]\./, '');

// The features of which at least one must be present for the rule to match.
// null: no such list, the rule has to be tried every time.
function trigger(b) {
  switch (b[0]) {
    case 'f': case 'c': {
      if (b[0] === 'c' && b[1] === 0) return null;
      const key = b[0] === 'f' ? b[1] : b[3];
      if (/^(os|arch|format):/.test(key)) return null;
      return { cost: WEIGHT[kindOf(key)] || 6, keys: [key] };
    }
    case 'r': case 's': return { cost: 20, keys: ['*string'] };
    case 'b': return { cost: 10, keys: ['*bytes'] };
    case '0': return { cost: 0, keys: [] };
    case '&': {
      let best = null;
      for (const c of b.slice(1)) { const t = trigger(c); if (t && (!best || t.cost < best.cost)) best = t; }
      return best;
    }
    case '|': case 'n': {
      if (b[0] === 'n' && b[1] === 0) return null;
      const out = { cost: 0, keys: [] };
      for (const c of b.slice(b[0] === 'n' ? 2 : 1)) { const t = trigger(c); if (!t) return null; out.cost += t.cost; out.keys.push(...t.keys); }
      return out;
    }
    default: return null;
  }
}

function prepare(b) {
  if (b[0] === 'r') return ['r', new RegExp(b[1], b[2] + 's')];
  if (b[0] === 'b') return ['b', Uint8Array.from(b[1].match(/../g), (h) => parseInt(h, 16))];
  return b.map((x) => (Array.isArray(x) ? prepare(x) : x));
}

export function compileRules(pack) {
  const scopes = [0, 1, 2, 3].map(() => ({ rules: [], index: new Map(), always: [] }));
  for (const r of pack.rules) {
    const s = scopes[r.s], i = s.rules.length;
    s.rules.push({ name: r.n, ns: r.ns || '', hidden: !!r.h, lib: !!r.l, attack: r.a || [], mbc: r.m || [], description: r.d || '', body: prepare(r.f) });
    const t = trigger(r.f);
    if (!t) s.always.push(i);
    else for (const k of new Set(t.keys)) { if (!s.index.has(k)) s.index.set(k, []); s.index.get(k).push(i); }
  }
  return scopes;
}

const starts = (data, want) => { if (data.length < want.length) return false; for (let i = 0; i < want.length; i++) if (data[i] !== want[i]) return false; return true; };

// Returns true or false, and adds what matched to `ev`.
function test(b, f, ev) {
  switch (b[0]) {
    case 'f': {
      const at = f.map.get(b[1]);
      if (!at) return false;
      ev.push([b[1], at]);
      return true;
    }
    case 'c': {
      const at = f.map.get(b[3]), n = at ? at.length : 0;
      if (n < b[1] || (b[2] != null && n > b[2])) return false;
      if (n) ev.push([b[3], at]);
      return true;
    }
    case 'r': { let ok = false; for (const [s, at] of f.strings) if (b[1].test(s)) { ev.push([`string:${s}`, at]); ok = true; } return ok; }
    case 's': { let ok = false; for (const [s, at] of f.strings) if (s.includes(b[1])) { ev.push([`string:${s}`, at]); ok = true; } return ok; }
    case 'b': { for (const x of f.bytes) if (starts(x.data, b[1])) { ev.push(['bytes', [x.va]]); return true; } return false; }
    case '&': {
      const mine = [];
      for (let i = 1; i < b.length; i++) if (!test(b[i], f, mine)) return false;
      ev.push(...mine);
      return true;
    }
    case '|': { let ok = false; for (let i = 1; i < b.length; i++) if (test(b[i], f, ev)) ok = true; return ok; }
    case 'n': {
      let n = 0;
      const mine = [];
      for (let i = 2; i < b.length; i++) if (test(b[i], f, mine)) n++;
      if (n < b[1]) return false;
      ev.push(...mine);
      return true;
    }
    case '!': return !test(b[1], f, []);
    case '?': for (let i = 1; i < b.length; i++) test(b[i], f, ev); return true;
    default: return false;
  }
}

// Runs one scope's rules. Every match becomes a feature itself, so later rules
// (and the scopes around this one) can refer to it.
export function matchScope(scope, f, va, onMatch) {
  const queue = [], seen = new Set();
  const want = (i) => {
    if (seen.has(i)) return;
    seen.add(i);
    let k = queue.length;
    while (k > 0 && queue[k - 1] < i) k--;
    queue.splice(k, 0, i); // largest first, taken from the end
  };
  const wake = (key) => { const l = scope.index.get(key); if (l) for (const i of l) want(i); };
  for (const i of scope.always) want(i);
  for (const k of f.map.keys()) wake(k);
  if (f.strings.size) wake('*string');
  if (f.bytes.length) wake('*bytes');
  while (queue.length) {
    const r = scope.rules[queue.pop()];
    const ev = [];
    if (!test(r.body, f, ev)) continue;
    const add = (name) => {
      const key = `match:${name}`, at = f.map.get(key);
      if (at) { if (!at.includes(va)) at.push(va); } else f.map.set(key, [va]);
      wake(key);
    };
    add(r.name);
    for (let ns = r.ns; ns; ns = ns.includes('/') ? ns.slice(0, ns.lastIndexOf('/')) : '') add(ns);
    onMatch(r, va, ev);
  }
}
