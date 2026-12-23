// Turns .NET code back into C#: the stack machine becomes expressions, the
// jumps become if, while, for, switch, try and foreach. What cannot be
// expressed that way is written with goto, so nothing is ever left out.
import { T, readBody } from './il.js';

const KEYWORDS = new Set('abstract as base bool break byte case catch char checked class const continue decimal default delegate do double else enum event explicit extern false finally fixed float for foreach goto if implicit in int interface internal is lock long namespace new null object operator out override params private protected public readonly ref return sbyte sealed short sizeof stackalloc static string struct switch this throw true try typeof uint ulong unchecked unsafe ushort using virtual void volatile while'.split(' '));
export const ident = (n) => { const s = n.replace(/[^A-Za-z0-9_\u00c0-\u024f]/g, (c) => (/[<>$|.,{}\-=`+\[\] ]/.test(c) ? '_' : `_u${c.codePointAt(0).toString(16).padStart(4, '0')}`)).replace(/^(\d)/, '_$1') || '_'; return KEYWORDS.has(s) ? `@${s}` : s; };

const BOOL = T('bool'), INT = T('int'), STR = T('string'), OBJ = T('object'), NULL = { k: 'null' };
const INTS = { sbyte: 1, byte: 1, short: 2, ushort: 2, char: 2, int: 4, uint: 4, long: 8, ulong: 8, bool: 1, IntPtr: 8, UIntPtr: 8 }, UNSIGNED = new Set(['uint', 'ulong', 'UIntPtr']);
const is = (t, n) => t?.k === 'prim' && t.n === n;
const same = (a, b) => a === b || (!!a && !!b && a.k === b.k && a.n === b.n && a.rank === b.rank && (a.e || b.e ? same(a.e, b.e) : true) && (a.args || []).length === (b.args || []).length && (a.args || []).every((x, i) => same(x, b.args[i])));
const nameOf = (t) => (t.k === 'gen' ? t.n : t.n || '');

/* ---------- Expressions ----------
   { e: kind, t: type, ... } with children in fixed places, see kids(). */
const C = (v, t = INT) => ({ e: 'const', v, t });
const kids = (x) => {
  switch (x.e) {
    case 'un': case 'cast': case 'as': case 'is': case 'addr': case 'deref': case 'len': case 'inc': case 'refarg': return ['a'];
    case 'bin': case 'index': return ['a', 'b'];
    case 'assign': return ['b'];
    case 'field': case 'method': return x.a ? ['a'] : [];
    case 'cond': return ['c', 'a', 'b'];
    default: return [];
  }
};
const lists = (x) => (x.e === 'index' && x.more ? ['more'] : x.e === 'call' || x.e === 'new' ? ['args'] : x.e === 'newarr' ? (x.init ? ['init'] : ['dims']) : []);
function each(x, f) { // children in the order they run
  if (x.e === 'call' && x.a) f(x.a, x, 'a');
  if (x.e === 'assign') { for (const k of kids(x.a)) f(x.a[k], x.a, k); for (const l of lists(x.a)) x.a[l].forEach((y, i) => f(y, x.a[l], i)); if (x.a.e === 'call' && x.a.a) f(x.a.a, x.a, 'a'); }
  for (const k of kids(x)) f(x[k], x, k);
  for (const l of lists(x)) x[l].forEach((y, i) => f(y, x[l], i));
}
function walk(x, f) { f(x); each(x, (y) => walk(y, f)); if (x.e === 'assign') f(x.a); }
const isVar = (x) => x.e === 'loc' || x.e === 'arg' || x.e === 'tmp';
const varKey = (x) => (x.e === 'arg' ? `a${x.i}` : x.e === 'loc' ? `l${x.i}` : `t${x.i}`);
const pure = (x) => { let ok = true; walk(x, (y) => { if (!['const', 'loc', 'arg', 'tmp', 'this', 'bin', 'un', 'cast', 'typeof', 'sizeof', 'default', 'cond', 'is', 'as'].includes(y.e) || (y.e === 'bin' && /[/%]/.test(y.op)) || y.checked) ok = false; }); return ok; };
const simple = (x) => x.e === 'const' || x.e === 'this' || x.e === 'typeof' || (x.e === 'addr' && isVar(x.a));
const FLIP = { '==': '!=', '!=': '==', '<': '>=', '>=': '<', '>': '<=', '<=': '>' };
export function not(x) {
  if (x.e === 'un' && x.op === '!') return x.a;
  if (x.e === 'const' && is(x.t, 'bool')) return C(x.v ? 0 : 1, BOOL);
  if (x.e === 'bin' && FLIP[x.op] && (/[=!]=/.test(x.op) && x.op.length === 2 && x.op !== '<=' && x.op !== '>=' || !/float|double/.test(`${x.a.t?.n} ${x.b.t?.n}`))) return { ...x, op: FLIP[x.op] };
  if (x.e === 'bin' && (x.op === '&&' || x.op === '||')) return { ...x, op: x.op === '&&' ? '||' : '&&', a: not(x.a), b: not(x.b) };
  return { e: 'un', op: '!', a: x, t: BOOL };
}

// What a value turns into once its parts are known better.
function simplify(x) {
  if (x.e === 'deref' && x.a.e === 'addr') return x.a.a;
  if (x.e === 'bin') {
    if (/^[&|^]$/.test(x.op) && !is(x.t, 'bool')) {
      const flag = (y) => (is(y.t, 'bool') ? y : y.e === 'cond' && y.a.e === 'const' && y.b.e === 'const' && y.a.v === 1 && y.b.v === 0 ? y.c : null), a = flag(x.a), b = flag(x.b);
      if (a && b) return { ...x, a, b, t: BOOL };
    }
    if (/^[=!]=$/.test(x.op) && x.b.e === 'const' && (x.b.v === 0 || x.b.v === 1) && is(x.a.t, 'bool')) return (x.op === '==') === !!x.b.v ? x.a : not(x.a);
    if (/^[=!]=$/.test(x.op) && x.b.e === 'const' && !x.b.v && x.a.e === 'cond' && x.a.a.e === 'const' && x.a.b.e === 'const' && x.a.a.v === 1 && x.a.b.v === 0) return x.op === '!=' ? x.a.c : not(x.a.c);
    if ((x.op === '<<' || x.op === '>>') && x.b.e === 'bin' && x.b.op === '&' && x.b.b.e === 'const' && Number(x.b.b.v) === (/long/.test(x.t?.n) ? 63 : 31)) return { ...x, b: x.b.a };
  }
  if (x.e === 'cast' && !x.checked) {
    const y = x.a;
    if (y.e === 'cond' && y.a.e === 'const' && y.b.e === 'const' && x.t.k === 'prim' && x.t.n in INTS && !/Ptr/.test(x.t.n) && [y.a.v, y.b.v].every((v) => typeof v === 'number' && v >= 0 && v < 128)) return { ...y, a: C(y.a.v, x.t), b: C(y.b.v, x.t), t: x.t };
    if (y.e === 'const' && typeof y.v === 'number' && y.v >= 0 && y.v < 128 && x.t.k === 'prim' && x.t.n in INTS && !/Ptr|long/.test(x.t.n)) return C(y.v, x.t);
    if (y.e === 'cast' && !y.checked && is(x.t, 'long') && is(y.t, 'ulong') && /^(uint|ushort|byte|char)$/.test(y.a.t?.n)) return { ...x, a: y.a };
    if (same(y.t, x.t) && x.t.k === 'prim') return y;
  }
  if (x.e === 'call' && x.n === 'Concat' && !x.a && is(x.st, 'string') && x.args.length === 1 && x.args[0].e === 'newarr' && x.args[0].init?.length > 1) return concat(x.args[0].init);
  return x;
}
function concat(xs) {
  let x = xs[0];
  if (!is(x.t, 'string') && !is(xs[1].t, 'string')) x = { e: 'bin', op: '+', a: C('', STR), b: x, t: STR };
  for (const y of xs.slice(1)) x = { e: 'bin', op: '+', a: x, b: y, t: STR };
  return x;
}

/* ---------- One method ---------- */

class Method {
  constructor(p, m) {
    this.p = p; this.md = p.md; this.m = m;
    this.body = readBody(p.md, m.rva);
    this.locals = this.body?.localTok ? p.md.sig(p.md.blobAt(p.md.cell('StandAloneSig', this.body.localTok & 0xffffff, 0)), m.ctx).locals() : [];
    // A pinned reference is what `fixed` makes: a pointer.
    this.pinned = new Set();
    this.locals = this.locals.map((t, i) => { if (!t.pinned) return t; this.pinned.add(i); return t.k === 'ref' ? { k: 'ptr', e: t.e } : t; });
    this.temps = [];
    this.statementsLimit = 60000;
  }

  tmp(t, name) { this.temps.push({ t: t?.k === 'null' ? OBJ : t || OBJ, name }); return { e: 'tmp', i: this.temps.length - 1, t: this.temps[this.temps.length - 1].t }; }
  argExpr(i) {
    if (this.m.sig.hasThis) { if (i === 0) return { e: 'this', t: this.m.type }; i--; }
    const t = this.m.sig.params[i] || OBJ;
    return t.k === 'ref' ? { e: 'addr', a: { e: 'arg', i, t: t.e }, t } : { e: 'arg', i, t };
  }

  isEnum(t) { return t?.k === 'cls' && this.p.enumOf(t); }
  isValue(t) { return t?.vt || (t?.k === 'prim' && t.n !== 'string' && t.n !== 'object') || (t?.def && this.p.isValueType(t.def)); }

  // Fit a value to where it is used: 1 becomes true, 'a' or an enum name.
  to(x, t) {
    if (!t || !x || t.k === 'ref') return x;
    if (x.e === 'const' && typeof x.v !== 'string' && x.v !== null) {
      if (is(t, 'bool')) return C(x.v ? 1 : 0, BOOL);
      if (is(x.t, 'bool') && t.k === 'prim' && t.n in INTS) return C(x.v, t);
      if (t.k === 'prim' && (t.n in INTS)) {
        if (/^(long|ulong)$/.test(x.t.n) && !/long|Ptr/.test(t.n)) return { e: 'cast', a: x, t };
        let v = x.v;
        if (t.n === 'uint') v = Number(BigInt.asUintN(32, BigInt(v))); else if (t.n === 'ulong') v = BigInt.asUintN(64, BigInt(v)); else if (t.n === 'byte') v = Number(v) & 255; else if (t.n === 'sbyte') v = (Number(v) << 24) >> 24; else if (t.n === 'ushort' || t.n === 'char') v = Number(v) & 65535; else if (t.n === 'short') v = (Number(v) << 16) >> 16;
        if (/Ptr/.test(t.n)) return Number(v) === 0 ? { e: 'field', st: { k: 'cls', n: `System.${t.n}` }, n: 'Zero', t } : { e: 'cast', a: C(v), t };
        return C(v, t);
      }
      if (t.k === 'cls' && (t.vt || this.isEnum(t))) return C(x.v, t);
      if (t.k === 'ptr' && !Number(x.v)) return C(null, NULL);
      return x;
    }
    if (x.e === 'cond') return { ...x, a: this.to(x.a, t), b: this.to(x.b, t), t };
    const f = x.t;
    if (!f || same(f, t)) return x;
    if (x.e === 'cast' && x.a.e === 'const' && t.k === 'prim' && t.n in INTS && !is(t, 'bool') && Number(x.a.v) >= 0 && fitsIn(x.a.v, f.n)) return this.to(C(x.a.v, INT), t);
    if (is(t, 'bool') && f.k === 'prim' && f.n in INTS) return { e: 'bin', op: '!=', a: x, b: C(0, f), t: BOOL };
    if (is(f, 'bool') && t.k === 'prim' && t.n in INTS) return { e: 'cond', c: x, a: C(1, t), b: C(0, t), t };
    if (t.k === 'prim' && t.n in INTS && f.k === 'prim' && f.n in INTS) {
      if (x.e === 'cast' && x.a.t?.k === 'prim' && INTS[f.n] === INTS[t.n] && !x.checked) return { ...x, t };
      if (INTS[t.n] > INTS[f.n] && !(is(f, 'sbyte') || is(f, 'short') || is(f, 'int')) && t.n !== 'char') return x;
      if (is(t, 'int') && INTS[f.n] < 4) return x;
      if (is(t, 'long') && INTS[f.n] <= 4) return x;
      return { e: 'cast', a: x, t };
    }
    if ((this.isEnum(t) || (t.k === 'cls' && t.vt)) && f.k === 'prim' && f.n in INTS) return { e: 'cast', a: x, t };
    if (t.k === 'prim' && t.n in INTS && (this.isEnum(f) || (f.k === 'cls' && f.vt))) return { e: 'cast', a: x, t };
    if (is(t, 'float') && is(f, 'double')) return { e: 'cast', a: x, t };
    return x;
  }

  cond(x) {
    if (is(x.t, 'bool')) return x;
    if (x.e === 'as') return { e: 'is', a: x.a, ty: x.t, t: BOOL };
    if (x.e === 'const' && typeof x.v === 'number') return C(x.v ? 1 : 0, BOOL);
    const zero = x.t && (x.t.k === 'prim' && x.t.n !== 'string' && x.t.n !== 'object' || this.isValue(x.t)) ? this.to(C(0), x.t) : C(null, NULL);
    return { e: 'bin', op: '!=', a: x, b: zero, t: BOOL };
  }

  arith(op, a, b, un, checked) {
    const small = (x) => { if (x.t?.k === 'prim' && x.t.n in INTS && INTS[x.t.n] < 4) return x.e === 'const' ? C(x.v) : is(x.t, 'bool') ? this.to(x, INT) : x; return x; };
    if (/^[&|^]$/.test(op) && (is(a.t, 'bool') || is(b.t, 'bool')) && (is(a.t, 'bool') || a.e === 'const') && (is(b.t, 'bool') || b.e === 'const')) return { e: 'bin', op, a: this.to(a, BOOL), b: this.to(b, BOOL), t: BOOL };
    if (/^[&|^]$/.test(op) && (this.isEnum(a.t) || a.t?.vt || this.isEnum(b.t) || b.t?.vt)) { const t = a.t?.k === 'cls' ? a.t : b.t; return { e: 'bin', op, a: this.to(a, t), b: this.to(b, t), t }; }
    if (op === '/' && b.e === 'const' && a.e === 'bin' && a.op === '-' && a.a.t?.k === 'ptr' && a.b.t?.k === 'ptr' && Number(b.v) === (INTS[a.a.t.e.n] || { float: 4, double: 8 }[a.a.t.e.n])) return a;
    const num = (x) => (x.t?.k === 'cls' && x.t.vt || this.isEnum(x.t) ? this.to(x, INT) : small(x));
    a = num(a); b = num(b);
    if (a.t?.k === 'ptr' || b.t?.k === 'ptr') {
      if (a.t?.k !== 'ptr') [a, b] = [b, a];
      // Offsets are counted in bytes here, but in elements in C#.
      const size = a.t.e.k === 'ptr' ? 0 : INTS[a.t.e.n] && !/Ptr/.test(a.t.e.n) ? INTS[a.t.e.n] : { float: 4, double: 8 }[a.t.e.n] || 0;
      if (b.t?.k === 'ptr') return { e: 'bin', op, a, b, t: T('long') };
      if (b.e === 'const' && size && Number(b.v) % size === 0) b = C(Number(b.v) / size); else if (b.e === 'bin' && b.op === '*' && b.b.e === 'const' && Number(b.b.v) === size) b = b.a; else if (size !== 1) return { e: 'cast', a: { e: 'bin', op, a: { e: 'cast', a, t: { k: 'ptr', e: T('byte') } }, b, t: { k: 'ptr', e: T('byte') } }, t: a.t };
      return { e: 'bin', op, a, b, t: a.t };
    }
    if (op === '<<' || op === '>>') {
      let t = a.t?.k === 'prim' && INTS[a.t.n] >= 4 ? a.t : INT;
      if (un && op === '>>' && !UNSIGNED.has(t.n)) { t = T(t.n === 'long' ? 'ulong' : 'uint'); a = this.to(a, t); if (a.t !== t) a = { e: 'cast', a, t }; } else if (!un && op === '>>' && UNSIGNED.has(t.n)) { t = T(t.n === 'ulong' ? 'long' : 'int'); a = { e: 'cast', a, t }; }
      return simplify({ e: 'bin', op, a, b: this.to(b, INT), t });
    }
    let t = this.common(a, b, un);
    if (un && /[/%]/.test(op) && !UNSIGNED.has(t.n)) t = T(t.n === 'long' ? 'ulong' : 'uint');
    if (!un && /[/%]/.test(op) && UNSIGNED.has(t.n)) t = T(t.n === 'ulong' ? 'long' : 'int');
    a = this.fit(a, t); b = this.fit(b, t);
    if (op === '+' && b.e === 'const' && typeof b.v === 'number' && b.v < 0 && !UNSIGNED.has(t.n) && b.v !== -2147483648) { op = '-'; b = C(-b.v, b.t); }
    if (op === '^' && b.e === 'const' && b.v === -1) return { e: 'un', op: '~', a, t };
    return { e: 'bin', op, a, b, t, checked };
  }
  common(a, b) {
    const n = (x) => (x.t?.k === 'prim' && (x.t.n in INTS) ? (INTS[x.t.n] < 4 ? 'int' : x.t.n) : x.t?.n);
    const x = n(a), y = n(b);
    if (x === 'double' || y === 'double') return T('double');
    if (x === 'float' || y === 'float') return T('float');
    if (!(x in INTS)) return y in INTS ? T(y) : INT;
    if (!(y in INTS)) return T(x);
    if (x === y) return T(x);
    if (a.e === 'const' && INTS[x] <= INTS[y]) return T(y);
    if (b.e === 'const' && INTS[y] <= INTS[x]) return T(x);
    return T(INTS[x] >= INTS[y] ? x : y);
  }
  fit(x, t) {
    if (!t || same(x.t, t)) return x;
    if (x.e === 'const') return typeof x.v === 'string' ? x : this.to(x, t);
    if (!(t.n in INTS) || !(x.t?.n in INTS) || x.t.k !== 'prim') return x;
    if ((t.n === 'int' || t.n === 'long') && (INTS[x.t.n] < 4 || INTS[x.t.n] < INTS[t.n])) return x;
    if (UNSIGNED.has(t.n) && (UNSIGNED.has(x.t.n) || /^(byte|ushort|char)$/.test(x.t.n)) && INTS[x.t.n] <= INTS[t.n]) return x;
    return { e: 'cast', a: x, t };
  }

  compare(op, a, b, un) {
    if (op === '>' && un && b.e === 'const' && b.v === null) return { e: 'bin', op: '!=', a, b, t: BOOL };
    if ((op === '==' || op === '!=')) {
      const flag = (x, c) => c.e === 'const' && (c.v === 0 || c.v === 1) && is(x.t, 'bool');
      if (flag(a, b)) return (op === '==') === !!b.v ? a : not(a);
      if (a.e === 'as' && b.e === 'const' && !b.v) { const r = { e: 'is', a: a.a, ty: a.t, t: BOOL }; return op === '!=' ? r : not(r); }
      if (b.e === 'const' && a.t && !(a.t.k === 'prim' && a.t.n in INTS)) { if (this.isValue(a.t)) b = this.to(b, a.t); else if (b.v === 0) b = C(null, NULL); }
      if (a.t?.k === 'cls' && b.t?.k === 'cls') return { e: 'bin', op, a, b, t: BOOL };
      if ((a.t?.k === 'prim' && a.t.n in INTS && this.isValue(b.t) && b.t.k === 'cls')) a = this.to(a, b.t);
    } else if (this.isEnum(a.t) || a.t?.vt) { b = this.to(b, a.t); return { e: 'bin', op, a, b, t: BOOL }; }
    if (is(a.t, 'char') && b.e === 'const') return { e: 'bin', op, a, b: this.to(b, a.t), t: BOOL };
    if (is(b.t, 'char') && a.e === 'const') return { e: 'bin', op, a: this.to(a, b.t), b, t: BOOL };
    const isInt = (x) => x.t?.k === 'prim' && x.t.n in INTS;
    if (isInt(a) && isInt(b)) {
      if (is(a.t, 'bool') && is(b.t, 'bool')) return { e: 'bin', op, a, b, t: BOOL };
      if (is(a.t, 'bool')) a = this.to(a, INT);
      if (is(b.t, 'bool')) b = this.to(b, INT);
      let t = this.common(a, b);
      const eq = op === '==' || op === '!=';
      if (!eq && un && !UNSIGNED.has(t.n) && !(INTS[a.t.n] < 4 && INTS[b.t.n] < 4)) t = T(t.n === 'long' ? 'ulong' : 'uint');
      if (!eq && !un && UNSIGNED.has(t.n)) t = T(t.n === 'ulong' ? 'long' : 'int');
      a = this.fit(a, t); b = this.fit(b, t);
    }
    return { e: 'bin', op, a, b, t: BOOL };
  }

  /* ---------- Code to blocks ---------- */

  blocks() {
    const { code, clauses } = this.body, at = new Map(code.map((i, k) => [i.at, k]));
    const lead = new Set([0]);
    for (const i of code) {
      if (i.kind === 'j' || i.kind === 'J') { lead.add(i.arg); lead.add(i.next); } else if (i.kind === 'S') { i.arg.forEach((a) => lead.add(a)); lead.add(i.next); } else if (/^(ret|throw|rethrow|endfinally|endfilter|jmp)$/.test(i.op)) lead.add(i.next);
    }
    for (const c of clauses) { for (const x of [c.from, c.to, c.hFrom, c.hTo]) lead.add(x); if (c.kind === 1) lead.add(c.tok); }
    const list = [], byAt = new Map();
    for (let k = 0; k < code.length;) {
      const b = { id: list.length, at: code[k].at, ins: [], out: [], succ: [], stack: null };
      do b.ins.push(code[k++]); while (k < code.length && !lead.has(code[k].at));
      b.end = code[k - 1].next;
      list.push(b);
      byAt.set(b.at, b);
    }
    this.byAt = byAt;
    const go = (a) => byAt.get(a) || fail('A jump goes outside the method');
    for (const b of list) {
      const i = b.ins[b.ins.length - 1];
      if (i.kind === 'S') b.succ = [...i.arg.map(go), go(i.next)];
      else if (i.op === 'br' || i.op === 'leave') b.succ = [go(i.arg)];
      else if (i.kind === 'j' || i.kind === 'J') b.succ = [go(i.arg), go(i.next)];
      else if (/^(ret|throw|rethrow|endfinally|endfilter|jmp)$/.test(i.op)) b.succ = [];
      else if (byAt.get(i.next)) b.succ = [go(i.next)];
      else fail('The code runs past its end');
    }
    void at;
    return list;
  }

  simulate(blocks) {
    const seen = new Set(), queue = [[blocks[0], []]], into = new Map(), start = this.m.sig.hasThis ? 1 : 0;
    this.argWritten = new Set(this.body.code.filter((i) => i.op === 'starg' || i.op === 'ldarga').map((i) => i.arg - start));
    into.set(blocks[0], 1);
    const from = new Map();
    for (const b of blocks) for (const s of b.succ) { if (!from.has(s)) from.set(s, []); from.get(s).push(b); }
    for (const b of blocks) for (const s of new Set(b.succ)) into.set(s, (into.get(s) || 0) + 1);
    for (const c of this.body.clauses) {
      const h = this.byAt.get(c.hFrom);
      if (!h) fail('Damaged exception table');
      let st = [];
      if (c.kind === 0 || c.kind === 1) { const t = c.kind === 0 ? this.md.tokenType(c.tok, this.m.ctx) : OBJ; c.ex = this.tmp(t, 'ex'); st = [c.ex]; }
      if (c.kind === 1) queue.push([this.byAt.get(c.tok), [c.ex]]);
      queue.push([h, st]);
    }
    while (queue.length) {
      // Blocks whose ways in are all known come first, so their values have the right types.
      const ready = queue.findIndex(([x]) => seen.has(x) || (from.get(x) || []).every((p) => seen.has(p))), [b, stack] = queue.splice(Math.max(0, ready), 1)[0];
      if (seen.has(b)) continue;
      seen.add(b);
      this.run(b, stack.slice());
      const rest = b.op === 'leave' ? [] : b.rest;
      let pass = null;
      if (rest.length) {
        // Values left on the stack travel to the next block in variables.
        const fixed = (x) => x.e === 'const' || x.e === 'this' || x.e === 'tmp' || (x.e === 'arg' && !this.argWritten.has(x.i));
        pass = rest.map((x) => { if (fixed(x)) return x; const v = this.tmp(x.t); b.out.push({ s: 'set', a: v, b: x }); return v; });
        for (const s of new Set(b.succ)) {
          if (into.get(s) === 1) continue;
          s.entry ??= pass.map((x) => { return this.tmp(x.t, 'stack'); });
          s.first ??= pass.slice();
          s.first.kinds = (s.first.kinds || 0) + 1;
          if (s.entry.length !== pass.length) fail('The stack does not match');
          pass.forEach((x, i) => { const v = s.entry[i], tt = this.temps[v.i]; if (tt.t.k === 'null' || (tt.t === OBJ && x.t)) tt.t = v.t = x.t; else if (tt.t.k === 'prim' && INTS[tt.t.n] < 4 && !is(tt.t, 'bool') && x.t?.k === 'prim' && x.t.n in INTS && !is(x.t, 'bool') && !same(tt.t, x.t) && !(x.e === 'const' && fitsIn(x.v, tt.t.n))) tt.t = v.t = INT; else if (is(tt.t, 'int') && s.first?.[i]?.e === 'const' && x.e !== 'const' && x.t?.k === 'prim' && INTS[x.t.n] < 4 && !is(x.t, 'bool') && fitsIn(s.first[i].v, x.t.n) && s.first.kinds === 2) tt.t = v.t = x.t; if (is(x.t, 'bool') && x.e !== 'const' && is(tt.t, 'int')) tt.t = v.t = BOOL; b.out.push({ s: 'set', a: v, b: x, stack: true }); });
        }
      }
      for (const s of b.succ) if (!seen.has(s)) queue.push([s, s.entry || pass || []]);
    }
    this.samePhis(blocks);
    // Where each temporary variable appears.
    this.where = this.temps.map(() => new Set());
    for (const b of blocks) if (seen.has(b)) for (const x of [...b.out.flatMap(parts), b.cond, b.value]) if (x) walk(x, (y) => { if (y.e === 'tmp') this.where[y.i].add(b); });
    return blocks.filter((b) => seen.has(b));
  }

  // The same value from every side needs no variable of its own.
  samePhis(blocks) {
    const real = blocks.filter((b) => b.rest);
    for (let again = true; again;) {
      again = false;
      const defs = new Map();
      for (const b of real) for (const s of b.out) if (s.stack) { if (!defs.has(s.a.i)) defs.set(s.a.i, []); defs.get(s.a.i).push(s.b); }
      const swap = new Map();
      for (const [i, list] of defs) { const o = list.filter((x) => !(x.e === 'tmp' && x.i === i)); if (o.length && o.every((x) => x.e === o[0].e && (x.e === 'const' ? x.v === o[0].v : x.i === o[0].i))) swap.set(i, o[0]); }
      if (!swap.size) return;
      const goal = (x) => { for (let n = 0; x.e === 'tmp' && swap.has(x.i) && n < 100; n++) x = swap.get(x.i); return x; };
      again = true;
      for (const b of real) {
        b.out = b.out.filter((s) => !(s.stack && swap.has(s.a.i)));
        const used = new Set();
        for (const x of [...b.out.flatMap(parts), b.cond, b.value]) if (x) walk(x, (y) => { if (y.e === 'tmp' && swap.has(y.i)) used.add(y.i); });
        for (const i of used) { const by = goal(swap.get(i)); for (const s of b.out) replaceTmp(s, i, by); for (const k of ['cond', 'value']) if (b[k]) b[k] = subst(b[k], i, by); }
      }
    }
  }

  run(b, stack) {
    const { md, m } = this, ctx = m.ctx, out = b.out;
    const pop = () => stack.pop() || fail('The stack is empty');
    // Before something changes, values already on the stack are fixed in variables.
    const emit = (s, writes) => {
      const refs = new Set();
      for (const x of parts(s)) walk(x, (y) => { if ((y.e === 'refarg' || y.e === 'addr' || (y.e === 'call' && y.a && isVar(y.a) && this.isValue(y.a.t))) && isVar(y.a)) refs.add(varKey(y.a)); });
      for (let i = 0; i < stack.length; i++) {
        const x = stack[i];
        let bad = !pure(x);
        if (writes && bad) { let calls = false; walk(x, (y) => { if (!['const', 'loc', 'arg', 'tmp', 'this', 'bin', 'un', 'cast', 'typeof', 'sizeof', 'default', 'cond', 'is', 'as', 'field', 'len', 'addr'].includes(y.e)) calls = true; }); bad = calls; }
        if (writes && !bad) walk(x, (y) => { if (isVar(y) && varKey(y) === writes && x.e !== 'addr') bad = true; });
        if (!bad && refs.size && x.e !== 'addr') walk(x, (y) => { if (isVar(y) && refs.has(varKey(y))) bad = true; });
        if (bad && !(x.e === 'addr')) { const v = this.tmp(x.t); out.push({ s: 'set', a: v, b: x }); stack[i] = v; }
      }
      out.push(s);
    };
    const store = (a, x) => emit({ s: 'set', a, b: this.to(x, a.t) }, isVar(a) ? varKey(a) : null);
    const lvalue = (x) => (x.e === 'addr' ? x.a : { e: 'deref', a: x, t: x.t?.e || OBJ });
    const target = (x) => (x?.e === 'addr' ? x.a : x);
    const IND = { i1: 'sbyte', u1: 'byte', i2: 'short', u2: 'ushort', i4: 'int', u4: 'uint', i8: 'long', i: 'IntPtr', r4: 'float', r8: 'double' };
    let constrained = null;
    b.rest = [];
    for (const i of b.ins) {
      if (out.length > this.statementsLimit) fail('The method is too large');
      const o = i.op;
      if (o === 'ldc.i4') stack.push(C(i.arg));
      else if (o === 'ldc.i8') stack.push(C(i.arg, T('long')));
      else if (o === 'ldc.r4') stack.push(C(i.arg, T('float')));
      else if (o === 'ldc.r8') stack.push(C(i.arg, T('double')));
      else if (o === 'ldstr') stack.push(C(md.userString(i.arg), STR));
      else if (o === 'ldnull') stack.push(C(null, NULL));
      else if (o === 'ldarg') { const x = this.argExpr(i.arg); stack.push(x); } else if (o === 'ldarga') { const x = this.argExpr(i.arg); stack.push(x.e === 'addr' ? x : { e: 'addr', a: x, t: { k: 'ref', e: x.t } }); } else if (o === 'starg') { const a = this.argExpr(i.arg); store(a.e === 'addr' ? a.a : a, pop()); } else if (o === 'ldloc') stack.push(this.loc(i.arg));
      else if (o === 'ldloca') stack.push({ e: 'addr', a: this.loc(i.arg), t: { k: 'ref', e: this.loc(i.arg).t } });
      else if (o === 'stloc') store(this.loc(i.arg), pop());
      else if (o === 'dup') { const x = pop(); if (simple(x) || (isVar(x))) { stack.push(x, x); } else if (x.e === 'addr') { const hold = (y) => { if (y.e === 'const' || y.e === 'this' || y.e === 'tmp') return y; const v = this.tmp(y.t); emit({ s: 'set', a: v, b: y }, varKey(v)); return v; }, place = (y) => { const c = { ...y }; if (y.e === 'field' && y.a) c.a = y.a.e === 'field' && this.isValue(y.a.t) ? place(y.a) : isVar(y.a) && this.isValue(y.a.t) ? y.a : hold(y.a); if (y.e === 'index') { c.a = hold(y.a); c.b = hold(y.b); if (y.more) c.more = y.more.map(hold); } if (y.e === 'deref') c.a = hold(y.a); return c; }, z = { ...x, a: place(x.a) }; stack.push(z, z); } else { const v = this.tmp(x.t); emit({ s: 'set', a: v, b: x }, varKey(v)); stack.push(v, v); } } else if (o === 'pop') { const x = pop(); if (!pure(x) && x.e !== 'field') emit({ s: 'expr', x }); } else if (/^(add|sub|mul|div|rem|and|or|xor|shl|shr)(\.|$)/.test(o)) {
        const y = pop(), x = pop(), k = /^\w+/.exec(o)[0];
        stack.push(this.arith({ add: '+', sub: '-', mul: '*', div: '/', rem: '%', and: '&', or: '|', xor: '^', shl: '<<', shr: '>>' }[k], x, y, /\.un$/.test(o), /ovf/.test(o)));
      } else if (o === 'neg') { let x = this.arith('+', pop(), C(0)).a; if (x.t?.k === 'prim' && UNSIGNED.has(x.t.n)) x = { e: 'cast', a: x, t: T(x.t.n === 'ulong' ? 'long' : 'int') }; stack.push(x.e === 'const' ? C(-x.v, x.t) : { e: 'un', op: '-', a: x, t: x.t }); } else if (o === 'not') { const x = pop(); stack.push({ e: 'un', op: '~', a: is(x.t, 'bool') ? this.to(x, INT) : x, t: INTS[x.t?.n] < 4 ? INT : x.t }); } else if (o === 'ceq') { const y = pop(), x = pop(); stack.push(this.compare('==', x, y)); } else if (/^c[gl]t/.test(o)) { const y = pop(), x = pop(); stack.push(this.compare(o[1] === 'g' ? '>' : '<', x, y, /un$/.test(o))); } else if (/^conv\./.test(o)) stack.push(this.convert(o, pop()));
      else if (o === 'br' || o === 'leave') b.op = o;
      else if (o === 'brtrue' || o === 'brfalse') { const x = pop(); b.op = 'if'; b.cond = this.cond(x); if (o === 'brfalse') b.cond = not(b.cond); } else if (/^b(eq|ne|g|l)/.test(o)) { const y = pop(), x = pop(); b.op = 'if'; b.cond = this.compare({ beq: '==', bne: '!=', bge: '>=', bgt: '>', ble: '<=', blt: '<' }[o.slice(0, 3)], x, y, /un$/.test(o)); } else if (o === 'switch') { b.op = 'switch'; b.cond = pop(); } else if (o === 'ret') { b.op = 'ret'; const t = m.sig.ret; b.value = is(t, 'void') ? null : t.k === 'ref' ? pop() : this.to(pop(), t); } else if (o === 'throw') { b.op = 'throw'; b.value = pop(); } else if (o === 'rethrow') { b.op = 'throw'; b.value = null; } else if (o === 'endfinally') b.op = 'endfinally';
      else if (o === 'endfilter') { b.op = 'endfilter'; b.value = pop(); } else if (o === 'ldfld' || o === 'ldflda' || o === 'ldsfld' || o === 'ldsflda' || o === 'stfld' || o === 'stsfld') {
        const f = md.field(i.arg, ctx), v = o[0] === 's' ? pop() : null, a = /^(ld|st)s/.test(o) ? null : target(pop());
        const x = { e: 'field', a, st: a ? null : f.type, n: f.name, own: f.type, t: f.t, row: f.row };
        if (v) store(x, v); else stack.push(/a$/.test(o) ? { e: 'addr', a: x, t: { k: 'ref', e: f.t } } : x);
      } else if (o === 'ldlen') { const a = pop(); stack.push({ e: 'len', a, t: INT }); } else if (/^ldelem/.test(o)) {
        const y = pop(), a = pop(), x = { e: 'index', a, b: y, t: a.t?.k === 'arr' ? a.t.e : i.kind === 't' ? md.tokenType(i.arg, ctx) : T(IND[o.slice(7)] || 'object') };
        stack.push(o === 'ldelema' ? { e: 'addr', a: x, t: { k: 'ref', e: x.t } } : x);
      } else if (/^stelem/.test(o)) {
        const v = pop(), y = pop(), a = pop(), x = { e: 'index', a, b: y, t: a.t?.k === 'arr' ? a.t.e : i.kind === 't' ? md.tokenType(i.arg, ctx) : T(IND[o.slice(7)] || 'object') };
        store(x, v);
      } else if (/^ldind|^ldobj/.test(o)) { const a = pop(), t = i.kind === 't' ? md.tokenType(i.arg, ctx) : null, x = lvalue(a); stack.push(a.e === 'addr' ? x : a.e === 'this' ? a : { ...x, t: a.t?.e || t || T(IND[o.slice(6)] || 'object') }); } else if (/^stind|^stobj/.test(o)) { const v = pop(), a = pop(); store(lvalue(a), v); } else if (o === 'cpobj') { const s = pop(), d = pop(); store(lvalue(d), lvalue(s)); } else if (o === 'initobj') { const a = pop(), t = md.tokenType(i.arg, ctx); store(a.e === 'this' ? a : lvalue(a), { e: 'default', t: t.k === 'cls' || t.k === 'gen' ? { ...t, vt: true } : t }); } else if (o === 'box') { let t = md.tokenType(i.arg, ctx); if (t.k === 'cls') t = { ...t, vt: true }; const x = this.to(pop(), t); stack.push(same(x.t, t) || (x.e !== 'const' && is(t, 'int') && INTS[x.t?.n] === 4 && x.t?.n !== 'uint') ? { ...x, boxed: true } : { e: 'cast', a: x, t }); } else if (o === 'unbox.any' || o === 'castclass') { const t = md.tokenType(i.arg, ctx), x = pop(); stack.push({ e: 'cast', a: x, t }); } else if (o === 'unbox') { const t = md.tokenType(i.arg, ctx); stack.push({ e: 'addr', a: { e: 'cast', a: pop(), t }, t: { k: 'ref', e: t } }); } else if (o === 'isinst') { const t = md.tokenType(i.arg, ctx), x = pop(); stack.push({ e: 'as', a: x, t }); } else if (o === 'newarr') { const t = md.tokenType(i.arg, ctx); stack.push({ e: 'newarr', dims: [pop()], t: { k: 'arr', e: t, rank: 1 } }); } else if (o === 'call' || o === 'callvirt' || o === 'newobj') { this.call(i, o, stack, out, emit, constrained); constrained = null; } else if (o === 'ldftn' || o === 'ldvirtftn') { if (o === 'ldvirtftn') pop(); stack.push({ e: 'ftn', m: md.method(i.arg, ctx), t: T('IntPtr') }); } else if (o === 'ldtoken') {
        const table = i.arg >>> 24;
        if (table === 1 || table === 2 || table === 0x1b) stack.push({ e: 'typeof', ty: md.tokenType(i.arg, ctx), raw: true, t: { k: 'cls', n: 'System.RuntimeTypeHandle' } });
        else stack.push({ e: 'token', tok: i.arg, t: OBJ });
      } else if (o === 'sizeof') stack.push({ e: 'sizeof', ty: md.tokenType(i.arg, ctx), t: INT });
      else if (o === 'constrained.') constrained = md.tokenType(i.arg, ctx);
      else if (o === 'localloc') stack.push({ e: 'call', st: null, n: 'stackalloc byte', args: [pop()], t: { k: 'ptr', e: T('byte') }, brackets: true });
      else if (o === 'initblk' || o === 'cpblk') { const c = pop(), y = pop(), x = pop(); emit({ s: 'expr', x: { e: 'call', st: { k: 'cls', n: 'System.Runtime.CompilerServices.Unsafe' }, n: o === 'initblk' ? 'InitBlock' : 'CopyBlock', args: [x, y, c], t: T('void') } }); } else if (o === 'calli') { const s = md.sig(md.blobAt(md.cell('StandAloneSig', i.arg & 0xffffff, 0)), ctx).method(), f = pop(), args = s.params.map(() => pop()).reverse(); if (s.hasThis) args.unshift(pop()); const x = { e: 'call', st: null, n: 'calli', args: [f, ...args], t: s.ret }; if (is(s.ret, 'void')) emit({ s: 'expr', x }); else stack.push(x); } else if (!/^(nop|break|volatile\.|unaligned\.|tail\.|readonly\.|no\.|ckfinite)$/.test(o)) fail(`${o} is not supported`);
    }
    b.rest = stack;
  }

  loc(i) { return { e: 'loc', i, t: this.locals[i] || OBJ }; }

  convert(o, x) {
    const n = { i1: 'sbyte', u1: 'byte', i2: 'short', u2: 'ushort', i4: 'int', u4: 'uint', i8: 'long', u8: 'ulong', r4: 'float', r8: 'double', i: 'IntPtr', u: 'UIntPtr', r: 'double' }[/([iur]\d?)(\.un)?$/.exec(o)[1]], t = T(n), checked = /ovf/.test(o);
    if (x.e === 'len' && n === 'int') return x;
    if (x.e === 'const' && typeof x.v !== 'string' && x.v !== null && !checked) { if (n === 'double' || n === 'float') return C(Number(x.v), t); if (n === 'long' && x.t.n !== 'float' && x.t.n !== 'double') return C(BigInt(x.v), t); if (n === 'ulong' && x.t.n in INTS) return C(BigInt.asUintN(64, x.t.n === 'int' ? BigInt(Number(x.v) >>> 0) : BigInt(x.v)), t); }
    if (/Ptr/.test(n)) return x.t?.k === 'ptr' || x.t?.k === 'ref' ? x : x.e === 'const' ? x : x.t?.k === 'prim' && x.t.n in INTS && !checked ? { ...x, viaPtr: true } : { e: 'cast', a: x, t };
    if (is(x.t, 'bool')) x = this.to(x, INT);
    if (same(x.t, t)) return x;
    // These read the number as signed, or with .un as unsigned, whatever its type here.
    if (/^(float|double)$/.test(n) || checked) {
      const un = /un$/.test(o), y = x.t?.k === 'prim' ? x.t.n : '';
      if (un && /^(int|long)$/.test(y)) x = { e: 'cast', a: x, t: T(y === 'long' ? 'ulong' : 'uint') };
      if (!un && /^(uint|ulong)$/.test(y)) x = { e: 'cast', a: x, t: T(y === 'ulong' ? 'long' : 'int') };
    }
    // A 32-bit unsigned value widened to 64 bits
    if (n === 'ulong' && x.t?.n === 'int' && !checked) x = { e: 'cast', a: x, t: T('uint') };
    if (n === 'long' && x.t?.n === 'uint' && !checked) x = { e: 'cast', a: x, t: INT };
    return { e: 'cast', a: x, t, checked };
  }

  call(i, o, stack, out, emit, constrained) {
    const { md, m } = this, f = md.method(i.arg, m.ctx), sig = f.sig, n = sig.params.length, args = [];
    for (let k = 0; k < n; k++) args.unshift(stack.pop() || fail('The stack is empty'));
    sig.params.forEach((t, k) => { args[k] = t.k === 'ref' ? this.refArg(args[k], f, k, n) : this.to(args[k], t); });
    const type = f.type, tn = nameOf(type), push = (x) => (is(sig.ret, 'void') && o !== 'newobj' ? emit({ s: 'expr', x }) : stack.push(x));
    if (o === 'newobj') {
      if (args[1]?.e === 'ftn') { // a delegate
        const g = args[1].m, self = args[0];
        stack.push({ e: 'new', ty: type, t: type, args: [{ e: 'method', a: g.sig.hasThis && !(self.e === 'const') ? self : null, st: g.type, n: g.name, m: g, t: OBJ }] });
      } else if (type.k === 'arr') stack.push({ e: 'newarr', dims: args, t: type });
      else stack.push({ e: 'new', ty: type, args, t: type });
      return;
    }
    let self = sig.hasThis ? stack.pop() || fail('The stack is empty') : null;
    if (self?.e === 'addr') self = self.a;
    if (type.k === 'arr') { // more than one dimension
      const x = { e: 'index', a: self, b: args[0], more: args.slice(1, f.name === 'Set' ? -1 : undefined), t: type.e };
      if (f.name === 'Set') emit({ s: 'set', a: x, b: this.to(args[args.length - 1], type.e) }); else stack.push(f.name === 'Address' ? { e: 'addr', a: x, t: { k: 'ref', e: type.e } } : x);
      return;
    }
    if (f.name === '.ctor') { // base(...), this(...) or a struct being filled in
      if (self.e === 'this' && m.name === '.ctor') { emit({ s: 'init', base: type.n !== m.type.n, args }); return; }
      emit({ s: 'set', a: self.e === 'deref' || isVar(self) || self.e === 'field' || self.e === 'index' ? self : { e: 'deref', a: self, t: type }, b: { e: 'new', ty: type, args, t: type } }, isVar(self) ? varKey(self) : null);
      return;
    }
    if (tn === 'System.Type' && f.name === 'GetTypeFromHandle' && args[0].e === 'typeof') { stack.push({ ...args[0], raw: false, t: type }); return; }
    if (tn === 'System.Runtime.CompilerServices.RuntimeHelpers' && f.name === 'InitializeArray' && args[1]?.e === 'token') {
      const a = args[0], def = a.e === 'tmp' && out.findLast((s) => s.s === 'set' && s.a.e === 'tmp' && s.a.i === a.i)?.b;
      if (def?.e === 'newarr' && this.p.arrayData(def, args[1].tok)) return;
    }
    if (tn === 'System.String' || is(type, 'string')) {
      if (f.name === 'Concat' && n >= 2 && n <= 4 && sig.params.every((t) => is(t, 'string') || is(t, 'object'))) { stack.push(concat(args)); return; }
      if (f.name === 'op_Equality' || f.name === 'op_Inequality') { stack.push({ e: 'bin', op: f.name === 'op_Equality' ? '==' : '!=', a: args[0], b: args[1], t: BOOL }); return; }
    }
    const OPS = { op_Addition: '+', op_Subtraction: '-', op_Multiply: '*', op_Division: '/', op_Modulus: '%', op_Equality: '==', op_Inequality: '!=', op_LessThan: '<', op_GreaterThan: '>', op_LessThanOrEqual: '<=', op_GreaterThanOrEqual: '>=', op_BitwiseAnd: '&', op_BitwiseOr: '|', op_ExclusiveOr: '^', op_LeftShift: '<<', op_RightShift: '>>' };
    if (!self && OPS[f.name] && n === 2) { stack.push({ e: 'bin', op: OPS[f.name], a: args[0], b: args[1], t: sig.ret, user: true }); return; }
    if (!self && n === 1 && /^op_(UnaryNegation|LogicalNot|OnesComplement|Explicit|Implicit)$/.test(f.name)) { stack.push(/plicit/.test(f.name) ? (f.name === 'op_Implicit' && args[0].e !== 'const' ? { e: 'cast', a: args[0], t: sig.ret } : { e: 'cast', a: args[0], t: sig.ret }) : { e: 'un', op: { op_UnaryNegation: '-', op_LogicalNot: '!', op_OnesComplement: '~' }[f.name], a: args[0], t: sig.ret, user: true }); return; }
    const base = o === 'call' && self?.e === 'this' && type.n !== m.type.n && !this.isValue(m.type);
    const x = { e: 'call', a: base ? { e: 'base', t: type } : self, st: self ? null : type, n: f.name, args, margs: f.margs, t: sig.ret, m: f };
    const special = f.def ? f.flags & 0x800 : true, prop = /^((?:.*\.)?)(get|set|add|remove)_(.+)$/.exec(f.name);
    if (prop && special && !(prop[2] === 'get' && is(sig.ret, 'void'))) {
      const [, , kind, name] = prop, own = { own: type, prop: true };
      if (kind === 'get' && !n) { stack.push({ e: 'field', a: x.a, st: x.st, n: name, t: sig.ret, ...own }); return; }
      if (kind === 'get' && self) { stack.push({ e: 'index', a: x.a, b: args[0], more: args.slice(1), t: sig.ret, prop: true }); return; }
      if (kind === 'set' && n === 1) { emit({ s: 'set', a: { e: 'field', a: x.a, st: x.st, n: name, t: sig.params[0], ...own }, b: args[0] }); return; }
      if (kind === 'set' && self && n > 1) { emit({ s: 'set', a: { e: 'index', a: x.a, b: args[0], more: args.slice(1, -1), t: sig.params[n - 1], prop: true }, b: args[n - 1] }); return; }
      if ((kind === 'add' || kind === 'remove') && n === 1) { emit({ s: 'set', op: kind === 'add' ? '+' : '-', a: { e: 'field', a: x.a, st: x.st, n: name, t: sig.params[0], ...own }, b: args[0] }); return; }
    }
    if (constrained && self) x.constrained = constrained;
    push(x);
  }

  refArg(x, f, k, n) {
    const flags = f.params?.[k]?.flags || 0, out = (flags & 3) === 2 || (!f.def && /^Try/.test(f.name) && k === n - 1);
    return { e: 'refarg', out, a: x.e === 'addr' ? x.a : x, t: x.t };
  }

  /* ---------- Blocks to statements ---------- */

  decompile() {
    if (!this.body) return null;
    const blocks = this.simulate(this.blocks());
    this.first = blocks[0].at;
    this.edges = new Set(this.body.clauses.flatMap((c) => [c.from, c.hFrom, ...(c.kind === 1 ? [c.tok] : [])]));
    this.region = (b) => (b.region ??= this.body.clauses.map((c) => (b.at >= c.from && b.at < c.to ? 't' : b.at >= c.hFrom && b.at < c.hTo ? 'h' : c.kind === 1 && b.at >= c.tok && b.at < c.hFrom ? 'f' : '-')).join(''));
    this.thread(blocks);
    this.split(blocks);
    this.liveness(blocks);
    this.cachedLambdas(blocks);
    this.stringSwitch(blocks);
    this.liveness(blocks);
    this.combine(blocks);
    if (this.earlyReturns(blocks)) this.combine(blocks);
    this.thread(blocks, true);
    const live = blocks.filter((b) => !b.gone);
    this.graph(live);
    this.labels = new Set();
    this.done = new Set();
    this.opened = new Set();
    this.wait = [];
    this.want = new Set();
    this.solid = new Set();
    const list = this.emit(live[0], null, []);
    // Whatever was not reached in order still has to appear.
    this.rest(list, null, [], () => true);
    for (const b of live) if (!this.done.has(b)) { this.labels.add(b); list.push(...this.emit(b, null, [])); }
    return this.finish(list);
  }
  // Blocks that were only jumped to so far, written where the jumps can see them.
  rest(list, follow, ctx, inside, stop) {
    for (let again = true; again;) {
      again = false;
      for (const b of [...this.want].sort((x, y) => x.at - y.at)) {
        if (this.done.has(b) || this.wait.includes(b) || !inside(b)) continue;
        this.want.delete(b);
        this.labels.add(b);
        if (stop && !ends(list[list.length - 1])) list.push(stop());
        list.push(...this.emit(b, follow, ctx, b !== follow));
        again = true;
        break;
      }
    }
  }

  // Jumps that lead to jumps go straight to the end.
  thread(blocks, leaves) {
    const real = (b) => { const seen = new Set(); while (!b.out.length && b.succ.length === 1 && (!b.op || b.op === 'br' || (leaves && b.op === 'leave')) && !this.edges.has(b.at) && !seen.has(b) && (b.op === 'leave' || this.region(b.succ[0]) === this.region(b))) { seen.add(b); b = b.succ[0]; } return b; };
    for (const b of blocks) if (!b.gone) { b.succ = b.succ.map(real); if (b.op === 'if' && b.succ[0] === b.succ[1]) { if (!pure(b.cond)) b.out.push({ s: 'expr', x: b.cond }); b.op = 'br'; b.cond = null; b.succ = [b.succ[0]]; } }
    this.sweep(blocks);
  }
  // Drops what nothing leads to any more.
  sweep(blocks) {
    const seen = new Set(), work = [blocks[0], ...blocks.filter((b) => !b.gone && this.edges.has(b.at))];
    while (work.length) { const b = work.pop(); if (!seen.has(b)) { seen.add(b); work.push(...b.succ); } }
    for (const b of blocks) if (!seen.has(b)) b.gone = true;
  }

  // One slot often holds several unrelated variables. Give each its own.
  split(blocks) {
    const list = blocks.filter((b) => !b.gone), nodes = [], up = [];
    if (list.length > 4000 || !this.locals.length) return;
    const find = (x) => { while (up[x] !== x) x = up[x] = up[up[x]]; return x; }, join = (a, b) => { up[find(a)] = find(b); };
    const fixed = new Set(this.pinned);
    for (const b of list) for (const x of [...b.out.flatMap(parts), b.cond, b.value]) if (x) walk(x, (y) => { if ((y.e === 'addr' || y.e === 'refarg') && y.a.e === 'loc') fixed.add(y.a.i); });
    const make = (i) => { nodes.push(i); up.push(nodes.length - 1); return nodes.length - 1; };
    this.locals.forEach((_, i) => make(i)); // the first value of each
    const from = new Map();
    // Every write is a node; reads join the writes that reach them.
    for (const b of list) {
      b.steps = [];
      const read = (x) => walk(x, (y) => { if (y.e === 'loc' && !fixed.has(y.i)) b.steps.push([0, y]); });
      for (const s of b.out) { if (s.s === 'set' && s.a.e === 'loc') { read(s.b); if (!fixed.has(s.a.i)) { if (s.op) b.steps.push([0, s.a]); else { let own = false; walk(s.b, (y) => { if ((y.e === 'loc' && y.i === s.a.i) || (y.e === 'tmp' && from.get(y.i) === s.a.i)) own = true; }); b.steps.push([1, s.a, make(s.a.i), own]); } } } else { parts(s).forEach(read); if (s.s === 'set' && s.a.e === 'tmp' && s.b.e === 'loc') from.set(s.a.i, s.b.i); } }
      if (b.cond) read(b.cond);
      if (b.value) read(b.value);
      b.reach = new Map();
      b.last = new Map();
      for (const x of b.steps) if (x[0]) b.last.set(x[1].i, x[2]);
      b.hs = this.body.clauses.filter((c) => b.at >= c.from && b.at < c.to).flatMap((c) => [this.byAt.get(c.hFrom), c.kind === 1 ? this.byAt.get(c.tok) : null].filter(Boolean));
    }
    const into = (b, i, set) => { let r = b.reach.get(i), n = false; if (!r) b.reach.set(i, r = new Set()); for (const x of set) if (!r.has(x)) { r.add(x); n = true; } return n; };
    this.locals.forEach((_, i) => { if (!fixed.has(i)) into(list[0], i, [i]); });
    const work = new Set(list);
    for (const b of work) {
      work.delete(b);
      for (const i of new Set([...b.reach.keys(), ...b.last.keys()])) {
        const o = b.last.has(i) ? [b.last.get(i)] : b.reach.get(i);
        for (const s of b.succ) if (into(s, i, o)) work.add(s);
        for (const h of b.hs) if (into(h, i, [...(b.reach.get(i) || []), ...b.steps.filter((x) => x[0] && x[1].i === i).map((x) => x[2])])) work.add(h);
      }
    }
    const uses = [];
    for (const b of list) { const now = new Map(b.reach); for (const [w, x, id, own] of b.steps) { if (w) { if (own) for (const y of now.get(x.i) || []) join(y, id); now.set(x.i, [id]); uses.push([x, id]); } else { const d = [...(now.get(x.i) || [x.i])]; d.slice(1).forEach((y) => join(y, d[0])); uses.push([x, d[0]]); } } b.steps = b.reach = b.last = null; }
    const names = new Map(), first = new Set();
    for (const [x, id] of uses) { const r = find(id), i = nodes[r]; if (!names.has(r)) { if (first.has(i)) { this.locals.push(this.locals[i]); names.set(r, this.locals.length - 1); } else { first.add(i); names.set(r, i); } } x.to = names.get(r); }
    for (const [x] of uses) if (x.to !== undefined) { x.i = x.to; delete x.to; }
  }

  // Which variables are still read after each block.
  liveness(blocks) {
    this.exposed = new Set();
    const list = blocks.filter((b) => !b.gone), handlers = (b) => this.body.clauses.filter((c) => b.at >= c.from && b.at < c.to).flatMap((c) => [this.byAt.get(c.hFrom), c.kind === 1 ? this.byAt.get(c.tok) : null].filter(Boolean));
    for (const b of list) {
      b.use = new Set(); b.def = new Set(); b.liveOut = new Set();
      const read = (x) => walk(x, (y) => { if ((y.e === 'addr' || y.e === 'refarg' || (y.e === 'call' && y.a && (this.isValue(y.a.t) || y.a.t?.k === 'var'))) && y.a?.e === 'loc') this.exposed.add(y.a.i); if (y.e === 'loc' && !b.def.has(y.i)) b.use.add(y.i); });
      for (const s of b.out) { if (s.s === 'set' && s.a.e === 'loc') { read(s.b); if (!s.op) b.def.add(s.a.i); else b.use.add(s.a.i); } else parts(s).forEach(read); }
      if (b.cond) read(b.cond);
      if (b.value) read(b.value);
      b.liveIn = new Set(b.use);
      b.hs = handlers(b);
    }
    for (let again = true; again;) { again = false; for (let i = list.length - 1; i >= 0; i--) { const b = list[i]; for (const s of [...b.succ, ...b.hs]) for (const v of s.liveIn) if (!b.liveOut.has(v)) { b.liveOut.add(v); again = true; if (!b.def.has(v)) b.liveIn.add(v); } } }
  }

  // The compiler keeps a lambda in a hidden field and makes it only once.
  cachedLambdas(blocks) {
    const hidden = (x) => x?.e === 'field' && !x.a && /CachedAnonymousMethodDelegate|^<>9__|^<>f__(am|mg)\$/.test(x.n);
    for (const b of blocks) {
      if (b.gone || b.op !== 'if') continue;
      for (const k of [0, 1]) {
        const m = b.succ[k], next = b.succ[1 - k];
        if (m.succ.length !== 1 || m.succ[0] !== next || m === next) continue;
        const set = m.out.find((s) => s.s === 'set' && hidden(s.a));
        if (!set) continue;
        const make = set.b.e === 'tmp' ? m.out.find((s) => s.s === 'set' && s.a.e === 'tmp' && s.a.i === set.b.i)?.b : set.b;
        if (make?.e !== 'new' || make.args[0]?.e !== 'method') continue;
        const val = m.out.filter((s) => s.stack);
        b.op = 'br'; b.cond = null; b.succ = [next]; m.gone = true; m.into = b;
        if (val.length) { for (const s of val) { const old = b.out.findLast((x) => x.stack && x.a.i === s.a.i), isIt = s.b.e === 'tmp' && set.b.e === 'tmp' && s.b.i === set.b.i || hidden(s.b); if (old && isIt) old.b = make; } } else { let done = false; const put = (x) => { if (done) return x; if (hidden(x) && x.n === set.a.n) { done = true; return make; } const c = { ...x }; each(x, (y, holder, key) => { if (done) return; const r = put(y); if (r !== y) { if (Array.isArray(holder)) { for (const l of lists(x)) if (x[l] === holder) c[l] = holder.map((z, i) => (i === key ? r : z)); } else if (holder === x) c[key] = r; } }); return done ? c : x; }; for (const s of next.out) for (const p of ['b', 'x']) if (s[p]?.e) s[p] = put(s[p]); for (const p of ['cond', 'value']) if (next[p]) next[p] = put(next[p]); }
      }
    }
  }

  // switch on text becomes a table or a tree of numbers in the code.
  stringSwitch(blocks) {
    for (const a of blocks) {
      if (a.gone || !a.out.length && a.op !== 'if') continue;
      // Older compilers: a hidden Dictionary from text to number.
      if (a.op === 'if' && a.cond.e === 'bin' && a.cond.op === '==' && a.cond.b.v === null || a.op === 'if' && a.cond.e === 'bin' && a.cond.op === '!=' && a.cond.b.v === null) {
        const eq = a.cond.op === '==', def = a.succ[eq ? 0 : 1], b = a.succ[eq ? 1 : 0], hid = (x) => x?.e === 'field' && !x.a && /^<PrivateImpl/.test(x.st.n);
        if (b.op === 'if' && b.cond.e === 'bin' && hid(b.cond.a) && b.cond.b.v === null && !b.out.length) {
          const make = b.succ[b.cond.op === '==' ? 0 : 1], test = b.succ[b.cond.op === '==' ? 1 : 0], tc = test.cond?.op === '!' ? test.cond.a : test.cond;
          if (make.succ[0] === test && test.op === 'if' && !test.out.length && tc?.e === 'call' && tc.n === 'TryGetValue') {
            const keys = make.out.filter((s) => s.s === 'expr' && s.x.e === 'call' && s.x.n === 'Add').map((s) => s.x.args.map((x) => x.v));
            const sw = test.succ[test.cond === tc ? 0 : 1], miss = test.succ[test.cond === tc ? 1 : 0];
            if (keys.length && sw.op === 'switch' && !sw.out.length && miss === def && sw.succ[sw.succ.length - 1] === def) { Object.assign(a, { op: 'switch', cond: tc.args[0], keys: keys.map((k) => k[0]), succ: [...keys.map((k) => sw.succ[k[1]] || def), def] }); this.sweep(blocks); continue; }
          }
        }
      }
      // Newer ones: a hash first, then a comparison.
      const h = a.out[a.out.length - 1];
      if (h?.s === 'set' && h.b.e === 'call' && h.b.n === 'ComputeStringHash' && isVar(h.a) && isVar(h.b.args[0])) {
        const num = varKey(h.a), txt = varKey(h.b.args[0]), cases = [], ends2 = new Set(), seen = new Set();
        const go = (b) => {
          if (seen.has(b)) return;
          const c = b.cond;
          if (b !== a && b.out.length || b.op !== 'if' && b.op !== 'br' || b.op === 'br' && b !== a && b.out.length) { ends2.add(b); return; }
          if (b.op === 'br') { seen.add(b); go(b.succ[0]); return; }
          if (c.e === 'bin' && isVar(c.a) && varKey(c.a) === num) { seen.add(b); b.succ.forEach(go); return; }
          if (c.e === 'bin' && /^[=!]=$/.test(c.op) && isVar(c.a) && varKey(c.a) === txt && typeof c.b.v === 'string') { seen.add(b); const y = c.op === '==' ? 0 : 1; cases.push([c.b.v, b.succ[y]]); ends2.add(b.succ[1 - y]); return; }
          ends2.add(b);
        };
        go(a);
        if (cases.length > 1 && ends2.size === 1) { const def = [...ends2][0]; a.out.pop(); Object.assign(a, { op: 'switch', cond: h.b.args[0], keys: cases.map((c) => c[0]), succ: [...cases.map((c) => c[1]), def] }); this.sweep(blocks); }
      }
    }
  }

  // Without optimisation every return first stores its value and jumps to the
  // end. Put the value back into the return.
  earlyReturns(blocks) {
    let any = false;
    for (const r of blocks) {
      if (r.gone || r.op !== 'ret' || r.out.length || !r.value || !(r.value.e === 'loc' || r.value.e === 'tmp')) continue;
      if (this.body.clauses.some((c) => c.kind >= 2 && blocks.some((b) => b.at >= c.hFrom && b.at < c.hTo && b.out.some((s) => s.s === 'set' && isVar(s.a) && varKey(s.a) === varKey(r.value))))) continue;
      const k = varKey(r.value), preds = blocks.filter((b) => !b.gone && b.succ.includes(r));
      if (preds.length < 2 && !preds.some((p) => p.op === 'leave')) continue;
      for (const p of preds) {
        const s = p.out[p.out.length - 1];
        if (p.succ.length !== 1 || s?.s !== 'set' || s.op || !isVar(s.a) || varKey(s.a) !== k || (r.value.e === 'loc' && this.exposed.has(r.value.i))) continue;
        p.out.pop();
        Object.assign(p, { op: 'ret', value: this.to(s.b, this.m.sig.ret), succ: [] });
        any = true;
      }
    }
    if (any) { this.sweep(blocks); for (const b of blocks) b.tidy = false; }
    return any;
  }

  // a ? b : c and && / || are jumps in the code. Put them back together.
  combine(blocks) {
    for (const b of blocks) if (!b.gone) this.inline(b);
    // The first block is also reached by calling the method, so nothing may absorb it.
    const preds = () => { for (const b of blocks) b.pred = []; blocks[0].pred.push(null); for (const b of blocks) if (!b.gone) for (const s of new Set(b.succ)) s.pred.push(b); };
    const { edges, region } = this;
    for (let again = true, n = 0; again && n < 2000; n++) {
      again = false;
      preds();
      for (const a of blocks) {
        if (a.gone || a.op !== 'if') continue;
        const [t, f] = a.succ;
        if (t === f) continue;
        // Both sides only choose a value.
        const only = (b) => b.pred.length === 1 && b.out.length === 1 && b.out[0].stack && b.succ.length === 1 && (!b.op || b.op === 'br') && !edges.has(b.at);
        if (only(t) && only(f) && t.succ[0] === f.succ[0] && region(a) === region(t)) {
          const x = t.out[0], y = f.out[0], ty = this.temps[x.a.i].t, bool = is(ty, 'bool') || is(x.b.t, 'bool') || is(y.b.t, 'bool');
          const vt = bool ? BOOL : ty;
          if (bool) this.temps[x.a.i].t = x.a.t = BOOL;
          a.out.push({ s: 'set', a: { ...x.a, t: vt }, stack: true, b: this.choose(a.cond, this.to(x.b, vt), this.to(y.b, vt), vt) });
          a.op = 'br'; a.cond = null; a.succ = [t.succ[0]]; t.gone = f.gone = true; t.into = f.into = a; again = true; break;
        }
        const last = a.out[a.out.length - 1];
        for (const [b, side] of [[t, 0], [f, 1]]) {
          if (!last?.stack || !only(b) || b.succ[0] !== a.succ[1 - side] || b.out[0].a.i !== last.a.i || region(a) !== region(b) || !(pure(last.b))) continue;
          const y = b.out[0], ty = this.temps[last.a.i].t, bool = is(ty, 'bool') || is(y.b.t, 'bool') || is(last.b.t, 'bool'), vt = bool ? BOOL : ty;
          if (bool) this.temps[last.a.i].t = BOOL;
          const [p, q] = side ? [last.b, y.b] : [y.b, last.b];
          last.a = { ...last.a, t: vt }; last.b = this.choose(a.cond, this.to(p, vt), this.to(q, vt), vt);
          a.op = 'br'; a.cond = null; a.succ = [b.succ[0]]; b.gone = true; b.into = a; again = true; break;
        }
        if (again) { this.inline(a); break; }
        for (const [b, side] of [[t, 0], [f, 1]]) {
          if (b === a || b.op !== 'if' || b.out.length || b.pred.length !== 1 || edges.has(b.at) || region(a) !== region(b)) continue;
          const other = a.succ[1 - side], k = b.succ.indexOf(other);
          if (k < 0 || b.succ[0] === b.succ[1]) continue;
          // side 0: b runs when a is true
          const go = b.succ[1 - k], when = k === 1 ? b.cond : not(b.cond);
          const x = side === 0 ? a.cond : not(a.cond);
          a.cond = { e: 'bin', op: '&&', a: x, b: when, t: BOOL };
          a.succ = [go, other];
          if (side === 1) { a.cond = not(a.cond); a.succ = [other, go]; }
          b.gone = true; b.into = a; again = true; break;
        }
        if (again) break;
      }
      if (again) continue;
      // Straight lines, so that values can be put where they are used.
      preds();
      for (const a of blocks) {
        const b = a.succ[0];
        if (a.gone || a.succ.length !== 1 || a.op === 'leave' || b === a || b.pred.length !== 1 || edges.has(b.at) || region(a) !== region(b)) continue;
        const out = [...a.out, ...b.out];
        Object.assign(a, { out, op: b.op, cond: b.cond, value: b.value, keys: b.keys, succ: b.succ, end: b.end, liveOut: b.liveOut });
        b.into = a;
        b.gone = true;
        this.inline(a);
        again = true;
        break;
      }
      if (!again) for (const a of blocks) if (!a.gone && !a.tidy) { this.inline(a); a.tidy = true; again = true; }
    }
  }
  choose(c, a, b, t) {
    if (is(t, 'bool')) {
      if (a.e === 'const' && b.e === 'const') return a.v ? (b.v ? a : c) : b.v ? not(c) : a;
      if (b.e === 'const') return b.v ? { e: 'bin', op: '||', a: not(c), b: a, t } : { e: 'bin', op: '&&', a: c, b: a, t };
      if (a.e === 'const') return a.v ? { e: 'bin', op: '||', a: c, b, t } : { e: 'bin', op: '&&', a: not(c), b, t };
    }
    { if (c.e === 'bin' && c.op === '!=' && c.b.e === 'const' && c.b.v === null && samePlace(c.a, a)) return { e: 'bin', op: '??', a, b, t }; }
    return { e: 'cond', c, a, b, t };
  }

  uses() { const n = new Map(); const add = (x) => walk(x, (y) => { if (y.e === 'tmp') n.set(y.i, (n.get(y.i) || 0) + 1); }); for (const b of this.all || []) { for (const s of b.out) for (const x of parts(s)) add(x); if (b.cond) add(b.cond); if (b.value) add(b.value); } return n; }

  // Puts a value that is used once into the place that uses it.
  inline(b) {
    const out = b.out, count = new Map(), defs = new Map(), bump = (m, k, n) => m.set(k, (m.get(k) || 0) + n);
    const add = (x) => walk(x, (y) => { if (y.e === 'tmp') bump(count, y.i, 1); });
    for (let i = 0; i < out.length; i++) if (out[i].s === 'set') out[i] = this.tidySet(out[i]);
    for (const s of out) { if (s.s === 'set' && s.a.e === 'tmp') { bump(defs, s.a.i, 1); add(s.b); if (s.op) bump(count, s.a.i, 1); } else parts(s).forEach(add); }
    if (b.cond) add(b.cond);
    if (b.value) add(b.value);
    const end = () => b.cond || b.value, endKey = () => (b.cond ? 'cond' : 'value');
    const reads = (x, k) => { let n = 0; walk(x, (y) => { if (isVar(y) && varKey(y) === k) n++; }); return n; };
    for (let i = out.length - 1; i >= 0; i--) {
      const d = out[i];
      if (d.s !== 'set' || d.op || !isVar(d.a)) continue;
      const tmp = d.a.e === 'tmp', key = varKey(d.a);
      if (d.a.e === 'arg') continue;
      if (tmp && (defs.get(d.a.i) !== 1 || !this.localTemp(d.a.i, b))) continue;
      // new T[] { ... } filled one by one
      if (d.b.e === 'newarr' && !d.b.init && d.b.dims.length === 1 && d.b.dims[0].e === 'const') {
        const size = Number(d.b.dims[0].v), items = [];
        let k = i + 1, at = -1;
        for (; k < out.length; k++) { const s = out[k]; if (s.s !== 'set' || s.op || s.a.e !== 'index' || s.a.more || !isVar(s.a.a) || varKey(s.a.a) !== key || s.a.b.e !== 'const' || Number(s.a.b.v) <= at || Number(s.a.b.v) >= size || reads(s.b, key)) break; at = Number(s.a.b.v); items[at] = s.b; }
        const n = k - i - 1, later = out.slice(k).some((s) => s.s === 'set' && s.a.e === 'index' && isVar(s.a.a) && varKey(s.a.a) === key);
        if (n && size <= n * 2 + 1 && !later) {
          for (let q = 0; q < size; q++) items[q] ??= this.isValue(d.b.t.e) ? this.to(C(0), d.b.t.e) : C(null, NULL);
          d.b = { ...d.b, init: items };
          out.splice(i + 1, n);
          if (tmp) bump(count, d.a.i, -n);
        }
      }
      const next = out[i + 1] || (end() ? { s: 'end' } : null), atEnd = next?.s === 'end', where = !next ? [] : atEnd ? [end()] : parts(next);
      let n;
      if (tmp) n = count.get(d.a.i) || 0;
      else {
        if (this.exposed.has(d.a.i) || this.pinned.has(d.a.i)) continue;
        n = 0;
        let dead = !b.liveOut?.has(d.a.i), k = i + 1;
        for (; k < out.length; k++) { const s = out[k]; if (s.s === 'set' && !s.op && isVar(s.a) && varKey(s.a) === key) { n += reads(s.b, key); dead = true; break; } for (const x of parts(s)) n += reads(x, key); }
        if (k === out.length && end()) n += reads(end(), key);
        if (!dead) continue;
        if (n === 0 && !pure(d.b)) continue;
      }
      if (n === 0) { if (pure(d.b) || d.b.e === 'field' || (d.b.e === 'newarr' && !d.b.init)) out.splice(i, 1); else out[i] = { s: 'expr', x: d.b }; continue; }
      if (!next) continue;
      if (tmp) {
        // t = x; x = t + 1; use(t)  is  use(x++)
        if (next.s === 'set' && !next.op && next.b.e === 'bin' && /^[+-]$/.test(next.b.op) && next.b.a.e === 'tmp' && next.b.a.i === d.a.i && next.b.b.e === 'const' && Number(next.b.b.v) === 1 && samePlace(next.a, d.b)) {
          out.splice(i, 2, ...(n === 1 ? [{ s: 'set', a: next.a, b: next.b.b, op: next.b.op }] : [{ s: 'set', a: d.a, b: { e: 'inc', op: next.b.op, a: next.a, t: d.a.t } }]));
          count.set(d.a.i, n - 1);
          if (n > 1) i++;
          continue;
        }
        // t = e; v = t; use(t)  is  v = e; use(v)
        if (n >= 2 && next.s === 'set' && !next.op && next.b.e === 'tmp' && next.b.i === d.a.i && isVar(next.a) && next.a.e !== 'tmp' && !(next.a.e === 'loc' && this.exposed.has(next.a.i)) && !this.writtenAfter(b, i + 2, next.a)) {
          next.b = this.to(d.b, next.a.t);
          out.splice(i, 1);
          for (let k = i + 1; k < out.length; k++) replaceTmp(out[k], d.a.i, next.a);
          if (end()) b[endKey()] = subst(end(), d.a.i, next.a);
          continue;
        }
      }
      if (n !== 1) continue;
      if (!tmp) {
        // Names from the source stay, unless the value only passes through.
        const x = end(), lone = atEnd && (isVar(x) || (x.e === 'un' && isVar(x.a)));
        const passes = lone || (atEnd && b.cond && is(d.a.t, 'bool')) || (isVar(d.b) && same(d.a.t, d.b.t)) || (d.b.e === 'newarr' && d.b.init);
        if (!passes || (next.s === 'set' && next.op)) continue;
      }
      let ok = false, blocked = false;
      const hit = (x) => isVar(x) && varKey(x) === key;
      const seek = (x) => {
        if (ok || blocked) return;
        if (hit(x)) { ok = true; return; }
        // The right side of && and || and ?: may not run at all.
        if (x.e === 'cond' || (x.e === 'bin' && /&&|\|\||\?\?/.test(x.op))) {
          seek(x.e === 'cond' ? x.c : x.a);
          if (!ok && !blocked) { const inside = reads(x, key) > 0; if (inside && !pure(d.b)) blocked = true; else if (inside) ok = true; else if (!pure(x)) blocked = true; }
          return;
        }
        each(x, seek);
        if (!ok && !blocked && !harmless(x, d.b)) blocked = true;
      };
      for (const x of where) seek(x);
      if (!ok) continue;
      const by = tmp ? d.b : this.to(d.b, d.a.t);
      if (atEnd) { const k = endKey(), x = end(); b[k] = x.e === 'un' && x.op === '!' && hit(x.a) ? not(by) : subst(x, key, by); if (k === 'value' && b.op === 'ret') b.value = this.to(b.value, this.m.sig.ret); } else replaceTmp(next, key, by);
      out.splice(i, 1);
    }
  }
  // A value handed on to the next block can move only once that block is part of this one.
  localTemp(i, b) { for (let h of this.where[i] || []) { while (h.into) h = h.into; if (h !== b && !h.gone) return false; } return true; }
  writtenAfter(b, from, v) { return b.out.slice(from).some((s) => s.s === 'set' && isVar(s.a) && varKey(s.a) === varKey(v)); }

  graph(live) {
    this.live = live;
    for (const b of live) { b.pred = []; b.extra = []; }
    this.regions = [];
    for (const c of this.body.clauses) {
      let r = this.regions.find((x) => x.from === c.from && x.to === c.to && c.kind === 0 && x.handlers[0].kind === 0);
      if (!r) this.regions.push(r = { from: c.from, to: c.to, handlers: [] });
      r.handlers.push(c);
    }
    for (const r of this.regions) { r.start = live.find((b) => b.at === r.from); r.end = Math.max(r.to, ...r.handlers.map((h) => h.hTo)); for (const h of r.handlers) { h.start = live.find((b) => b.at === h.hFrom); if (r.start && h.start) r.start.extra.push(h.start); if (h.kind === 1) { const f = live.find((b) => b.at === h.tok); if (f && r.start) r.start.extra.push(f); h.filter = f; } } }
    // Largest first, so the outer try opens before the inner one.
    this.regions.sort((a, b) => (b.to - b.from) - (a.to - a.from) || a.handlers[0].hFrom < b.handlers[0].hFrom ? 1 : -1);
    this.regions.sort((a, b) => (b.to - b.from) - (a.to - a.from) || b.handlers[0].hFrom - a.handlers[0].hFrom);
    const next = (b) => [...b.succ, ...b.extra], order = [], seen = new Set();
    const stack = [[live[0], 0]];
    seen.add(live[0]);
    while (stack.length) { const top = stack[stack.length - 1], s = next(top[0])[top[1]++]; if (!s) { order.push(top[0]); stack.pop(); } else if (!seen.has(s)) { seen.add(s); stack.push([s, 0]); } }
    order.reverse().forEach((b, i) => { b.rpo = i; });
    for (const b of order) for (const s of next(b)) s.pred.push(b);
    const idom = new Map([[live[0], live[0]]]);
    for (let again = true; again;) { again = false; for (const b of order.slice(1)) { let d = null; for (const p of b.pred) if (idom.has(p)) { if (!d) d = p; else { let x = p; while (x !== d) { while (x.rpo > d.rpo) x = idom.get(x); while (d.rpo > x.rpo) d = idom.get(d); } } } if (idom.get(b) !== d) { idom.set(b, d); again = true; } } }
    const dom = (a, b) => { while (b.rpo > a.rpo) b = idom.get(b); return a === b; };
    this.loops = new Map();
    for (const b of order) for (const s of next(b)) if (dom(s, b)) {
      const set = this.loops.get(s) || new Set([s]), work = [b];
      while (work.length) { const x = work.pop(); if (!set.has(x)) { set.add(x); work.push(...x.pred); } }
      this.loops.set(s, set);
    }
    // A try inside a loop belongs to it whole, also the parts that leave it.
    for (const [head, set] of this.loops) for (const r of this.regions) if (r.start && set.has(r.start) && (r.start !== head || [...set].some((x) => x.at < r.from || x.at >= r.end))) for (const x of live) if (x.at >= r.from && x.at < r.end) set.add(x);
    this.pdoms = new Map();
    // Blocks reached from several sides stand right after the block that
    // decides about them, so every goto can see its label.
    this.idom = idom;
    this.kidsOf = new Map();
    for (const b of order) { b.merge = new Set(b.pred.filter((p) => p.succ.includes(b) && !dom(b, p))).size > 1; if (b.merge && !this.tiny(b)) { const d = idom.get(b); if (!this.kidsOf.has(d)) this.kidsOf.set(d, []); this.kidsOf.get(d).push(b); } }
  }
  tiny(b) { return b.op === 'ret' && !b.out.length && (!b.value || simple(b.value) || isVar(b.value)); }
  within(b, ctx) { return ctx.every((c) => c.kind === 'switch' || (c.kind === 'loop' ? c.set.has(b) || !c.set.has(this.idom.get(b)) : c.has(b))); }
  // The shared blocks to write after a statement made of the blocks in `set`.
  later(set, ctx, test) { const out = []; for (const x of set) for (const k of this.kidsOf.get(x) || []) if (!this.done.has(k) && test(k) && this.within(k, ctx)) out.push(k); return out.sort((x, y) => x.rpo - y.rpo); }

  // Is this block, outside the loop, also used by code after the loop?
  reached(b, loop) { return b.pred.some((p) => !loop.set.has(p) && !this.done.has(p)); }

  // The block where all ways out of `b` meet again, inside one loop body.
  meet(b, loop) {
    let map = this.pdoms.get(loop);
    if (!map) {
      const nodes = this.live.filter((x) => x.rpo !== undefined && (!loop || loop.has(x))), head = loop && [...this.loops].find(([, s]) => s === loop)[0];
      const succ = (x) => x.succ.filter((s) => s !== head && (!loop || loop.has(s)));
      // Dominators of the graph walked backwards from a common end.
      const end = {}, back = new Map([[end, []]]), idx = new Map(), order = [];
      for (const x of nodes) back.set(x, []);
      for (const x of nodes) { const ss = succ(x); if (!ss.length) back.get(end).push(x); for (const s of ss) back.get(s).push(x); }
      const visit = (root) => { const st = [[root, 0]]; idx.set(root, 0); while (st.length) { const top = st[st.length - 1], s = back.get(top[0])[top[1]++]; if (!s) { order.push(top[0]); st.pop(); } else if (!idx.has(s)) { idx.set(s, 0); st.push([s, 0]); } } };
      const lost = new Set();
      visit(end);
      order.pop();
      // An endless loop never reaches the end.
      for (const x of nodes) if (!idx.has(x)) { lost.add(x); visit(x); }
      order.reverse().forEach((x, i) => idx.set(x, i + 1));
      idx.set(end, 0);
      const pd = new Map([[end, end]]);
      for (let again = true, n = 0; again && n < 200; n++) {
        again = false;
        for (const x of order) {
          const ss = succ(x);
          let d = !ss.length || lost.has(x) ? end : null;
          for (const s of ss) if (pd.has(s)) { if (!d) d = s; else { let y = s; while (y !== d) { while (idx.get(y) > idx.get(d)) y = pd.get(y); while (idx.get(d) > idx.get(y)) d = pd.get(d); } } }
          if (d && pd.get(x) !== d) { pd.set(x, d); again = true; }
        }
      }
      map = new Map([...pd].map(([k, v]) => [k, v === end ? null : v]));
      this.pdoms.set(loop, map);
    }
    return map.get(b) || null;
  }

  // Writes out everything from `b` up to `follow`.
  emit(b, follow, ctx, inside) {
    const out = [];
    // Writes all but the last of `chain`; the last one carries on here.
    const run = (chain, placed) => {
      for (let i = 0; i < chain.length - 1; i++) { this.wait.push(...chain.slice(i + 1), follow); out.push(...this.emit(chain[i], chain[i + 1], ctx, placed(chain[i]))); this.wait.length -= chain.length - i; }
      const last = chain[chain.length - 1] || null;
      inside = !!last && placed(last);
      return last;
    };
    const placeable = (set) => (x) => x !== follow && !this.done.has(x) && !ctx.some((c) => c.head === x || c.exit === x || (c.kind === 'try' && !c.has(x))) && (!x.merge || ((!this.tiny(x) || this.solid.has(x)) && set(this.idom.get(x)) && this.within(x, ctx)));
    for (let guard = 0; b && guard < 100000; guard++) {
      if (b === follow && !inside) return out;
      const top = ctx[ctx.length - 1], loop = ctx.findLast((c) => c.kind === 'loop');
      if (!inside) {
        if (loop && b === loop.head) { out.push({ s: 'continue' }); return out; }
        if (top?.kind !== 'try' && top && b === top.exit) { out.push({ s: 'break' }); return out; }
        const outer = ctx.findLast((c) => c.kind !== 'try');
        if (outer && b === outer.exit) { out.push({ s: 'break' }); return out; }
        // Code after a try must not move into it.
        const cage = ctx.findLast((c) => c.kind === 'try'), out2 = cage && !cage.has(b);
        const tiny = this.tiny(b) && !(out2 && b.value && b.value.e !== 'const');
        if (out2 && !tiny) { if (this.tiny(b)) this.solid.add(b); this.labels.add(b); this.want.add(b); out.push({ s: 'goto', b }); return out; }
        if ((this.wait.includes(b) || b.merge) && !tiny) { this.labels.add(b); this.want.add(b); out.push({ s: 'goto', b }); return out; }
        if (this.done.has(b)) { if (b.op === 'ret' && !b.out.length && (!b.value || simple(b.value) || isVar(b.value))) { out.push({ s: 'return', x: b.value }); return out; } this.labels.add(b); out.push({ s: 'goto', b }); return out; }
      }
      inside = false;
      const body = this.loops.get(b), region = this.regions.find((r) => r.start === b && !this.opened.has(r));
      const isLoop = body && !this.opened.has(body);
      if (region && !(isLoop && [...body].some((x) => x.at < region.from || x.at >= region.end))) {
        this.opened.add(region);
        const inR = (x) => x.at >= region.from && x.at < region.end, votes = new Map();
        for (const x of this.live) if (inR(x)) for (const s of x.succ) if (!inR(s)) votes.set(s, (votes.get(s) || 0) + 1 + (s === follow ? 100 : 0));
        const loopHead = loop?.head, cands = [...votes].filter(([s]) => s !== loopHead && s !== loop?.exit).sort((x, y) => y[1] - x[1] || x[0].at - y[0].at);
        const after = cands.find(([s]) => !(s.op === 'ret' && s.out.length === 0 && cands.length > 1))?.[0] || cands[0]?.[0] || null;
        const c = [...ctx, { kind: 'try', has: inR }], s = { s: 'try', handlers: [] };
        this.wait.push(after);
        s.body = this.emit(b, after, c, true);
        for (const h of region.handlers) {
          if (!h.start) continue;
          const x = { kind: h.kind, t: h.kind === 0 ? this.md.tokenType(h.tok, this.m.ctx) : null, ex: h.ex };
          if (h.filter) x.filter = this.emit(h.filter, null, c, true);
          x.body = this.emit(h.start, after, c, true);
          s.handlers.push(x);
        }
        this.wait.pop();
        out.push(this.mark(b, s));
        const own = new Set(this.live.filter(inR)), more = [...new Set([...own].flatMap((x) => x.succ))].filter((x) => !own.has(x) && x !== after && x !== follow && !this.done.has(x) && (!this.tiny(x) || this.want.has(x)) && this.within(x, ctx) && (!x.merge || own.has(this.idom.get(x)))).sort((x, y) => x.rpo - y.rpo);
        b = run([...(after ? [after] : []), ...more], placeable(inR));
        continue;
      }
      if (isLoop) {
        this.opened.add(body);
        const votes = new Map();
        for (const x of body) for (const s of x.succ) if (!body.has(s)) votes.set(s, (votes.get(s) || 0) + (x === b ? 10 : s === follow ? 5 : 1));
        // Ways out that only return or throw are written where they happen.
        const cands = [...votes].sort((x, y) => (y[0] === follow) - (x[0] === follow) || y[1] - x[1] || y[0].at - x[0].at);
        const exit = cands[0]?.[0] || null;
        this.wait.push(exit);
        const s = { s: 'loop', body: this.emit(b, b, [...ctx, { kind: 'loop', head: b, exit, set: body }], true) };
        this.wait.pop();
        out.push(this.mark(b, s));
        const more = this.later(body, ctx, (x) => !body.has(x) && x !== exit && x !== follow);
        b = run([...(exit ? [exit] : []), ...more], placeable((x) => body.has(x)));
        continue;
      }
      this.done.add(b);
      if (b.out.length || b.op !== 'br') out.push(this.mark(b, { s: 'block', list: [] }), ...b.out);
      else out.push(this.mark(b, { s: 'block', list: [] }));
      if (b.op === 'ret') { out.push({ s: 'return', x: b.value }); return out; }
      if (b.op === 'throw') { out.push({ s: 'throw', x: b.value }); return out; }
      if (b.op === 'endfinally') return out;
      if (b.op === 'endfilter') { out.push({ s: 'return', x: this.to(b.value, BOOL) }); return out; }
      if (b.op === 'if' && b.succ[0] !== b.succ[1]) {
        const set = loop?.set?.has(b) ? loop.set : null;
        let m = this.meet(b, set);
        const own = this.later([b], ctx, (x) => x !== follow);
        if (m && m !== follow && (this.done.has(m) || ctx.some((c) => c.kind === 'try' && !c.has(m)) || (m.merge && !this.tiny(m) && !own.includes(m)))) m = null;
        const chain = [...own.filter((x) => x !== m), ...(m && m !== follow ? [m] : [])], end = chain[0] || follow, [t, f] = b.succ;
        this.wait.push(...chain, follow);
        const yes = this.emit(t, end, ctx), no = this.emit(f, end, ctx);
        this.wait.length -= chain.length + 1;
        out.push({ s: 'if', c: b.cond, a: yes, b: no });
        if (!chain.length) return out;
        b = run(chain, (x) => x !== follow);
        continue;
      }
      if (b.op === 'switch') {
        const set = loop?.set?.has(b) ? loop.set : null;
        let m = this.meet(b, set);
        const all = this.later([b], ctx, (x) => x !== follow);
        if (m && m !== follow && (this.done.has(m) || ctx.some((c) => c.kind === 'try' && !c.has(m)) || (m.merge && !this.tiny(m) && !all.includes(m)))) m = null;
        // Shared cases stay cases; `goto case` reaches them.
        // One that is also reached from code after the switch has to stand there too.
        const above = (x) => { while (this.idom.get(x) !== b && this.idom.get(x) !== x) x = this.idom.get(x); return x; };
        const own = all.filter((x) => x === m || !b.succ.includes(x));
        for (let more = true; more;) { more = false; for (const x of all) if (!own.includes(x) && x.pred.some((p) => p !== b && above(p) !== x && own.includes(above(p)))) { own.push(x); more = true; } }
        own.sort((x, y) => x.rpo - y.rpo);
        const chain = [...own.filter((x) => x !== m), ...(m && m !== follow ? [m] : [])];
        const def = b.succ[b.succ.length - 1], end = chain[0] || follow, c = [...ctx, { kind: 'switch', exit: end }], groups = [], put = (x) => x !== end && !this.done.has(x) && ((all.includes(x) && !chain.includes(x)) || (!x.merge && !this.wait.includes(x)));
        b.succ.slice(0, -1).forEach((s, i) => { if (s === def) return; const g = groups.find((x) => x.to === s); if (g) g.v.push(i); else groups.push({ to: s, v: [i] }); });
        this.wait.push(...chain, follow);
        const enter = (x) => (x === end || !put(x) ? this.emit(x, null, c) : this.emit(x, null, c, !(loop && x === loop.head)));
        const x = { s: 'switch', x: b.cond, keys: b.keys, cases: groups.map((g) => ({ v: g.v, body: enter(g.to) })) };
        if (def !== end) x.cases.push({ v: null, body: enter(def) });
        this.wait.length -= chain.length + 1;
        out.push(x);
        if (!chain.length) return out;
        b = run(chain, (y) => y !== follow);
        continue;
      }
      b = b.succ[0];
    }
    return out;
  }
  mark(b, s) { s.at = b; return s; }

  /* ---------- Tidy up ---------- */

  finish(list) {
    const tidy = (l) => {
      let out = [];
      for (const s of l) {
        if (s.at && this.labels.has(s.at) && !s.named) { s.named = true; out.push({ s: 'label', b: s.at }); }
        if (s.s === 'block') continue;
        for (const k of ['a', 'b']) if (s.s === 'if') s[k] = tidy(s[k]);
        if (s.s === 'loop') s.body = tidy(s.body);
        if (s.s === 'try') { s.body = tidy(s.body); for (const h of s.handlers) { h.body = tidy(h.body); if (h.filter) h.filter = tidy(h.filter); } }
        if (s.s === 'switch') for (const c of s.cases) c.body = tidy(c.body);
        if (s.s === 'if') out.push(...this.tidyIf(s)); else if (s.s === 'loop') out.push(...this.tidyLoop(s, out)); else if (s.s === 'try') out.push(...this.tidyTry(s, out)); else if (s.s === 'set') out.push(this.tidySet(s)); else out.push(s);
      }
      // Nothing after a jump can run.
      const cut = out.findIndex((s, i) => ends(s) && i < out.length - 1 && out[i + 1].s !== 'label');
      if (cut >= 0) { const l2 = out.slice(cut + 1).findIndex((s) => s.s === 'label'); out = [...out.slice(0, cut + 1), ...(l2 < 0 ? [] : out.slice(cut + 1 + l2))]; }
      for (let i = 0; i + 1 < out.length; i++) if (out[i].s === 'goto' && out[i + 1].s === 'label' && out[i + 1].b === out[i].b) out.splice(i--, 1);
      return out;
    };
    list = tidy(list);
    if (list.length && list[list.length - 1].s === 'return' && !list[list.length - 1].x && list[list.length - 2]?.s !== 'label') list.pop();
    list = this.returnValue(list);
    this.fixedPass(list);
    this.dropLabels(list);
    return this.declare(this.foreachPass(list));
  }
  dropLabels(list) {
    const cases = (l, sw) => { for (let i = 0; i < l.length; i++) { const s = l[i], c = s.s === 'goto' && sw?.cases.find((x) => x.body[0]?.s === 'label' && x.body[0].b === s.b); if (c) l[i] = { s: 'gotocase', v: c.v ? c.v[0] : null, sw }; bodies(s).forEach((b) => cases(b, s.s === 'switch' ? s : sw)); } };
    cases(list, null);
    const used = new Set();
    // The same place can have a label outside and one inside a try; each jump
    // takes the nearest one it can see.
    const see = (l, env) => {
      const mine = new Map(env);
      for (const s of l) if (s.s === 'label') { s.alt = (env.get(s.b)?.alt ?? -1) + 1; mine.set(s.b, s); }
      for (const s of l) { if (s.s === 'goto') { s.to = mine.get(s.b); if (s.to) used.add(s.to); } const bs = bodies(s); if (s.s === 'switch') { const all = new Map(mine); for (const b of bs) for (const x of b) if (x.s === 'label') { x.alt = (mine.get(x.b)?.alt ?? -1) + 1; all.set(x.b, x); } for (const b of bs) see(b.filter((x) => x.s !== 'label'), all); } else for (const b of bs) see(b, mine); }
    };
    see(list, new Map());
    const drop = (l) => { for (let i = l.length - 1; i >= 0; i--) { if (l[i].s === 'label' && !used.has(l[i])) l.splice(i, 1); else bodies(l[i]).forEach(drop); } };
    drop(list);
  }

  tidyIf(s) {
    if (!s.a.length && !s.b.length) return pure(s.c) ? [] : [{ s: 'expr', x: s.c }];
    if (!s.a.length) { s.a = s.b; s.b = []; s.c = not(s.c); }
    // Leave early instead of nesting.
    if (s.b.length && ends(s.b[s.b.length - 1]) && !ends(s.a[s.a.length - 1])) { [s.a, s.b] = [s.b, s.a]; s.c = not(s.c); }
    if (s.b.length && ends(s.a[s.a.length - 1])) {
      if (ends(s.b[s.b.length - 1]) && s.b.length < s.a.length && s.b.length === 1) { [s.a, s.b] = [s.b, s.a]; s.c = not(s.c); }
      const rest = s.b;
      s.b = [];
      return [s, ...rest];
    }
    return [s];
  }

  tidyLoop(s, before) {
    const b = s.body, last = b[b.length - 1];
    if (last?.s === 'continue') b.pop();
    const first = b[0], jumps = (l) => l.some((x) => x.s === 'continue' || (x.s !== 'loop' && x.s !== 'while' && x.s !== 'for' && x.s !== 'dowhile' && x.s !== 'foreach' && bodies(x).some(jumps)));
    if (first?.s === 'if' && first.a.length === 1 && first.a[0].s === 'break' && !first.b.length) {
      const w = { s: 'while', c: not(first.c), body: b.slice(1), at: s.at };
      return this.toFor(w, before, jumps);
    }
    const end = b[b.length - 1];
    if (end?.s === 'if' && !end.b.length && end.a.length === 1 && end.a[0].s === 'break' && !jumps(b.slice(0, -1))) return [{ s: 'dowhile', c: not(end.c), body: b.slice(0, -1) }];
    if (end?.s === 'break' && b[b.length - 2]?.s === 'if' && b[b.length - 2].a.length === 1 && b[b.length - 2].a[0].s === 'continue' && !b[b.length - 2].b.length && !jumps(b.slice(0, -2))) return [{ s: 'dowhile', c: b[b.length - 2].c, body: b.slice(0, -2) }];
    return [{ s: 'while', c: C(1, BOOL), body: b }];
  }
  toFor(w, before, jumps) {
    const last = w.body[w.body.length - 1], init = before[before.length - 1];
    if (last?.s === 'set' && isVar(last.a) && last.op && init?.s === 'set' && !init.op && isVar(init.a) && varKey(init.a) === varKey(last.a) && w.body.length > 1 && !jumps(w.body.slice(0, -1))) {
      let inCond = false;
      walk(w.c, (x) => { if (isVar(x) && varKey(x) === varKey(last.a)) inCond = true; });
      if (inCond) { before.pop(); return [{ s: 'for', i: init, c: w.c, step: last, body: w.body.slice(0, -1) }]; }
    }
    return [w];
  }

  tidySet(s) {
    if (s.op) return s;
    if (s.b.e === 'bin' && !s.b.checked && !s.b.user && /^([+\-*/%&|^]|<<|>>)$/.test(s.b.op) && samePlace(s.a, s.b.a)) return { ...s, op: s.b.op, b: s.b.b };
    const c = s.b.e === 'cast' && !s.b.checked && s.b.a.e === 'bin' && !s.b.a.checked && /^([+\-*/%&|^]|<<|>>)$/.test(s.b.a.op) && samePlace(s.a, s.b.a.a) && s.a.t?.n in INTS && INTS[s.a.t.n] < 4 && s.b.a.b.e === 'const' ? s.b.a : null;
    if (!c || (/[/%]/.test(c.op) && !(Number(c.b.v) > 0 && Number(c.b.v) < 128))) return s;
    return { ...s, op: c.op, b: /[<>]/.test(c.op) ? c.b : this.to(c.b, s.a.t) };
  }

  tidyTry(s, before) {
    // catch (E ex) { v = ex; ... }
    for (const h of s.handlers) {
      if (!h.ex) continue;
      const f = h.body[0];
      if (f?.s === 'set' && !f.op && f.b.e === 'tmp' && f.b.i === h.ex.i && isVar(f.a)) { h.v = f.a; h.body.shift(); } else if (f?.s === 'set' && !f.op && f.b.e === 'cast' && f.b.a.e === 'tmp' && f.b.a.i === h.ex.i) h.v = h.ex;
      else { let used = false; seeAll(h.body, (x) => { if (x.e === 'tmp' && x.i === h.ex.i) used = true; }); if (used) h.v = h.ex; }
    }
    const [h] = s.handlers;
    // try { try {} catch {} } finally {}  is one statement
    if (s.handlers.length === 1 && h.kind === 2 && s.body.length === 1 && s.body[0].s === 'try' && s.body[0].handlers.every((x) => x.kind < 2)) return [{ ...s.body[0], handlers: [...s.body[0].handlers, h] }];
    if (s.handlers.length === 1 && h.kind === 2) {
      // using (x = ...) { }
      const prev = before[before.length - 1];
      if (prev?.s === 'set' && !prev.op && prev.a.e === 'loc' && h.body.length === 1) {
        const f = h.body[0], v = varKey(prev.a);
        const dispose = (x) => x?.s === 'expr' && x.x.e === 'call' && x.x.n === 'Dispose' && !x.x.args.length && x.x.a && (isVar(x.x.a) ? varKey(x.x.a) === v : x.x.a.e === 'cast' && isVar(x.x.a.a) && varKey(x.x.a.a) === v);
        if (dispose(f) || (f.s === 'if' && f.a.length === 1 && !f.b.length && dispose(f.a[0]) && f.c.e === 'bin' && f.c.op === '!=' && f.c.b.v === null)) {
          let written = false;
          seeAll(s.body, null, (x) => { if (x.s === 'set' && isVar(x.a) && varKey(x.a) === v) written = true; });
          if (!written) { before.pop(); return [{ s: 'using', v: prev.a, x: prev.b, body: s.body }]; }
        }
      }
      // lock (x) { }
      const enter = (x) => x?.s === 'expr' && x.x.e === 'call' && x.x.n === 'Enter' && x.x.st?.n === 'System.Threading.Monitor', leave = (x) => x?.s === 'expr' && x.x.e === 'call' && x.x.n === 'Exit' && x.x.st?.n === 'System.Threading.Monitor';
      const exit = h.body.length === 1 && (leave(h.body[0]) || (h.body[0].s === 'if' && h.body[0].a.length === 1 && leave(h.body[0].a[0])));
      if (exit && enter(prev)) { before.pop(); return [{ s: 'lock', x: prev.x.args[0], body: s.body }]; }
      if (exit && s.body[0]?.s === 'set' && !s.body[0].op && isVar(s.body[0].a) && enter(s.body[1]) && s.body[1].x.args.length === 2 && isVar(s.body[1].x.args[0]) && varKey(s.body[1].x.args[0]) === varKey(s.body[0].a)) {
        if (prev?.s === 'set' && isVar(prev.a) && s.body[1].x.args[1].a && isVar(s.body[1].x.args[1].a) && varKey(prev.a) === varKey(s.body[1].x.args[1].a)) before.pop();
        return [{ s: 'lock', x: s.body[0].b, body: s.body.slice(2) }];
      }
      if (exit && enter(s.body[0]) && s.body[0].x.args.length === 2) {
        const obj = s.body[0].x.args[0], flag = s.body[0].x.args[1].a;
        if (prev?.s === 'set' && isVar(flag) && isVar(prev.a) && varKey(prev.a) === varKey(flag)) before.pop();
        let x = obj;
        const p2 = before[before.length - 1];
        if (isVar(obj) && p2?.s === 'set' && !p2.op && isVar(p2.a) && varKey(p2.a) === varKey(obj)) { x = p2.b; before.pop(); } else if (obj.e === 'assign') x = obj.b;
        return [{ s: 'lock', x, body: s.body.slice(1) }];
      }
    }
    return [s];
  }

  // fixed (T* p = ...) { }
  fixedPass(l) {
    const pin = (s) => s?.s === 'set' && !s.op && s.a.e === 'loc' && this.pinned.has(s.a.i), none = (s) => s.b.e === 'const' && !s.b.v;
    for (let i = 0; i < l.length; i++) {
      const s = l[i];
      let v = null, x = null;
      if (pin(s) && !none(s)) { v = s.a; x = s.b.e === 'cast' ? s.b.a : s.b; } else if (s.s === 'if' && s.a.length === 1 && s.b.length === 1 && pin(s.a[0]) && pin(s.b[0]) && none(s.a[0]) !== none(s.b[0])) { const y = none(s.a[0]) ? s.b[0] : s.a[0]; v = y.a; x = y.b.e === 'addr' && y.b.a.e === 'index' ? y.b.a.a : y.b; }
      if (!v) { if (pin(s) && none(s)) l.splice(i--, 1); else bodies(s).forEach((b) => this.fixedPass(b)); continue; }
      let e = l.findIndex((y, k) => k > i && pin(y) && y.a.i === v.i);
      if (e < 0) e = l.length;
      // A jump from further down into this part keeps the rest inside too.
      const marks = new Set(l.slice(i + 1, e).filter((y) => y.s === 'label').map((y) => y.b));
      let into = false;
      if (marks.size) seeAll(l.slice(e), null, (y) => { if (y.s === 'goto' && marks.has(y.b)) into = true; });
      if (into) e = l.length;
      const body = l.splice(i + 1, e - i - 1), tail = [];
      while (body.length && body[body.length - 1].s === 'label') tail.unshift(body.pop());
      l.splice(i + 1, 0, ...tail);
      // Older compilers pin the array itself and take the address after it.
      const n = body[0], one = n?.s === 'if' && n.a.length === 1 && n.b.length === 1 && [n.a[0], n.b[0]], q = one && one.every((y) => y.s === 'set' && !y.op && isVar(y.a) && varKey(y.a) === varKey(one[0].a)) && one.find((y) => y.b.e === 'addr' && y.b.a.e === 'index' && isVar(y.b.a.a) && varKey(y.b.a.a) === varKey(v));
      if (v.t.k === 'arr' && q && q.a.t.k === 'ptr') { v = q.a; body.shift(); }
      this.fixedPass(body);
      l[i] = { s: 'fixed', v, x, body };
    }
  }

  // using (e = c.GetEnumerator()) while (e.MoveNext()) { v = e.Current; ... }
  foreachPass(list) {
    // The variable of a foreach is gone after it, so a jump out must not need it.
    const uses = (l, k) => { let n = 0; seeAll(l, (x) => { if (isVar(x) && varKey(x) === k) n++; }); return n; };
    const stays = (w, v) => uses(w.body, varKey(v)) === uses(list, varKey(v));
    const from = (v, src, w) => {
      if (w?.s !== 'while' || src?.e !== 'call' || src.n !== 'GetEnumerator' || src.args.length || !src.a) return null;
      const k = varKey(v), on = (x, n) => x?.a && isVar(x.a) && varKey(x.a) === k && x.n === n;
      if (!(w.c.e === 'call' && on(w.c, 'MoveNext'))) return null;
      const f = w.body[0], cur = f?.s === 'set' && !f.op && isVar(f.a) ? (f.b.e === 'cast' ? f.b.a : f.b) : null;
      if (!(cur?.e === 'field' && on(cur, 'Current'))) return null;
      let other = 0, set = false;
      seeAll(w.body.slice(1), (x) => { if (isVar(x) && varKey(x) === k) other++; }, (x) => { if (x.s === 'set' && isVar(x.a) && varKey(x.a) === varKey(f.a)) set = true; });
      return other || set || !stays(w, f.a) ? null : { s: 'foreach', v: f.a, x: src.a, body: w.body.slice(1) };
    };
    const go = (l) => l.flatMap((s) => {
      for (const b of bodies(s)) { const r = go(b); b.splice(0, b.length, ...r); }
      if (s.s === 'using' && s.body.length === 1) { const f = from(s.v, s.x, s.body[0]); if (f) return [f]; }
      return [s];
    });
    list = go(list);
    const plain = (l) => { for (const s of l) bodies(s).forEach(plain); for (let i = 1; i < l.length; i++) if (l[i].s === 'while' && l[i - 1].s === 'set' && !l[i - 1].op && isVar(l[i - 1].a)) { const f = from(l[i - 1].a, l[i - 1].b, l[i]); if (f) { let later = false; seeAll(l.slice(i + 1), (x) => { if (isVar(x) && varKey(x) === varKey(l[i - 1].a)) later = true; }); if (!later) { l.splice(i - 1, 2, f); i--; } } } };
    plain(list);
    // a = items; for (i = 0; i < a.Length; i++) { v = a[i]; ... }
    const total = new Map();
    seeAll(list, (x) => { if (isVar(x)) total.set(varKey(x), (total.get(varKey(x)) || 0) + 1); });
    const arrays = (l) => {
      for (let i = 0; i < l.length; i++) {
        bodies(l[i]).forEach(arrays);
        const f = l[i], p = l[i - 1], v = f.body?.[0], z = v?.b;
        if (f.s !== 'for' || p?.s !== 'set' || p.op || !isVar(p.a) || v?.s !== 'set' || v.op || v.a.e !== 'loc' || this.exposed.has(v.a.i)) continue;
        const el = z.e === 'cast' ? z.a : z, a = varKey(p.a), k = varKey(f.i.a), on = (x, n) => isVar(x) && varKey(x) === n;
        const len = f.c.e === 'bin' && f.c.op === '<' && on(f.c.a, k) ? f.c.b : null;
        if (!len?.a || !(len.e === 'len' || (len.e === 'field' && len.n === 'Length')) || !on(len.a, a) || el.e !== 'index' || el.more?.length || !on(el.a, a) || !on(el.b, k)) continue;
        if (!(f.i.b.e === 'const' && Number(f.i.b.v) === 0) || f.step.op !== '+' || Number(f.step.b.v) !== 1 || total.get(a) !== 3 || total.get(k) !== 4 || !stays(f, v.a)) continue;
        let set = false;
        seeAll(f.body.slice(1), null, (x) => { if (x.s === 'set' && isVar(x.a) && varKey(x.a) === varKey(v.a)) set = true; });
        if (set) continue;
        l.splice(i - 1, 2, { s: 'foreach', v: v.a, x: p.b, body: f.body.slice(1) });
        i--;
      }
    };
    arrays(list);
    return list;
  }

  // v = x; return v;   is   return x;
  returnValue(list) {
    const reads = new Map();
    const count = () => { reads.clear(); seeAll(list, (x) => { if (isVar(x)) reads.set(varKey(x), (reads.get(varKey(x)) || 0) + 1); }); };
    count();
    const go = (l) => { for (let i = 0; i < l.length; i++) { bodies(l[i]).forEach(go); const r = l[i + 1], s = l[i]; if (s.s === 'set' && !s.op && s.a.e !== 'arg' && isVar(s.a) && r?.s === 'return' && r.x && isVar(r.x) && varKey(r.x) === varKey(s.a) && s.a.t?.k !== 'ref') { l.splice(i, 2, { s: 'return', x: this.to(s.b, this.m.sig.ret) }); } } };
    go(list);
    // if (c) return a; return b;  stays as it is.
    return list;
  }

  // Declares every variable where it is first needed.
  declare(list) {
    const vars = new Map();
    const visit = (l, path) => l.forEach((s, i) => {
      const here = [...path, [l, i]];
      const see = (x) => { if (x.e === 'loc' || x.e === 'tmp') { const k = varKey(x); if (!vars.has(k)) vars.set(k, { x, path: here, first: s }); else { const v = vars.get(k); let n = 0; while (n < v.path.length && n < here.length && v.path[n][0] === here[n][0]) n++; v.path = v.path.slice(0, n); } } };
      for (const x of own(s)) walk(x, see);
      if (/^(using|foreach|fixed)$/.test(s.s)) see(s.v);
      if (s.s === 'try') for (const h of s.handlers) if (h.v) see(h.v);
      if (s.s === 'for') { for (const x of [...parts(s.i), ...parts(s.step), s.c]) walk(x, see); if (isVar(s.i.a)) see(s.i.a); }
      if (s.s === 'set' && isVar(s.a)) see(s.a);
      const bs = bodies(s);
      bs.forEach((b) => visit(b, here));
    });
    visit(list, []);
    const names = new Map(), taken = new Set([...(this.outer || []), ...this.m.params.map((p) => p?.name), ...this.p.memberNames(this.m.type)]), add = [];
    this.names = names;
    const inLoop = (path, n) => path.slice(0, n).some(([l, i]) => /^(while|for|dowhile|foreach)$/.test(l[i].s));
    for (const [k, v] of vars) {
      names.set(k, this.nameFor(v, taken));
      const f = v.first;
      if (/^(using|foreach|fixed)$/.test(f.s) && varKey(f.v) === k) { if (v.path.length && v.path[v.path.length - 1][0][v.path[v.path.length - 1][1]] === f) continue; }
      if (f.s === 'try' && f.handlers.some((h) => h.v && varKey(h.v) === k)) { const only = f.handlers.filter((h) => h.v && varKey(h.v) === k); let n = 0, inside = 0; seeAll(list, (x) => { if (isVar(x) && varKey(x) === k) n++; }, (x) => { if (x.s === 'set' && isVar(x.a) && varKey(x.a) === k) n++; }); for (const h of only) seeAll(h.body, (x) => { if (isVar(x) && varKey(x) === k) inside++; }, (x) => { if (x.s === 'set' && isVar(x.a) && varKey(x.a) === k) inside++; }); if (n === inside) continue; for (const h of only) { const t = this.tmp(h.t, 'ex'); names.set(varKey(t), this.nameFor({ x: t }, taken)); h.body.unshift({ s: 'set', a: h.v, b: t }); h.v = t; } }
      let depth = v.path.length;
      const [l, i] = v.path[depth - 1] || [list, 0], s = l[i];
      const selfRead = (x) => { let hit = false; walk(x, (y) => { if (isVar(y) && varKey(y) === k) hit = true; }); return hit; };
      if (s === f && s?.s === 'set' && !s.op && isVar(s.a) && varKey(s.a) === k && !selfRead(s.b) && s.a.t.k !== 'ref') { s.decl = true; continue; }
      if (s === f && s?.s === 'for' && varKey(s.i.a) === k && !selfRead(s.i.b)) { let after = false; seeAll(l.slice(i + 1), (x) => { if (isVar(x) && varKey(x) === k) after = true; }, (x) => { if (x.s === 'set' && isVar(x.a) && varKey(x.a) === k) after = true; }); if (!after) { s.i.decl = true; continue; } }
      // Its value lives on from one round of a loop to the next.
      while (depth > 1 && inLoop(v.path, depth)) { depth--; if (!inLoop(v.path, depth)) break; }
      const place = v.path[depth - 1] || [list, 0];
      add.push([place[0], place[0][place[1]], v.x]);
    }
    let labels = false;
    seeAll(list, null, (s) => { if (s.s === 'label') labels = true; });
    // Is it always written before it is read? Then it needs no first value.
    const has = (x, k) => { let n = 0; walk(x, (y) => { if (isVar(y) && varKey(y) === k) n++; }); return n; };
    const written = (l, k) => {
      for (const s of l) {
        let any = 0;
        seeAll([s], (x) => { if (isVar(x) && varKey(x) === k) any++; });
        if (!any) { if (ends(s)) return true; continue; }
        const first = s.s === 'for' ? s.i : s;
        if (first.s === 'set' && !first.op && isVar(first.a) && varKey(first.a) === k) return !has(first.b, k);
        const turn = (x) => { // what happens to it first?
          if (x.e === 'refarg' && isVar(x.a) && varKey(x.a) === k) return x.out ? 'out' : 'read';
          if (isVar(x) && varKey(x) === k) return 'read';
          if (x.e === 'bin' && /&&|\|\||\?\?/.test(x.op)) return turn(x.a) || (has(x.b, k) ? 'read' : null);
          let r = null;
          each(x, (y) => { r ??= x.e === 'cond' && y !== x.c && has(y, k) ? 'read' : turn(y); });
          return r;
        };
        if (s.s === 'if') { const t = turn(s.c); return t ? t === 'out' : written(s.a, k) && written(s.b, k); }
        if (/^(expr|set)$/.test(s.s)) return own(s).map(turn).find(Boolean) === 'out';
        return false;
      }
      return false;
    };
    for (const [l, s, x] of add) { const at = Math.max(0, l.indexOf(s)); l.splice(at, 0, { s: 'set', decl: true, a: x, b: x.t.k === 'ref' || (!labels && written(l.slice(at), varKey(x))) ? null : { e: 'default', t: x.t, short: true } }); }
    return list;
  }

  nameFor(v, taken) {
    const t = v.x.t, spec = this.temps[v.x.e === 'tmp' ? v.x.i : -1]?.name;
    const last = (n) => n.split(/[.+/]/).pop().replace(/`\d+$/, '').replace(/[^A-Za-z0-9]/g, '').replace(/^I(?=[A-Z])/, '');
    let base = spec === 'ex' ? 'ex' : v.first?.s === 'for' && v.first.i.a && varKey(v.first.i.a) === varKey(v.x) ? 'i' : is(t, 'bool') ? 'flag' : is(t, 'string') ? 'text' : is(t, 'object') ? 'obj' : is(t, 'char') ? 'c' : t.k === 'arr' ? 'array' : t.k === 'prim' && t.n in INTS ? 'num' : t.k === 'prim' ? 'value' : t.k === 'ptr' ? 'ptr' : t.k === 'ref' ? 'reference' : last(t.n || 'value') || 'value';
    base = base[0].toLowerCase() + base.slice(1);
    if (KEYWORDS.has(base)) base += 'Value';
    if (base === 'i') { for (const n of ['i', 'j', 'k', 'l']) if (!taken.has(n)) { taken.add(n); return n; } base = 'num'; }
    let n = base;
    for (let k = 2; taken.has(n); k++) n = base + k;
    taken.add(n);
    return n;
  }
}

const fitsIn = (v, n) => { const x = Number(v), r = { byte: [0, 255], sbyte: [-128, 127], short: [-32768, 32767], ushort: [0, 65535], char: [0, 65535] }[n]; return !!r && x >= r[0] && x <= r[1]; };
const fail = (m) => { throw new Error(m); };
const ends = (s) => !!s && (/^(return|throw|goto|gotocase|break|continue)$/.test(s.s) || (s.s === 'if' && s.b.length > 0 && ends(s.a[s.a.length - 1]) && ends(s.b[s.b.length - 1])));
const parts = (s) => (s.s === 'set' ? [{ e: 'assign', a: s.a, b: s.b }] : s.s === 'init' ? s.args : s.x ? [s.x] : []);
const own = (s) => (s.s === 'set' ? [s.b ? { e: 'assign', a: s.a, b: s.b } : s.a] : s.s === 'init' ? s.args : /^(if|while|dowhile)$/.test(s.s) ? [s.c] : s.x ? [s.x] : []);
const bodies = (s) => (s.s === 'if' ? [s.a, s.b] : s.s === 'try' ? [s.body, ...s.handlers.flatMap((h) => (h.filter ? [h.filter, h.body] : [h.body]))] : s.s === 'switch' ? s.cases.map((c) => c.body) : s.body ? [s.body] : []);
function seeAll(list, onExpr, onStmt) { for (const s of list) { onStmt?.(s); if (s.s === 'for') { onStmt?.(s.i); onStmt?.(s.step); } if (onExpr) { for (const x of own(s)) walk(x, onExpr); if (s.s === 'for') for (const x of [...own(s.i), ...own(s.step), s.c]) walk(x, onExpr); } bodies(s).forEach((b) => seeAll(b, onExpr, onStmt)); } }
// Replaces a variable, given by its key or by the number of a temporary one.
function subst(x, i, by) {
  const hit = typeof i === 'number' ? (y) => y.e === 'tmp' && y.i === i : (y) => isVar(y) && varKey(y) === i;
  const go = (y) => {
    if (hit(y)) return by;
    const c = { ...y };
    for (const k of kids(y)) c[k] = go(y[k]);
    if (y.e === 'call' && y.a) c.a = go(y.a);
    for (const l of lists(y)) c[l] = y[l].map(go);
    if (y.e === 'assign') c.a = go(y.a);
    return simplify(c);
  };
  return go(x);
}
function replaceTmp(s, i, by) {
  if (s.s === 'set') { if (!isVar(s.a)) s.a = subst(s.a, i, by); s.b = subst(s.b, i, by); } else if (s.x) s.x = subst(s.x, i, by);
  if (s.args) s.args = s.args.map((x) => subst(x, i, by));
}
const samePlace = (a, b) => { if (a.e !== b.e) return false; if (isVar(a)) return varKey(a) === varKey(b); if (a.e === 'field') return a.n === b.n && (a.a ? !!b.a && (samePlace(a.a, b.a)) : !b.a && a.st?.n === b.st?.n); if (a.e === 'index') return !a.more?.length && samePlace(a.a, b.a) && (samePlace(a.b, b.b) || (a.b.e === 'const' && b.b.e === 'const' && a.b.v === b.b.v)); return a.e === 'this' || a.e === 'base'; };
// May `x` run before `moved` although it was written after it?
const harmless = (x, moved) => { if (['const', 'this', 'base', 'typeof', 'sizeof', 'default', 'ftn', 'token', 'tmp', 'loc', 'arg', 'addr', 'cast', 'un', 'bin', 'as', 'is', 'refarg', 'method', 'assign'].includes(x.e)) { if (!isVar(x)) return true; let hit = false; walk(moved, (y) => { if (y.e === 'inc' && isVar(y.a) && varKey(y.a) === varKey(x)) hit = true; if (y.e === 'refarg' && isVar(y.a) && varKey(y.a) === varKey(x)) hit = true; }); return !hit; } return (x.e === 'field' || x.e === 'len' || x.e === 'index') && pure(moved); };

/* ---------- The program: types, members and printing ---------- */

const VIS = ['', 'private', 'private protected', 'internal', 'protected', 'protected internal', 'public'];

export class Decompiler {
  constructor(md) { this.md = md; this.values = new Map(); }

  baseName(row) { const v = this.md.cell('TypeDef', row, 3); if (!(v >>> 2)) return ''; const [t, r] = this.md.decode('TypeDefOrRef', v), x = this.md.type(t, r, this.md.typeCtx(row)); return x.k === 'prim' && x.n === 'object' ? 'System.Object' : x.n; }
  isValueType(row) { return ['System.ValueType', 'System.Enum'].includes(this.baseName(row)); }
  enumOf(t) {
    if (!t.def) return null;
    if (!this.values.has(t.def)) {
      let e = null;
      if (this.baseName(t.def) === 'System.Enum') { e = { names: new Map(), flags: false, under: INT }; for (const f of this.md.fields(t.def)) { const fl = this.md.cell('Field', f, 0); if (!(fl & 0x10)) { e.under = this.md.field(0x04000000 + f).t; continue; } const c = this.md.constant(4, f); if (c && !e.names.has(String(c.v))) e.names.set(String(c.v), this.md.str(this.md.cell('Field', f, 1))); } }
      this.values.set(t.def, e);
    }
    return this.values.get(t.def);
  }
  memberNames(t) { return t.def ? [...this.md.fields(t.def).map((f) => this.md.str(this.md.cell('Field', f, 1))), ...this.md.methods(t.def).map((m) => this.md.str(this.md.cell('MethodDef', m, 3)).replace(/^[gs]et_/, ''))] : []; }

  arrayData(def, tok) {
    const { md } = this, row = tok & 0xffffff;
    if (tok >>> 24 !== 4 || def.dims.some((d) => d.e !== 'const')) return false;
    this.rvas ??= new Map(Array.from({ length: md.N('FieldRVA') }, (_, i) => [md.cell('FieldRVA', i + 1, 1), md.cell('FieldRVA', i + 1, 0)]));
    const at = this.rvas.has(row) ? md.rvaToOff(this.rvas.get(row)) : -1, n = def.dims.reduce((a, d) => a * Number(d.v), 1);
    const t = def.t.e, size = { bool: 1, byte: 1, sbyte: 1, char: 2, short: 2, ushort: 2, int: 4, uint: 4, float: 4, long: 8, ulong: 8, double: 8 }[t.k === 'prim' ? t.n : this.enumOf(t)?.under.n];
    if (at < 0 || !size || n > 1 << 20 || at + n * size > md.bytes.length) return false;
    const v = new DataView(md.bytes.buffer, md.bytes.byteOffset + at, n * size), kind = t.k === 'prim' ? t.n : this.enumOf(t).under.n;
    const read = { bool: (o) => v.getUint8(o), byte: (o) => v.getUint8(o), sbyte: (o) => v.getInt8(o), char: (o) => v.getUint16(o, true), ushort: (o) => v.getUint16(o, true), short: (o) => v.getInt16(o, true), int: (o) => v.getInt32(o, true), uint: (o) => v.getUint32(o, true), float: (o) => v.getFloat32(o, true), double: (o) => v.getFloat64(o, true), long: (o) => v.getBigInt64(o, true), ulong: (o) => v.getBigUint64(o, true) }[kind];
    def.init = Array.from({ length: n }, (_, i) => C(read(i * size), t));
    return true;
  }

  /* Names. Collects the namespaces it uses. */
  short(t) {
    if (!t) return 'object';
    switch (t.k) {
      case 'prim': if (/Ptr$|TypedReference/.test(t.n)) this.use('System', t.n); return t.n;
      case 'arr': { let e = t, tail = ''; while (e.k === 'arr') { tail += `[${','.repeat(e.rank - 1)}]`; e = e.e; } return this.short(e) + tail; }
      case 'ptr': return `${this.short(t.e)}*`;
      case 'ref': return `ref ${this.short(t.e)}`;
      case 'var': return ident(t.n);
      case 'null': return 'object';
      case 'gen': {
        if (t.n === 'System.Nullable`1') return `${this.short(t.args[0])}?`;
        const args = t.args.slice(), segs = t.n.split('+').map((s) => { const m = /`(\d+)$/.exec(s), n = m ? +m[1] : 0; return [s.replace(/`\d+$/, ''), args.splice(0, n)]; });
        const first = this.clsName(segs[0][0]);
        return [[first, segs[0][1]], ...segs.slice(1).map(([s, a]) => [ident(s), a])].map(([s, a]) => s + (a.length ? `<${a.map((x) => this.short(x)).join(', ')}>` : '')).join('.');
      }
      default: { if (this.within && t.n.startsWith(`${this.within}+`)) return t.n.slice(this.within.length + 1).split('+').map((s) => ident(s.replace(/`\d+$/, ''))).join('.'); const [a, ...more] = t.n.split('+'); return [this.clsName(a.replace(/`\d+$/, '')), ...more.map((s) => ident(s.replace(/`\d+$/, '')))].join('.'); }
    }
  }
  clsName(full) {
    const i = full.lastIndexOf('.'), ns = i > 0 ? full.slice(0, i) : '', n = i > 0 ? full.slice(i + 1) : full;
    if (ns && !this.use(ns, n)) return `${ns.split('.').map(ident).join('.')}.${ident(n)}`;
    return ident(n);
  }
  use(ns, n) { this.usings ??= new Set(); this.shorts ??= new Map(); const old = this.shorts.get(n); if (old && old !== ns) return false; if (!old && this.hidden?.has(n)) return false; this.shorts.set(n, ns); this.usings.add(ns); return true; }

  str(s) { return `"${[...s].map((c) => ({ '"': '\\"', '\\': '\\\\', '\n': '\\n', '\r': '\\r', '\t': '\\t', '\0': '\\0' }[c] ?? (c < ' ' || (c >= '\x7f' && c <= '\xa0') || /[\u2028\u2029\ud800-\udfff\u200b-\u200f\u202a-\u202e\ufeff]/.test(c) ? [...Array(c.length)].map((_, i) => `\\u${c.charCodeAt(i).toString(16).padStart(4, '0')}`).join('') : c))).join('')}"`; }

  literal(x) {
    const { v, t } = x;
    if (v === null) return 'null';
    if (typeof v === 'string') return this.str(v);
    if (t.k === 'cls') {
      const e = this.enumOf(t);
      if (e) {
        if (e.names.has(String(v))) return `${this.short(t)}.${ident(e.names.get(String(v)))}`;
        const parts = []; let left = BigInt(v);
        for (const [k, n] of [...e.names].reverse()) { const b = BigInt(k); if (b > 0n && left > 0n && (left & b) === b) { parts.unshift(`${this.short(t)}.${ident(n)}`); left &= ~b; } }
        if (!left && parts.length) return parts.join(' | ');
      }
      return `(${this.short(t)})${v < 0 ? `(${v})` : v}`;
    }
    if (is(t, 'bool')) return v ? 'true' : 'false';
    if (is(t, 'char')) { const c = String.fromCharCode(Number(v)); return c === "'" ? "'\\''" : c === '"' ? "'\"'" : `'${this.str(c).slice(1, -1)}'`; }
    if (is(t, 'double') || is(t, 'float')) { const f = t.n === 'float' ? 'f' : ''; if (Number.isNaN(v)) return `${t.n}.NaN`; if (!Number.isFinite(v)) return `${t.n}.${v > 0 ? 'Positive' : 'Negative'}Infinity`; let s = String(f ? shortFloat(v) : v); if (Object.is(v, -0)) s = '-0'; return `${/[.e]/.test(s) ? s : `${s}.0`}${f}`; }
    const n = Number(v), big = is(t, 'long') ? 'L' : is(t, 'ulong') ? 'uL' : is(t, 'uint') ? 'u' : '';
    if (is(t, 'int') && (n === -2147483648 || n === 2147483647)) return n < 0 ? 'int.MinValue' : 'int.MaxValue';
    if (v === -(2n ** 63n)) return 'long.MinValue';
    return (n >= 0x10000 && UNSIGNED.has(t.n) && !/000$/.test(String(v)) || Math.abs(n) >= 0x10000 && /^-?0x([0-9a-f])*(000|fff)/.test(`0x${Math.abs(n).toString(16)}`) && n > 0 ? `0x${v.toString(16).toUpperCase()}` : String(v)) + big;
  }

  // Prints an expression; `p` is how tightly the place around it binds.
  x(x, p = 0) {
    // C# refuses constants that overflow unless told that this is meant.
    if (!this.loosely && !x.checked && ((x.e === 'bin' && /^([-+*]|<<)$/.test(x.op) && !is(x.t, 'string')) || (x.e === 'cast' && x.t.k === 'prim'))) {
      let plain = true, n = 0;
      walk(x, (y) => { if (++n > 40 || !(['const', 'bin', 'cast', 'un'].includes(y.e)) || (y.e === 'const' && (typeof y.v === 'string' || y.t.k !== 'prim'))) plain = false; });
      if (plain && !(x.e === 'cast' && x.a.e === 'const' && Number(x.a.v) >= 0 && Number(x.a.v) < 128)) { this.loosely = true; try { return `unchecked(${this.x(x)})`; } finally { this.loosely = false; } }
    }
    const M = this.cur, wrap = (s, q) => (q < p ? `(${s})` : s);
    switch (x.e) {
      case 'const': { const s = this.literal(x); return /^-/.test(s) || / \| /.test(s) || s[0] === '(' ? wrap(s, / \| /.test(s) ? 5 : 13) : s; }
      case 'this': return this.self || 'this';
      case 'base': return 'base';
      case 'arg': return ident(M.m.params[x.i]?.name || `arg${x.i}`);
      case 'loc': case 'tmp': return M.names?.get(varKey(x)) || `${x.e}${x.i}`;
      case 'addr': return x.a.e === 'this' ? this.x(x.a) : wrap(`&${this.x(x.a, 13)}`, 13);
      case 'refarg': return `${x.out ? 'out' : 'ref'} ${this.x(x.a)}`;
      case 'deref': if (x.a.e === 'bin' && x.a.op === '+' && x.a.a.t?.k === 'ptr') return `${this.x(x.a.a, 14)}[${this.x(x.a.b)}]`; return wrap(`*${this.x(x.a, 13)}`, 13);
      case 'field': { const n = ident(x.n.split('.').pop()); if (!x.a) return this.sameType(x.st) && !M.names?.has(n) ? n : `${this.short(x.st)}.${n}`; return `${this.recv(x.a, x)}.${n}`; }
      case 'len': return `${this.x(x.a, 14)}.Length`;
      case 'index': return `${this.x(x.a, 14)}[${[x.b, ...(x.more || [])].map((y) => this.x(y)).join(', ')}]`;
      case 'un': return wrap(`${x.op}${this.x(x.a, 13)}`, 13);
      case 'inc': return wrap(`${this.x(x.a, 14)}${x.op}${x.op}`, 14);
      case 'cast': { const s = wrap(`(${this.short(x.t)})${this.x(x.a, 13)}`, 13); return x.checked ? `checked(${s})` : !this.loosely && this.needUnchecked(x) ? `unchecked(${s})` : s; }
      case 'as': return wrap(`${this.x(x.a, 9)} as ${this.short(x.t)}`, 9);
      case 'is': return wrap(`${this.x(x.a, 9)} is ${this.short(x.ty)}`, 9);
      case 'cond': if (x.t?.k === 'prim' && /^(s?byte|u?short)$/.test(x.t.n) && (x.a.e === 'const' || x.b.e === 'const')) return wrap(`(${x.t.n})(${this.x(x.c, 2)} ? ${this.x(x.a, 1)} : ${this.x(x.b, 1)})`, 13); return wrap(`${this.x(x.c, 2)} ? ${this.x(x.a, 1)} : ${this.x(x.b, 1)}`, 1);
      case 'typeof': return `typeof(${this.short(x.ty)})${x.raw ? '.TypeHandle' : ''}`;
      case 'sizeof': return `sizeof(${this.short(x.ty)})`;
      case 'default': return x.short ? this.zero(x.t) : `default(${this.short(x.t)})`;
      case 'method': { const l = this.lambda(x); if (l) return wrap(l, 0.5); return `${x.a ? `${this.x(x.a, 14)}.` : this.sameType(x.st) ? '' : `${this.short(x.st)}.`}${ident(x.n)}${x.m.margs?.length ? `<${x.m.margs.map((t) => this.short(t)).join(', ')}>` : ''}`; }
      case 'ftn': return `&${this.short(x.m.type)}.${ident(x.m.name)}`;
      case 'token': return `/* token 0x${x.tok.toString(16)} */ default(RuntimeFieldHandle)`;
      case 'newarr': {
        let e = x.t.e, tail = '';
        while (e.k === 'arr') { tail += `[${','.repeat(e.rank - 1)}]`; e = e.e; }
        if (x.init && x.dims.length > 1) {
          const nest = (list, dims) => { if (dims.length < 2) return `{ ${list.map((y) => this.x(y)).join(', ')} }`; const n = list.length / Number(dims[0].v); return `{ ${Array.from({ length: Number(dims[0].v) }, (_, i) => nest(list.slice(i * n, i * n + n), dims.slice(1))).join(', ')} }`; };
          return `new ${this.short(e)}[${','.repeat(x.dims.length - 1)}]${tail} ${nest(x.init, x.dims)}`;
        }
        if (x.init) { const s = x.init.map((y) => this.x(y)); return `new ${this.short(e)}[]${tail} { ${s.length > 24 ? wrapList(s, this.indent) : s.join(', ')} }`; }
        return `new ${this.short(e)}[${x.dims.map((d) => this.x(d)).join(', ')}]${tail}`;
      }
      case 'new': return `new ${this.short(x.ty)}(${x.args.map((y) => this.x(y)).join(', ')})`;
      case 'call': {
        const args = x.args.map((y) => this.x(y)).join(', '), g = x.margs?.length ? `<${x.margs.map((t) => this.short(t)).join(', ')}>` : '', name = ident(x.n.split('.').pop());
        if (x.brackets) return `${x.n}[${args}]`;
        if (x.n === 'calli') return `calli(${args})`;
        if (x.a && x.n === 'Invoke' && this.isDelegate(x.a.t)) return `${this.x(x.a, 14)}(${args})`;
        return x.a ? `${this.recv(x.a, x)}.${name}${g}(${args})` : `${x.st && !this.sameType(x.st) ? `${this.short(x.st)}.` : ''}${name}${g}(${args})`;
      }
      case 'assign': return wrap(`${this.x(x.a, 14)} = ${this.x(x.b)}`, 0);
      case 'bin': {
        const q = { '*': 12, '/': 12, '%': 12, '+': 11, '-': 11, '<<': 10, '>>': 10, '<': 9, '>': 9, '<=': 9, '>=': 9, '==': 8, '!=': 8, '&': 7, '^': 6, '|': 5, '&&': 4, '||': 3, '??': 2 }[x.op];
        const out = this.checking;
        if (x.checked) this.checking = true;
        const ref = /^[=!]=$/.test(x.op) && !x.user && !(x.b.e === 'const' && x.b.v === null) && this.hasOwnEquals(x.a) && !(is(x.a.t, 'string') && is(x.b.t, 'string') && x.str);
        const slim = (y, o) => (/^([-+*/%&|^]|[<>]=?|[=!]=)$/.test(x.op) && y.e === 'cast' && widens(y) && (o.e !== 'cast' || !widens(o)) && same(o.t, y.t) && o.e !== 'const' ? y.a : y);
        const mix = (y, n) => (/^([&|^]|<<|>>)$/.test(x.op) && y.e === 'bin' && y.op !== x.op ? 13 : n);
        const s = `${ref ? `(object)${this.x(x.a, 13)}` : this.x(slim(x.a, x.b), mix(slim(x.a, x.b), x.op === '??' ? q + 1 : q))} ${x.op} ${this.x(slim(x.b, x.a), mix(slim(x.b, x.a), q + 1))}`;
        this.checking = out;
        return x.checked && !out ? `checked(${s})` : wrap(s, q);
      }
      default: return `/* ${x.e} */`;
    }
  }
  hasOwnEquals() { return false; }

  // The interface member a private method stands for.
  explicit(row) {
    const { md } = this;
    this.impls ??= new Map(Array.from({ length: md.N('MethodImpl') }, (_, i) => { const [t, r] = md.decode('MethodDefOrRef', md.cell('MethodImpl', i + 1, 1)); return [t === 6 ? r : 0, i + 1]; }));
    const r = this.impls.get(row);
    if (!r || (md.cell('MethodDef', row, 2) & 7) !== 1) return null;
    const [t, d] = md.decode('MethodDefOrRef', md.cell('MethodImpl', r, 2));
    try { return t === 6 ? md.methodDef(d) : md.memberRef(d, md.typeCtx(md.owner.get(row))); } catch { return null; }
  }

  decompiled(row) {
    this.memo ??= new Map();
    let r = this.memo.get(row);
    if (!r) {
      const m = this.md.methodDef(row);
      r = { m, M: { m, names: new Map() }, body: null, error: '' };
      if (m.rva) try { const M = new Method(this, m); r.body = M.decompile(); r.M = M; } catch (e) { r.error = e.message; }
      if (this.memo.size > 40) this.memo.clear();
      this.memo.set(row, r);
    }
    return r;
  }

  // Prints a method the compiler made from a lambda where it is used.
  lambda(x) {
    const f = x.m;
    if (!f.def || !/^<[^>]*>b__/.test(f.name) || f.margs?.length || (this.depth || 0) > 6 || (x.a && !['this', 'loc', 'tmp', 'field'].includes(x.a.e))) return null;
    if (x.a?.e === 'field' && !/<>/.test(x.a.n)) return null;
    const outer = { cur: this.cur, self: this.self, indent: this.indent, inLambda: this.inLambda, checking: this.checking }, self = x.a ? this.x(x.a, 14) : undefined;
    this.depth = (this.depth || 0) + 1;
    try {
      const m = this.md.methodDef(f.def);
      if (m.sig.params.some((t) => t.k === 'ref')) return null;
      const taken = new Set([...(this.cur.names?.values() || []), ...this.cur.m.params.map((p) => p?.name), ...(this.cur.taken || [])]);
      m.params = m.sig.params.map((t, i) => { let n = m.params[i]?.name || `arg${i}`; if (/^</.test(n)) n = `arg${i}`; while (taken.has(n)) n += '_'; return { ...m.params[i], name: n }; });
      const M = new Method(this, m);
      M.outer = taken;
      M.taken = new Set([...taken, ...m.params.map((p) => p.name)]);
      const body = M.decompile();
      if (!body) return null;
      this.cur = M; this.self = self; this.inLambda = true; this.checking = false;
      const head = m.params.length === 1 ? ident(m.params[0].name) : `(${m.params.map((p) => ident(p.name)).join(', ')})`, one = body.length === 1 && body[0];
      let text;
      if (one && one.s === 'return' && one.x) text = `${head} => ${this.x(loose(one.x), 1)}`;
      else if (one && one.s === 'expr' && /^(call|new)$/.test(one.x.e)) text = `${head} => ${this.x(one.x)}`;
      else { const pad = outer.indent || 0, P = '    '.repeat(pad); text = `${head} =>\n${P}{\n${this.stmts(body, pad + 1).map((l) => `${l}\n`).join('')}${P}}`; }
      (this.inlined ??= new Set()).add(f.def);
      return text;
    } catch { return null; } finally { Object.assign(this, outer); this.depth--; }
  }
  needUnchecked(x) { return x.a.e === 'const' && typeof x.a.v !== 'string' && x.t.k === 'prim' && x.t.n in INTS && (x.a.v < 0 ? UNSIGNED.has(x.t.n) || /byte|ushort|char/.test(x.t.n) : Number(x.a.v) >= 2 ** (INTS[x.t.n] * 8 - (UNSIGNED.has(x.t.n) || /^(byte|ushort|char)$/.test(x.t.n) ? 0 : 1))); }
  // Explicit interface members and boxed receivers need a cast first.
  recv(a, x) { const own = x.e === 'call' && x.m?.def && this.explicit(x.m.def); if (own) return `((${this.short(own.type)})${this.x(a, 13)})`; return a.boxed ? `((object)${this.x(a, 13)})` : this.x(a, 14); }
  sameType(t) { return t && this.cur && t.n === this.cur.m.type.n; }
  isDelegate(t) { if (!t) return false; if (t.def) return this.baseName(t.def) === 'System.MulticastDelegate'; return /^System\.(Action|Func|EventHandler|Predicate|Comparison|Converter|AsyncCallback)(`|$)|EventHandler(`\d)?$|Callback$|ThreadStart$/.test(t.n || ''); }
  zero(t) { return is(t, 'bool') ? 'false' : is(t, 'char') ? "'\\0'" : t.k === 'prim' && (t.n in INTS) && !/Ptr/.test(t.n) ? '0' : t.k === 'prim' && /float|double/.test(t.n) ? '0' : t.k === 'arr' || is(t, 'string') || is(t, 'object') || t.k === 'ptr' || (t.k !== 'var' && !t.vt && !(t.def && this.isValueType(t.def)) && t.n !== 'System.Nullable`1') ? 'null' : `default(${this.short(t)})`; }

  stmts(list, pad) {
    const out = [], P = '    '.repeat(pad), M = this.cur, caseOf = (s, v) => this.x(s.keys ? C(s.keys[v], STR) : M.to(C(v), s.x.t)), block = (l) => [`${P}{`, ...this.stmts(l, pad + 1), `${P}}`];
    this.indent = pad;
    const set = (s) => {
      if (s.b?.e === 'const' && is(s.a.t, 'bool')) s = { ...s, b: M.to(s.b, BOOL) };
      if (s.decl) return s.b ? `${this.short(s.a.t)} ${this.x(s.a)} = ${this.x(loose(s.b))}` : `${this.short(s.a.t)} ${this.x(s.a)}`;
      const l = s.a.e === 'this' ? 'this' : this.x(s.a, 14);
      if (s.op && /^[+-]$/.test(s.op) && s.b.e === 'const' && Number(s.b.v) === 1 && s.b.t.k === 'prim' && s.b.t.n in INTS && s.a.t?.k === 'prim' && !is(s.a.t, 'string')) return `${l}${s.op}${s.op}`;
      return `${l} ${s.op || ''}= ${this.x(s.op ? s.b : loose(s.b))}`;
    };
    for (const s of list) {
      this.indent = pad;
      switch (s.s) {
        case 'set': out.push(`${P}${set(s)};`); break;
        case 'expr': out.push(/^(call|new|inc|assign)$/.test(s.x.e) ? `${P}${this.x(s.x)};` : `${P}${this.short(s.x.t)} ${this.unused()} = ${this.x(s.x)};`); break;
        case 'init': break;
        case 'return': out.push(`${P}return${s.x ? ` ${this.x(this.self === undefined || !this.inLambda ? loose(s.x) : s.x)}` : ''};`); break;
        case 'throw': out.push(`${P}throw${s.x ? ` ${this.x(s.x)}` : ''};`); break;
        case 'break': case 'continue': out.push(`${P}${s.s};`); break;
        case 'goto': out.push(`${P}goto IL_${s.b.at.toString(16).padStart(4, '0')}${s.to?.alt ? `_${s.to.alt}` : ''};`); break;
        case 'gotocase': out.push(`${P}goto ${s.v === null ? 'default' : `case ${caseOf(s.sw, s.v)}`};`); break;
        case 'label': out.push(`${P}IL_${s.b.at.toString(16).padStart(4, '0')}${s.alt ? `_${s.alt}` : ''}:${list[list.length - 1] === s ? ';' : ''}`); break;
        case 'if': {
          let cur = s;
          out.push(`${P}if (${this.x(cur.c)})`, ...block(cur.a));
          while (cur.b.length === 1 && cur.b[0].s === 'if') { cur = cur.b[0]; out.push(`${P}else if (${this.x(cur.c)})`, ...block(cur.a)); }
          if (cur.b.length) out.push(`${P}else`, ...block(cur.b));
          break;
        }
        case 'while': out.push(`${P}while (${this.x(s.c)})`, ...block(s.body)); break;
        case 'dowhile': out.push(`${P}do`, ...block(s.body), `${P}while (${this.x(s.c)});`); break;
        case 'for': out.push(`${P}for (${set(s.i)}; ${this.x(s.c)}; ${set(s.step)})`, ...block(s.body)); break;
        case 'foreach': out.push(`${P}foreach (${this.short(s.v.t)} ${this.x(s.v)} in ${this.x(s.x)})`, ...block(s.body)); break;
        case 'fixed': out.push(`${P}fixed (${this.short(s.v.t)} ${this.x(s.v)} = ${this.x(s.x)})`, ...block(s.body)); break;
        case 'using': out.push(`${P}using (${this.short(s.v.t)} ${this.x(s.v)} = ${this.x(s.x)})`, ...block(s.body)); break;
        case 'lock': out.push(`${P}lock (${this.x(s.x)})`, ...block(s.body)); break;
        case 'switch':
          out.push(`${P}switch (${this.x(s.x)})`, `${P}{`);
          for (const c of s.cases) { for (const v of c.v || [null]) out.push(v === null ? `${P}    default:` : `${P}    case ${caseOf(s, v)}:`); out.push(...this.stmts(c.body, pad + 2)); if (!ends(c.body[c.body.length - 1])) out.push(`${P}        break;`); }
          out.push(`${P}}`);
          break;
        case 'try':
          out.push(`${P}try`, ...block(s.body));
          for (const h of s.handlers) out.push(`${P}${h.kind === 2 ? 'finally' : h.kind === 4 ? 'finally // only after an error' : h.kind === 1 ? 'catch // when a condition holds' : `catch${h.t && !(is(h.t, 'object')) ? ` (${this.short(h.t)}${h.v ? ` ${this.x(h.v)}` : ''})` : ''}`}`, ...block(h.filter ? [...h.filter, ...h.body] : h.body));
          break;
        default: out.push(`${P}// ${s.s}`);
      }
    }
    return out;
  }
  unused() { this.spare = (this.spare || 0) + 1; return `unused${this.spare === 1 ? '' : this.spare}`; }

  /* ---------- Members ---------- */

  head(m, name, type) {
    const f = m.flags, st = f & 0x10, iface = this.kind(m.type.def) === 'interface', out = [];
    if (iface) return `${this.ret(m)} ${name}`;
    const explicit = name.includes('.');
    if (!explicit && !(m.name === '.cctor')) out.push(VIS[f & 7]);
    if (st) out.push('static');
    if (f & 0x400) out.push('abstract'); else if (f & 0x40 && !explicit) { if (f & 0x100) out.push(f & 0x20 || this.sealedType ? 'virtual' : 'virtual'); else if (!(f & 0x20)) out.push('override'); else out.push('sealed override'); if (f & 0x20 && f & 0x100) out.pop(); if (this.sealedType && out[out.length - 1] === 'virtual') out.pop(); }
    if (f & 0x2000) out.push('extern');
    if (this.pointers(m) || this.usesPointers(m)) out.push('unsafe');
    if (type) out.push(type);
    return [...out.filter(Boolean), name].join(' ');
  }
  pointers(m) { const has = (t) => t && (t.k === 'ptr' || has(t.e)); return has(m.sig.ret) || m.sig.params.some(has); }
  usesPointers(m) { if (!m.rva || !m.row) return false; const M = this.decompiled(m.row).M; return !!M.locals?.some((t) => t.k === 'ptr') || !!M.temps?.some((t) => t.t?.k === 'ptr'); }
  ret(m) { return this.short(m.sig.ret); }
  params(m) { return m.sig.params.map((t, i) => { const p = m.params[i], out = t.k === 'ref' && ((p?.flags || 0) & 3) === 2; return `${t.k === 'ref' ? `${out ? 'out' : 'ref'} ${this.short(t.e)}` : `${i === m.sig.params.length - 1 && t.k === 'arr' && this.hasAttr(8, p?.row, 'System.ParamArrayAttribute') ? 'params ' : ''}${this.short(t)}`} ${ident(p?.name || `arg${i}`)}${this.fallback(p, t)}`; }).join(', '); }
  fallback(p, t) { if (!p || !(p.flags & 0x1000)) return ''; const c = this.md.constant(8, p.row); return c ? ` = ${c.v === null || (typeof c.v === 'number' && !c.v && t.k !== 'prim' && !this.enumOf(t)) ? (t.vt ? `default(${this.short(t)})` : 'null') : this.literal(C(c.v, this.enumOf(t) || is(t, 'bool') ? t : c.t))}` : ''; }
  attrs(table, row) {
    if (!this.attrMap) { this.attrMap = new Map(); const { md } = this; for (let r = 1; r <= md.N('CustomAttribute'); r++) { const [t, p] = md.decode('HasCustomAttribute', md.cell('CustomAttribute', r, 0)), [ct, cr] = md.decode('CustomAttributeType', md.cell('CustomAttribute', r, 1)); let n = ''; try { n = (ct === 6 ? md.methodDef(cr) : md.memberRef(cr)).type.n; } catch { /* damaged */ } const k = `${t}:${p}`; if (!this.attrMap.has(k)) this.attrMap.set(k, []); this.attrMap.get(k).push(n); } }
    return this.attrMap.get(`${table}:${row}`) || [];
  }
  hasAttr(table, row, name) { return this.attrs(table, row).includes(name); }

  method(row, pad = 0, opts = {}) {
    const { md } = this, m = md.methodDef(row), P = '    '.repeat(pad), out = [];
    this.spare = 0;
    this.self = undefined; this.inLambda = false; this.checking = false;
    const r = this.decompiled(row), { error } = r;
    this.cur = r.M;
    const body = opts.skip ? r.body.slice(opts.skip) : r.body, impl = this.explicit(row);
    const ctor = m.name === '.ctor' || m.name === '.cctor', own = ident(m.type.n.split(/[.+]/).pop().replace(/`\d+$/, ''));
    if (!opts.bodyOnly) {
      const pinv = this.pinvoke(row);
      if (pinv) out.push(P + pinv);
      const g = m.mnames.length ? `<${m.mnames.map(ident).join(', ')}>` : '', dots = m.name.lastIndexOf('.');
      const op = /^op_(.+)$/.exec(m.name), OP = { Addition: '+', Subtraction: '-', Multiply: '*', Division: '/', Modulus: '%', Equality: '==', Inequality: '!=', LessThan: '<', GreaterThan: '>', LessThanOrEqual: '<=', GreaterThanOrEqual: '>=', BitwiseAnd: '&', BitwiseOr: '|', ExclusiveOr: '^', LeftShift: '<<', RightShift: '>>', UnaryNegation: '-', UnaryPlus: '+', LogicalNot: '!', OnesComplement: '~', Increment: '++', Decrement: '--', True: 'true', False: 'false' };
      let name = impl ? `${this.short(impl.type)}.${ident(impl.name)}` : dots > 0 && !ctor ? this.ifaceMember(m.name) : ident(m.name), type = this.ret(m), init = '';
      if (ctor) { name = own; type = ''; const i = body?.find((s) => s.s === 'init'); if (i && (i.args.length || !i.base)) init = ` : ${i.base ? 'base' : 'this'}(${i.args.map((x) => this.x(x)).join(', ')})`; } else if (op && m.flags & 0x800) { if (/plicit$/.test(op[1])) { name = `${op[1].toLowerCase()} operator ${type}`; type = ''; } else if (OP[op[1]]) name = `operator ${OP[op[1]]}`; } else if (m.name === 'Finalize' && !m.sig.params.length && m.flags & 0x40 && !(m.flags & 0x100)) {
        // The compiler wraps a destructor in try and finally { base.Finalize(); }
        const t = body?.length === 1 && body[0].s === 'try' ? body[0].body : body;
        return [`${P}~${own}()`, `${P}{`, ...(t ? this.stmts(t, pad + 1) : []), `${P}}`];
      }
      const head = type && m.type.def && this.kind(m.type.def) === 'interface' ? this.head(m, name) : this.head(m, name, type);
      out.push(`${P}${head}${g}(${this.params(m)})${init}${body || error ? '' : ';'}`);
      if (!body && !error) return out;
    }
    out.push(`${P}{`);
    if (error) out.push(`${P}    // Could not turn this method into C#: ${error}. The IL view shows it.`, ...(ctor || is(m.sig.ret, 'void') ? [] : [`${P}    throw null;`]));
    else out.push(...this.stmts(body, pad + 1));
    out.push(`${P}}`);
    return out;
  }
  ifaceMember(n) { const i = n.lastIndexOf('.'), t = n.slice(0, i); return `${t.replace(/`\d+/g, '')}.${ident(n.slice(i + 1))}`; }
  pinvoke(row) {
    const { md } = this;
    this.pmap ??= new Map(Array.from({ length: md.N('ImplMap') }, (_, i) => [md.decode('MemberForwarded', md.cell('ImplMap', i + 1, 1))[1], i + 1]));
    const r = this.pmap.get(row);
    if (!r) return '';
    this.use('System.Runtime.InteropServices', 'DllImport');
    const f = md.cell('ImplMap', r, 0), entry = md.str(md.cell('ImplMap', r, 2)), extra = [];
    if (entry && entry !== md.str(md.cell('MethodDef', row, 3))) extra.push(`EntryPoint = ${this.str(entry)}`);
    if ((f & 6) === 4) extra.push('CharSet = CharSet.Unicode'); else if ((f & 6) === 6) extra.push('CharSet = CharSet.Auto');
    if (f & 0x40) extra.push('SetLastError = true');
    if ((f & 0x700) === 0x200) extra.push('CallingConvention = CallingConvention.Cdecl');
    return `[DllImport(${[this.str(md.str(md.cell('ModuleRef', md.cell('ImplMap', r, 3), 0))), ...extra].join(', ')})]`;
  }

  kind(row) { if (!row) return 'class'; const f = this.md.cell('TypeDef', row, 0), b = this.baseName(row); return f & 0x20 ? 'interface' : b === 'System.Enum' ? 'enum' : b === 'System.ValueType' ? 'struct' : b === 'System.MulticastDelegate' ? 'delegate' : 'class'; }

  typeBody(row, pad) {
    const { md } = this, P = '    '.repeat(pad), f = md.cell('TypeDef', row, 0), kind = this.kind(row), t = md.typeDef(row), out = [];
    const nested = md.nested.has(row), vis = nested ? ['private', 'public', 'private', 'protected', 'internal', 'internal', 'protected internal'][(f & 7) - 1] || 'internal' : f & 7 ? 'public' : 'internal';
    const outerGen = nested ? (md.generics.get(`2:${md.nested.get(row)}`) || []).length : 0, gen = (md.generics.get(`2:${row}`) || []).slice(outerGen), name = ident(t.n.split(/[.+]/).pop().replace(/`\d+$/, '')) + (gen.length ? `<${gen.map(ident).join(', ')}>` : '');
    const st = f & 0x80 && f & 0x100 && kind === 'class', ctx = md.typeCtx(row);
    if (f & 0x2000) { this.use('System', 'Serializable'); out.push(`${P}[Serializable]`); }
    if (kind === 'enum') {
      const e = this.enumOf(t);
      if (this.hasAttr(2, row, 'System.FlagsAttribute')) { this.use('System', 'Flags'); out.push(`${P}[Flags]`); }
      out.push(`${P}${vis} enum ${name}${is(e.under, 'int') ? '' : ` : ${this.short(e.under)}`}`, `${P}{`);
      for (const x of md.fields(row)) { const c = md.constant(4, x); if (c) out.push(`${P}    ${ident(md.str(md.cell('Field', x, 1)))} = ${c.v},`); }
      return [...out, `${P}}`];
    }
    if (kind === 'delegate') { const inv = md.methods(row).find((m) => md.str(md.cell('MethodDef', m, 3)) === 'Invoke'); if (inv) { const m = md.methodDef(inv); return [...out, `${P}${vis} delegate ${this.ret(m)} ${name}(${this.params(m)});`]; } }
    const bases = [], bn = md.cell('TypeDef', row, 3);
    if (kind === 'class' && bn >>> 2) { const [bt, br] = md.decode('TypeDefOrRef', bn), b = md.type(bt, br, ctx); if (!is(b, 'object')) bases.push(this.short(b)); }
    for (let r = 1; r <= md.N('InterfaceImpl'); r++) if (md.cell('InterfaceImpl', r, 0) === row) { const [it, ir] = md.decode('TypeDefOrRef', md.cell('InterfaceImpl', r, 1)); bases.push(this.short(md.type(it, ir, ctx))); }
    this.sealedType = !!(f & 0x100);
    out.push(`${P}${vis} ${st ? 'static ' : kind === 'class' && f & 0x80 ? 'abstract ' : kind === 'class' && f & 0x100 ? 'sealed ' : ''}${kind} ${name}${bases.length ? ` : ${bases.join(', ')}` : ''}${this.constraints(row)}`, `${P}{`);
    const later = [], start = out.length, gap = () => { if (out.length > start && out[out.length - 1] !== '') out.push(''); }, used = new Set(), hide = new Set();

    // Properties and events first, to know which fields belong to them.
    const props = [], sem = new Map(), owned = (map, table, r) => { for (let i = 1; i <= md.N(map); i++) if (md.cell(map, i, 0) === r) { const a = md.cell(map, i, 1), b = i < md.N(map) ? md.cell(map, i + 1, 1) : md.N(table) + 1; return Array.from({ length: b - a }, (_, k) => a + k); } return []; };
    if (!this.semantics) { this.semantics = []; for (let r = 1; r <= md.N('MethodSemantics'); r++) { const [tt, tr] = md.decode('HasSemantics', md.cell('MethodSemantics', r, 2)); this.semantics.push([`${tt}:${tr}`, md.cell('MethodSemantics', r, 0), md.cell('MethodSemantics', r, 1)]); } }
    const wanted = new Set([...owned('PropertyMap', 'Property', row).map((r) => `23:${r}`), ...owned('EventMap', 'Event', row).map((r) => `20:${r}`)]);
    for (const [k, what, m] of this.semantics) if (wanted.has(k)) { if (!sem.has(k)) sem.set(k, {}); sem.get(k)[{ 1: 'set', 2: 'get', 8: 'add', 16: 'remove' }[what] || 'other'] = m; }
    const fieldNames = new Map(md.fields(row).map((x) => [md.str(md.cell('Field', x, 1)), x]));
    for (const r of owned('EventMap', 'Event', row)) { const n = md.str(md.cell('Event', r, 1)), s = sem.get(`20:${r}`); if (!s?.add) continue; props.push({ ev: true, n, s }); for (const m of Object.values(s)) used.add(m); if (fieldNames.has(n)) hide.add(fieldNames.get(n)); }
    for (const r of owned('PropertyMap', 'Property', row)) { const n = md.str(md.cell('Property', r, 1)), s = sem.get(`23:${r}`); if (!s || !(s.get || s.set)) continue; const auto = fieldNames.get(`<${n}>k__BackingField`); props.push({ n, s, auto }); for (const m of Object.values(s)) used.add(m); if (auto) hide.add(auto); }

    const init = this.fieldValues(row, kind, f);
    for (const x of md.fields(row)) {
      if (hide.has(x) || /CachedAnonymousMethodDelegate/.test(md.str(md.cell('Field', x, 1)))) continue;
      const fl = md.cell('Field', x, 0), fd = md.field(0x04000000 + x), c = fl & 0x40 ? md.constant(4, x) : null;
      out.push(`${P}    ${VIS[fl & 7] || 'private'} ${c ? 'const ' : `${fl & 0x10 ? 'static ' : ''}${fl & 0x20 ? 'readonly ' : ''}`}${fd.t.k === 'ptr' ? 'unsafe ' : ''}${this.short(fd.t)} ${ident(fd.name)}${c ? ` = ${this.literal(C(c.v, this.enumOf(fd.t) || is(fd.t, 'bool') || is(fd.t, 'char') ? fd.t : c.t))}` : init.text.has(x) ? ` = ${init.text.get(x)}` : ''};`);
    }
    for (const p of props) {
      gap();
      const main = md.methodDef(p.s.get || p.s.set || p.s.add), t2 = p.ev ? main.sig.params[0] : p.s.get ? main.sig.ret : main.sig.params[main.sig.params.length - 1];
      const both = [p.s.get, p.s.set].filter(Boolean).map((m) => md.methodDef(m)), rank = (m) => [0, 1, 2, 3, 3, 5, 6][m.flags & 7], top = p.ev ? main : both.reduce((a, b) => (rank(b) > rank(a) ? b : a));
      const idx = p.ev ? [] : main.sig.params.slice(0, p.s.get ? undefined : -1), dots = p.n.lastIndexOf('.');
      const imp = this.explicit(main.row), nm = idx.length ? `${imp ? `${this.short(imp.type)}.` : ''}this[${this.params({ ...main, sig: { ...main.sig, params: idx } })}]` : imp ? `${this.short(imp.type)}.${ident(imp.name.replace(/^(get|set|add|remove)_/, ''))}` : dots > 0 ? this.ifaceMember(p.n) : ident(p.n);
      const iface = kind === 'interface', head = iface ? `${p.ev ? 'event ' : ''}${this.short(t2)} ${nm}` : this.head({ ...top, name: p.n }, nm, `${p.ev ? 'event ' : ''}${this.short(t2)}`);
      if (p.ev && (iface || fieldNames.has(p.n) || !main.rva)) { out.push(`${P}    ${head};`); continue; }
      const vis1 = (m) => (rank(m) < rank(top) ? `${VIS[m.flags & 7]} ` : '');
      if (iface || p.auto || !main.rva) { out.push(`${P}    ${head} { ${p.s.get ? `${vis1(both[0])}get; ` : p.auto ? 'get; ' : ''}${p.s.set ? `${vis1(both[both.length - 1])}set; ` : ''}}`); continue; }
      out.push(`${P}    ${head}`, `${P}    {`);
      for (const k of p.ev ? ['add', 'remove'] : ['get', 'set']) if (p.s[k]) { const m = md.methodDef(p.s[k]); out.push(`${P}        ${p.ev ? '' : vis1(m)}${k}`, ...this.method(p.s[k], pad + 2, { bodyOnly: true })); }
      out.push(`${P}    }`);
    }
    for (const m of md.methods(row)) {
      if (used.has(m)) continue;
      const d = md.methodDef(m);
      if (/^\.cc?tor$/.test(d.name)) { // an empty constructor is implied
        const r = this.decompiled(m), left = r.body?.slice(init.skip.get(m) || 0);
        if (d.name === '.cctor' && init.skip.has(m) && left && !left.length) continue;
        const lone = md.methods(row).filter((x) => md.str(md.cell('MethodDef', x, 3)) === '.ctor').length === 1;
        if (d.name === '.ctor' && lone && kind === 'class' && !d.sig.params.length && (d.flags & 7) === (f & 0x80 ? 4 : 6) && left?.length === 1 && left[0].s === 'init' && !left[0].args.length) continue;
      }
      gap();
      later.push([m, out.length]);
      out.push(...this.method(m, pad + 1, { skip: init.skip.get(m) || 0 }));
      later[later.length - 1].push(out.length);
    }
    for (const [n, o] of md.nested) if (o === row && !(this.hideGenerated && /^<PrivateImpl/.test(t.n))) { gap(); const keep = this.sealedType; out.push(...this.typeBody(n, pad + 1)); this.sealedType = keep; }
    // Lambdas already stand where they are used.
    for (const [m, a, b] of later.reverse()) if (this.inlined?.has(m)) out.splice(a, b - a + (out[b] === '' ? 1 : 0));
    if (nested && /^<>c$/.test(md.str(md.cell('TypeDef', row, 1))) && later.every(([m]) => this.inlined?.has(m) || /ctor$/.test(md.str(md.cell('MethodDef', m, 3))))) return [];
    while (out[out.length - 1] === '') out.pop();
    return [...out, `${P}}`];
  }
  // Values given to fields where they are declared.
  fieldValues(row, kind, flags) {
    const { md } = this, text = new Map(), skip = new Map(), rows = new Map(md.fields(row).map((x) => [md.str(md.cell('Field', x, 1)), x])), t = md.typeDef(row);
    const free = (x) => { let ok = true; walk(x, (y) => { if (['loc', 'tmp', 'arg', 'this', 'token'].includes(y.e) || (y.e === 'method' && /^</.test(y.n) && y.a)) ok = false; }); return ok; };
    const list = (m, inst) => {
      const r = this.decompiled(m), vals = [];
      if (!r.body) return null;
      this.cur = r.M; this.self = undefined; this.indent = 2;
      for (const s of r.body) {
        if (s.s !== 'set' || s.op || s.decl || s.a.e !== 'field' || s.a.prop || (inst ? s.a.a?.e !== 'this' : s.a.a || s.a.st.n !== t.n) || !rows.has(s.a.n) || !free(s.b)) break;
        vals.push([rows.get(s.a.n), this.x(loose(s.b))]);
      }
      return { vals, r };
    };
    const ctors = md.methods(row).filter((m) => md.str(md.cell('MethodDef', m, 3)) === '.ctor'), cctor = md.methods(row).find((m) => md.str(md.cell('MethodDef', m, 3)) === '.cctor');
    if (cctor && flags & 0x100000) { const l = list(cctor, false); if (l && l.vals.length === l.r.body.length && new Set(l.vals.map((v) => v[0])).size === l.vals.length) { l.vals.forEach(([x, v]) => text.set(x, v)); skip.set(cctor, l.vals.length); } }
    if (kind === 'class' && ctors.length) {
      const all = ctors.map((m) => [m, list(m, true)]).filter(([, l]) => !(l?.r.body.find((s) => s.s === 'init')?.base === false));
      const n = all.length && all.every(([, l]) => l && l.vals.length && l.r.body[l.vals.length]?.s === 'init' && JSON.stringify(l.vals) === JSON.stringify(all[0][1].vals)) ? all[0][1].vals.length : 0;
      if (n) { all[0][1].vals.forEach(([x, v]) => text.set(x, v)); all.forEach(([m]) => skip.set(m, n)); }
    }
    return { text, skip };
  }
  constraints(row) {
    const { md } = this; let out = '';
    for (let r = 1; r <= md.N('GenericParam'); r++) {
      const [t, o] = md.decode('TypeOrMethodDef', md.cell('GenericParam', r, 2));
      if (t !== 2 || o !== row) continue;
      const f = md.cell('GenericParam', r, 1), list = [];
      if (f & 4) list.push('class'); if (f & 8) list.push('struct');
      for (let c = 1; c <= md.N('GenericParamConstraint'); c++) if (md.cell('GenericParamConstraint', c, 0) === r) { const [ct, cr] = md.decode('TypeDefOrRef', md.cell('GenericParamConstraint', c, 1)), x = md.type(ct, cr, md.typeCtx(row)); if (x.n !== 'System.ValueType') list.push(this.short(x)); }
      if (f & 16 && !(f & 8)) list.push('new()');
      if (list.length) out += ` where ${ident(md.str(md.cell('GenericParam', r, 3)))} : ${list.join(', ')}`;
    }
    return out;
  }

  // The whole source of one type, with its using lines.
  type(row) {
    this.usings = new Set();
    this.shorts = new Map();
    this.within = this.md.typeDef(row).n;
    this.inlined = new Set();
    this.hidden = new Set(this.memberNames({ def: row }));
    const t = this.md.typeDef(row), i = t.n.split('+')[0].lastIndexOf('.'), ns = i > 0 ? t.n.slice(0, i) : '';
    const body = this.typeBody(row, ns ? 1 : 0), use = [...this.usings].filter((n) => n !== ns).sort((a, b) => /^System/.test(b) - /^System/.test(a) || (a < b ? -1 : 1));
    return [...use.map((n) => `using ${n.split('.').map(ident).join('.')};`), ...(use.length ? [''] : []), ...(ns ? [`namespace ${ns.split('.').map(ident).join('.')}`, '{', ...body, '}'] : body)].join('\n');
  }
}

// Casts C# makes by itself.
const widens = (x) => !x.checked && x.t.k === 'prim' && x.a.t?.k === 'prim' && x.a.e !== 'const' && ((is(x.t, 'long') && /^(int|uint|short|ushort|byte|sbyte|char)$/.test(x.a.t.n)) || (is(x.t, 'double') && /^(int|uint|short|ushort|byte|sbyte|char|long|float)$/.test(x.a.t.n)));
const loose = (x) => (x?.e === 'cast' && widens(x) ? x.a : x);

function wrapList(s, pad) { const P = '    '.repeat((pad || 0) + 1), out = []; for (let i = 0; i < s.length; i += 16) out.push(P + s.slice(i, i + 16).join(', ')); return `\n${out.join(',\n')}\n${'    '.repeat(pad || 0)}`; }
function shortFloat(v) { for (let p = 1; p < 10; p++) { const s = Number(v.toPrecision(p)); if (Math.fround(s) === v) return s; } return v; }

// For the structure check in test/netaudit.mjs.
export { Method, bodies, own, walk, isVar, varKey };
