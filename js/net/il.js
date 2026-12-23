// .NET: signatures, method bodies and the IL listing (ECMA-335 II.23 and III).
import { compressed } from '../dotnet.js';

// Every opcode as "name" or "name:operand". Operands: b/B signed/unsigned
// byte, i int32, l int64, f/d float, t token, s string, j/J short/long
// branch, S switch, v/V variable number of one or two bytes.
const ONE = `nop break ldarg.0 ldarg.1 ldarg.2 ldarg.3 ldloc.0 ldloc.1 ldloc.2 ldloc.3 stloc.0 stloc.1 stloc.2 stloc.3 ldarg:v ldarga:v starg:v ldloc:v ldloca:v stloc:v ldnull ldc.i4.m1 ldc.i4.0 ldc.i4.1 ldc.i4.2 ldc.i4.3 ldc.i4.4 ldc.i4.5 ldc.i4.6 ldc.i4.7 ldc.i4.8 ldc.i4:b ldc.i4:i ldc.i8:l ldc.r4:f ldc.r8:d - dup pop jmp:t call:t calli:t ret br:j brfalse:j brtrue:j beq:j bge:j bgt:j ble:j blt:j bne.un:j bge.un:j bgt.un:j ble.un:j blt.un:j br:J brfalse:J brtrue:J beq:J bge:J bgt:J ble:J blt:J bne.un:J bge.un:J bgt.un:J ble.un:J blt.un:J switch:S ldind.i1 ldind.u1 ldind.i2 ldind.u2 ldind.i4 ldind.u4 ldind.i8 ldind.i ldind.r4 ldind.r8 ldind.ref stind.ref stind.i1 stind.i2 stind.i4 stind.i8 stind.r4 stind.r8 add sub mul div div.un rem rem.un and or xor shl shr shr.un neg not conv.i1 conv.i2 conv.i4 conv.i8 conv.r4 conv.r8 conv.u4 conv.u8 callvirt:t cpobj:t ldobj:t ldstr:s newobj:t castclass:t isinst:t conv.r.un - - unbox:t throw ldfld:t ldflda:t stfld:t ldsfld:t ldsflda:t stsfld:t stobj:t conv.ovf.i1.un conv.ovf.i2.un conv.ovf.i4.un conv.ovf.i8.un conv.ovf.u1.un conv.ovf.u2.un conv.ovf.u4.un conv.ovf.u8.un conv.ovf.i.un conv.ovf.u.un box:t newarr:t ldlen ldelema:t ldelem.i1 ldelem.u1 ldelem.i2 ldelem.u2 ldelem.i4 ldelem.u4 ldelem.i8 ldelem.i ldelem.r4 ldelem.r8 ldelem.ref stelem.i stelem.i1 stelem.i2 stelem.i4 stelem.i8 stelem.r4 stelem.r8 stelem.ref ldelem:t stelem:t unbox.any:t - - - - - - - - - - - - - conv.ovf.i1 conv.ovf.u1 conv.ovf.i2 conv.ovf.u2 conv.ovf.i4 conv.ovf.u4 conv.ovf.i8 conv.ovf.u8 - - - - - - - refanyval:t ckfinite - - mkrefany:t - - - - - - - - - ldtoken:t conv.u2 conv.u1 conv.i conv.ovf.i conv.ovf.u add.ovf add.ovf.un mul.ovf mul.ovf.un sub.ovf sub.ovf.un endfinally leave:J leave:j stind.i conv.u`.split(' ');
const TWO = `arglist ceq cgt cgt.un clt clt.un ldftn:t ldvirtftn:t - ldarg:V ldarga:V starg:V ldloc:V ldloca:V stloc:V localloc - endfilter unaligned.:B volatile. tail. initobj:t constrained.:t cpblk initblk no.:B rethrow - sizeof:t refanytype readonly.`.split(' ');
if (ONE.length !== 0xe1) throw new Error(`opcode table: ${ONE.length}`);

export const T = (n) => ({ k: 'prim', n });
const PRIM = { 1: 'void', 2: 'bool', 3: 'char', 4: 'sbyte', 5: 'byte', 6: 'short', 7: 'ushort', 8: 'int', 9: 'uint', 10: 'long', 11: 'ulong', 12: 'float', 13: 'double', 14: 'string', 22: 'TypedReference', 24: 'IntPtr', 25: 'UIntPtr', 28: 'object' };
const SYSTEM = { 'System.Void': 'void', 'System.Boolean': 'bool', 'System.Char': 'char', 'System.SByte': 'sbyte', 'System.Byte': 'byte', 'System.Int16': 'short', 'System.UInt16': 'ushort', 'System.Int32': 'int', 'System.UInt32': 'uint', 'System.Int64': 'long', 'System.UInt64': 'ulong', 'System.Single': 'float', 'System.Double': 'double', 'System.String': 'string', 'System.Object': 'object', 'System.IntPtr': 'IntPtr', 'System.UIntPtr': 'UIntPtr' };

// Reads names, types and signatures out of the metadata tables.
export class Metadata {
  constructor(md) {
    Object.assign(this, md);
    this.owner = new Map();
    this.fieldOwner = new Map();
    this.nested = new Map();
    this.generics = new Map();
    const n = this.N('TypeDef');
    for (let r = 1; r <= n; r++) {
      const m1 = r < n ? this.cell('TypeDef', r + 1, 5) : this.N('MethodDef') + 1, f1 = r < n ? this.cell('TypeDef', r + 1, 4) : this.N('Field') + 1;
      for (let m = this.cell('TypeDef', r, 5); m && m < m1; m++) this.owner.set(m, r);
      for (let f = this.cell('TypeDef', r, 4); f && f < f1; f++) this.fieldOwner.set(f, r);
    }
    for (let r = 1; r <= this.N('NestedClass'); r++) this.nested.set(this.cell('NestedClass', r, 0), this.cell('NestedClass', r, 1));
    for (let r = 1; r <= this.N('GenericParam'); r++) {
      const [t, row] = this.decode('TypeOrMethodDef', this.cell('GenericParam', r, 2)), key = `${t}:${row}`;
      if (!this.generics.has(key)) this.generics.set(key, []);
      this.generics.get(key)[this.cell('GenericParam', r, 0)] = this.str(this.cell('GenericParam', r, 3));
    }
    this.cache = new Map();
  }

  fields(type) { return [...range(this.cell('TypeDef', type, 4), type < this.N('TypeDef') ? this.cell('TypeDef', type + 1, 4) : this.N('Field') + 1)]; }
  methods(type) { return [...range(this.cell('TypeDef', type, 5), type < this.N('TypeDef') ? this.cell('TypeDef', type + 1, 5) : this.N('MethodDef') + 1)]; }

  typeDef(row) {
    const outer = this.nested.get(row), name = this.str(this.cell('TypeDef', row, 1)), ns = this.str(this.cell('TypeDef', row, 2));
    const parent = outer && outer !== row ? this.typeDef(outer) : null;
    return { k: 'cls', n: parent ? `${parent.n}+${name}` : ns ? `${ns}.${name}` : name, def: row };
  }

  typeRef(row, depth = 0) {
    const name = this.str(this.cell('TypeRef', row, 1)), ns = this.str(this.cell('TypeRef', row, 2)), [t, r] = this.decode('ResolutionScope', this.cell('TypeRef', row, 0));
    const n = t === 1 && depth < 8 ? `${this.typeRef(r, depth + 1).n}+${name}` : ns ? `${ns}.${name}` : name;
    return SYSTEM[n] ? T(SYSTEM[n]) : { k: 'cls', n };
  }

  // A type from a token's table and row.
  type(table, row, ctx) {
    if (table === 1) return this.typeRef(row);
    if (table === 2) return this.typeDef(row);
    if (table === 0x1b) { const b = this.blobAt(this.cell('TypeSpec', row, 0)); if (b) return this.sig(b, ctx).type(); }
    return T('object');
  }

  sig(blob, ctx) {
    const md = this;
    let p = 0, depth = 0;
    const num = () => { if (p >= blob.length) throw new Error('Damaged signature'); const [v, n] = compressed(blob, p); p += n; return v; };
    const coded = () => { const v = num(); return md.type([2, 1, 0x1b][v & 3], v >>> 2, ctx); };
    const type = () => {
      if (++depth > 64) throw new Error('Damaged signature');
      try {
        const e = num();
        if (PRIM[e]) return T(PRIM[e]);
        switch (e) {
          case 0x0f: return { k: 'ptr', e: type() };
          case 0x10: return { k: 'ref', e: type() };
          case 0x11: { const t = coded(); return t.k === 'cls' ? { ...t, vt: true } : t; }
          case 0x12: return coded();
          case 0x13: { const i = num(); return ctx?.targs?.[i] || { k: 'var', n: ctx?.tnames?.[i] || `T${i}` }; }
          case 0x1e: { const i = num(); return ctx?.margs?.[i] || { k: 'var', n: ctx?.mnames?.[i] || `M${i}` }; }
          case 0x14: { const el = type(), rank = num(); for (let n = num(); n > 0; n--) num(); for (let n = num(); n > 0; n--) num(); return { k: 'arr', e: el, rank }; }
          case 0x15: { const how = num(), base = coded(); const args = []; for (let n = num(); n > 0; n--) args.push(type()); return { k: 'gen', n: base.n, def: base.def, base, args, vt: how === 0x11 }; }
          case 0x1b: method(); return T('IntPtr');
          case 0x1d: return { k: 'arr', e: type(), rank: 1 };
          case 0x1f: case 0x20: num(); return type();
          case 0x41: return type();
          case 0x45: return { ...type(), pinned: true };
          default: throw new Error(`Unknown type 0x${e.toString(16)}`);
        }
      } finally { depth--; }
    };
    const method = () => {
      const cc = blob[p++], gen = cc & 0x10 ? num() : 0, n = num(), ret = type(), params = [];
      for (let i = 0; i < n; i++) { if (blob[p] === 0x41) p++; params.push(type()); }
      return { hasThis: !!(cc & 0x20), kind: cc & 15, gen, ret, params };
    };
    return { type, method, field: () => { p++; return type(); }, locals: () => { p++; const out = []; for (let n = num(); n > 0; n--) out.push(type()); return out; }, list: () => { p++; const out = []; for (let n = num(); n > 0; n--) out.push(type()); return out; } };
  }

  typeCtx(row) { return { tnames: this.generics.get(`2:${row}`) }; }

  methodDef(row, ctx) {
    const type = this.owner.get(row), mnames = this.generics.get(`6:${row}`);
    const own = { tnames: this.generics.get(`2:${type}`), mnames, ...ctx }, s = this.sig(this.blobAt(this.cell('MethodDef', row, 4)), own).method();
    const params = [], end = row < this.N('MethodDef') ? this.cell('MethodDef', row + 1, 5) : this.N('Param') + 1;
    for (let r = this.cell('MethodDef', row, 5); r && r < end; r++) { const i = this.cell('Param', r, 1); if (i) params[i - 1] = { name: this.str(this.cell('Param', r, 2)), flags: this.cell('Param', r, 0), row: r }; }
    return { row, def: row, name: this.str(this.cell('MethodDef', row, 3)), type: this.typeDef(type), flags: this.cell('MethodDef', row, 2), impl: this.cell('MethodDef', row, 1), rva: this.cell('MethodDef', row, 0), sig: s, params, mnames: mnames || [], ctx: own };
  }

  // What a method token in the code refers to.
  method(token, ctx) {
    const table = token >>> 24, row = token & 0xffffff;
    if (table === 6) return this.methodDef(row);
    if (table === 0x2b) {
      const [t, r] = this.decode('MethodDefOrRef', this.cell('MethodSpec', row, 0)), margs = this.sig(this.blobAt(this.cell('MethodSpec', row, 1)), ctx).list();
      return { ...(t === 6 ? this.methodDef(r, { margs }) : this.memberRef(r, ctx, margs)), margs };
    }
    if (table === 0x0a) return this.memberRef(row, ctx);
    throw new Error('Unknown method token');
  }

  memberRef(row, ctx, margs) {
    const [t, r] = this.decode('MemberRefParent', this.cell('MemberRef', row, 0)), name = this.str(this.cell('MemberRef', row, 1)), blob = this.blobAt(this.cell('MemberRef', row, 2));
    const type = t === 6 ? this.typeDef(this.owner.get(r)) : t === 0x1a ? { k: 'cls', n: this.str(this.cell('ModuleRef', r, 0)) } : this.type(t, r, ctx);
    const inner = { targs: type.args, margs };
    if (blob[0] === 6) return { name, type, field: this.sig(blob, inner).field() };
    return { name, type, sig: this.sig(blob, inner).method(), params: [], flags: 0 };
  }

  field(token, ctx) {
    const table = token >>> 24, row = token & 0xffffff;
    if (table === 0x0a) { const f = this.memberRef(row, ctx); return { name: f.name, type: f.type, t: f.field || T('object') }; }
    const type = this.fieldOwner.get(row);
    return { name: this.str(this.cell('Field', row, 1)), type: this.typeDef(type), t: this.sig(this.blobAt(this.cell('Field', row, 2)), this.typeCtx(type)).field(), row, flags: this.cell('Field', row, 0) };
  }

  tokenType(token, ctx) { return this.type(token >>> 24, token & 0xffffff, ctx); }

  constant(table, row) {
    this.constants ??= new Map(Array.from({ length: this.N('Constant') }, (_, i) => { const [t, r] = this.decode('HasConstant', this.cell('Constant', i + 1, 1)); return [`${t}:${r}`, i + 1]; }));
    const r = this.constants.get(`${table}:${row}`);
    if (!r) return undefined;
    const t = PRIM[this.cell('Constant', r, 0) & 255], b = this.blobAt(this.cell('Constant', r, 2)) || new Uint8Array(0), v = new DataView(b.buffer, b.byteOffset, b.length);
    if (t === 'string') { let s = ''; for (let i = 0; i + 1 < b.length; i += 2) s += String.fromCharCode(v.getUint16(i, true)); return { t: T('string'), v: s }; }
    const get = { bool: () => v.getUint8(0), char: () => v.getUint16(0, true), sbyte: () => v.getInt8(0), byte: () => v.getUint8(0), short: () => v.getInt16(0, true), ushort: () => v.getUint16(0, true), int: () => v.getInt32(0, true), uint: () => v.getUint32(0, true), long: () => v.getBigInt64(0, true), ulong: () => v.getBigUint64(0, true), float: () => v.getFloat32(0, true), double: () => v.getFloat64(0, true) }[t];
    return get ? { t: T(t), v: get() } : { t: T('object'), v: null };
  }

  userString(token) {
    const at = this.us.off + (token & 0xffffff), [len, n] = compressed(this.bytes, at);
    let s = '';
    for (let i = at + n; i + 1 < at + n + len && i + 1 < this.bytes.length; i += 2) s += String.fromCharCode(this.bytes[i] | (this.bytes[i + 1] << 8));
    return s;
  }
}
function* range(a, b) { for (let i = a; i && i < b; i++) yield i; }

/* ---------- Method bodies ---------- */

export function readBody(md, rva) {
  const o = md.rvaToOff(rva), b = md.bytes, v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  if (!rva || o < 0) return null;
  let start = o + 1, size = b[o] >> 2, maxStack = 8, localTok = 0, clauses = [];
  if ((b[o] & 3) === 3) {
    const flags = v.getUint16(o, true);
    maxStack = v.getUint16(o + 2, true);
    size = v.getUint32(o + 4, true);
    localTok = v.getUint32(o + 8, true);
    start = o + (flags >> 12) * 4;
    if (flags & 8) for (let q = (start + size + 3) & ~3, more = true; more && q + 4 < b.length;) {
      const kind = b[q], fat = kind & 0x40, len = fat ? v.getUint32(q, true) >>> 8 : b[q + 1], step = fat ? 24 : 12;
      if (kind & 1) for (let c = q + 4; c + step <= q + len && c + step <= b.length; c += step) clauses.push(fat
        ? { kind: v.getUint32(c, true), from: v.getUint32(c + 4, true), to: v.getUint32(c + 4, true) + v.getUint32(c + 8, true), hFrom: v.getUint32(c + 12, true), hTo: v.getUint32(c + 12, true) + v.getUint32(c + 16, true), tok: v.getUint32(c + 20, true) }
        : { kind: v.getUint16(c, true), from: v.getUint16(c + 2, true), to: v.getUint16(c + 2, true) + b[c + 4], hFrom: v.getUint16(c + 5, true), hTo: v.getUint16(c + 5, true) + b[c + 7], tok: v.getUint32(c + 8, true) });
      more = !!(kind & 0x80);
      q += Math.max(4, len);
      q = (q + 3) & ~3;
    }
  } else if ((b[o] & 3) !== 2) return null;
  if (size > 1 << 22 || start + size > b.length) return null;
  const code = [];
  for (let p = start; p < start + size;) {
    const at = p - start;
    let spec = b[p] === 0xfe ? TWO[b[++p]] : ONE[b[p]];
    p++;
    if (!spec || spec === '-') throw new Error(`Unknown instruction at IL_${at.toString(16).padStart(4, '0')}, the code may be encrypted`);
    let [op, kind] = spec.split(':'), arg;
    switch (kind) {
      case 'b': arg = v.getInt8(p); p += 1; break;
      case 'B': case 'v': arg = b[p]; p += 1; break;
      case 'V': arg = v.getUint16(p, true); p += 2; break;
      case 'i': arg = v.getInt32(p, true); p += 4; break;
      case 'l': arg = v.getBigInt64(p, true); p += 8; break;
      case 'f': arg = v.getFloat32(p, true); p += 4; break;
      case 'd': arg = v.getFloat64(p, true); p += 8; break;
      case 't': case 's': arg = v.getUint32(p, true); p += 4; break;
      case 'j': arg = p - start + 1 + v.getInt8(p); p += 1; break;
      case 'J': arg = p - start + 4 + v.getInt32(p, true); p += 4; break;
      case 'S': { const n = v.getUint32(p, true); if (n > size) throw new Error('Damaged switch'); p += 4; const base = p - start + 4 * n; arg = Array.from({ length: n }, (_, i) => base + v.getInt32(p + 4 * i, true)); p += 4 * n; break; }
      default: { const m = /^(ldarg|ldloc|stloc)\.(\d)$/.exec(op) || /^(ldc\.i4)\.(m1|\d)$/.exec(op); if (m) { op = m[1]; arg = m[2] === 'm1' ? -1 : +m[2]; } }
    }
    code.push({ at, op, kind, arg, next: p - start });
  }
  return { code, clauses, size, maxStack, localTok, start };
}

/* ---------- IL listing ---------- */

const label = (n) => `IL_${n.toString(16).padStart(4, '0')}`;
export const ilType = (t) => (t.k === 'arr' ? `${ilType(t.e)}[${','.repeat(t.rank - 1)}]` : t.k === 'ref' ? `${ilType(t.e)}&` : t.k === 'ptr' ? `${ilType(t.e)}*` : t.k === 'gen' ? `${t.n}<${t.args.map(ilType).join(', ')}>` : t.n);

export function listIL(md, row) {
  const m = md.methodDef(row), body = readBody(md, m.rva), out = [`.method ${m.sig.hasThis ? 'instance ' : ''}${ilType(m.sig.ret)} ${m.type.n}::${m.name}(${m.sig.params.map((p, i) => `${ilType(p)} ${m.params[i]?.name || `arg${i}`}`).join(', ')})`, '{'];
  if (!body) return [...out, '  // no IL code', '}'].join('\n');
  out.push(`  .maxstack ${body.maxStack}`);
  if (body.localTok) md.sig(md.blobAt(md.cell('StandAloneSig', body.localTok & 0xffffff, 0)), m.ctx).locals().forEach((t, i) => out.push(`  .local [${i}] ${ilType(t)}`));
  const ref = (i) => {
    try {
      if (i.kind === 's') return JSON.stringify(md.userString(i.arg));
      const table = i.arg >>> 24;
      if (table === 6 || table === 0x2b || (table === 0x0a && !/fld/.test(i.op) && i.op !== 'ldtoken')) { const x = md.method(i.arg, m.ctx); return `${ilType(x.sig.ret)} ${ilType(x.type)}::${x.name}(${x.sig.params.map(ilType).join(', ')})`; }
      if (table === 4 || table === 0x0a) { const f = md.field(i.arg, m.ctx); return `${ilType(f.t)} ${ilType(f.type)}::${f.name}`; }
      return ilType(md.tokenType(i.arg, m.ctx));
    } catch { return `0x${i.arg.toString(16)}`; }
  };
  for (const i of body.code) {
    for (const c of body.clauses) { if (c.from === i.at) out.push('  .try {'); if (c.hFrom === i.at) out.push(`  ${['catch', 'filter', 'finally', '', 'fault'][c.kind]} {`); }
    const a = i.arg === undefined ? '' : i.kind === 'j' || i.kind === 'J' ? label(i.arg) : i.kind === 'S' ? `(${i.arg.map(label).join(', ')})` : i.kind === 't' || i.kind === 's' ? ref(i) : String(i.arg);
    out.push(`  ${label(i.at)}: ${a ? i.op.padEnd(12) + a : i.op}`);
    for (const c of body.clauses) { if (c.to === i.next) out.push('  } // end of try'); if (c.hTo === i.next) out.push('  } // end of handler'); }
  }
  return [...out, '}'].join('\n');
}
