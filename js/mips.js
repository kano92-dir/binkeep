// MIPS32 (release 1 and 2) disassembler. The bundled Capstone has no MIPS.
// Output follows Capstone's syntax. Checked against it in test/arch32.test.mjs.
const R = ['$zero', '$at', '$v0', '$v1', '$a0', '$a1', '$a2', '$a3', '$t0', '$t1', '$t2', '$t3', '$t4', '$t5', '$t6', '$t7', '$s0', '$s1', '$s2', '$s3', '$s4', '$s5', '$s6', '$s7', '$t8', '$t9', '$k0', '$k1', '$gp', '$sp', '$fp', '$ra'];
const n = (v) => { const a = Math.abs(v); return `${v < 0 ? '-' : ''}${a > 9 ? `0x${a.toString(16)}` : a}`; };
const hx = (v) => `0x${(v >>> 0).toString(16)}`;

const SPECIAL = {
  0x00: 'sll', 0x02: 'srl', 0x03: 'sra', 0x04: 'sllv', 0x06: 'srlv', 0x07: 'srav', 0x08: 'jr', 0x09: 'jalr', 0x0a: 'movz', 0x0b: 'movn',
  0x0c: 'syscall', 0x0d: 'break', 0x0f: 'sync', 0x10: 'mfhi', 0x11: 'mthi', 0x12: 'mflo', 0x13: 'mtlo', 0x18: 'mult', 0x19: 'multu', 0x1a: 'div', 0x1b: 'divu',
  0x20: 'add', 0x21: 'addu', 0x22: 'sub', 0x23: 'subu', 0x24: 'and', 0x25: 'or', 0x26: 'xor', 0x27: 'nor', 0x2a: 'slt', 0x2b: 'sltu',
  0x30: 'tge', 0x31: 'tgeu', 0x32: 'tlt', 0x33: 'tltu', 0x34: 'teq', 0x36: 'tne',
};
const REGIMM = { 0: 'bltz', 1: 'bgez', 2: 'bltzl', 3: 'bgezl', 0x10: 'bltzal', 0x11: 'bgezal' };
const IMM = { 8: 'addi', 9: 'addiu', 0xa: 'slti', 0xb: 'sltiu', 0xc: 'andi', 0xd: 'ori', 0xe: 'xori' };
const MEM = { 0x20: 'lb', 0x21: 'lh', 0x22: 'lwl', 0x23: 'lw', 0x24: 'lbu', 0x25: 'lhu', 0x26: 'lwr', 0x28: 'sb', 0x29: 'sh', 0x2a: 'swl', 0x2b: 'sw', 0x2e: 'swr', 0x30: 'll', 0x38: 'sc' };
const FMEM = { 0x31: 'lwc1', 0x35: 'ldc1', 0x39: 'swc1', 0x3d: 'sdc1' };
const FMT = { 16: 's', 17: 'd', 20: 'w', 21: 'l' };
const FP2 = ['add', 'sub', 'mul', 'div'];
const FP1 = { 4: 'sqrt', 5: 'abs', 6: 'mov', 7: 'neg', 8: 'round.l', 9: 'trunc.l', 10: 'ceil.l', 11: 'floor.l', 12: 'round.w', 13: 'trunc.w', 14: 'ceil.w', 15: 'floor.w' };
const FCMP = ['f', 'un', 'eq', 'ueq', 'olt', 'ult', 'ole', 'ule', 'sf', 'ngle', 'seq', 'ngl', 'lt', 'nge', 'le', 'ngt'];
const CP1X = { 0x20: 'madd', 0x28: 'msub', 0x30: 'nmadd', 0x38: 'nmsub' };

// One instruction as [name, operands], or null when the bits mean nothing.
export function decode(w, pc) {
  const op = w >>> 26, rs = (w >>> 21) & 31, rt = (w >>> 16) & 31, rd = (w >>> 11) & 31, sa = (w >>> 6) & 31, fn = w & 63;
  const si = (w << 16) >> 16, ui = w & 0xffff, to = hx(pc + 4 + si * 4);
  const f = (r) => `$f${r}`;
  if (w === 0) return ['nop', ''];
  switch (op) {
    case 0: {
      const m = SPECIAL[fn];
      if (fn === 1) return sa || rt & 2 ? null : [rt & 1 ? 'movt' : 'movf', `${R[rd]}, ${R[rs]}, $fcc${rt >> 2}`];
      if (!m) return null;
      if (fn < 4) {
        if (fn === 0 && w === 0x40) return ['ssnop', ''];
        if (fn === 0 && w === 0xc0) return ['ehb', ''];
        if (rs > 1 || (rs && fn !== 2)) return null;
        return [rs ? 'rotr' : m, `${R[rd]}, ${R[rt]}, ${n(sa)}`];
      }
      if (fn < 8) return sa > 1 || (sa && fn !== 6) ? null : [sa ? 'rotrv' : m, `${R[rd]}, ${R[rt]}, ${R[rs]}`];
      if (fn === 8) return rt || rd ? null : [sa & 16 ? 'jr.hb' : 'jr', R[rs]];
      if (fn === 9) return rt ? null : [sa & 16 ? 'jalr.hb' : 'jalr', rd === 31 ? R[rs] : `${R[rd]}, ${R[rs]}`];
      if (fn === 12) return ['syscall', w >>> 6 ? n(w >>> 6) : ''];
      if (fn === 13) { const a = (w >>> 16) & 0x3ff, b = (w >>> 6) & 0x3ff; return ['break', b ? `${n(a)}, ${n(b)}` : a ? n(a) : '']; }
      if (fn === 15) return ['sync', sa ? n(sa) : ''];
      if (fn === 16 || fn === 18) return rs || rt || sa ? null : [m, R[rd]];
      if (fn === 17 || fn === 19) return rt || rd || sa ? null : [m, R[rs]];
      if (fn >= 24 && fn < 28) return rd || sa ? null : [m, `${fn >= 26 ? '$zero, ' : ''}${R[rs]}, ${R[rt]}`];
      if (fn >= 0x30) { const c = (w >>> 6) & 0x3ff; return [m, `${R[rs]}, ${R[rt]}${c ? `, ${n(c)}` : ''}`]; }
      if (sa) return null;
      if ((fn === 0x21 || fn === 0x25) && rt === 0) return ['move', `${R[rd]}, ${R[rs]}`];
      if (fn === 0x23 && rs === 0) return ['negu', `${R[rd]}, ${R[rt]}`];
      if (fn === 0x22 && rs === 0) return ['neg', `${R[rd]}, ${R[rt]}`];
      if (fn === 0x27 && rt === 0) return ['not', `${R[rd]}, ${R[rs]}`];
      return [m, `${R[rd]}, ${R[rs]}, ${R[rt]}`];
    }
    case 1: {
      if (rt === 0x11 && rs === 0) return ['bal', to];
      if (rt === 0x1f) return ['synci', `${si ? n(si) : ''}(${R[rs]})`];
      if (rt >= 8 && rt < 15 && rt !== 13) return [['tgei', 'tgeiu', 'tlti', 'tltiu', 'teqi', '', 'tnei'][rt - 8], `${R[rs]}, ${n(si)}`];
      return REGIMM[rt] ? [REGIMM[rt], `${R[rs]}, ${to}`] : null;
    }
    case 2: case 3: return [op === 2 ? 'j' : 'jal', hx((((pc + 4) & 0xf0000000) | ((w & 0x3ffffff) << 2)))];
    case 4: case 5: case 0x14: case 0x15: {
      const m = (op & 1 ? 'bne' : 'beq'), l = op > 5 ? 'l' : '';
      if (op === 4 && !rs && !rt) return ['b', to];
      return rt ? [m + l, `${R[rs]}, ${R[rt]}, ${to}`] : [`${m}z${l}`, `${R[rs]}, ${to}`];
    }
    case 6: case 7: case 0x16: case 0x17: return rt ? null : [(op & 1 ? 'bgtz' : 'blez') + (op > 7 ? 'l' : ''), `${R[rs]}, ${to}`];
    case 0xf: return rs ? null : ['lui', `${R[rt]}, ${n(ui)}`];
    case 0x10:
      if (rs === 0 || rs === 4) return (w & 0x7f8) ? null : [rs ? 'mtc0' : 'mfc0', `${R[rt]}, $${rd}, ${w & 7}`];
      if (w === 0x42000018) return ['eret', ''];
      if (w === 0x42000020) return ['wait', ''];
      if (rs === 11 && (w & 0xffdf) === 0x6000) return [w & 0x20 ? 'ei' : 'di', rt ? R[rt] : ''];
      return { 0x42000001: ['tlbr', ''], 0x42000002: ['tlbwi', ''], 0x42000006: ['tlbwr', ''], 0x42000008: ['tlbp', ''] }[w] || null;
    case 0x11: {
      if (rs === 0 || rs === 2 || rs === 3 || rs === 4 || rs === 6 || rs === 7) return w & 0x7ff ? null : [{ 0: 'mfc1', 2: 'cfc1', 3: 'mfhc1', 4: 'mtc1', 6: 'ctc1', 7: 'mthc1' }[rs], `${R[rt]}, ${rs === 2 || rs === 6 ? `$${rd}` : f(rd)}`];
      if (rs === 8) { const cc = rt >> 2; return [`bc1${rt & 1 ? 't' : 'f'}${rt & 2 ? 'l' : ''}`, `${cc ? `$fcc${cc}, ` : ''}${to}`]; }
      const t = FMT[rs];
      if (!t) return null;
      if (rs >= 20) return rt ? null : fn === 0x20 ? [`cvt.s.${t}`, `${f(sa)}, ${f(rd)}`] : fn === 0x21 ? [`cvt.d.${t}`, `${f(sa)}, ${f(rd)}`] : null;
      if (fn < 4) return [`${FP2[fn]}.${t}`, `${f(sa)}, ${f(rd)}, ${f(rt)}`];
      if (FP1[fn]) return rt ? null : [`${FP1[fn]}.${t}`, `${f(sa)}, ${f(rd)}`];
      if (fn === 0x11) return rt & 2 ? null : [`mov${rt & 1 ? 't' : 'f'}.${t}`, `${f(sa)}, ${f(rd)}, $fcc${rt >> 2}`];
      if (fn === 0x12 || fn === 0x13) return [`mov${fn & 1 ? 'n' : 'z'}.${t}`, `${f(sa)}, ${f(rd)}, ${R[rt]}`];
      if (fn === 0x20 && rs === 17) return rt ? null : ['cvt.s.d', `${f(sa)}, ${f(rd)}`];
      if (fn === 0x21 && rs === 16) return rt ? null : ['cvt.d.s', `${f(sa)}, ${f(rd)}`];
      if (fn === 0x24) return rt ? null : [`cvt.w.${t}`, `${f(sa)}, ${f(rd)}`];
      if (fn === 0x25) return rt ? null : [`cvt.l.${t}`, `${f(sa)}, ${f(rd)}`];
      if (fn >= 0x30) { const cc = sa >> 2; return sa & 3 ? null : [`c.${FCMP[fn & 15]}.${t}`, `${cc ? `$fcc${cc}, ` : ''}${f(rd)}, ${f(rt)}`]; }
      return null;
    }
    case 0x13: {
      const x = { 0: 'lwxc1', 1: 'ldxc1', 8: 'swxc1', 9: 'sdxc1' }[fn];
      if (x) return [x, `${f(fn < 8 ? sa : rd)}, ${R[rt]}(${R[rs]})`];
      const a = CP1X[fn & 0x38], t = FMT[16 + (fn & 7)];
      return a && (fn & 7) < 2 ? [`${a}.${t}`, `${f(sa)}, ${f(rs)}, ${f(rd)}, ${f(rt)}`] : null;
    }
    case 0x1c: {
      if (fn === 2) return sa ? null : ['mul', `${R[rd]}, ${R[rs]}, ${R[rt]}`];
      if (fn === 0x20 || fn === 0x21) return sa || rt !== rd ? null : [fn & 1 ? 'clo' : 'clz', `${R[rd]}, ${R[rs]}`];
      const m = { 0: 'madd', 1: 'maddu', 4: 'msub', 5: 'msubu' }[fn];
      return m && !rd && !sa ? [m, `${R[rs]}, ${R[rt]}`] : null;
    }
    case 0x1f: {
      if (fn === 0) return [`ext`, `${R[rt]}, ${R[rs]}, ${n(sa)}, ${n(rd + 1)}`];
      if (fn === 4) return rd < sa ? null : ['ins', `${R[rt]}, ${R[rs]}, ${n(sa)}, ${n(rd - sa + 1)}`];
      if (fn === 0x20 && !rs) { const m = { 2: 'wsbh', 16: 'seb', 24: 'seh' }[sa]; return m ? [m, `${R[rd]}, ${R[rt]}`] : null; }
      if (fn === 0x3b) return rs || sa ? null : ['rdhwr', `${R[rt]}, $${rd}`];
      return null;
    }
    case 0x2f: return ['cache', `${n(rt)}, ${si ? n(si) : ''}(${R[rs]})`];
    case 0x33: return ['pref', `${n(rt)}, ${si ? n(si) : ''}(${R[rs]})`];
    default:
      if (op === 9 && rs === 0) return ['addiu', `${R[rt]}, $zero, ${n(si)}`];
      if (IMM[op]) return [IMM[op], `${R[rt]}, ${R[rs]}, ${n(op >= 0xc ? ui : si)}`];
      if (MEM[op]) return [MEM[op], `${R[rt]}, ${si ? n(si) : ''}(${R[rs]})`];
      if (FMEM[op]) return [FMEM[op], `${f(rt)}, ${si ? n(si) : ''}(${R[rs]})`];
      return null;
  }
}

// Same shape as the Capstone wrapper in disasm.js: stops at the first unknown word.
export const openMips = (be) => ({
  close() {},
  raw(bytes, address, count) {
    const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength), out = [];
    for (let o = 0; o + 4 <= bytes.length && (!count || out.length < count); o += 4) {
      const d = decode(v.getUint32(o, !be), address + o);
      if (!d) break;
      out.push({ address: address + o, size: 4, bytes: bytes.subarray(o, o + 4), mnemonic: d[0], opStr: d[1] });
    }
    return out;
  },
});
