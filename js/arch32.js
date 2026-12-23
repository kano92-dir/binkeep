// What ARM32 and MIPS32 need beyond a plain disassembler.
//
// ARM programs mix two instruction sets (ARM and Thumb) and keep constants
// between functions. MIPS runs one more instruction after every branch.
// The wrappers here hide both, so the rest of the app sees ordinary code:
//   flow   what the instruction does to control flow at the end of a block
//   end    true when execution never continues after it
//   target { va, direct } it refers to, or null
//   goto   for MIPS: where the branch before this instruction goes
//   look   how to color it

const COND = '(?:eq|ne|hs|cs|lo|cc|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)';
const CALL = new RegExp(`^blx?(${COND})?(?:\\.w)?$`), JUMP = new RegExp(`^b(${COND})?(?:\\.[wn])?$`);
const imm = (s) => { const m = /#?(-?)(?:0x([0-9a-f]+)|(\d+))$/i.exec(s); return m ? (m[1] ? -1 : 1) * (m[2] ? parseInt(m[2], 16) : Number(m[3])) : null; };

/* ---------- ARM and Thumb ---------- */

// Sorted marks [va, 'a' | 't' | 'd']: the mode from there on.
export class ModeMap {
  constructor(marks = [], fallback = 'a') { this.fallback = fallback; this.set(marks); }
  set(marks) {
    this.marks = [];
    for (const m of [...marks].sort((a, b) => a[0] - b[0])) {
      const last = this.marks[this.marks.length - 1];
      if (last && last[0] === m[0]) last[1] = m[1];
      else if (!last || last[1] !== m[1]) this.marks.push([...m]);
    }
  }
  at(va) {
    const M = this.marks;
    let lo = 0, hi = M.length - 1, i = -1;
    while (lo <= hi) { const k = (lo + hi) >> 1; if (M[k][0] <= va) { i = k; lo = k + 1; } else hi = k - 1; }
    return { mode: i < 0 ? this.fallback : M[i][1], until: i + 1 < M.length ? M[i + 1][0] : Infinity };
  }
}

function armFacts(i, thumb, read) {
  const m = i.mnemonic, ops = i.opStr;
  i.flow = ''; i.end = false; i.target = null;
  let c;
  if ((c = CALL.exec(m))) {
    i.flow = 'call';
    if (ops.startsWith('#')) i.target = { va: imm(ops), direct: true, mem: false };
  } else if ((c = JUMP.exec(m))) {
    i.flow = 'jump'; i.end = !c[1];
    i.target = { va: imm(ops), direct: true, mem: false };
  } else if (/^cbn?z/.test(m)) {
    i.flow = 'jump';
    i.target = { va: imm(ops), direct: true, mem: false };
  } else if (/^bx/.test(m) || (/^(mov|ldr|add|sub)/.test(m) && /^pc,/.test(ops)) || /^(pop|ldm)/.test(m) && /\bpc\}/.test(ops) || /^tb[bh]/.test(m)) {
    const cond = new RegExp(`^(?:bx|movs?|ldr|adds?|pop|ldm(?:ib|db|da)?)${COND}(?:\\.w)?$`).test(m);
    const ret = /^bx/.test(m) ? ops === 'lr' : /^mov/.test(m) ? ops === 'pc, lr' : /^(pop|ldm)/.test(m) || /^pc, \[sp\], /.test(ops);
    i.flow = ret && !cond ? 'ret' : 'jump';
    i.end = !cond;
  } else if (/^ud2?f/.test(m)) i.end = true;
  else if (/^ldr/.test(m) && (c = /\[pc, #(-?)(?:0x([0-9a-f]+)|(\d+))\]$/.exec(ops))) {
    const at = ((i.address + (thumb ? 4 : 8)) & ~3) + (c[1] ? -1 : 1) * (c[2] ? parseInt(c[2], 16) : Number(c[3]));
    const v = read?.(at);
    i.literal = at >>> 0;
    if (v != null) i.target = { va: v, direct: false, mem: false };
  }
  i.thumb = thumb;
  return i;
}

export function wrapArm(arm, thumb, spec) {
  const modes = spec.modes;
  return {
    family: 'arm32', step: 2, modes,
    close() { arm.close(); thumb.close(); },
    disasm(bytes, address, count) {
      const out = [];
      let o = 0;
      while (o < bytes.length && (!count || out.length < count)) {
        const va = address + o, { mode, until } = modes.at(va);
        const n = Math.min(bytes.length - o, until - va);
        if (mode === 'd') {
          for (let k = 0; k < n && (!count || out.length < count);) {
            const size = n - k >= 4 && (va + k) % 4 === 0 ? 4 : n - k >= 2 && (va + k) % 2 === 0 ? 2 : 1;
            const b = bytes.subarray(o + k, o + k + size);
            let v = 0;
            for (let j = size - 1; j >= 0; j--) v = v * 256 + b[spec.be ? size - 1 - j : j];
            out.push({ address: va + k, size, bytes: b, mnemonic: { 4: '.word', 2: '.short', 1: '.byte' }[size], opStr: `0x${v.toString(16)}`, flow: '', end: false, target: size === 4 ? { va: v, direct: false, mem: false } : null, data: true });
            k += size;
          }
          o += n;
          continue;
        }
        let got = [];
        try { got = (mode === 't' ? thumb : arm).raw(bytes.subarray(o, o + n), va, count ? count - out.length : 0); } catch { /* not code */ }
        if (!got.length) break;
        for (const i of got) out.push(armFacts(i, mode === 't', spec.read));
        const z = got[got.length - 1], done = z.address + z.size - address;
        if (done < o + n) break; // undecodable bytes, or enough
        o = done;
      }
      return out;
    },
  };
}

// Without mapping symbols the mode has to be found: follow the code from known
// starts, switching where the program does, and fill the gaps with what is near.
export function findModes({ spec, model, bytes, engine }) {
  if (!spec.modes || spec.modes.marks.length || spec.scanned) return;
  spec.scanned = true;
  const code = model.sections.filter((s) => s.x && s.size > 0);
  const inCode = (va) => code.some((s) => va >= s.va && va < s.va + s.size);
  const work = (spec.seeds || []).map(([va, t]) => [va, t]);
  // Function pointers in data carry the mode in their lowest bit.
  for (const s of model.sections) {
    if (s.x || !s.size || !s.va) continue;
    for (let o = s.off + (-s.va & 3), end = Math.min(s.off + s.size, bytes.length) - 3; o < end; o += 4) {
      const v = spec.read(s.va + o - s.off);
      if (v & 1 && inCode(v - 1)) work.push([v - 1, true, true]);
    }
  }
  const seen = new Map(), literals = new Set();
  const prologue = (va) => { const w = spec.read(va & ~3); if (w == null) return false; const h = va & 2 ? w >>> 16 : w & 0xffff; return (h & 0xff00) === 0xb500 || h === 0xe92d; };
  let budget = 2e6;
  while (work.length && budget > 0) {
    let [va, thumb, guess] = work.pop();
    if (seen.has(va) || !inCode(va) || (!thumb && va & 3)) continue;
    if (guess && !prologue(va)) continue;
    const cs = thumb ? engine.thumb : engine.arm;
    run: for (;;) {
      const off = model.vaToOff(va);
      if (off < 0) break;
      let got = [];
      try { got = cs.raw(bytes.subarray(off, off + 256), va, 0); } catch { /* data */ }
      if (!got.length) break;
      for (const i of got) {
        if (seen.has(i.address) || literals.has(i.address)) break run;
        budget--;
        seen.set(i.address, [i.size, thumb]);
        armFacts(i, thumb, spec.read);
        if (i.literal) literals.add(i.literal);
        if (i.target?.direct) work.push([i.target.va, i.mnemonic.startsWith('blx') ? !thumb : thumb]);
        else if (i.literal && i.target?.va & 1 && inCode(i.target.va - 1)) work.push([i.target.va - 1, true, true]);
        if (i.end || i.flow === 'ret') break run;
        va = i.address + i.size;
        if (!inCode(va)) break run;
      }
    }
  }
  const marks = [];
  let next = 0;
  for (const [va, [size, t]] of [...seen].sort((a, b) => a[0] - b[0])) {
    if (va !== next) marks.push([va, t ? 't' : 'a']);
    else if (marks.length && (marks[marks.length - 1][1] === 't') !== t) marks.push([va, t ? 't' : 'a']);
    next = va + size;
  }
  const m = new ModeMap(marks, spec.modes.fallback);
  for (const l of literals) if (inCode(l)) { const back = m.at(l).mode; marks.push([l, 'd']); if (!literals.has(l + 4)) marks.push([l + 4, seen.has(l + 4) ? (seen.get(l + 4)[1] ? 't' : 'a') : back]); }
  spec.modes.set(marks.sort((a, b) => a[0] - b[0]));
}

/* ---------- MIPS ---------- */

const M_CALL = /^(jal|jalr|bal|bgezal|bltzal|jalx)(\.hb)?$/, M_COND = /^(beq|bne|bgtz|blez|bltz|bgez|beqz|bnez|bc1t|bc1f)l?$/;

export function wrapMips(cs, spec) {
  return {
    family: 'mips', step: 4,
    close: () => cs.close(),
    disasm(bytes, address, count) {
      const got = cs.raw(bytes, address, count);
      let carry = null;
      for (const i of got) {
        const m = i.mnemonic, ops = i.opStr;
        i.flow = i.look = ''; i.end = false; i.target = null;
        const at = /(?:^|, )(0x[0-9a-f]+)$/.exec(ops);
        const direct = at ? { va: parseInt(at[1], 16), direct: true, mem: false } : null;
        let own = null;
        if (M_CALL.test(m)) { i.flow = i.look = 'call'; i.target = direct; }
        else if (/^jr(\.hb)?$/.test(m)) { own = { flow: ops === '$ra' ? 'ret' : 'jump', end: true, goto: null }; }
        else if (m === 'j' || m === 'b') own = { flow: 'jump', end: true, goto: direct };
        else if (M_COND.test(m)) own = { flow: 'jump', end: false, goto: direct };
        if (own) { i.look = own.flow; i.target = own.goto; }
        if (carry) { i.flow = carry.flow; i.end = carry.end; i.goto = carry.goto; }
        carry = own;
      }
      // The instruction after a branch belongs to it: read both again together.
      if (carry && got.length > 1) got.pop();
      return got;
    },
  };
}

/* ---------- References ---------- */

// Follows constants through registers so that addresses built in two steps,
// constant pools and the global offset table turn into real references.
export function createTracker(family, { model, spec, read, inCode, mapped }) {
  const regs = new Map(), ahead = new Map(); // ahead: what $t9 holds where a branch lands
  let chain = 0;
  const set = (r, v, at) => { if (!regs.size) chain = at; regs.set(r, v); };
  const slot = (va) => (model.iat.has(va) ? { api: model.iat.get(va) } : null);
  const arm = family === 'arm32';
  return {
    clear(i) { if (i?.goto?.va > i?.address && regs.get('$t9')?.api) ahead.set(i.goto.va, regs.get('$t9')); for (const [r, v] of regs) if (arm || v !== spec.gp) regs.delete(r); },
    // -> { data, call, api, thunk }, each only when there is one
    step(i) {
      const out = {}, m = i.mnemonic, ops = i.opStr;
      if (i.data) { regs.clear(); return out; }
      const p = ops.split(/, (?![^[(]*[\])])/), r = p[0];
      const see = (va) => { if (mapped(va)) out.data = va; };
      if (arm) {
        const pc = i.address + (i.thumb ? 4 : 8), num = (s) => (s?.startsWith('#') ? imm(s) : null);
        const reg = (s) => (s === 'pc' ? pc : regs.get(s));
        if (i.flow === 'call' || i.flow === 'jump') {
          const v = regs.get(ops);
          if (/^blx?/.test(m) && v?.api) out.api = v.api;
          else if (/^blx/.test(m) && typeof v === 'number' && inCode(v & ~1)) out.call = v & ~1;
          else if (/^bx/.test(m) && v?.api) { out.api = v.api; out.thunk = chain; }
          if (/^ldr/.test(m) && r === 'pc') {
            const a = /\[(\w+)(?:, #(-?(?:0x)?[0-9a-f]+))?\]/.exec(ops), base = a && reg(a[1]);
            if (typeof base === 'number') { const s = slot((base + (a[2] ? imm(`#${a[2]}`) : 0)) >>> 0); if (s) { out.api = s.api; out.thunk = chain; } }
          }
          if (i.end) regs.clear();
          return out;
        }
        if (i.literal) { if (i.target) { set(r, i.target.va, i.address); see(i.target.va); } else regs.delete(r); return out; }
        if (/^movw/.test(m) || (/^mov/.test(m) && num(p[1]) != null)) { set(r, num(p[1]), i.address); return out; }
        if (/^movt/.test(m)) { const v = regs.get(r); if (typeof v === 'number') { const n = ((num(p[1]) * 65536) + (v & 0xffff)) >>> 0; set(r, n, i.address); see(n); } return out; }
        if (/^adr/.test(m)) { const v = num(p[1]); if (v != null) { const n = v < 0x2000 ? ((pc & ~3) + v) >>> 0 : v; set(r, n, i.address); see(n); } return out; }
        if (/^add/.test(m)) {
          const a = p.length > 2 ? reg(p[1]) : regs.get(r), src = p[p.length > 2 ? 2 : 1];
          let b = src?.startsWith('#') ? num(src) : reg(src);
          if (p.length === 4 && num(p[3]) != null && b != null) b = ((b >>> num(p[3])) | (b << (32 - num(p[3])))) >>> 0;
          if (typeof a === 'number' && typeof b === 'number') { const n = (a + b) >>> 0; set(r, n, i.address); if (p.includes('pc')) see(n); } else regs.delete(r);
          return out;
        }
        const mem = /\[(\w+)(?:, (#-?(?:0x)?[0-9a-f]+|\w+))?\]/.exec(ops);
        if (mem) {
          const a = reg(mem[1]), b = !mem[2] ? 0 : mem[2][0] === '#' ? imm(mem[2]) : reg(mem[2]);
          const va = typeof a === 'number' && typeof b === 'number' ? (a + b) >>> 0 : null;
          if (va != null) see(va);
          if (/^ldr/.test(m)) { const s = va != null && slot(va); if (s) set(r, s, i.address); else if (va != null && read(va) && mapped(read(va) & ~1)) set(r, read(va), i.address); else regs.delete(r); }
          return out;
        }
        if (/^(cmp|tst|cmn|push|str|nop|it)/.test(m)) return out;
        if (/^(pop|ldm)/.test(m)) { regs.clear(); return out; }
        regs.delete(r);
        return out;
      }
      // MIPS
      if (ahead.has(i.address)) { if (!regs.has('$t9')) regs.set('$t9', ahead.get(i.address)); ahead.delete(i.address); }
      const reg = (s) => (s === '$gp' ? spec.gp : s === '$zero' ? 0 : regs.get(s));
      if (i.look === 'call' || /^jr/.test(m)) {
        const v = regs.get(p[p.length - 1]);
        if (v?.api) { out.api = v.api; if (/^jr/.test(m)) out.thunk = chain; }
        else if (typeof v === 'number' && i.look === 'call' && inCode(v)) out.call = v;
        return out;
      }
      if (m === 'lui') { set(r, (imm(p[1]) << 16) >>> 0, i.address); return out; }
      if (m === 'addiu' || m === 'ori' || m === 'addi') {
        const a = reg(p[1]);
        if (typeof a === 'number' && r !== '$gp' && r !== '$sp') { const n = (m === 'ori' ? a | imm(p[2]) : a + imm(p[2])) >>> 0; set(r, n, i.address); see(n); } else regs.delete(r);
        return out;
      }
      if (i.look === 'jump' && i.target && i.target.va > i.address) return out;
      const mem = /^(-?(?:0x)?[0-9a-f]*)\((\$\w+)\)$/.exec(p[1] || '');
      if (mem) {
        const a = reg(mem[2]), va = typeof a === 'number' ? (a + (mem[1] ? imm(mem[1]) : 0)) >>> 0 : null;
        const s = va != null && slot(va);
        if (m === 'lw') {
          if (s) set(r, s, i.address);
          else if (va != null && a === spec.gp && read(va)) { set(r, read(va), i.address); see(read(va)); }
          else { regs.delete(r); if (va != null) see(va); }
        } else { if (va != null) see(va); if (/^l/.test(m)) regs.delete(r); }
        return out;
      }
      // Position-independent code finds the offset table from its own address.
      if (m === 'addu' && spec.gp && p.length === 3 && (p[1] === '$t9' || p[2] === '$t9')) { if (r !== '$gp') regs.set(r, spec.gp); return out; }
      if (m === 'move') { const v = regs.get(p[1]); if (v != null) regs.set(r, v); else regs.delete(r); return out; }
      if (!i.look && r !== '$gp') regs.delete(r);
      return out;
    },
  };
}
