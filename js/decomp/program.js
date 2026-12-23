// Turns a parsed file into the message that opens it in the engine.
import { declare, isDeclared } from './types.js';

const MAX_FUNCTIONS = 60000, MAX_IMPORTS = 20000, MAX_STRINGS = 20000;

// Names come from the file and are untrusted: only plain C identifiers go in.
export function cName(s) {
  const n = String(s).replace(/[^A-Za-z0-9_]/g, '_').slice(0, 120);
  return /^[A-Za-z_]/.test(n) ? n : '_' + n;
}

const apiPart = (key) => {
  const [lib, fn] = key.includes('!') ? [key.slice(0, key.indexOf('!')), key.slice(key.indexOf('!') + 1)] : ['', key];
  return fn.startsWith('#') ? `${lib}_ordinal_${fn.slice(1)}` : fn;
};

export function cpuOf(model) {
  const d = model.disasm;
  if (!d) return null;
  const go = model.sections.some((s) => /gopclntab/.test(s.name));
  const pe = model.format.startsWith('PE'), mac = model.format.startsWith('Mach');
  if (d.arch === 'X86' && d.mode === 'MODE_64') return { sla: 'x86-64.sla', pspec: 'x86-64.pspec', cspec: go ? 'x86-64-golang.cspec' : pe ? 'x86-64-win.cspec' : 'x86-64-gcc.cspec', bits: 64 };
  if (d.arch === 'X86' && d.mode === 'MODE_32') return { sla: 'x86.sla', pspec: 'x86.pspec', cspec: pe ? 'x86win.cspec' : 'x86gcc.cspec', bits: 32 };
  if (d.arch === 'ARM64' && model.arch !== 'ARM64_32') return { sla: 'aarch64.sla', pspec: 'AARCH64.pspec', cspec: go ? 'AARCH64_golang.cspec' : pe ? 'AARCH64_win.cspec' : mac ? 'AARCH64_apple.cspec' : 'AARCH64.cspec', bits: 64 };
  if (d.modes && d.be) return null; // big-endian ARM has no tables here
  if (d.modes) return { sla: 'arm.sla', pspec: 'ARMt.pspec', cspec: pe ? 'ARM_win.cspec' : 'ARM.cspec', bits: 32 };
  if (d.arch === 'MIPS' && d.mode === 'MODE_MIPS32') return d.be
    ? { sla: 'mips32be.sla', pspec: 'mips32.pspec', cspec: 'mips32be.cspec', bits: 32 }
    : { sla: 'mips32le.sla', pspec: 'mips32.pspec', cspec: 'mips32le.cspec', bits: 32 };
  return null;
}

export function describeProgram({ bytes, model, code, strings }) {
  const cpu = cpuOf(model);
  if (!cpu) throw new Error(`No decompiler support for ${model.arch}`);
  const win = model.format.startsWith('PE');
  const chunks = [];
  let end = 0;
  for (const s of model.sections) {
    end = Math.max(end, s.va + Math.max(s.vsize || 0, s.size || 0));
    const size = Math.min(s.size, s.vsize || s.size, bytes.length - s.off);
    if (!s.va || size <= 0 || chunks.some((c) => s.va < c.va + c.bytes.length && c.va < s.va + size)) continue;
    chunks.push({ va: s.va, bytes: bytes.slice(s.off, s.off + size), readonly: !s.w || (model.disasm.arch === 'MIPS' && s.name === '.got') });
  }
  if (!chunks.length) throw new Error('This file has no readable code or data');

  // Engine name -> what to show, and engine name -> address.
  const shown = new Map(), vaByName = new Map();
  const functions = [], imports = [], stops = [];
  const libs = new Map();
  for (const f of (code?.functions || []).slice(0, MAX_FUNCTIONS)) {
    let name = 'sub_' + f.va.toString(16);
    if (f.thunk) {
      const api = cName(apiPart(f.thunk));
      if (!vaByName.has(api)) { name = api; shown.set(api, apiPart(f.thunk)); }
    } else {
      const label = model.labels.get(f.va)?.replace(/^_+(?=[a-z])/, '');
      if (label && /^[a-z]\w*$/i.test(label) && !vaByName.has(label) && isDeclared(label, win)) name = label;
    }
    // Go functions start with a stack check that calls runtime.morestack and jumps
    // back to the start. Followed literally, that loop hides the stack pointer.
    if (/^runtime\.morestack/.test(model.labels.get(f.va))) stops.push(name);
    functions.push([f.va, name]);
    vaByName.set(name, f.va);
  }
  for (const [slot, key] of model.iat) {
    if (imports.length >= MAX_IMPORTS) break;
    const raw = apiPart(key).replace(model.format.startsWith('Mach') ? /^_/ : /^$/, '');
    const name = cName(raw);
    imports.push([slot, name]);
    shown.set(name, raw);
    libs.set(name, key);
  }

  const ro = model.sections.filter((s) => !s.w && !s.x && s.size > 0);
  const texts = [];
  let last = -1;
  // Go strings have a length instead of an end mark, so runs of text there are
  // many strings glued together. Better to show the address than a wrong literal.
  const isGo = /golang/.test(cpu.cspec);
  for (const s of isGo ? [] : [...strings].sort((a, b) => a.off - b.off)) {
    if (s.off < 0 || s.off < last || texts.length >= MAX_STRINGS) continue;
    const sec = ro.find((r) => s.off >= r.off && s.off + s.len < r.off + r.size);
    if (!sec) continue;
    const wide = s.enc === 'UTF-16';
    if (bytes[s.off + s.len] !== 0) continue;
    texts.push([sec.va + (s.off - sec.off), (wide ? s.len / 2 : s.len) + 1, wide ? 1 : 0]);
    last = s.off + s.len + (wide ? 2 : 1);
  }

  const { list, noReturn, argc, stdcall } = declare([...new Set([...functions.map((f) => f[1]), ...imports.map((i) => i[1])])], cpu.bits, win);
  // ARM: which stretches are Thumb. MIPS: functions find their data through $t9.
  const context = [], known = [];
  const M = model.disasm.modes?.marks || [];
  for (let i = 0; i < M.length; i++) if (M[i][1] === 't') context.push(['TMode', M[i][0], i + 1 < M.length ? M[i + 1][0] : 0xffffffff, 1]);
  if (model.disasm.arch === 'MIPS') for (const f of (code?.functions || []).slice(0, MAX_FUNCTIONS)) if (f.size) known.push(['t9', f.va, f.va + f.size - 1, f.va]);
  let externBase = Math.ceil((end + 0x10000) / 0x10000) * 0x10000;
  if (cpu.bits === 32 && externBase + imports.length * 16 > 0xffff0000) externBase = 0x1000;
  const machine = {
    abi: model.disasm.arch === 'MIPS' ? 'mips' : model.disasm.modes ? 'arm32' : model.disasm.arch === 'ARM64' ? 'arm64' : cpu.bits === 32 ? 'x86' : win ? 'win64' : 'sysv',
    be: !!model.disasm.be, windows: win, apple: model.format.startsWith('Mach') && model.disasm.arch === 'ARM64', gp: model.disasm.gp || 0, imageBase: model.sections[0]?.va || 0,
    imports: imports.map(([va, n]) => [va, shown.get(n)]), functions: functions.filter((f) => !/^sub_/.test(f[1])), argc, stdcall,
  };
  // Free addresses for the emulator. The first megabyte stands for everything outside the
  // program; it is filled with harmless instructions because the engine reads one ahead.
  machine.base = [0x20000000, 0x30000000, 0x50000000, 0x60000000, 0x70000000, 0x08000000].find((b) => !model.sections.some((s) => s.va < b + 0x8000000 && s.va + Math.max(s.vsize || 0, s.size || 0) > b)) || 0;
  if (machine.base) {
    const pad = new Uint8Array(0x100000);
    if (machine.abi === 'arm64') new Uint32Array(pad.buffer).fill(0xd503201f);
    chunks.push({ va: machine.base, bytes: pad, readonly: false });
  }
  return { cpu, shown, vaByName, libs, message: { machine, foldConstants: true, context, known, chunks, functions, imports, strings: texts, declarations: list, noReturn: [...noReturn, ...stops], externBase } };
}
