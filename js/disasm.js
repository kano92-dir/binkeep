// Thin wrapper around capstone-wasm 1.0.3 (Capstone compiled to WebAssembly),
// bundled in vendor/capstone so it works offline. Loaded lazily on first use.

import { wrapArm, wrapMips } from './arch32.js';
import { openMips } from './mips.js';

const CAPSTONE_URL = new URL('../vendor/capstone/index.mjs', import.meta.url).href;
let modPromise = null;

function loadModule() {
  if (!modPromise) {
    modPromise = import(CAPSTONE_URL).then(async (mod) => {
      await mod.loadCapstone();
      return mod;
    });
    modPromise.catch(() => { modPromise = null; });
  }
  return modPromise;
}

export async function createDisassembler(spec) {
  if (spec.arch === 'MIPS') return wrapMips(openMips(spec.be), spec);
  const { Capstone, Const } = await loadModule();
  const arch = Const[`CS_ARCH_${spec.arch}`];
  const open = (modeName) => {
    const mode = Const[`CS_${modeName}`];
    if (arch === undefined || mode === undefined) throw new Error(`Capstone has no support for ${spec.arch}/${modeName}`);
    const cs = new Capstone(arch, mode + (spec.be ? Const.CS_MODE_BIG_ENDIAN : 0));
    return {
      close: () => cs.close(),
      raw: (bytes, address, count) => cs.disasm(bytes, { address, count }).map((i) => ({
        address: Number(i.address),
        size: i.size,
        bytes: i.bytes,
        mnemonic: i.mnemonic,
        opStr: i.opStr,
      })),
    };
  };
  if (spec.modes) {
    const arm = open('MODE_ARM'), thumb = open('MODE_THUMB');
    return Object.assign(wrapArm(arm, thumb, spec), { arm, thumb });
  }
  const cs = open(spec.mode);
  const family = spec.arch === 'X86' ? 'x86' : 'arm';
  return { family, step: family === 'x86' ? 1 : 4, close: cs.close, disasm: cs.raw };
}

// Classify an instruction for coloring and control-flow handling.
// Takes an instruction, or only its name when that is all there is.
export function classify(family, insn) {
  if (insn.flow !== undefined) return insn.flow;
  const mnem = insn.mnemonic ?? insn;
  const m = mnem.toLowerCase();
  if (family === 'x86') {
    if (m === 'call') return 'call';
    if (m.startsWith('ret') || m === 'iret' || m === 'iretq') return 'ret';
    if (m.startsWith('j') || m.startsWith('loop')) return 'jump';
    return '';
  }
  if (m === 'bl' || m === 'blr' || m === 'blx') return 'call';
  if (m === 'ret' || m === 'eret') return 'ret';
  if (m === 'b' || m.startsWith('b.') || m === 'br' || m === 'bx' || /^(cbn?z|tbn?z)$/.test(m) || /^b(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)$/.test(m)) return 'jump';
  return '';
}

export function isUnconditionalEnd(family, insn) {
  if (insn.end !== undefined) return insn.end || insn.flow === 'ret';
  const mnem = insn.mnemonic ?? insn;
  const m = mnem.toLowerCase();
  if (family === 'x86') return m === 'jmp' || m.startsWith('ret') || m === 'int3' || m === 'ud2' || m === 'hlt';
  return m === 'b' || m === 'br' || m === 'ret' || m === 'bx';
}

// Resolve the address an operand refers to: a branch target, a RIP-relative
// memory operand, an absolute memory operand, or an ARM64 adr/adrp page.
export function operandTarget(family, insn) {
  if (insn.target !== undefined) return insn.target;
  const ops = insn.opStr;
  if (family === 'x86') {
    let m = ops.match(/\[rip ([+-]) 0x([0-9a-f]+)\]/i);
    if (m) {
      const d = parseInt(m[2], 16);
      return { va: insn.address + insn.size + (m[1] === '+' ? d : -d), mem: true };
    }
    m = ops.match(/\[0x([0-9a-f]+)\]/i);
    if (m) return { va: parseInt(m[1], 16), mem: true };
    m = ops.match(/^0x([0-9a-f]+)$/i);
    if (m) return { va: parseInt(m[1], 16), mem: false, direct: true };
    m = ops.match(/(?:^|, )0x([0-9a-f]{5,})$/i);
    if (m) return { va: parseInt(m[1], 16), mem: false };
    return null;
  }
  const m = ops.match(/#0x([0-9a-f]+)$/i);
  if (m) return { va: parseInt(m[1], 16), mem: false, direct: true };
  return null;
}
