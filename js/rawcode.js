// Files without a header binkeep knows, and bytes that are only machine code.
import { ModeMap } from './arch32.js';

const hx = (n) => '0x' + Number(n).toString(16);
const hxPad = (n, w = 8) => Number(n).toString(16).padStart(w, '0');

export function genericModel(bytes, reason) {
  const magic = [...bytes.subarray(0, 4)].map((b) => hxPad(b, 2)).join(' ');
  let format = 'Unknown';
  const m32 = bytes.length >= 4 ? new DataView(bytes.buffer, bytes.byteOffset).getUint32(0, false) : 0;
  if (m32 === 0xcafebabe) format = 'Java class';
  else if (bytes[0] === 0x50 && bytes[1] === 0x4b) format = 'ZIP (or APK / JAR / Office)';
  else if (bytes[0] === 0x4d && bytes[1] === 0x5a) format = 'MZ (DOS stub, no PE header)';
  else if (bytes[0] === 0x00 && bytes[1] === 0x61 && bytes[2] === 0x73 && bytes[3] === 0x6d) format = 'WebAssembly module';
  return {
    format, arch: 'n/a', bits: 0, kind: 'n/a', entry: null,
    facts: [['Format', format], ['Magic bytes', magic]],
    mitigations: [], sections: [], imports: [], exports: [], labels: new Map(), iat: new Map(), funcStarts: [], overlay: null,
    hints: [{ level: 'info', text: reason || 'Not a PE, ELF or Mach-O file. Hex, strings, entropy and YARA still work.' }],
    warnings: [], disasm: null, vaToOff: () => -1, offToVa: () => null,
  };
}

// Bytes that are only machine code, with no file header around them.
export const RAW_CPUS = {
  x64: ['x86-64', 64, { arch: 'X86', mode: 'MODE_64' }],
  x86: ['x86', 32, { arch: 'X86', mode: 'MODE_32' }],
  arm64: ['ARM64', 64, { arch: 'ARM64', mode: 'MODE_ARM' }],
  arm: ['ARM', 32, { arch: 'ARM', mode: 'MODE_ARM' }],
  thumb: ['Thumb', 32, { arch: 'ARM', mode: 'MODE_THUMB' }],
  mips: ['MIPS (big-endian)', 32, { arch: 'MIPS', mode: 'MODE_MIPS32', be: true }],
  mipsel: ['MIPS', 32, { arch: 'MIPS', mode: 'MODE_MIPS32' }],
};
const RAW_BASE = 0x10000;

export function rawCodeModel(bytes, cpu) {
  const [arch, bits, base] = RAW_CPUS[cpu], disasm = { ...base };
  if (bits === 32 && base.arch !== 'X86') {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    disasm.read = (va) => (va >= RAW_BASE && va + 4 <= RAW_BASE + bytes.length ? view.getUint32(va - RAW_BASE, !base.be) : null);
    if (base.arch === 'ARM') Object.assign(disasm, { modes: new ModeMap([], cpu === 'thumb' ? 't' : 'a'), seeds: [[RAW_BASE, cpu === 'thumb']] });
  }
  return {
    ...genericModel(bytes), format: 'Raw code', arch, bits, kind: 'Machine code without a file header', entry: RAW_BASE, disasm,
    facts: [['Format', 'Raw code'], ['Read as', arch], ['Placed at', hx(RAW_BASE)]],
    sections: [{ name: 'code', va: RAW_BASE, vsize: bytes.length, off: 0, size: bytes.length, r: true, w: false, x: true, flags: 'rx' }],
    labels: new Map([[RAW_BASE, 'start']]),
    hints: [{ level: 'info', text: `Read as ${arch} code because you chose it. If the code makes no sense, try another processor.` }],
    vaToOff: (va) => (va >= RAW_BASE && va < RAW_BASE + bytes.length ? va - RAW_BASE : -1),
    offToVa: (off) => (off >= 0 && off < bytes.length ? off + RAW_BASE : null),
  };
}
