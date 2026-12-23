// Test helper: runs js/decomp/worker.js against the real engine inside Node.
import fs from 'node:fs';
import { read } from '../cli/node.mjs';

export { startEngine, openProgram } from '../cli/node.mjs';

const root = new URL('../', import.meta.url);

const { isPE, parsePE } = await import('../js/parsers/pe.js');
const { isELF, parseELF } = await import('../js/parsers/elf.js');
const { isMachO, parseMachO } = await import('../js/parsers/macho.js');
const { createDisassembler } = await import('../js/disasm.js');
const { goFunctions } = await import('../js/gotable.js');
const { analyzeCode } = await import('../js/codeanalysis.js');
const { extractStrings } = await import('../js/analysis.js');

export const sample = (name) => new Uint8Array(read('samples/' + name));
export const hasSample = (name) => fs.existsSync(new URL('samples/' + name, root));

export async function load(bytes, { maxBytes } = {}) {
  const model = isPE(bytes) ? parsePE(bytes) : isELF(bytes) ? parseELF(bytes) : isMachO(bytes) ? parseMachO(bytes) : null;
  if (!model?.disasm) throw new Error('Not a supported program');
  for (const [va, fn] of goFunctions(model, bytes)) if (!model.labels.has(va)) model.labels.set(va, fn);
  const engine = await createDisassembler(model.disasm);
  const code = await analyzeCode({ model, bytes, engine, maxBytes });
  engine.close();
  return { bytes, model, code, strings: extractStrings(bytes) };
}
