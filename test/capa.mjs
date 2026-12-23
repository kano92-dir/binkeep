// node test/capa.mjs <sample> : prints the rules that match, one per line
import fs from 'node:fs';
import { load, sample } from './engine.mjs';
import { createDisassembler } from '../js/disasm.js';
import { extractStrings } from '../js/analysis.js';
import { runCapa } from '../js/capa/features.js';

export async function capa(name) {
  const input = await load(sample(name));
  input.code.funcByVa = new Map(input.code.functions.map((f) => [f.va, f]));
  const pack = JSON.parse(fs.readFileSync(new URL('../vendor/capa/rules.json', import.meta.url)));
  const engine = await createDisassembler(input.model.disasm);
  const t = performance.now();
  const hits = await runCapa({ ...input, pack, engine, strings: extractStrings(input.bytes, 4) });
  engine.close();
  return { hits, ms: Math.round(performance.now() - t), input };
}
if (process.argv[1].endsWith('capa.mjs')) {
  const { hits, ms } = await capa(process.argv[2]);
  console.error(ms, 'ms', hits.length, 'rules');
  for (const h of hits.sort((a, b) => (a.name < b.name ? -1 : 1))) console.log(`${h.name}\t${[...new Set(h.at.map((x) => (x.fn == null ? 'file' : x.fn.toString(16))))].join(',')}`);
}
