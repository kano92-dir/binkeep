// Quality and speed survey: node test/survey.mjs <sample> [seconds] [address to print]
import { load, openProgram, sample } from './engine.mjs';
import { parseMarkup, linesToText } from '../js/decomp/markup.js';
const [, , name, secs = '30', show] = process.argv;
const input = await load(sample(name), { maxBytes: 3e6 });
let t = performance.now();
const p = await openProgram(input);
console.log(name, 'open ms', Math.round(performance.now() - t), p.info.error || JSON.stringify({ skipped: p.info.result.skipped, failed: p.info.result.failed.slice(0, 5) }), 'functions', input.code.functions.length, 'imports', p.program.message.imports.length, 'strings', p.program.message.strings.length);
const all = input.code.functions.filter((f) => !f.thunk && f.size > 16);
const step = Math.max(1, Math.floor(all.length / 400));
const st = { n: 0, errors: 0, goto: 0, noLines: 0, linkedLines: 0, lines: 0, api: 0, strings: 0 }, errs = {}, times = [];
let heap0 = 0, heap = 0, best = null;
const T = performance.now();
for (let i = 0; i < all.length && performance.now() - T < secs * 1000; i += step) {
  t = performance.now();
  const r = await p.decompile(all[i].va);
  times.push(performance.now() - t);
  if (times.at(-1) > 3000) console.log('slow', all[i].va.toString(16), 'size', all[i].size, Math.round(times.at(-1)), 'ms');
  st.n++; heap0 ||= r.heap; heap = r.heap;
  if (r.error) { st.errors++; errs[r.error.slice(0, 90)] = (errs[r.error.slice(0, 90)] || 0) + 1; if (r.fatal) { console.log('FATAL at', all[i].va.toString(16)); break; } continue; }
  const lines = parseMarkup(r.result), text = linesToText(lines);
  if (!lines.length) st.noLines++;
  if (/\bgoto /.test(text)) st.goto++;
  st.lines += lines.length; st.linkedLines += lines.filter((l) => l.vas.length).length;
  const api = lines.flatMap((l) => l.tokens).filter((k) => k.name && p.program.shown.has(k.text)).length;
  st.api += api; const str = (text.match(/"[^"]{4,}"/g) || []).length; st.strings += str;
  const score = api * 2 + str * 3 - Math.abs(lines.length - 40) / 4;
  if (!best || score > best.score) best = { score, text };
}
times.sort((a, b) => a - b);
console.log(name, JSON.stringify(st), 'median ms', Math.round(times[times.length >> 1]), 'max ms', Math.round(times.at(-1)), 'heap MB', (heap0 / 1e6).toFixed(0), '->', (heap / 1e6).toFixed(0), errs);
if (show) { const r = await p.decompile(Number(show)); console.log(r.error || linesToText(parseMarkup(r.result))); } else if (best) console.log(best.text);
process.exit(0);
