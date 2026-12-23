// Real programs from samples/ (not in the repository), whole and damaged.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { openProgram, load, sample, hasSample } from './engine.mjs';
import { parseMarkup } from '../js/decomp/markup.js';
import { describeProgram } from '../js/decomp/program.js';

test('Go programs keep their names and a readable stack', { skip: !hasSample('esbuild-linux') }, async () => {
  const input = await load(sample('esbuild-linux'), { maxBytes: 3e6 });
  assert.ok([...input.model.labels.values()].includes('main.main'));
  const p = await openProgram(input);
  let bad = 0, n = 0;
  for (const f of input.code.functions.filter((x) => x.size > 60 && !/^(runtime|internal|_rt|sync|gosave)/.test(input.model.labels.get(x.va) || '')).slice(0, 80)) {
    const r = await p.decompile(f.va);
    if (r.error) continue;
    n++;
    if (/register0x/.test(r.result)) bad++;
  }
  assert.ok(n > 20 && bad / n < 0.1, `${bad} of ${n} lost the stack pointer`);
});

test('truncated files and damaged headers never break the engine', { skip: !hasSample('where64.exe') }, async () => {
  let seed = 11;
  const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  const good = sample('where64.exe');
  let opened = 0, rejected = 0;
  for (let round = 0; round < 40; round++) {
    let bytes = good.slice();
    if (round % 2) bytes = bytes.slice(0, 0x400 + Math.floor(rnd() * (good.length - 0x400)));
    else for (let i = 0; i < 6; i++) bytes[0x80 + Math.floor(rnd() * 0x380)] = Math.floor(rnd() * 256);
    // A file the parser or the app turns down with a message is fine, a crash is not.
    let input;
    try { input = await load(bytes); describeProgram(input); } catch { rejected++; continue; }
    const p = await openProgram(input);
    assert.ok(!p.info.fatal, `round ${round}: ${p.info.error}`);
    for (const f of input.code.functions.slice(0, 15)) {
      const r = await p.decompile(f.va);
      assert.ok(!r.fatal, `round ${round}: ${r.error}`);
    }
    opened++;
  }
  assert.ok(opened >= 10, `${opened} opened, ${rejected} rejected`);
});

test('damaged code never breaks the engine', { skip: !hasSample('where64.exe') }, async () => {
  let seed = 7;
  const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  const input = await load(sample('where64.exe'));
  const text = input.model.sections.find((s) => s.x);
  const t0 = performance.now();
  let calls = 0, errors = 0;
  for (let round = 0; round < 12 && performance.now() - t0 < 25000; round++) {
    const bytes = input.bytes.slice();
    for (let i = 0; i < 40 * (round + 1); i++) bytes[text.off + Math.floor(rnd() * text.size)] = Math.floor(rnd() * 256);
    const p = await openProgram({ ...input, bytes });
    for (const f of input.code.functions.filter((x) => x.size > 40).slice(0, 60)) {
      const r = await p.decompile(f.va + Math.floor(rnd() * 8));
      calls++;
      assert.ok(!r.fatal, `${r.error} at ${f.va.toString(16)} round ${round}`);
      if (r.error) errors++; else parseMarkup(r.result);
    }
  }
  assert.ok(calls > 200, `${calls} calls, ${errors} clean errors`);
});

test('a call to the next instruction does not split a function', async () => {
  const { bytes, model, code } = await load(new Uint8Array(fs.readFileSync(new URL('fixtures/dyn-x86', import.meta.url))));
  const at = [...model.labels].find((x) => x[1] === 'main')[0], f = code.functions.find((x) => x.va === at), o = model.vaToOff(at);
  assert.ok(Buffer.from(bytes.subarray(o, o + f.size)).includes(Buffer.from('e8000000005b', 'hex')), 'the call and what follows are in main');
});
