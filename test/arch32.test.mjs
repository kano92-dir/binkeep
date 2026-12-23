import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { load, openProgram } from './engine.mjs';
import { createDisassembler } from '../js/disasm.js';
import { ModeMap, findModes } from '../js/arch32.js';
import { buildCfg } from '../js/cfg.js';
import { decode } from '../js/mips.js';
import { parseMarkup, linesToText } from '../js/decomp/markup.js';

const file = (n) => new Uint8Array(fs.readFileSync(new URL(`fixtures/${n}`, import.meta.url)));
const at = (model, name) => [...model.labels].find((x) => x[1] === name)?.[0];
const text = async (p, va) => { const r = await p.decompile(va); assert.ok(r.result, r.error); return linesToText(parseMarkup(r.result)); };

for (const name of ['dyn-arm', 'dyn-thumb', 'dyn-mips', 'dyn-mipsel']) {
  test(`${name}: imports, strings and C`, async () => {
    const input = await load(file(name));
    for (const api of ['printf', 'puts', 'snprintf', 'strcmp']) assert.ok(input.code.apiRefs.has(api), `call to ${api} not found`);
    const p = await openProgram(input);
    const c = (f) => text(p, at(input.model, f));
    assert.match(await c('checksum'), /0x811c9dc5[\s\S]*0x1000193/);
    assert.match(await c('crc32_bytes'), />> 8/);
    assert.match(await c('check_serial'), /snprintf\(\w+,0x10,"%08X",\w+ \^ 0x5a17c0de\)[\s\S]*strcmp/);
    assert.match(await c('day_name'), /< 7[\s\S]*"unknown day"/);
    assert.match(await c('total_balance'), /while/);
  });
}

test('ARM and Thumb are told apart without symbols', async () => {
  for (const name of ['dyn-arm', 'dyn-thumb']) {
    const input = await load(file(name));
    const bytes = input.bytes, model = input.model, spec = { ...model.disasm };
    const right = model.disasm.modes;
    spec.scanned = false;
    spec.modes = new ModeMap();
    spec.seeds = [[at(model, 'main'), right.at(at(model, 'main')).mode === 't'], ...model.disasm.seeds.slice(0, 1)];
    const engine = await createDisassembler(spec);
    findModes({ spec, model, bytes, engine });
    for (const f of ['main', 'checksum', 'rc4', 'check_serial', 'day_name']) assert.equal(spec.modes.at(at(model, f)).mode, right.at(at(model, f)).mode, `${name} ${f}`);
    engine.close();
  }
});

test('MIPS: the instruction after a branch belongs to its block', async () => {
  const { model, bytes } = await load(file('dyn-mipsel'));
  const engine = await createDisassembler(model.disasm);
  const cfg = buildCfg({ engine, model, bytes, start: at(model, 'checksum') });
  assert.ok(cfg.blocks.length >= 3);
  for (const b of cfg.blocks) assert.ok(b.insns.at(-1).look !== 'jump' && b.insns.at(-1).look !== 'ret', 'block ends on the branch itself');
});

test('MIPS instructions read like Capstone', () => {
  const d = (w) => decode(w, 0x400000).join(' ').trim();
  assert.equal(d(0x3c1c0003), 'lui $gp, 3');
  assert.equal(d(0x27bdffe0), 'addiu $sp, $sp, -0x20');
  assert.equal(d(0x03e00008), 'jr $ra');
  assert.equal(d(0x0320f809), 'jalr $t9');
  assert.equal(d(0x1000ffff), 'b 0x400000');
  assert.equal(decode(0xffffffff, 0), null);
});
