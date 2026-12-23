import test from 'node:test';
import assert from 'node:assert/strict';
import { load, sample, hasSample } from './engine.mjs';
import { createDisassembler } from '../js/disasm.js';
import { fingerprint, matchFunctions, lineDiff, evenOut } from '../js/fndiff.js';

const prints = async (bytes) => {
  const input = await load(bytes);
  const engine = await createDisassembler(input.model.disasm);
  const out = await fingerprint({ ...input, engine });
  engine.close();
  return { input, out };
};

test('line diff rebuilds both sides', () => {
  const a = 'a b c d e f'.split(' '), b = 'a x c d f g'.split(' ');
  const d = lineDiff(a, b);
  assert.deepEqual(d.filter((x) => x[0] !== '+').map((x) => x[1]), a);
  assert.deepEqual(d.filter((x) => x[0] !== '-').map((x) => x[1]), b);
  assert.equal(d.filter((x) => x[0] !== ' ').length, 4);
  assert.equal(lineDiff(a, b, 1).filter((x) => x[0] === ' ').length, 1);
});

test('variable numbers and addresses are not differences', () => {
  const pair = (va) => (va === 0x10 ? 'f1' : va === 0x20 ? 'f1' : '');
  assert.deepEqual(evenOut(['iVar3 = sub_10(data_140001000);'], pair), evenOut(['iVar7 = sub_20(data_140002000);'], pair));
  assert.notDeepEqual(evenOut(['iVar1 - iVar2'], pair), evenOut(['iVar1 - iVar1'], pair));
});

test('a file matches itself completely', { skip: !hasSample('where64.exe') }, async () => {
  const { out } = await prints(sample('where64.exe'));
  const m = matchFunctions(out, out);
  assert.equal(m.changed.length + m.added.length + m.removed.length, 0);
  assert.equal(m.same.length, out.length);
});

test('one patched instruction shows as exactly one changed function', { skip: !hasSample('cmd.exe') }, async () => {
  const a = await prints(sample('cmd.exe'));
  const bytes = sample('cmd.exe');
  const f = a.input.code.functions.find((x) => x.va === 0x140020c64);
  const o = a.input.model.vaToOff(f.va);
  // Turn the first short or near conditional jump into its opposite.
  let at = -1;
  for (let i = o + 0x20; i < o + f.size; i++) if (bytes[i] === 0x0f && (bytes[i + 1] & 0xfe) === 0x84) { at = i + 1; break; }
  assert.ok(at > 0);
  bytes[at] ^= 1;
  const b = await prints(bytes);
  const m = matchFunctions(a.out, b.out);
  assert.deepEqual(m.changed.map((c) => c.a.va), [f.va]);
  assert.equal(m.added.length + m.removed.length, 0);
});
