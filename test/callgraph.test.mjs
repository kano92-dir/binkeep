import test from 'node:test';
import assert from 'node:assert/strict';
import { buildCallGraph, callPath, neighbourhood } from '../js/callgraph.js';

// main 0x100 calls a 0x200. Table at 0x1008 holds b 0x300, main uses 0x1000.
function fixture() {
  const functions = [0x100, 0x200, 0x300, 0x400].map((va) => ({ va, size: 0x40 }));
  const code = {
    functions,
    funcIndexOf: (va) => functions.findIndex((f) => va >= f.va && va < f.va + f.size),
    xrefs: new Map([[0x200, [0x110 * 4]], [0x1000, [0x120 * 4 + 2]]]),
    apiRefs: new Map([['kernel32!CreateFileW', [0x210 * 4 + 3]]]),
  };
  const bytes = new Uint8Array(0x20);
  new DataView(bytes.buffer).setUint32(8, 0x300, true);
  return { code, bytes, model: { bits: 64, sections: [{ va: 0x1000, off: 0, size: 0x20, x: false }] } };
}

test('paths follow calls first, then pointer tables, and say which', () => {
  const { code, bytes, model } = fixture(), g = buildCallGraph(code, model, bytes);
  assert.deepEqual(callPath(g, [0x100], 0x200).path, [0x100, 0x200]);
  assert.equal(callPath(g, [0x100], 0x200).loose.size, 0);
  const p = callPath(g, [0x100], 0x300);
  assert.deepEqual(p.path, [0x100, 0x300]);
  assert.deepEqual([...p.loose], [0x300]);
  assert.equal(callPath(g, [0x100], 0x400), null);
  assert.deepEqual([...g.apis.get(0x200)], ['CreateFileW']);
});

test('the drawn part stays small and says what it left out', () => {
  const out = new Map([[1, new Set(Array.from({ length: 50 }, (_, i) => i + 2))]]), g = { out, into: new Map(), apis: new Map() };
  const { blocks } = neighbourhood(g, 1, { score: (v) => (v === 51 ? 9 : 0) });
  assert.equal(blocks.length, 11);
  assert.equal(blocks[1].va, 51);
  assert.equal(blocks[0].more, 40);
});
