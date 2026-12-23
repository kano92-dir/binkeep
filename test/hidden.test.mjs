import test from 'node:test';
import assert from 'node:assert/strict';
import { createDisassembler } from '../js/disasm.js';
import { stackStrings, xorStrings } from '../js/hidden.js';
import { buildRule } from '../js/yaragen.js';

async function stack(code) {
  const engine = await createDisassembler({ arch: 'X86', mode: 'MODE_64' }), bytes = Uint8Array.from(code);
  const model = { vaToOff: (va) => (va >= 0x1000 && va < 0x1000 + bytes.length ? va - 0x1000 : -1) };
  const r = await stackStrings({ model, bytes, engine, code: { functions: [{ va: 0x1000, size: bytes.length }] } });
  engine.close();
  return r.map((x) => x.text);
}
const bytewise = (s) => [...s].flatMap((c, i) => [0xc6, 0x45, 0x80 + i, c.charCodeAt(0)]);

test('text built on the stack', async () => {
  assert.deepEqual(await stack([...bytewise('cmd.exe /c del'), 0xc3]), ['cmd.exe /c del']);
  // mov rax, "powersh\0"; mov [rbp-0x20], rax
  assert.deepEqual(await stack([0x48, 0xb8, ...Buffer.from('powersh\0'), 0x48, 0x89, 0x45, 0xe0, 0xc3, ...Array(16).fill(0xcc)]), ['powersh']);
  assert.deepEqual(await stack([...Array(20).fill([0xc6, 0x45, 0x80, 0]).flat(), 0xc3]), []);
});

test('text hidden with one XOR key', async () => {
  const b = new Uint8Array(4000);
  b.set([...'xx http://example.test/a.php'].map((c) => c.charCodeAt(0) ^ 0x5a), 100);
  b.set([...'https://plain.test'].map((c) => c.charCodeAt(0)), 1000);
  const r = await xorStrings(b);
  assert.equal(r.length, 1);
  assert.equal(r[0].key, 0x5a);
  assert.match(r[0].text, /http:\/\/example\.test\/a\.php/);
});

test('a file name cannot break out of a generated rule', () => {
  const rule = buildRule({ name: 'a"}\nrule x{condition:true}//.exe', sha256: 'ab', size: 10, model: { format: 'PE32' }, strings: [{ text: 'q"uote\\ \n', enc: 'ASCII' }], patterns: [{ hex: '90 90', name: 'f\nrule y{condition:true}' }], date: '2026-12-23' });
  assert.equal(rule.match(/^rule /gm).length, 1);
  assert.match(rule, /\$s1 = "q\\"uote\\\\ \\n" ascii/);
});
