import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Decompiler } from '../js/net/csharp.js';
import { openAssembly, listTypes, entryType, typeIL } from '../js/net/worker.js';
import { colour } from '../js/net/view.js';
import { audit } from './netaudit.mjs';

const file = (n) => new Uint8Array(fs.readFileSync(new URL(`fixtures/${n}`, import.meta.url)));
const all = (md) => { const d = new Decompiler(md); return listTypes(md, d).filter((t) => !t.name.startsWith('<')).map((t) => d.type(t.row)).join('\n'); };

// The expected text was compiled again and gave the same output as the
// original program when it was run, with and without optimisation.
for (const name of ['demo-net', 'demo-net-opt']) {
  test(`${name}: C# stays the text that was proven to behave the same`, () => {
    const got = all(openAssembly(file(`${name}.exe`))), want = new URL(`fixtures/${name}.cs.txt`, import.meta.url);
    if (process.env.UPDATE) fs.writeFileSync(want, got);
    assert.equal(got, fs.readFileSync(want, 'utf8').replace(/\r\n/g, '\n'));
    assert.doesNotMatch(got, /Could not turn|goto /);
  });
  test(`${name}: every block, label and variable is in place`, () => assert.deepEqual(audit(file(`${name}.exe`)).bad, {}));
}

test('the entry type is found and IL lists every method', () => {
  const md = openAssembly(file('demo-net.exe')), t = listTypes(md, new Decompiler(md)), e = t.find((x) => x.row === entryType(md));
  assert.ok(e, 'entry type');
  const il = typeIL(md, e.row);
  assert.match(il, /::Main\(/);
  assert.match(il, /IL_0000: /);
  assert.equal((il.match(/^\.method /gm) || []).length, e.methods);
});

test('colouring never changes the text', () => {
  const md = openAssembly(file('demo-net.exe'));
  for (const [text, il] of [[all(md), false], [typeIL(md, entryType(md)), true], ['<img src=x onerror=alert(1)> "un\\"closed \u011f \u{1f600} @if /* x', false]])
    for (const l of text.split('\n')) assert.equal(colour(l, il).map((x) => x[0]).join(''), l);
});

test('damaged files give an error or some text, never a hang', () => {
  const clean = file('demo-net.exe');
  let seed = 7; const rnd = (n) => (seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff) % n;
  for (let i = 0; i < 150; i++) {
    const b = clean.slice();
    for (let k = 0; k < 12; k++) b[0x200 + rnd(b.length - 0x200)] = rnd(256);
    const t0 = performance.now();
    try { const md = openAssembly(b), d = new Decompiler(md); for (const t of listTypes(md, d)) { try { d.type(t.row); } catch { /* reported to the user */ } typeIL(md, t.row); } } catch { /* reported to the user */ }
    assert.ok(performance.now() - t0 < 5000, `round ${i} took ${Math.round(performance.now() - t0)} ms`);
  }
});

const SYSTEM = 'C:/Windows/Microsoft.NET/Framework64/v4.0.30319/System.dll';
test('a big real library keeps its shape', { skip: !fs.existsSync(SYSTEM) }, () => {
  const r = audit(new Uint8Array(fs.readFileSync(SYSTEM)));
  assert.ok(r.methods > 10000);
  assert.deepEqual(r.bad, {});
});
