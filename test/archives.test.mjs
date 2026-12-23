import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import zlib from 'node:zlib';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { open7z, is7z } from '../js/sevenzip.js';
import { unpackUpx } from '../js/upx.js';
import { load } from './engine.mjs';

const url = (n) => new URL(`fixtures/${n}`, import.meta.url);
const file = (n) => new Uint8Array(fs.readFileSync(url(n)));
const sha = (b) => createHash('sha256').update(b).digest('hex');

for (const n of ['lzma', 'bcj', 'bz', 'delta', 'defl', 'aes', 'aeshdr']) {
  test(`7z: ${n}`, async () => {
    const b = file(`packed/${n}.7z`), locked = n.startsWith('aes');
    assert.ok(is7z(b));
    if (n === 'aeshdr') { await assert.rejects(open7z(b), { code: 'password' }); await assert.rejects(open7z(b, 'wrong'), { code: 'password' }); }
    const entries = await open7z(b, 'infected');
    for (const want of ['dyn-x86', 'dyn-thumb']) {
      const e = entries.find((x) => x.name.endsWith(want));
      assert.equal(e.encrypted, locked);
      if (locked) await assert.rejects(e.read('wrong'), { code: 'password' });
      assert.deepEqual(await e.read('infected'), file(want));
    }
  });
}

test('7z: damaged archives give an error and never hang', async () => {
  const good = file('packed/bcj.7z');
  let errors = 0;
  for (let i = 0; i < 300; i++) {
    const b = good.slice();
    for (let k = 0; k < 4; k++) b[(i * 7919 + k * 104729) % b.length] ^= 1 + ((i + k) % 255);
    try { for (const e of await open7z(b)) await e.read(); } catch { errors++; }
  }
  assert.ok(errors > 290);
});

test('UPX: Windows and Linux programs come back as they were', async () => {
  // Hashes of what "upx -d" itself writes.
  assert.equal(sha(unpackUpx(file('packed/x64-nrv2e.exe')).bytes), 'e964578c1a959c6823a245a7c13c897a58dc913d18e13f904cbf5624517ddb0c');
  assert.equal(sha(unpackUpx(file('packed/x86-lzma.exe')).bytes), 'fb837e95f27e148877ab5e4c9d0e0233172e07902685eee3e86fe9e483526d94');
  const linux = unpackUpx(file('packed/linux-nrv2b'));
  assert.equal(sha(linux.bytes), '8e2b5f0515a947ca3d40cb4b8b188757b70b66607d02806c044604544f1909a5');
  const { model: m } = await load(unpackUpx(file('packed/x64-nrv2e.exe')).bytes);
  assert.ok(m.imports.some((l) => /ole32/i.test(l.dll ?? l.lib ?? l.name) && l.fns.some((f) => f.name === 'CoCreateInstance')));
});

test('UPX: damaged files give an error and never hang', () => {
  for (const n of ['x64-nrv2e.exe', 'x86-lzma.exe', 'linux-nrv2b']) {
    const good = file(`packed/${n}`);
    for (let i = 0; i < 60; i++) {
      const b = good.slice();
      for (let k = 0; k < 3; k++) b[(i * 7919 + k * 104729 + 0x200) % b.length] ^= 0x55;
      try { unpackUpx(b); } catch (e) { assert.ok(e instanceof Error); }
    }
  }
});

test('malware family rules compile and match their own patterns', async () => {
  const root = fileURLToPath(new URL('../', import.meta.url));
  const yara = await createRequire(import.meta.url)(`${root}vendor/yara/libyara-wasm.js`)();
  const list = (v) => Array.from({ length: v.size() }, (_, i) => v.get(i));
  const text = zlib.gunzipSync(fs.readFileSync(`${root}vendor/families/families.yar.gz`)).toString();
  const info = JSON.parse(fs.readFileSync(`${root}vendor/families/info.json`, 'utf8'));
  assert.equal((text.match(/^rule /gm) || []).length, info.rules);
  // Bytes made up from the first patterns of a few rules, not real malware.
  const rules = text.split(/^(?=rule )/m).slice(1).filter((r) => /uint16\(0\) == 0x5A4D/.test(r) && !/ at |pe\.|\||\[|"/.test(r.slice(r.indexOf('strings:')))).slice(0, 40);
  assert.equal(rules.length, 40);
  const bytes = [0x4d, 0x5a, ...new Array(62).fill(0)];
  for (const r of rules) for (const m of r.matchAll(/=\{([0-9A-F?]+)\}/gi)) bytes.push(...m[1].match(/../g).map((x) => (x.includes('?') ? parseInt(x.replace(/\?/g, '0'), 16) : parseInt(x, 16))));
  const names = rules.map((r) => /^rule (\w+)/.exec(r)[1]);
  const res = yara.run(new Uint8Array(bytes), text);
  assert.deepEqual(list(res.compileErrors).filter((e) => !e.warning), []);
  const hit = new Set(list(res.matchedRules).map((r) => r.ruleName));
  assert.deepEqual(names.filter((n) => !hit.has(n)), []);
  // Clean programs match nothing.
  for (const n of ['dyn-x64', 'secrets-x64.exe', 'secrets-x86.exe', 'crackme-x64.exe']) assert.equal(yara.run(file(n), text).matchedRules.size(), 0, n);
});
