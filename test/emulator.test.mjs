import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { load, openProgram } from './engine.mjs';
import { parseArgs } from '../js/emuargs.js';
import { collect } from '../js/harvest.js';
import { findGuids } from '../js/decomp/types.js';
import { parseMarkup, linesToText } from '../js/decomp/markup.js';
import { suggestArgs } from '../js/runpanel.js';

const file = (n) => new Uint8Array(fs.readFileSync(new URL(`fixtures/${n}`, import.meta.url)));
const hex = (b) => Buffer.from(b).toString('hex');

for (const name of ['dyn-x64', 'dyn-x86', 'dyn-arm64', 'dyn-arm', 'dyn-mips', 'dyn-mipsel']) {
  test(`${name}: known answers from the emulator`, async () => {
    const input = await load(file(name)), p = await openProgram(input);
    const at = (f) => [...input.model.labels].find((x) => x[1] === f)[0];
    const run = async (f, args) => { const r = await p.emulate(at(f), parseArgs(args)); assert.ok(r.result?.ok, r.error || r.result.error || r.result.why); return r.result; };
    assert.equal((await run('checksum', '"hello", 5')).ret, '0x4f9f2cab'); // FNV-1a
    assert.equal((await run('crc32_bytes', '"123456789", 9')).ret, '0xcbf43926'); // the CRC-32 check value
    assert.equal(hex((await run('rc4', '"Key", 3, "Plaintext", 9')).args[1].bytes.subarray(0, 9)), 'bbf316e8d940af0ad3'); // published RC4 vector
    assert.equal((await run('day_name', '2')).retText, 'Wednesday');
    const r = await run('check_serial', '"alice", "nope"');
    const right = r.calls.find((c) => c.name === 'strcmp').args[0]; // the expected serial shows up in the comparison
    assert.match(right, /^"[0-9A-F]{8}"$/);
    assert.equal(BigInt((await run('check_serial', `"alice", ${right}`)).ret) & 0xffn, 1n);
  });
}

for (const name of ['secrets-x64.exe', 'secrets-x86.exe']) {
  test(`${name}: decoded text, COM calls and identifiers`, async () => {
    const input = await load(file(name)), p = await openProgram(input);
    assert.deepEqual(p.info.result.failed, []);
    const results = [], code = [];
    for (const f of input.code.functions.filter((x) => x.size >= 24 && !x.thunk).slice(0, 12)) {
      results.push({ va: f.va, texts: (await p.emulate(f.va, [], { limit: 200000, harvest: true })).result?.texts });
      code.push(linesToText(parseMarkup((await p.decompile(f.va)).result)));
    }
    assert.ok((await collect(results, input.bytes)).has('https://hidden.example/x'));
    const all = code.join('\n');
    assert.match(all, /lpVtbl->EnumObjects\)\(\w+,\(HWND\)0x0,0x60,/);
    assert.match(all, /CoCreateInstance\([^;]*CLSCTX_INPROC_SERVER/);
    const ids = [...(await findGuids(input.model, input.bytes)).values()];
    assert.ok(ids.includes('IID_IShellLinkW') && ids.includes('ShellLink'));
  });
}

test('runaway code stops at the limit, and the engine still works', async () => {
  const input = await load(file('dyn-x64')), p = await openProgram(input);
  const at = (f) => [...input.model.labels].find((x) => x[1] === f)[0];
  const r = await p.emulate(at('crc32_bytes'), parseArgs('"x", 0x7fffffff'), { limit: 20000 });
  assert.equal(r.result.why, 'step limit');
  assert.ok((await p.emulate(at('day_name'), parseArgs('0'))).result.ok);
  assert.ok((await p.decompile(at('day_name'))).result);
});

test('argument line', () => {
  assert.deepEqual(parseArgs('"a,\\"b", 5, -1, 0x10, buffer:8, \'A\'').map((a) => a.value), ['a,"b', '5', '-1', '16', 8, '65']);
  assert.equal(hex(parseArgs('hex:DE AD be ef')[0].value), 'deadbeef');
  for (const bad of ['"open', 'foo', '1,,2', 'hex:123', '1,']) assert.throws(() => parseArgs(bad));
  assert.equal(suggestArgs('uint sub_1(byte *param_1,char *s,int n)'), 'buffer:256, "text", 1');
  assert.equal(suggestArgs('int main(void)'), '');
});
