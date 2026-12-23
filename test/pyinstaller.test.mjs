import test from 'node:test';
import assert from 'node:assert/strict';
import { deflateSync } from 'node:zlib';
import { openPyInstaller } from '../js/pyinstaller.js';

const be = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };
function build(files, { claim } = {}) {
  let body = Buffer.alloc(0);
  const rows = files.map(([name, type, text]) => {
    const data = deflateSync(Buffer.from(text)), n = Buffer.from(name + '\0');
    const row = Buffer.concat([be(18 + n.length), be(body.length), be(claim ?? data.length), be(text.length), Buffer.from([1, type.charCodeAt(0)]), n]);
    body = Buffer.concat([body, data]);
    return row;
  });
  const toc = Buffer.concat(rows), total = body.length + toc.length + 88;
  const cookie = Buffer.concat([Buffer.from('MEI\x0c\x0b\x0a\x0b\x0e', 'latin1'), be(total), be(body.length), be(toc.length), be(312), Buffer.alloc(64)]);
  return new Uint8Array(Buffer.concat([Buffer.from('MZ bootloader'), body, toc, cookie, Buffer.from('certificate')]));
}

test('lists and unpacks the files, own scripts first', async () => {
  const r = await openPyInstaller(build([['lib.dll', 'b', 'x'.repeat(99)], ['main', 's', 'print(1)']]));
  assert.equal(r.python, '3.12');
  assert.deepEqual(r.entries.map((e) => e.name), ['main.pyc', 'lib.dll']);
  assert.equal(new TextDecoder().decode(await r.entries[0].read()), 'print(1)');
});

test('damaged tables are refused, not followed', async () => {
  assert.equal(await openPyInstaller(build([['main', 's', 'x']], { claim: 0xffffffff })), null);
  assert.equal(await openPyInstaller(new Uint8Array(5000)), null);
  const good = build([['main', 's', 'print(1)'], ['a', 'x', 'b']]);
  for (let i = 0; i < good.length; i++) { const b = good.slice(); b[i] ^= 0xff; await openPyInstaller(b); }
});
