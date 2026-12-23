import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { parseResources } from '../js/parsers/pe-extra.js';
import { decodeReport, normalizeReport, encodeReport } from '../js/report.js';

const read = (p) => fs.readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const EVIL = '"\'><img src=x onerror=alert(1)>';

test('a resource language written as text never reaches the page as text', () => {
  const b = new Uint8Array(1024), d = new DataView(b.buffer), root = 0x100;
  const level = (o, id, target) => { d.setUint16(root + o + 14, 1, true); d.setUint32(root + o + 16, id >>> 0, true); d.setUint32(root + o + 20, target >>> 0, true); };
  level(0, 10, 0x80000020);
  level(0x20, 1, 0x80000040);
  level(0x40, 0x80000080, 0x60);
  d.setUint32(root + 0x60, 0x200, true); d.setUint32(root + 0x64, 4, true);
  d.setUint16(root + 0x80, EVIL.length, true);
  [...EVIL].forEach((c, i) => d.setUint16(root + 0x82 + i * 2, c.charCodeAt(0), true));
  const { items } = parseResources(b, { pe: { dirs: [{}, {}, { rva: root }], rvaToOff: (v) => v } });
  assert.equal(items.length, 1);
  assert.equal(items[0].lang, 0);
});

test('a hostile share link keeps only values of the expected kind', async () => {
  const r = normalizeReport({ v: 1, app: 'binkeep', size: EVIL, created: EVIL, sha256: EVIL, entry: EVIL, stringCount: EVIL, sections: [{ va: EVIL, size: EVIL, flags: EVIL, entropy: EVIL }], strings: [{ off: EVIL, cat: EVIL }], yara: [{ matches: EVIL }], functions: { count: EVIL }, packing: { verdict: EVIL }, signature: { intact: EVIL }, hints: [{ level: EVIL }], capabilities: [{ attack: EVIL }], notes: { names: { [EVIL]: 'x', 4096: 'main' } } });
  assert.ok(!JSON.stringify(r).includes('onerror'));
  assert.deepEqual(r.notes.names, { 4096: 'main' });
  await assert.rejects(decodeReport(await encodeReport('a'.repeat(5 << 20))), /too large/);
  await assert.rejects(decodeReport('AA<script>'), /Bad share token/);
});

test('the pages allow no inline script, no eval and no other host', () => {
  for (const f of ['index.html', 'guide.html', 'compare.html']) {
    const csp = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(read(f))?.[1];
    assert.ok(csp?.startsWith("default-src 'none'"), f);
    assert.ok(!/script-src[^;]*'unsafe-inline'|'unsafe-eval'|https?:|\*/.test(csp), f);
    assert.match(csp, /base-uri 'none'; form-action 'none'/);
  }
});

test('every worker that reads files gives up the network', () => {
  assert.match(read('js/families.worker.js'), /goOffline\(\);\s+for/);
  for (const f of ['js/net/worker.js', 'js/flirt/worker.js']) assert.match(read(f), /^import '.*offline\.js';/m, f);
  assert.match(read('js/decomp/worker.js'), /'fetch', 'XMLHttpRequest', 'WebSocket'/);
});
