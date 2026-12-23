// node --test test/
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { openProgram } from './engine.mjs';
import { parseMarkup, linesToText } from '../js/decomp/markup.js';
import { cName, cpuOf } from '../js/decomp/program.js';
import { describeToken } from '../js/decomp/view.js';
import { declare } from '../js/decomp/types.js';

const root = new URL('../', import.meta.url);
const BASE = 0x140000000;

// main() { puts("hello world"); return 0; } as x64 Windows code.
function tiny(importName = 'msvcrt!puts') {
  const bytes = new Uint8Array(0x600);
  bytes.set([0x48, 0x83, 0xec, 0x28, 0x48, 0x8d, 0x0d, 0xf5, 0x0f, 0, 0, 0xff, 0x15, 0xef, 0x1f, 0, 0, 0x33, 0xc0, 0x48, 0x83, 0xc4, 0x28, 0xc3], 0);
  bytes.set(new TextEncoder().encode('hello world'), 0x200);
  const section = (name, va, off, w, x) => ({ name, va: BASE + va, off, size: 0x200, vsize: 0x200, w, x });
  return {
    bytes,
    strings: [{ off: 0x200, len: 11, enc: 'ASCII', text: 'hello world' }],
    code: { functions: [{ va: BASE + 0x1000, size: 24, thunk: '' }] },
    model: {
      format: 'PE32+', arch: 'x86-64', disasm: { arch: 'X86', mode: 'MODE_64' }, labels: new Map(),
      iat: new Map([[BASE + 0x3000, importName]]),
      sections: [section('.text', 0x1000, 0, false, true), section('.rdata', 0x2000, 0x200, false, false), section('.data', 0x3000, 0x400, true, false)],
    },
  };
}
const textOf = (r) => { assert.equal(r.error, undefined); return linesToText(parseMarkup(r.result)); };

test('names an import, shows its string and links lines to instructions', async () => {
  const p = await openProgram(tiny());
  assert.deepEqual(p.info.result, { skipped: 0, failed: [] });
  const r = await p.decompile(BASE + 0x1000);
  assert.match(textOf(r), /puts\("hello world"\);\s+return 0;/);
  const line = parseMarkup(r.result).find((l) => l.tokens.some((t) => t.text === 'puts'));
  assert.ok(line.vas.includes(BASE + 0x100b), 'call instruction is linked');
});

test('hostile import names cannot reach the engine or become markup', async () => {
  const evil = 'x!"/><img src=x onerror=alert(1)>\n;}';
  const p = await openProgram(tiny(evil));
  const text = textOf(await p.decompile(BASE + 0x1000));
  assert.doesNotMatch(text, /[<>]img|onerror=/);
  assert.match(cName(evil), /^[A-Za-z_]\w*$/);
  assert.match(cName('9lives'), /^_9lives$/);
  assert.ok(cName('a'.repeat(5000)).length <= 121);
});

test('reports bad addresses and keeps working', async () => {
  const p = await openProgram(tiny());
  const r = await p.decompile(0x10);
  assert.ok(r.error || textOf(r));
  assert.ok(!r.fatal);
  assert.match(textOf(await p.decompile(BASE + 0x1000)), /puts/);
});

test('every declaration parses on 32 and 64 bit', async () => {
  const src = fs.readFileSync(new URL('js/decomp/winapi.js', root), 'utf8');
  const names = [...new Set([...src.matchAll(/^[A-Za-z_].*?\b(\w+)\((?!\/)[^\n]*\)$/gm)].map((m) => m[1]))];
  assert.ok(names.length > 200, `found ${names.length}`);
  for (const [bits, mode, windows] of [[64, 'MODE_64', true], [32, 'MODE_32', true], [64, 'MODE_64', false]]) {
    const t = tiny();
    t.model.disasm.mode = mode;
    if (!windows) t.model.format = 'ELF64';
    if (bits === 32) for (const s of t.model.sections) s.va -= BASE - 0x400000;
    t.model.iat = new Map(names.map((n, i) => [(bits === 32 ? 0x400000 : BASE) + 0x3000 + i * 8, n]));
    t.code = { functions: [] };
    const p = await openProgram(t);
    assert.equal(p.info.error, undefined);
    assert.deepEqual(p.info.result.failed, [], `${bits} bit, windows ${windows}`);
    assert.ok(declare(names, bits, windows).known.size > (windows ? 250 : 70)); // Win32 names are left out elsewhere
  }
});

test('picks a processor only when it is supported', () => {
  const m = (arch, mode, name = arch, format = 'ELF64') => cpuOf({ disasm: arch && { arch, mode }, arch: name, format, sections: [] });
  assert.equal(m('X86', 'MODE_64').cspec, 'x86-64-gcc.cspec');
  assert.equal(m('ARM64', 'MODE_ARM').sla, 'aarch64.sla');
  assert.equal(m('ARM', 'MODE_ARM'), null);
  assert.equal(m('ARM64', 'MODE_ARM', 'ARM64_32'), null);
  assert.equal(m(null), null);
});

test('token descriptions', () => {
  const names = { func: (s) => ({ text: s, va: 5 }), variable: (k) => (k === 'iVar1' ? 'count' : k), string: () => 'hi', hasBytes: (va) => va >= 0x140000000, funcAt: (va) => (va === 0x140001000 ? 'helper' : '') };
  assert.equal(describeToken({ text: 'iVar1', kind: 'var' }, names).text, 'count');
  assert.deepEqual(describeToken({ text: 'uRam0000000140034400', kind: 'global' }, names), { text: 'data_140034400', va: 0x140034400, what: 'data', key: 'data_140034400' });
  assert.equal(describeToken({ text: '0xffffffff80000001', kind: 'const' }, names).text, 'HKEY_CURRENT_USER');
  assert.equal(describeToken({ text: '0x140001000', kind: 'const' }, names).text, 'helper');
  assert.equal(describeToken({ text: '0x140002000', kind: 'const' }, names).what, 'data');
  assert.equal(describeToken({ text: '0x1000', kind: 'const' }, names).what, undefined);
  assert.equal(describeToken({ text: 'code_r0x000140007ef8', kind: '' }, names).text, 'label_140007ef8');
});

test('engine files match the manifest, and nothing needs eval', () => {
  const man = JSON.parse(fs.readFileSync(new URL('vendor/ghidra/manifest.json', root)));
  for (const [name, f] of Object.entries(man.files)) {
    const buf = fs.readFileSync(new URL('vendor/ghidra/' + name, root));
    assert.equal(crypto.createHash('sha256').update(buf).digest('hex'), f.sha256, name);
  }
  for (const f of ['vendor/ghidra/engine.js', 'vendor/yara/libyara-wasm.js']) assert.doesNotMatch(fs.readFileSync(new URL(f, root), 'utf8'), /new Function|\beval\(/, f);
  const html = fs.readFileSync(new URL('index.html', root), 'utf8');
  assert.doesNotMatch(html, /'unsafe-eval'|googleapis|gstatic/);
});

test('offline cache lists every file the app loads', () => {
  const sw = fs.readFileSync(new URL('sw.js', root), 'utf8');
  const need = ['js', ...fs.readdirSync(new URL('js', root), { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => `js/${d.name}`)].flatMap((d) => fs.readdirSync(new URL(d, root)).filter((f) => f.endsWith('.js')).map((f) => `${d}/${f}`));
  const man = JSON.parse(fs.readFileSync(new URL('vendor/ghidra/manifest.json', root)));
  for (const f of [...need, ...Object.keys(man.files).map((f) => 'vendor/ghidra/' + f)]) assert.ok(sw.includes(`'${f}'`), f);
  for (const [, f] of sw.matchAll(/^ {2}'([^']+\.\w+)',$/gm)) assert.ok(fs.existsSync(new URL(f, root)), f);
});

test('pages load nothing from other sites', () => {
  for (const f of ['index.html', 'guide.html', 'compare.html', 'css/style.css', 'css/fonts.css', 'sw.js']) {
    const text = fs.readFileSync(new URL(f, root), 'utf8');
    assert.doesNotMatch(text, /(?:src|href)="https?:[^"]*\.(?:js|css|woff2?|png|svg)"|url\(['"]?https?:|googleapis|gstatic/, f);
  }
});
