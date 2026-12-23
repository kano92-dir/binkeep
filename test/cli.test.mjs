import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { TOOLS, runTool, printable } from '../cli/tools.mjs';
import { createServer } from '../cli/mcp.mjs';
import { findMain } from '../js/findmain.js';
import { parsePE } from '../js/parsers/pe.js';
import { createDisassembler } from '../js/disasm.js';

const fx = (n) => fileURLToPath(new URL(`fixtures/${n}`, import.meta.url)), BIN = fileURLToPath(new URL('../cli/binkeep.mjs', import.meta.url));
const run = async (name, args) => { const { tool, data } = await runTool(name, args); return { data, text: tool.text(data) }; };
const cli = (...a) => new Promise((done) => execFile(process.execPath, [BIN, ...a], { maxBuffer: 1e8 }, (e, out, err) => done({ code: e?.code ?? 0, out, err })));

test('main is found in programs without symbols', async () => {
  for (const [n, va] of [['crackme-x64.exe', 0x140001300], ['crackme-x86.exe', 0x401300], ['secrets-x64.exe', 0x140001000]]) {
    const bytes = new Uint8Array(fs.readFileSync(fx(n))), model = parsePE(bytes), engine = await createDisassembler(model.disasm);
    assert.equal(findMain({ engine, model, bytes })?.va, va, n);
    engine.close();
  }
});

test('native tools answer about a program', async () => {
  const p = { path: fx('crackme-x64.exe') };
  assert.match((await run('file_info', p)).text, /PE32\+, x86-64[^]*SHA-256: [0-9a-f]{64}[^]*Imports:/);
  const f = (await run('list_functions', { ...p, limit: 3 }));
  assert.equal(f.data.rows.length, 3);
  assert.match(f.text, /continue with offset 3/);
  assert.match((await run('decompile', { ...p, target: 'main' })).text, /main\(int param_1/);
  assert.match((await run('disassemble', { ...p, target: '0x140001300', count: 2 })).text, /push rbp\n.*push rsi$/);
  assert.match((await run('find_references', { ...p, target: 'strcmp' })).text, /in sub_1400012b0/);
  await assert.rejects(run('decompile', { ...p, target: 'nothing_here' }), /No function called/);
});

test('emulation, hidden text and behaviours', async () => {
  assert.equal((await run('emulate', { path: fx('dyn-x64'), target: 'checksum', arguments: '"hello", 5' })).data.returned, '0x4f9f2cab');
  assert.match((await run('hidden_strings', { path: fx('secrets-x64.exe') })).text, /https:\/\/hidden\.example\/x/);
  assert.match((await run('find_behaviours', { path: fx('secrets-x64.exe') })).text, /RC4[^]*in sub_/);
});

test('.NET types, C# and IL', async () => {
  const p = { path: fx('demo-net.exe') };
  assert.match((await run('dotnet_types', { ...p, filter: 'program' })).text, /class +Shop\.Program/);
  assert.match((await run('dotnet_source', { ...p, type: 'Program' })).text, /namespace Shop[^]*internal static class Program/);
  assert.match((await run('dotnet_source', { ...p, type: 'Shop.Program', il: true })).text, /IL_0000/);
  await assert.rejects(run('decompile', p), /\.NET/);
  await assert.rejects(run('dotnet_types', { path: fx('dyn-x64') }), /not a \.NET program/);
});

test('raw machine code and arguments are checked', async () => {
  const f = path.join(os.tmpdir(), `binkeep-test-${process.pid}.bin`);
  fs.writeFileSync(f, Buffer.from('31c040c3', 'hex')); // xor eax, eax; inc eax; ret
  try { assert.match((await run('decompile', { path: f, cpu: 'x86' })).text, /return 1/); } finally { fs.unlinkSync(f); }
  for (const [a, why] of [[{}, /"path" is missing/], [{ path: 'x', nope: 1 }, /Unknown argument/], [{ path: 'x', limit: 0 }, /whole number/], [{ path: 'x', cpu: 'z80' }, /one of/], [{ path: 5 }, /must be a string/], [{ path: 'no-such-file' }, /Cannot find/], [{ path: 'x', constructor: 1 }, /Unknown argument/]]) await assert.rejects(run('list_functions', a), why);
});

test('text from a file cannot control the terminal', () => assert.equal(printable('a\x1b[2J\u202eb\tc\n'), 'a\\x1b[2J\\x202eb\tc\n'));

test('the command line: results, JSON, errors', async () => {
  const [a, b, c, d] = await Promise.all([cli('functions', fx('dyn-x64'), 'checksum', '--json'), cli('info', 'missing.exe'), cli('help'), cli('functions', fx('dyn-x64'), '--bad')]);
  assert.equal(JSON.parse(a.out).rows[0].name, 'checksum');
  assert.deepEqual([b.code, b.out, b.err.trim()], [1, '', 'Cannot find missing.exe']);
  for (const t of TOOLS) assert.ok(c.out.includes(`  ${t.cmd} <file>`), t.cmd);
  assert.match(d.err, /Unknown option --bad/);
});

const META = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': {} };

test('MCP over standard input: old and new clients', async () => {
  const p = spawn(process.execPath, [BIN, 'mcp']), got = new Map(), lines = [];
  let rest = '', wake = () => {};
  p.stdout.on('data', (x) => { rest += x; for (let i; (i = rest.indexOf('\n')) >= 0; rest = rest.slice(i + 1)) { const m = JSON.parse(rest.slice(0, i)); lines.push(m); got.set(m.id, m); } wake(); });
  const ask = async (m) => { p.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', ...m })}\n`); while (!got.has(m.id)) await new Promise((r) => { wake = r; }); return got.get(m.id); };
  // new
  const d = (await ask({ id: 'd', method: 'server/discover', params: { _meta: META } })).result;
  assert.equal(d.resultType, 'complete');
  assert.ok(d.supportedVersions.includes('2026-07-28') && d.capabilities.tools && d.ttlMs > 0 && d.cacheScope === 'public');
  assert.equal(d._meta['io.modelcontextprotocol/serverInfo'].name, 'binkeep');
  const l = (await ask({ id: 1, method: 'tools/list', params: { _meta: META } })).result;
  assert.equal(l.tools.length, TOOLS.length);
  assert.ok(l.tools.every((t) => /^[a-z_]+$/.test(t.name) && t.inputSchema.type === 'object' && t.annotations.readOnlyHint));
  const c = (await ask({ id: 2, method: 'tools/call', params: { _meta: META, name: 'emulate', arguments: { path: fx('dyn-x64'), target: 'checksum', arguments: '"hello", 5' } } })).result;
  assert.equal(c.isError, false);
  assert.match(c.content[0].text, /Returned 0x4f9f2cab/);
  const v = (await ask({ id: 3, method: 'tools/list', params: { _meta: { ...META, 'io.modelcontextprotocol/protocolVersion': '1900-01-01' } } })).error;
  assert.equal(v.code, -32022);
  assert.ok(v.data.supported.includes('2026-07-28'));
  assert.equal((await ask({ id: 4, method: 'initialize', params: { _meta: META } })).error.code, -32601);
  // old
  const i = (await ask({ id: 5, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } } })).result;
  assert.equal(i.protocolVersion, '2025-06-18');
  assert.equal(i.resultType, undefined);
  assert.equal((await ask({ id: 6, method: 'initialize', params: { protocolVersion: '1999-01-01' } })).result.protocolVersion, '2025-11-25');
  p.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
  assert.deepEqual((await ask({ id: 7, method: 'ping' })).result, {});
  const e = (await ask({ id: 8, method: 'tools/call', params: { name: 'file_info', arguments: { path: 'missing' } } })).result;
  assert.deepEqual([e.isError, e.content[0].text], [true, 'Cannot find missing']);
  assert.equal((await ask({ id: 9, method: 'tools/call', params: { name: 'format_disk' } })).error.code, -32602);
  p.stdin.write('not json\n');
  assert.equal((await ask({ id: 10, method: 'nope' })).error.code, -32601);
  assert.equal(lines.filter((m) => m.error?.code === -32700).length, 1);
  p.stdin.end();
  assert.equal(await new Promise((r) => p.on('exit', r)), 0);
});

test('MCP: a stuck or cancelled job is stopped and the next one still runs', async () => {
  const url = new URL(`data:text/javascript,${encodeURIComponent("import { parentPort as p } from 'node:worker_threads'; p.on('message', ({ id, args }) => { p.postMessage({ id, started: true }); while (args.stuck); p.postMessage({ id, text: 'fine' }); });")}`);
  const out = [], s = createServer({ version: '0', send: (m) => out.push(m), timeout: 400, workerUrl: url });
  const call = (id, a) => s.message(JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'file_info', arguments: a } }));
  await Promise.all([call(1, { stuck: true }), call(2, {})]);
  const by = (id) => out.find((m) => m.id === id)?.result;
  assert.match(by(1).content[0].text, /Stopped after 0\.4 seconds/);
  assert.equal(by(1).isError, true);
  assert.equal(by(2).content[0].text, 'fine');
  const stuck = call(3, { stuck: true }), next = call(4, {});
  await new Promise((r) => setTimeout(r, 150));
  await s.message(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 3 } }));
  await Promise.all([stuck, next]);
  assert.equal(by(3), undefined);
  assert.equal(by(4).content[0].text, 'fine');
  await s.close();
});
