// Everything the command line and the MCP server can do. Each tool only reads:
// a file is parsed, disassembled and decompiled, but its code never runs on
// this computer. The emulator interprets it inside a closed sandbox.
import fs from 'node:fs';
import path from 'node:path';
import { read, openProgram, scanFamilies } from './node.mjs';
import { isPE, parsePE } from '../js/parsers/pe.js';
import { isELF, parseELF } from '../js/parsers/elf.js';
import { isMachO, parseMachO } from '../js/parsers/macho.js';
import { parseAuthenticode, verifyDigest } from '../js/parsers/pe-extra.js';
import { genericModel, rawCodeModel, RAW_CPUS } from '../js/rawcode.js';
import { createDisassembler } from '../js/disasm.js';
import { goFunctions } from '../js/gotable.js';
import { findMain } from '../js/findmain.js';
import { analyzeCode, decRef } from '../js/codeanalysis.js';
import { extractStrings, categorize, hashes, entropy } from '../js/analysis.js';
import { detectPackers } from '../js/packers.js';
import { cpuOf } from '../js/decomp/program.js';
import { parseMarkup } from '../js/decomp/markup.js';
import { describeToken } from '../js/decomp/view.js';
import { readSig, identify, plainName } from '../js/flirt/sig.js';
import { runCapa } from '../js/capa/features.js';
import { stackStrings, xorStrings } from '../js/hidden.js';
import { collect } from '../js/harvest.js';
import { parseArgs } from '../js/emuargs.js';
import { runOutcome } from '../js/runpanel.js';
import { fingerprint, matchFunctions } from '../js/fndiff.js';
import { isZip, listZip, readEntry, DEFAULT_PASSWORDS } from '../js/zip.js';
import { is7z, open7z } from '../js/sevenzip.js';
import { unpackUpx } from '../js/upx.js';
import { parseDotNet } from '../js/dotnet.js';
import { openAssembly, listTypes, typeIL } from '../js/net/worker.js';
import { Decompiler as CSharp } from '../js/net/csharp.js';

const MAX_FILE = 512 * 1048576;
const hx = (n) => (n == null ? '?' : `0x${Number(n).toString(16)}`);
const oops = (m) => Object.assign(new Error(m), { expected: true });
const last = (k) => k.slice(k.indexOf('!') + 1);

// Text from a file can hold terminal commands or change the reading direction.
export const printable = (s) => String(s).replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`);

/* ---------- Opening ---------- */

function readFile(file) {
  if (typeof file !== 'string' || !file) throw oops('Give the path of a file');
  let st;
  try { st = fs.statSync(file); } catch { throw oops(`Cannot find ${file}`); }
  if (!st.isFile()) throw oops(`${file} is not a file`);
  if (st.size > MAX_FILE) throw oops('Files over 512 MB are not supported');
  return new Uint8Array(fs.readFileSync(file));
}

async function archiveOf(bytes, password = '') {
  if (isZip(bytes)) return { kind: 'ZIP', entries: listZip(bytes), read: (e, pw) => readEntry(bytes, e, pw) };
  if (!is7z(bytes)) return null;
  for (const pw of new Set([password, '', ...DEFAULT_PASSWORDS])) {
    try { const entries = await open7z(bytes, pw); return { kind: '7z', entries, read: (e, p) => e.read(p || pw) }; } catch (e) { if (e.code !== 'password') throw oops(`Cannot read this archive: ${e.message}`); }
  }
  throw oops('The list of files in this archive is encrypted. Give the password.');
}

const DOCUMENTS = /\.(txt|md|html?|url|ini|nfo|jpe?g|png|gif|pdf)$/i;

async function fromArchive(arc, entry, password) {
  const names = arc.entries.map((e) => e.name), bins = arc.entries.filter((e) => !DOCUMENTS.test(e.name));
  const e = entry ? arc.entries.find((x) => x.name === entry) : bins.length === 1 ? bins[0] : null;
  if (!e) throw oops(`${entry ? `There is no file ${entry} in this archive` : 'This is an archive with several files'}. Choose one with "entry": ${names.slice(0, 40).join(', ')}${names.length > 40 ? ` and ${names.length - 40} more` : ''}`);
  let why;
  for (const pw of new Set([password || '', ...(e.encrypted ? DEFAULT_PASSWORDS : [])])) { try { return { name: e.name, bytes: await arc.read(e, pw) }; } catch (err) { why ||= err; } }
  throw oops(`Cannot read ${e.name}: ${e.encrypted ? 'the password is missing or wrong' : why.message}`);
}

class Binary {
  static async open({ path: file, entry, password, unpack, cpu }) {
    let bytes = readFile(file), name = path.basename(file);
    const arc = cpu ? null : await archiveOf(bytes, password);
    if (arc) ({ bytes, name } = await fromArchive(arc, entry, password));
    else if (entry) throw oops('This file is not an archive, so it has no entries');
    if (unpack) { try { bytes = unpackUpx(bytes).bytes; name += ' (unpacked)'; } catch (e) { throw oops(`Cannot unpack this file: ${e.message}`); } }
    if (cpu && !Object.hasOwn(RAW_CPUS, cpu)) throw oops(`Unknown processor ${cpu}. Known: ${Object.keys(RAW_CPUS).join(', ')}`);
    return new Binary(name, bytes, cpu);
  }

  constructor(name, bytes, cpu) {
    this.name = name;
    this.bytes = bytes;
    try { this.model = cpu ? rawCodeModel(bytes, cpu) : isPE(bytes) ? parsePE(bytes) : isELF(bytes) ? parseELF(bytes) : isMachO(bytes) ? parseMachO(bytes) : genericModel(bytes); } catch (e) { this.model = genericModel(bytes, `Header parsing failed: ${e.message}`); }
    this.memo = {};
  }

  once(key, make) { return (this.memo[key] ??= make()); }
  get strings() { return this.once('strings', () => { const l = extractStrings(this.bytes), seen = new Set(l.map((s) => s.text)); for (const t of this.net?.userStrings || []) if (t.length >= 4 && !seen.has(t)) { seen.add(t); l.push({ text: t, off: -1, len: 0, enc: '.NET', cat: categorize(t) }); } return l; }); }
  get net() { return this.once('net', () => { try { return this.model.pe ? parseDotNet(this.bytes, this.model) || false : false; } catch { return false; } }); }

  // Functions, references and names. Library code of Microsoft's compilers is recognised too.
  code() {
    return this.once('code', async () => {
      const { model: m, bytes } = this;
      if (!m.disasm || this.net) throw oops(this.net ? 'This is a .NET program. Use the .NET source tool for its code.' : `No machine code binkeep can read in this file (${m.format}, ${m.arch}).`);
      for (const [va, fn] of goFunctions(m, bytes)) if (!m.labels.has(va) || m.labels.get(va) === 'entry') m.labels.set(va, fn);
      const engine = this.engine = await createDisassembler(m.disasm);
      if (m.format !== 'Raw code') try { this.main = findMain({ engine, model: m, bytes }); } catch { this.main = null; }
      if (this.main && (!m.labels.has(this.main.va) || m.labels.get(this.main.va) === 'entry')) m.labels.set(this.main.va, this.main.name);
      const code = await analyzeCode({ model: m, bytes, engine });
      code.funcByVa = new Map(code.functions.map((f) => [f.va, f]));
      this.lib = await this.library(code);
      for (const [va, n] of this.lib) if (!m.labels.has(va)) m.labels.set(va, n);
      return code;
    });
  }

  async library(code) {
    const { model: m, bytes } = this;
    if (!m.format.startsWith('PE') || m.disasm.arch !== 'X86') return new Map();
    const buf = (p) => { const b = read(p); return b.buffer.slice(b.byteOffset, b.byteOffset + b.length); };
    const trees = [await readSig(buf('vendor/flirt/msvc.sig')), await readSig(buf('vendor/flirt/common.sig'))];
    const functions = code.functions.filter((f) => f.size > 8 && !f.thunk).map((f) => { const o = m.vaToOff(f.va); return { va: f.va, size: f.size, bytes: bytes.slice(o, o + Math.min(f.size, 0x8000)) }; });
    const known = new Map([...m.iat].map(([va, k]) => [va, last(k)]).concat(code.functions.filter((f) => f.thunk).map((f) => [f.va, last(f.thunk)])));
    const by = new Map(functions.map((f) => [f.va, f]));
    const callee = (va, at) => {
      const b = by.get(va).bytes;
      if (at < 1 || at + 4 > b.length) return null;
      const v = b[at] | (b[at + 1] << 8) | (b[at + 2] << 16) | (b[at + 3] << 24), next = va + at + 4 + v;
      if (b[at - 1] === 0xe8 || b[at - 1] === 0xe9) return m.bits === 64 ? next : next >>> 0;
      return b[at - 1] === 0x15 && b[at - 2] === 0xff ? (m.bits === 64 ? next : v >>> 0) : null;
    };
    return new Map([...identify(trees, functions, callee, known)].map(([va, n]) => [va, plainName(n)]).filter(([, n]) => !n.startsWith('?')));
  }

  nameOf(va, code) {
    const n = this.model.labels.get(va), f = code?.funcByVa.get(va);
    return n || (f?.thunk ? `j_${f.thunk.replace(/^.*!/, '')}` : `sub_${va.toString(16)}`);
  }

  // An address, a function name, "main" or "entry".
  async find(target) {
    const code = await this.code(), t = String(target ?? '').trim();
    if (!t) return this.main?.va ?? this.model.entry ?? code.functions[0]?.va ?? null;
    if (/^entry$/i.test(t) && this.model.entry != null) return this.model.entry;
    if (/^main$/i.test(t) && this.main) return this.main.va;
    for (const [va, n] of this.model.labels) if (n === t) return va;
    for (const f of code.functions) if (this.nameOf(f.va, code) === t) return f.va;
    const m = /^(?:0x|sub_)?([0-9a-f]+)h?$/i.exec(t);
    if (m) return parseInt(m[1], 16);
    const low = t.toLowerCase(), near = [...this.model.labels].filter(([, n]) => n.toLowerCase().includes(low));
    if (near.length === 1) return near[0][0];
    throw oops(`No function called ${t}${near.length ? `. Close: ${near.slice(0, 10).map((x) => x[1]).join(', ')}` : ''}`);
  }

  async decompiler() {
    const code = await this.code();
    if (!cpuOf(this.model)) throw oops(`The decompiler does not support ${this.model.arch}`);
    return this.once('engine', () => openProgram({ bytes: this.bytes, model: this.model, code, strings: this.strings }));
  }

  async close() { try { await this.memo.code; this.engine?.close(); } catch { /* never opened */ } }
}

/* ---------- Tools ---------- */

const FILE = {
  path: { type: 'string', description: 'Path of the file to analyse' },
  entry: { type: 'string', description: 'Name of a file inside a ZIP or 7z archive' },
  password: { type: 'string', description: 'Archive password. Usual malware sample passwords are tried without asking' },
  unpack: { type: 'boolean', description: 'Unpack a UPX-packed program in memory first' },
  cpu: { type: 'string', enum: Object.keys(RAW_CPUS), description: 'Read the file as raw machine code of this processor, such as shellcode' },
};
const page = (d) => ({ limit: { type: 'integer', minimum: 1, maximum: 5000, description: `Most rows to return, ${d} by default` }, offset: { type: 'integer', minimum: 0, description: 'Rows to skip' } });
const TARGET = { type: 'string', description: 'Address such as 0x401000, a function name, "main" or "entry"' };
const cut = (rows, a, d) => { const o = a.offset || 0, n = a.limit || d; return { total: rows.length, offset: o, rows: rows.slice(o, o + n) }; };
const more = (r) => (r.offset + r.rows.length < r.total ? `\n(${r.rows.length} of ${r.total} shown, continue with offset ${r.offset + r.rows.length})` : '');
const inFn = (b, code, va) => { const i = code.funcIndexOf(va); return i < 0 ? '' : b.nameOf(code.functions[i].va, code); };

export const TOOLS = [
  {
    name: 'file_info', cmd: 'info', title: 'File overview', about: 'Format, processor, hashes, sections, imports, protections, signature, packer and .NET details of a program.', args: {},
    async run(b) {
      const m = b.model, sum = await hashes(b.bytes), pack = detectPackers(b.bytes, m, b.strings);
      let sig = null;
      if (m.pe) try { sig = parseAuthenticode(b.bytes, m); } catch { /* unreadable signature */ }
      return {
        name: b.name, size: b.bytes.length, format: m.format, arch: m.arch, kind: m.kind, entry: m.entry == null ? null : hx(m.entry), hashes: sum, entropy: +entropy(b.bytes).toFixed(2),
        facts: Object.fromEntries(m.facts), protections: (m.mitigations || []).map((x) => ({ name: x.name || x[0], on: x.on ?? x.ok ?? x[1] })),
        packer: { verdict: pack.verdict, packers: pack.packers, reasons: pack.reasons },
        signature: sig?.signer ? { signer: sig.signer.subject, issuer: sig.signer.issuer, contentUnchanged: await verifyDigest(b.bytes, m, sig).catch(() => null) } : null,
        dotnet: b.net ? { types: b.net.counts.types, methods: b.net.counts.methods, entry: b.net.entry, obfuscator: b.net.obfuscator || null } : null,
        sections: m.sections.map((s) => ({ name: s.name, address: hx(s.va), size: s.size, flags: `${s.r ? 'r' : '-'}${s.w ? 'w' : '-'}${s.x ? 'x' : '-'}`, entropy: +entropy(b.bytes, s.off, Math.min(b.bytes.length, s.off + s.size)).toFixed(2) })),
        imports: m.imports.map((l) => ({ library: l.name || l.lib || l.dll, functions: l.fns.map((f) => f.name || `#${f.ord ?? ''}`) })), exports: m.exports.length,
        notes: m.hints.map((h) => h.text),
      };
    },
    text: (r) => [
      `${r.name}: ${r.format}, ${r.arch}, ${r.kind}, ${r.size.toLocaleString('en')} bytes, entry ${r.entry || 'none'}`, ...Object.entries(r.hashes).map(([k, v]) => `${k}: ${v}`), `Entropy: ${r.entropy} of 8`,
      `Packer: ${r.packer.packers.map((p) => `${p.name} (${p.evidence.join(', ')})`).join('; ') || (r.packer.verdict === 'likely' ? `likely packed: ${r.packer.reasons.join(', ')}` : 'none found')}`,
      r.signature ? `Signed by ${r.signature.signer}. Content ${r.signature.contentUnchanged === true ? 'matches the signature' : r.signature.contentUnchanged === false ? 'was CHANGED after signing' : 'could not be checked'}. Trust in the certificate is not checked.` : '',
      r.dotnet ? `.NET: ${r.dotnet.types} types, ${r.dotnet.methods} methods${r.dotnet.entry ? `, starts at ${r.dotnet.entry}` : ''}${r.dotnet.obfuscator ? `, obfuscated with ${r.dotnet.obfuscator}` : ''}` : '',
      r.protections.length ? `Protections: ${r.protections.map((p) => `${p.name} ${p.on === true ? 'on' : p.on === false ? 'off' : p.on}`).join(', ')}` : '',
      r.sections.length ? `\nSections:\n${r.sections.map((s) => `  ${s.address}  ${s.flags}  ${String(s.size).padStart(9)}  entropy ${s.entropy.toFixed(2)}  ${s.name}`).join('\n')}` : '',
      r.imports.length ? `\nImports:\n${r.imports.map((l) => `  ${l.library}: ${l.functions.slice(0, 60).join(', ')}${l.functions.length > 60 ? ` and ${l.functions.length - 60} more` : ''}`).join('\n')}` : '',
      r.notes.length ? `\nNotes:\n${r.notes.map((n) => `  ${n}`).join('\n')}` : '',
    ].filter(Boolean).join('\n'),
  },
  {
    name: 'list_functions', cmd: 'functions', title: 'List functions', about: 'Functions with address, size, callers and name. Known library functions of Microsoft compilers are marked.',
    args: { filter: { type: 'string', description: 'Only names or addresses containing this text' }, ...page(200) }, rest: 'filter',
    async run(b, a) {
      const code = await b.code(), q = (a.filter || '').toLowerCase();
      const rows = code.functions.map((f) => ({ address: hx(f.va), size: f.size, callers: f.xrefs, name: b.nameOf(f.va, code), library: b.lib.has(f.va), main: b.main?.va === f.va })).filter((f) => !q || f.name.toLowerCase().includes(q) || f.address.includes(q));
      return cut(rows, a, 200);
    },
    text: (r) => r.rows.map((f) => `${f.address}  ${String(f.size).padStart(6)} bytes  ${String(f.callers).padStart(4)} callers  ${f.name}${f.main ? '  [main]' : ''}${f.library ? '  [library]' : ''}`).join('\n') + more(r) || 'No functions match.',
  },
  {
    name: 'decompile', cmd: 'decompile', title: 'Decompile a function', about: 'Turns a native function into C with the Ghidra decompiler. For .NET use dotnet_source.', args: { target: TARGET }, rest: 'target',
    async run(b, a) {
      const va = await b.find(a.target), code = await b.code(), p = await b.decompiler();
      const r = await p.decompile(va);
      if (r.error) { if (r.fatal) b.memo.engine = null; throw oops(`Cannot decompile ${hx(va)}: ${r.error}`); }
      const { vaByName, shown } = p.program, strings = b.once('byOff', () => new Map(b.strings.map((s) => [s.off, s])));
      const names = {
        func: (n) => { const m = /^sub_([0-9a-f]+)$/.exec(n), at = m ? parseInt(m[1], 16) : vaByName.get(n) ?? null; return shown.get(n) ? { text: shown.get(n), va: null } : { text: at == null ? n : b.nameOf(at, code), va: at }; },
        variable: (k) => k, funcAt: (at) => (code.funcByVa.has(at) ? b.nameOf(at, code) : ''), comment: () => '', string: (at) => strings.get(b.model.vaToOff(at))?.text.slice(0, 300) || '',
        hasBytes: (at) => b.model.sections.some((s) => s.va && at >= s.va && at < s.va + s.size),
      };
      const text = parseMarkup(r.result).map((l) => ' '.repeat(l.indent) + l.tokens.map((t) => describeToken(t, names).text).join('')).join('\n').replace(/[ \t]+$/gm, '');
      return { address: hx(va), name: b.nameOf(va, code), code: text };
    },
    text: (r) => `// ${r.name} at ${r.address}\n${r.code}`,
  },
  {
    name: 'disassemble', cmd: 'disasm', title: 'Disassemble', about: 'Machine instructions of a function, or a number of instructions from an address.', args: { target: TARGET, count: { type: 'integer', minimum: 1, maximum: 5000, description: 'Instructions to show. The whole function by default' } }, rest: 'target',
    async run(b, a) {
      const va = await b.find(a.target), code = await b.code(), f = code.funcByVa.get(va), off = b.model.vaToOff(va);
      if (off < 0) throw oops(`${hx(va)} is not inside this file`);
      const end = f && !a.count ? va + f.size : Infinity, rows = [];
      for (const i of b.engine.disasm(b.bytes.subarray(off, off + Math.min(f && !a.count ? f.size : (a.count || 40) * 16, 200000)), va, a.count || 5000)) {
        if (i.address >= end) break;
        const to = [...`${i.opStr}`.matchAll(/0x[0-9a-f]+/gi)].map((m) => parseInt(m[0], 16)), rip = /rip ([+-]) (0x[0-9a-f]+)/.exec(i.opStr);
        if (rip) to.push(i.address + i.size + (rip[1] === '-' ? -1 : 1) * parseInt(rip[2], 16));
        const note = to.map((t) => b.model.iat.get(t) || (code.funcByVa.has(t) && t !== i.address ? b.nameOf(t, code) : '')).find(Boolean) || '';
        rows.push({ address: hx(i.address), bytes: Buffer.from(i.bytes).toString('hex'), text: `${i.mnemonic} ${i.opStr}`.trim(), note });
      }
      return { name: b.nameOf(va, code), rows };
    },
    text: (r) => `${r.name}:\n${r.rows.map((i) => `  ${i.address}  ${i.bytes.padEnd(20)}  ${i.text}${i.note ? `  ; ${i.note}` : ''}`).join('\n')}`,
  },
  {
    name: 'list_strings', cmd: 'strings', title: 'List strings', about: 'Readable text in the file with its place and kind (web address, path, registry key and so on).',
    args: { filter: { type: 'string', description: 'Only strings containing this text' }, kind: { type: 'string', enum: ['url', 'ip', 'registry', 'path', 'module'], description: 'Only this kind of text' }, ...page(200) }, rest: 'filter',
    async run(b, a) {
      const q = (a.filter || '').toLowerCase();
      return cut(b.strings.filter((s) => (!q || s.text.toLowerCase().includes(q)) && (!a.kind || s.cat === a.kind)).map((s) => { const va = s.off < 0 ? null : b.model.offToVa(s.off); return { offset: s.off < 0 ? null : hx(s.off), address: va == null ? null : hx(va), kind: s.cat || '', encoding: s.enc, text: s.text }; }), a, 200);
    },
    text: (r) => r.rows.map((s) => `${(s.address || s.offset || '.NET').padEnd(12)}${s.kind ? ` [${s.kind}]` : ''} ${s.text.slice(0, 2000)}`).join('\n') + more(r) || 'No strings match.',
  },
  {
    name: 'hidden_strings', cmd: 'hidden', title: 'Find hidden strings', about: 'Text that a plain search misses: built on the stack, XOR encoded, or decoded by the program itself while its functions run in the emulator.', args: { seconds: { type: 'integer', minimum: 1, maximum: 100, description: 'Most time to spend in the emulator, 20 by default' } },
    async run(b, a) {
      const code = await b.code(), own = { ...code, functions: code.functions.filter((f) => !b.lib.has(f.va)) }, out = [];
      for (const h of await stackStrings({ model: b.model, bytes: b.bytes, code: own, engine: b.engine })) out.push({ how: h.how || 'stack', address: hx(h.va), text: h.text });
      for (const h of await xorStrings(b.bytes, {})) out.push({ how: `xor${h.key != null ? ` ${hx(h.key)}` : ''}`, address: hx(b.model.offToVa(h.off) ?? h.off), text: h.text });
      let ran = 0;
      const todo = own.functions.filter((f) => f.size >= 24 && f.size < 20000 && !f.thunk), found = new Map();
      if (cpuOf(b.model)) {
        const end = performance.now() + (a.seconds || 20) * 1000;
        for (const f of todo.slice(0, 3000)) {
          if (performance.now() > end) break;
          const r = await (await b.decompiler()).emulate(f.va, [], { limit: 200000, ms: 400, harvest: true });
          if (r.fatal) b.memo.engine = null;
          if (r.result) await collect([{ va: f.va, texts: r.result.texts }], b.bytes, found);
          ran++;
        }
      }
      const have = new Set(out.map((x) => x.text));
      for (const [text, va] of found) if (!have.has(text)) out.push({ how: 'emulated', address: hx(va), text });
      return { ran, total: todo.length, rows: out };
    },
    text: (r) => `${r.rows.map((h) => `${h.address.padEnd(12)} [${h.how}] ${h.text}`).join('\n') || 'No hidden text found.'}\n(${r.ran} of ${r.total} functions were run in the emulator)`,
  },
  {
    name: 'find_references', cmd: 'xrefs', title: 'Find references', about: 'Where an address, function or imported API is used.', args: { target: { ...TARGET, description: `${TARGET.description}, or an API name such as CreateFileW` }, ...page(200) }, rest: 'target', need: ['target'],
    async run(b, a) {
      const code = await b.code();
      let refs = null, name = a.target;
      for (const [k, l] of code.apiRefs) if (k === a.target || last(k).toLowerCase() === String(a.target).toLowerCase()) { refs = [...(refs || []), ...l]; name = k; }
      if (!refs) { const va = await b.find(a.target); refs = code.xrefs.get(va) || []; name = `${b.nameOf(va, code)} at ${hx(va)}`; }
      return { target: name, ...cut(refs.map(decRef).map((r) => ({ from: hx(r.from), kind: r.kind, function: inFn(b, code, r.from) })), a, 200) };
    },
    text: (r) => `${r.total} references to ${r.target}\n${r.rows.map((x) => `  ${x.from}  ${x.kind.padEnd(5)} in ${x.function || 'no known function'}`).join('\n')}${more(r)}`,
  },
  {
    name: 'find_behaviours', cmd: 'behaviours', title: 'Find behaviours', about: 'What the code can do, such as encrypting data or logging keys, with ATT&CK ids and the functions that do it. Uses the capa rules.', args: {},
    async run(b) {
      const code = await b.code(), own = { ...code, functions: code.functions.filter((f) => !b.lib.has(f.va)) };
      const hits = await runCapa({ pack: b.once('pack', () => JSON.parse(read('vendor/capa/rules.json'))), model: b.model, bytes: b.bytes, code: own, engine: b.engine, strings: extractStrings(b.bytes, 4) });
      return hits.filter((h) => !h.ns.startsWith('internal/')).map((h) => ({ name: h.name, group: h.ns, attack: h.attack, functions: [...new Set(h.at.map((x) => x.fn).filter((x) => x != null))].slice(0, 20).map((v) => `${b.nameOf(v, code)} (${hx(v)})`) })).sort((x, y) => (x.group + x.name < y.group + y.name ? -1 : 1));
    },
    text: (r) => r.map((h) => `${h.name}${h.attack.length ? ` [${h.attack.join('; ')}]` : ''}${h.functions.length ? `\n    in ${h.functions.slice(0, 8).join(', ')}${h.functions.length > 8 ? ' and more' : ''}` : ''}`).join('\n') || 'No known behaviour found.',
  },
  {
    name: 'malware_families', cmd: 'families', title: 'Check malware families', about: 'Compares the file with the open YARA rules of ReversingLabs for known malware families and abused certificates. No match does not prove that a file is safe.', args: {},
    async run(b) {
      const parts = [{ bytes: b.bytes, inside: '' }];
      try { parts.push({ bytes: unpackUpx(b.bytes).bytes, inside: 'unpacked' }); } catch { /* not packed with UPX */ }
      return scanFamilies(parts);
    },
    text: (r) => r.map((f) => `${f.type || 'Match'}: ${f.name || f.rule}${f.inside ? ' (in the unpacked program)' : ''}. ${f.about} Rule ${f.rule}.`).join('\n') || 'No match. This does not prove that the file is safe.',
  },
  {
    name: 'emulate', cmd: 'emulate', title: 'Emulate a function', about: 'Interprets one function in a sandbox and reports its result, the library calls it made and the memory it changed. Nothing runs on the real computer.',
    args: { target: TARGET, arguments: { type: 'string', description: 'Arguments, for example: "text", 5, 0x40, hex:DEADBEEF, buffer:64' }, limit: { type: 'integer', minimum: 1, maximum: 50000000, description: 'Most instructions to run' } }, rest: 'target',
    async run(b, a) {
      const va = await b.find(a.target);
      let args;
      try { args = parseArgs(a.arguments || ''); } catch (e) { throw oops(e.message); }
      const r = await (await b.decompiler()).emulate(va, args, { limit: a.limit, ms: 15000 });
      if (r.fatal) b.memo.engine = null;
      if (r.error) throw oops(r.error);
      const x = r.result, bin = (m) => ({ text: m.text, hex: Buffer.from(m.bytes.slice(0, 64)).toString('hex') });
      return { outcome: runOutcome(x), returned: x.ret ?? null, returnedText: x.retText || '', output: x.output || '', calls: x.calls.map((c) => ({ call: `${c.name}(${c.args.join(', ')})`, result: c.known ? c.ret || '' : 'not simulated, returned 0' })), arguments: x.args.map((m) => ({ kind: m.kind, ...bin(m) })), written: x.written.map((m) => ({ address: hx(m.va), size: m.size, ...bin(m) })) };
    },
    text: (r) => [r.outcome, r.output && `Printed: ${r.output}`, r.calls.length && `Library calls:\n${r.calls.map((c) => `  ${c.call} = ${c.result}`).join('\n')}`, r.arguments.length && `Arguments afterwards:\n${r.arguments.map((m) => `  ${m.kind}: ${JSON.stringify(m.text)} ${m.hex}`).join('\n')}`, r.written.length && `Memory changed:\n${r.written.map((m) => `  ${m.address} ${m.size} bytes ${JSON.stringify(m.text)} ${m.hex}`).join('\n')}`].filter(Boolean).join('\n'),
  },
  {
    name: 'dotnet_types', cmd: 'types', title: 'List .NET types', about: 'Types of a .NET program.', args: { filter: { type: 'string', description: 'Only names containing this text' }, ...page(300) }, rest: 'filter',
    async run(b, a) { const n = assembly(b), q = (a.filter || '').toLowerCase(); return cut(n.types.filter((t) => t.name.toLowerCase().includes(q)).map((t) => ({ name: t.name, kind: t.kind, methods: t.methods })), a, 300); },
    text: (r) => r.rows.map((t) => `${t.kind.padEnd(9)} ${t.name} (${t.methods} methods)`).join('\n') + more(r) || 'No types match.',
  },
  {
    name: 'dotnet_source', cmd: 'cs', title: '.NET source code', about: 'Turns a .NET type back into C#, or lists its IL code.', args: { type: { type: 'string', description: 'Full type name from dotnet_types, or the end of it' }, il: { type: 'boolean', description: 'Show IL instead of C#' } }, rest: 'type', need: ['type'],
    async run(b, a) {
      const n = assembly(b), t = n.types.find((x) => x.name === a.type) || n.types.find((x) => x.name.endsWith(`.${a.type}`)) || n.types.find((x) => x.name.toLowerCase().endsWith(String(a.type).toLowerCase()));
      if (!t) throw oops(`There is no type ${a.type} in this program`);
      return { type: t.name, source: a.il ? typeIL(n.md, t.row) : n.cs.type(t.row) };
    },
    text: (r) => r.source,
  },
  {
    name: 'compare_files', cmd: 'compare', title: 'Compare two programs', about: 'Matches the functions of two versions of a program and lists what changed.', args: { other: { type: 'string', description: 'Path of the second, newer file' } }, rest: 'other', need: ['other'],
    async run(b, a) {
      const c = await Binary.open({ path: a.other });
      const prints = async (x) => { const code = await x.code(); return fingerprint({ model: x.model, bytes: x.bytes, code, engine: x.engine, strings: x.strings }); };
      try {
        const m = matchFunctions(await prints(b), await prints(c)), f = (x) => ({ address: hx(x.va), name: x.name || `sub_${x.va.toString(16)}` });
        return { same: m.same.length, changed: m.changed.map((x) => ({ before: f(x.a), after: f(x.b), score: +(x.score ?? x.sim ?? 0).toFixed(2) })), added: m.added.map(f), removed: m.removed.map(f) };
      } finally { await c.close(); }
    },
    text: (r) => `${r.same} functions are the same, ${r.changed.length} changed, ${r.added.length} are new, ${r.removed.length} are gone.\n${[...r.changed.slice(0, 200).map((c) => `changed  ${c.before.address} ${c.before.name} -> ${c.after.address} ${c.after.name} (${Math.round(c.score * 100)}% alike)`), ...r.added.slice(0, 100).map((f) => `new      ${f.address} ${f.name}`), ...r.removed.slice(0, 100).map((f) => `gone     ${f.address} ${f.name}`)].join('\n')}`,
  },
  {
    name: 'list_archive', cmd: 'list', title: 'List an archive', about: 'Files inside a ZIP or 7z archive.', args: {}, whole: true,
    async run({ path: file, password }) { const arc = await archiveOf(readFile(file), password); if (!arc) throw oops('This file is not a ZIP or 7z archive'); return arc.entries.map((e) => ({ name: e.name, size: e.size, encrypted: !!e.encrypted })); },
    text: (r) => r.map((e) => `${String(e.size ?? '?').padStart(12)}  ${e.name}${e.encrypted ? '  (encrypted)' : ''}`).join('\n') || 'The archive is empty.',
  },
];

function assembly(b) {
  if (!b.net) throw oops('This is not a .NET program');
  return b.once('assembly', () => { const md = openAssembly(b.bytes), cs = new CSharp(md); return { md, cs, types: listTypes(md, cs) }; });
}

for (const t of TOOLS) t.schema = { type: 'object', properties: t.whole ? { path: FILE.path, password: FILE.password } : { ...FILE, ...t.args }, required: ['path', ...(t.need || [])], additionalProperties: false };

// A small check of the arguments, enough for the schemas above.
export function check(tool, args) {
  if (!args || typeof args !== 'object' || Array.isArray(args)) throw oops('The arguments must be an object');
  const { properties, required } = tool.schema;
  for (const k of required) if (args[k] == null || args[k] === '') throw oops(`"${k}" is missing`);
  for (const [k, v] of Object.entries(args)) {
    const p = Object.hasOwn(properties, k) ? properties[k] : null;
    if (!p) throw oops(`Unknown argument "${k}"`);
    if (p.type === 'integer' ? !Number.isInteger(v) || v < (p.minimum ?? -Infinity) || v > (p.maximum ?? Infinity) : typeof v !== p.type) throw oops(`"${k}" must be ${p.type === 'integer' ? `a whole number${p.maximum ? ` from ${p.minimum} to ${p.maximum}` : ''}` : `a ${p.type}`}`);
    if (p.enum && !p.enum.includes(v)) throw oops(`"${k}" must be one of ${p.enum.join(', ')}`);
  }
}

// Opened files are kept, so that the next question about one is quick.
const open = new Map();
export async function runTool(name, args) {
  const tool = TOOLS.find((t) => t.name === name);
  if (!tool) throw oops(`Unknown tool ${name}`);
  check(tool, args);
  if (tool.whole) return { tool, data: await tool.run(args) };
  let stamp = '';
  try { const s = fs.statSync(args.path); stamp = `${s.size}:${s.mtimeMs}`; } catch { /* reported by open */ }
  const key = JSON.stringify([path.resolve(args.path), stamp, args.entry, args.password, args.unpack, args.cpu]);
  let b = open.get(key);
  if (!b) {
    b = await Binary.open(args);
    if (open.size >= 4) { const [k, old] = open.entries().next().value; open.delete(k); await old.close(); }
  }
  open.delete(key);
  open.set(key, b);
  return { tool, data: await tool.run(b, args) };
}

export function unpackFile(from, to) {
  const r = unpackUpx(readFile(from));
  fs.writeFileSync(to, r.bytes, { flag: 'wx' });
  return r;
}
