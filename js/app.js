import { isPE, parsePE } from './parsers/pe.js';
import { isELF, parseELF } from './parsers/elf.js';
import { isMachO, parseMachO } from './parsers/macho.js';
import { parseResources, parseAuthenticode, verifyDigest } from './parsers/pe-extra.js';
import { entropy, entropyBlocks, extractStrings, hashes, flagApi, categorize } from './analysis.js';
import { createDisassembler, classify, isUnconditionalEnd, operandTarget } from './disasm.js';
import { findMain } from './findmain.js';
import { goFunctions } from './gotable.js';
import { parseDotNet } from './dotnet.js';
import { detectCapabilities } from './capabilities.js';
import { open7z, is7z } from './sevenzip.js';
import { unpackUpx } from './upx.js';
import { isZip, listZip, readEntry, DEFAULT_PASSWORDS } from './zip.js';
import { isDex, parseDex } from './android.js';
import { hashLinks, capsCard, dotnetCard, dotnetPanel, loadApk, apkModel, apkStrings, androidCard, androidPanel, filesTable } from './extras.js';
import { detectPackers } from './packers.js';
import { analyzeCode, codeSize, decRef } from './codeanalysis.js';
import { createNotes } from './notes.js';
import { runYara, SAMPLE_RULES } from './yara.js';
import { scanFamilies, describeFamily, FAMILY_SOURCE } from './families.js';
import { buildReport, encodeReport, decodeReport, reportMarkdown } from './report.js';
import { profileOf, diffProfiles } from './diff.js';
import { createPalette, fuzzy } from './palette.js';
import { genericModel, rawCodeModel, RAW_CPUS } from './rawcode.js';
import { buildCfg, layoutCfg } from './cfg.js';
import { Decompiler } from './decomp/client.js';
import { NetClient, wireSource } from './net/view.js';
import { cpuOf } from './decomp/program.js';
import { renderCode, codeText } from './decomp/view.js';
import { linesToText } from './decomp/markup.js';
import { runCapa } from './capa/features.js';
import { plainName } from './flirt/sig.js';
import { openPyInstaller } from './pyinstaller.js';
import { buildCallGraph, callPath, neighbourhood } from './callgraph.js';
import { behaviourHtml, bestAddress } from './behaviour.js';
import { stackStrings, xorStrings } from './hidden.js';
import { harvestStrings } from './harvest.js';
import { drawRun, suggestArgs } from './runpanel.js';
import { parseArgs } from './emuargs.js';
import { findGuids } from './decomp/types.js';
import { pickStrings, codePattern, buildRule } from './yaragen.js';
import { fingerprint, matchFunctions, lineDiff, evenOut, maskRow } from './fndiff.js';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const hx = (n) => '0x' + Number(n).toString(16);
const hxPad = (n, w = 8) => Number(n).toString(16).padStart(w, '0');
const fmtSize = (n) => n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(2)} MB`;
const tick = () => new Promise((r) => setTimeout(r, 16));
const store = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* storage blocked */ } },
};
const ICON_SEARCH = '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>';

const SECTION_COLORS = ['#e4e4e8', '#a9a9b2', '#cfcfd6', '#8c8c95', '#d9d9df', '#b7b7bf', '#9e9ea7', '#c3c3ca'];
const HIGH_ENTROPY = 7.2;
const AUTO_CODE_LIMIT = 8 * 1048576;
const YARA_KEY = 'binkeep.yaraRules';

const state = {
  name: '',
  bytes: null,
  model: null,
  strings: [],
  stringByOff: new Map(),
  blocks: null,
  totalEntropy: null,
  hashes: null,
  packing: null,
  resources: null,
  signature: null,
  code: null,
  codeRun: { ctrl: null, running: false },
  yara: null,
  notes: createNotes(),
  compare: null,
  hexSel: null,
  hexList: null,
  strList: null,
  fnList: null,
  iconUrl: null,
  tab: 'overview',
  dotnet: null,
  apk: null,
  caps: null,
  archive: null,
  parent: null,
  insight: { capa: null, byFn: new Map(), lib: new Map(), hidden: [], graph: null, ctrl: null, busy: '' },
  calls: { root: null, history: [] },
  dis: { engine: null, enginePromise: null, history: [], start: null, next: null, items: [], sel: null },
  cfg: { graph: null, layout: null, sel: null, busy: 0, history: [], view: { x: 0, y: 0, k: 1 } },
  decomp: { start: null, lines: null, history: [], engine: null, sel: null, token: null },
};

/* ---------- File loading ---------- */

const fileInput = $('#fileInput');
fileInput.addEventListener('change', () => {
  if (fileInput.files[0]) loadFile(fileInput.files[0]);
  fileInput.value = '';
});

let dragDepth = 0;
window.addEventListener('dragenter', (e) => {
  if (![...e.dataTransfer.types].includes('Files')) return;
  dragDepth++;
  $('#dragOverlay').hidden = false;
  $('#dropzone').classList.add('over');
});
window.addEventListener('dragleave', () => {
  dragDepth = Math.max(0, dragDepth - 1);
  if (!dragDepth) { $('#dragOverlay').hidden = true; $('#dropzone').classList.remove('over'); }
});
window.addEventListener('dragover', (e) => e.preventDefault());
window.addEventListener('drop', (e) => {
  e.preventDefault();
  dragDepth = 0;
  $('#dragOverlay').hidden = true;
  $('#dropzone').classList.remove('over');
  const f = e.dataTransfer.files[0];
  if (f) loadFile(f);
});

async function loadFile(file) {
  if (file.size > 512 * 1048576) {
    toast('Files over 512 MB are not supported in the browser.');
    return;
  }
  showLoading(`Reading ${file.name}...`);
  const buf = await file.arrayBuffer();
  await analyze(file.name, buf);
}

function showLoading(text) {
  $('#emptyState').hidden = true;
  $('#report').hidden = true;
  $('#shared').hidden = true;
  $('#loadingState').hidden = false;
  $('#loadingText').textContent = text;
}

/* ---------- Analysis ---------- */

function rawCodeCard() {
  const m = state.model, chosen = m.format === 'Raw code';
  if (state.apk || (!chosen && m.format !== 'Unknown') || state.bytes.length > 16 * 1048576) return '';
  return `<div class="card"><div class="card-head"><h2>${chosen ? 'Read as another processor' : 'Is this shellcode or a memory dump?'}</h2></div><div class="toolbar">${Object.entries(RAW_CPUS).map(([k, [name]]) => `<button class="btn" type="button" data-rawcode="${k}"${name === m.arch ? ' disabled' : ''}>Read as ${name} code</button>`).join('')}</div><p class="muted small">Opens the bytes in the disassembler, the graph and the decompiler.</p></div>`;
}
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-rawcode]');
  if (b) analyze(state.name, state.bytes.buffer, { raw: true, rawCode: b.dataset.rawcode, parent: state.parent });
});

function parseAny(bytes) {
  try {
    if (isPE(bytes)) return parsePE(bytes);
    if (isELF(bytes)) return parseELF(bytes);
    if (isMachO(bytes)) return parseMachO(bytes);
    return genericModel(bytes);
  } catch (err) {
    console.error(err);
    return genericModel(bytes, `Header parsing failed (${err.message}). The file may be truncated or malformed.`);
  }
}

function sectionEntropies(model, bytes) {
  for (const s of model.sections) {
    const end = Math.min(bytes.length, s.off + s.size);
    s.entropy = s.size > 0 && s.off < bytes.length ? entropy(bytes, s.off, end) : null;
  }
}

async function analyze(name, buf, opts = {}) {
  const bytes = new Uint8Array(buf);
  if (!opts.raw && isZip(bytes)) {
    try { return await openZip(name, buf); } catch (err) { console.error(err); }
  }
  if (!opts.raw && is7z(bytes)) return open7zip(name, buf);
  if (!opts.raw && isDex(bytes)) {
    try { opts = { ...opts, apk: dexOnly(bytes) }; } catch (err) { console.error(err); }
  }
  state.codeRun.ctrl?.abort();
  Object.assign(state, {
    name, bytes, hexSel: null, hashes: null, code: null, yara: null, compare: null,
    packing: null, resources: null, signature: null,
    dotnet: null, apk: opts.apk || null, caps: null, parent: opts.parent || null, bundle: null,
  });
  $('#archive').hidden = true;
  state.codeRun = { ctrl: null, running: false };
  state.notes.reset();
  if (state.iconUrl) { URL.revokeObjectURL(state.iconUrl); state.iconUrl = null; }
  resetDisasm();
  resetCfg();
  resetDecompiler();
  resetInsight();

  showLoading('Parsing headers...');
  await tick();
  const model = opts.rawCode ? rawCodeModel(bytes, opts.rawCode) : parseAny(bytes);
  if (model.sections.length && !opts.rawCode) {
    try { state.bundle = await openPyInstaller(bytes); } catch (err) { console.error(err); }
    if (state.bundle) model.hints.unshift({ level: 'warn', text: `Made with PyInstaller: a Python ${state.bundle.python} program packed into one file. The real program is in the Files tab, not in this code.` });
  }
  if (state.apk) {
    apkModel(state.apk, model);
    if (!state.apk.entries.length) { model.format = 'Android DEX'; model.kind = 'Android bytecode'; model.facts[0] = ['Format', 'Android DEX']; }
  }
  if (model.pe) {
    try { state.dotnet = parseDotNet(bytes, model); } catch (err) { console.error(err); }
  }
  // Go programs carry their own function names, even when stripped.
  for (const [va, fn] of goFunctions(model, bytes)) if (!model.labels.has(va) || model.labels.get(va) === 'entry') model.labels.set(va, fn);
  sectionEntropies(model, bytes);
  state.model = model;
  $('#disDecompile').hidden = $('#cfgDecompile').hidden = !canDecompile();

  showLoading('Measuring entropy and extracting strings...');
  await tick();
  state.blocks = entropyBlocks(bytes, 1200);
  state.totalEntropy = entropy(bytes);
  state.strings = state.apk ? apkStrings(state.apk) : extractStrings(bytes);
  if (state.dotnet) {
    const seen = new Set(state.strings.map((x) => x.text));
    for (const t of state.dotnet.userStrings) if (t.length >= 4 && !seen.has(t)) { seen.add(t); state.strings.push({ text: t, off: -1, len: 0, enc: '.NET', cat: categorize(t) }); }
  }
  state.stringByOff = new Map(state.strings.map((s) => [s.off, s]));
  const lang = detectToolchain(model, state.strings);
  if (lang) model.hints.unshift({ level: 'info', text: lang });
  state.packing = detectPackers(bytes, model, state.strings);
  try { state.caps = detectCapabilities({ model, strings: state.strings, dotnet: state.dotnet, apk: state.apk }); } catch (err) { console.error(err); state.caps = []; }
  if (model.pe) {
    try { state.resources = parseResources(bytes, model); } catch (err) { console.error(err); }
    try { state.signature = parseAuthenticode(bytes, model); } catch (err) { console.error(err); }
  }

  $('#loadingState').hidden = true;
  $('#report').hidden = false;
  $('#fileMeta').hidden = false;
  $$('.report-only').forEach((el) => { el.hidden = false; });
  $('#fileName').textContent = name;
  $('#fileName').title = name;
  $('#fileFormat').textContent = `${model.format}${model.arch !== 'n/a' ? ' · ' + model.arch : ''}`;
  document.title = `${name} · binkeep`;
  renderFileIcon();

  $('[data-tab="resources"]').hidden = !state.resources?.items.length;
  $('[data-tab="dotnet"]').hidden = !state.dotnet;
  $('[data-tab="android"]').hidden = !state.apk;
  const packed = state.apk?.entries.length ? state.apk.entries : state.bundle?.entries;
  $('[data-tab="files"]').hidden = !packed;
  state.net?.stop();
  state.net = null;
  $('[data-panel="dotnet"]').innerHTML = state.dotnet ? dotnetPanel(state.dotnet) : '';
  $('[data-panel="android"]').innerHTML = state.apk ? androidPanel(state.apk) : '';
  $('[data-panel="files"]').innerHTML = packed ? `<div class="card"><div class="card-head"><h2>Files in this ${state.apk ? 'app' : 'program'}</h2><span class="muted small">${packed.length.toLocaleString()} files · ${state.apk ? 'open native libraries and DEX files on their own' : 'the author\'s own scripts come first'}</span></div>${filesTable(packed)}</div>` : '';
  const back = $('#archiveBack');
  back.hidden = !state.parent;
  if (state.parent) back.textContent = `\u2190 ${state.parent.name}`;
  $('[data-tab="diff"]').hidden = true;
  $('[data-panel="diff"]').innerHTML = '';

  renderSummary();
  renderBrief();
  drawEntropy();
  renderOverview();
  renderSections();
  renderImports();
  renderExports();
  setupStrings();
  setupHex();
  renderFunctions();
  renderResources();
  renderYaraIdle();
  updateTabCounts();
  const want = location.hash.slice(1);
  selectTab(want && !want.startsWith('r=') ? want : 'overview');

  hashes(bytes).then((h) => {
    if (state.bytes !== bytes) return;
    state.hashes = h;
    state.notes.load(h['SHA-256']);
    renderHashes();
    renderNotesCard();
    refreshNames();
  }).catch(() => {});
  if (state.signature?.digest) {
    verifyDigest(bytes, model, state.signature).then((ok) => {
      if (state.bytes !== bytes) return;
      state.signature.intact = ok;
      renderSignatureCard();
      applyTips($('#sigCard'));
      renderBrief();
    }).catch(() => {});
  }
  maybeAutoAnalyze();
  findFamilies();
  if (store.get(YARA_KEY)?.trim()) runYaraNow(true);
}

function detectToolchain(model, strings) {
  const names = new Set(model.sections.map((s) => s.name));
  const has = (re) => strings.some((s) => re.test(s.text));
  if (names.has('.gopclntab') || names.has('.go.buildinfo') || names.has('__DATA_CONST,__go_buildinfo') || has(/^\s*Go build(inf| ID)/) || has(/^go1\.\d+/)) {
    const v = strings.find((s) => /^go1\.\d+(\.\d+)?$/.test(s.text));
    return `Built with Go${v ? ' (' + v.text + ')' : ''}. Function names live in .gopclntab even when stripped.`;
  }
  if (has(/\/rustc\/[0-9a-f]{40}/) || has(/rust_panic|core::panicking/)) return 'Built with Rust (rustc paths found in strings)';
  if (has(/^Nim(Main|_\w+)/) || has(/@m\.\.@s/)) return 'Built with Nim';
  if (has(/^PyInstaller|_MEIPASS|pyi-runtime-tmpdir/)) return 'PyInstaller bundle: Python bytecode is packed in the overlay';
  if (has(/^Electron\/|electron\.asar/)) return 'Electron app';
  if (has(/AU3!EA06/)) return 'Compiled AutoIt script';
  if (has(/NullsoftInst/) && has(/NSIS Error/)) return 'NSIS installer';
  if (has(/^Inno Setup Setup Data/)) return 'Inno Setup installer';
  if (has(/^GCC: \(/)) return `Compiled with ${strings.find((s) => /^GCC: \(/.test(s.text)).text}`;
  return '';
}

/* ---------- Names (labels, user renames, analysis) ---------- */

function fnAt(va) { return state.code?.funcByVa.get(va) || null; }

function funcName(va) {
  const n = state.notes.name(va) || state.model.labels.get(va);
  if (n) return n;
  const f = fnAt(va);
  if (f?.thunk) return `j_${f.thunk.replace(/^.*!/, '')}`;
  return `sub_${va.toString(16)}`;
}

// Label shown above an instruction in the disassembly, if any.
function labelAt(va) {
  const n = state.notes.name(va) || state.model.labels.get(va);
  if (n) return n;
  if (fnAt(va)) return funcName(va);
  if (state.code?.jumpTargets.has(va)) return `loc_${va.toString(16)}`;
  return '';
}

function containingFunc(va) {
  const c = state.code;
  if (!c) return null;
  const i = c.funcIndexOf(va);
  if (i < 0) return null;
  const f = c.functions[i];
  return va < f.va + Math.max(f.size, 1) || va - f.va < 0x4000 ? f : null;
}

function whereIs(va) {
  const f = containingFunc(va);
  if (!f) return hx(va);
  const d = va - f.va;
  return d ? `${funcName(f.va)}+${hx(d)}` : funcName(f.va);
}

function apiKey(lib, fn) {
  const m = state.model;
  if (m.format.startsWith('PE')) return `${lib.replace(/\.dll$/i, '')}!${fn.name || '#' + fn.ordinal}`;
  return fn.name;
}

function refreshNames() {
  if (state.fnList) drawFunctions();
  if (state.dis.items.length) rerenderDisasm();
}

/* ---------- Summary + overview ---------- */

function flaggedImports() {
  const out = [];
  for (const lib of state.model.imports) {
    for (const fn of lib.fns) {
      const cat = flagApi(fn.name);
      if (cat) out.push({ lib: lib.lib, name: fn.name, cat });
    }
  }
  return out;
}

function renderSummary() {
  const m = state.model;
  const total = state.totalEntropy;
  const flagged = flaggedImports().length;
  const fnCount = state.code ? state.code.functions.length.toLocaleString() : state.codeRun.running ? '...' : m.disasm ? '-' : 'n/a';
  const stats = [
    ['Format', m.format],
    ['Architecture', m.arch],
    ['Size', fmtSize(state.bytes.length)],
    ['Entropy', `${total.toFixed(2)} / 8`, total > HIGH_ENTROPY ? 'warn' : ''],
    ['Flagged APIs', String(flagged), flagged > 10 ? 'warn' : ''],
    ['Functions', fnCount],
  ];
  const nCaps = (state.caps || []).filter((c) => !c.weak).length;
  if (state.apk) {
    stats.splice(3, 3,
      ['Classes', state.apk.classes.length.toLocaleString()],
      ['Permissions', String(state.apk.permissions.length), state.apk.manifest?.dangerous.length ? 'warn' : ''],
      ['Behaviours', String(nCaps), nCaps ? 'warn' : '']);
  } else if (state.dotnet) {
    stats.splice(4, 2, ['.NET types', state.dotnet.counts.types.toLocaleString()], ['Behaviours', String(nCaps), nCaps ? 'warn' : '']);
  } else {
    stats.splice(4, 1, ['Behaviours', String(nCaps), nCaps > 3 ? 'warn' : '']);
  }
  $('#summary').innerHTML = stats.map(([k, v, cls]) => `<dl class="stat"><dt>${k}</dt><dd class="${cls || ''}">${esc(v)}</dd></dl>`).join('');
  applyTips($('#summary'));
}

/* ---------- Quick read: a plain-language summary for people new to this ---------- */

const CAPS = {
  injection: ['bad', 'Can write into other running programs'],
  keyboard: ['bad', 'Can watch what you type'],
  network: ['warn', 'Can connect to the internet'],
  'anti-debug': ['warn', 'Checks whether someone is debugging it'],
  persistence: ['warn', 'Can change the registry or install services'],
  execution: ['info', 'Can start other programs'],
  crypto: ['info', 'Uses encryption'],
};

function plainKind() {
  const m = state.model;
  const fact = (k) => m.facts.find(([key]) => key === k)?.[1] || '';
  const kind = String(m.kind || '');
  if (m.pe) {
    if (kind === 'DLL') return 'library (DLL)';
    if (kind.startsWith('Driver')) return 'driver';
    const sub = fact('Subsystem');
    if (/console/i.test(sub)) return 'command-line program';
    if (/GUI/.test(sub)) return 'program with a window';
    return 'program';
  }
  if (/executable/i.test(kind)) return 'program';
  if (/shared object|dynamic library|dylib/i.test(kind)) return 'library';
  if (/object/i.test(kind)) return 'object file (not linked yet)';
  return kind.toLowerCase() || 'file';
}

function briefItems() {
  const m = state.model;
  const items = [];
  // Who made it
  if (m.pe) {
    const s = state.signature;
    if (!s) items.push({ lv: 'warn', text: 'No digital signature inside the file', sub: 'Nothing proves who made it. Windows system files are often signed separately, so this alone is not alarming.' });
    else if (s.error && !s.certs.length) items.push({ lv: 'warn', text: 'Has a signature that could not be read' });
    else {
      const who = s.signer?.subject?.CN || s.signer?.subject?.O || 'an unknown publisher';
      if (s.intact === false) items.push({ lv: 'bad', text: `Signed by ${who}, but changed after signing`, sub: 'Someone modified the file after it was signed.' });
      else items.push({ lv: 'ok', text: `Signed by ${who}` });
    }
  } else if (m.macho) {
    const s = m.macho.codeSig;
    if (!s) items.push({ lv: 'warn', text: 'Not signed' });
    else if (s.adhoc) items.push({ lv: 'warn', text: 'Ad-hoc signed, with no developer identity' });
    else items.push({ lv: 'ok', text: `Signed${s.team ? ` by developer team ${s.team}` : ''}` });
  }
  // Hidden code
  const p = state.packing;
  if (p && m.disasm) {
    if (p.packers.length) items.push({ lv: 'bad', text: `Packed with ${p.packers.map((x) => x.name).join(', ')}`, sub: canUnpack() ? 'The real program is packed inside. binkeep can unpack it, see the Packing card.' : 'The real code is compressed or encrypted and only appears when the program runs.', tab: 'overview' });
    else if (p.verdict === 'likely') items.push({ lv: 'warn', text: 'Looks packed or encrypted', sub: 'Part of the real code may be hidden until it runs.' });
    else if (p.verdict === 'maybe') items.push({ lv: 'warn', text: 'Might be packed' });
    else items.push({ lv: 'ok', text: 'Not packed, the code can be read as is' });
  }
  // Known malware
  if (state.families?.length) for (const f of state.families.slice(0, 4)) items.unshift({ lv: 'bad', ...describeFamily(f), tab: 'yara' });
  else if (state.families) items.push({ lv: 'ok', text: `No match among ${FAMILY_SOURCE.rules} known malware rules`, sub: 'This does not prove the file is safe. New or changed malware is not in the list.', tab: 'yara' });
  // What it can do
  const cats = new Set(flaggedImports().map((f) => f.cat));
  const caps = Object.entries(CAPS).filter(([c]) => cats.has(c));
  for (const [, [lv, text]] of caps) items.push({ lv, text, tab: 'imports' });
  if (m.imports.length && !caps.length) items.push({ lv: 'ok', text: 'No risky-looking imports', tab: 'imports' });
  const strong = (state.caps || []).filter((c) => !c.weak);
  const BAD = /Collection|Credential|Impact|Exfiltration/;
  const covered = (x) => (cats.has('keyboard') && /keystrokes/.test(x.name)) || (cats.has('injection') && /Inject|Hollow/.test(x.name));
  for (const c of strong.filter((x) => (BAD.test(x.tactic) || /Inject|Hollow|bypass|Defender/.test(x.name)) && !covered(x)).slice(0, 4)) items.push({ lv: 'bad', text: c.name, sub: `MITRE ATT&CK ${c.attack}`, tab: 'overview', caps: 1 });
  // Addresses inside
  const urls = new Set(), ips = new Set();
  for (const s of state.strings) {
    if (s.cat === 'url') urls.add(s.text);
    else if (s.cat === 'ip') ips.add(s.text);
  }
  if (urls.size || ips.size) {
    const parts = [urls.size && `${urls.size} web address${urls.size > 1 ? 'es' : ''}`, ips.size && `${ips.size} IP address${ips.size > 1 ? 'es' : ''}`].filter(Boolean);
    items.push({ lv: 'info', text: `Contains ${parts.join(' and ')}`, tab: 'strings', cat: urls.size ? 'url' : 'ip' });
  }
  // Known threats
  const y = state.yara;
  if (y) {
    const n = y.rules.length;
    items.push(n
      ? { lv: 'bad', text: `${n} YARA rule${n > 1 ? 's' : ''} matched: ${y.rules.slice(0, 3).map((r) => r.name).join(', ')}${n > 3 ? '...' : ''}`, tab: 'yara' }
      : { lv: 'ok', text: 'None of your YARA rules matched', tab: 'yara' });
  } else items.push({ lv: 'idle', text: 'Check against YARA rules', tab: 'yara' });
  return items;
}

function apkBriefItems() {
  const a = state.apk, man = a.manifest || {};
  const items = [];
  if (a.sig.debugKey) items.push({ lv: 'warn', text: 'Signed with the Android debug key', sub: 'A development build. Apps from a store are signed with the developer\'s own key.' });
  else if (a.sig.v1.length || a.sig.v2) items.push({ lv: 'ok', text: 'Signed by its developer' });
  else if (a.entries.length) items.push({ lv: 'warn', text: 'Not signed', sub: 'Android will not install it as is.' });
  if (man.app?.debuggable) items.push({ lv: 'warn', text: 'Debugging is switched on', sub: 'Normal for test builds, unusual for released apps.' });
  const d = man.dangerous || [];
  if (d.length) items.push({ lv: d.length > 4 ? 'bad' : 'warn', text: `Asks for ${d.length} sensitive permission${d.length > 1 ? 's' : ''}`, sub: d.slice(0, 5).map((x) => x.replace(/^android\.permission\./, '')).join(', '), tab: 'overview' });
  else if (man.permissions) items.push({ lv: 'ok', text: 'No sensitive permissions' });
  for (const c of (state.caps || []).filter((x) => !x.weak).slice(0, 4)) items.push({ lv: /Collection|Credential/.test(c.tactic) ? 'bad' : 'warn', text: c.name, sub: `MITRE ATT&CK ${c.attack}`, tab: 'overview', caps: 1 });
  const urls = new Set(state.strings.filter((x) => x.cat === 'url').map((x) => x.text));
  if (urls.size) items.push({ lv: 'info', text: `Contains ${urls.size} web address${urls.size > 1 ? 'es' : ''}`, tab: 'strings', cat: 'url' });
  if (a.nativeLibs.length) items.push({ lv: 'info', text: `Ships ${a.nativeLibs.length} native librar${a.nativeLibs.length > 1 ? 'ies' : 'y'}`, sub: 'Open them from the Files tab to disassemble.', tab: 'files' });
  const y = state.yara;
  items.push(y ? (y.rules.length ? { lv: 'bad', text: `${y.rules.length} YARA rule${y.rules.length > 1 ? 's' : ''} matched`, tab: 'yara' } : { lv: 'ok', text: 'None of your YARA rules matched', tab: 'yara' }) : { lv: 'idle', text: 'Check against YARA rules', tab: 'yara' });
  return items;
}

function renderBrief() {
  const m = state.model;
  const el = $('#brief');
  if (state.apk) {
    const man = state.apk.manifest;
    const head = man ? `Android app${man.package ? ` · ${man.package}` : ''}` : 'Android bytecode (DEX)';
    el.innerHTML = briefHtml(head, `${m.arch} · ${fmtSize(state.bytes.length)}`, apkBriefItems());
    applyTips(el);
    return;
  }
  if (!m.disasm && !m.pe && !m.macho && !m.format.startsWith('ELF')) {
    el.innerHTML = `<div class="brief-head"><span class="brief-kicker">Quick read</span><h3>Not a program file binkeep can read</h3><p class="muted">Detected as ${esc(m.format)}. The hex view and strings still work.</p></div>`;
    applyTips(el);
    return;
  }
  const platform = m.pe ? 'Windows' : m.macho ? 'macOS' : 'Linux';
  const bits = m.bits || (/64/.test(m.arch) ? 64 : 32);
  const headline = `${bits}-bit ${platform} ${plainKind()}`;
  el.innerHTML = briefHtml(headline, `${m.arch} · ${fmtSize(state.bytes.length)}`, briefItems());
}

function briefHtml(headline, subline, list) {
  const icon = { ok: '<polyline points="20 6 9 17 4 12"/>', warn: '<line x1="12" y1="8" x2="12" y2="13"/><line x1="12" y1="16.5" x2="12" y2="16.5"/>', bad: '<line x1="12" y1="7" x2="12" y2="13"/><line x1="12" y1="16.5" x2="12" y2="16.5"/>', info: '<line x1="12" y1="11" x2="12" y2="16"/><line x1="12" y1="7.5" x2="12" y2="7.5"/>', idle: '<line x1="5" y1="12" x2="19" y2="12"/><polyline points="13 6 19 12 13 18"/>' };
  const items = list.map((it) => {
    const attrs = it.tab ? ` data-tab-link="${it.tab}"${it.cat ? ` data-strcat="${it.cat}"` : ''}${it.caps ? ' data-caps="1"' : ''}` : '';
    const tag = it.tab ? 'button type="button"' : 'div';
    const end = it.tab ? 'button' : 'div';
    return `<li class="b-${it.lv}"><${tag} class="b-item"${attrs}><span class="b-ico"><svg viewBox="0 0 24 24" aria-hidden="true">${icon[it.lv]}</svg></span><span class="b-text"><b>${esc(it.text)}</b>${it.sub ? `<span>${esc(it.sub)}</span>` : ''}</span></${end}></li>`;
  }).join('');
  return `
    <div class="brief-head">
      <span class="brief-kicker">Quick read</span>
      <h3>${esc(headline)}</h3>
      <p class="muted">${esc(subline)}</p>
    </div>
    <ul class="brief-list">${items}</ul>
    <p class="muted small brief-note">A quick read of how the file is built, not a verdict. Normal software does many of these things too. Hover or tap the underlined words to learn what they mean.</p>`;
}

/* ---------- Tooltips for beginners ---------- */

const TIPS = {
  // tabs
  'tab:overview': 'The big picture: what kind of file this is, who signed it and what to look at first.',
  'tab:sections': 'A program file is split into named parts, like chapters. Code, data and resources usually live in different sections.',
  'tab:imports': 'Functions the program borrows from the operating system, such as opening files or connecting to the internet. A quick hint at what it can do.',
  'tab:exports': 'Names this file offers to other programs, plus any function names the compiler left behind.',
  'tab:strings': 'Readable text found inside the file: messages, web addresses, file paths. Often the fastest clue.',
  'tab:functions': 'The separate pieces of code the program is made of, found by scanning its instructions.',
  'tab:resources': 'Extra files stored inside a Windows program: icons, version info, dialogs, and sometimes hidden data.',
  'tab:hex': 'The raw bytes of the file, exactly as stored on disk.',
  'tab:disasm': 'The machine code translated into readable processor instructions (assembly).',
  'tab:graph': 'One function drawn as blocks and arrows, so you can follow its if/else paths and loops.',
  'tab:behaviour': 'What the code can do, found with the capa rules, with a link to the exact line that does it.',
  'tab:calls': 'Which function calls which, drawn around the function you pick.',
  'tab:decompiler': 'The machine code turned back into readable C, next to the assembly it came from.',
  'tab:yara': 'YARA rules are patterns that security researchers write to recognize known malware. Paste rules here and see which ones match this file.',
  'tab:diff': 'What changed between this file and a second one you opened.',
  // labels and headings
  Format: 'The file format. PE is Windows, ELF is Linux, Mach-O is macOS and iOS.',
  Architecture: 'The kind of processor the code runs on. x86-64 is a normal 64-bit PC, ARM64 is phones and Apple Silicon Macs.',
  Entropy: 'How random the bytes look, from 0 to 8. Normal code sits around 5 to 6.5. Close to 8 usually means compressed or encrypted data.',
  Behaviours: 'Things the code is able to do, such as logging keys or starting itself at boot, found from its imports and strings. Each one is mapped to a MITRE ATT&CK technique.',
  'What it can do': 'Behaviours found from what the file imports, references and contains, mapped to MITRE ATT&CK, the shared catalogue of attacker techniques.',
  '.NET types': 'Classes and other types defined in this .NET assembly.',
  Classes: 'Java or Kotlin classes compiled into the app (DEX bytecode).',
  Permissions: 'What the Android app asks to access. Sensitive ones cover messages, contacts, location, the camera, the screen and other apps.',
  'Flagged APIs': 'Imported functions that malware often uses, such as writing into other programs. Normal software uses many of them too.',
  Functions: 'How many separate pieces of code were found in the program.',
  'Things to check': 'Odd details in the file headers that are worth a second look.',
  'Security mitigations': 'Protections the program was built with that make it harder to attack. "off" is common in old or small programs.',
  'API categories': 'Imported functions grouped by what they let the program do.',
  Packing: 'A packed program is compressed or encrypted and unpacks itself when it runs. Malware often does this to hide its code.',
  Signature: 'A digital signature shows who published the file and proves it has not been changed since.',
  Hashes: 'Fingerprints of the file. Search one on a site like VirusTotal to see if this exact file is known, without uploading it.',
  Headers: 'Basic facts stored at the start of the file: type, processor, entry point and build time.',
};

// Mark headings and labels that have an explanation.
function applyTips(root = document) {
  $$('h2, .stat dt', root).forEach((el) => {
    if (el.querySelector('.tip')) return;
    const key = el.textContent.trim();
    if (!TIPS[key]) return;
    el.innerHTML = `<span class="tip" tabindex="0" data-tip="${esc(TIPS[key])}">${esc(key)}</span>`;
  });
}

{
  const box = document.createElement('div');
  box.className = 'tipbox';
  box.id = 'tipBox';
  box.setAttribute('role', 'tooltip');
  box.hidden = true;
  document.body.append(box);
  let timer = 0, current = null;
  const textFor = (el) => el.dataset.tip || (el.matches('#tabs [data-tab]') ? TIPS[`tab:${el.dataset.tab}`] : '');
  const show = (el) => {
    const text = textFor(el);
    if (!text) return;
    current = el;
    box.textContent = text;
    box.hidden = false;
    const r = el.getBoundingClientRect();
    const bw = box.offsetWidth, bh = box.offsetHeight;
    let x = r.left + r.width / 2 - bw / 2;
    x = Math.max(12, Math.min(x, innerWidth - bw - 12));
    let y = r.bottom + 10;
    if (y + bh > innerHeight - 12) y = r.top - bh - 10;
    box.style.left = `${x}px`;
    box.style.top = `${y}px`;
  };
  const hide = () => { clearTimeout(timer); current = null; box.hidden = true; };
  const target = (e) => e.target.closest?.('.tip[data-tip], #tabs [data-tab]');
  document.addEventListener('pointerover', (e) => {
    if (e.pointerType === 'touch') return;
    const t = target(e);
    if (t === current) return;
    clearTimeout(timer);
    if (!t) { hide(); return; }
    box.hidden = true;
    timer = setTimeout(() => show(t), t.matches('#tabs [data-tab]') ? 550 : 200);
  });
  // On touch screens a tap on an underlined word shows its explanation.
  document.addEventListener('click', (e) => {
    const t = e.target.closest('.tip[data-tip]');
    if (t) { if (current === t) hide(); else show(t); return; }
    hide();
  });
  document.addEventListener('focusin', (e) => { const t = e.target.closest?.('.tip[data-tip]'); if (t) show(t); });
  document.addEventListener('focusout', hide);
  window.addEventListener('scroll', hide, { passive: true });
  applyTips($('.entropy-card'));
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') hide(); });
}

function renderFileIcon() {
  const icon = state.resources?.icon;
  const el = $('#fileIcon');
  if (!icon) { el.hidden = true; el.innerHTML = ''; return; }
  state.iconUrl = URL.createObjectURL(new Blob([icon.data], { type: icon.mime }));
  el.innerHTML = `<img src="${state.iconUrl}" alt="">`;
  el.hidden = false;
}

function renderOverview() {
  const m = state.model;
  const facts = m.facts.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('');
  const mit = m.mitigations.length
    ? m.mitigations.map(([k, v]) => {
        const on = !!v;
        const label = typeof v === 'string' ? `${k}: ${v}` : k;
        return `<span class="chip ${on ? 'ok' : 'bad'}">${on ? 'on' : 'off'} · ${esc(label)}</span>`;
      }).join('')
    : '<span class="muted small">Not applicable for this format.</span>';
  const allHints = [...m.warnings.map((t) => ({ level: 'warn', text: t })), ...m.hints];
  const hints = allHints.length
    ? `<ul class="hints">${allHints.map((h) => `<li><span class="chip ${h.level === 'warn' ? 'warn' : 'info'}">${h.level === 'warn' ? 'check' : 'note'}</span><span>${esc(h.text)}</span></li>`).join('')}</ul>`
    : '<p class="muted small">Nothing unusual in the headers.</p>';

  const flagged = flaggedImports();
  const byCat = {};
  for (const f of flagged) (byCat[f.cat] ||= []).push(f.name);
  const flagHtml = flagged.length
    ? `<div class="chips">${Object.entries(byCat).map(([c, names]) => `<span class="chip warn" title="${esc(names.join(', '))}">${esc(c)} · ${names.length}</span>`).join('')}</div>`
    : '<p class="muted small">No imports from the watch list.</p>';

  const ver = state.resources?.version;
  const verStr = (k) => ver?.strings.find(([key]) => key === k)?.[1] || '';
  const ident = ver && (verStr('FileDescription') || verStr('ProductName'))
    ? `<div class="ident">${state.iconUrl ? `<img src="${state.iconUrl}" alt="">` : ''}<div><b>${esc(verStr('FileDescription') || verStr('ProductName'))}</b><span class="muted small">${esc([verStr('CompanyName'), ver.fileVersion || verStr('FileVersion')].filter(Boolean).join(' · '))}</span></div></div>`
    : '';

  const extra = state.dotnet ? dotnetCard(state.dotnet) : state.apk?.manifest ? androidCard(state.apk) : '';
  $('[data-panel="overview"]').innerHTML = `${rawCodeCard()}
    <div class="${extra ? 'grid-2' : ''}">
      <div class="card" id="capsCard">${capsCard(state.caps)}</div>
      ${extra ? `<div class="card">${extra}</div>` : ''}
    </div>
    <div class="grid-2">
      <div class="card">${ident}<div class="card-head"><h2>Headers</h2></div><dl class="facts">${facts}</dl></div>
      <div class="card" style="display:grid;gap:16px;align-content:start">
        <div><div class="card-head"><h2>Things to check</h2></div>${hints}</div>
        <div><div class="card-head"><h2>Security mitigations</h2></div><div class="chips">${mit}</div></div>
        <div><div class="card-head"><h2>API categories</h2><button class="link small" data-tab-link="imports">See imports</button></div>${flagHtml}
          <p class="muted small">Heuristic hints only. Legit software uses these APIs too.</p></div>
      </div>
    </div>
    <div class="grid-2">
      <div class="card" id="packCard"></div>
      <div class="card" id="sigCard"></div>
    </div>
    <div class="card" id="notesCard" hidden></div>
    <div class="card"><div class="card-head"><h2>Hashes</h2><span class="muted small">computed locally</span></div><div id="hashes" class="muted small">Computing...</div></div>`;
  renderPackingCard();
  renderSignatureCard();
  applyTips($('[data-panel="overview"]'));
}

function renderPackingCard() {
  const el = $('#packCard');
  const p = state.packing;
  if (!el || !p) return;
  let body;
  if (p.packers.length) {
    body = `<div class="verdict bad"><b>${esc(p.packers.map((x) => x.name).join(', '))}</b><span>Packed or protected. Static analysis will mostly see the unpacking stub.</span></div>
      <ul class="hints">${p.packers.flatMap((x) => x.evidence.map((e) => `<li><span class="chip warn">${esc(x.name)}</span><span>${esc(e)}</span></li>`)).join('')}</ul>${canUnpack() ? '<button class="btn primary" type="button" data-unpack>Unpack and open the real program</button>' : ''}`;
  } else if (p.verdict === 'likely' || p.verdict === 'maybe') {
    body = `<div class="verdict ${p.verdict === 'likely' ? 'bad' : 'warn'}"><b>${p.verdict === 'likely' ? 'Likely packed' : 'Possibly packed'}</b><span>No known packer signature, but the layout looks unusual.</span></div>
      <ul class="hints">${p.reasons.map((r) => `<li><span class="chip warn">why</span><span>${esc(r)}</span></li>`).join('')}</ul>`;
  } else {
    body = `<div class="verdict ok"><b>No packer detected</b><span>${p.codeEntropy != null ? `Code entropy ${p.codeEntropy.toFixed(2)} looks like normal compiled code.` : 'No code sections to measure.'}</span></div>`;
  }
  el.innerHTML = `<div class="card-head"><h2>Packing</h2><span class="muted small">signatures and heuristics</span></div>${body}`;
}

const canUnpack = () => state.packing?.packers.some((x) => x.name === 'UPX') && /^(PE|ELF)/.test(state.model.format);

function renderSignatureCard() {
  const el = $('#sigCard');
  if (!el) return;
  const m = state.model;
  const head = (right = '') => `<div class="card-head"><h2>Signature</h2>${right}</div>`;
  if (m.macho) {
    const s = m.macho.codeSig;
    el.innerHTML = head('<span class="muted small">Mach-O code signature</span>') + (s
      ? `<div class="verdict ${s.adhoc ? 'warn' : 'ok'}"><b>${s.adhoc ? 'Ad-hoc signed' : s.cms ? 'Signed with a developer certificate' : 'Signed'}</b><span>${esc(s.identifier || '')}${s.team ? ` · team ${esc(s.team)}` : ''}</span></div>
         <div class="chips"><span class="chip ${s.runtime ? 'ok' : 'bad'}">${s.runtime ? 'on' : 'off'} · Hardened runtime</span></div>
         <p class="muted small">Parsed, not verified against Apple's chain.</p>`
      : '<div class="verdict warn"><b>Not signed</b><span>No LC_CODE_SIGNATURE load command.</span></div>');
    return;
  }
  if (!m.pe) {
    el.innerHTML = head() + `<p class="muted small">${m.format.startsWith('ELF') ? 'ELF files are not signed in a standard way.' : 'No signature format for this file type.'}</p>`;
    return;
  }
  const s = state.signature;
  if (!s) {
    el.innerHTML = head('<span class="muted small">Authenticode</span>') + '<div class="verdict warn"><b>No embedded signature</b><span>Windows system files are often catalog-signed instead, which is not stored in the file.</span></div>';
    return;
  }
  if (s.error && !s.certs.length) {
    el.innerHTML = head('<span class="muted small">Authenticode</span>') + `<div class="verdict warn"><b>Signature block present</b><span>${esc(s.error)}</span></div>`;
    return;
  }
  const sub = s.signer?.subject || {};
  const iss = s.signer?.issuer || {};
  const asDate = (t) => new Date(t.replace(' UTC', ':00Z').replace(' ', 'T'));
  const expiredNow = s.signer?.notAfter && asDate(s.signer.notAfter) < new Date();
  const signedInTime = s.timestamp && s.signer?.notAfter && asDate(s.timestamp) <= asDate(s.signer.notAfter);
  const expired = expiredNow ? (signedInTime ? '<span class="chip ok">expired, but timestamped while valid</span>' : '<span class="chip warn">expired</span>') : '';
  const integrity = s.intact == null
    ? (s.subtle ? '<span class="chip">checking digest...</span>' : `<span class="chip">${esc(s.digestAlg || 'unknown')} digest not checked</span>`)
    : s.intact ? '<span class="chip ok">file unchanged since signing</span>' : '<span class="chip bad">modified after signing</span>';
  el.innerHTML = head('<span class="muted small">Authenticode</span>') + `
    <div class="verdict ${s.intact === false ? 'bad' : 'ok'}"><b>${esc(sub.CN || sub.O || 'Unknown signer')}</b><span>${esc([sub.O && sub.O !== sub.CN ? sub.O : '', sub.C].filter(Boolean).join(', '))}</span></div>
    <dl class="facts">
      <dt>Issued by</dt><dd>${esc(iss.CN || iss.O || '?')}</dd>
      <dt>Valid</dt><dd>${esc(s.signer?.notBefore || '?')} to ${esc(s.signer?.notAfter || '?')}${expired ? ` ${expired}` : ''}</dd>
      ${s.timestamp ? `<dt>Timestamp</dt><dd>${esc(s.timestamp)}</dd>` : ''}
      <dt>Digest</dt><dd>${esc(s.digestAlg || '?')}</dd>
      <dt>Certificates</dt><dd>${s.certs.length}${s.nested ? `, plus ${s.nested} nested signature${s.nested > 1 ? 's' : ''}` : ''}</dd>
    </dl>
    <div class="chips">${integrity}</div>
    <p class="muted small">The file digest is recomputed here. The certificate chain and trust are not verified.</p>`;
}

function renderHashes() {
  const el = $('#hashes');
  if (!el || !state.hashes) return;
  el.classList.remove('muted', 'small');
  el.style.display = 'grid';
  el.style.gap = '8px';
  el.innerHTML = Object.entries(state.hashes).map(([k, v]) => `
    <div class="hash-row"><span class="muted">${k}</span><code>${v}</code><button class="btn copy" data-copy="${v}">Copy</button></div>`).join('') + hashLinks(state.hashes['SHA-256']);
}

function renderNotesCard() {
  const el = $('#notesCard');
  if (!el) return;
  const n = state.notes.all();
  const names = Object.entries(n.names), comments = Object.entries(n.comments);
  el.hidden = !names.length && !comments.length;
  if (el.hidden) return;
  const row = (va, text, kind) => `<li><button class="link mono" data-dis="${esc(va)}">${hx(va)}</button><span class="chip">${kind}</span><span>${esc(text)}</span></li>`;
  el.innerHTML = `<div class="card-head"><h2>Your notes</h2><span class="muted small">saved in this browser for this file</span></div>
    <ul class="hints notes-list">${names.map(([va, t]) => row(va, t, 'name')).join('')}${comments.map(([va, t]) => row(va, t, 'comment')).join('')}</ul>`;
}

/* ---------- Entropy chart ---------- */

const canvas = $('#entropyCanvas');
const tip = $('#entropyTip');

function sectionAt(off) {
  return state.model?.sections.find((s) => s.size > 0 && off >= s.off && off < s.off + s.size);
}

function drawEntropyChart(cv, values, sections, len, legendEl, blockLabel) {
  if (!values.length || !cv.clientWidth) return;
  const dpr = window.devicePixelRatio || 1;
  const w = cv.clientWidth, h = cv.clientHeight;
  cv.width = Math.round(w * dpr);
  cv.height = Math.round(h * dpr);
  const ctx = cv.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);
  const css = getComputedStyle(document.documentElement);
  const v = (n) => css.getPropertyValue(n).trim();
  const bandH = 16, gap = 6, chartH = h - bandH - gap;

  ctx.font = '11px ' + v('--mono');
  ctx.strokeStyle = v('--line');
  ctx.lineWidth = 1;
  for (const bits of [2, 4, 6, 8]) {
    const y = Math.round(chartH - (bits / 8) * (chartH - 4)) + 0.5;
    ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
  }
  const ty = chartH - (HIGH_ENTROPY / 8) * (chartH - 4);
  ctx.setLineDash([4, 4]);
  ctx.strokeStyle = v('--warn');
  ctx.beginPath(); ctx.moveTo(0, ty); ctx.lineTo(w, ty); ctx.stroke();
  ctx.setLineDash([]);

  const n = values.length;
  const xAt = (i) => (i / n) * w;
  const yAt = (e) => chartH - (e / 8) * (chartH - 4);
  const grad = ctx.createLinearGradient(0, 0, 0, chartH);
  grad.addColorStop(0, 'rgba(255,255,255,0.26)');
  grad.addColorStop(0.6, 'rgba(255,255,255,0.06)');
  grad.addColorStop(1, 'rgba(255,255,255,0)');
  ctx.beginPath();
  ctx.moveTo(xAt(0), chartH);
  for (let i = 0; i < n; i++) { ctx.lineTo(xAt(i), yAt(values[i])); ctx.lineTo(xAt(i + 1), yAt(values[i])); }
  ctx.lineTo(xAt(n), chartH);
  ctx.closePath();
  ctx.fillStyle = grad;
  ctx.fill();
  ctx.beginPath();
  for (let i = 0; i < n; i++) { const y = yAt(values[i]); i ? ctx.lineTo(xAt(i), y) : ctx.moveTo(xAt(i), y); ctx.lineTo(xAt(i + 1), y); }
  const lineGrad = ctx.createLinearGradient(0, 0, w, 0);
  lineGrad.addColorStop(0, '#ffffff');
  lineGrad.addColorStop(1, '#b8b8c0');
  ctx.strokeStyle = lineGrad;
  ctx.lineWidth = 1.6;
  ctx.shadowColor = 'rgba(255,255,255,0.45)';
  ctx.shadowBlur = 8;
  ctx.stroke();
  ctx.shadowBlur = 0;

  ctx.fillStyle = v('--muted');
  ctx.fillText('8', 4, yAt(8) + 12);
  ctx.fillText(`${HIGH_ENTROPY}`, w - 28, ty - 4);

  const by = chartH + gap;
  const pill = (x, y, ww, hh, r) => { ctx.beginPath(); ctx.roundRect ? ctx.roundRect(x, y, ww, hh, r) : ctx.rect(x, y, ww, hh); };
  ctx.fillStyle = 'rgba(255,255,255,0.05)';
  pill(0, by, w, bandH, bandH / 2); ctx.fill();
  sections.forEach((s, i) => {
    if (!s.size || s.off >= len) return;
    const x0 = (s.off / len) * w, x1 = (Math.min(len, s.off + s.size) / len) * w;
    const bw = Math.max(2, x1 - x0 - 2);
    const g = ctx.createLinearGradient(0, by, 0, by + bandH);
    g.addColorStop(0, '#ffffff');
    g.addColorStop(0.35, SECTION_COLORS[i % SECTION_COLORS.length]);
    g.addColorStop(1, SECTION_COLORS[i % SECTION_COLORS.length]);
    ctx.fillStyle = g;
    ctx.globalAlpha = 0.9;
    pill(x0 + 1, by, bw, bandH, Math.min(bandH / 2, bw / 2)); ctx.fill();
    ctx.globalAlpha = 1;
    const label = s.name || `#${i}`;
    if (bw > ctx.measureText(label).width + 12) {
      ctx.fillStyle = '#000';
      ctx.fillText(label, x0 + 7, by + 12);
    }
  });
  if (legendEl) legendEl.innerHTML = `<span class="legend-dot" style="background:#fff"></span>bits per byte${blockLabel ? `, ${blockLabel}` : ''}<span class="legend-dot" style="background:var(--warn)"></span>${HIGH_ENTROPY} threshold<span class="legend-dot" style="background:${SECTION_COLORS[0]}"></span>sections`;
}

function drawEntropy() {
  if (!state.blocks || $('#report').hidden) return;
  drawEntropyChart(canvas, state.blocks.values, state.model.sections, state.bytes.length, $('#entropyLegend'), `${fmtSize(state.blocks.blockSize)} blocks`);
}

function offsetFromEvent(e) {
  const r = canvas.getBoundingClientRect();
  const x = Math.min(Math.max(0, e.clientX - r.left), r.width - 1);
  const idx = Math.floor((x / r.width) * state.blocks.values.length);
  return { x, idx, off: idx * state.blocks.blockSize };
}

canvas.addEventListener('mousemove', (e) => {
  if (!state.blocks) return;
  const { x, idx, off } = offsetFromEvent(e);
  const sec = sectionAt(off);
  const val = state.blocks.values[idx] ?? 0;
  tip.hidden = false;
  tip.style.left = `${Math.min(Math.max(x, 90), canvas.clientWidth - 90)}px`;
  tip.style.top = '0px';
  tip.textContent = `${hx(off)}  ${val.toFixed(2)} bits${sec ? '  ' + (sec.name || 'section') : ''}`;
});
canvas.addEventListener('mouseleave', () => { tip.hidden = true; });
canvas.addEventListener('click', (e) => {
  if (!state.blocks) return;
  gotoHex(offsetFromEvent(e).off, 16);
});
new ResizeObserver(() => drawEntropy()).observe(canvas);

/* ---------- Sections ---------- */

function entropyBar(e) {
  if (e == null) return '<span class="muted">n/a</span>';
  const pct = (e / 8) * 100;
  const color = e > HIGH_ENTROPY ? 'var(--danger)' : e > 6.5 ? 'var(--warn)' : 'rgba(255,255,255,0.75)';
  return `<span class="ebar"><i style="width:${pct}%;background:${color}"></i></span>${e.toFixed(2)}`;
}

function renderSections() {
  const m = state.model;
  const panel = $('[data-panel="sections"]');
  if (!m.sections.length) {
    panel.innerHTML = '<div class="card empty-note">No sections for this file type.</div>';
    return;
  }
  const rows = m.sections.map((s, i) => `
    <tr>
      <td><span class="legend-dot" style="margin:0 8px 0 0;background:${SECTION_COLORS[i % SECTION_COLORS.length]}"></span><span class="mono">${esc(s.name || '(unnamed)')}</span></td>
      <td class="num">${hx(s.va)}</td>
      <td class="num">${hx(s.vsize)}</td>
      <td class="num">${hx(s.off)}</td>
      <td class="num">${hx(s.size)}</td>
      <td><span class="flag ${s.r ? 'on' : ''}" title="Readable">R</span><span class="flag w ${s.w ? 'on' : ''}" title="Writable">W</span><span class="flag x ${s.x ? 'on' : ''}" title="Executable">X</span></td>
      <td class="num">${entropyBar(s.entropy)}</td>
      <td>${s.size ? `<button class="link" data-hex="${s.off}" data-len="16">Hex</button>` : ''}
          ${s.x && m.disasm && s.size ? ` · <button class="link" data-dis="${s.va}">Disassemble</button>` : ''}</td>
    </tr>`).join('');
  panel.innerHTML = `
    <div class="table-wrap"><table>
      <thead><tr><th>Name</th><th>Virtual address</th><th>Virtual size</th><th>File offset</th><th>File size</th><th>Flags</th><th>Entropy</th><th><span class="visually-hidden">Actions</span></th></tr></thead>
      <tbody>${rows}</tbody>
    </table></div>
    ${m.overlay ? `<div class="card small">Overlay at <button class="link" data-hex="${m.overlay.off}" data-len="16">${hx(m.overlay.off)}</button>, ${fmtSize(m.overlay.size)}, entropy ${entropy(state.bytes, m.overlay.off).toFixed(2)}</div>` : ''}`;
}

/* ---------- Imports ---------- */

function renderImports() {
  const m = state.model;
  const panel = $('[data-panel="imports"]');
  if (!m.imports.length) {
    panel.innerHTML = '<div class="card empty-note">No imports found. Static binaries, packed files and non-executables often have none.</div>';
    return;
  }
  panel.innerHTML = `
    <div class="toolbar">
      <label class="search">${ICON_SEARCH}
        <span class="visually-hidden">Filter imports</span><input type="search" id="impFilter" placeholder="Filter by function or library" autocomplete="off"></label>
      <label class="select"><input type="checkbox" id="impFlagged"> Flagged only</label>
      <label class="select"><input type="checkbox" id="impUsed"> Called by code</label>
      <span class="muted small" id="impCount"></span>
    </div>
    <div class="libs" id="impLibs"></div>`;
  $('#impFilter').addEventListener('input', drawImports);
  $('#impFlagged').addEventListener('change', drawImports);
  $('#impUsed').addEventListener('change', drawImports);
  drawImports();
}

function drawImports() {
  const m = state.model;
  if (!$('#impLibs')) return;
  const q = $('#impFilter').value.trim().toLowerCase();
  const onlyFlagged = $('#impFlagged').checked;
  const onlyUsed = $('#impUsed').checked;
  const refs = state.code?.apiRefs;
  let shown = 0;
  const html = m.imports.map((lib) => {
    const libMatch = lib.lib.toLowerCase().includes(q);
    const fns = lib.fns.filter((f) => {
      const label = f.name || `#${f.ordinal}`;
      if (onlyFlagged && !flagApi(f.name)) return false;
      if (onlyUsed && !(refs?.get(apiKey(lib.lib, f))?.length)) return false;
      return !q || libMatch || label.toLowerCase().includes(q);
    });
    if (!fns.length) return '';
    shown += fns.length;
    const flaggedN = fns.filter((f) => flagApi(f.name)).length;
    const items = fns.map((f) => {
      const cat = flagApi(f.name);
      const key = apiKey(lib.lib, f);
      const n = refs?.get(key)?.length || 0;
      return `<li><span title="${esc(f.name || '')}">${f.name ? esc(f.name) : `<span class="muted">ordinal ${f.ordinal}</span>`}</span>${cat ? `<span class="chip warn">${cat}</span>` : ''}${n ? `<button class="refs" type="button" data-api="${esc(key)}">${n} ref${n > 1 ? 's' : ''}</button>` : ''}</li>`;
    }).join('');
    return `<details class="lib" open><summary>${esc(lib.lib)}${flaggedN ? ` <span class="chip warn">${flaggedN} flagged</span>` : ''}<span class="muted">${fns.length} functions</span></summary><ul class="fn-list">${items}</ul></details>`;
  }).join('');
  $('#impLibs').innerHTML = html || '<div class="card empty-note">No imports match this filter.</div>';
  $('#impCount').textContent = `${shown.toLocaleString()} shown`;
}

/* ---------- Exports / symbols ---------- */

function renderExports() {
  const m = state.model;
  const panel = $('[data-panel="exports"]');
  if (!m.exports.length) {
    panel.innerHTML = '<div class="card empty-note">No exported or defined symbols. Most .exe files export nothing, and stripped binaries keep only dynamic symbols.</div>';
    return;
  }
  const isElf = !m.format.startsWith('PE');
  panel.innerHTML = `
    <div class="toolbar">
      <label class="search">${ICON_SEARCH}
        <span class="visually-hidden">Filter symbols</span><input type="search" id="expFilter" placeholder="Filter symbols" autocomplete="off"></label>
      <span class="muted small" id="expCount"></span>
    </div>
    <div class="table-wrap" style="max-height:70vh;overflow:auto"><table>
      <thead><tr><th>Name</th><th>Address</th><th>${isElf ? 'Source' : 'Ordinal'}</th></tr></thead>
      <tbody id="expBody"></tbody></table></div>`;
  const LIMIT = 3000;
  const draw = () => {
    const q = $('#expFilter').value.trim().toLowerCase();
    const list = q ? m.exports.filter((e) => e.name.toLowerCase().includes(q)) : m.exports;
    $('#expBody').innerHTML = list.slice(0, LIMIT).map((e) => `
      <tr>
        <td class="mono">${e.name ? esc(e.name) : '<span class="muted">(no name)</span>'}</td>
        <td class="num">${e.forwarder ? `<span class="muted">forwarded to ${esc(e.forwarder)}</span>` : m.disasm && (isElf ? e.func : true) ? `<button class="link" data-dis="${e.va}">${hx(e.va)}</button>` : hx(e.va)}</td>
        <td class="num">${isElf ? e.source : e.ordinal}</td>
      </tr>`).join('');
    $('#expCount').textContent = list.length > LIMIT ? `showing ${LIMIT.toLocaleString()} of ${list.length.toLocaleString()}` : `${list.length.toLocaleString()} symbols`;
  };
  $('#expFilter').addEventListener('input', draw);
  draw();
}

/* ---------- Virtual list ---------- */

function virtualList(container, { count, rowHeight, render }) {
  container.innerHTML = '';
  const MAX_H = 1.2e7;
  const total = count * rowHeight;
  const H = Math.min(total, MAX_H);
  const spacer = document.createElement('div');
  spacer.style.height = `${H}px`;
  spacer.style.position = 'relative';
  container.append(spacer);
  let raf = 0;
  let flashIndex = -1;

  const virtTop = () => {
    const st = container.scrollTop, ch = container.clientHeight;
    return total > H ? (st / Math.max(1, H - ch)) * (total - ch) : st;
  };
  const update = () => {
    raf = 0;
    const st = container.scrollTop, ch = container.clientHeight || 600;
    const vt = virtTop();
    const first = Math.max(0, Math.floor(vt / rowHeight) - 8);
    const last = Math.min(count, Math.ceil((vt + ch) / rowHeight) + 8);
    const frag = document.createDocumentFragment();
    for (let i = first; i < last; i++) {
      const row = render(i);
      row.classList.add('vrow');
      row.style.top = `${st + (i * rowHeight - vt)}px`;
      row.style.height = `${rowHeight}px`;
      if (i === flashIndex) row.classList.add('flash');
      frag.append(row);
    }
    spacer.replaceChildren(frag);
  };
  container.onscroll = () => { if (!raf) raf = requestAnimationFrame(update); };
  if (!count) container.innerHTML = '<div class="empty-note">Nothing to show.</div>';
  else update();

  return {
    refresh: update,
    scrollToIndex(i, flash = false) {
      const ch = container.clientHeight || 600;
      const vt = Math.max(0, i * rowHeight - ch / 3);
      container.scrollTop = total > H ? (vt / Math.max(1, total - ch)) * (H - ch) : vt;
      flashIndex = flash ? i : -1;
      update();
      setTimeout(() => { flashIndex = -1; }, 1200);
    },
  };
}

/* ---------- Strings ---------- */

let strCat = '';
function setupStrings() {
  const cats = ['', 'url', 'ip', 'path', 'registry', 'module', ...(state.insight.hidden.length ? ['hidden'] : [])];
  const counts = {};
  for (const s of state.strings.concat(state.insight.hidden)) if (s.cat) counts[s.cat] = (counts[s.cat] || 0) + 1;
  strCat = '';
  $('#strCats').innerHTML = cats.map((c) => `<button class="chip" type="button" data-cat="${c}" aria-pressed="${c === ''}">${c || 'all'}${c ? ` · ${counts[c] || 0}` : ''}</button>`).join('');
  $('#strRefOnly').checked = false;
  $('#strRefOnly').disabled = !state.code;
  drawStrings();
}

function strRefs(s) {
  const c = state.code;
  if (!c) return null;
  const va = state.model.offToVa(s.off);
  return va == null ? null : c.xrefs.get(va) || null;
}

function drawStrings() {
  const qRaw = $('#strFilter').value.trim();
  const enc = $('#strEnc').value;
  const refOnly = $('#strRefOnly').checked && !!state.code;
  let re = null;
  if (qRaw) {
    try { re = new RegExp(qRaw, 'i'); } catch { re = new RegExp(qRaw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i'); }
  }
  const list = state.strings.concat(state.insight.hidden).filter((s) => (!enc || s.enc === enc) && (!strCat || s.cat === strCat) && (!re || re.test(s.text)) && (!refOnly || strRefs(s)));
  $('#strCount').textContent = `${list.length.toLocaleString()} of ${state.strings.length.toLocaleString()}`;
  state.strList = virtualList($('#strList'), {
    count: list.length,
    rowHeight: 26,
    render(i) {
      const s = list[i];
      const row = document.createElement('div');
      if (s.off >= 0) { row.dataset.hex = s.off; row.dataset.len = s.len; }
      const refs = s.off >= 0 ? strRefs(s) : null;
      row.innerHTML = `<span class="s-off">${s.off >= 0 ? hxPad(s.off) : '-'}</span><span class="s-enc">${s.enc}</span><span class="s-cat">${s.cat ? `<span class="chip info">${s.cat}</span>` : ''}</span><span class="s-refs">${refs ? `<button class="refs" type="button" data-strref="${s.off}">${refs.length} ref${refs.length > 1 ? 's' : ''}</button>` : ''}</span><span class="s-text">${esc(s.text)}${s.how ? ` <span class="chip warn">${s.how === 'xor' ? `XOR key ${hx(s.key)}` : s.how === 'run' ? `appears when ${esc(funcName(s.va))} runs` : `built on the stack in ${esc(funcName(s.fn))}`}</span>` : ''}</span>`;
      return row;
    },
  });
}

let strTimer = 0;
$('#strFilter').addEventListener('input', () => { clearTimeout(strTimer); strTimer = setTimeout(drawStrings, 150); });
$('#strEnc').addEventListener('change', drawStrings);
$('#strRefOnly').addEventListener('change', drawStrings);
$('#strCats').addEventListener('click', (e) => {
  const b = e.target.closest('[data-cat]');
  if (!b) return;
  strCat = b.dataset.cat;
  $$('#strCats [data-cat]').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
  drawStrings();
});

/* ---------- Hex ---------- */

function setupHex() {
  const bytes = state.bytes;
  const rows = Math.ceil(bytes.length / 16);
  state.hexList = virtualList($('#hexList'), {
    count: rows,
    rowHeight: 22,
    render(i) {
      const off = i * 16;
      const sel = state.hexSel;
      let hexStr = '', asc = '';
      for (let j = 0; j < 16; j++) {
        if (j === 8) hexStr += ' ';
        const p = off + j;
        if (p >= bytes.length) { hexStr += '   '; continue; }
        const b = bytes[p];
        const t = hxPad(b, 2);
        const ch = b >= 0x20 && b < 0x7f ? esc(String.fromCharCode(b)) : '.';
        const inSel = sel && p >= sel.off && p < sel.off + sel.len;
        hexStr += (inSel ? `<mark>${t}</mark>` : b === 0 ? `<span class="z">${t}</span>` : t) + ' ';
        asc += inSel ? `<mark>${ch}</mark>` : ch;
      }
      const row = document.createElement('div');
      row.innerHTML = `<span class="h-off">${hxPad(off)}</span><span class="h-bytes">${hexStr}</span><span class="h-ascii">${asc}</span>`;
      return row;
    },
  });
  $('#hexInfo').textContent = `${fmtSize(bytes.length)}, ${rows.toLocaleString()} rows`;
}

function gotoHex(off, len = 1) {
  off = Math.max(0, Math.min(state.bytes.length - 1, off));
  state.hexSel = { off, len: Math.max(1, len) };
  selectTab('hex');
  scrollToPanel('hex');
  state.hexList.scrollToIndex(Math.floor(off / 16), true);
  const va = state.model.offToVa(off);
  const sec = sectionAt(off);
  $('#hexInfo').textContent = `Offset ${hx(off)}${va != null ? `, VA ${hx(va)}` : ''}${sec ? `, in ${sec.name || 'section'}` : ''}`;
}

function parseNum(str) {
  const s = str.trim().toLowerCase().replace(/^0x/, '').replace(/[`'_\s]/g, '');
  if (!/^[0-9a-f]+$/.test(s)) return NaN;
  return parseInt(s, 16);
}

$('#hexGoto').addEventListener('submit', (e) => {
  e.preventDefault();
  const n = parseNum($('#hexGotoInput').value);
  if (Number.isNaN(n)) { $('#hexInfo').textContent = 'Enter a hex offset like 0x400'; return; }
  gotoHex(n, 1);
});

/* ---------- Code analysis + Functions ---------- */

function maybeAutoAnalyze() {
  const m = state.model;
  if (!m.disasm) { renderFunctionsStatus(); return; }
  const size = codeSize(m, state.bytes);
  if (size && size <= AUTO_CODE_LIMIT) runCodeAnalysis();
  else renderFunctionsStatus();
}

async function runCodeAnalysis() {
  const m = state.model;
  if (!m.disasm || state.codeRun.running) return;
  const bytes = state.bytes;
  const ctrl = new AbortController();
  state.codeRun = { ctrl, running: true };
  renderFunctionsStatus();
  renderSummary();
  let eng;
  try {
    eng = await createDisassembler(m.disasm);
  } catch (err) {
    state.codeRun = { ctrl: null, running: false };
    $('#fnInfo').textContent = `Could not load the disassembler: ${err.message}`;
    return;
  }
  const t0 = performance.now();
  try {
    const res = await analyzeCode({
      model: m, bytes, engine: eng, signal: ctrl.signal,
      onProgress: (p, n) => {
        if (state.bytes !== bytes) return;
        $('#codeProgress i').style.width = `${(p * 100).toFixed(1)}%`;
        $('#fnInfo').textContent = `Analyzing code... ${Math.round(p * 100)}%, ${n.toLocaleString()} instructions`;
      },
    });
    if (state.bytes !== bytes) return;
    res.funcByVa = new Map(res.functions.map((f) => [f.va, f]));
    res.jumpTargets = new Set();
    for (const [va, refs] of res.xrefs) if (refs.some((x) => x % 4 === 1)) res.jumpTargets.add(va);
    res.ms = Math.round(performance.now() - t0);
    state.code = res;
  } catch (err) {
    if (err.name !== 'AbortError') { console.error(err); $('#fnInfo').textContent = `Code analysis failed: ${err.message}`; }
    return;
  } finally {
    try { eng.close(); } catch { /* already closed */ }
    if (state.codeRun.ctrl === ctrl) state.codeRun = { ctrl: null, running: false };
  }
  renderFunctionsStatus();
  drawFunctions();
  renderSummary();
  updateTabCounts();
  $('#strRefOnly').disabled = false;
  state.strList?.refresh();
  drawImports();
  if (state.dis.items.length) rerenderDisasm();
  runInsight();
}

function renderFunctionsStatus() {
  const m = state.model;
  const info = $('#fnInfo'), btn = $('#codeRun'), prog = $('#codeProgress');
  prog.hidden = !state.codeRun.running;
  btn.hidden = true;
  if (!m.disasm) { info.textContent = `Function analysis needs x86, x64, ARM, ARM64 or MIPS32 code. This file is ${m.format} / ${m.arch}.`; return; }
  if (state.codeRun.running) { info.textContent = 'Analyzing code...'; return; }
  if (state.code) {
    const c = state.code;
    info.textContent = `${c.functions.length.toLocaleString()} functions, ${c.insnCount.toLocaleString()} instructions in ${(c.ms / 1000).toFixed(1)}s (linear sweep)`;
    return;
  }
  btn.hidden = false;
  btn.textContent = `Analyze code (${fmtSize(codeSize(m, state.bytes))})`;
  info.textContent = 'Large binary: analysis runs on demand.';
}

function renderFunctions() {
  $('#fnFilter').value = '';
  renderFunctionsStatus();
  drawFunctions();
}

function drawFunctions() {
  const c = state.code;
  const box = $('#fnList');
  if (!c) {
    state.fnList = null;
    box.innerHTML = `<div class="empty-note">${state.model.disasm ? 'Functions appear here once the code is analyzed.' : 'No supported code in this file.'}</div>`;
    return;
  }
  const q = $('#fnFilter').value.trim().toLowerCase();
  const sort = $('#fnSort').value;
  let list = c.functions;
  if (q) list = list.filter((f) => funcName(f.va).toLowerCase().includes(q) || f.va.toString(16).includes(q.replace(/^0x/, '')));
  if ($('#fnHideLib').checked) list = list.filter((f) => !state.insight.lib.has(f.va) && !f.thunk);
  list = [...list];
  if (sort === 'told') { const t = new Map(list.map((f) => [f, tellingScore(f.va)])); list.sort((a, b) => t.get(b) - t.get(a) || b.xrefs - a.xrefs); }
  else if (sort === 'xrefs') list.sort((a, b) => b.xrefs - a.xrefs || a.va - b.va);
  else if (sort === 'size') list.sort((a, b) => b.size - a.size);
  else if (sort === 'name') list.sort((a, b) => funcName(a.va).localeCompare(funcName(b.va)));
  const w = state.model.bits === 64 ? 12 : 8;
  state.fnList = virtualList(box, {
    count: list.length + 1,
    rowHeight: 30,
    render(i) {
      const row = document.createElement('div');
      if (i === 0) {
        row.className = 'fn-head';
        row.innerHTML = '<span class="f-addr">Address</span><span class="f-name">Name</span><span class="f-size">Size</span><span class="f-x">Called by</span><span class="f-c">Calls</span>';
        return row;
      }
      const f = list[i - 1];
      const user = !!state.notes.name(f.va);
      row.dataset.dis = f.va;
      row.innerHTML = `<span class="f-addr">${hxPad(f.va, w)}</span><span class="f-name${user ? ' user' : ''}${f.thunk ? ' thunk' : ''}">${esc(funcName(f.va))}${state.insight.lib.has(f.va) ? ' <span class="chip">library</span>' : ''}${(state.insight.byFn.get(f.va) || []).slice(0, 3).map((n) => ` <span class="chip info">${esc(n)}</span>`).join('')}</span><span class="f-size">${f.size ? f.size.toLocaleString() : ''}</span><span class="f-x">${f.xrefs ? `<button class="refs" type="button" data-xref="${f.va}">${f.xrefs}</button>` : '<span class="muted">0</span>'}</span><span class="f-c">${f.calls || ''}</span>`;
      return row;
    },
  });
}

let fnTimer = 0;
$('#fnFilter').addEventListener('input', () => { clearTimeout(fnTimer); fnTimer = setTimeout(drawFunctions, 120); });
$('#fnSort').addEventListener('change', drawFunctions);
$('#codeRun').addEventListener('click', runCodeAnalysis);

/* ---------- Resources ---------- */

function renderResources() {
  const panel = $('[data-panel="resources"]');
  const r = state.resources;
  if (!r?.items.length) { panel.innerHTML = ''; return; }
  const v = r.version, mf = r.manifest;
  const verCard = v ? `<div class="card"><div class="card-head"><h2>Version info</h2>${state.iconUrl ? `<img class="res-icon" src="${state.iconUrl}" alt="Application icon">` : ''}</div>
    <dl class="facts">${v.fileVersion ? `<dt>File version</dt><dd>${esc(v.fileVersion)}</dd>` : ''}${v.productVersion ? `<dt>Product version</dt><dd>${esc(v.productVersion)}</dd>` : ''}
    ${v.strings.map(([k, val]) => `<dt>${esc(k)}</dt><dd>${esc(val)}</dd>`).join('')}</dl></div>` : '';
  const mfCard = mf ? `<div class="card"><div class="card-head"><h2>Manifest</h2></div>
    <div class="chips">${mf.level ? `<span class="chip ${mf.level === 'requireAdministrator' ? 'warn' : ''}">runs as ${esc(mf.level)}</span>` : ''}${mf.uiAccess ? '<span class="chip warn">uiAccess</span>' : ''}${mf.dpi ? `<span class="chip">DPI aware: ${esc(mf.dpi)}</span>` : ''}${mf.os ? `<span class="chip">${mf.os} supported OS ids</span>` : ''}</div>
    <details class="mf"><summary class="link small">Show XML</summary><pre>${esc(mf.text)}</pre></details></div>` : '';
  const embedded = r.items.filter((x) => x.magic?.level === 'bad');
  const rows = r.items.map((x, i) => `<tr>
      <td>${esc(x.typeName)}</td><td class="mono">${esc(String(x.name))}</td><td class="num">${esc(x.lang)}</td>
      <td class="num">${x.size.toLocaleString()}</td>
      <td class="num">${x.valid ? entropyBar(x.entropy) : '<span class="muted">outside file</span>'}</td>
      <td>${x.magic ? `<span class="chip ${x.magic.level}">${esc(x.magic.name)}</span>` : ''}</td>
      <td>${x.valid ? `<button class="link" data-hex="${x.off}" data-len="${Math.min(x.size, 256)}">Hex</button> · <button class="link" data-res="${i}">Save</button>` : ''}</td></tr>`).join('');
  panel.innerHTML = `
    ${embedded.length ? `<div class="card"><div class="verdict bad"><b>Embedded executable in resources</b><span>${embedded.length} resource${embedded.length > 1 ? 's start' : ' starts'} with an executable header. Droppers often hide a second payload this way.</span></div></div>` : ''}
    ${verCard || mfCard ? `<div class="grid-2">${verCard}${mfCard}</div>` : ''}
    <div class="table-wrap"><table>
      <thead><tr><th>Type</th><th>Name</th><th>Lang</th><th>Size</th><th>Entropy</th><th>Content</th><th><span class="visually-hidden">Actions</span></th></tr></thead>
      <tbody>${rows}</tbody></table></div>`;
}

function saveResource(i) {
  const x = state.resources.items[i];
  const ext = x.magic?.name.startsWith('PNG') ? 'png' : x.magic?.name.startsWith('PE') ? 'bin' : x.type === 24 ? 'xml' : 'bin';
  download(`${state.name}_${x.typeName}_${x.name}.${ext}`.replace(/[^\w.-]+/g, '_'), state.bytes.slice(x.off, x.off + x.size), 'application/octet-stream');
}

/* ---------- Disassembly ---------- */

function resetDisasm() {
  const d = state.dis;
  state.dis = { engine: null, enginePromise: null, history: [], start: null, next: null, items: [], sel: null, main: undefined };
  if (d.engine) { try { d.engine.close(); } catch { /* closed */ } }
  else d.enginePromise?.then((engine) => engine.close()).catch(() => {});
  $('#disList').innerHTML = '';
  $('#disMore').hidden = true;
  $('#disBack').disabled = true;
}

async function getEngine() {
  const d = state.dis;
  if (d.engine) return d.engine;
  if (!d.enginePromise) d.enginePromise = createDisassembler(state.model.disasm);
  try {
    const engine = await d.enginePromise;
    if (d !== state.dis) throw new DOMException('File changed', 'AbortError');
    d.engine = engine;
  } catch (err) {
    d.enginePromise = null;
    throw err;
  }
  return d.engine;
}

function defaultDisasmVa() {
  const m = state.model;
  if (m.entry != null && m.vaToOff(m.entry) >= 0) return m.entry;
  const code = m.sections.find((s) => s.x && s.size);
  return code ? code.va : null;
}

async function openDisasm(va, push = true, focus = null) {
  const m = state.model;
  const list = $('#disList');
  if (state.tab !== 'disasm') selectTab('disasm', false);
  if (!m.disasm) {
    list.innerHTML = `<div class="empty-note">Disassembly is available for x86, x64, ARM, ARM64 and MIPS32 code. This file is ${esc(m.format)} / ${esc(m.arch)}.</div>`;
    $('#disInfo').textContent = '';
    return;
  }
  if (va == null) {
    list.innerHTML = '<div class="empty-note">No entry point or code section found.</div>';
    return;
  }
  if (m.vaToOff(va) < 0) {
    $('#disInfo').textContent = `${hx(va)} is not backed by file data`;
    return;
  }
  const d = state.dis;
  if (push && d.start != null && d.start !== va) d.history.push(d.start);
  $('#disBack').disabled = !d.history.length;
  d.start = va;
  d.items = [];
  d.sel = focus ?? null;
  if (!d.engine) list.innerHTML = '<div class="empty-note"><span class="spinner" style="display:inline-block;vertical-align:middle;margin-right:8px"></span>Loading Capstone...</div>';
  $('#disGotoInput').value = hx(va);
  try {
    await getEngine();
  } catch (err) {
    console.error(err);
    list.innerHTML = `<div class="error-box">Could not load the disassembler: ${esc(err.message)}</div>`;
    return;
  }
  list.innerHTML = '';
  appendDisasm(va, 300);
  for (let guard = 0; focus != null && d.next != null && d.next <= focus && guard < 40; guard++) appendDisasm(d.next, 300);
  if (focus != null) {
    const row = list.querySelector(`.d-row[data-va="${focus}"]`);
    if (row) { row.scrollIntoView({ block: 'center', behavior: 'instant' }); return; }
  }
  scrollToPanel('disasm');
}

function appendDisasm(va, count) {
  const m = state.model;
  const d = state.dis;
  const eng = d.engine;
  const step = eng.step;
  const out = [];
  let cur = va, badRun = 0;
  // Capstone stops at the first undecodable bytes: show them as (bad), step
  // over them and keep going, so data inside code does not end the listing.
  while (out.length < count && badRun < 16) {
    const off = m.vaToOff(cur);
    if (off < 0) break;
    const slice = state.bytes.subarray(off, Math.min(state.bytes.length, off + Math.min(0x1800, (count - out.length) * 16)));
    if (!slice.length) break;
    let insns = [];
    try { insns = eng.disasm(slice, cur, count - out.length); } catch { insns = []; }
    if (!insns.length) {
      out.push({ address: cur, size: step, bytes: [...state.bytes.subarray(off, off + step)], bad: true });
      cur += step;
      badRun++;
      continue;
    }
    badRun = 0;
    out.push(...insns);
    const last = insns[insns.length - 1];
    cur = last.address + last.size;
  }
  if (!out.length) return;
  d.items.push(...out);
  $('#disList').insertAdjacentHTML('beforeend', renderItems(out));
  d.next = cur;
  $('#disMore').hidden = m.vaToOff(d.next) < 0;
  updateDisInfo();
}

function updateDisInfo() {
  const m = state.model, d = state.dis;
  const sec = m.sections.find((s) => d.start >= s.va && d.start < s.va + Math.max(s.vsize, s.size));
  const f = containingFunc(d.start);
  $('#disInfo').textContent = `${m.arch}${sec ? `, ${sec.name}` : ''}${f ? `, in ${funcName(f.va)}` : ''}, ${d.items.length} instructions`;
}

function rerenderDisasm() {
  const list = $('#disList');
  if (!state.dis.items.length) return;
  list.innerHTML = renderItems(state.dis.items);
  updateDisInfo();
}

function renderItems(insns) {
  const m = state.model;
  const eng = state.dis.engine;
  const w = m.bits === 64 ? 12 : 8;
  const html = [];
  const isPad = (i) => !i.bad && (i.mnemonic === 'int3' || (i.mnemonic === 'nop' && eng.family === 'x86'));
  for (let k = 0; k < insns.length; k++) {
    const insn = insns[k];
    if (insn.bad) {
      html.push(`<div class="d-row" data-va="${insn.address}"><span class="d-addr">${hxPad(insn.address, w)}</span><span class="d-bytes">${insn.bytes.map((b) => hxPad(b, 2)).join(' ')}</span><span class="d-mnem ret">(bad)</span><span class="d-cmt">; not a valid instruction, probably data</span></div>`);
      continue;
    }
    const label = labelAt(insn.address);
    if (label) {
      const nrefs = state.code?.xrefs.get(insn.address)?.length || 0;
      const isFn = !!fnAt(insn.address) || m.labels.has(insn.address) || !!state.notes.name(insn.address);
      html.push(`<div class="d-label${isFn ? ' fn' : ''}${state.notes.name(insn.address) ? ' user' : ''}" data-va="${insn.address}"><span>${esc(label)}</span>${nrefs ? `<button class="refs" type="button" data-xref="${insn.address}">${nrefs} xref${nrefs > 1 ? 's' : ''}</button>` : ''}</div>`);
    }
    if (isPad(insn) && !label) {
      let j = k;
      while (j + 1 < insns.length && insns[j + 1].mnemonic === insn.mnemonic && !insns[j + 1].bad && !labelAt(insns[j + 1].address)) j++;
      if (j - k >= 2) {
        html.push(`<div class="d-row d-pad" data-va="${insn.address}"><span class="d-addr">${hxPad(insn.address, w)}</span><span class="d-bytes"></span><span class="d-mnem">${insn.mnemonic}</span><span class="d-cmt">; ${j - k + 1} bytes of alignment padding</span></div>`);
        k = j;
        continue;
      }
    }
    html.push(renderInsn(insn));
    if (isUnconditionalEnd(eng.family, insn)) html.push('<div class="d-sep"></div>');
  }
  return html.join('');
}

// Comment and link for an instruction's operand: API name, label or string.
function insnNote(insn) {
  const m = state.model;
  const fam = state.dis.engine.family;
  const kind = insn.look ?? classify(fam, insn);
  const target = operandTarget(fam, insn);
  let comment = '', cmtClass = '';
  let linkVa = null;

  if (target) {
    const api = m.iat.get(target.va) || fnAt(target.va)?.thunk;
    const lbl = labelAt(target.va);
    const auto = lbl === `sub_${target.va.toString(16)}` || lbl === `loc_${target.va.toString(16)}`;
    if (api) { comment = api; cmtClass = 'api'; }
    else if (lbl && !auto) comment = lbl;
    const toff = m.vaToOff(target.va);
    // Branch targets are code: bytes like "push r15; push r14" read as ASCII and
    // would show up as a bogus string, so only data references get string hints.
    if (!comment && toff >= 0 && kind !== 'call' && kind !== 'jump') {
      const s = state.stringByOff.get(toff);
      if (s) comment = `"${s.text.length > 60 ? s.text.slice(0, 60) + '...' : s.text}"`;
    }
    if ((kind === 'call' || kind === 'jump') && target.direct && toff >= 0) linkVa = target.va;
  }
  return { kind, comment, cmtClass, linkVa };
}

function renderInsn(insn) {
  const m = state.model;
  const { kind, comment, cmtClass, linkVa } = insnNote(insn);
  const ops = esc(insn.opStr).replace(/(#?)0x([0-9a-f]+)/gi, (all, hash, digits) => {
    const n = parseInt(digits, 16);
    if (linkVa != null && n === linkVa) return `${hash}<button class="link" data-dis="${n}">0x${digits}</button>`;
    return `<span class="num">${all}</span>`;
  });
  const bytesHex = [...insn.bytes].slice(0, 10).map((b) => hxPad(b, 2)).join(' ') + (insn.bytes.length > 10 ? ' ..' : '');
  const cls = `${insn.address === state.dis.start ? ' current' : ''}${insn.address === state.dis.sel ? ' sel' : ''}`;
  const user = state.notes.comment(insn.address);
  return `<div class="d-row${cls}" data-va="${insn.address}"><span class="d-addr">${hxPad(insn.address, m.bits === 64 ? 12 : 8)}</span><span class="d-bytes">${bytesHex}</span><span class="d-mnem ${kind}">${esc(insn.mnemonic)}</span><span class="d-ops">${ops}${comment ? `  <span class="d-cmt ${cmtClass}">; ${esc(comment)}</span>` : ''}${user ? `  <span class="d-cmt user">; ${esc(user)}</span>` : ''}</span></div>`;
}

function selectDisRow(va) {
  state.dis.sel = va;
  $$('#disList .d-row.sel').forEach((r) => r.classList.remove('sel'));
  $(`#disList .d-row[data-va="${va}"]`)?.classList.add('sel');
}

async function disGoto(text) {
  const t = text.trim();
  let n = parseNum(t);
  if (Number.isNaN(n) || (!/^0x/i.test(t) && /[g-z_]/i.test(t))) {
    const q = t.toLowerCase();
    const hit = state.code?.functions.find((f) => funcName(f.va).toLowerCase() === q)
      || [...state.model.labels].find(([, name]) => name.toLowerCase() === q);
    n = hit ? (Array.isArray(hit) ? hit[0] : hit.va) : NaN;
  }
  if (Number.isNaN(n)) { $('#disInfo').textContent = 'Enter a hex address or a function name'; return; }
  openDisasm(n);
}

$('#disList').addEventListener('click', (e) => {
  if (e.target.closest('button')) return;
  const row = e.target.closest('.d-row[data-va], .d-label[data-va]');
  if (row) selectDisRow(Number(row.dataset.va));
  highlightToken($('#disList'), wordAt(e));
});
$('#disList').addEventListener('dblclick', (e) => {
  const lbl = e.target.closest('.d-label[data-va]');
  if (lbl) editName(Number(lbl.dataset.va), lbl);
});
$('#disGoto').addEventListener('submit', (e) => { e.preventDefault(); disGoto($('#disGotoInput').value); });
$('#disBack').addEventListener('click', () => {
  const prev = state.dis.history.pop();
  if (prev != null) openDisasm(prev, false);
});
$('#disEntry').addEventListener('click', () => openDisasm(defaultDisasmVa()));
$('#disMain').addEventListener('click', () => jumpToMain());

const MAIN_HOW = {
  symbol: 'from the symbol table',
  LC_MAIN: 'from the LC_MAIN load command',
  'CRT startup': 'by following the C runtime startup code',
  '__libc_start_main': 'from the address passed to __libc_start_main',
  'exit call': 'in the startup code, as the call whose result goes to exit()',
  'Go pclntab': 'in the Go function table',
};

// Open the program's own main function instead of the compiler's startup code.
async function locateMain() {
  const m = state.model, d = state.dis;
  if (!m?.disasm || m.format === 'Raw code') return null;
  if (d.main === undefined) {
    let eng;
    try { eng = await getEngine(); } catch { return null; }
    try { d.main = findMain({ engine: eng, model: m, bytes: state.bytes }); } catch (err) { console.error(err); d.main = null; }
    if (d.main && (!m.labels.has(d.main.va) || m.labels.get(d.main.va) === 'entry') && !state.notes.name(d.main.va)) {
      m.labels.set(d.main.va, d.main.name);
      if (state.fnList) drawFunctions();
    }
  }
  return d.main;
}

async function jumpToMain() {
  const m = state.model, d = state.dis;
  await locateMain();
  if (!d.main) {
    toast(m.kind === 'DLL' ? 'DLLs have no main function, showing the entry point instead.' : 'Could not find main in this file, showing the entry point instead.');
    openDisasm(defaultDisasmVa());
    return;
  }
  await openDisasm(d.main.va);
  toast(`${funcName(d.main.va)} at ${hx(d.main.va)}, found ${MAIN_HOW[d.main.how]}.`);
}
$('#disMore').addEventListener('click', () => { if (state.dis.next != null) appendDisasm(state.dis.next, 300); });
$('#disGraph').addEventListener('click', () => openGraph(defaultGraphVa()));

/* ---------- Token highlight (click a register or name to see every use) ---------- */

function wordAt(e) {
  let node, off;
  if (document.caretPositionFromPoint) { const p = document.caretPositionFromPoint(e.clientX, e.clientY); node = p?.offsetNode; off = p?.offset; }
  else if (document.caretRangeFromPoint) { const r = document.caretRangeFromPoint(e.clientX, e.clientY); node = r?.startContainer; off = r?.startOffset; }
  if (!node || node.nodeType !== 3 || !node.parentElement?.closest('.d-mnem, .d-ops, .d-label, .c-src')) return '';
  const t = node.data, w = /[A-Za-z0-9_.$@?]/;
  let a = off, b = off;
  while (a > 0 && w.test(t[a - 1])) a--;
  while (b < t.length && w.test(t[b])) b++;
  return t.slice(a, b);
}

function highlightToken(root, word) {
  if (!window.Highlight || !CSS.highlights) return;
  if (!word || word.length < 2) { CSS.highlights.delete('binkeep-tok'); return; }
  const ranges = [];
  const isW = (c) => c != null && /[A-Za-z0-9_.$@?]/.test(c);
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n && ranges.length < 3000; n = walker.nextNode()) {
    if (!n.parentElement.closest('.d-mnem, .d-ops, .d-label, .c-src')) continue;
    const t = n.data;
    for (let i = t.indexOf(word); i >= 0; i = t.indexOf(word, i + word.length)) {
      if (isW(t[i - 1]) || isW(t[i + word.length])) continue;
      const r = new Range();
      r.setStart(n, i);
      r.setEnd(n, i + word.length);
      ranges.push(r);
    }
  }
  CSS.highlights.set('binkeep-tok', new Highlight(...ranges));
}

/* ---------- Decompiler ---------- */

const ASM_KEY = 'binkeep.decompAsm';
const ASM_LIMIT = 6000;

function canDecompile() {
  return !!state.model && !!cpuOf(state.model) && !state.model.pe?.dirs?.[14]?.rva;
}

function decompMessage(text, { busy = false, retry = null } = {}) {
  const box = $('#decompMsg');
  box.replaceChildren();
  box.hidden = !text;
  if (!text) return;
  if (busy) { const s = document.createElement('span'); s.className = 'spinner'; box.append(s); }
  box.append(text);
  if (retry) {
    const b = document.createElement('button');
    b.className = 'btn';
    b.type = 'button';
    b.textContent = retry.label;
    b.addEventListener('click', retry.run);
    box.append(b);
  }
}

function showDecompCode(on) {
  $('#decompView').hidden = !on;
  $('#decompListing').disabled = $('#decompGraph').disabled = $('#decompCopy').disabled = $('#decompRun').disabled = !on;
  $('#runPanel').hidden = !on || $('#decompRun').getAttribute('aria-pressed') !== 'true';
}

function resetDecompiler() {
  state.guids = null;
  state.decomp.engine?.close();
  state.decomp = { start: null, lines: null, history: [], engine: null, sel: null, token: null };
  $('#decompGotoInput').value = '';
  $('#decompInfo').textContent = '';
  $('#decompBack').disabled = true;
  $('#decompC').replaceChildren();
  $('#decompAsm').replaceChildren();
  decompMessage('');
  showDecompCode(false);
}

$('#decompRun').addEventListener('click', () => {
  const on = $('#runPanel').hidden;
  $('#decompRun').setAttribute('aria-pressed', String(on));
  $('#runPanel').hidden = !on;
  if (on) $('#runArgs').focus();
});

$('#runForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const d = state.decomp, start = d.start, out = $('#runResult');
  if (!d.lines) return;
  let args;
  try { args = parseArgs($('#runArgs').value); } catch (err) { out.textContent = err.message; return; }
  out.innerHTML = '<span class="spinner inline"></span>Running...';
  try {
    const r = await ensureEngine().emulate(start, args);
    if (state.decomp !== d || d.start !== start) return;
    drawRun(out, r, {
      whereIs: (va) => state.model.sections.find((s) => s.va && va >= s.va && va < s.va + Math.max(s.vsize || 0, s.size))?.name || '',
      save: (w) => download(`memory_${w.va.toString(16)}.bin`, w.bytes, 'application/octet-stream'),
    });
  } catch (err) {
    if (err.name !== 'AbortError' && state.decomp === d && d.start === start) out.textContent = `Could not run it: ${err.message}`;
  }
});

function parseFunctionAddress(text) {
  const n = parseNum(text);
  if (/^0x|^\d+$/i.test(text)) return n;
  const query = text.toLowerCase();
  const fn = state.code?.functions.find((f) => funcName(f.va).toLowerCase() === query);
  if (fn) return fn.va;
  for (const [va, name] of state.model.labels) if (name.toLowerCase() === query) return va;
  return n;
}

// Names shown in the C view: the user's names first, then the file's, then the engine's.
function decompNames(start) {
  const program = state.decomp.engine.program || { vaByName: new Map(), shown: new Map(), libs: new Map() };
  return {
    func(engineName) {
      const m = /^sub_([0-9a-f]+)$/.exec(engineName);
      const va = m ? parseInt(m[1], 16) : program.vaByName.get(engineName) ?? null;
      const api = program.shown.get(engineName);
      if (api) return { text: (va != null && state.notes.name(va)) || api, va: null, title: program.libs.get(engineName) || api };
      return { text: va == null ? engineName : funcName(va), va };
    },
    variable: (key) => state.notes.variable(key.startsWith('data_') ? 0 : start, key) || (key.startsWith('data_') && state.guids?.get(parseInt(key.slice(5), 16))) || key,
    funcAt: (va) => (fnAt(va) ? funcName(va) : ''),
    comment: (va) => state.notes.comment(va),
    string: (va) => state.stringByOff.get(state.model.vaToOff(va))?.text.slice(0, 300) || '',
    hasBytes: (va) => state.model.sections.some((s) => s.va && va >= s.va && va < s.va + s.size),
  };
}

async function openDecompiler(va, { push = true, ms } = {}) {
  const { model, bytes, decomp: d } = state;
  const job = d.job = {};
  const stale = () => state.decomp !== d || d.job !== job;
  if (state.tab !== 'decompiler') selectTab('decompiler', false);
  $('#decompGoto').hidden = !canDecompile();
  if (!canDecompile()) {
    showDecompCode(false);
    decompMessage(model.pe?.dirs?.[14]?.rva
      ? 'This is a .NET program. Its code is not native: open the .NET tab to read it as C#.'
      : `The decompiler supports x86, x64, ARM, Thumb, ARM64 and MIPS32 code. This file is ${model.format} / ${model.arch}.`);
    return;
  }
  const sec = va == null ? null : model.sections.find((s) => s.x && va >= s.va && va - s.va < s.size);
  if (!sec || model.vaToOff(va) < 0) {
    showDecompCode(false);
    decompMessage(va == null ? 'No entry point or code section found.' : `${hx(va)} is not inside code in this file.`);
    return;
  }
  d.engine?.cancel();
  showDecompCode(false);
  decompMessage(d.engine?.session ? 'Decompiling...' : 'Loading the decompiler (about 3 MB, once)...', { busy: true });
  while (state.codeRun.running && !stale()) await new Promise((r) => setTimeout(r, 60));
  if (stale()) return;

  const f = containingFunc(va);
  const start = f && f.va >= sec.va && va - f.va < Math.max(f.size, 1) ? f.va : va;
  if (push && d.start != null && d.start !== start) d.history.push(d.start);
  $('#decompBack').disabled = !d.history.length;
  $('#decompGotoInput').value = hx(start);
  try {
    ensureEngine();
    const t0 = performance.now();
    const lines = await d.engine.decompile(start, ms);
    if (stale()) return;
    const asm = await getEngine();
    if (stale()) return;
    Object.assign(d, { start, lines, sel: null, token: null, ms: Math.round(performance.now() - t0) });
    decompMessage('');
    showDecompCode(true);
    drawDecompAsm(asm, start, f && f.va === start ? f.size : 0, sec);
    drawDecompCode();
    $('#decompC').scrollTo(0, 0);
    $('#decompAsm').scrollTo(0, 0);
    if (d.argsFor !== start) { d.argsFor = start; $('#runArgs').value = suggestArgs(lines.map((l) => l.tokens.map((t) => t.text).join('')).join(' ').split('{')[0]); $('#runResult').replaceChildren(); }
    if (va !== start) selectAsm(va, true);
    scrollToPanel('decompiler');
  } catch (err) {
    if (stale() || err.name === 'AbortError') return;
    console.error(err);
    d.start = start;
    decompMessage(err.timeout
      ? `${funcName(start)} is very large and did not finish in time. ${err.message}`
      : `Could not decompile ${funcName(start)}: ${err.message}`,
    { retry: err.timeout ? { label: 'Try for up to 3 minutes', run: () => openDecompiler(start, { push: false, ms: 180000 }) } : null });
  }
}

// Built once per file, and again when the code analysis or library names changed.
function ensureEngine() {
  const d = state.decomp;
  if (!d.engine || d.engineCode !== state.code || d.engineLib !== state.insight.lib) {
    d.engine?.close();
    d.engine = new Decompiler({ bytes: state.bytes, model: state.model, code: state.code, strings: state.strings });
    d.engineCode = state.code;
    d.engineLib = state.insight.lib;
  }
  return d.engine;
}

function drawDecompCaps() {
  const names = state.insight.byFn.get(state.decomp.start) || [], box = $('#decompCaps');
  box.hidden = !names.length || $('#decompView').hidden;
  box.innerHTML = names.map((n) => `<button class="chip info" type="button" data-cap="${esc(n)}" title="Go to the line that does this">${esc(n)}</button>`).join('');
}
$('#decompCaps').addEventListener('click', (e) => {
  const name = e.target.closest('[data-cap]')?.dataset.cap;
  const at = state.insight.capa?.find((h) => h.name === name)?.at.filter((a) => a.fn === state.decomp.start) || [];
  if (at.length) selectAsm(bestAddress(at[0]), true);
});

function drawDecompCode() {
  const d = state.decomp;
  if (!d.lines) return;
  drawDecompCaps();
  renderCode($('#decompC'), d.lines, decompNames(d.start));
  d.lineOf = new Map();
  d.lines.forEach((l, i) => { for (const va of l.vas) if (!d.lineOf.has(va)) d.lineOf.set(va, i); else if (d.lines[i].vas.length < d.lines[d.lineOf.get(va)].vas.length) d.lineOf.set(va, i); });
  $('#decompInfo').textContent = `${funcName(d.start)}, ${d.lines.length.toLocaleString()} lines. Names and types are the decompiler's best guess.`;
  if (d.sel != null) selectCodeLine(d.sel, false);
}

function drawDecompAsm(eng, start, size, sec) {
  const m = state.model;
  // Without known bounds, cover every address the C code refers to.
  const lastVa = state.decomp.lines.reduce((n, l) => l.vas.reduce((x, v) => Math.max(x, v), n), start);
  const end = Math.min(size ? start + size : lastVa + 16, sec.va + sec.size);
  const items = [];
  let cur = start;
  while (cur < end && items.length < ASM_LIMIT) {
    const off = m.vaToOff(cur);
    let got = [];
    try { got = eng.disasm(state.bytes.subarray(off, off + Math.min(0x1800, end - cur)), cur, 0); } catch { got = []; }
    if (!got.length) { cur += eng.step; continue; }
    items.push(...got);
    cur = got[got.length - 1].address + got[got.length - 1].size;
  }
  $('#decompAsm').innerHTML = renderItems(items);
}

function selectCodeLine(i, scrollAsm = true) {
  const d = state.decomp;
  d.sel = i;
  $$('#decompView .sel').forEach((e) => e.classList.remove('sel'));
  $(`#decompC .c-line[data-i="${i}"]`)?.classList.add('sel');
  let first = null;
  for (const va of [...(d.lines[i]?.vas || [])].sort((a, b) => a - b)) {
    const row = $(`#decompAsm .d-row[data-va="${va}"]`);
    if (row) { row.classList.add('sel'); first ??= row; }
  }
  if (first && scrollAsm) centerIn($('#decompAsm'), first);
}

function selectAsm(va, scrollBoth = false) {
  const i = state.decomp.lineOf?.get(va);
  if (i != null) {
    selectCodeLine(i, scrollBoth);
    centerIn($('#decompC'), $(`#decompC .c-line[data-i="${i}"]`));
  } else $$('#decompView .sel').forEach((e) => e.classList.remove('sel'));
  $(`#decompAsm .d-row[data-va="${va}"]`)?.classList.add('sel');
}

// scrollIntoView would also move the page.
function centerIn(box, el) {
  if (!el || !box.clientHeight) return;
  const y = el.getBoundingClientRect().top - box.getBoundingClientRect().top;
  if (y < 0 || y > box.clientHeight - 30) box.scrollTop += y - box.clientHeight / 2;
}

function renameInDecomp() {
  const d = state.decomp;
  const t = d.token?.isConnected ? d.token : null;
  if (t?.dataset.key) {
    if (!state.hashes) { toast('Still hashing the file, try again in a moment.'); return; }
    const key = t.dataset.key, scope = key.startsWith('data_') ? 0 : d.start;
    openEditor(`Rename ${key}`, state.notes.variable(scope, key), t, (v) => { state.notes.setVariable(scope, key, v); drawDecompCode(); });
    return;
  }
  const va = t?.dataset.what === 'func' ? Number(t.dataset.va) : d.start;
  editName(va, t || $('#decompC'));
}

function setAsmPane(on) {
  $('#decompView').classList.toggle('no-asm', !on);
  $('#decompAsmToggle').setAttribute('aria-pressed', String(on));
  store.set(ASM_KEY, on ? '1' : '0');
}
setAsmPane(store.get(ASM_KEY) !== '0');
$('#decompAsmToggle').addEventListener('click', () => setAsmPane($('#decompView').classList.contains('no-asm')));

$('#decompC').addEventListener('click', (e) => {
  const row = e.target.closest('.c-line');
  if (!row) return;
  const tok = e.target.closest('.c-src > *');
  state.decomp.token = tok;
  const link = e.target.closest('.c-link');
  if (link && !e.altKey) {
    const va = Number(link.dataset.va);
    if (link.dataset.what === 'func') { if (va !== state.decomp.start) openDecompiler(va); }
    else { selectTab('hex'); gotoHex(state.model.vaToOff(va), 8); }
    return;
  }
  selectCodeLine(Number(row.dataset.i));
  highlightToken($('#decompC'), tok?.textContent.trim() || '');
});
$('#decompC').addEventListener('contextmenu', (e) => {
  const tok = e.target.closest('.c-link, [data-key]');
  if (!tok) return;
  e.preventDefault();
  state.decomp.token = tok;
  renameInDecomp();
});
$('#decompAsm').addEventListener('click', (e) => {
  if (e.target.closest('button')) return;
  const row = e.target.closest('.d-row[data-va]');
  if (row) selectAsm(Number(row.dataset.va));
});
$('#decompGoto').addEventListener('submit', (e) => {
  e.preventDefault();
  const va = parseFunctionAddress($('#decompGotoInput').value.trim());
  if (!Number.isSafeInteger(va) || va < 0) { toast('Enter a hex address or a function name.'); return; }
  openDecompiler(va);
});
$('#decompBack').addEventListener('click', () => {
  const prev = state.decomp.history.pop();
  if (prev != null) openDecompiler(prev, { push: false });
});
$('#decompMain').addEventListener('click', async () => {
  const main = await locateMain();
  if (main) openDecompiler(main.va);
  else { toast('Could not find main in this file, showing the entry point instead.'); openDecompiler(defaultDisasmVa()); }
});
$('#decompListing').addEventListener('click', () => openDisasm(state.decomp.start));
$('#decompGraph').addEventListener('click', () => openGraph(state.decomp.start));
$('#disDecompile').addEventListener('click', () => openDecompiler(defaultGraphVa()));
$('#cfgDecompile').addEventListener('click', () => openDecompiler(state.cfg.graph?.start ?? defaultGraphVa()));
$('#decompCopy').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(codeText(state.decomp.lines, decompNames(state.decomp.start)));
    toast('Code copied');
  } catch {
    toast('Clipboard unavailable. Select the code to copy it.');
  }
});

/* ---------- Control flow graph ---------- */

const CFG_MIN_K = 0.08, CFG_MAX_K = 2.5;

function resetCfg() {
  const g = state.cfg;
  Object.assign(g, { graph: null, layout: null, sel: null, busy: 0, history: [] });
  $('#cfgCanvas').innerHTML = '';
  $('#cfgInfo').textContent = '';
  $('#cfgBack').disabled = true;
}

function defaultGraphVa() {
  const d = state.dis;
  return d.sel ?? d.start ?? defaultDisasmVa();
}

function cfgNote(html) {
  state.cfg.graph = null;
  state.cfg.layout = null;
  $('#cfgCanvas').innerHTML = '';
  $('#cfgInfo').innerHTML = html;
}

async function openGraph(va, push = true) {
  const m = state.model;
  const g = state.cfg;
  if (state.tab !== 'graph') selectTab('graph', false);
  if (!m.disasm) { cfgNote(`The graph view needs x86, x64, ARM, ARM64 or MIPS32 code. This file is ${esc(m.format)} / ${esc(m.arch)}.`); return; }
  if (va == null || m.vaToOff(va) < 0) { $('#cfgInfo').textContent = va == null ? 'No code found.' : `${hx(va)} is not backed by file data`; return; }
  const f = containingFunc(va);
  const start = f ? f.va : va;
  const end = f && f.size ? f.va + f.size : null;
  const token = ++g.busy;
  $('#cfgInfo').textContent = 'Building graph...';
  let eng;
  try {
    eng = await getEngine();
  } catch (err) {
    console.error(err);
    cfgNote(`Could not load the disassembler: ${esc(err.message)}`);
    return;
  }
  if (token !== g.busy) return;
  const cfg = buildCfg({
    engine: eng, model: m, bytes: state.bytes, start, end,
    isFuncStart: (t) => !!fnAt(t) || m.labels.has(t),
  });
  if (push && g.graph && g.graph.start !== start) g.history.push(g.graph.start);
  $('#cfgBack').disabled = !g.history.length;
  g.graph = { start, cfg, bounded: !!f };
  g.sel = va !== start ? va : null;
  $('#cfgGotoInput').value = hx(start);
  renderCfg(va);
  g.busy = 0;
  scrollToPanel('graph');
}

function cfgRow(insn, blockOf) {
  const m = state.model;
  const { kind, comment, cmtClass, linkVa } = insnNote(insn);
  const ops = esc(insn.opStr).replace(/(#?)0x([0-9a-f]+)/gi, (all, hash, digits) => {
    const n = parseInt(digits, 16);
    if (linkVa != null && n === linkVa) {
      if (kind === 'jump' && blockOf.has(n)) return `${hash}<button class="link" data-cfgblock="${blockOf.get(n)}">${esc(labelAt(n) || `loc_${digits}`)}</button>`;
      return `${hash}<button class="link" data-cfg="${n}">${esc(funcName(n))}</button>`;
    }
    return `<span class="num">${all}</span>`;
  });
  const cmt = comment.length > 56 ? comment.slice(0, 56) + '...' : comment;
  const user = state.notes.comment(insn.address);
  const sel = insn.address === state.cfg.sel ? ' sel' : '';
  return `<div class="cfg-row${sel}" data-va="${insn.address}"><span class="d-addr">${insn.address.toString(16).padStart(m.bits === 64 ? 9 : 8, '0')}</span>  <span class="d-mnem ${kind}">${esc(insn.mnemonic.padEnd(7))}</span> <span class="d-ops">${ops}${cmt ? `  <span class="d-cmt ${cmtClass}">; ${esc(cmt)}</span>` : ''}${user ? `  <span class="d-cmt user">; ${esc(user)}</span>` : ''}</span></div>`;
}

function renderCfg(focusVa, keepView = false) {
  const g = state.cfg;
  const { cfg, start, bounded } = g.graph;
  const canvas = $('#cfgCanvas');
  const blockOf = new Map(cfg.blocks.map((b) => [b.start, b.id]));
  const nodes = cfg.blocks.map((b) => {
    const label = b.id === 0 ? funcName(b.start) : (labelAt(b.start) || `loc_${b.start.toString(16)}`);
    const tag = b.id === 0 ? 'entry' : !b.succ.length ? (b.exit != null ? 'tail' : 'exit') : `${b.insns.length}`;
    return `<div class="cfg-node${b.id === 0 ? ' entry' : ''}${!b.succ.length ? ' leaf' : ''}" data-block="${b.id}" style="--d:${Math.min(b.id, 40)}"><div class="cfg-head"><span class="cfg-name">${esc(label)}</span><span class="cfg-tag">${tag}</span></div><div class="cfg-body">${b.insns.map((i) => cfgRow(i, blockOf)).join('')}</div></div>`;
  });
  canvas.innerHTML = nodes.join('');
  const els = $$('.cfg-node', canvas);
  const layout = layoutCfg(cfg.blocks, els.map((el) => ({ w: el.offsetWidth, h: el.offsetHeight })));
  g.layout = layout;
  els.forEach((el, i) => { el.style.left = `${layout.nodes[i].x}px`; el.style.top = `${layout.nodes[i].y}px`; });
  const marker = (k) => `<marker id="cfg-arrow-${k}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,1 L9,5 L0,9 z" class="e-${k}"/></marker>`;
  canvas.insertAdjacentHTML('afterbegin', `<svg class="cfg-edges" style="width:${layout.width}px;height:${layout.height}px" viewBox="0 0 ${layout.width} ${layout.height}" aria-hidden="true"><defs>${['true', 'false', 'jmp'].map(marker).join('')}</defs>${layout.edges.map((e) => `<path class="e-${e.kind}${e.back ? ' back' : ''}" data-from="${e.from}" data-to="${e.to}" d="${e.d}" marker-end="url(#cfg-arrow-${e.kind})"/>`).join('')}</svg>`);
  canvas.style.width = `${layout.width}px`;
  canvas.style.height = `${layout.height}px`;
  const loops = layout.edges.filter((e) => e.back).length;
  $('#cfgInfo').textContent = `${funcName(start)}: ${cfg.blocks.length} block${cfg.blocks.length === 1 ? '' : 's'}, ${cfg.insnCount.toLocaleString()} instructions${loops ? `, ${loops} loop${loops > 1 ? 's' : ''}` : ''}${cfg.truncated ? ', truncated (very large function)' : ''}${!bounded && state.model.disasm ? '. Function bounds are a guess until code analysis runs.' : ''}`;
  canvas.classList.toggle('enter', !keepView);
  if (keepView) { applyCfgView(); return; }
  const focus = focusVa != null ? cfg.blocks.find((b) => b.insns.some((i) => i.address === focusVa)) : null;
  initialCfgView(focus ? focus.id : 0);
}

function applyCfgView() {
  const v = state.cfg.view;
  $('#cfgCanvas').style.transform = `translate(${v.x}px, ${v.y}px) scale(${v.k})`;
  $('#cfgZoom').textContent = `${Math.round(v.k * 100)}%`;
  // The dot grid moves and scales with the graph.
  let gs = 22 * v.k;
  while (gs < 11) gs *= 2;
  const box = $('#cfgView');
  box.style.setProperty('--gs', `${gs}px`);
  box.style.setProperty('--gx', `${v.x % gs}px`);
  box.style.setProperty('--gy', `${v.y % gs}px`);
  drawMinimap();
}

const MINI_W = 168, MINI_H = 120;
function miniScale() {
  const L = state.cfg.layout;
  return Math.min((MINI_W - 16) / L.width, (MINI_H - 16) / L.height);
}

function drawMinimap() {
  const cv = $('#cfgMini'), L = state.cfg.layout;
  cv.hidden = !L || L.nodes.length < 2;
  if (cv.hidden) return;
  const dpr = window.devicePixelRatio || 1;
  if (cv.width !== MINI_W * dpr) { cv.width = MINI_W * dpr; cv.height = MINI_H * dpr; }
  const ctx = cv.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, MINI_W, MINI_H);
  const s = miniScale();
  const ox = (MINI_W - L.width * s) / 2, oy = (MINI_H - L.height * s) / 2;
  L.nodes.forEach((n, i) => {
    ctx.fillStyle = i === 0 ? 'rgba(255,255,255,0.85)' : 'rgba(255,255,255,0.32)';
    ctx.fillRect(ox + n.x * s, oy + n.y * s, Math.max(1.5, n.w * s), Math.max(1.5, n.h * s));
  });
  const v = state.cfg.view, box = $('#cfgView');
  const rx = ox + (-v.x / v.k) * s, ry = oy + (-v.y / v.k) * s;
  const rw = (box.clientWidth / v.k) * s, rh = (box.clientHeight / v.k) * s;
  ctx.fillStyle = 'rgba(255,255,255,0.06)';
  ctx.fillRect(rx, ry, rw, rh);
  ctx.strokeStyle = 'rgba(255,255,255,0.9)';
  ctx.lineWidth = 1;
  ctx.strokeRect(Math.round(rx) + 0.5, Math.round(ry) + 0.5, Math.round(rw), Math.round(rh));
}

// Center the main view on a point picked in the minimap.
function miniJump(e) {
  const cv = $('#cfgMini'), L = state.cfg.layout, box = $('#cfgView');
  const r = cv.getBoundingClientRect(), s = miniScale();
  const gx = (e.clientX - r.left - (MINI_W - L.width * s) / 2) / s;
  const gy = (e.clientY - r.top - (MINI_H - L.height * s) / 2) / s;
  const v = state.cfg.view;
  v.x = box.clientWidth / 2 - gx * v.k;
  v.y = box.clientHeight / 2 - gy * v.k;
  applyCfgView();
}

// Hovering a block lights up its edges and neighbours and dims the rest.
function hotBlock(id) {
  const canvas = $('#cfgCanvas');
  $$('.hot', canvas).forEach((el) => el.classList.remove('hot', 'near'));
  canvas.classList.toggle('focus', id != null);
  if (id == null) return;
  $(`.cfg-node[data-block="${id}"]`, canvas)?.classList.add('hot');
  $$(`path[data-from="${id}"], path[data-to="${id}"]`, canvas).forEach((p) => {
    p.classList.add('hot');
    const other = p.dataset.from === String(id) ? p.dataset.to : p.dataset.from;
    $(`.cfg-node[data-block="${other}"]`, canvas)?.classList.add('hot', 'near');
  });
}

function initialCfgView(blockId) {
  const g = state.cfg, L = g.layout, box = $('#cfgView');
  const vw = box.clientWidth, vh = box.clientHeight;
  const k = Math.max(0.55, Math.min(1, (vw - 40) / L.width));
  const n = L.nodes[blockId];
  const x = L.width * k <= vw ? (vw - L.width * k) / 2 : vw / 2 - (n.x + n.w / 2) * k;
  const y = blockId === 0 ? 24 - n.y * k : vh / 2 - (n.y + Math.min(n.h, vh / k / 2) / 2) * k;
  g.view = { x, y, k };
  applyCfgView();
  if (blockId) flashBlock(blockId);
}

function fitCfg() {
  const g = state.cfg, L = g.layout, box = $('#cfgView');
  if (!L) return;
  const vw = box.clientWidth, vh = box.clientHeight;
  const k = Math.max(CFG_MIN_K, Math.min(1.2, (vw - 32) / L.width, (vh - 32) / L.height));
  g.view = { x: (vw - L.width * k) / 2, y: Math.max(16, (vh - L.height * k) / 2), k };
  applyCfgView();
}

function zoomCfg(factor, cx, cy) {
  const v = state.cfg.view, box = $('#cfgView');
  if (cx == null) { cx = box.clientWidth / 2; cy = box.clientHeight / 2; }
  const k = Math.max(CFG_MIN_K, Math.min(CFG_MAX_K, v.k * factor));
  v.x = cx - (cx - v.x) * (k / v.k);
  v.y = cy - (cy - v.y) * (k / v.k);
  v.k = k;
  applyCfgView();
}

function flashBlock(id) {
  const el = $(`#cfgCanvas .cfg-node[data-block="${id}"]`);
  if (!el) return;
  el.classList.remove('flash');
  void el.offsetWidth;
  el.classList.add('flash');
}

function centerBlock(id) {
  const g = state.cfg, n = g.layout?.nodes[id], box = $('#cfgView');
  if (!n) return;
  const v = g.view;
  v.x = box.clientWidth / 2 - (n.x + n.w / 2) * v.k;
  v.y = Math.min(box.clientHeight / 2 - (n.y + n.h / 2) * v.k, 40 - n.y * v.k);
  $('#cfgCanvas').classList.add('glide');
  applyCfgView();
  setTimeout(() => $('#cfgCanvas').classList.remove('glide'), 420);
  flashBlock(id);
}

function selectCfgRow(va) {
  state.cfg.sel = va;
  $$('#cfgCanvas .cfg-row.sel').forEach((r) => r.classList.remove('sel'));
  $(`#cfgCanvas .cfg-row[data-va="${va}"]`)?.classList.add('sel');
}

function graphToListing() {
  const g = state.cfg;
  if (!g.graph) { selectTab('disasm'); return; }
  openDisasm(g.graph.start, true, g.sel ?? g.graph.start);
}

{
  const box = $('#cfgView');
  let drag = null, justDragged = false;
  box.addEventListener('pointerdown', (e) => {
    if (e.button !== 0 || e.target.closest('button, .cfg-mini')) return;
    drag = { id: e.pointerId, sx: e.clientX, sy: e.clientY, x: state.cfg.view.x, y: state.cfg.view.y, moved: false };
  });
  box.addEventListener('pointermove', (e) => {
    if (!drag || e.pointerId !== drag.id) return;
    const dx = e.clientX - drag.sx, dy = e.clientY - drag.sy;
    if (!drag.moved && Math.hypot(dx, dy) < 4) return;
    if (!drag.moved) { drag.moved = true; box.setPointerCapture(e.pointerId); box.classList.add('dragging'); }
    state.cfg.view.x = drag.x + dx;
    state.cfg.view.y = drag.y + dy;
    applyCfgView();
  });
  const end = (e) => {
    if (!drag || e.pointerId !== drag.id) return;
    if (drag.moved) {
      box.classList.remove('dragging');
      // The click that ends a drag should not select a row.
      justDragged = true;
      setTimeout(() => { justDragged = false; }, 0);
    }
    drag = null;
  };
  box.addEventListener('pointerup', end);
  box.addEventListener('pointercancel', end);
  box.addEventListener('wheel', (e) => {
    if (!state.cfg.layout) return;
    e.preventDefault();
    const r = box.getBoundingClientRect();
    if (e.ctrlKey || e.metaKey) { zoomCfg(Math.exp(-e.deltaY * (e.deltaMode ? 0.05 : 0.0025)), e.clientX - r.left, e.clientY - r.top); return; }
    const mult = e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? box.clientHeight : 1;
    const v = state.cfg.view;
    if (e.shiftKey && !e.deltaX) v.x -= e.deltaY * mult;
    else { v.x -= e.deltaX * mult; v.y -= e.deltaY * mult; }
    applyCfgView();
  }, { passive: false });
  box.addEventListener('click', (e) => {
    if (justDragged) return;
    const jb = e.target.closest('[data-cfgblock]');
    if (jb) { e.stopPropagation(); centerBlock(Number(jb.dataset.cfgblock)); return; }
    const fn = e.target.closest('[data-cfg]');
    if (fn) { e.stopPropagation(); openGraph(Number(fn.dataset.cfg)); return; }
    if (e.target.closest('button')) return;
    const row = e.target.closest('.cfg-row[data-va]');
    if (row) selectCfgRow(Number(row.dataset.va));
    highlightToken($('#cfgCanvas'), wordAt(e));
  });
  box.addEventListener('pointerover', (e) => {
    if (drag?.moved) return;
    const n = e.target.closest('.cfg-node');
    hotBlock(n ? Number(n.dataset.block) : null);
  });
  box.addEventListener('pointerleave', () => hotBlock(null));
  const mini = $('#cfgMini');
  mini.addEventListener('pointerdown', (e) => {
    e.stopPropagation();
    mini.setPointerCapture(e.pointerId);
    miniJump(e);
    const move = (ev) => miniJump(ev);
    mini.addEventListener('pointermove', move);
    mini.addEventListener('pointerup', () => mini.removeEventListener('pointermove', move), { once: true });
  });
  mini.addEventListener('click', (e) => e.stopPropagation());
  mini.addEventListener('wheel', (e) => e.stopPropagation());
  box.addEventListener('dblclick', (e) => {
    const row = e.target.closest('.cfg-row[data-va]');
    if (!row || e.target.closest('button')) return;
    state.cfg.sel = Number(row.dataset.va);
    graphToListing();
  });
  box.addEventListener('keydown', (e) => {
    if (e.key === '+' || e.key === '=') { e.preventDefault(); zoomCfg(1.2); }
    else if (e.key === '-') { e.preventDefault(); zoomCfg(1 / 1.2); }
    else if (e.key === '0') { e.preventDefault(); fitCfg(); }
  });
  $('#cfgGoto').addEventListener('submit', (e) => {
    e.preventDefault();
    const n = parseFunctionAddress($('#cfgGotoInput').value.trim());
    if (Number.isNaN(n)) { $('#cfgInfo').textContent = 'Enter a hex address or a function name'; return; }
    openGraph(n);
  });
  $('#cfgFit').addEventListener('click', fitCfg);
  $('#cfgIn').addEventListener('click', () => zoomCfg(1.25));
  $('#cfgOut').addEventListener('click', () => zoomCfg(1 / 1.25));
  $('#cfgZoom').addEventListener('click', () => { if (state.cfg.layout) { const v = state.cfg.view; zoomCfg(1 / v.k); } });
  $('#cfgListing').addEventListener('click', graphToListing);
  $('#cfgBack').addEventListener('click', () => {
    const prev = state.cfg.history.pop();
    if (prev != null) openGraph(prev, false);
  });
}

/* ---------- Inline editing (rename, comment) ---------- */

let editing = null;
function openEditor(label, value, anchor, onSave) {
  const pop = $('#editPop');
  $('#editLabel').textContent = label;
  const input = $('#editInput');
  input.value = value;
  pop.hidden = false;
  const r = anchor.getBoundingClientRect();
  const left = Math.min(Math.max(12, r.left + 40), window.innerWidth - pop.offsetWidth - 12);
  const top = r.bottom + 6 + pop.offsetHeight > window.innerHeight ? r.top - pop.offsetHeight - 6 : r.bottom + 6;
  pop.style.left = `${left}px`;
  pop.style.top = `${Math.max(8, top)}px`;
  editing = onSave;
  input.focus();
  input.select();
}
function closeEditor(save) {
  const pop = $('#editPop');
  if (pop.hidden) return;
  pop.hidden = true;
  const fn = editing;
  editing = null;
  if (save && fn) fn($('#editInput').value);
}
$('#editInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') { e.preventDefault(); closeEditor(true); }
  if (e.key === 'Escape') { e.preventDefault(); closeEditor(false); }
});
$('#editInput').addEventListener('blur', () => setTimeout(() => closeEditor(false), 120));

function afterNotesChange() {
  refreshNames();
  renderNotesCard();
  if (state.cfg.graph) renderCfg(null, true);
  drawDecompCode();
}

function editName(va, anchor) {
  if (!state.hashes) { toast('Still hashing the file, try again in a moment.'); return; }
  openEditor(`Rename ${funcName(va)}`, state.notes.name(va) || '', anchor, (v) => {
    state.notes.setName(va, v);
    afterNotesChange();
  });
}
function editComment(va, anchor) {
  if (!state.hashes) { toast('Still hashing the file, try again in a moment.'); return; }
  openEditor(`Comment at ${hx(va)}`, state.notes.comment(va), anchor, (v) => {
    state.notes.setComment(va, v);
    afterNotesChange();
  });
}

/* ---------- Cross-references dialog ---------- */

const xrefDlg = $('#xrefDlg');
xrefDlg.addEventListener('click', (e) => {
  if (e.target === xrefDlg || e.target.closest('[data-close]')) xrefDlg.close();
  const go = e.target.closest('[data-goto]');
  if (go) {
    xrefDlg.close();
    const from = Number(go.dataset.goto);
    const f = containingFunc(from);
    openDisasm(f && from - f.va < 0x8000 ? f.va : from, true, from);
  }
});

async function showRefs(title, encoded) {
  const refs = (encoded || []).map(decRef);
  let eng = null;
  if (state.model.disasm) { try { eng = await getEngine(); } catch { /* preview optional */ } }
  const rows = refs.slice(0, 400).map(({ from, kind }) => {
    let preview = '';
    if (eng) {
      const off = state.model.vaToOff(from);
      if (off >= 0) {
        const [ins] = eng.disasm(state.bytes.subarray(off, off + 16), from, 1);
        if (ins) preview = `${ins.mnemonic} ${ins.opStr}`;
      }
    }
    return `<button type="button" class="xref-row" data-goto="${from}"><span class="chip ${kind === 'call' || kind === 'api' ? 'ok' : kind === 'jump' ? 'warn' : 'info'}">${kind}</span><span class="mono">${hxPad(from, state.model.bits === 64 ? 12 : 8)}</span><span class="mono xr-where">${esc(whereIs(from))}</span><span class="mono muted xr-ins">${esc(preview)}</span></button>`;
  }).join('');
  $('#xrefTitle').textContent = title;
  $('#xrefBody').innerHTML = refs.length
    ? `<p class="muted small">${refs.length.toLocaleString()} reference${refs.length > 1 ? 's' : ''}${refs.length > 400 ? ', first 400 shown' : ''}. Click one to open it in the disassembly.</p><div class="xref-list">${rows}</div>`
    : '<p class="muted">No references found by the code pass.</p>';
  if (!xrefDlg.open) xrefDlg.showModal();
}

function xrefsForVa(va) {
  const name = labelAt(va) || hx(va);
  showRefs(`References to ${name}`, state.code?.xrefs.get(va));
}

/* ---------- YARA ---------- */

const yaraBox = $('#yaraRules');
yaraBox.value = store.get(YARA_KEY) || SAMPLE_RULES;
yaraBox.addEventListener('input', () => store.set(YARA_KEY, yaraBox.value));
yaraBox.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); runYaraNow(); }
  if (e.key === 'Tab') {
    e.preventDefault();
    const s = yaraBox.selectionStart;
    yaraBox.setRangeText('  ', s, yaraBox.selectionEnd, 'end');
  }
});
$('#yaraRun').addEventListener('click', () => runYaraNow());
$('#yaraSample').addEventListener('click', () => { yaraBox.value = SAMPLE_RULES; store.set(YARA_KEY, SAMPLE_RULES); });
$('#yaraFile').addEventListener('change', async (e) => {
  const f = e.target.files[0];
  e.target.value = '';
  if (!f) return;
  yaraBox.value = await f.text();
  store.set(YARA_KEY, yaraBox.value);
  runYaraNow();
});

// Known malware families: runs by itself on every file, in a worker.
async function findFamilies() {
  state.familyRun?.abort();
  const run = state.familyRun = new AbortController(), bytes = state.bytes;
  state.families = null;
  $('#familyCard').hidden = true;
  if (!/^(PE|ELF|Mach-O)/.test(state.model.format)) return;
  const parts = [{ bytes }];
  if (canUnpack()) try { parts.push({ bytes: unpackUpx(bytes).bytes, inside: 'unpacked' }); } catch { /* changed on purpose, scan it as it is */ }
  try {
    const found = await scanFamilies(parts, run.signal);
    if (state.bytes !== bytes) return;
    state.families = found;
  } catch (err) { if (err.name !== 'AbortError') console.error('families', err); return; }
  const list = state.families.map((f) => { const d = describeFamily(f); return `<div class="verdict bad"><b>${esc(d.text)}</b><span>${esc(f.about)} ${esc(d.sub)}</span></div>${f.inside ? '' : `<ul class="yr-hits">${f.hits.map((x) => `<li><button class="link mono" data-hex="${x.off}" data-len="${x.len}">${hxPad(x.off)}</button><span class="mono muted">${esc(x.id)}</span></li>`).join('')}</ul>`}`; }).join('');
  $('#familyCard').innerHTML = `<div class="card-head"><h2>Known malware families</h2><span class="muted small">${FAMILY_SOURCE.rules} family rules and ${FAMILY_SOURCE.certificates} abused certificates</span></div>${list || '<div class="verdict ok"><b>No known family matched</b><span>This does not prove the file is safe.</span></div>'}<p class="muted small">Open rules by <a href="${FAMILY_SOURCE.url}" target="_blank" rel="noopener noreferrer">ReversingLabs</a>, ${FAMILY_SOURCE.date}. They run in this tab.</p>`;
  $('#familyCard').hidden = false;
  renderBrief();
}

function renderYaraIdle() {
  $('#yaraStatus').textContent = 'Ctrl+Enter runs';
  $('#yaraResults').innerHTML = '<div class="card-head"><h2>Matches</h2></div><p class="muted small">Run your rules to see matches here. Rules are kept in this browser and run automatically on every file you open.</p>';
}

async function runYaraNow(quiet = false) {
  if (!state.bytes) return;
  const bytes = state.bytes;
  $('#yaraStatus').textContent = 'Running...';
  let res;
  const t0 = performance.now();
  try {
    res = await runYara(bytes, yaraBox.value);
  } catch (err) {
    console.error(err);
    $('#yaraStatus').textContent = `YARA failed: ${err.message}`;
    return;
  }
  if (state.bytes !== bytes) return;
  state.yara = res;
  renderBrief();
  const ms = Math.round(performance.now() - t0);
  const fatal = res.errors.filter((e) => !e.warning);
  $('#yaraStatus').textContent = fatal.length ? `${fatal.length} error${fatal.length > 1 ? 's' : ''}` : `${res.rules.length} rule${res.rules.length === 1 ? '' : 's'} matched in ${ms} ms`;
  const errs = res.errors.length
    ? `<ul class="hints">${res.errors.map((e) => `<li><span class="chip ${e.warning ? 'warn' : 'bad'}">line ${e.line}</span><span>${esc(e.message)}</span></li>`).join('')}</ul>` : '';
  const printable = (s) => /^[\x20-\x7e]*$/.test(s) ? s : [...s].map((c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join(' ');
  const rules = res.rules.map((r) => `
    <details class="lib" open><summary>${esc(r.name)}<span class="muted">${r.matches.length} hit${r.matches.length === 1 ? '' : 's'}</span></summary>
      ${r.meta.length ? `<div class="chips yr-meta">${r.meta.map(([k, v]) => `<span class="chip">${esc(k)}: ${esc(v)}</span>`).join('')}</div>` : ''}
      ${r.matches.length ? `<ul class="yr-hits">${r.matches.slice(0, 200).map((x) => `<li><button class="link mono" data-hex="${x.off}" data-len="${x.len}">${hxPad(x.off)}</button><span class="mono muted">${esc(x.id)}</span><span class="mono">${esc(printable(x.data).slice(0, 80))}</span></li>`).join('')}</ul>` : '<p class="muted small yr-cond">Matched by condition only.</p>'}
    </details>`).join('');
  $('#yaraResults').innerHTML = `<div class="card-head"><h2>Matches</h2><span class="muted small">${ms} ms</span></div>${errs}${rules || (fatal.length ? '' : '<div class="verdict ok"><b>No rules matched</b><span>None of your rules fire on this file.</span></div>')}`;
  updateTabCounts();
  if (!quiet && state.tab !== 'yara') selectTab('yara');
}

/* ---------- Compare ---------- */

$('#compareBtn').addEventListener('click', () => $('#compareInput').click());
$('#compareInput').addEventListener('change', async (e) => {
  const f = e.target.files[0];
  e.target.value = '';
  if (f) await compareWith(f);
});

async function compareWith(file) {
  if (!state.bytes) return;
  toast(`Analyzing ${file.name}...`);
  const bytes = new Uint8Array(await file.arrayBuffer());
  const model = parseAny(bytes);
  sectionEntropies(model, bytes);
  const strings = extractStrings(bytes);
  const h = await hashes(bytes);
  if (!state.hashes) state.hashes = await hashes(state.bytes);
  const A = profileOf(state.name, state.bytes, state.model, state.strings, state.hashes);
  const B = profileOf(file.name, bytes, model, strings, h);
  A.input = { bytes: state.bytes, model: state.model, strings: state.strings, code: state.code };
  B.input = { bytes, model, strings, code: null };
  state.compare?.close?.();
  state.compare = { A, B };
  renderDiff();
  compareFunctions();
  $('[data-tab="diff"]').hidden = false;
  updateTabCounts();
  selectTab('diff');
  toast(`Compared with ${file.name}`);
}

function renderDiff() {
  const panel = $('[data-panel="diff"]');
  const c = state.compare;
  if (!c) { panel.innerHTML = ''; return; }
  const { A, B } = c;
  const d = diffProfiles(A, B);
  const head = (p, tag) => `<div class="card diff-file"><span class="chip">${tag}</span><b class="mono">${esc(p.name)}</b><span class="muted small">${esc(p.model.format)} · ${esc(p.model.arch)} · ${fmtSize(p.size)}</span><code class="small">${esc(p.hashes?.['SHA-256'] || '')}</code></div>`;
  const list = (items, cls, empty) => items.length
    ? `<ul class="diff-list ${cls}">${items.slice(0, 400).map((x) => `<li>${esc(x)}</li>`).join('')}${items.length > 400 ? `<li class="muted">+${(items.length - 400).toLocaleString()} more</li>` : ''}</ul>`
    : `<p class="muted small">${empty}</p>`;
  const changedFacts = d.facts.filter((f) => f.changed);
  const secRows = d.sections.map((s) => `<tr class="st-${s.status}"><td class="mono">${esc(s.name || '(unnamed)')}</td><td><span class="chip ${s.status === 'added' ? 'ok' : s.status === 'removed' ? 'bad' : s.status === 'changed' ? 'warn' : ''}">${s.status}</span></td>
    <td class="num">${s.sizeA == null ? '' : s.sizeA.toLocaleString()}</td><td class="num">${s.sizeB == null ? '' : s.sizeB.toLocaleString()}</td>
    <td class="num">${s.sizeA != null && s.sizeB != null && s.sizeA !== s.sizeB ? `${s.sizeB > s.sizeA ? '+' : ''}${(s.sizeB - s.sizeA).toLocaleString()}` : ''}</td>
    <td class="num">${s.entA == null ? '' : s.entA.toFixed(2)}</td><td class="num">${s.entB == null ? '' : s.entB.toFixed(2)}</td></tr>`).join('');
  panel.innerHTML = `
    <div class="diff-head">${head(A, 'A')}<div class="diff-vs">${d.identical ? '<span class="chip ok">identical</span>' : 'vs'}</div>${head(B, 'B')}</div>
    <div class="toolbar"><button class="btn" type="button" id="diffSwap">Swap A and B</button><button class="btn" type="button" id="diffOther">Compare with another file</button><button class="btn" type="button" id="diffClose">Close comparison</button></div>
    <div class="summary diff-sum">
      <dl class="stat"><dt>Imports added</dt><dd class="${d.importsAdded.length ? 'ok' : ''}">${d.importsAdded.length}</dd></dl>
      <dl class="stat"><dt>Imports removed</dt><dd class="${d.importsRemoved.length ? 'bad' : ''}">${d.importsRemoved.length}</dd></dl>
      <dl class="stat"><dt>Sections changed</dt><dd>${d.sections.filter((s) => s.status !== 'same').length}</dd></dl>
      <dl class="stat"><dt>Exports changed</dt><dd>${d.exportsAdded.length + d.exportsRemoved.length}</dd></dl>
      <dl class="stat"><dt>Strings added</dt><dd>${d.stringsAdded.length.toLocaleString()}</dd></dl>
      <dl class="stat"><dt>Strings removed</dt><dd>${d.stringsRemoved.length.toLocaleString()}</dd></dl>
    </div>
    <div class="card" id="fnDiff"></div>
    <div class="card"><div class="card-head"><h2>Headers that changed</h2></div>
      ${changedFacts.length || d.mit.length ? `<div class="table-wrap flat"><table><thead><tr><th>Field</th><th>A</th><th>B</th></tr></thead><tbody>
        ${changedFacts.map((f) => `<tr><td>${esc(f.key)}</td><td class="mono">${esc(f.a)}</td><td class="mono">${esc(f.b)}</td></tr>`).join('')}
        ${d.mit.map((x) => `<tr><td>${esc(x.key)}</td><td>${x.a ? 'on' : 'off'}${typeof x.a === 'string' ? ` (${esc(x.a)})` : ''}</td><td>${x.b ? 'on' : 'off'}${typeof x.b === 'string' ? ` (${esc(x.b)})` : ''}</td></tr>`).join('')}
      </tbody></table></div>` : '<p class="muted small">Same headers and mitigations.</p>'}</div>
    <div class="table-wrap"><table><thead><tr><th>Section</th><th>Status</th><th>Size A</th><th>Size B</th><th>Change</th><th>Entropy A</th><th>Entropy B</th></tr></thead><tbody>${secRows}</tbody></table></div>
    <div class="grid-2">
      <div class="card"><div class="card-head"><h2>Imports added in B</h2></div>${list(d.importsAdded, 'add', 'None')}</div>
      <div class="card"><div class="card-head"><h2>Imports removed in B</h2></div>${list(d.importsRemoved, 'del', 'None')}</div>
    </div>
    ${d.exportsAdded.length || d.exportsRemoved.length ? `<div class="grid-2">
      <div class="card"><div class="card-head"><h2>Exports added</h2></div>${list(d.exportsAdded, 'add', 'None')}</div>
      <div class="card"><div class="card-head"><h2>Exports removed</h2></div>${list(d.exportsRemoved, 'del', 'None')}</div></div>` : ''}
    <div class="grid-2">
      <div class="card"><div class="card-head"><h2>Strings only in B</h2></div>${list(d.stringsAdded, 'add', 'None')}</div>
      <div class="card"><div class="card-head"><h2>Strings only in A</h2></div>${list(d.stringsRemoved, 'del', 'None')}</div>
    </div>`;
  $('#diffSwap').onclick = () => { c.close?.(); state.compare = { A: c.B, B: c.A }; renderDiff(); compareFunctions(); };
  $('#diffOther').onclick = () => $('#compareInput').click();
  $('#diffClose').onclick = () => { c.close?.(); state.compare = null; $('[data-tab="diff"]').hidden = true; panel.innerHTML = ''; selectTab('overview'); updateTabCounts(); };
}

/* ---------- Compare: functions ---------- */

async function compareFunctions() {
  const c = state.compare, box = $('#fnDiff');
  const { A, B } = c;
  const cpu = (p) => p.input.model.disasm && `${p.input.model.disasm.arch} ${p.input.model.disasm.mode}`;
  const head = '<div class="card-head"><h2>Functions that changed</h2></div>';
  if (!cpu(A) || cpu(A) !== cpu(B)) { box.innerHTML = `${head}<p class="muted small">Functions can only be compared between two native programs for the same processor.</p>`; return; }
  const say = (t) => { if (state.compare === c) box.innerHTML = `${head}<p class="muted small"><span class="spinner inline"></span>${esc(t)}</p>`; };
  c.engines = new Map();
  c.close = () => { c.closed = true; for (const e of c.engines.values()) e.close(); };
  try {
    for (const p of [A, B]) {
      if (p.prints) continue;
      say(`Reading the code of ${p.name}...`);
      while (p.input.model === state.model && state.codeRun.running && !c.closed) await tick();
      const engine = await createDisassembler(p.input.model.disasm);
      try {
        for (const [va, fn] of goFunctions(p.input.model, p.input.bytes)) if (!p.input.model.labels.has(va)) p.input.model.labels.set(va, fn);
        p.input.code ||= (p.input.model === state.model && state.code) || await analyzeCode({ ...p.input, engine });
        p.input.code.funcByVa ||= new Map(p.input.code.functions.map((f) => [f.va, f]));
        p.prints = await fingerprint({ ...p.input, engine });
      } finally { engine.close(); }
      if (c.closed || state.compare !== c) return;
    }
    say('Matching functions...');
    await tick();
    c.match = matchFunctions(A.prints, B.prints);
    drawFnDiff();
  } catch (err) {
    console.error(err);
    if (state.compare === c) box.innerHTML = `${head}<p class="muted small">Could not compare the functions: ${esc(err.message)}</p>`;
  }
}

const printName = (f) => f.name || `sub_${f.va.toString(16)}`;

function drawFnDiff() {
  const { match: m } = state.compare;
  const ref = (r, sign) => `<span class="${sign === '+' ? 'd-add' : 'd-del'}">${sign} ${esc((r.startsWith('api ') ? r.slice(4).replace(/^.*!/, '') : r).slice(0, 80))}</span>`;
  const row = (x, i) => `<li><button type="button" class="fd-row" data-fd="${i}"><span class="mono">${esc(printName(x.a))}</span><span class="muted small">${x.redirected ? 'calls another function' : `${Math.min(99, Math.round(x.score * 100))}% alike`}</span><span class="fd-refs mono">${[...x.added.slice(0, 4).map((r) => ref(r, '+')), ...x.removed.slice(0, 4).map((r) => ref(r, '-'))].join(' ')}</span></button><div class="fd-body" hidden></div></li>`;
  const only = (list, title) => (list.length ? `<details><summary class="muted small">${title} (${list.length.toLocaleString()})</summary><p class="mono small fd-names">${list.slice(0, 300).map((f) => `${esc(printName(f))} <span class="muted">${f.n}</span>`).join(', ')}</p></details>` : '');
  $('#fnDiff').innerHTML = `<div class="card-head"><h2>Functions that changed</h2><span class="muted small">${m.changed.length.toLocaleString()} changed, ${m.added.length.toLocaleString()} only in B, ${m.removed.length.toLocaleString()} only in A, ${m.same.length.toLocaleString()} the same</span></div>
    ${m.changed.length ? `<ul class="fd-list">${m.changed.slice(0, 500).map(row).join('')}</ul>` : '<p class="muted small">No matched function changed.</p>'}
    ${only(m.added, 'Only in B')}${only(m.removed, 'Only in A')}
    <p class="muted small">Functions are paired by their code, names, texts and calls. A pairing can be wrong when a function was rewritten.</p>`;
}

async function sideCode(p, f, kind) {
  const c = state.compare;
  if (kind === 'asm') {
    const eng = await getEngine(), rows = [], shown = [];
    const o = p.input.model.vaToOff(f.va);
    for (const i of eng.disasm(p.input.bytes.subarray(o, o + Math.min(f.size, 0x1800)), f.va, 0)) { rows.push(maskRow(eng.family, p.input.model, i).text); shown.push(`${i.mnemonic} ${i.opStr}`); }
    return { rows, shown };
  }
  if (!c.engines.has(p)) c.engines.set(p, new Decompiler(p.input));
  const e = c.engines.get(p), lines = await e.decompile(f.va);
  const label = (va) => (p.input.model === state.model && state.notes.name(va)) || p.input.model.labels.get(va);
  const names = {
    func: (s) => { const m = /^sub_([0-9a-f]+)$/.exec(s); return { text: (m && label(parseInt(m[1], 16))) || e.program.shown.get(s) || s, va: null }; },
    variable: (s) => s, string: () => '', hasBytes: () => false, funcAt: () => '', comment: () => '',
  };
  const other = new Map([...c.match.same, ...c.match.changed].map((x, i) => [p === c.A ? x.a.va : x.b.va, `fn${i}`]));
  const flat = linesToText(lines).split('\n');
  const shown = codeText(lines, names).split('\n');
  return { rows: evenOut(flat, (va) => other.get(va)), shown };
}

async function showFnDiff(li, x, kind) {
  const c = state.compare, box = $('.fd-body', li);
  box.hidden = false;
  box.innerHTML = '<p class="muted small"><span class="spinner inline"></span>Comparing...</p>';
  try {
    const [a, b] = [await sideCode(c.A, x.a, kind), await sideCode(c.B, x.b, kind)];
    if (state.compare !== c) return;
    const d = lineDiff(a.rows, b.rows), near = new Uint8Array(d.length);
    d.forEach((r, i) => { if (r[0] !== ' ') for (let k = Math.max(0, i - 3); k <= Math.min(d.length - 1, i + 3); k++) near[k] = 1; });
    let html = '', gap = 0;
    d.forEach(([s, , i, j], k) => {
      if (!near[k]) { gap++; return; }
      if (gap) { html += `<div class="fd-gap">${gap} unchanged line${gap > 1 ? 's' : ''}</div>`; gap = 0; }
      html += `<div class="${s === '+' ? 'd-add' : s === '-' ? 'd-del' : ''}">${s} ${esc(s === '-' ? a.shown[i] : b.shown[j])}</div>`;
    });
    const n = d.filter((r) => r[0] !== ' ').length;
    if (gap && n) html += `<div class="fd-gap">${gap} unchanged line${gap > 1 ? 's' : ''}</div>`;
    const tabs = `<div class="toolbar"><button class="chip" type="button" data-fdkind="c" aria-pressed="${kind === 'c'}">C code</button><button class="chip" type="button" data-fdkind="asm" aria-pressed="${kind === 'asm'}">Assembly</button></div>`;
    box.innerHTML = `${tabs}${n ? `<div class="fd-code">${html}</div>` : `<p class="muted small">No difference in the ${kind === 'c' ? 'C code. The change is in details the decompiler leaves out, see the assembly' : 'first part of the assembly'}.</p>`}`;
  } catch (err) {
    if (err.name === 'AbortError') return;
    if (kind === 'c') { showFnDiff(li, x, 'asm'); return; }
    box.innerHTML = `<p class="muted small">${esc(err.message)}</p>`;
  }
}

$('[data-panel="diff"]').addEventListener('click', (e) => {
  const li = e.target.closest('.fd-list > li');
  if (!li) return;
  const row = e.target.closest('[data-fd]'), kind = e.target.closest('[data-fdkind]');
  const x = state.compare.match.changed[Number($('[data-fd]', li).dataset.fd)];
  if (kind) showFnDiff(li, x, kind.dataset.fdkind);
  else if (row) { const box = $('.fd-body', li); if (box.hidden) showFnDiff(li, x, canDecompile() ? 'c' : 'asm'); else box.hidden = true; }
});

/* ---------- Behaviour, library code, hidden text ---------- */

function resetInsight() {
  state.insight.ctrl?.abort();
  state.compare?.close?.();
  state.insight = { capa: null, byFn: new Map(), lib: new Map(), hidden: [], graph: null, ctrl: null, busy: '' };
  state.calls = { root: null, history: [] };
  $('[data-tab="behaviour"]').hidden = $('[data-tab="calls"]').hidden = true;
  $('#behList').replaceChildren();
  $('#callsCanvas').replaceChildren();
  $('#callsBack').disabled = true;
  $('#fnLibBox').hidden = true;
  $('#fnHideLib').checked = false;
}

const asset = async (path) => { const r = await fetch(path); if (!r.ok) throw new Error(`Could not load ${path}`); return r; };

// Names functions that come from the C runtime or a common library.
async function findLibraryCode(signal) {
  const { model: m, bytes, code } = state;
  if (!m.format.startsWith('PE') || m.disasm.arch !== 'X86') return new Map();
  const sigs = await Promise.all(['vendor/flirt/msvc.sig', 'vendor/flirt/common.sig'].map(async (p) => (await asset(p)).arrayBuffer()));
  const functions = code.functions.filter((f) => f.size > 8 && !f.thunk).map((f) => { const o = m.vaToOff(f.va); return { va: f.va, size: f.size, bytes: bytes.slice(o, o + Math.min(f.size, 0x8000)) }; });
  const last = (k) => k.slice(k.indexOf('!') + 1);
  const known = [...m.iat].map(([va, k]) => [va, last(k)]).concat(code.functions.filter((f) => f.thunk).map((f) => [f.va, last(f.thunk)]));
  const w = new Worker(new URL('./flirt/worker.js', import.meta.url), { type: 'module' });
  try {
    const r = await new Promise((resolve, reject) => {
      signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
      w.onmessage = (e) => resolve(e.data);
      w.onerror = () => reject(new Error('The library check stopped'));
      setTimeout(() => reject(new Error('The library check took too long')), 60000);
      w.postMessage({ sigs, functions, known, bits: m.bits }, sigs);
    });
    if (r.error) throw new Error(r.error);
    return new Map(r.names.map(([va, n]) => [va, plainName(n)]).filter(([, n]) => !n.startsWith('?')));
  } finally { w.terminate(); }
}

async function runInsight() {
  const s = state.insight, { model, bytes, code } = state;
  const ctrl = s.ctrl = new AbortController();
  const live = () => state.insight === s && state.code === code && !ctrl.signal.aborted;
  s.graph = buildCallGraph(code, model, bytes);
  findGuids(model, bytes).then((g) => { if (state.model === model && g.size) { state.guids = g; drawDecompCode(); } }, console.warn);
  $('[data-tab="calls"]').hidden = !code.functions.length;
  if (!canDecompile()) { moveLens(); return; }
  $('[data-tab="behaviour"]').hidden = false;
  s.busy = 'Recognizing library code...';
  drawBehaviour();
  let engine;
  try {
    try {
      const lib = await findLibraryCode(ctrl.signal);
      if (!live()) return;
      for (const [va, name] of lib) if (!model.labels.has(va)) model.labels.set(va, name);
      s.lib = lib;
      $('#fnLibBox').hidden = !lib.size;
      if (lib.size) { refreshNames(); drawDecompCode(); }
    } catch (err) { if (!live()) return; console.error(err); }
    s.busy = 'Looking for behaviour in the code...';
    drawBehaviour();
    const pack = await (await asset('vendor/capa/rules.json')).json();
    engine = await createDisassembler(model.disasm);
    const own = { ...code, functions: code.functions.filter((f) => !s.lib.has(f.va)) };
    const hits = await runCapa({
      pack, model, bytes, code: own, engine, strings: extractStrings(bytes, 4), signal: ctrl.signal,
      onProgress: (p) => { if (live()) $('#behProgress i').style.width = `${(p * 100).toFixed(1)}%`; },
    });
    if (!live()) return;
    s.capa = hits.filter((h) => !h.ns.startsWith('internal/'));
    for (const h of s.capa) for (const a of h.at) if (a.fn != null) { const l = s.byFn.get(a.fn) || []; if (!l.includes(h.name)) l.push(h.name); s.byFn.set(a.fn, l); }
    s.busy = 'Looking for hidden text...';
    drawBehaviour();
    const hidden = [...await stackStrings({ model, bytes, code: own, engine, signal: ctrl.signal }), ...await xorStrings(bytes, { signal: ctrl.signal })];
    if (!live()) return;
    s.hidden = hidden.map((h) => ({ ...h, off: h.off ?? model.vaToOff(h.va), len: h.how === 'xor' ? h.text.length : 1, enc: 'ASCII', cat: 'hidden' }));
    if (s.hidden.length) setupStrings();
    s.busy = 'Running functions in the emulator to find text they decode...';
    drawBehaviour();
    const first = (f) => (s.byFn.get(f.va) || []).some((n) => /xor|decod|decrypt|rc4|encrypt|stack string/i.test(n));
    const todo = own.functions.filter((f) => f.size >= 24 && f.size < 20000 && !f.thunk).sort((a, b) => first(b) - first(a) || a.va - b.va);
    const run = await harvestStrings({ input: { bytes, model, code, strings: state.strings }, functions: todo, signal: ctrl.signal, onProgress: (p) => { if (live()) $('#behProgress i').style.width = `${(p * 100).toFixed(1)}%`; } });
    if (!live()) return;
    const have = new Set(s.hidden.map((h) => h.text));
    const more = run.found.filter((h) => !have.has(h.text));
    if (more.length) { s.hidden.push(...more.map((h) => ({ ...h, off: model.vaToOff(h.va), len: 1, enc: 'ASCII', cat: 'hidden' }))); setupStrings(); }
  } catch (err) {
    if (!live()) return;
    console.error(err);
    s.error = err.message;
  } finally {
    engine?.close();
    if (state.insight === s) { s.busy = ''; drawBehaviour(); updateTabCounts(); if (state.fnList) drawFunctions(); drawDecompCaps(); if (state.tab === 'calls') openCalls(state.calls.root, false); }
  }
}

function drawBehaviour() {
  const s = state.insight;
  $('#behProgress').hidden = !s.busy;
  const extra = [s.lib.size && `${s.lib.size} library function${s.lib.size > 1 ? 's' : ''} recognized and left out`, s.hidden.length && `${s.hidden.length} hidden text${s.hidden.length > 1 ? 's' : ''}, see Strings`].filter(Boolean).join('. ');
  $('#behInfo').textContent = s.busy || (s.error ? `This check stopped: ${s.error}` : `${s.capa?.length || 0} behaviours found with the capa rules. Click a function to see the C code that does it.${extra ? ` ${extra}.` : ''} This shows what the code can do, not that it does it.`);
  if (s.capa) $('#behList').innerHTML = behaviourHtml(s.capa, { nameOf: funcName, where: '<p class="muted">No rule matched. That does not prove the file is harmless: packed code hides its behaviour.</p>' });
}

const programRoots = () => [state.dis.main?.va, state.model.entry, ...state.model.exports.map((e) => e.va)].filter((v) => v != null);

$('#behList').addEventListener('click', async (e) => {
  const go = e.target.closest('[data-beh]'), way = e.target.closest('[data-path]'), step = e.target.closest('[data-fn]');
  if (go) openDecompiler(Number(go.dataset.beh));
  else if (step) openDecompiler(Number(step.dataset.fn));
  else if (way) {
    const box = $('.beh-path', way.closest('.beh')), va = Number(way.dataset.path);
    if (!box.hidden && box.dataset.for === String(va)) { box.hidden = true; return; }
    await locateMain();
    const p = callPath(state.insight.graph, programRoots(), va);
    box.dataset.for = va;
    box.hidden = false;
    box.innerHTML = p
      ? p.path.map((v, i) => `${i ? `<span class="muted"> ${p.loose.has(v) ? '&rarr; (through a pointer)' : '&rarr;'} </span>` : ''}<button class="link" type="button" data-fn="${v}">${esc(funcName(v))}</button>`).join('')
      : '<span class="muted small">No path found from the start of the program. It may be reached through a callback, or not at all.</span>';
  }
});

function tellingScore(va) {
  const s = state.insight;
  if (s.lib.has(va)) return -1;
  let n = (s.byFn.get(va)?.length || 0) * 5;
  for (const a of s.graph?.apis.get(va) || []) if (flagApi(a)) n += 2;
  return n;
}
$('#fnHideLib').addEventListener('change', drawFunctions);

/* ---------- Call map ---------- */

async function openCalls(va, push = true) {
  const s = state.insight, c = state.calls;
  if (!s.graph) return;
  if (va == null) va = (await locateMain())?.va ?? containingFunc(state.model.entry)?.va ?? state.code.functions[0]?.va;
  if (va == null || state.insight !== s) return;
  const f = containingFunc(va);
  if (f) va = f.va;
  if (push && c.root != null && c.root !== va) c.history.push(c.root);
  c.root = va;
  $('#callsBack').disabled = !c.history.length;
  $('#callsGotoInput').value = funcName(va);
  const { blocks } = neighbourhood(s.graph, va, { up: Number($('#callsUp').value), down: Number($('#callsDown').value), score: tellingScore });
  const canvas = $('#callsCanvas');
  canvas.innerHTML = blocks.map((b) => {
    const caps = s.byFn.get(b.va) || [], apis = [...(s.graph.apis.get(b.va) || [])];
    apis.sort((x, y) => !!flagApi(y) - !!flagApi(x));
    return `<button type="button" class="call-node${b.id ? '' : ' root'}${caps.length ? ' told' : ''}${s.lib.has(b.va) ? ' lib' : ''}" data-va="${b.va}"><b>${esc(funcName(b.va).slice(0, 60))}</b>${caps.slice(0, 3).map((n) => `<span class="cn-cap">${esc(n)}</span>`).join('')}${caps.length > 3 ? `<span class="cn-cap">+${caps.length - 3} more</span>` : ''}${apis.length ? `<span class="cn-api">${esc(apis.slice(0, 3).join(', '))}${apis.length > 3 ? ` +${apis.length - 3}` : ''}</span>` : ''}${b.more ? `<span class="cn-api">${b.more} more not shown</span>` : ''}</button>`;
  }).join('');
  const els = $$('.call-node', canvas), L = layoutCfg(blocks, els.map((el) => ({ w: el.offsetWidth, h: el.offsetHeight })), { gapX: 18, gapY: 56, pad: 24 });
  els.forEach((el, i) => { el.style.left = `${L.nodes[i].x}px`; el.style.top = `${L.nodes[i].y}px`; });
  canvas.insertAdjacentHTML('afterbegin', `<svg class="cfg-edges" style="width:${L.width}px;height:${L.height}px" viewBox="0 0 ${L.width} ${L.height}" aria-hidden="true"><defs><marker id="call-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,1 L9,5 L0,9 z" class="e-jmp"/></marker></defs>${L.edges.map((e) => `<path class="e-jmp${e.back ? ' back' : ''}" d="${e.d}" marker-end="url(#call-arrow)"/>`).join('')}</svg>`);
  canvas.style.width = `${L.width}px`;
  canvas.style.height = `${L.height}px`;
  const box = $('#callsView'), r = L.nodes[0];
  box.scrollTo(r.x + r.w / 2 - box.clientWidth / 2, r.y + r.h / 2 - box.clientHeight / 3);
  const callers = s.graph.into.get(va)?.size || 0, calls = s.graph.out.get(va)?.size || 0;
  $('#callsInfo').textContent = `${funcName(va)}: called by ${callers}, calls ${calls}. Calls through pointers are not shown.`;
}
$('#callsCanvas').addEventListener('click', (e) => { const n = e.target.closest('.call-node'); if (n) { const va = Number(n.dataset.va); if (va === state.calls.root) openDecompiler(va); else openCalls(va); } });
$('#callsBack').addEventListener('click', () => { const p = state.calls.history.pop(); if (p != null) openCalls(p, false); });
$('#callsC').addEventListener('click', () => openDecompiler(state.calls.root));
for (const id of ['#callsUp', '#callsDown']) $(id).addEventListener('change', () => openCalls(state.calls.root, false));
$('#callsGoto').addEventListener('submit', (e) => {
  e.preventDefault();
  const va = parseFunctionAddress($('#callsGotoInput').value.trim());
  if (Number.isSafeInteger(va) && containingFunc(va)) openCalls(va); else toast('No function with that name or address.');
});

/* ---------- YARA rule from this file ---------- */

$('#yaraGen').addEventListener('click', async () => {
  const { model, bytes, code, insight } = state;
  if (!bytes) return;
  const imports = new Set([...model.iat.values()].map((k) => k.slice(k.indexOf('!') + 1)));
  const strings = pickStrings(state.strings, imports);
  let patterns = [];
  if (code) {
    const engine = await getEngine();
    const fns = code.functions.filter((f) => f.size > 80 && !f.thunk && !insight.lib.has(f.va)).sort((a, b) => tellingScore(b.va) - tellingScore(a.va) || b.size - a.size).slice(0, 12);
    patterns = fns.map((f) => ({ name: [funcName(f.va), ...(insight.byFn.get(f.va) || []).slice(0, 2)].join(', '), hex: codePattern({ model, bytes, engine }, f) })).filter((p) => p.hex).slice(0, 4);
  }
  state.hashes ||= await hashes(bytes);
  const rule = buildRule({ name: state.name, sha256: state.hashes['SHA-256'], size: bytes.length, model, strings, patterns, date: new Date().toISOString().slice(0, 10) });
  if (!rule) { toast('This file has too little distinctive text or code for a rule.'); return; }
  yaraBox.value = rule;
  store.set(YARA_KEY, rule);
  runYaraNow();
  toast('Rule written. Try it on other files before you rely on it.');
});

/* ---------- Share + export ---------- */

function download(filename, data, type) {
  const url = URL.createObjectURL(new Blob([data], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

async function shareLink() {
  if (!state.bytes) return;
  if (!state.hashes) state.hashes = await hashes(state.bytes);
  const token = await encodeReport(buildReport(state));
  const url = `${location.origin}${location.pathname}#r=${token}`;
  try {
    await navigator.clipboard.writeText(url);
    toast(`Share link copied (${fmtSize(url.length)}). It holds the report only, never the file.`);
  } catch {
    prompt('Copy this link:', url);
  }
}

async function exportReport(kind) {
  if (!state.bytes) return;
  if (!state.hashes) state.hashes = await hashes(state.bytes);
  const r = buildReport(state, { full: kind === 'json' });
  const base = state.name.replace(/[^\w.-]+/g, '_');
  if (kind === 'json') download(`${base}.binkeep.json`, JSON.stringify(r, null, 2), 'application/json');
  else download(`${base}.binkeep.md`, reportMarkdown(r), 'text/markdown');
}

$('#shareBtn').addEventListener('click', shareLink);
$('#exportBtn').addEventListener('click', (e) => {
  e.stopPropagation();
  const menu = $('#exportMenu');
  menu.hidden = !menu.hidden;
  $('#exportBtn').setAttribute('aria-expanded', String(!menu.hidden));
  if (!menu.hidden) menu.querySelector('button').focus();
});
$('#exportMenu').addEventListener('click', (e) => {
  const b = e.target.closest('[data-export]');
  if (!b) return;
  $('#exportMenu').hidden = true;
  exportReport(b.dataset.export);
});
document.addEventListener('click', (e) => {
  if (!e.target.closest('.menu-wrap')) { $('#exportMenu').hidden = true; $('#exportBtn').setAttribute('aria-expanded', 'false'); }
});

let toastTimer = 0;
function toast(text) {
  const t = $('#toast');
  t.textContent = text;
  t.hidden = false;
  t.classList.remove('out');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.classList.add('out'); setTimeout(() => { t.hidden = true; }, 300); }, 3200);
}

/* ---------- Shared report view (no file, just the report from the URL) ---------- */

async function openShared(token) {
  let r;
  try {
    r = await decodeReport(token);
  } catch (err) {
    console.error(err);
    toast('This share link is damaged or incomplete.');
    return;
  }
  $('#emptyState').hidden = true;
  $('#report').hidden = true;
  const el = $('#shared');
  el.hidden = false;
  $('#fileMeta').hidden = false;
  $('#fileName').textContent = r.name;
  $('#fileFormat').textContent = 'shared report';
  document.title = `${r.name} · shared · binkeep`;
  const mit = r.mitigations.map(([k, v]) => `<span class="chip ${v ? 'ok' : 'bad'}">${v ? 'on' : 'off'} · ${esc(typeof v === 'string' ? `${k}: ${v}` : k)}</span>`).join('');
  const hints = r.hints.map((h) => `<li><span class="chip ${h.level === 'warn' ? 'warn' : 'info'}">${h.level === 'warn' ? 'check' : 'note'}</span><span>${esc(h.text)}</span></li>`).join('');
  const sig = r.signature;
  const pack = r.packing;
  const notes = r.notes && (Object.keys(r.notes.names).length + Object.keys(r.notes.comments).length);
  el.innerHTML = `
    <div class="card shared-banner">
      <div><b>Shared report</b><span class="muted small">Created ${esc(r.created.slice(0, 10))} with binkeep. The file itself is not included, only what was found in it.</span></div>
      <label class="btn btn-primary" for="fileInput">Analyze your own file</label>
    </div>
    <div class="summary">
      <dl class="stat"><dt>Format</dt><dd>${esc(r.format)}</dd></dl>
      <dl class="stat"><dt>Architecture</dt><dd>${esc(r.arch)}</dd></dl>
      <dl class="stat"><dt>Size</dt><dd>${fmtSize(r.size)}</dd></dl>
      <dl class="stat"><dt>Entropy</dt><dd class="${r.entropy.total > HIGH_ENTROPY ? 'warn' : ''}">${esc(r.entropy.total ?? '?')} / 8</dd></dl>
      <dl class="stat"><dt>Imports</dt><dd>${r.imports.reduce((n, l) => n + l.fns.length, 0)}</dd></dl>
      <dl class="stat"><dt>Functions</dt><dd>${r.functions ? r.functions.count.toLocaleString() : 'n/a'}</dd></dl>
    </div>
    <div class="card entropy-card"><div class="card-head"><h2>Entropy</h2><span class="muted" id="sharedLegend"></span></div><div class="entropy-wrap"><canvas id="sharedCanvas" class="entropy-canvas" role="img" aria-label="Entropy across the file"></canvas></div></div>
    <div class="grid-2">
      <div class="card"><div class="card-head"><h2>Headers</h2></div><dl class="facts">${r.facts.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl></div>
      <div class="card" style="display:grid;gap:16px;align-content:start">
        <div><div class="card-head"><h2>Things to check</h2></div>${hints ? `<ul class="hints">${hints}</ul>` : '<p class="muted small">Nothing unusual.</p>'}</div>
        <div><div class="card-head"><h2>Security mitigations</h2></div><div class="chips">${mit || '<span class="muted small">n/a</span>'}</div></div>
        ${pack ? `<div><div class="card-head"><h2>Packing</h2></div><p class="small">${pack.packers.length ? esc(pack.packers.join(', ')) : pack.verdict === 'none' ? 'No packer detected' : `${pack.verdict === 'likely' ? 'Likely' : 'Possibly'} packed: ${esc(pack.reasons.join('; '))}`}</p></div>` : ''}
        ${sig ? `<div><div class="card-head"><h2>Signature</h2></div><p class="small">${esc(sig.signer?.subject?.CN || 'Unknown signer')}${sig.intact == null ? '' : sig.intact ? ' <span class="chip ok">unchanged since signing</span>' : ' <span class="chip bad">modified after signing</span>'}</p></div>` : ''}
      </div>
    </div>
    ${r.sha256 ? `<div class="card"><div class="card-head"><h2>Hashes</h2></div><div style="display:grid;gap:8px"><div class="hash-row"><span class="muted">SHA-256</span><code>${esc(r.sha256)}</code><button class="btn copy" data-copy="${esc(r.sha256)}">Copy</button></div><div class="hash-row"><span class="muted">SHA-1</span><code>${esc(r.sha1)}</code><button class="btn copy" data-copy="${esc(r.sha1)}">Copy</button></div></div></div>` : ''}
    <div class="table-wrap"><table><thead><tr><th>Section</th><th>Virtual address</th><th>File size</th><th>Flags</th><th>Entropy</th></tr></thead>
      <tbody>${r.sections.map((s) => `<tr><td class="mono">${esc(s.name)}</td><td class="num">${esc(s.va)}</td><td class="num">${hx(s.size)}</td><td class="mono">${esc(s.flags)}</td><td class="num">${entropyBar(s.entropy)}</td></tr>`).join('')}</tbody></table></div>
    ${r.imports.length ? `<div class="libs">${r.imports.map((l) => `<details class="lib"><summary>${esc(l.lib)}<span class="muted">${l.fns.length} functions</span></summary><ul class="fn-list">${l.fns.map((f) => `<li><span>${esc(f)}</span>${flagApi(f) ? `<span class="chip warn">${flagApi(f)}</span>` : ''}</li>`).join('')}</ul></details>`).join('')}</div>` : ''}
    ${r.strings.length ? `<div class="card"><div class="card-head"><h2>Interesting strings</h2><span class="muted small">${r.strings.length} of ${r.stringCount.toLocaleString()}</span></div><ul class="yr-hits">${r.strings.map((s) => `<li><span class="mono muted">${hxPad(s.off)}</span><span class="chip info">${esc(s.cat)}</span><span class="mono">${esc(s.text)}</span></li>`).join('')}</ul></div>` : ''}
    ${r.yara?.length ? `<div class="card"><div class="card-head"><h2>YARA matches</h2></div><div class="chips">${r.yara.map((y) => `<span class="chip warn">${esc(y.rule)} · ${y.matches}</span>`).join('')}</div></div>` : ''}
    ${notes ? `<div class="card"><div class="card-head"><h2>Analyst notes</h2></div><ul class="hints notes-list">${Object.entries(r.notes.names).map(([va, n]) => `<li><span class="mono">${hx(va)}</span><span class="chip">name</span><span>${esc(n)}</span></li>`).join('')}${Object.entries(r.notes.comments).map(([va, n]) => `<li><span class="mono">${hx(va)}</span><span class="chip">comment</span><span>${esc(n)}</span></li>`).join('')}</ul></div>` : ''}`;
  const draw = () => drawEntropyChart($('#sharedCanvas'), r.entropy.blocks.map((b) => (b / 255) * 8), r.sections, r.size, $('#sharedLegend'), '');
  requestAnimationFrame(draw);
  new ResizeObserver(draw).observe($('#sharedCanvas'));
}

/* ---------- Command palette ---------- */

const TAB_NAMES = { overview: 'Overview', behaviour: 'Behaviour', calls: 'Call map', sections: 'Sections', imports: 'Imports', exports: 'Symbols', strings: 'Strings', functions: 'Functions', resources: 'Resources', hex: 'Hex', disasm: 'Disassembly', graph: 'Graph', decompiler: 'Decompiler', yara: 'YARA', diff: 'Compare' };

function paletteItems(q) {
  const items = [];
  const loaded = !!state.bytes && !$('#report').hidden;
  const m = state.model;
  const take = (arr, n) => arr.sort((a, b) => b.score - a.score).slice(0, n);
  if (loaded && q && /^(0x)?[0-9a-f]{2,}$/i.test(q)) {
    const n = parseInt(q.replace(/^0x/i, ''), 16);
    if (m.disasm && m.vaToOff(n) >= 0) items.push({ group: 'Address', label: `Disassemble at ${hx(n)}`, hint: whereIs(n), run: () => openDisasm(n) });
    if (n < state.bytes.length) items.push({ group: 'Address', label: `Show file offset ${hx(n)} in hex`, run: () => gotoHex(n, 1) });
  }
  const actions = [
    { label: 'Open a file', run: () => fileInput.click() },
    ...(loaded ? [
      { label: 'Compare with another file', run: () => $('#compareInput').click() },
      { label: 'Copy share link', run: shareLink },
      { label: 'Export report as Markdown', run: () => exportReport('md') },
      { label: 'Export report as JSON', run: () => exportReport('json') },
      ...(state.hashes ? [{ label: 'Copy SHA-256', run: () => navigator.clipboard?.writeText(state.hashes['SHA-256']).then(() => toast('SHA-256 copied')) }] : []),
      ...(m.disasm && !state.code && !state.codeRun.running ? [{ label: 'Analyze code (find functions and xrefs)', run: () => { selectTab('functions'); runCodeAnalysis(); } }] : []),
      { label: 'Run YARA rules', run: () => { selectTab('yara'); runYaraNow(); } },
      { label: 'Go to entry point', run: () => openDisasm(defaultDisasmVa()) },
      ...(m.disasm ? [{ label: 'Jump to main', run: () => jumpToMain() }] : []),
      ...$$('#tabs [data-tab]').filter((b) => !b.hidden).map((b) => ({ label: `Go to ${TAB_NAMES[b.dataset.tab]}`, run: () => selectTab(b.dataset.tab) })),
    ] : []),
  ];
  const act = actions.map((a) => ({ ...a, group: 'Actions', score: fuzzy(a.label, q) })).filter((a) => a.score > 0);
  items.push(...take(act, q ? 6 : 14));
  if (!loaded || !q) return items;

  if (state.code) {
    const fns = [];
    for (const f of state.code.functions) {
      const name = funcName(f.va);
      const s = fuzzy(name, q);
      if (s > 0) fns.push({ group: 'Functions', label: name, hint: hx(f.va), score: s + Math.min(f.xrefs, 50) * 0.2, run: () => openDisasm(f.va) });
    }
    items.push(...take(fns, 12));
  }
  const imps = [];
  for (const lib of m.imports) for (const f of lib.fns) {
    if (!f.name) continue;
    const s = fuzzy(f.name, q);
    if (s > 0) {
      const key = apiKey(lib.lib, f);
      imps.push({ group: 'Imports', label: f.name, hint: lib.lib.split('/').pop(), score: s, run: () => {
        const refs = state.code?.apiRefs.get(key);
        if (refs?.length) showRefs(`Calls to ${f.name}`, refs);
        else { selectTab('imports'); const inp = $('#impFilter'); if (inp) { inp.value = f.name; drawImports(); } }
      } });
    }
  }
  items.push(...take(imps, 8));
  const syms = [];
  for (const e of m.exports) {
    if (!e.name || e.va == null) continue;
    const s = fuzzy(e.name, q);
    if (s > 0) syms.push({ group: 'Symbols', label: e.name, hint: hx(e.va), score: s, run: () => openDisasm(e.va) });
    if (syms.length > 3000) break;
  }
  items.push(...take(syms, 6));
  if (q.length >= 3) {
    const strs = [];
    for (const s of state.strings) {
      const i = s.text.toLowerCase().indexOf(q);
      if (i >= 0) strs.push({ group: 'Strings', label: s.text.slice(0, 90), hint: hxPad(s.off), score: 100 - i, run: () => gotoHex(s.off, s.len) });
      if (strs.length > 400) break;
    }
    items.push(...take(strs, 8));
  }
  return items;
}

const palette = createPalette(paletteItems);
const isMac = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent);
$$('.kbd').forEach((k) => { if (k.textContent === 'Ctrl K' && isMac) k.textContent = '⌘K'; });
$('#paletteBtn').addEventListener('click', () => palette.open());

/* ---------- Tabs ---------- */

function updateTabCounts() {
  const m = state.model;
  const counts = {
    sections: m.sections.length,
    imports: m.imports.reduce((n, l) => n + l.fns.length, 0),
    exports: m.exports.length,
    strings: state.strings.length,
    functions: state.code?.functions.length,
    behaviour: state.insight.capa?.length,
    resources: state.resources?.items.length,
    yara: state.yara ? state.yara.rules.length : undefined,
  };
  $$('#tabs [data-tab]').forEach((b) => {
    const c = counts[b.dataset.tab];
    b.querySelector('.count')?.remove();
    if (c != null) b.insertAdjacentHTML('beforeend', `<span class="count${b.dataset.tab === 'yara' && c ? ' hot' : ''}">${c.toLocaleString()}</span>`);
  });
  moveLens();
}

// True when the user has scrolled far enough that the tab bar is pinned.
function tabsPinned() {
  const t = $('#tabs');
  // Small tolerance: the report's entry animation briefly offsets the bar.
  return window.scrollY > 0 && t.getBoundingClientRect().top <= parseFloat(getComputedStyle(t).top) + 16;
}

// Opened on first use, so that other tabs never wait for it.
function openSource() {
  if (state.net || !state.dotnet) return;
  state.net = new NetClient(state.bytes);
  wireSource($('#dnSource'), state.net, { file: state.name, say: toast, save: (name, text) => download(name, text, 'text/plain') });
}

function selectTab(tab, autoDisasm = true) {
  if (tab === 'dotnet') openSource();
  const btn = $(`#tabs [data-tab="${tab}"]`);
  if (!$(`[data-panel="${tab}"]`) || !btn || btn.hidden) tab = 'overview';
  const previous = state.tab;
  const pinned = tabsPinned();
  state.tab = tab;
  $$('#tabs [data-tab]').forEach((b) => {
    const on = b.dataset.tab === tab;
    b.setAttribute('aria-selected', String(on));
    b.tabIndex = on ? 0 : -1;
  });
  $$('[data-panel]').forEach((p) => { p.hidden = p.dataset.panel !== tab; });
  // Keep the reading position: if the tab bar was pinned, start the new panel
  // right under it instead of letting the page jump.
  if (pinned) alignPanel(tab);
  moveLens();
  if (history.replaceState) history.replaceState(null, '', `#${tab}`);
  if (tab === 'hex') state.hexList?.refresh();
  if (tab === 'strings') state.strList?.refresh();
  if (tab === 'functions') state.fnList?.refresh();
  if (tab === 'calls') { const at = previous === 'decompiler' ? state.decomp.start : previous === 'graph' ? state.cfg.graph?.start : null; openCalls(at ?? state.calls.root); }
  if (autoDisasm && tab === 'disasm' && state.dis.start == null && state.model && !$('#disList').childElementCount) openDisasm(defaultDisasmVa(), false);
  if (autoDisasm && tab === 'graph' && state.model && !state.cfg.graph && !state.cfg.busy) openGraph(defaultGraphVa());
  if (autoDisasm && tab === 'decompiler' && state.model) {
    const current = previous === 'graph' ? state.cfg.graph?.start : previous === 'disasm' ? state.dis.sel ?? state.dis.start : null;
    const known = current ?? state.decomp.start;
    if (known != null || !canDecompile()) openDecompiler(known ?? defaultDisasmVa());
    else locateMain().then((main) => { if (state.tab === 'decompiler') openDecompiler(main?.va ?? defaultDisasmVa()); });
  }
}

// Place a panel's top edge just below the pinned tab bar.
function alignPanel(name) {
  const p = $(`[data-panel="${name}"]`);
  const tabs = $('#tabs');
  const stickyTop = parseFloat(getComputedStyle(tabs).top) || 0;
  const target = p.getBoundingClientRect().top + window.scrollY - (stickyTop + tabs.offsetHeight + 14);
  window.scrollTo({ top: Math.max(0, target), behavior: 'instant' });
}

// For jumps (string -> hex, branch -> code): only move if the panel is out of view.
function scrollToPanel(name) {
  const p = $(`[data-panel="${name}"]`);
  if (p.hidden || state.tab !== name) return; // the user already moved on
  const top = p.getBoundingClientRect().top;
  const tabsBottom = $('#tabs').getBoundingClientRect().bottom;
  if (top < tabsBottom || top > window.innerHeight * 0.6) alignPanel(name);
}

function moveLens() {
  const active = $(`#tabs [data-tab="${state.tab}"]`);
  const lens = $('#tabLens');
  if (!active || !lens || !active.offsetWidth) return;
  lens.style.width = `${active.offsetWidth}px`;
  lens.style.transform = `translateX(${active.offsetLeft}px)`;
  const tabs = $('#tabs');
  const l = active.offsetLeft, r = l + active.offsetWidth;
  if (l < tabs.scrollLeft || r > tabs.scrollLeft + tabs.clientWidth) tabs.scrollTo({ left: l - 24, behavior: 'smooth' });
}
new ResizeObserver(() => moveLens()).observe($('#tabs'));
document.fonts?.ready.then(moveLens);

// Specular highlight on buttons and a soft spotlight on glass surfaces, following the pointer.
document.addEventListener('pointermove', (e) => {
  const b = e.target.closest?.('.btn');
  if (b) {
    const r = b.getBoundingClientRect();
    b.style.setProperty('--mx', `${e.clientX - r.left}px`);
    b.style.setProperty('--my', `${e.clientY - r.top}px`);
  }
  const s = e.target.closest?.('.card, .stat, .lib, .pitch li');
  if (s) {
    const r = s.getBoundingClientRect();
    s.style.setProperty('--sx', `${e.clientX - r.left}px`);
    s.style.setProperty('--sy', `${e.clientY - r.top}px`);
  }
}, { passive: true });

$('#tabs').addEventListener('click', (e) => {
  const b = e.target.closest('[data-tab]');
  if (b) selectTab(b.dataset.tab);
});
$('#tabs').addEventListener('keydown', (e) => {
  if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
  const tabs = $$('#tabs [data-tab]').filter((b) => !b.hidden);
  const i = tabs.findIndex((b) => b.dataset.tab === state.tab);
  const next = tabs[(i + (e.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length];
  selectTab(next.dataset.tab);
  next.focus();
});

/* ---------- Delegated actions + keyboard ---------- */

document.addEventListener('click', (e) => {
  const xr = e.target.closest('[data-xref]');
  if (xr) { e.stopPropagation(); xrefsForVa(Number(xr.dataset.xref)); return; }
  const api = e.target.closest('[data-api]');
  if (api) { showRefs(`Calls to ${api.dataset.api}`, state.code?.apiRefs.get(api.dataset.api)); return; }
  const sr = e.target.closest('[data-strref]');
  if (sr) {
    const s = state.stringByOff.get(Number(sr.dataset.strref));
    if (s) showRefs(`References to "${s.text.slice(0, 40)}${s.text.length > 40 ? '...' : ''}"`, strRefs(s));
    return;
  }
  const res = e.target.closest('[data-res]');
  if (res) { saveResource(Number(res.dataset.res)); return; }
  const hexEl = e.target.closest('[data-hex]');
  if (hexEl) { gotoHex(Number(hexEl.dataset.hex), Number(hexEl.dataset.len || 1)); return; }
  const disEl = e.target.closest('[data-dis]');
  if (disEl) { openDisasm(Number(disEl.dataset.dis)); return; }
  const tabEl = e.target.closest('[data-tab-link]');
  if (tabEl) { selectTab(tabEl.dataset.tabLink); return; }
  const copyEl = e.target.closest('[data-copy]');
  if (copyEl) {
    navigator.clipboard?.writeText(copyEl.dataset.copy).then(() => {
      copyEl.textContent = 'Copied';
      setTimeout(() => { copyEl.textContent = 'Copy'; }, 1500);
    });
  }
});

const typing = (el) => el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT' || el.isContentEditable);

document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    if (palette.isOpen) palette.close(); else palette.open();
    return;
  }
  if (typing(document.activeElement) || e.ctrlKey || e.metaKey || e.altKey || palette.isOpen || xrefDlg.open) return;
  if (e.key === '/') { e.preventDefault(); palette.open(); return; }
  if (!state.bytes || $('#report').hidden) return;
  if (e.key === 'g') { e.preventDefault(); palette.open('0x'); return; }
  // Space switches between the listing and the graph, like most RE tools.
  if (e.key === ' ' && document.activeElement?.tagName !== 'BUTTON' && (state.tab === 'disasm' || state.tab === 'graph') && state.model.disasm) {
    e.preventDefault();
    if (state.tab === 'disasm') openGraph(defaultGraphVa()); else graphToListing();
    return;
  }
  if ((e.key === 'm' || e.key === 'M') && (state.tab === 'disasm' || state.tab === 'graph') && state.model.disasm) {
    e.preventDefault();
    jumpToMain();
    return;
  }
  if (state.tab === 'decompiler' && state.decomp.lines) {
    if (e.key === 'n' || e.key === 'N') { e.preventDefault(); renameInDecomp(); }
    else if (e.key === 'x' || e.key === 'X') { e.preventDefault(); xrefsForVa(state.decomp.start); }
    else if (e.key === ';') {
      e.preventDefault();
      const i = state.decomp.sel, va = state.decomp.lines[i]?.vas[0];
      if (va != null) editComment(va, $(`#decompC .c-line[data-i="${i}"]`)); else toast('Click a line of code first.');
    }
    return;
  }
  if (state.tab !== 'disasm' || state.dis.sel == null) return;
  const va = state.dis.sel;
  const row = $(`#disList [data-va="${va}"]`) || $('#disList');
  if (e.key === 'n' || e.key === 'N') {
    e.preventDefault();
    const f = containingFunc(va);
    editName(f ? f.va : va, row);
  } else if (e.key === ';') {
    e.preventDefault();
    editComment(va, row);
  } else if (e.key === 'x' || e.key === 'X') {
    e.preventDefault();
    if (state.code?.xrefs.get(va)) xrefsForVa(va);
    else { const f = containingFunc(va); if (f) xrefsForVa(f.va); else toast(state.code ? 'No references to this line.' : 'Code analysis has not run yet.'); }
  }
});

/* ---------- AI button (coming soon, no action yet) ---------- */

$('#aiBtn').addEventListener('click', () => {
  const b = $('#aiBtn');
  b.classList.remove('pulse');
  void b.offsetWidth;
  b.classList.add('pulse');
});


/* ---------- Boot ---------- */

window.addEventListener('hashchange', () => {
  if (location.hash.startsWith('#r=')) openShared(location.hash.slice(3));
});
if (location.hash.startsWith('#r=')) openShared(location.hash.slice(3));

if ('serviceWorker' in navigator && location.protocol !== 'file:' && !new URLSearchParams(location.search).has('nosw')) {
  navigator.serviceWorker.register('sw.js').catch(() => { /* offline support is optional */ });
}

// Opened through the installed app's "Open with" (File Handling API).
if ('launchQueue' in window) {
  window.launchQueue.setConsumer(async (params) => {
    if (params.files?.length) loadFile(await params.files[0].getFile());
  });
}

// Test hook: window.binkeep.analyze(name, arrayBuffer)
window.binkeep = { analyze, state, compareWith, runCodeAnalysis };
window.binpeek = window.binkeep;


/* ---------- Archives (ZIP, APK) ---------- */

function dexOnly(bytes) {
  const d = parseDex(bytes);
  return {
    manifest: null, dexes: [{ name: 'classes.dex', version: d.version, classes: d.classes.length, methods: d.methodRefs.length }],
    classes: d.classes, methodRefs: [...new Set(d.methodRefs)], strings: d.strings.filter((x) => x.length >= 4 && !/^[LV\[][\w/$]*;?$/.test(x)),
    entries: [], nativeLibs: [], sig: { v1: [], v2: false, debugKey: false }, permissions: [],
  };
}

const DOCUMENTS = /\.(txt|md|html?|url|ini|nfo|jpe?g|png|gif|pdf)$/i;

async function openZip(name, buf) {
  const bytes = new Uint8Array(buf);
  showLoading('Reading the archive...');
  await tick();
  const entries = listZip(bytes);
  if (entries.some((e) => e.name === 'AndroidManifest.xml') && entries.some((e) => /^classes\d*\.dex$/.test(e.name))) {
    showLoading('Reading the Android app...');
    await tick();
    const apk = await loadApk(bytes, entries);
    return analyze(name, buf, { raw: true, apk });
  }
  state.archive = { name, buf, bytes, entries, apk: null };
  const bins = entries.filter((e) => !DOCUMENTS.test(e.name));
  if (bins.length === 1) return openZipEntry(state.archive, entries.indexOf(bins[0]));
  showArchive(state.archive);
}

async function open7zip(name, buf, typed = '') {
  const bytes = new Uint8Array(buf);
  showLoading('Reading the archive...');
  await tick();
  let entries = null, message = '';
  // The list of files can be encrypted too, so the usual passwords are tried here.
  for (const pw of new Set([typed, '', ...DEFAULT_PASSWORDS])) {
    try { entries = await open7z(bytes, pw); typed = pw; message = ''; break; } catch (err) {
      if (err.code === 'password') { message = typed ? 'Wrong password.' : 'The list of files is password protected too. Type the password above.'; continue; }
      console.error(err);
      message = `Could not read this archive: ${err.message}`;
      break;
    }
  }
  const arc = { name, buf, bytes, entries: entries || [], kind: '7z', locked: !entries && /password/i.test(message), password: entries ? typed : '' };
  state.archive = arc;
  const bins = arc.entries.filter((e) => !DOCUMENTS.test(e.name));
  if (bins.length === 1) return openZipEntry(arc, arc.entries.indexOf(bins[0]));
  showArchive(arc, message);
  if (arc.locked) $('#zipPw').focus();
}

function showArchive(arc, message = '') {
  state.archive = arc;
  $('#loadingState').hidden = true;
  $('#emptyState').hidden = true;
  $('#report').hidden = true;
  $('#shared').hidden = true;
  $('#fileMeta').hidden = true;
  $$('.report-only').forEach((x) => { x.hidden = true; });
  const locked = arc.locked || arc.entries.some((e) => e.encrypted);
  const el = $('#archive');
  el.hidden = false;
  el.innerHTML = `<div class="card">
      <div class="card-head"><h2>${esc(arc.name)}</h2><span class="muted small">${arc.kind || 'ZIP'} archive · ${arc.entries.length} file${arc.entries.length === 1 ? '' : 's'}</span></div>
      <p class="muted small">Pick a file to analyze. It is unpacked in this tab, nothing is uploaded.</p>
      ${locked ? `<label class="zip-pw"><span>Password</span><input id="zipPw" type="text" autocomplete="off" spellcheck="false" placeholder="infected" value="${esc(arc.password || '')}"></label>
      <p class="muted small">Encrypted files are tried with the usual sample passwords (infected, malware, virus) first.</p>` : ''}
      ${message ? `<div class="error-box">${esc(message)}</div>` : ''}
      ${arc.locked ? '<button class="btn primary" type="button" id="zipUnlock">Open</button>' : filesTable(arc.entries)}
    </div>`;
  document.title = `${arc.name} · binkeep`;
}

async function openZipEntry(arc, i) {
  const e = arc.entries[i];
  if (!e) return;
  showLoading(`Unpacking ${e.name}...`);
  await tick();
  const typed = $('#zipPw')?.value.trim() || arc.password || '';
  const tries = e.encrypted ? [...new Set([typed, ...DEFAULT_PASSWORDS].filter(Boolean))] : [''];
  let out = null, lastErr = null;
  for (const pw of tries) {
    try { out = await readEntry(arc.bytes, e, pw); arc.password = pw; break; } catch (err) { lastErr = err; if (err.code !== 'password') break; }
  }
  if (!out) {
    const msg = lastErr?.code === 'password' ? (typed ? 'Wrong password for this file.' : 'This file is password protected. Type the password above, then open it again.') : `Could not unpack ${e.name}: ${lastErr?.message || 'unknown error'}`;
    if (arc.apk || arc.bundle) { toast(msg); selectTab('files'); $('#loadingState').hidden = true; $('#report').hidden = false; return; }
    showArchive(arc, msg);
    setTimeout(() => $('#zipPw')?.focus(), 50);
    return;
  }
  const copy = out.slice().buffer;
  await analyze(e.name.split('/').pop(), copy, { parent: arc });
}

$('#archive').addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.id === 'zipPw' && state.archive?.locked) $('#zipUnlock').click(); });
$('#archive').addEventListener('click', (e) => {
  if (e.target.closest('#zipUnlock')) { open7zip(state.archive.name, state.archive.buf, $('#zipPw').value); return; }
  const b = e.target.closest('[data-zip-open]');
  if (b && state.archive) openZipEntry(state.archive, Number(b.dataset.zipOpen));
});
$('[data-panel="files"]').addEventListener('click', (e) => {
  const b = e.target.closest('[data-zip-open]');
  if (!b || !(state.apk || state.bundle)) return;
  const arc = { name: state.name, buf: state.bytes.buffer, bytes: state.bytes, entries: (state.apk || state.bundle).entries, apk: state.apk, bundle: state.bundle, up: state.parent };
  openZipEntry(arc, Number(b.dataset.zipOpen));
});
// Unpack a UPX file and look at the program inside.
document.addEventListener('click', async (e) => {
  if (!e.target.closest('[data-unpack]') || !state.bytes) return;
  const { name, bytes, parent } = state;
  toast('Unpacking...');
  await tick();
  try {
    const r = unpackUpx(bytes);
    if (r.damaged) toast(r.missing ? `${r.missing.toLocaleString()} bytes that the program does not need could not be recovered.` : 'The packed data was changed after packing. The result may be damaged.');
    await analyze(name.replace(/(\.[^.]*)?$/, '.unpacked$1'), r.bytes.buffer, { parent: { name, buf: bytes.buffer, bytes, packed: true, up: parent } });
  } catch (err) { console.error(err); toast(`Could not unpack it: ${err.message}`); }
});

$('#archiveBack').addEventListener('click', () => {
  const p = state.parent;
  if (!p) return;
  if (p.apk) analyze(p.name, p.buf, { raw: true, apk: p.apk });
  else if (p.bundle || p.packed) analyze(p.name, p.buf, { parent: p.up });
  else showArchive(p);
});
// Quick read rows about behaviours scroll to the capabilities card
$('#brief').addEventListener('click', (e) => {
  if (!e.target.closest('[data-caps]')) return;
  setTimeout(() => $('#capsCard')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 60);
});

/* ---------- Home: C# against IL slider ---------- */

{
  const box = $('#wipe'), at = $('#wipeAt');
  const show = () => box.style.setProperty('--at', `${at.value}%`);
  at.addEventListener('input', show);
  show();
}

/* ---------- Install, share target ---------- */

let installEvt = null;
window.addEventListener('beforeinstallprompt', (e) => {
  e.preventDefault();
  installEvt = e;
  $('#installBtn').hidden = false;
});
$('#installBtn').addEventListener('click', async () => {
  if (!installEvt) return;
  installEvt.prompt();
  await installEvt.userChoice.catch(() => {});
  installEvt = null;
  $('#installBtn').hidden = true;
});

// A file shared to the installed app (Web Share Target) is parked by the
// service worker in Cache Storage; pick it up and analyze it.
if (new URLSearchParams(location.search).has('shared') && 'caches' in window) {
  (async () => {
    try {
      const c = await caches.open('binkeep-share');
      const r = await c.match('shared-file');
      if (!r) return;
      const name = decodeURIComponent(r.headers.get('x-name') || 'shared-file');
      const buf = await r.arrayBuffer();
      await c.delete('shared-file');
      history.replaceState(null, '', location.pathname);
      showLoading(`Reading ${name}...`);
      await analyze(name, buf);
    } catch (err) { console.error(err); }
  })();
}
