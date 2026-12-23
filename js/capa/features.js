// Collects capa features from a parsed file and its code, scope by scope, and
// runs the rules on them: instruction, basic block, function, then the file.
import { classify, isUnconditionalEnd, operandTarget } from '../disasm.js';
import { compileRules, matchScope, SCOPE } from './engine.js';

const CHUNK = 0x2000, MAX_BYTES = 0x100, MAX_FUNCTION = 0x40000;
const STACK = /^(?:[er]?[sb]p|sp|x29)$/;
const SAME = { je: 'jz', jne: 'jnz', sete: 'setz', setne: 'setnz', cmove: 'cmovz', cmovne: 'cmovnz' };
// Winsock is often imported by number.
const WS2 = { 1: 'accept', 2: 'bind', 3: 'closesocket', 4: 'connect', 5: 'getpeername', 6: 'getsockname', 7: 'getsockopt', 8: 'htonl', 9: 'htons', 10: 'ioctlsocket', 11: 'inet_addr', 12: 'inet_ntoa', 13: 'listen', 14: 'ntohl', 15: 'ntohs', 16: 'recv', 17: 'recvfrom', 18: 'select', 19: 'send', 20: 'sendto', 21: 'setsockopt', 22: 'shutdown', 23: 'socket', 51: 'gethostbyaddr', 52: 'gethostbyname', 55: 'getservbyname', 57: 'gethostname', 111: 'WSAGetLastError', 115: 'WSAStartup', 116: 'WSACleanup' };

const empty = () => ({ map: new Map(), strings: new Map(), bytes: [] });
const put = (map, key, va) => { const a = map.get(key); if (a) a.push(va); else map.set(key, [va]); };
function merge(into, from) {
  for (const [k, at] of from.map) { const a = into.map.get(k); if (!a) into.map.set(k, [...at]); else if (a.length < 5000) a.push(...at); }
  for (const [k, at] of from.strings) { const a = into.strings.get(k); if (!a) into.strings.set(k, [...at]); else a.push(...at); }
  into.bytes.push(...from.bytes);
}

// "KERNEL32!CreateFileW" -> CreateFileW and CreateFile
export function apiNames(key) {
  const i = key.indexOf('!');
  const lib = i < 0 ? '' : key.slice(0, i).toLowerCase().replace(/\.dll$/, '');
  let fn = i < 0 ? key : key.slice(i + 1);
  if (fn.startsWith('#')) {
    const known = /^(ws2_32|wsock32)$/.test(lib) && WS2[fn.slice(1)];
    if (!known) return [`${lib}.${fn}`];
    fn = known;
  }
  const out = [fn];
  if (/[a-z][AW]$/.test(fn)) out.push(fn.slice(0, -1));
  if (i < 0 && fn.startsWith('_')) out.push(fn.replace(/^_+/, ''));
  return out;
}

const splitOps = (s) => (s ? s.split(/, (?![^[]*\])/) : []);
const hexKey = (neg, digits, dec) => {
  const h = digits != null ? digits.toLowerCase() : Number(dec).toString(16);
  if (!neg) return h.length === 16 && h.startsWith('ffffffff') ? [h, h.slice(8).replace(/^0+(?=.)/, '')] : [h];
  const v = parseInt(h, 16);
  return v <= 0x80000000 ? [(0x100000000 - v).toString(16)] : [h];
};

export async function runCapa({ pack, model, bytes, code, engine, strings, signal, onProgress }) {
  const scopes = compileRules(pack);
  const x86 = engine.family === 'x86', ptr = model.bits === 64 ? 8 : 4;
  const found = new Map();
  const pe = model.format.startsWith('PE'), mac = model.format.startsWith('Mach');
  const globals = [
    `os:${pe ? 'windows' : mac ? 'macos' : 'linux'}`, 'os:any',
    `arch:${x86 ? (ptr === 8 ? 'amd64' : 'i386') : ptr === 8 ? 'aarch64' : 'arm'}`,
    `format:${pe ? 'pe' : mac ? 'macho' : 'elf'}`,
  ];
  const fresh = () => { const f = empty(); for (const g of globals) f.map.set(g, [0]); return f; };
  const report = (scope, fn) => (r, va, ev) => {
    if (r.hidden || r.lib) return;
    let hit = found.get(r.name);
    if (!hit) found.set(r.name, (hit = { name: r.name, ns: r.ns, attack: r.attack, mbc: r.mbc, description: r.description, scope, at: [] }));
    if (hit.at.length < 500) hit.at.push({ va, fn, ev: ev.filter(([k]) => !/^(os|arch|format):/.test(k)).slice(0, 12).map(([k, at]) => [k, at.slice(0, 6)]) });
  };

  const mapped = model.sections.filter((s) => s.va && s.size > 0);
  const sectionOf = (va) => mapped.find((s) => va >= s.va && va < s.va + Math.max(s.vsize || 0, s.size));
  const readPtr = (va) => { const o = model.vaToOff(va); if (o < 0 || o + ptr > bytes.length) return 0; let v = 0; for (let k = ptr - 1; k >= 0; k--) v = v * 256 + bytes[o + k]; return v; };
  const readText = (va) => {
    const o = model.vaToOff(va);
    if (o < 0) return '';
    const ok = (c) => (c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13;
    let s = '', i = o;
    if (ok(bytes[i]) && bytes[i + 1] === 0 && ok(bytes[i + 2])) { for (; s.length < 1000 && ok(bytes[i]) && bytes[i + 1] === 0; i += 2) s += String.fromCharCode(bytes[i]); return s.length >= 4 && !bytes[i] && !bytes[i + 1] ? s : ''; }
    for (; s.length < 1000 && ok(bytes[i]); i++) s += String.fromCharCode(bytes[i]);
    return s.length >= 4 && !bytes[i] ? s : '';
  };

  const file = fresh();
  const callers = (va) => (code.xrefs.get(va) || []).filter((x) => x % 4 === 0);
  const fns = code.functions.filter((f) => f.size > 0 && !f.thunk);
  let last = performance.now();

  for (let n = 0; n < fns.length; n++) {
    if (signal?.aborted) throw new DOMException('aborted', 'AbortError');
    const fn = fns[n], end = fn.va + Math.min(fn.size, MAX_FUNCTION);
    if (performance.now() - last > 24) { onProgress?.(n / fns.length); await new Promise((r) => setTimeout(r, 0)); last = performance.now(); }

    const insns = [];
    for (let va = fn.va; va < end;) {
      const o = model.vaToOff(va);
      if (o < 0) break;
      const len = Math.min(CHUNK, end - va);
      let got = [];
      try { got = engine.disasm(bytes.subarray(o, o + len), va, 0); } catch { /* data */ }
      if (!got.length) { va += x86 ? 1 : 4; continue; }
      if (len === CHUNK && got.length > 1) got.pop();
      insns.push(...got);
      va = got[got.length - 1].address + got[got.length - 1].size;
    }
    if (!insns.length) continue;

    // Basic blocks start at the function, at jump targets and after jumps.
    const heads = new Set([fn.va]);
    let loop = false;
    for (const i of insns) {
      const kind = classify(engine.family, i);
      if (kind === 'jump') {
        const t = operandTarget(engine.family, i);
        if (t?.direct && t.va >= fn.va && t.va < end) { heads.add(t.va); if (t.va <= i.address) loop = true; }
      }
      if (kind === 'jump' || isUnconditionalEnd(engine.family, i)) heads.add(i.address + i.size);
    }

    const func = fresh();
    const put1 = (key, va) => put(func.map, key, va);
    if (loop) put1('characteristic:loop', fn.va);
    for (const x of callers(fn.va)) put1('characteristic:calls to', Math.floor(x / 4));
    const label = model.labels.get(fn.va);
    if (label) put(file.map, `function-name:${label.replace(/^_+/, '')}`, fn.va);

    const regApi = new Map(), page = new Map();
    let block = null, blockVa = 0, stackText = 0;
    const closeBlock = () => {
      if (!block) return;
      if (stackText > 8) put(block.map, 'characteristic:stack string', blockVa);
      matchScope(scopes[SCOPE.block], block, blockVa, report('block', fn.va));
      for (const g of globals) block.map.delete(g);
      put(block.map, 'basic block', blockVa);
      merge(func, block);
      block = null;
    };

    for (const i of insns) {
      const va = i.address;
      if (heads.has(va) || !block) { closeBlock(); block = fresh(); blockVa = va; stackText = 0; }
      const f = fresh();
      const has = (key) => put(f.map, key, va);
      const mn = i.mnemonic.replace(/^(?:lock|rep\w*|bnd|notrack) /, '');
      const kind = classify(engine.family, i);
      const ops = splitOps(i.opStr);
      has(`mnemonic:${mn}`);
      if (SAME[mn]) has(`mnemonic:${SAME[mn]}`);

      const refer = (t) => {
        const text = readText(t);
        if (text) { put(f.strings, text, va); has(`string:${text}`); }
        const o = model.vaToOff(t);
        if (o >= 0) f.bytes.push({ data: bytes.subarray(o, o + MAX_BYTES), va });
      };
      const api = (key) => { for (const a of apiNames(key)) has(`api:${a}`); };

      const target = operandTarget(engine.family, i);
      if (kind === 'call' || kind === 'jump') {
        const key = target && (model.iat.get(target.va) || (target.direct && code.funcByVa?.get(target.va)?.thunk));
        if (key) api(key);
        else if (target?.direct) {
          const name = model.labels.get(target.va);
          if (kind === 'call' && name && name !== 'entry') { has(`api:${name}`); if (name.startsWith('_')) has(`api:${name.replace(/^_+/, '')}`); }
          const a = sectionOf(va), b = sectionOf(target.va);
          if (a && b && a !== b) has('characteristic:cross section flow');
          if (kind === 'call') {
            has('characteristic:calls from');
            if (target.va === fn.va) has('characteristic:recursive call');
            if (x86 && target.va === va + i.size) has('characteristic:call $+5');
          } else if (target.va === blockVa) put(block.map, 'characteristic:tight loop', va);
        } else if (kind === 'call' && ops.length === 1 && !target) {
          const known = regApi.get(ops[0]);
          if (known) api(known); else has('characteristic:indirect call');
        }
      } else {
        ops.forEach((op, k) => {
          if (x86) {
            const mem = op.match(/(?:(\w\w):)?\[([^\]]+)\]/);
            if (mem) {
              if (mem[1] === 'fs' || mem[1] === 'gs') {
                has(`characteristic:${mem[1]} access`);
                if (mem[2] === (mem[1] === 'fs' ? '0x30' : '0x60')) has('characteristic:peb access');
                return;
              }
              const parts = mem[2].match(/^(\w+)(?: \+ [a-z]\w*(?:\*\d)?)?(?: ([+-]) (?:0x([0-9a-f]+)|(\d+)))?$/);
              if (!parts || parts[1] === 'rip' || /^0x|^\d/.test(parts[1])) return;
              const neg = parts[2] === '-', v = parts[2] ? parseInt(parts[3] ?? parts[4], parts[3] ? 16 : 10) : 0;
              if (v > 0x10000 && sectionOf(v)) { refer(v); return; }
              if (STACK.test(parts[1])) return;
              const o = (neg ? '-' : '') + v.toString(16);
              has(`offset:${o}`);
              has(`operand[${k}].offset:${o}`);
              if (mn === 'lea') { const h = hexKey(neg, v.toString(16))[0]; has(`number:${h}`); has(`operand[${k}].number:${h}`); }
              return;
            }
          }
          const imm = op.match(x86 ? /^(-)?(?:0x([0-9a-f]+)|(\d+))$/i : /^#(-)?(?:0x([0-9a-f]+)|(\d+))$/i);
          if (!imm) return;
          const v = parseInt(imm[2] ?? imm[3], imm[2] ? 16 : 10);
          if (!imm[1] && sectionOf(v)) return;
          if (mn === 'add' && STACK.test(ops[0])) return;
          for (const h of hexKey(!!imm[1], imm[2], imm[3])) { has(`number:${h}`); has(`operand[${k}].number:${h}`); }
          if (mn === 'add' && v > 0 && v < 0x10000) { has(`offset:${v.toString(16)}`); has(`operand[${k}].offset:${v.toString(16)}`); }
        });
        if (x86) {
          if (target && !model.iat.has(target.va) && sectionOf(target.va)) {
            refer(target.va);
            if (target.mem) { const p = readPtr(target.va); if (p > 0xffff && sectionOf(p)) refer(p); }
          }
          if (/^p?xor(p[sd])?$/.test(mn) && ops[0] !== ops[1] && !ops.some((o) => STACK.test(o))) has('characteristic:nzxor');
          if (mn === 'mov') {
            const dst = ops[0], key = target?.mem && model.iat.get(target.va);
            if (/^\w+$/.test(dst)) { if (key) regApi.set(dst, key); else regApi.delete(dst); }
            const to = dst.match(/^(byte|word|dword|qword) ptr \[[er]?[sb]p\b/), im = ops[1]?.match(/^0x([0-9a-f]+)$/);
            if (to && im) {
              const w = { byte: 1, word: 2, dword: 4, qword: 8 }[to[1]], cs = im[1].padStart(w * 2, '0').match(/../g).map((h) => parseInt(h, 16));
              if (cs.every((c) => c >= 0x20 && c < 0x7f)) stackText += w;
              else if (w > 1 && cs.every((c, j) => (j % 2 ? c >= 0x20 && c < 0x7f : !c))) stackText += w / 2;
            }
          } else if (/^(pop|lea|xor)$/.test(mn)) regApi.delete(ops[0]);
        } else {
          if (mn === 'eor' && ops[1] !== ops[2]) has('characteristic:nzxor');
          if (mn === 'adrp') { const m = ops[1]?.match(/0x([0-9a-f]+)/); if (m) page.set(ops[0], parseInt(m[1], 16)); }
          else if (mn === 'add' && page.has(ops[1])) { const m = ops[2]?.match(/^#0x([0-9a-f]+)$/); if (m) refer(page.get(ops[1]) + parseInt(m[1], 16)); }
          const mem = i.opStr.match(/\[(\w+)(?:, #(-)?(?:0x([0-9a-f]+)|(\d+)))?\]/);
          if (mem && !STACK.test(mem[1])) { const v = parseInt(mem[3] ?? mem[4] ?? '0', mem[3] ? 16 : 10); if (page.has(mem[1])) refer(page.get(mem[1]) + v); else has(`offset:${mem[2] || ''}${v.toString(16)}`); }
        }
      }

      matchScope(scopes[SCOPE.insn], f, va, report('instruction', fn.va));
      for (const g of globals) f.map.delete(g);
      merge(block, f);
    }
    closeBlock();
    matchScope(scopes[SCOPE.func], func, fn.va, report('function', fn.va));
    for (const [k, at] of func.map) if (k.startsWith('match:')) { const a = file.map.get(k); if (a) a.push(...at); else file.map.set(k, [...at]); }
    // Rules for the whole file may refer to anything found in its functions.
    for (const [k, at] of func.map) if (!/^(match|os|arch|format|mnemonic|offset|operand)/.test(k) && !file.map.has(k)) file.map.set(k, at.slice(0, 1));
  }

  const offVa = (o) => model.offToVa(o) ?? o;
  for (const s of strings) { put(file.strings, s.text, offVa(s.off)); put(file.map, `string:${s.text}`, offVa(s.off)); }
  for (const s of model.sections) put(file.map, `section:${s.name}`, s.va);
  for (const e of model.exports) if (e.name) put(file.map, `export:${e.name}`, e.va || 0);
  for (const [slot, key] of model.iat) for (const a of apiNames(key)) {
    put(file.map, `import:${a}`, slot);
    if (key.includes('!')) put(file.map, `import:${key.slice(0, key.indexOf('!')).toLowerCase()}.${a}`, slot);
  }
  for (const o of embeddedPe(bytes)) put(file.map, 'characteristic:embedded pe', offVa(o));
  matchScope(scopes[SCOPE.file], file, 0, report('file', null));
  onProgress?.(1);
  return [...found.values()];
}

// Another executable inside this one, also when hidden with a one-byte XOR.
export function embeddedPe(b) {
  const out = [];
  for (let i = 1; i + 0x40 < b.length && out.length < 50; i++) {
    const k = b[i] ^ 0x4d;
    if ((b[i + 1] ^ k) !== 0x5a) continue;
    const at = i + ((b[i + 0x3c] ^ k) | ((b[i + 0x3d] ^ k) << 8) | ((b[i + 0x3e] ^ k) << 16) | ((b[i + 0x3f] ^ k) << 24));
    if (at < i + 0x40 || at + 4 > b.length || at - i > 0x2000) continue;
    if ((b[at] ^ k) === 0x50 && (b[at + 1] ^ k) === 0x45 && (b[at + 2] ^ k) === 0 && (b[at + 3] ^ k) === 0) out.push(i);
  }
  return out;
}
