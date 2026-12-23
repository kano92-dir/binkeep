// Runs one function step by step inside the decompiler's worker. No system call,
// file or network access exists here: the program only sees its own bytes, a
// stack, a heap and the small set of library functions written below.
/* global call, withBytes, M */
/* exported emulate */
const EMU = {
  x86: { ptr: 4, sp: 'ESP', ret: 'EAX', regs: [], slot: 4 },
  win64: { ptr: 8, sp: 'RSP', ret: 'RAX', regs: ['RCX', 'RDX', 'R8', 'R9'], slot: 40 },
  sysv: { ptr: 8, sp: 'RSP', ret: 'RAX', regs: ['RDI', 'RSI', 'RDX', 'RCX', 'R8', 'R9'], slot: 8, fp: 'XMM0_Qa XMM1_Qa XMM2_Qa XMM3_Qa'.split(' ') },
  arm64: { ptr: 8, sp: 'sp', ret: 'x0', regs: ['x0', 'x1', 'x2', 'x3', 'x4', 'x5', 'x6', 'x7'], slot: 0, link: 'x30', fp: ['d0', 'd1', 'd2', 'd3'] },
  arm32: { ptr: 4, sp: 'sp', ret: 'r0', regs: ['r0', 'r1', 'r2', 'r3'], slot: 0, link: 'lr', pairs: true },
  mips: { ptr: 4, sp: 'sp', ret: 'v0', regs: ['a0', 'a1', 'a2', 'a3'], slot: 16, link: 'ra', pairs: true },
};

function emulate(m, info) {
  const cpu = EMU[info.abi];
  if (!cpu) throw new Error('This processor cannot be emulated');
  const P = cpu.ptr, be = !!info.be, MASK = P === 8 ? 0xffffffffffffffffn : 0xffffffffn;
  const base = info.base;
  if (!base) throw new Error('No free memory for the emulator');
  const FAKE = base, STACK = base + 0x1000000, STACK_TOP = STACK + 0xf0000, HEAP = base + 0x2000000, HEAP_END = base + 0x8000000, END = base + 0x10, FAKE_END = base + 0x100000;
  call('bk_emu_new', [], []);

  /* memory and registers */
  const scratch = M._malloc(65536);
  const setReg = (r, v) => call('bk_emu_set', ['string', 'string'], [r, (BigInt(v) & MASK).toString(16)]);
  const getReg = (r) => BigInt('0x' + (call('bk_emu_get', ['string'], [r]) || '0'));
  const read = (va, n) => {
    const out = new Uint8Array(n);
    for (let o = 0; o < n; o += 65536) { const k = Math.min(65536, n - o); call('bk_emu_read', ['number', 'number', 'number'], [va + o, scratch, k]); out.set(M.HEAPU8.subarray(scratch, scratch + k), o); }
    return out;
  };
  const write = (va, b) => { if (b.length) withBytes(b, (p) => call('bk_emu_write', ['number', 'number', 'number'], [va, p, b.length])); };
  const num = (va, size) => { const b = read(va, size); if (!be) b.reverse(); let v = 0n; for (const x of b) v = v * 256n + BigInt(x); return v; };
  const put = (va, v, size) => { const b = new Uint8Array(size); let x = BigInt.asUintN(size * 8, BigInt(v)); for (let i = 0; i < size; i++) { b[be ? size - 1 - i : i] = Number(x & 255n); x >>= 8n; } write(va, b); };
  const addr = (v) => { const n = Number(v); if (n > Number.MAX_SAFE_INTEGER) throw new Error('A pointer is out of range'); return n; };
  const MAX_TEXT = 65536;
  const cstr = (va, wide = 0, max = MAX_TEXT) => {
    va = addr(va);
    const out = [];
    for (let o = 0; o < max * (wide || 1);) {
      const b = read(va + o, 256);
      if (!wide) { const z = b.indexOf(0); for (const x of z < 0 ? b : b.subarray(0, z)) out.push(x); if (z >= 0) break; } else {
        let end = false;
        for (let i = 0; i < 256; i += wide) { const c = wide === 2 ? (be ? b[i] << 8 | b[i + 1] : b[i] | b[i + 1] << 8) : (be ? b[i + 2] << 8 | b[i + 3] : b[i] | b[i + 1] << 8); if (!c) { end = true; break; } out.push(c); }
        if (end) break;
      }
      o += 256;
    }
    if (out.length > max) out.length = max;
    return out;
  };
  const str = (codes) => { let s = ''; for (let i = 0; i < codes.length; i += 4096) s += String.fromCharCode(...codes.slice(i, i + 4096)); return s; };
  const codes = (s) => [...s].map((c) => c.charCodeAt(0) & 255);
  const store = (va, list, wide = 0) => { if (!wide) write(addr(va), Uint8Array.from([...list, 0])); else { const b = new Uint8Array((list.length + 1) * wide); list.forEach((c, i) => { const at = i * wide; if (be) { b[at + wide - 1] = c; b[at + wide - 2] = c >> 8; } else { b[at] = c; b[at + 1] = c >> 8; } }); write(addr(va), b); } };
  let heap = HEAP;
  const sizes = new Map();
  const alloc = (n) => { n = Number(n); if (!(n >= 0) || heap + n + 32 > HEAP_END) return 0; const p = heap; sizes.set(p, n); heap = Math.ceil((heap + n + 16) / 16) * 16; return p; };

  /* library functions: each takes (a, name) where a(i) is an argument */
  const s32 = (v) => Number(BigInt.asIntN(32, v)), n32 = (v) => Number(BigInt.asUintN(32, v));
  const wc = info.windows ? 2 : 4;
  let output = '', seed = 1, lastError = 0, sp = 0;
  const say = (t) => { if (output.length < 65536) output += t; };
  const lower = (c) => (c >= 65 && c <= 90 ? c + 32 : c);
  const compare = (a, b, fold) => { for (let i = 0; ; i++) { const x = fold ? lower(a[i] || 0) : a[i] || 0, y = fold ? lower(b[i] || 0) : b[i] || 0; if (x !== y) return x < y ? -1 : 1; if (!x) return 0; } };
  const cmp = (w, fold, limited) => (a) => { const n = limited ? Math.min(Number(a(2)), MAX_TEXT) : MAX_TEXT; return compare(cstr(a(0), w, n), cstr(a(1), w, n), fold); };
  const len = (w) => (a) => cstr(a(0), w).length;
  const copy = (w, append, limited) => (a) => { let s = cstr(a(1), w); const n = limited ? Math.min(Number(a(2)), 1 << 20) : -1; if (append) { const d = cstr(a(0), w); if (n >= 0) s = s.slice(0, n); store(addr(a(0)) + d.length * (w || 1), s, w); return a(0); } if (n < 0) store(a(0), s, w); else { s = s.slice(0, n); const step = w || 1, b = new Uint8Array(n * step); s.forEach((c, i) => { b[i * step + (be && w ? step - 1 : 0)] = c; if (w) b[i * step + (be ? step - 2 : 1)] = c >> 8; }); write(addr(a(0)), b); } return a(0); };
  const move = (a) => { const n = Math.min(Number(a(2)), 1 << 24); write(addr(a(0)), read(addr(a(1)), n)); return a(0); };
  const fill = (a) => { write(addr(a(0)), new Uint8Array(Math.min(Number(a(2)), 1 << 24)).fill(Number(a(1) & 255n))); return a(0); };
  const find = (w, last) => (a) => { const s = [...cstr(a(0), w), 0], c = Number(a(1) & (w ? 0xffffn : 255n)), i = last ? s.lastIndexOf(c) : s.indexOf(c); return i < 0 ? 0 : a(0) + BigInt(i * (w || 1)); };
  const findText = (w) => (a) => { const i = str(cstr(a(0), w)).indexOf(str(cstr(a(1), w))); return i < 0 ? 0 : a(0) + BigInt(i * (w || 1)); };
  const parse = (s, base, bits) => { const r = /^\s*([+-]?)(0x)?([0-9a-z]*)/i.exec(s); let b = base || (r[2] ? 16 : r[3][0] === '0' ? 8 : 10), v = 0n, k = 0; if (r[2] && b !== 16) return [0n, r[0].length - r[3].length - 1]; for (; k < r[3].length; k++) { const d = parseInt(r[3][k], 36); if (!(d < b)) break; v = v * BigInt(b) + BigInt(d); } const top = (1n << BigInt(bits)) - 1n; if (v > top) v = top; return [r[1] === '-' ? -v : v, k ? r[0].length - r[3].length + k : 0]; };
  const toNumber = (bits) => (a) => { const s = str(cstr(a(0))), [v, used] = parse(s, Number(a(2)), bits); if (a(1)) put(addr(a(1)), a(0) + BigInt(used), P); return v; };
  const quiet = (v) => () => v;
  const stopWith = (why) => () => { throw { stop: why }; };

  // printf. next(kind) gives the following argument: 'i' word, 'l' 64-bit, 'f' double.
  function format(f, next, wideText) {
    let out = [];
    const re = /%([-+ #0]*)(\*|\d+)?(?:\.(\*|\d+)?)?(hh|h|ll|l|I64|I32|I|j|z|t|L|w)?([a-zA-Z%])/y;
    const F = str(f);
    for (let i = 0; i < F.length;) {
      re.lastIndex = i;
      const r = F[i] === '%' && re.exec(F);
      if (!r) { out.push(f[i++]); continue; }
      i = re.lastIndex;
      let [all, flags, width, prec, size = '', c] = r;
      if (c === '%') { out.push(37); continue; }
      if (width === '*') { width = s32(next('i')); if (width < 0) { flags += '-'; width = -width; } } else width = Number(width) || 0;
      const hasPrec = /\./.test(all.slice(0, -1));
      prec = prec === '*' ? s32(next('i')) : hasPrec ? Number(prec) || 0 : -1;
      const big = size === 'll' || size === 'I64' || size === 'j' || size === 'L' || (P === 8 && (/^[ztI]$/.test(size) || (size === 'l' && !info.windows)));
      let t = [], sign = '';
      if (/[diuxXob]/.test(c)) {
        const bits = big ? 64 : size === 'h' ? 16 : size === 'hh' ? 8 : 32;
        let v = next(big ? 'l' : 'i');
        v = /[di]/.test(c) ? BigInt.asIntN(bits, v) : BigInt.asUintN(bits, v);
        if (v < 0n) { sign = '-'; v = -v; } else if (/[di]/.test(c)) sign = flags.includes('+') ? '+' : flags.includes(' ') ? ' ' : '';
        let d = v.toString(/[xX]/.test(c) ? 16 : c === 'o' ? 8 : c === 'b' ? 2 : 10).padStart(Math.min(prec, 512), '0');
        if (flags.includes('#') && v && /[xX]/.test(c)) sign = '0x';
        if (c === 'X') { d = d.toUpperCase(); sign = sign.toUpperCase(); }
        t = codes(d);
      } else if (/[fFeEgG]/.test(c)) {
        const v = next('f'), n = prec < 0 ? 6 : Math.min(prec, 100);
        if (v < 0) sign = '-'; else if (flags.includes('+')) sign = '+';
        const a = Math.abs(v), exp = (s) => s.replace(/e([+-])(\d)$/, 'e$10$2');
        let d = !Number.isFinite(v) ? (Number.isNaN(v) ? 'nan' : 'inf') : /f/i.test(c) ? (a < 1e21 ? a.toFixed(n) : BigInt(a) + (n ? '.' + '0'.repeat(n) : '')) : /e/i.test(c) ? exp(a.toExponential(n)) : a === 0 ? '0' : (() => { const p = n || 1, x = Math.floor(Math.log10(a)); return x < -4 || x >= p ? exp(a.toExponential(p - 1).replace(/\.?0+e/, 'e')) : String(Number(a.toPrecision(p))); })();
        t = codes(/[A-Z]/.test(c) ? d.toUpperCase() : d);
      } else if (c === 'c' || c === 'C') t = [Number(next('i') & (wideText ? 0xffffn : 255n))];
      else if (c === 's' || c === 'S') {
        const p = next('p'), w = size === 'l' || size === 'w' || (c === 'S') !== (wideText && info.windows && size !== 'h') ? wc : 0;
        t = p ? cstr(p, w, prec >= 0 ? prec : 8192) : codes('(null)');
      } else if (c === 'p') t = codes(info.windows ? next('p').toString(16).toUpperCase().padStart(P * 2, '0') : '0x' + next('p').toString(16));
      else if (c === 'n') throw new Error('The program used %n in a format, which is not emulated');
      else { out.push(...codes(all)); continue; }
      const pad = Math.max(0, Math.min(width, 4096) - t.length - sign.length), S = codes(sign);
      if (flags.includes('-')) out.push(...S, ...t, ...Array(pad).fill(32));
      else if (flags.includes('0') && /[a-zA-Z]/.test(c) && prec < 0) out.push(...S, ...Array(pad).fill(48), ...t);
      else out.push(...Array(pad).fill(32), ...S, ...t);
      if (out.length > 1 << 20) break;
    }
    return out;
  }
  const f64 = (v) => new Float64Array(new BigUint64Array([BigInt.asUintN(64, v)]).buffer)[0];
  // Arguments after the first `from` ones, as the caller of a "..." function passes them.
  const variadic = (a, from) => {
    let i = from, f = 0;
    if (info.apple) { let at = sp; return (k) => { const v = num(at, 8); at += 8; return k === 'f' ? f64(v) : v; }; }
    return (k) => {
      if (P === 8) return k === 'f' ? f64(cpu.fp ? (f < cpu.fp.length ? getReg(cpu.fp[f++]) : 0n) : a(i++)) : a(i++);
      if (k !== 'l' && k !== 'f') return a(i++);
      if (cpu.pairs && i & 1) i++;
      const x = a(i++), y = a(i++), v = be ? (x << 32n) | y : (y << 32n) | x;
      return k === 'f' ? f64(v) : v;
    };
  };
  const fromList = (list) => {
    let p = addr(list), gp = 0, over = 0, fp = 0, area = 0;
    if (info.abi === 'sysv') { gp = Number(num(p, 4)); fp = Number(num(p + 4, 4)); over = addr(num(p + 8, 8)); area = addr(num(p + 16, 8)); }
    if (info.abi === 'arm64' && !info.windows && !info.apple) return () => { throw new Error('This kind of argument list is not emulated'); };
    return (k) => {
      if (info.abi === 'sysv') {
        let v;
        if (k === 'f') { if (fp < 176) { v = num(area + fp, 8); fp += 16; } else { v = num(over, 8); over += 8; } return f64(v); }
        if (gp < 48) { v = num(area + gp, 8); gp += 8; } else { v = num(over, 8); over += 8; }
        return v;
      }
      const wide = P === 8 || k === 'l' || k === 'f';
      if (wide && cpu.pairs) p = Math.ceil(p / 8) * 8;
      const v = num(p, wide ? 8 : 4);
      p += wide ? 8 : 4;
      return k === 'f' ? f64(v) : v;
    };
  };
  const printTo = (w, limit, fmt, rest, list) => (a) => {
    const t = format(cstr(a(fmt), w), list ? fromList(a(rest)) : variadic(a, rest), !!w), n = limit == null ? Infinity : Number(a(limit));
    if (n > 0) store(a(0), t.slice(0, n === Infinity ? undefined : n - 1), w);
    return t.length;
  };
  const print = (w, fmt, rest, list) => (a) => { const t = format(cstr(a(fmt), w), list ? fromList(a(rest)) : variadic(a, rest), !!w); say(str(t)); return t.length; };
  const isText = (re) => (a) => { const c = s32(a(0)); return c >= 0 && c < 128 && re.test(String.fromCharCode(c)) ? 1 : 0; };
  const toWide = (a) => { const n = s32(a(3)), s = cstr(a(2), 0, n < 0 ? MAX_TEXT : n), z = n < 0 ? 1 : 0, room = s32(a(5)); if (room) { const b = new Uint8Array(Math.min(s.length + z, room) * 2); s.forEach((c, i) => { if (i * 2 < b.length) b[i * 2] = c; }); write(addr(a(4)), b); } return s.length + z; };
  const toBytes = (a) => { const n = s32(a(3)), s = cstr(a(2), 2, n < 0 ? MAX_TEXT : n), z = n < 0 ? 1 : 0, room = s32(a(5)); if (room) write(addr(a(4)), Uint8Array.from([...s, ...(z ? [0] : [])]).subarray(0, room)); return s.length + z; };
  const handles = new Map();
  const resolve = (a) => { const name = a(1) < 0x10000n ? `#${a(1)}` : str(cstr(a(1), 0, 256)); return fake(name); };

  const LIB = {
    strlen: len(0), lstrlenA: len(0), wcslen: len(wc), lstrlenW: len(2), strnlen: (a) => cstr(a(0), 0, Math.min(Number(a(1)), 1 << 20)).length,
    strcpy: copy(0), lstrcpyA: copy(0), strncpy: copy(0, false, true), strcat: copy(0, true), lstrcatA: copy(0, true), strncat: copy(0, true, true),
    wcscpy: copy(wc), lstrcpyW: copy(2), wcsncpy: copy(wc, false, true), wcscat: copy(wc, true), lstrcatW: copy(2, true),
    strcmp: cmp(0), strncmp: cmp(0, false, true), lstrcmpA: cmp(0), strcasecmp: cmp(0, true), stricmp: cmp(0, true), strncasecmp: cmp(0, true, true), strnicmp: cmp(0, true, true), lstrcmpiA: cmp(0, true),
    wcscmp: cmp(wc), wcsncmp: cmp(wc, false, true), wcsicmp: cmp(wc, true), lstrcmpW: cmp(2), lstrcmpiW: cmp(2, true),
    strchr: find(0), strrchr: find(0, true), wcschr: find(wc), wcsrchr: find(wc, true), strstr: findText(0), wcsstr: findText(wc),
    strdup: (a) => { const s = cstr(a(0)), p = alloc(s.length + 1); if (p) store(p, s); return p; },
    memcpy: move, memmove: move, RtlMoveMemory: move, RtlCopyMemory: move, memset: fill, memcmp: (a) => { const n = Math.min(Number(a(2)), 1 << 24), x = read(addr(a(0)), n), y = read(addr(a(1)), n); for (let i = 0; i < n; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1; return 0; },
    memchr: (a) => { const i = read(addr(a(0)), Math.min(Number(a(2)), 1 << 24)).indexOf(Number(a(1) & 255n)); return i < 0 ? 0 : a(0) + BigInt(i); },
    bzero: (a) => { write(addr(a(0)), new Uint8Array(Math.min(Number(a(1)), 1 << 24))); return 0; }, RtlZeroMemory: (a) => LIB.bzero(a), RtlSecureZeroMemory: (a) => LIB.bzero(a),
    malloc: (a) => alloc(a(0)), _Znwm: (a) => alloc(a(0)), _Znwj: (a) => alloc(a(0)), _Znam: (a) => alloc(a(0)), _Znaj: (a) => alloc(a(0)), '??2@YAPEAX_K@Z': (a) => alloc(a(0)), '??2@YAPAXI@Z': (a) => alloc(a(0)), calloc: (a) => alloc(a(0) * a(1)),
    realloc: (a) => { const p = alloc(a(1)), old = sizes.get(addr(a(0))); if (p && old) write(p, read(addr(a(0)), Math.min(old, Number(a(1))))); return p; }, free: quiet(0), _ZdlPv: quiet(0), _ZdaPv: quiet(0), _ZdlPvm: quiet(0), '??3@YAXPEAX@Z': quiet(0), '??3@YAXPAX@Z': quiet(0),
    GetProcessHeap: quiet(0x10000), HeapCreate: quiet(0x10000), HeapAlloc: (a) => alloc(a(2)), HeapFree: quiet(1), VirtualAlloc: (a) => alloc(a(1)), VirtualFree: quiet(1), VirtualProtect: quiet(1), LocalAlloc: (a) => alloc(a(1)), GlobalAlloc: (a) => alloc(a(1)), LocalFree: quiet(0), GlobalFree: quiet(0), CoTaskMemAlloc: (a) => alloc(a(0)), CoTaskMemFree: quiet(0), SysAllocString: (a) => { const s = cstr(a(0), 2), p = alloc(s.length * 2 + 6); if (p) { put(p, s.length * 2, 4); store(p + 4, s, 2); } return p && p + 4; }, SysFreeString: quiet(0),
    atoi: (a) => parse(str(cstr(a(0))), 10, 31)[0], atol: (a) => parse(str(cstr(a(0))), 10, 31)[0], strtol: toNumber(31), strtoul: toNumber(32), strtoll: toNumber(63), strtoull: toNumber(64),
    abs: (a) => Math.abs(s32(a(0))), labs: (a) => { const v = BigInt.asIntN(P === 8 && !info.windows ? 64 : 32, a(0)); return v < 0n ? -v : v; },
    toupper: (a) => { const c = s32(a(0)); return c >= 97 && c <= 122 ? c - 32 : c; }, tolower: (a) => lower(s32(a(0))), towupper: (a) => LIB.toupper(a), towlower: (a) => LIB.tolower(a),
    isalpha: isText(/[a-z]/i), isdigit: isText(/\d/), isalnum: isText(/[a-z0-9]/i), isspace: isText(/\s/), isupper: isText(/[A-Z]/), islower: isText(/[a-z]/), isxdigit: isText(/[0-9a-f]/i), isprint: isText(/[ -~]/), ispunct: isText(/[!-/:-@[-`{-~]/),
    srand: (a) => { seed = n32(a(0)); return 0; }, rand: () => { seed = Number((BigInt(seed) * 214013n + 2531011n) & 0xffffffffn); return (seed >>> 16) & 0x7fff; },
    time: (a) => { if (a(0)) put(addr(a(0)), 1700000000, 8); return 1700000000; }, GetTickCount: quiet(100000), GetTickCount64: quiet(100000), Sleep: quiet(0), sleep: quiet(0), usleep: quiet(0),
    puts: (a) => { say(str(cstr(a(0))) + '\n'); return 1; }, putchar: (a) => { say(String.fromCharCode(Number(a(0) & 255n))); return a(0); }, fputs: (a) => { say(str(cstr(a(0)))); return 1; }, fflush: quiet(0), OutputDebugStringA: (a) => { say(str(cstr(a(0)))); return 0; }, OutputDebugStringW: (a) => { say(str(cstr(a(0), 2))); return 0; },
    fwrite: (a) => { say(str([...read(addr(a(0)), Math.min(Number(a(1) * a(2)), 65536))])); return a(2); },
    printf: print(0, 0, 1), wprintf: print(wc, 0, 1), fprintf: print(0, 1, 2), vprintf: print(0, 0, 1, true), vfprintf: print(0, 1, 2, true), __printf_chk: print(0, 1, 2), __fprintf_chk: print(0, 2, 3),
    sprintf: printTo(0, null, 1, 2), wsprintfA: printTo(0, null, 1, 2), wsprintfW: printTo(2, null, 1, 2), snprintf: printTo(0, 1, 2, 3), swprintf: printTo(wc, 1, 2, 3), vsprintf: printTo(0, null, 1, 2, true), vsnprintf: printTo(0, 1, 2, 3, true), sprintf_s: printTo(0, 1, 2, 3), vsprintf_s: printTo(0, 1, 2, 3, true),
    __sprintf_chk: (a) => printTo(0, null, 3, 4)(a), __snprintf_chk: (a) => printTo(0, 1, 4, 5)(a),
    MultiByteToWideChar: toWide, WideCharToMultiByte: toBytes,
    GetLastError: () => lastError, SetLastError: (a) => { lastError = n32(a(0)); return 0; }, IsDebuggerPresent: quiet(0), CheckRemoteDebuggerPresent: (a) => { put(addr(a(1)), 0, 4); return 1; }, GetCurrentProcessId: quiet(4242), GetCurrentThreadId: quiet(4243), GetCurrentProcess: quiet(-1), GetCurrentThread: quiet(-2),
    GetModuleHandleA: quiet(info.imageBase), GetModuleHandleW: quiet(info.imageBase), LoadLibraryA: () => 0x10000000 + handles.size * 0x10000, LoadLibraryW: () => 0x10000000, GetProcAddress: resolve, dlsym: resolve,
    InitializeCriticalSection: quiet(0), EnterCriticalSection: quiet(0), LeaveCriticalSection: quiet(0), DeleteCriticalSection: quiet(0),
    __security_check_cookie: quiet(0), __security_init_cookie: quiet(0), _chkstk: null, __chkstk: null,
    exit: stopWith('the program called exit'), _exit: stopWith('the program called exit'), abort: stopWith('the program called abort'), ExitProcess: stopWith('the program called ExitProcess'), TerminateProcess: stopWith('the program called TerminateProcess'), __stack_chk_fail: stopWith('the stack check failed'), __fastfail: stopWith('the program stopped itself'), raise: stopWith('the program raised a signal'),
  };
  LIB.__stdio_common_vsprintf = (a) => { const wide64 = P === 4 ? 1 : 0, q = (i) => a(i + wide64); const t = format(cstr(q(3)), fromList(q(5)), false), n = Number(q(2)); if (q(1) && n > 0) store(q(1), t.slice(0, n - 1)); return t.length; };
  LIB.__stdio_common_vsprintf_s = LIB.__stdio_common_vsprintf;
  LIB.__stdio_common_vfprintf = (a) => { const o = P === 4 ? 1 : 0, t = format(cstr(a(2 + o)), fromList(a(4 + o)), false); say(str(t)); return t.length; };
  const find1 = (name) => { for (const n of [name, name.replace(/^_+/, ''), `_${name}`]) if (Object.hasOwn(LIB, n) && LIB[n]) return LIB[n]; return null; };

  /* places where the program leaves its own code */
  const outside = new Map();
  let nextFake = FAKE + 0x100;
  const byName = new Map();
  function fake(name) {
    if (byName.has(name)) return byName.get(name);
    const va = nextFake;
    nextFake += 16;
    if (nextFake >= FAKE_END) return 0;
    byName.set(name, va);
    outside.set(va, { name, fn: find1(name), import: true });
    call('bk_emu_stop', ['number'], [va]);
    return va;
  }
  for (const [slot, name] of info.imports) put(slot, fake(name), P);
  for (const [va, name] of info.functions) {
    if (va === m.va || outside.has(va)) continue;
    const fn = find1(name);
    if (fn) { outside.set(va, { name, fn }); call('bk_emu_stop', ['number'], [va]); }
  }
  call('bk_emu_stop', ['number'], [END]);

  /* the call itself */
  const buffers = [];
  const args = m.args.map((x) => {
    if (x.kind === 'number') return BigInt(x.value);
    const bytes = x.kind === 'text' ? Uint8Array.from([...codes(x.value), 0]) : x.kind === 'wide' ? null : x.kind === 'bytes' ? x.value : new Uint8Array(x.value);
    const p = alloc(x.kind === 'wide' ? (x.value.length + 1) * wc : bytes.length);
    if (!p) throw new Error('An argument is too large');
    if (x.kind === 'wide') store(p, [...x.value].map((c) => c.charCodeAt(0)), wc); else write(p, bytes);
    buffers.push([p, sizes.get(p), x.kind]);
    return BigInt(p);
  });
  sp = STACK_TOP;
  if (cpu.link) setReg(cpu.link, END); else { sp -= P; put(sp, END, P); }
  args.forEach((v, i) => { if (i < cpu.regs.length) setReg(cpu.regs[i], v); else put(sp + (info.abi === 'x86' || info.abi === 'sysv' ? P : cpu.slot) + (i - cpu.regs.length) * P, v, P); });
  if (info.abi === 'mips') { setReg('t9', m.va); if (info.gp) setReg('gp', info.gp); }
  setReg(cpu.sp, sp);
  call('bk_emu_record', ['number'], [1]);

  const calls = [], started = Date.now(), limit = Math.min(m.limit || 5e6, 5e7), maxMs = m.ms || 15000;
  let steps = 0, at = m.va, why = '', error = '', totalCalls = 0;
  try {
    for (let go = m.va; ;) {
      const [, bad, pc, n, text] = /^(\? )?(\w+) (\w+)(?: (.*))?$/s.exec(call('bk_emu_run', ['number', 'number'], [go, Math.min(200000, limit - steps)]));
      steps += parseInt(n, 16);
      at = parseInt(pc, 16);
      go = -1;
      if (bad) { error = (text || 'Unknown instruction').replace(/^No file data at (\S+)$/, 'the program jumped to $1, which holds no code').replace(/^r?0x\w+: Unable to resolve constructor$/, 'these bytes are not an instruction'); break; }
      if (at === END) { why = 'returned'; break; }
      const lib = outside.get(at);
      if (!lib) {
        if (at < 0x1000 || (at >= FAKE && at < FAKE_END)) { error = `The program jumped to 0x${at.toString(16)}, which holds no code`; break; }
        if (steps >= limit) { why = 'step limit'; break; }
        if (Date.now() - started > maxMs) { why = 'time limit'; break; }
        continue;
      }
      sp = Number(getReg(cpu.sp));
      const onStack = info.abi === 'x86' || info.abi === 'sysv' ? P : cpu.slot;
      const a = (i) => (i < cpu.regs.length ? getReg(cpu.regs[i]) & MASK : num(sp + onStack + (i - cpu.regs.length) * P, P));
      const known = info.argc[lib.name];
      const shown = known ?? (lib.fn ? Math.min(3, Math.max(1, lib.fn.length)) : 0);
      const row = { name: lib.name, args: Array.from({ length: Math.min(shown, 8) }, (_, i) => describe(a(i))), known: !!lib.fn, ret: '' };
      if (++totalCalls <= 500) calls.push(row);
      let v = 0n;
      if (lib.fn) v = BigInt(lib.fn(a, lib.name) || 0);
      row.ret = '0x' + (v & MASK).toString(16);
      setReg(cpu.ret, v);
      // Go back to the caller. On 32-bit Windows most system functions also remove their arguments.
      if (cpu.link) go = Number(getReg(cpu.link)) - (info.abi === 'arm32' ? Number(getReg(cpu.link) & 1n) : 0);
      else {
        go = Number(num(sp, P));
        setReg(cpu.sp, sp + P + (info.abi === 'x86' && lib.import && info.stdcall.includes(lib.name) ? (known || 0) * 4 : 0));
      }
      steps++;
      if (go === END) { at = go; why = 'returned'; break; }
    }
  } catch (e) {
    if (e?.stop) why = e.stop; else if (e instanceof WebAssembly.RuntimeError || !(e instanceof Error)) throw e; else error = e.message;
  }
  call('bk_emu_record', ['number'], [0]);

  function describe(v) {
    const n = Number(v);
    if (n < 0x1000 || n > Number.MAX_SAFE_INTEGER) return '0x' + v.toString(16);
    const s = textAt(n);
    return s ? `"${s.slice(0, 80)}"` : '0x' + v.toString(16);
  }
  function textAt(va) {
    const b = read(va, 512), w = b[1] === 0 && b[0] && b[3] === 0 && b[2];
    const c = w ? [...b].filter((_, i) => i % 2 === 0) : [...b];
    const z = c.indexOf(0);
    const t = z < 0 ? c : c.slice(0, z);
    return t.length >= (w ? 2 : 3) && t.every((x) => (x >= 32 && x < 127) || x === 9 || x === 10 || x === 13) ? str(t) : '';
  }

  // Readable text anywhere in what the program wrote, the stack included.
  const texts = new Set();
  if (m.harvest) {
    for (const r of call('bk_emu_written', [], []).trim().split(' ')) {
      const [lo, hi] = r.split('-').map((x) => parseInt(x, 16));
      if (!(hi - lo >= 5)) continue;
      const b = read(lo, Math.min(hi - lo, 65536));
      for (const wide of [0, 1]) for (let i = 0, s = ''; i <= b.length; i += 1 + wide) {
        if (i < b.length && b[i] >= 32 && b[i] < 127 && (!wide || b[i + 1] === 0)) s += String.fromCharCode(b[i]);
        else { if (s.length >= 5 && texts.size < 500) texts.add(s.slice(0, 1000)); s = ''; }
      }
    }
  }

  let room = 1 << 24;
  const written = [];
  for (const r of call('bk_emu_written', [], []).trim().split(' ')) {
    const [lo, hi] = r.split('-').map((x) => parseInt(x, 16));
    if (!(hi > lo) || (lo >= STACK && lo < STACK_TOP + 0x10000)) continue;
    if (written.length < 200) written.push({ va: lo, size: hi - lo, heap: lo >= HEAP && lo < HEAP_END, bytes: keep(lo, hi - lo), text: textAt(lo) });
  }
  function keep(lo, n) { const k = Math.min(n, 1 << 20, room); room -= k; return read(lo, k); }
  const ret = getReg(cpu.ret) & MASK;
  const result = {
    ok: why === 'returned', why, error, at, steps, ms: Date.now() - started, ret: '0x' + ret.toString(16), retText: ret > 0x1000n && ret < 0xffffffffffffn ? textAt(Number(ret)) : '',
    texts: [...texts], calls, totalCalls, output, written, args: buffers.map(([va, size, kind]) => ({ va, kind, bytes: read(va, Math.min(size, 4096)), text: textAt(va) })), bits: P * 8,
  };
  M._free(scratch);
  return result;
}
