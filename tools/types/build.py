#!/usr/bin/env python3
"""Builds vendor/types from Microsoft's Windows metadata and from C headers.

  python tools/types/build.py --metadata <windows-rs>/crates/tools/package/compat --zig "python -m ziglang"

The .winmd files are the Win32 and WDK metadata that Microsoft publishes on
NuGet; the copy in github.com/microsoft/windows-rs is used (MIT or Apache-2.0).
Function declarations of the C library come from the headers that ship with Zig,
read through clang's syntax tree. Nothing is downloaded here.
"""
import argparse, json, re, struct, subprocess, tempfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

OUT = Path(__file__).resolve().parents[2] / 'vendor' / 'types'

# ECMA-335 II.22: columns. s string, g guid, b blob, 2/4 integers, a table number
# for a row index, or the name of a coded index.
CODED = {
    'TypeDefOrRef': (2, [2, 1, 0x1b]), 'HasConstant': (2, [4, 8, 0x17]),
    'HasCustomAttribute': (5, [6, 4, 1, 2, 8, 9, 0xa, 0, 0xe, 0x17, 0x14, 0x11, 0x1a, 0x1b, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2a, 0x2c, 0x2b]),
    'MemberRefParent': (3, [2, 1, 0x1a, 6, 0x1b]), 'CustomAttributeType': (3, [None, None, 6, 0xa, None]),
    'ResolutionScope': (2, [0, 0x1a, 0x23, 1]), 'MemberForwarded': (1, [4, 6]), 'HasFieldMarshal': (1, [4, 8]),
    'HasDeclSecurity': (2, [2, 6, 0x20]), 'HasSemantics': (1, [0x14, 0x17]), 'MethodDefOrRef': (1, [6, 0xa]),
}
SCHEMA = {
    0: '2 s g g g', 1: 'ResolutionScope s s', 2: '4 s s TypeDefOrRef #4 #6', 4: '2 s b', 6: '4 2 2 s b #8', 8: '2 2 s', 9: '#2 TypeDefOrRef',
    0xa: 'MemberRefParent s b', 0xb: '2 HasConstant b', 0xc: 'HasCustomAttribute CustomAttributeType b', 0xd: 'HasFieldMarshal b', 0xe: '2 HasDeclSecurity b',
    0xf: '2 4 #2', 0x10: '4 #4', 0x11: 'b', 0x12: '#2 #14', 0x14: '2 s TypeDefOrRef', 0x15: '#2 #17', 0x17: '2 s b', 0x18: '2 #6 HasSemantics', 0x19: '#2 MethodDefOrRef MethodDefOrRef',
    0x1a: 's', 0x1b: 'b', 0x1c: '2 MemberForwarded s #1a', 0x1d: '4 #4', 0x20: '4 2 2 2 2 4 b s s', 0x23: '2 2 2 2 4 b s s b', 0x29: '#2 #2',
}


class Metadata:
    def __init__(self, path):
        d = self.d = Path(path).read_bytes()
        pe = struct.unpack_from('<I', d, 0x3c)[0]
        count, opt, magic = struct.unpack_from('<H', d, pe + 6)[0], struct.unpack_from('<H', d, pe + 20)[0], struct.unpack_from('<H', d, pe + 24)[0]
        secs = [struct.unpack_from('<8sIIII', d, pe + 24 + opt + 40 * i) for i in range(count)]
        off = lambda rva: next(rva - s[2] + s[4] for s in secs if s[2] <= rva < s[2] + max(s[1], s[3]))
        clr = struct.unpack_from('<I', d, pe + 24 + (96 if magic == 0x10b else 112) + 14 * 8)[0]
        md = off(struct.unpack_from('<I', d, off(clr) + 8)[0])
        p = md + 16 + struct.unpack_from('<I', d, md + 12)[0]
        streams, n = {}, struct.unpack_from('<H', d, p + 2)[0]
        p += 4
        for _ in range(n):
            o, _size = struct.unpack_from('<II', d, p)
            e = d.index(b'\0', p + 8)
            streams[d[p + 8:e].decode()] = md + o
            p += 8 + ((e - p - 8) // 4 + 1) * 4
        self.strings, self.blobs = streams['#Strings'], streams['#Blob']
        t = streams['#~']
        heaps, valid = d[t + 6], struct.unpack_from('<Q', d, t + 8)[0]
        q, rows = t + 24, defaultdict(int)
        for b in range(64):
            if valid >> b & 1:
                rows[b] = struct.unpack_from('<I', d, q)[0]
                q += 4
        self.t = {}
        for b in range(64):
            if not valid >> b & 1:
                continue
            fmt, kinds = '<', []
            for col in SCHEMA[b].split():
                kinds.append(col)
                if col in ('2', '4'): big = col == '4'
                elif col in 'sgb': big = heaps >> 'sgb'.index(col) & 1
                elif col[0] == '#': big = rows[int(col[1:], 16)] > 0xffff
                else: bits, tables = CODED[col]; big = max(rows[x] for x in tables if x is not None) >= 1 << (16 - bits)
                fmt += 'I' if big else 'H'
            size = struct.calcsize(fmt)
            self.t[b] = [r for r in struct.iter_unpack(fmt, d[q:q + size * rows[b]])]
            q += size * rows[b]

    def s(self, i):
        return self.d[self.strings + i:self.d.index(b'\0', self.strings + i)].decode()

    def blob(self, i):
        p, d = self.blobs + i, self.d
        n = d[p]
        if n < 0x80: return d[p + 1:p + 1 + n]
        if n < 0xc0: n = (n & 0x3f) << 8 | d[p + 1]; return d[p + 2:p + 2 + n]
        n = (n & 0x1f) << 24 | d[p + 1] << 16 | d[p + 2] << 8 | d[p + 3]
        return d[p + 4:p + 4 + n]

    @staticmethod
    def coded(kind, v):
        bits, tables = CODED[kind]
        return tables[v & (1 << bits) - 1], v >> bits


BASE = {1: 'void', 2: 'bool', 3: 'ushort', 4: 'char', 5: 'byte', 6: 'short', 7: 'ushort', 8: 'int', 9: 'uint', 0xa: 'longlong', 0xb: 'ulonglong', 0xc: 'float', 0xd: 'double', 0x18: 'INT_PTR', 0x19: 'SIZE_T', 0x1c: 'void *'}
TEXT = {'PWSTR': 'wchar_t *', 'PCWSTR': 'wchar_t *', 'BSTR': 'wchar_t *', 'PSTR': 'char *', 'PCSTR': 'char *', 'PZZWSTR': 'wchar_t *', 'PZZSTR': 'char *', 'CHAR': 'char'}
ident = lambda s: re.sub(r'\W', '_', s)
star = lambda t: t + '*' if t.endswith('*') else t + ' *'


class Windows:
    """Everything worth knowing from one .winmd: functions, types and GUIDs."""

    def __init__(self, path):
        m = self.m = Metadata(path)
        T = m.t
        self.attrs = defaultdict(dict)
        for parent, ctor, value in T.get(0xc, []):
            table, row = m.coded('CustomAttributeType', ctor)
            if table != 0xa: continue
            pt, pr = m.coded('MemberRefParent', T[0xa][row - 1][0])
            name = m.s(T[1][pr - 1][1]) if pt == 1 else m.s(T[2][pr - 1][1])
            self.attrs[m.coded('HasCustomAttribute', parent)][name] = m.blob(value)
        self.constants = {m.coded('HasConstant', p): (k, m.blob(v)) for k, p, v in T.get(0xb, [])}
        self.outer = {a: b for a, b in T.get(0x29, [])}
        self.pack = {c: p for p, _, c in T.get(0xf, []) if p}
        self.children = defaultdict(list)
        for a, b in T.get(0x29, []): self.children[b].append(a)
        self.functions, self.types, self.guids, self.com = {}, {}, {}, {}
        self.bases = {}
        for c, i in T.get(9, []): self.bases.setdefault(c, i)
        self.defs = defaultdict(list)
        for i in range(1, len(T[2]) + 1): self.defs[self.full(i)].append(i)
        for i in range(1, len(T[2]) + 1): self.type(i)
        libs = {}
        for _, fwd, _, scope in T.get(0x1c, []): libs[m.coded('MemberForwarded', fwd)[1]] = m.s(T[0x1a][scope - 1][0])
        for i, lib in libs.items(): self.function(i, lib)

    def full(self, i):
        name = self.m.s(self.m.t[2][i - 1][1])
        return self.full(self.outer[i]) + '_' + re.sub(r'^_|_e__(Struct|Union)$', '', name) if i in self.outer else name

    def arch(self, key):
        v = self.attrs[key].get('SupportedArchitectureAttribute')
        return struct.unpack_from('<i', v, 2)[0] if v else 7

    def ref(self, coded):
        m = self.m
        table, row = m.coded('TypeDefOrRef', coded)
        if table == 2: return self.full(row), m.s(m.t[2][row - 1][2])
        if table != 1: return 'void', ''
        scope, name, space = m.t[1][row - 1]
        st, sr = m.coded('ResolutionScope', scope)
        if st == 1:
            outer, sp = self.ref(sr << 2 | 1)
            return outer + '_' + re.sub(r'^_|_e__(Struct|Union)$', '', m.s(name)), sp
        return m.s(name), m.s(space)

    @staticmethod
    def packed(b, p):
        if b[p] < 0x80: return b[p], p + 1
        if b[p] < 0xc0: return (b[p] & 0x3f) << 8 | b[p + 1], p + 2
        return (b[p] & 0x1f) << 24 | b[p + 1] << 16 | b[p + 2] << 8 | b[p + 3], p + 4

    # A type as C text; arrays come back as (type, count).
    def sig(self, b, p):
        k = b[p]
        p += 1
        if k in BASE: return BASE[k], p
        if k in (0xf, 0x10): t, p = self.sig(b, p); return star(t if isinstance(t, str) else t[0]), p
        if k in (0x11, 0x12):
            c, p = self.packed(b, p)
            name, space = self.ref(c)
            if space == 'System': return ('GUID' if name == 'Guid' else 'void *'), p
            if name in TEXT: return TEXT[name], p
            return ident(name), p
        if k in (0x1f, 0x20): _, p = self.packed(b, p); return self.sig(b, p)
        if k == 0x14:
            t, p = self.sig(b, p)
            rank, p = self.packed(b, p)
            n, p = self.packed(b, p)
            count = 1
            for _ in range(n): v, p = self.packed(b, p); count *= v
            n, p = self.packed(b, p)
            for _ in range(n): _, p = self.packed(b, p)
            return (t if isinstance(t, str) else t[0], count), p
        if k == 0x1d: t, p = self.sig(b, p); return star(t if isinstance(t, str) else t[0]), p
        raise ValueError(f'signature element {k:#x}')

    def type(self, i):
        m, T = self.m, self.m.t
        flags, name, space, extends, first, _ = T[2][i - 1]
        name, base = ident(self.full(i)), self.ref(extends)[0] if extends else ''
        key, attrs = (2, i), self.attrs[(2, i)]
        last = T[2][i][4] if i < len(T[2]) else len(T[4]) + 1
        fields = [(j, *T[4][j - 1]) for j in range(first, last)]
        guid = attrs.get('GuidAttribute')
        if guid:
            a, b, c = struct.unpack_from('<IHH', guid, 2)
            if a: self.guids[struct.pack('<IHH', a, b, c).hex() + guid[10:18].hex()] = re.sub(r'^_', '', name)
        arch, line = self.arch(key), None
        if flags & 0x20:
            line = 'p'
            self.interface(i, name)
        elif base == 'Enum':
            kind, values = 'uint', []
            for j, fl, fn, fs in fields:
                if fl & 0x40:
                    k, v = self.constants[(4, j)]
                    values.append(f'{m.s(fn)}={int.from_bytes(v, "little"):x}')
                else: kind = self.sig(m.blob(fs), 1)[0]
            line = 'e|' + kind + ''.join('|' + v for v in values)
        elif base in ('MulticastDelegate', 'Delegate'): line = 'f'
        elif base == 'ValueType' and name not in TEXT:
            own = [(m.s(fn), self.sig(m.blob(fs), 1)[0]) for j, fl, fn, fs in fields if not fl & 0x10]
            if 'NativeTypedefAttribute' in attrs or 'MetadataTypedefAttribute' in attrs: line = 't|' + (own[0][1] if own else 'void *')
            elif own:
                line = ('u' if flags & 0x10 else 's') + '|' + str(self.pack.get(i, 0))
                for n, t in own: line += '|' + (f'{t[0]} {ident(n)}[{t[1]}]' if isinstance(t, tuple) else f'{t}{"" if t.endswith("*") else " "}{ident(n)}')
        if line:
            for bit, suffix in ((1, '@86'), (6, '')):
                if arch & bit: self.types.setdefault(name + (suffix if arch != 7 else ''), line)
        # Loose GUID constants: class identifiers and the like.
        for j, fl, fn, fs in fields:
            g = self.attrs[(4, j)].get('GuidAttribute')
            if g:
                a, b, c = struct.unpack_from('<IHH', g, 2)
                self.guids.setdefault(struct.pack('<IHH', a, b, c).hex() + g[10:18].hex(), m.s(fn))

    # A COM interface: its parent and its own methods in table order.
    def interface(self, i, name):
        m, T = self.m, self.m.t
        first, last = T[2][i - 1][5], T[2][i][5] if i < len(T[2]) else len(T[6]) + 1
        base = ident(self.ref(self.bases[i])[0]) if i in self.bases else ''
        methods = [f'{m.s(T[6][k - 1][3])}({",".join(self.prototype(k))})' for k in range(first, last)]
        self.com.setdefault(name, '|'.join([base, *methods]))

    # Return type first, then the parameters.
    def prototype(self, i):
        m, T = self.m, self.m.t
        sig, first = T[6][i - 1][4:]
        last = T[6][i][5] if i < len(T[6]) else len(T[8]) + 1
        names = {seq: m.s(n) for _, seq, n in T[8][first - 1:last - 1]}
        b = m.blob(sig)
        count, p = self.packed(b, 1)
        ret, p = self.sig(b, p)
        params = []
        for k in range(count):
            t, p = self.sig(b, p)
            t = star(t[0]) if isinstance(t, tuple) else t
            n = ident(names.get(k + 1, f'param{k + 1}'))
            params.append(f'{t}{"" if t.endswith("*") else " "}{n}')
        if b[0] & 0xf == 5: params.append('...')
        return [ret, *params]

    def function(self, i, lib):
        name, arch = self.m.s(self.m.t[6][i - 1][3]), self.arch((6, i))
        line = '|'.join(self.prototype(i))
        for bit, suffix in ((1, '@86'), (6, '')):
            if arch & bit: self.functions.setdefault(name + (suffix if arch != 7 else ''), (lib, line))


def reachable(functions, types, com):
    keep, todo = set(), [ln for _, ln in functions.values()] + list(com.values())
    word = re.compile(r'[A-Za-z_]\w*')
    while todo:
        for w in word.findall(todo.pop()):
            for n in (w, w + '@86'):
                if n in types and n not in keep:
                    keep.add(n)
                    if types[n][0] in 'sut': todo.append(types[n])
    return {n: types[n] for n in sorted(keep)}


# ---- C library, from headers ----

LINUX = '''aio arpa/inet arpa/nameser assert complex crypt ctype dirent dlfcn elf endian err errno fcntl fenv fnmatch ftw getopt glob grp iconv ifaddrs inttypes
langinfo libgen libintl limits link locale malloc math mntent monetary mqueue net/if netdb netinet/in netinet/tcp nl_types paths poll pthread pty pwd regex resolv sched search
semaphore setjmp shadow signal spawn stdio stdio_ext stdlib string strings stropts sys/auxv sys/epoll sys/eventfd sys/fanotify sys/file sys/fsuid sys/inotify sys/ioctl sys/ipc sys/klog sys/mman
sys/mount sys/msg sys/personality sys/prctl sys/ptrace sys/quota sys/random sys/reboot sys/resource sys/select sys/sem sys/sendfile sys/shm sys/signalfd sys/socket sys/stat sys/statfs sys/statvfs
sys/swap sys/syscall sys/sysinfo sys/time sys/timerfd sys/times sys/timex sys/uio sys/un sys/utsname sys/wait sys/xattr syslog termios threads time uchar ucontext unistd utime utmp utmpx wait wchar wctype wordexp'''.split()
MINGW = 'stdio stdlib string wchar wctype ctype math time io fcntl direct process conio locale signal setjmp errno malloc mbstring search sys/stat sys/timeb sys/types sys/utime float share assert fenv inttypes'.split()


def c_type(t):
    t = re.sub(r'\b(const|volatile|restrict|__restrict|_Noreturn|struct|union|enum)\b', '', t)
    t = re.sub(r'\s+', ' ', t).strip()
    if '(' in t: return 'void *'
    stars = t.count('*') + t.count('[')
    core = re.sub(r'[*\[\]\d ]+$', '', t.split('*')[0].split('[')[0]).strip()
    simple = {
        'void': 'void', 'char': 'char', 'signed char': 'char', 'unsigned char': 'byte', 'short': 'short', 'unsigned short': 'ushort', 'int': 'int', 'unsigned int': 'uint', 'unsigned': 'uint',
        'long long': 'longlong', 'unsigned long long': 'ulonglong', 'float': 'float', 'double': 'double', '_Bool': 'bool', 'bool': 'bool', 'wchar_t': 'wchar_t', 'size_t': 'SIZE_T', 'ssize_t': 'INT_PTR', 'rsize_t': 'SIZE_T',
        'uint8_t': 'byte', 'uint16_t': 'ushort', 'uint32_t': 'uint', 'uint64_t': 'ulonglong', 'int32_t': 'int', 'int64_t': 'longlong', 'intptr_t': 'INT_PTR', 'uintptr_t': 'SIZE_T', 'ptrdiff_t': 'INT_PTR', 'errno_t': 'int',
        'pid_t': 'int', 'uid_t': 'uint', 'gid_t': 'uint', 'mode_t': 'uint', 'socklen_t': 'uint', 'key_t': 'int', 'id_t': 'uint', 'clockid_t': 'int', 'wint_t': 'WINT', 'long': 'LONGWORD', 'unsigned long': 'ULONGWORD', 'time_t': 'LONGWORD', 'off_t': 'longlong', 'in_addr_t': 'uint', 'in_port_t': 'ushort', 'nfds_t': 'ULONGWORD', '__time64_t': 'longlong', '__time32_t': 'int',
    }.get(core)
    if simple is None: return None if not stars else 'void *' if stars == 1 else 'void **'
    if simple == 'void' and not stars: return 'void'
    return simple + (' ' + '*' * stars if stars else '')


def headers(zig, target, names, extra=()):
    out = {}
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / 'all.c'
        src.write_text('#define _GNU_SOURCE 1\n' + ''.join(f'#if __has_include(<{n}.h>)\n#include <{n}.h>\n#endif\n' for n in names))
        r = subprocess.run([*zig, 'cc', '-target', target, *extra, '-w', '-fsyntax-only', '-Xclang', '-ast-dump=json', str(src)], capture_output=True)
        if not r.stdout: raise SystemExit(r.stderr.decode()[:2000])
        for n in json.loads(r.stdout)['inner']:
            if n['kind'] != 'FunctionDecl' or n['name'].startswith('__builtin') or n['name'] in out: continue
            whole = n['type']['qualType']
            ret = c_type(whole[:whole.index('(')])
            ps = [(p.get('name', ''), c_type(p['type']['qualType'])) for p in n.get('inner', []) if p['kind'] == 'ParmVarDecl']
            if ret is None or any(t is None for _, t in ps): continue
            parts = [f'{t}{"" if t.endswith("*") else " "}{re.sub("^_+", "", p) or f"param{i + 1}"}' for i, (p, t) in enumerate(ps)]
            if whole.rstrip(')').endswith('...'): parts.append('...')
            out[n['name']] = '|'.join([ret, *parts])
    return out


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('--metadata', required=True, type=Path)
    a.add_argument('--zig', required=True, help='command that runs zig')
    o = a.parse_args()
    functions, types, guids, com = {}, {}, {}, {}
    for f in ('Windows.Win32.winmd', 'Windows.Wdk.winmd'):
        w = Windows(o.metadata / f)
        for mine, new in ((functions, w.functions), (types, w.types), (guids, w.guids), (com, w.com)):
            for k, v in new.items(): mine.setdefault(k, v)
    # The metadata names an interface where C has a pointer to it.
    point = lambda ln: re.sub(r'(?<=[|(,])([A-Z]\w*)(?=[ |,)]|$)( ?)', lambda m: m[1] + ' *' if types.get(m[1]) == 'p' else m[0], ln)
    functions = {n: (lib, point('|' + ln)[1:]) for n, (lib, ln) in functions.items()}
    types = {n: ln[:2] + point('|' + ln[2:])[1:] if ln[0] in 'sut' else ln for n, ln in types.items()}
    com = {n: ln.split('|', 1)[0] + point('|' + ln.split('|', 1)[1]) if '|' in ln else ln for n, ln in com.items()}
    types = reachable(functions, types, com)
    libs = sorted({lib for lib, _ in functions.values()}, key=str.lower)
    index = {lib: i for i, lib in enumerate(libs)}
    text = '\n'.join(['# binkeep types 1', ' '.join(x.replace(' ', '_') for x in libs), *(f'{n}|{index[lib]}|{ln}' for n, (lib, ln) in sorted(functions.items())), '', *(f'{n}|{ln}' for n, ln in types.items())]) + '\n'
    with ThreadPoolExecutor() as pool:
        jobs = [pool.submit(headers, o.zig.split(), t, n) for t, n in (('x86_64-linux-musl', LINUX), ('x86_64-linux-gnu', LINUX), ('x86_64-windows-gnu', MINGW))]
    linux, glibc, crt = [j.result() for j in jobs]
    unix = {**glibc, **linux}
    OUT.mkdir(parents=True, exist_ok=True)
    put = lambda name, body: (OUT / name).write_text(body, encoding='utf-8', newline='\n')
    put('windows.txt', text)
    put('com.txt', '\n'.join(f'{n}|{ln}' for n, ln in sorted(com.items())) + '\n')
    put('unix.txt', '\n'.join(f'{n}|{ln}' for n, ln in sorted(unix.items())) + '\n')
    put('crt.txt', '\n'.join(f'{n}|{ln}' for n, ln in sorted(crt.items())) + '\n')
    put('guids.txt', '\n'.join(f'{g}{n}' for g, n in sorted(guids.items())) + '\n')
    counts = {'windowsFunctions': len({n.split('@')[0] for n in functions}), 'windowsTypes': len({n.split('@')[0] for n in types}), 'constants': sum(ln.count('|') - 1 for ln in types.values() if ln[0] == 'e'), 'unixFunctions': len(unix), 'crtFunctions': len(crt), 'guids': len(guids), 'comInterfaces': len(com), 'comMethods': sum(ln.count('|') for ln in com.values())}
    put('counts.json', json.dumps(counts, indent=1) + '\n')
    print(counts, {f.name: f.stat().st_size for f in OUT.iterdir()})


if __name__ == '__main__':
    main()
