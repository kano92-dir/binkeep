"""Packs the capa rules into one JSON file for js/capa/engine.js.

python tools/capa/build.py <checkout of github.com/mandiant/capa-rules>

Rules are not changed, only translated: sub-scopes become hidden rules, features
become string keys, and rules are ordered so that a rule comes after the ones it
refers to. Needs PyYAML.
"""
import hashlib, json, re, shutil, subprocess, sys
from pathlib import Path
import yaml

SRC = Path(sys.argv[1]).resolve()
OUT = Path(__file__).resolve().parents[2] / 'vendor' / 'capa'
SCOPES = ['instruction', 'basic block', 'function', 'file']
DYNAMIC = {'call', 'process', 'thread', 'span of calls'}
NEVER = ['0']


def number(v):
    if isinstance(v, str):
        v = int(v.split(' = ')[0].strip(), 0)
    return v


def num_key(v):
    v = number(v)
    return format(v & 0xffffffff if -0x80000000 <= v < 0 else v & (2**64 - 1), 'x')


def off_key(v):
    v = number(v)
    return ('-' if v < 0 else '') + format(abs(v), 'x')


def text(v):
    return str(v).split(' = ')[0].strip()


def leaf(kind, v):
    if kind == 'string':
        v = str(v)
        m = re.fullmatch(r'/(.*)/(i?)', v, re.S)
        return ['r', m[1], m[2]] if m else ['f', 'string:' + v]
    if kind == 'substring':
        return ['s', str(v)]
    if kind == 'bytes':
        return ['b', re.sub(r'\s', '', text(v)).lower()]
    if kind == 'api':
        v = text(v)
        if '.#' not in v and v.count('.') == 1 and '::' not in v:
            v = v.split('.')[1]
        return ['f', 'api:' + (v.lower() if '.#' in v else v)]
    if kind == 'number' or re.fullmatch(r'operand\[\d\]\.number', kind):
        return ['f', f'{kind}:{num_key(v)}']
    if kind == 'offset' or re.fullmatch(r'operand\[\d\]\.offset', kind):
        return ['f', f'{kind}:{off_key(v)}']
    if kind in ('mnemonic', 'characteristic', 'section', 'export', 'os', 'arch', 'format', 'function-name'):
        return ['f', f'{kind}:{text(v)}']
    if kind == 'import':
        lib, _, fn = text(v).rpartition('.')
        return ['f', 'import:' + (f'{lib.lower()}.{fn}' if lib else fn)]
    if kind == 'match':
        return ['f', 'match:' + text(v)]
    return NEVER  # .NET classes and properties, COM names


class Rule:
    def __init__(self, meta, scope, body, hidden):
        self.meta, self.scope, self.body, self.hidden = meta, scope, body, hidden


def build(raw, rules):
    meta = raw['meta']
    scope = meta['scopes']['static']
    if scope not in SCOPES:
        return
    n = [0]

    def many(items):
        out = [node(x) for x in items]
        return [x for x in out if x]

    def node(d):
        d = {k: v for k, v in d.items() if k != 'description'}
        if not d:
            return None
        (k, v), = d.items()
        if k == 'and': return ['&', *many(v)]
        if k == 'or': return ['|', *many(v)]
        if k == 'not': return ['!', many(v)[0]]
        if k == 'optional': return ['?', *many(v)]
        m = re.fullmatch(r'(\d+) or more', k)
        if m: return ['n', int(m[1]), *many(v)]
        if k in SCOPES:
            kids = many(v)
            n[0] += 1
            name = f"{meta['name']}/{n[0]}"
            rules.append(Rule({'name': name}, k, kids[0] if len(kids) == 1 else ['&', *kids], True))
            return ['f', 'match:' + name]
        if k in DYNAMIC: return NEVER
        m = re.fullmatch(r'count\((.*)\)', k, re.S)
        if m:
            if m[1] == 'basic blocks': f = ['f', 'basic block']
            else:
                kind, _, arg = m[1].partition('(')
                f = leaf(kind, arg[:-1])
            if f is NEVER: return NEVER
            if isinstance(v, int): lo, hi = v, v
            elif v.endswith('or more'): lo, hi = int(v.split()[0], 0), None
            elif v.endswith('or fewer'): lo, hi = 0, int(v.split()[0], 0)
            else: lo, hi = (int(x, 0) for x in v.strip('()').split(','))
            assert f[0] == 'f', k
            return ['c', lo, hi, f[1]]
        return leaf(k, v)

    body = many(raw['features'])
    assert len(body) == 1
    rules.append(Rule(meta, scope, body[0], False))


def refs(b):
    if b[0] == 'f' and b[1].startswith('match:'): yield b[1][6:]
    if b[0] == 'c' and b[3].startswith('match:'): yield b[3][6:]
    for x in b[1:]:
        if isinstance(x, list): yield from refs(x)


def main():
    rules, skipped = [], 0
    for f in sorted(SRC.rglob('*.yml')):
        if '.github' in f.parts: continue
        raw = yaml.safe_load(f.read_text(encoding='utf-8')).get('rule')
        if raw: build(raw, rules)
    by_name = {r.meta['name']: r for r in rules}
    by_ns = {}
    for r in rules:
        ns = r.meta.get('namespace', '')
        while ns:
            by_ns.setdefault(ns, []).append(r)
            ns = ns.rpartition('/')[0]
    order, state = [], {}

    def visit(r):
        k = r.meta['name']
        if state.get(k) == 2: return
        assert state.get(k) != 1, 'cycle ' + k
        state[k] = 1
        for ref in refs(r.body):
            for d in ([by_name[ref]] if ref in by_name else by_ns.get(ref, [])):
                visit(d)
        state[k] = 2
        order.append(r)

    for r in rules: visit(r)
    out = []
    for r in order:
        o = {'n': r.meta['name'], 's': SCOPES.index(r.scope), 'f': r.body}
        if r.hidden: o['h'] = 1
        if r.meta.get('lib'): o['l'] = 1
        if r.meta.get('namespace'): o['ns'] = r.meta['namespace']
        if r.meta.get('att&ck'): o['a'] = r.meta['att&ck']
        if r.meta.get('mbc'): o['m'] = r.meta['mbc']
        if r.meta.get('description'): o['d'] = r.meta['description']
        out.append(o)
    OUT.mkdir(parents=True, exist_ok=True)
    commit = subprocess.check_output(['git', '-C', str(SRC), 'rev-parse', 'HEAD'], text=True).strip()
    data = json.dumps({'source': 'https://github.com/mandiant/capa-rules', 'commit': commit, 'rules': out}, ensure_ascii=False, separators=(',', ':'))
    (OUT / 'rules.json').write_text(data, encoding='utf-8', newline='\n')
    shutil.copy(SRC / 'LICENSE.txt', OUT / 'LICENSE.txt')
    print(len([r for r in out if 'h' not in r]), 'rules,', len(out), 'with sub-scopes,', len(data) // 1024, 'KB')


main()
