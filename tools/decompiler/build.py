#!/usr/bin/env python3
"""Build the decompiler engine in vendor/ghidra from the official Ghidra source.

Usage: python tools/decompiler/build.py --ghidra <checkout> --emsdk <emsdk dir>

The checkout must be at the pinned commit. See docs/decompiler.md.
"""
import argparse, hashlib, json, os, shutil, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

GHIDRA_TAG = 'Ghidra_12.2_build'
GHIDRA_COMMIT = '8ca9077040cc43cd790babcfccf19475622a3e9a'
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'vendor' / 'ghidra'

CORE = 'xml marshal space float address pcoderaw translate opcodes globalcontext'.split()
DECCORE = '''capability architecture options graph cover block cast typeop database cpool
comment stringmanage modelrules fspec action loadimage grammar varnode op type variable varmap
jumptable emulate emulateutil flow userop expression multiprecision funcdata funcdata_block
funcdata_op funcdata_varnode unionresolve pcodeinject heritage prefersplit rangeutil ruleaction
subflow blockaction merge double transform constseq bitfield coreaction condexe override dynamic
crc32 prettyprint printlanguage printc printjava memstate opbehavior paramid signature'''.split()
SLEIGH = '''sleigh pcodeparse pcodecompile sleighbase slghsymbol slghpatexpress slghpattern
semantics context slaformat compression filemanage'''.split()
SLACOMP = 'slgh_compile slghparse slghscan'.split()
BRIDGE = 'libdecomp sleigh_arch inject_sleigh'.split()

# output name -> (processor, source .slaspec)
TABLES = {'x86': ('x86', 'x86'), 'x86-64': ('x86', 'x86-64'), 'aarch64': ('AARCH64', 'AARCH64'),
          'arm': ('ARM', 'ARM8_le'), 'mips32be': ('MIPS', 'mips32be'), 'mips32le': ('MIPS', 'mips32le')}
SPECS = {
    'x86.pspec': 'x86', 'x86-64.pspec': 'x86', 'x86win.cspec': 'x86', 'x86gcc.cspec': 'x86',
    'x86-64-win.cspec': 'x86', 'x86-64-gcc.cspec': 'x86', 'x86-64-golang.cspec': 'x86',
    'AARCH64.pspec': 'AARCH64', 'AARCH64.cspec': 'AARCH64', 'AARCH64_win.cspec': 'AARCH64', 'AARCH64_apple.cspec': 'AARCH64',
    'AARCH64_golang.cspec': 'AARCH64',
    'ARMt.pspec': 'ARM', 'ARM.cspec': 'ARM', 'ARM_win.cspec': 'ARM',
    'mips32.pspec': 'MIPS', 'mips32be.cspec': 'MIPS', 'mips32le.cspec': 'MIPS',
}

# Ghidra expects a 64-bit `long`, which is 32 bits in WebAssembly. These two
# files parse 64-bit numbers with it, so they are compiled from fixed copies.
WIDE_LONG = {'slghscan': ('std::stoul(', 'std::stoull('), 'space': ('strtoul(', 'strtoull(')}

FLAGS = ['-std=c++17', '-DGHIDRA_NO_BFD', '-fwasm-exceptions', '-sUSE_ZLIB=1', '-Wno-everything']


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--ghidra', required=True, type=Path)
    ap.add_argument('--emsdk', required=True, type=Path)
    ap.add_argument('--work', type=Path, default=None)
    a = ap.parse_args()
    head = subprocess.check_output(['git', '-C', str(a.ghidra), 'rev-parse', 'HEAD'], text=True).strip()
    if head != GHIDRA_COMMIT:
        sys.exit(f'Expected Ghidra {GHIDRA_COMMIT}, found {head}')
    cpp = a.ghidra / 'Ghidra/Features/Decompiler/src/decompile/cpp'
    procs = a.ghidra / 'Ghidra/Processors'
    work = (a.work or a.ghidra.parent / 'binkeep-engine').resolve()
    work.mkdir(parents=True, exist_ok=True)
    em = [sys.executable, str(a.emsdk / 'upstream/emscripten/em++.py')]
    env = {**os.environ, 'EM_CONFIG': str(a.emsdk / '.emscripten')}

    def run(cmd, **kw):
        r = subprocess.run([str(c) for c in cmd], env=env, capture_output=True, text=True, **kw)
        if r.returncode:
            sys.exit(f"{' '.join(map(str, cmd))}\n{r.stdout[-3000:]}\n{r.stderr[-5000:]}")
        return r

    run([*em, *FLAGS, '-c', '-x', 'c++', os.devnull, '-o', work / 'warmup.o'])  # fetch and build zlib once

    def compile_one(job):
        src, obj, opt = job
        if not obj.exists() or obj.stat().st_mtime < src.stat().st_mtime:
            run([*em, *FLAGS, opt, '-I', cpp, '-c', src, '-o', obj])
        return obj

    names = dict.fromkeys(CORE + DECCORE + SLEIGH + SLACOMP + BRIDGE)
    for n, (old, new) in WIDE_LONG.items():
        text = (cpp / f'{n}.cc').read_text(encoding='utf-8')
        if old not in text:
            sys.exit(f'{n}.cc changed: {old} not found')
        fixed = work / f'{n}.cc'
        if not fixed.exists() or fixed.read_text(encoding='utf-8') != text.replace(old, new):
            fixed.write_text(text.replace(old, new), encoding='utf-8')
    jobs = [((work if n in WIDE_LONG else cpp) / f'{n}.cc', work / f'{n}.o', '-O2') for n in names]
    jobs.append((Path(__file__).with_name('bridge.cc').resolve(), work / 'bridge.o', '-O2'))
    with ThreadPoolExecutor(max(1, (os.cpu_count() or 4) - 2)) as ex:
        list(ex.map(compile_one, jobs))
    obj = lambda ns: [work / f'{n}.o' for n in ns]

    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.iterdir():
        old.unlink()

    sleighc = work / 'sleighc.cjs'
    run([*em, *FLAGS, '-O2', *obj(CORE + SLEIGH + SLACOMP), '-sNODERAWFS=1', '-sALLOW_MEMORY_GROWTH=1',
         '-sSTACK_SIZE=8MB', '-sEXIT_RUNTIME=1', '-o', sleighc])
    node = shutil.which('node') or sys.exit('Node.js is needed to build the processor tables')
    for name, (proc, spec) in TABLES.items():
        src = procs / proc / 'data/languages'
        run([node, sleighc, f'{spec}.slaspec', (OUT / f'{name}.sla').as_posix()], cwd=src)
    for f, proc in SPECS.items():
        (OUT / f).write_bytes((procs / proc / 'data/languages' / f).read_bytes().replace(b'\r\n', b'\n'))

    # No dynamic code generation (works without unsafe-eval), no network, no real files.
    run([*em, *FLAGS, '-O2', *obj(CORE + DECCORE + SLEIGH + BRIDGE + ['bridge']),
         '-sMODULARIZE=1', '-sEXPORT_NAME=BinkeepEngine', '-sENVIRONMENT=worker,node',
         '-sDYNAMIC_EXECUTION=0', '-sALLOW_MEMORY_GROWTH=1', '-sINITIAL_MEMORY=32MB',
         '-sMAXIMUM_MEMORY=1GB', '-sSTACK_SIZE=4MB', '-sEXPORTED_FUNCTIONS=_malloc,_free',
         '-sEXPORTED_RUNTIME_METHODS=ccall,HEAPU8,UTF8ToString', '-o', OUT / 'engine.js'])
    shutil.copy(a.ghidra / 'LICENSE', OUT / 'LICENSE') if (a.ghidra / 'LICENSE').exists() else None
    shutil.copy(a.ghidra / 'NOTICE', OUT / 'NOTICE') if (a.ghidra / 'NOTICE').exists() else None

    emver = (a.emsdk / 'upstream/emscripten/emscripten-version.txt').read_text().strip().strip('"')
    files = {}
    for f in sorted(OUT.iterdir()):
        if f.name in ('LICENSE', 'NOTICE'):
            continue
        files[f.name] = {'size': f.stat().st_size, 'sha256': hashlib.sha256(f.read_bytes()).hexdigest()}
    (OUT / 'manifest.json').write_text(json.dumps(
        {'ghidra': GHIDRA_TAG, 'commit': GHIDRA_COMMIT, 'emscripten': emver, 'files': files}, indent=2) + '\n', newline='\n')
    print(json.dumps({k: v['size'] for k, v in files.items()}, indent=1))


if __name__ == '__main__':
    main()
