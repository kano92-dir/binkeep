#!/usr/bin/env python3
"""Builds vendor/families from the open YARA rules of ReversingLabs (MIT).

The rules are kept as they are, only comments, line breaks and details that
binkeep does not show are dropped. The result is gzipped, about a tenth of the
size, and virus scanners do not mistake the rule text for the malware it finds.

  python tools/families/build.py --rules path/to/reversinglabs-yara-rules --commit SHA
"""
import argparse, gzip, json, pathlib, re

p = argparse.ArgumentParser()
p.add_argument('--rules', required=True)
p.add_argument('--commit', required=True)
o = p.parse_args()
src = pathlib.Path(o.rules)
out = pathlib.Path(__file__).resolve().parents[2] / 'vendor' / 'families'
out.mkdir(parents=True, exist_ok=True)

TOKEN = re.compile(r'"(?:\\.|[^"\\\n])*"|/\*.*?\*/|//[^\n]*', re.S)
KEEP = ('malware', 'description', 'tc_detection_type', 'tc_detection_name', 'category')


def shorten(text):
    text = TOKEN.sub(lambda m: m[0] if m[0][0] == '"' else ' ', text)
    def meta(m):
        rows = re.findall(r'(\w+)\s*=\s*("(?:\\.|[^"\\])*"|\S+)', m[2])
        return m[1] + '\n' + '\n'.join(f'{k}={v}' for k, v in rows if k in KEEP) + '\n'
    text = re.sub(r'(\bmeta:)(.*?)(?=\n\s*(?:strings|condition):)', meta, text, flags=re.S)
    # Hex patterns do not need their spaces.
    text = re.sub(r'(=\s*)\{([0-9A-Fa-f?\s()|\[\]~-]+)\}', lambda m: '={' + re.sub(r'\s+', '', m[2]) + '}', text)
    return re.sub(r'[ \t]*\n\s*', '\n', re.sub(r'[ \t]+', ' ', text)).strip()


parts, certs, names = [], '', set()
for f in sorted(src.glob('yara/*/*.yara')):
    text = shorten(f.read_text('utf-8', errors='replace'))
    text = re.sub(r'^import "\w+"\n', '', text, flags=re.M)
    if f.parent.name == 'certificate':
        certs = text
    else:
        parts.append(text)
        names.update(re.findall(r'^malware="([^"]*)"', text, re.M))
licence = (src / 'LICENSE').read_text('utf-8')
head = 'import "pe"\nimport "elf"\n'
for name, body in (('families', '\n'.join(parts)), ('certificates', certs)):
    (out / f'{name}.yar.gz').write_bytes(gzip.compress((head + body + '\n').encode(), 9, mtime=0))
rules = sum(len(re.findall(r'^(?:private |global )*rule ', x, re.M)) for x in parts)
info = {'source': 'https://github.com/reversinglabs/reversinglabs-yara-rules', 'commit': o.commit, 'licence': 'MIT', 'rules': rules, 'families': len(names), 'certificates': len(re.findall(r'^rule ', certs, re.M))}
(out / 'info.json').write_text(json.dumps(info, indent=1) + '\n', 'utf-8', newline='\n')
(out / 'LICENSE').write_text(licence, 'utf-8', newline='\n')
print(info, [f.stat().st_size for f in out.glob('*.gz')])
