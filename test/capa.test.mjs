import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { compileRules, matchScope, SCOPE } from '../js/capa/engine.js';

test('every packed rule compiles', () => {
  const pack = JSON.parse(fs.readFileSync(new URL('../vendor/capa/rules.json', import.meta.url)));
  assert.ok(pack.rules.length > 1000);
  compileRules(pack);
});

// Compared once with the official flare-capa and its rules at the same commit.
// The names below were reported by both.
const agreed = {
  'cmd.exe': ['delete registry value', 'set registry value', 'create process on Windows', 'get file attributes'],
  'notepad.exe': ['enumerate PE sections'],
  'whoami.exe': ['acquire debug privileges'],
};
for (const [name, want] of Object.entries(agreed)) {
  const has = fs.existsSync(new URL(`../samples/${name}`, import.meta.url));
  test(`${name}: finds what the official capa finds`, { skip: !has }, async () => {
    const { capa } = await import('./capa.mjs');
    const got = await capa(name);
    const names = new Set((got.hits || got).map((h) => h.name));
    for (const w of want) assert.ok(names.has(w), w);
  });
}
