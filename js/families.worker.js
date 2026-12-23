// Runs the malware family rules (vendor/families) away from the page.
// A classic worker, because libyara-wasm is a classic script.
/* global importScripts, Module, goOffline */
self.offlineLater = true; // the rules are fetched first, then the network goes
importScripts('offline.js', '../vendor/yara/libyara-wasm.js');

const text = async (name) => new Response((await fetch(new URL(`../vendor/families/${name}.yar.gz`, self.location.href))).body.pipeThrough(new DecompressionStream('gzip'))).text();
const list = (v) => { const out = []; for (let i = 0; i < v.size(); i++) out.push(v.get(i)); return out; };

self.onmessage = async (e) => {
  try {
    const names = ['families', 'certificates'], found = [];
    const [yara, ...texts] = await Promise.all([Module(), ...names.map(text)]);
    goOffline();
    for (const [i, name] of names.entries()) {
      const rules = texts[i];
      for (const { bytes, inside } of e.data.parts) {
        const r = yara.run(bytes, rules);
        const bad = list(r.compileErrors).find((x) => !x.warning);
        if (bad) throw new Error(`line ${bad.lineNumber}: ${bad.message}`);
        for (const m of list(r.matchedRules)) {
          const meta = Object.fromEntries(list(m.metadata).map((x) => [x.identifier, x.data]));
          if (found.some((f) => f.rule === m.ruleName)) continue;
          found.push({ rule: m.ruleName, inside, name: meta.tc_detection_name || meta.malware || '', type: meta.tc_detection_type || (name === 'certificates' ? 'Certificate' : ''), about: meta.description || '', hits: list(m.resolvedMatches).slice(0, 50).map((h) => ({ off: Number(h.location), len: Number(h.matchLength), id: h.stringIdentifier })) });
        }
      }
    }
    self.postMessage({ found });
  } catch (err) { self.postMessage({ error: String(err?.message || err) }); }
};
