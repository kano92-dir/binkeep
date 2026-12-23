// Signature files are large to unpack, so this runs off the page's own thread.
import '../offline.js';
import { readSig, identify } from './sig.js';

self.onmessage = async ({ data }) => {
  try {
    const trees = [];
    for (const b of data.sigs) trees.push(await readSig(b));
    const by = new Map(data.functions.map((f) => [f.va, f]));
    const x64 = data.bits === 64;
    // call rel32 / jmp rel32, or call [import]
    const callee = (va, at) => {
      const f = by.get(va), b = f.bytes;
      if (at < 1 || at + 4 > b.length) return null;
      const v = b[at] | (b[at + 1] << 8) | (b[at + 2] << 16) | (b[at + 3] << 24);
      if (b[at - 1] === 0xe8 || b[at - 1] === 0xe9) { const t = va + at + 4 + v; return x64 ? t : t >>> 0; }
      if (b[at - 1] === 0x15 && b[at - 2] === 0xff) return x64 ? va + at + 4 + v : v >>> 0;
      return null;
    };
    self.postMessage({ names: [...identify(trees, data.functions, callee, new Map(data.known))] });
  } catch (err) { self.postMessage({ error: String(err?.message || err) }); }
};
