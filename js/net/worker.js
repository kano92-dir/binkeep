// Turns .NET types back into C# away from the page, so that a damaged or
// hostile file can never freeze it. The page stops this worker when it takes too long.
import '../offline.js';
import { parsePE } from '../parsers/pe.js';
import { parseDotNet } from '../dotnet.js';
import { Metadata, listIL } from './il.js';
import { Decompiler } from './csharp.js';

let md = null, cs = null;

export function openAssembly(bytes) {
  const net = parseDotNet(bytes, parsePE(bytes));
  if (!net?.md) throw new Error('No .NET metadata found');
  return new Metadata(net.md);
}

// The types that stand on their own; nested ones are written inside them.
export function listTypes(m, d) {
  const out = [];
  const inside = new Map();
  for (const [n, o] of m.nested) inside.set(o, [...(inside.get(o) || []), n]);
  const count = (r, depth = 0) => m.methods(r).length + (depth > 20 ? 0 : (inside.get(r) || []).reduce((a, n) => a + count(n, depth + 1), 0));
  for (let r = 1; r <= m.N('TypeDef'); r++) {
    if (m.nested.has(r)) continue;
    const t = m.typeDef(r), n = count(r);
    if (t.n === '<Module>' && !n) continue;
    out.push({ row: r, name: t.n, kind: d.kind(r), methods: n });
  }
  return out;
}

export function entryType(m) {
  const t = m.entryToken || 0;
  let r = t >>> 24 === 6 ? m.owner.get(t & 0xffffff) : 0;
  for (let i = 0; r && m.nested.has(r) && i < 20; i++) r = m.nested.get(r);
  return r || 0;
}

export function typeIL(m, row, depth = 0) {
  const out = [`// ${m.typeDef(row).n}`];
  for (const r of m.methods(row)) { try { out.push(listIL(m, r), ''); } catch (e) { out.push(`// method ${r}: ${e.message}`, ''); } }
  if (depth < 20) for (const [n, o] of m.nested) if (o === row) out.push(typeIL(m, n, depth + 1));
  return out.join('\n');
}

const HEAD = '// Made from the compiled file by binkeep. Names of local variables are guesses.\n';

function answer(q) {
  if (q.open) { md = openAssembly(q.open); cs = new Decompiler(md); return { types: listTypes(md, cs), entry: entryType(md) }; }
  if (!md) throw new Error('No file is open');
  if (q.cs) return { text: cs.type(q.cs) };
  if (q.il) return { text: typeIL(md, q.il) };
  if (q.all) return { text: HEAD + listTypes(md, cs).filter((t) => !/^<PrivateImplementationDetails>/.test(t.name)).map((t) => { try { return `// ----- ${t.name}\n${cs.type(t.row)}\n`; } catch (e) { return `// ----- ${t.name}: ${String(e.message).replace(/\s+/g, ' ')}\n`; } }).join('\n') };
  throw new Error('Unknown request');
}

if (typeof WorkerGlobalScope !== 'undefined' && globalThis instanceof WorkerGlobalScope) globalThis.onmessage = (e) => { const { id, ...q } = e.data; try { postMessage({ id, ...answer(q) }); } catch (err) { postMessage({ id, error: String(err?.message || err) }); } };
