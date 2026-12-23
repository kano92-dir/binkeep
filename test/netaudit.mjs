// Checks the shape of the C# made from every method of an assembly, without
// compiling anything: every block appears once, every jump sees its label and
// every variable is declared where it is used.
//   node test/netaudit.mjs file.dll [part/parts]
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
import { Decompiler, Method, bodies, own, walk, isVar, varKey } from '../js/net/csharp.js';
import { openAssembly } from '../js/net/worker.js';

export function audit(bytes, part = 0, parts = 1) {
const md = openAssembly(bytes), d = new Decompiler(md), bad = {};
const note = (k, m) => { (bad[k] ??= [0, []])[0]++; if (bad[k][1].length < 4) bad[k][1].push(`${m.type.n}::${m.name}#${m.row}`); };
let emitted, n = 0, gotos = 0;
const mark = Method.prototype.mark;
Method.prototype.mark = function (b, s) { if (s.s === 'block') emitted.set(b, (emitted.get(b) || 0) + 1); return mark.call(this, b, s); };
try {
for(let r=1;r<=md.N('MethodDef');r++){ if(r%parts!==part)continue; const m=md.methodDef(r); if(!m.rva)continue; n++; emitted=new Map(); const M=new Method(d,m); let l; try{l=M.decompile();}catch(e){note('FAIL '+e.message.slice(0,60),m);continue;} if(!l)continue;
 if(emitted.size&&emitted.keys().next().value.at!==M.first)note('starts at the wrong block',m); for(const x of M.live){const c=emitted.get(x)||0; if(c>1&&!M.tiny(x))note('block written twice',m); if(!c)note('block missing',m);}
 const seen=new Set(), go=(list,scope,labels,loop,sw,fin)=>{ const sc=new Set(scope), lb=new Set(labels); for(const s of list)if(s.s==='label')lb.add(s);
  const use=(x)=>walk(x,(y)=>{ if((y.e==='loc'||y.e==='tmp')&&!sc.has(varKey(y)))note('variable out of scope',m); });
  for(const s of list){ if(seen.has(s))note('statement twice',m); seen.add(s);
   if(s.s==='goto'){gotos++; if(!s.to)note('goto without label',m); else if(!lb.has(s.to))note('goto cannot see label',m);} if(s.s==='break'&&!loop&&!sw)note('break outside',m); if(s.s==='continue'&&!loop)note('continue outside',m);
   if(s.s==='set'&&s.decl){ if(s.b)use(s.b); const k=varKey(s.a); if(sc.has(k))note('declared twice',m); sc.add(k);} else if(s.s==='set'&&isVar(s.a)){use(s.b);use(s.a);} else if(s.s!=='for')own(s).forEach(use);
   const inner=new Set(sc); if(/^(using|foreach|fixed)$/.test(s.s))inner.add(varKey(s.v));
   if(s.s==='for'){ use(s.i.b); if(s.i.decl)inner.add(varKey(s.i.a)); else use(s.i.a); const chk=(x)=>walk(x,(y)=>{if((y.e==='loc'||y.e==='tmp')&&!inner.has(varKey(y)))note('for variable out of scope',m);}); chk(s.c); chk(s.step.b); }
   const lp=/^(while|dowhile|for|foreach)$/.test(s.s);
   if(s.s==='try'){ go(s.body,inner,lb,loop,sw); for(const h of s.handlers){const i2=new Set(inner); if(h.v&&!sc.has(varKey(h.v)))i2.add(varKey(h.v)); if(h.filter)go(h.filter,i2,lb,loop,sw); go(h.body,i2,h.kind>=2?new Set():lb,h.kind>=2?false:loop,h.kind>=2?false:sw);} }
   else if(s.s==='switch'){ const lb2=new Set(lb); for(const c of s.cases)for(const x of c.body)if(x.s==='label')lb2.add(x); let i2=inner; for(const c of s.cases){go(c.body,i2,lb2,loop,true);} }
   else for(const x of bodies(s))go(x,inner,lb,loop||lp,lp?false:sw); } };
 go(l,new Set(),new Set(),false,false); }
} finally { Method.prototype.mark = mark; }
return { methods: n, gotos, bad };
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  const [part, parts] = (process.argv[3] || '0/1').split('/').map(Number);
  const r = audit(new Uint8Array(fs.readFileSync(process.argv[2])), part, parts);
  console.log(`${r.methods} methods, ${r.gotos} gotos`);
  for (const [k, [n, where]] of Object.entries(r.bad)) console.log(`  ${n} ${k}: ${where.join('  ')}`);
}
