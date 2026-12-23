// Offline support. Network first (so updates show up right away), falling
// back to the cache when offline. The app shell is cached on install.
const CACHE = 'binkeep-v12';
const SHARE = 'binkeep-share';
const SHELL = [
  './',
  'index.html',
  'guide.html',
  'compare.html',
  'css/style.css',
  'css/fonts.css',
  'assets/fonts/geist-latin.woff2',
  'assets/fonts/geist-latin-ext.woff2',
  'assets/fonts/geist-mono-latin.woff2',
  'assets/fonts/geist-mono-latin-ext.woff2',
  'manifest.webmanifest',
  'assets/favicon.svg',
  'assets/icon-192.png',
  'js/app.js',
  'js/analysis.js',
  'js/disasm.js',
  'js/cfg.js',
  'js/findmain.js',
  'js/gotable.js',
  'js/capabilities.js',
  'js/dotnet.js',
  'js/zip.js',
  'js/android.js',
  'js/extras.js',
  'js/codeanalysis.js',
  'js/packers.js',
  'js/notes.js',
  'js/palette.js',
  'js/report.js',
  'js/diff.js',
  'js/decomp/client.js',
  'js/decomp/program.js',
  'js/decomp/winapi.js',
  'js/decomp/markup.js',
  'js/decomp/view.js',
  'js/decomp/worker.js',
  'js/yara.js',
  'js/pyinstaller.js',
  'js/fndiff.js',
  'js/hidden.js',
  'js/yaragen.js',
  'js/callgraph.js',
  'js/behaviour.js',
  'js/capa/engine.js',
  'js/capa/features.js',
  'js/flirt/sig.js',
  'js/flirt/worker.js',
  'vendor/capa/rules.json',
  'vendor/flirt/msvc.sig',
  'vendor/flirt/common.sig',
  'js/arch32.js',
  'js/emuargs.js',
  'js/families.js',
  'js/families.worker.js',
  'js/offline.js',
  'js/rivals.js',
  'js/harvest.js',
  'js/lzma.js',
  'js/mips.js',
  'js/runpanel.js',
  'js/sevenzip.js',
  'js/upx.js',
  'js/decomp/emulator.js',
  'js/decomp/types.js',
  'vendor/ghidra/ARM.cspec',
  'vendor/ghidra/arm.sla',
  'vendor/ghidra/ARM_win.cspec',
  'vendor/ghidra/ARMt.pspec',
  'vendor/ghidra/mips32.pspec',
  'vendor/ghidra/mips32be.cspec',
  'vendor/ghidra/mips32be.sla',
  'vendor/ghidra/mips32le.cspec',
  'vendor/ghidra/mips32le.sla',
  'vendor/types/com.txt',
  'vendor/types/counts.json',
  'vendor/types/crt.txt',
  'vendor/types/guids.txt',
  'vendor/types/unix.txt',
  'vendor/types/windows.txt',
  'vendor/families/families.yar.gz',
  'vendor/families/certificates.yar.gz',
  'js/net/csharp.js',
  'js/net/il.js',
  'js/net/view.js',
  'js/net/worker.js',
  'js/rawcode.js',
  'js/parsers/pe.js',
  'js/parsers/pe-extra.js',
  'js/parsers/elf.js',
  'js/parsers/macho.js',
  'vendor/capstone/index.mjs',
  'vendor/capstone/capstone.wasm',
  'vendor/yara/libyara-wasm.js',
  'vendor/ghidra/manifest.json',
  'vendor/ghidra/AARCH64.cspec',
  'vendor/ghidra/AARCH64.pspec',
  'vendor/ghidra/aarch64.sla',
  'vendor/ghidra/AARCH64_apple.cspec',
  'vendor/ghidra/AARCH64_golang.cspec',
  'vendor/ghidra/AARCH64_win.cspec',
  'vendor/ghidra/engine.js',
  'vendor/ghidra/engine.wasm',
  'vendor/ghidra/x86-64-gcc.cspec',
  'vendor/ghidra/x86-64-golang.cspec',
  'vendor/ghidra/x86-64-win.cspec',
  'vendor/ghidra/x86-64.pspec',
  'vendor/ghidra/x86-64.sla',
  'vendor/ghidra/x86.pspec',
  'vendor/ghidra/x86.sla',
  'vendor/ghidra/x86gcc.cspec',
  'vendor/ghidra/x86win.cspec',
];

const SHELL_URLS = new Set(SHELL.map((p) => new URL(p, self.registration.scope).href));

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE && k !== SHARE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

// Web Share Target: a file shared to the installed app arrives as a POST.
// Park it in Cache Storage (it never leaves the device) and open the app.
async function receiveShare(req) {
  try {
    const form = await req.formData();
    const file = form.getAll('file').find((f) => f && typeof f !== 'string');
    if (file) {
      const c = await caches.open(SHARE);
      await c.put('shared-file', new Response(file, { headers: { 'x-name': encodeURIComponent(file.name || 'shared-file') } }));
    }
  } catch { /* nothing shared */ }
  return Response.redirect(new URL('./?shared=1', self.registration.scope).href, 303);
}

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method === 'POST' && new URL(req.url).pathname.endsWith('/share-target')) {
    e.respondWith(receiveShare(req));
    return;
  }
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  const sameOrigin = url.origin === self.location.origin;
  if (!sameOrigin) return;
  // Only the app itself is cached, never anything else.
  const key = url.origin + url.pathname;
  const cacheable = SHELL_URLS.has(key) || req.mode === 'navigate';
  if (!cacheable) return;
  e.respondWith(
    fetch(req)
      .then((res) => {
        if (res.ok || res.type === 'opaque') {
          const copy = res.clone();
          caches.open(CACHE).then((c) => c.put(req, copy));
        }
        return res;
      })
      .catch(() => caches.match(req, { ignoreSearch: true }).then((hit) => hit || (req.mode === 'navigate' ? caches.match('index.html') : Response.error()))),
  );
});
