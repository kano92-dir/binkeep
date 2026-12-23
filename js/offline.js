// A worker does not get the page's Content-Security-Policy, so the ones that
// read files give up the network themselves. A plain script: classic workers
// load it with importScripts, module workers with import.
(() => {
  if (typeof WorkerGlobalScope === 'undefined' || !(globalThis instanceof WorkerGlobalScope)) return;
  const cut = () => {
    for (const k of ['fetch', 'XMLHttpRequest', 'WebSocket', 'WebSocketStream', 'EventSource', 'WebTransport', 'importScripts', 'indexedDB', 'caches', 'BroadcastChannel', 'Worker']) {
      for (let o = globalThis; o; o = Object.getPrototypeOf(o)) {
        if (!Object.getOwnPropertyDescriptor(o, k)) continue;
        try { Object.defineProperty(o, k, { value: undefined, writable: false, configurable: false }); } catch { /* fixed by the browser */ }
      }
    }
  };
  if (globalThis.offlineLater) globalThis.goOffline = cut; else cut();
})();
