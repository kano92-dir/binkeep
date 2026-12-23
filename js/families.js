// Known malware families, recognised with the open rules of ReversingLabs.
export const FAMILY_SOURCE = { name: 'ReversingLabs', url: 'https://github.com/reversinglabs/reversinglabs-yara-rules', rules: 309, certificates: 931, date: 'December 2026' };

// parts: [{ bytes, inside }], inside names the layer, such as "unpacked".
export function scanFamilies(parts, signal) {
  return new Promise((resolve, reject) => {
    const w = new Worker(new URL('./families.worker.js', import.meta.url));
    const done = (fn, v) => { clearTimeout(timer); signal?.removeEventListener('abort', stop); w.terminate(); fn(v); };
    const stop = () => done(reject, new DOMException('aborted', 'AbortError'));
    const timer = setTimeout(() => done(reject, new Error('The scan took too long')), 60000);
    signal?.addEventListener('abort', stop);
    w.onmessage = (e) => (e.data.error ? done(reject, new Error(e.data.error)) : done(resolve, e.data.found));
    w.onerror = (e) => done(reject, new Error(e.message || 'The scanner did not start'));
    w.postMessage({ parts });
  });
}

export function describeFamily(f) {
  if (f.type === 'Certificate') return { text: 'Signed with a certificate known to be abused', sub: `${f.about} Rule: ${f.rule}.` };
  return { text: `Matches the ${f.type.toLowerCase()} family ${f.name}`, sub: `${f.inside ? 'Found in the unpacked program. ' : ''}Rule ${f.rule} from ${FAMILY_SOURCE.name}. Treat the file as dangerous.` };
}
