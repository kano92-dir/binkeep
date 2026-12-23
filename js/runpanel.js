// The "Run" panel next to the C code: arguments in, result of the emulator out.
// Every value shown can come from the file, so it is all built from text nodes.

// A first guess for the argument line, from the first line of the C code.
export function suggestArgs(signature) {
  const inside = /\(([^()]*)\)\s*$/.exec(signature.trim());
  if (!inside || /^\s*(void)?\s*$/.test(inside[1])) return '';
  return inside[1].split(',').filter((p) => !p.includes('...')).map((p) => {
    if (!p.includes('*')) return '1';
    return /wchar_t \*(?!\*)/.test(p) ? 'L"text"' : /char \*(?!\*)/.test(p) ? '"text"' : 'buffer:256';
  }).join(', ');
}

const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids); return e; };
const hexOf = (b, n) => [...b.subarray(0, n)].map((x) => x.toString(16).padStart(2, '0')).join(' ') + (b.length > n ? ' ...' : '');
const quoted = (s) => (s ? `"${s}"` : '');

export function runOutcome(r) {
  const steps = `${r.steps.toLocaleString()} instruction${r.steps === 1 ? '' : 's'} in ${r.ms} ms`;
  if (r.ok) return `Returned ${r.ret}${r.retText ? ` ${quoted(r.retText)}` : ''} after ${steps}.`;
  if (r.error) return `Stopped at 0x${r.at.toString(16)} after ${steps}: ${r.error}.`;
  return `Stopped at 0x${r.at.toString(16)} after ${steps}: ${r.why}.`;
}

export function drawRun(box, r, { whereIs, save }) {
  const out = [el('p', r.ok ? 'run-ok' : 'run-stop', runOutcome(r))];
  const table = (title, heads, rows) => {
    if (!rows.length) return;
    out.push(el('h3', '', title), el('div', 'table-wrap', el('table', 'run-table', el('thead', '', el('tr', '', ...heads.map((h) => el('th', '', h)))), el('tbody', '', ...rows.map((c) => el('tr', '', ...c.map((x) => el('td', 'mono', x))))))));
  };
  if (r.output) out.push(el('h3', '', 'Text it printed'), el('pre', 'run-out', r.output));
  table(`Library calls${r.totalCalls > r.calls.length ? ` (first ${r.calls.length} of ${r.totalCalls.toLocaleString()})` : ''}`, ['Call', 'Result'], r.calls.map((c) => [`${c.name}(${c.args.join(', ')})`, c.known ? c.ret || 'did not return' : 'not simulated, returned 0']));
  table('Arguments afterwards', ['Kind', 'Text', 'Bytes'], r.args.map((a) => [a.kind, quoted(a.text), hexOf(a.bytes, 32)]));
  table('Memory it changed', ['Address', 'Size', 'Text', 'Bytes', ''], r.written.map((w) => {
    const b = el('button', 'btn', 'Save');
    b.type = 'button';
    b.addEventListener('click', () => save(w));
    return [w.heap ? `0x${w.va.toString(16)} (heap)` : `0x${w.va.toString(16)} ${whereIs(w.va)}`, w.size.toLocaleString(), quoted(w.text), hexOf(w.bytes, 24), b];
  }));
  if (r.calls.some((c) => !c.known)) out.push(el('p', 'muted small', 'Functions that are not simulated do nothing and return 0, so the program may take another path than it would for real.'));
  box.replaceChildren(...out);
}
