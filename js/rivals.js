// Home: pick a tool and see it next to binkeep. The Binfera panel is in index.html,
// the others are built from the lists below. Loaded on its own, so it answers before the app is ready.
// Sources are in README.md, "Compared with other tools".

const PIC = {
  code: 'M8 5l-6 7 6 7M16 5l6 7-6 7M13.5 8l-3 8',
  bolt: 'M13 2L4 14h7l-1 8 9-12h-7z',
  chip: 'M6 8a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2zM9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4',
  box: 'M3 9l9-5 9 5v8l-9 4-9-4zM3 9l9 4 9-4M12 13v8',
  layers: 'M4 8l8-4 8 4-8 4zM4 12l8 4 8-4M4 16l8 4 8-4',
  eye: 'M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zM9 12a3 3 0 1 0 6 0 3 3 0 1 0-6 0',
  target: 'M3 12a9 9 0 1 0 18 0 9 9 0 1 0-18 0M8 12a4 4 0 1 0 8 0 4 4 0 1 0-8 0M12 1v4M12 19v4M1 12h4M19 12h4',
  phone: 'M9 2h6a3 3 0 0 1 3 3v14a3 3 0 0 1-3 3H9a3 3 0 0 1-3-3V5a3 3 0 0 1 3-3zM11 18h2',
  link: 'M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7',
  hash: 'M9 3L7 21M17 3l-2 18M4 9h17M3 15h17',
  lock: 'M6 11h12a2 2 0 0 1 2 2v6a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-6a2 2 0 0 1 2-2zM8 11V7a4 4 0 0 1 8 0v4',
  offline: 'M2 9a15 15 0 0 1 20 0M5.5 13a10 10 0 0 1 13 0M9 16.5a5 5 0 0 1 6 0M12 20h.01M3 3l18 18',
  play: 'M6 4h12a3 3 0 0 1 3 3v10a3 3 0 0 1-3 3H6a3 3 0 0 1-3-3V7a3 3 0 0 1 3-3zM10 9l5 3-5 3z',
  path: 'M2.5 5a2.5 2.5 0 1 0 5 0 2.5 2.5 0 1 0-5 0M16.5 19a2.5 2.5 0 1 0 5 0 2.5 2.5 0 1 0-5 0M7.5 5H15a3.5 3.5 0 0 1 0 7H9a3.5 3.5 0 0 0 0 7h7.5',
  term: 'M5 4h14a3 3 0 0 1 3 3v10a3 3 0 0 1-3 3H5a3 3 0 0 1-3-3V7a3 3 0 0 1 3-3zM6 9l3 3-3 3M12 15h5',
  bug: 'M8 11a4 4 0 0 1 8 0v5a4 4 0 0 1-8 0zM9 4l1.5 3M15 4l-1.5 3M3 9l5 2M21 9l-5 2M2 14h6M22 14h-6M4 20l4-3M20 20l-4-3',
  pulse: 'M2 12h5l3-8 4 16 3-8h5',
  graph: 'M9.5 5a2.5 2.5 0 1 0 5 0 2.5 2.5 0 1 0-5 0M2.5 19a2.5 2.5 0 1 0 5 0 2.5 2.5 0 1 0-5 0M16.5 19a2.5 2.5 0 1 0 5 0 2.5 2.5 0 1 0-5 0M11 7.3L6 16.7M13 7.3l5 9.4',
  diff: 'M8 3v18M16 3v18M3 8h5M16 16h5',
  book: 'M4 5a2 2 0 0 1 2-2h14v18H6a2 2 0 0 1-2-2zM4 19a2 2 0 0 1 2-2h14',
  heart: 'M12 21C5 16 2 12 2 8a5 5 0 0 1 10-1.5A5 5 0 0 1 22 8c0 4-3 8-10 13z',
  pen: 'M4 20l1-5L16 4l4 4L9 19zM13 7l4 4',
  table: 'M4 6h16M4 12h16M4 18h16M9 3v18',
  screen: 'M4 3h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2zM8 21h8M12 17v4',
};

const SHARED = {
  net: ['code', '.NET to C#'], beh: ['pulse', 'Named behaviours'], fam: ['bug', 'Malware families'], yara: ['target', 'YARA rules'],
  upx: ['box', 'Unpack UPX'], pyi: ['layers', 'Unpack PyInstaller'], self: ['eye', 'Self-decoding text'], share: ['link', 'Share as a link'],
  none: ['bolt', 'Nothing to install'], work: ['lock', 'Allowed at work'], open: ['heart', 'Open source'], apk: ['phone', 'Android apps'],
  graph: ['graph', 'Code graphs'], xref: ['path', 'Cross-references'], notes: ['pen', 'Rename and comment'], off: ['offline', 'Works offline'],
  lib: ['book', 'Library names'], free: ['heart', 'Free, open source'], dbg: ['play', 'Debugger'], db: ['layers', 'Saved databases'], types: ['table', 'Type editor'],
};
const S = SHARED;

// card: [number, unit, title, [their bar %, their label], [our bar %, our label], text]
const RULES = (name) => ['1,000', '+', 'behaviour rules built in', [0, '0'], [100, '1,000+'], `binkeep says what the code can do, with ATT&CK ids. ${name} has no such rules built in.`];

const RIVALS = {
  ghidra: {
    name: 'Ghidra',
    cards: [
      ['0', ' MB', 'to download and set up', [100, '543 MB + Java'], [0, 'none'], 'Ghidra 12.2 is a 543 MB archive and needs JDK 25. binkeep is a page.'],
      ['99.99', '%', 'of .NET methods become C#', [0, 'no .NET code'], [100, 'C#'], 'Ghidra reads .NET metadata, but has no processor module for .NET code.'],
      RULES('Ghidra'),
    ],
    win: [S.none, S.net, S.beh, S.fam, ['target', 'YARA engine inside'], S.upx, S.pyi, S.self, ['path', 'Path to a behaviour'], S.share, ['hash', 'Hash lookup'], ['term', 'MCP server'], ['phone', 'Runs on a phone']],
    both: [['code', 'Same C engine'], ['play', 'Emulator'], S.graph, ['diff', 'Compare builds'], S.lib, ['term', 'Terminal'], S.apk, S.off, S.free],
    lose: [['chip', 'More processors'], S.dbg, ['pen', 'Java, Python scripts'], ['layers', 'Saved projects'], ['graph', 'Team server'], S.types, ['chip', 'Patch code'], ['table', 'PDB symbols']],
  },
  ida: {
    name: 'IDA Free',
    cards: [
      ['3', '×', 'more processors to C', [33.3, '2'], [100, '6'], 'x86 and x64 in both. binkeep adds ARM, Thumb, ARM64 and MIPS32.'],
      ['0', '', 'code sent to a server', [100, 'cloud only'], [0, 'none'], 'The decompiler of IDA Free runs in the cloud. Ours runs in your tab.'],
      ['Free', '', 'at work too', [0, 'not allowed'], [100, 'allowed'], 'IDA Free is for non-commercial use. binkeep has the MIT license.'],
    ],
    win: [S.none, ['lock', 'Decompiles on your PC'], ['chip', 'ARM and MIPS'], S.net, S.apk, S.beh, S.fam, S.yara, S.upx, S.pyi, S.self, S.share, S.work, S.open],
    both: [['code', 'x86 and x64 to C'], S.graph, S.xref, S.notes, S.lib, ['heart', 'Costs nothing']],
    lose: [['code', 'Hex-Rays decompiler'], S.dbg, S.db, S.types, ['pen', 'C++ SDK'], ['book', 'Lumina names']],
  },
  binja: {
    name: 'Binary Ninja Free',
    cards: [
      ['99.99', '%', 'of .NET methods become C#', [0, 'no .NET code'], [100, 'C#'], '.NET is not among the architectures Binary Ninja Free decompiles.'],
      RULES('Binary Ninja'),
      ['Free', '', 'at work too', [0, 'not allowed'], [100, 'allowed'], 'Their free edition is for non-commercial use. binkeep has the MIT license.'],
    ],
    win: [S.none, S.net, ['chip', 'MIPS32 to C'], S.apk, S.beh, S.fam, S.yara, S.upx, S.pyi, S.self, S.share, ['term', 'Terminal'], S.work, S.open],
    both: [['code', 'x86, x64, ARM to C'], ['term', 'MCP server'], S.graph, S.xref, S.notes, S.lib, S.off, ['chip', 'Raw code'], ['heart', 'Costs nothing']],
    lose: [S.dbg, S.db, S.types, ['code', 'High level IL'], ['chip', 'Firmware formats'], ['screen', 'Custom layout']],
  },
  dogbolt: {
    name: 'Dogbolt',
    cards: [
      ['256', '×', 'bigger files', [0.4, '2 MB'], [100, '512 MB'], 'Dogbolt takes files below 2 MB. binkeep opens up to 512 MB.'],
      ['0', '', 'uploads', [100, 'file is kept'], [0, 'none'], 'Dogbolt saves every file and shares it with the makers of its decompilers.'],
      RULES('Dogbolt'),
    ],
    win: [['lock', 'No upload'], ['box', 'Files up to 512 MB'], ['diff', 'C linked to assembly'], S.net, S.graph, S.xref, S.notes, S.beh, S.fam, S.yara, S.upx, ['play', 'Emulator'], S.off, ['term', 'Terminal and MCP']],
    both: [S.none, ['code', 'C in the browser'], S.share, S.free],
    lose: [['layers', '13 decompilers'], ['code', 'Hex-Rays output'], ['diff', 'Engines side by side']],
  },
};

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const item = ([pic, text]) => `<li><svg class="pic" viewBox="0 0 24 24" aria-hidden="true"><path d="${PIC[pic]}"/></svg>${esc(text)}</li>`;
const list = (a) => a.map(item).join('');

function panel(r) {
  const n = esc(r.name);
  const logo = document.querySelector('.duel-score .us svg').outerHTML;
  return `<ul class="big">${r.cards.map(([num, unit, title, them, us, text]) => `<li><strong>${esc(num)}${unit ? `<small>${esc(unit)}</small>` : ''}</strong><b>${esc(title)}</b><span class="big-bars"><span>${n}</span><i><u data-w="${them[0]}"></u></i><em>${esc(them[1])}</em><span class="us">binkeep</span><i><u data-w="${us[0]}"></u></i><em>${esc(us[1])}</em></span><p>${esc(text)}</p></li>`).join('')}</ul>
    <div class="duel-score"><div class="us"><strong>${r.win.length}</strong><b>${logo}binkeep leads</b></div><div class="tie"><strong>${r.both.length}</strong><b>Even</b></div><div><strong>${r.lose.length}</strong><b>${n} leads</b></div><span class="duel-split" aria-hidden="true"><i></i><i></i><i></i></span></div>
    <div class="duel-cols"><div class="win"><h3>Better in binkeep <span>${r.win.length}</span></h3><ul>${list(r.win)}</ul><h3 class="also">In both <span>${r.both.length}</span></h3><ul class="too">${list(r.both)}</ul></div><div class="lose"><h3>Extra in ${n} <span>${r.lose.length}</span></h3><ul>${list(r.lose)}</ul></div></div>`;
}

const EASE = 'cubic-bezier(0.22, 1, 0.36, 1)';
const calm = () => matchMedia('(prefers-reduced-motion: reduce)').matches;

function countUp(el) {
  const node = el.firstChild, text = node.data, end = parseFloat(text.replace(/,/g, ''));
  if (!end) return;
  const digits = (text.split('.')[1] || '').length, t0 = performance.now();
  const step = (t) => {
    if (!el.isConnected) return;
    const p = Math.min(1, Math.max(0, (t - t0) / 700)), v = end * (1 - (1 - p) ** 4);
    node.data = p < 1 ? v.toLocaleString('en-US', { minimumFractionDigits: digits, maximumFractionDigits: digits }) : text;
    if (p < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

function enter(box) {
  const rise = (el, i, gap) => el.animate([{ opacity: 0, transform: 'translateY(18px)' }, { opacity: 1, transform: 'none' }], { duration: 520, delay: i * gap, easing: EASE, fill: 'backwards' });
  box.querySelectorAll('.big > li, .duel-score, .wipe, .duel-cols > div').forEach((el, i) => rise(el, i, 55));
  box.querySelectorAll('.duel-cols li').forEach((el, i) => el.animate([{ opacity: 0, transform: 'translateX(-8px)' }, { opacity: 1, transform: 'none' }], { duration: 360, delay: 220 + i * 14, easing: EASE, fill: 'backwards' }));
  box.querySelectorAll('.big-bars u').forEach((el, i) => el.animate([{ transform: 'scaleX(0)' }, { transform: 'none' }], { duration: 800, delay: 180 + i * 40, easing: EASE, fill: 'backwards' }));
  box.querySelectorAll('.duel-split').forEach((el) => el.animate([{ transform: 'scaleX(0)' }, { transform: 'none' }], { duration: 800, delay: 240, easing: EASE, fill: 'backwards' }));
}

function initRivals(root) {
  const tabs = [...root.querySelectorAll('[role="tab"]')], bar = root.querySelector('.rivals');
  const stage = root.querySelector('.duel-stage'), first = root.querySelector('#duelBinfera'), other = root.querySelector('#duelOther');
  const name = root.querySelector('#duelName'), idea = root.querySelector('#duelIdea');
  let current = 'binfera', run = 0;

  const thumb = () => {
    const t = tabs.find((x) => x.dataset.rival === current);
    bar.style.setProperty('--x', `${t.offsetLeft}px`);
    bar.style.setProperty('--y', `${t.offsetTop}px`);
    bar.style.setProperty('--w', `${t.offsetWidth}px`);
    bar.style.setProperty('--h', `${t.offsetHeight}px`);
  };
  new ResizeObserver(thumb).observe(bar);
  thumb();
  bar.classList.add('ready');

  async function pick(id) {
    if (id === current) return;
    current = id;
    const me = ++run, still = calm(), r = RIVALS[id], label = r ? r.name : 'Binfera';
    for (const t of tabs) { const on = t.dataset.rival === id; t.setAttribute('aria-selected', on); t.tabIndex = on ? 0 : -1; }
    thumb();
    idea.classList.toggle('off', !!r);
    const from = stage.offsetHeight;
    if (!still) {
      name.animate([{ opacity: 1, transform: 'none' }, { opacity: 0, transform: 'translateY(-0.4em)' }], { duration: 140, easing: 'ease-in', fill: 'forwards' });
      await stage.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 140, easing: 'ease-in' }).finished.catch(() => {});
      if (me !== run) return;
    }
    name.textContent = label;
    first.hidden = !!r;
    other.hidden = !r;
    if (r) {
      other.innerHTML = panel(r);
      other.setAttribute('aria-labelledby', `rival-${id}`);
      other.querySelectorAll('[data-w]').forEach((u) => { u.style.width = `${u.dataset.w}%`; });
      other.querySelector('.duel-split').style.gridTemplateColumns = `${r.win.length}fr ${r.both.length}fr ${r.lose.length}fr`;
    } else other.textContent = '';
    if (still) return;
    name.getAnimations().forEach((a) => a.cancel());
    name.animate([{ opacity: 0, transform: 'translateY(0.4em)' }, { opacity: 1, transform: 'none' }], { duration: 420, easing: EASE });
    stage.animate([{ height: `${from}px`, overflow: 'clip' }, { height: `${stage.offsetHeight}px`, overflow: 'clip' }], { duration: 480, easing: EASE });
    enter(r ? other : first);
    if (r) other.querySelectorAll('.big strong, .duel-score strong').forEach(countUp);
  }

  bar.addEventListener('click', (e) => { const t = e.target.closest('[role="tab"]'); if (t) pick(t.dataset.rival); });
  bar.addEventListener('keydown', (e) => {
    const i = tabs.indexOf(document.activeElement);
    const to = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (i < 0 || to === undefined) return;
    e.preventDefault();
    const t = tabs[(to + tabs.length) % tabs.length];
    t.focus();
    pick(t.dataset.rival);
  });
}

initRivals(document.querySelector('#duel'));
