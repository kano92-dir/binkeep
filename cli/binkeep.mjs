#!/usr/bin/env node
// binkeep on the command line: node cli/binkeep.mjs <command> <file> [what] [options]
const VERSION = '2.0.0';
const [cmd, ...rest] = process.argv.slice(2);

// Libraries may log to the console; only results belong on standard output.
console.log = console.info = console.debug = console.warn;

if (cmd === 'mcp') {
  const { serve } = await import('./mcp.mjs');
  serve({ version: VERSION });
} else process.exitCode = await main();

async function main() {
  const [node] = process.versions.node.split('.').map(Number);
  if (node < 22) { process.stderr.write('binkeep needs Node 22 or newer.\n'); return 1; }
  const { TOOLS, runTool, unpackFile, printable } = await import('./tools.mjs');
  const out = (s) => new Promise((done) => process.stdout.write(`${s}\n`, () => done()));
  if (!cmd || cmd === 'help' || cmd === '--help' || cmd === '-h') { await out(help(TOOLS)); return cmd ? 0 : 1; }
  if (cmd === '--version') { await out(VERSION); return 0; }
  try {
    if (cmd === 'unpack') {
      if (rest.length !== 2) throw Object.assign(new Error('Usage: unpack <packed file> <new file>'), { expected: true });
      const r = unpackFile(...rest);
      await out(`Wrote ${r.bytes.length.toLocaleString('en')} bytes to ${rest[1]}. It is still the same program, so do not run it if you do not trust it.${r.damaged ? ' Parts of the packed file were damaged.' : ''}`);
      return 0;
    }
    const tool = TOOLS.find((t) => t.cmd === cmd);
    if (!tool) throw Object.assign(new Error(`Unknown command ${cmd}. Try: node cli/binkeep.mjs help`), { expected: true });
    const { args, json } = parse(tool, rest);
    const { data } = await runTool(tool.name, args);
    await out(json ? JSON.stringify(data, null, 2) : printable(tool.text(data)));
    return 0;
  } catch (e) {
    process.stderr.write(`${printable(e.expected || process.env.DEBUG == null ? e.message : e.stack)}\n`);
    return 1;
  }
}

function parse(tool, argv) {
  const args = {}, free = [], props = tool.schema.properties;
  const bad = (m) => { throw Object.assign(new Error(m), { expected: true }); };
  let json = false, plain = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (plain || !a.startsWith('--')) { free.push(a); continue; }
    if (a === '--') { plain = true; continue; }
    if (a === '--json') { json = true; continue; }
    const [, k, v] = /^--([^=]+)(?:=([^]*))?$/.exec(a) || [], key = k === 'args' ? 'arguments' : k, p = Object.hasOwn(props, key) ? props[key] : bad(`Unknown option ${a}`);
    if (p.type === 'boolean') { args[key] = true; continue; }
    const value = v ?? argv[++i];
    if (value === undefined) bad(`${a} needs a value`);
    args[key] = p.type === 'integer' ? Number(value) : value;
  }
  if (!free.length) bad(`Usage: ${tool.cmd} <file>${tool.rest ? ` [${tool.rest}]` : ''}`);
  args.path = free.shift();
  if (free.length && tool.rest) args[tool.rest] = free.shift();
  if (free.length) bad(`Too many arguments: ${free.join(' ')}`);
  return { args, json };
}

function help(tools) {
  return `binkeep ${VERSION}: reads programs without running them. Nothing leaves this computer.

Usage: node cli/binkeep.mjs <command> <file> [what] [options]

${tools.map((t) => `  ${`${t.cmd} <file>${t.rest ? ` [${t.rest}]` : ''}`.padEnd(32)} ${t.about.split('. ')[0].replace(/\.$/, '')}`).join('\n')}
  ${'unpack <packed> <new file>'.padEnd(32)} Writes the unpacked form of a UPX-packed program
  ${'mcp'.padEnd(32)} Starts the MCP server for AI assistants

Options:
  --json                 Results as JSON
  --limit, --offset      Which rows to show in long lists
  --entry, --password    Pick a file inside a ZIP or 7z archive
  --unpack               Unpack UPX in memory first
  --cpu <name>           Read raw machine code: x64, x86, arm64, arm, thumb, mips, mipsel
  --args '"text", 5'     Arguments for emulate
  --il                   IL instead of C# for cs`;
}
