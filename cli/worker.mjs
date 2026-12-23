// Does the work of the MCP server on its own thread. The server stops this
// thread when a damaged or hostile file keeps it busy for too long.
import { parentPort } from 'node:worker_threads';
import { runTool, printable } from './tools.mjs';

const MAX_TEXT = 200000;
let queue = Promise.resolve();
parentPort.on('message', ({ id, name, args }) => {
  queue = queue.then(async () => {
    parentPort.postMessage({ id, started: true });
    try {
      const { tool, data } = await runTool(name, args);
      let text = printable(tool.text(data));
      if (text.length > MAX_TEXT) text = `${text.slice(0, MAX_TEXT)}\n(cut off after ${MAX_TEXT.toLocaleString('en')} characters)`;
      parentPort.postMessage({ id, text });
    } catch (e) { parentPort.postMessage({ id, error: printable(String(e?.message || e)).slice(0, 2000) }); }
  });
});
