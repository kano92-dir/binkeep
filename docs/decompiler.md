# Decompiler design (v2.0)

**Goal.** Readable C for a selected function, next to its assembly, in the browser, without the file leaving the computer.

## Approach

| Option | Result |
| --- | --- |
| Own engine (earlier experiment) | Small, but 86% of test functions contained `goto`, and it had no parameters, return values or types |
| Prebuilt npm package of Ghidra's decompiler | Good output, but third-party binaries and memory that grows with every call |
| **Own build of Ghidra's C++ decompiler (chosen)** | Same output quality, pinned official source, small bridge, one session per file |

## Parts

- `tools/decompiler/bridge.cc`: opens one program (sections, function names, imports, strings, C declarations) and decompiles functions by address. Output is Ghidra's token markup plus a map from operations to instruction addresses.
- `tools/decompiler/build.py`: builds the engine and the processor tables from the pinned Ghidra commit. Writes `vendor/ghidra/manifest.json` with SHA-256 hashes.
- `js/decomp/worker.js`: runs the engine. Receives bytes, returns text. Never fetches anything.
- `js/decomp/client.js`: loads and verifies the engine files, owns the worker, applies limits.
- `js/decomp/markup.js`: turns engine markup into lines of tokens.
- `js/decomp/winapi.js`, `js/decomp/types.js`: C declarations. The data in `vendor/types` is built with `tools/types/build.py`, and only what a program imports is handed to the engine.
- `js/decomp/emulator.js`: interprets single functions with the engine's own instruction semantics, so every processor of the decompiler can be emulated.
- `js/net/`: .NET to C#. Separate from the Ghidra engine, because .NET code is not native.

## .NET to C#

`il.js` reads metadata, signatures and IL. `csharp.js` turns a method into blocks, simulates the stack into typed expressions, splits reused local slots, folds conditions, and places blocks by dominance so that every remaining `goto` sees its label. It then recognises loops, `foreach`, `using`, `lock`, `switch` and lambdas. `worker.js` runs it away from the page, with a time limit.

Checked in two ways: a program with 30 language features was converted, compiled again and gave the same output (`test/fixtures/demo-net*`), and `test/netaudit.mjs` checks the structure of every method of a real library.

## Security rules

1. The engine runs in a worker created from a blob, so it inherits the page's Content-Security-Policy. The worker has no network use and removes the network functions before the engine starts.
2. Engine files are checked against the hashes in the manifest before they run.
3. A function that takes longer than 20 seconds stops the worker. Engine memory is capped at 1 GB. The next request starts a fresh worker.
4. Everything from the file (names, strings) is untrusted. Names are reduced to C identifiers before they reach the engine. The view is built with `textContent`, never with HTML strings.
5. `unsafe-eval` is not allowed on the page.
6. No third-party requests. Fonts are served from the site.

## Honest output

- Warnings from the engine stay visible in the code.
- A failure shows the reason and never a partial guess.
- Names, types and parameters are inferred by the engine, and the view says so.

## Not included

Android to Java, restoring `async` and iterators in C#, editing types.
