# Local changes to libyara-wasm.js

Emscripten's binding helpers `createNamedFunction` and `craftInvokerFunction`
built functions from text with `new Function`, which needs `unsafe-eval` in the
Content-Security-Policy. Both are replaced with equivalent closures, so the
page no longer allows `unsafe-eval`. The WebAssembly code is unchanged.
