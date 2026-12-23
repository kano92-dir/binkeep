**Reverse engineering in your browser.** Drop an executable, get a first look in seconds. binkeep is a free, open source binary analysis tool for PE, ELF, Mach-O, .NET and Android apps: decompiler to C and C#, emulator, disassembler, functions, cross-references, strings, imports, YARA, packer detection, and a list of what the file can do mapped to MITRE ATT&CK. The file is never uploaded, and after the first visit it works offline.

**Try it: https://kano92-dir.github.io/binkeep/**

[![binkeep: reverse engineering in your browser](assets/og.png)](https://kano92-dir.github.io/binkeep/)

It is not a Ghidra replacement. It covers the first part of looking at an unknown binary, without installing anything: malware triage, CTF challenges, checking what a downloaded tool imports, or comparing two builds.

![Decompiler: an RC4 function as C on the left and its assembly on the right, with the behaviours found in it](assets/screenshots/decompiler.png)

![Control flow graph of a function, with taken / not taken branches and a minimap](assets/screenshots/graph.png)

![Disassembly with clickable branches](assets/screenshots/disasm.png)

## Features

**Formats**
- PE32 / PE32+ (Windows), ELF32 / ELF64 (Linux, either endianness), Mach-O 32/64 and universal binaries (macOS, iOS)
- .NET assemblies: every type as C# or IL, plus types and methods, referenced assemblies, the framework calls the code makes, P/Invoke imports, embedded resources and user strings, plus obfuscator detection
- Android APK and DEX: manifest (package, SDK levels, permissions, exported components, debuggable, cleartext traffic), classes and packages, risky API references, signing scheme (v1, v2/v3, debug key), and the native libraries inside, each one openable on its own
- ZIP and 7z archives, including password-protected ones. The usual sample passwords such as `infected` are tried first
- PyInstaller programs: the Python scripts, modules and libraries inside, each one openable on its own
- UPX-packed programs: unpacked in the page, checked against the checksums UPX stored
- Raw machine code (shellcode, memory dumps) as x86, x64, ARM64, ARM, Thumb or MIPS32
- Anything else still gets hex, strings, entropy and YARA

**Overview**
- What it can do: behaviours such as logging keys, taking screenshots, starting at boot, injecting into other processes, downloading files or reading SMS, found from imports, strings, .NET calls and Android permissions, each mapped to a MITRE ATT&CK technique with the evidence
- Hash lookups: open the file's SHA-256 on VirusTotal, MalwareBazaar or Hybrid Analysis with one click (only the hash is sent, and only when you click)
- Headers, entry point, compile time, linked libraries, platform and SDK versions
- Security mitigations: ASLR, DEP, CFG (PE); PIE, NX, RELRO, canary, FORTIFY (ELF); PIE, canary, ARC, hardened runtime (Mach-O)
- Packer detection: UPX, Themida, VMProtect, ASPack, MPRESS, PECompact, Enigma, .NET obfuscators and more, by section names and byte signatures, plus heuristics (code entropy, import count, entry point placement)
- Authenticode: signer, issuer, validity, timestamp, and the file digest recomputed to show whether the file changed after signing
- Mach-O code signature: identifier, team ID, ad-hoc or developer, hardened runtime
- Toolchain hints: Go, Rust, Nim, PyInstaller, NSIS, Inno Setup, AutoIt, Electron, .NET, GCC

**Code**
- Function list from a full linear sweep of the code, plus `.pdata` (x64 PE) and `LC_FUNCTION_STARTS` (Mach-O)
- Cross-references: who calls a function, which code uses an import, which code reads a string
- Disassembly (x86, x64, ARM, Thumb, ARM64 via Capstone in WebAssembly, MIPS32 with its own decoder) with API names through the IAT, GOT and Mach-O stubs, inline strings, clickable branches
- Jump to main: skips the compiler's startup code and opens the program's own `main` (MSVC and MinGW startup, glibc `__libc_start_main`, Mach-O `LC_MAIN`, Go `main.main` even when stripped), or press `M`
- Decompiler for x86, x64, ARM64, ARM, Thumb and MIPS32: Ghidra's own decompiler engine compiled to WebAssembly, with C on one side and the matching assembly on the other. Click a line to see its instructions, click a function to open it, rename functions and variables with `N`
- 23,623 function prototypes, 45,745 COM methods and 15,559 types from Microsoft's own metadata and C library headers, so calls have named arguments, constants and structures
- .NET to C#: whole types with properties, loops, `switch`, `using`, `lock` and lambdas. Types can be saved together as one `.cs` file
- Emulator: run one function with your own arguments and see its result, the library calls it made and the memory it changed. The code is interpreted inside a worker, nothing runs on your computer
- Behaviour: more than 1,000 [capa](https://github.com/mandiant/capa-rules) rules matched against the code, each result linked to the line of C that does it and to the calls that lead there from the start of the program
- Library code: functions from the Microsoft C runtime and common libraries are named with FLIRT signatures and kept out of the way
- Call map: who calls a function and what it calls, with the known behaviours on it
- Control flow graph for any function: basic blocks with taken / not taken / loop edges, pan and zoom, `Space` to switch between the listing and the graph
- Your own function names and comments (`N`, `;`, `X` in the disassembly), saved in the browser per file hash

**Data**
- Entropy graph with section bands, sections with R/W/X flags
- Imports with heuristic tags (injection, anti-debug, network, crypto, persistence, ...) and call counts
- Strings (ASCII and UTF-16) with regex filter, categories, and a "referenced by code" filter
- Hidden text: strings built on the stack, strings hidden with a one-byte XOR key, and strings the program decodes itself, found by running its functions in the emulator
- PE resources: version info, manifest (requested execution level), the application icon, and embedded executables or archives
- Hex view that stays fast on large files

**Workflow**
- YARA: real libyara compiled to WebAssembly, with the `pe`, `elf` and `math` modules. Your rules are kept in the browser and run on every file you open
- Known malware families: 309 family rules and 931 abused certificates from [ReversingLabs](https://github.com/reversinglabs/reversinglabs-yara-rules), checked on every file
- Write a YARA rule from the open file, using its rarest strings and its most telling functions
- Compare two files: changed headers, sections, imports, exports and strings, and for native programs the functions that changed, with a diff in C and assembly
- Share link: the report is compressed into the URL fragment (`#r=...`), which browsers never send to a server. The file itself is never included
- Export the report as Markdown or JSON
- Command palette (`Ctrl+K` / `Cmd+K`): jump to any function, import, symbol, string, address or action
- Installable as an app, works offline. On Android, the installed app shows up in the share menu, so you can send a downloaded file straight to binkeep

## Command line and AI assistants

The same analysis without a browser. It needs [Node](https://nodejs.org) 22 or newer and nothing else:

```
git clone https://github.com/kano92-dir/binkeep
cd binkeep
node cli/binkeep.mjs info program.exe
node cli/binkeep.mjs decompile program.exe main
node cli/binkeep.mjs cs program.exe MyApp.Program
node cli/binkeep.mjs emulate program.exe 0x401000 --args '"text", 5'
node cli/binkeep.mjs help
```

`--json` gives results for scripts. `node cli/binkeep.mjs mcp` starts an [MCP](https://modelcontextprotocol.io) server, so an AI assistant can use the same tools. In most assistants the entry looks like this:

```json
{ "mcpServers": { "binkeep": { "command": "node", "args": ["/path/to/binkeep/cli/binkeep.mjs", "mcp"] } } }
```

The MCP tools only read files. They cannot write, run programs or use the network. They can read any file your user account can, so approve calls as you would for any other tool. Text inside an analysed file can try to give instructions to an assistant; the server marks it as data, but keep it in mind with hostile files.

## Host it yourself

It is a static site with no build step. GitHub Pages works as is: push the repository, then in Settings > Pages pick the `main` branch and the root folder.

## Run locally

```
python serve.py
```

Then open http://localhost:8765. Any static file server works, as long as it serves `.js` as `text/javascript` and `.wasm` as `application/wasm`.

No build step. Capstone (capstone-wasm 1.0.3), libyara (libyara-wasm 1.2.1) and the decompiler from Ghidra 12.2 are bundled in `vendor/`. The decompiler can be rebuilt from the official source with `tools/decompiler/build.py`, and `vendor/ghidra/manifest.json` lists the hash of every file.

Tests: `node --test test/*.test.mjs`. The data in `vendor/` is packed with the scripts in `tools/`.

`node test/netaudit.mjs file.dll` checks the structure of the C# made from a .NET file. In six libraries of the .NET Framework with 100,038 methods it finds no misplaced block, jump or variable, and 10 methods that cannot be converted because they use instructions C# has no words for.

On five Windows programs, the behaviour check gave 97 of the 98 results of the official capa, plus 8 it did not report.

## Compared with Binfera

See [binkeep vs Binfera](https://kano92-dir.github.io/binkeep/compare.html), with sources and the points where Binfera is ahead.

## Privacy

All analysis happens in the page. The only network requests are the app's own files, fonts included. The decompiler runs in a separate worker without network access, with time and memory limits. The workers that match malware families, name library code and rebuild C# drop network access before they read your file. The share link carries the report, not the file, and the part after `#` is never sent to any server.

## Limits

- Function discovery is a linear sweep: data inside code can be misread, and functions that are only reached through pointers may be missed
- The Authenticode certificate chain is not verified, only the file digest
- Decompiled C is a reconstruction: names, types and structures are guesses, and very large functions can hit the time limit
- In C#, async methods and iterators appear as the state machine the compiler made, and heavily obfuscated code stays hard to read
- The emulator simulates common library calls. Others return 0, so a function can take another path than it would for real
- No match with a malware family does not mean that a file is safe
- Behaviours and hidden text are found by pattern, so some are missed and some are wrong
- API tags are hints. Legitimate software uses every one of those APIs

## License

binkeep is MIT licensed, see [LICENSE](LICENSE).

Bundled third-party code, with license texts next to it in `vendor/`:
- [Capstone](https://www.capstone-engine.org) (BSD), via the [capstone-wasm](https://github.com/CzBiX/disasm-web) 1.0.3 build
- [libyara-wasm](https://github.com/artemisbot/libyara-wasm) 1.2.1 (ISC)
- [YARA](https://github.com/VirusTotal/yara) (BSD-3-Clause)
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra) decompiler and processor definitions (Apache-2.0)
- [capa rules](https://github.com/mandiant/capa-rules) and the FLIRT signatures of [capa](https://github.com/mandiant/capa) (Apache-2.0)
- Function and type data from [windows-rs](https://github.com/microsoft/windows-rs) (MIT or Apache-2.0), and C library declarations read from the headers that ship with [Zig](https://ziglang.org)
- [Malware family rules](https://github.com/reversinglabs/reversinglabs-yara-rules) of ReversingLabs (MIT)
- [Geist](https://github.com/vercel/geist-font) fonts (OFL-1.1), in `assets/fonts/`
