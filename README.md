<div align="center">

<img src="assets/icon-512.png" alt="" width="96" height="96">

# binkeep

**Reverse engineering in your browser.**

Drop an executable and read it as C or C#, see what it can do, and run single functions in an emulator.<br>
Free, open source, and your file never leaves your computer.

[![Release](https://img.shields.io/github/v/release/kano92-dir/binkeep?style=flat-square&label=release&color=white&labelColor=black)](https://github.com/kano92-dir/binkeep/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-white?style=flat-square&labelColor=black)](LICENSE)
[![Uploads: none](https://img.shields.io/badge/uploads-none-white?style=flat-square&labelColor=black)](#privacy-and-security)
[![Works offline](https://img.shields.io/badge/works-offline-white?style=flat-square&labelColor=black)](#privacy-and-security)
[![Stars](https://img.shields.io/github/stars/kano92-dir/binkeep?style=flat-square&color=white&labelColor=black)](https://github.com/kano92-dir/binkeep)

**[Open binkeep](https://kano92-dir.github.io/binkeep/)** &nbsp;·&nbsp; [Guide](https://kano92-dir.github.io/binkeep/guide.html) &nbsp;·&nbsp; [Command line](#command-line) &nbsp;·&nbsp; [AI assistants](#ai-assistants-mcp) &nbsp;·&nbsp; [Compared](#compared-with-other-tools)

</div>

[![The decompiler: an RC4 function as C on the left, its assembly on the right, with the selected line marked in both](assets/screenshots/decompiler.png)](https://kano92-dir.github.io/binkeep/)

## Why binkeep

- **Nothing to install.** Open the page, drop a file. No account, no upload, no queue.
- **Code first.** Ghidra's own decompiler engine, compiled to WebAssembly, turns native code into C. .NET programs come back as C#.
- **Answers, not only listings.** More than 1,000 rules name what the code can do, and each result opens the function that does it.
- **Private by construction.** The page's security policy blocks every request to another host. After the first visit it works without a connection.

It covers the first part of looking at an unknown binary: malware triage, CTF challenges, checking what a download really contains, or comparing two builds. It does not replace a full Ghidra or IDA project.

## A closer look

<table>
<tr>
<td width="50%" valign="top">
<a href="assets/screenshots/dotnet.png"><img src="assets/screenshots/dotnet.png" alt="A .NET program shown as C# source code, with its types in a list"></a>
<p><b>.NET back to C#.</b> Whole types with properties, loops, <code>using</code>, <code>lock</code> and lambdas. Save everything as one file, or switch to IL.</p>
</td>
<td width="50%" valign="top">
<a href="assets/screenshots/behaviour.png"><img src="assets/screenshots/behaviour.png" alt="Behaviours found in a program, with ATT&amp;CK ids and the functions that contain them"></a>
<p><b>Behaviours.</b> What the code can do, with ATT&amp;CK ids, the evidence, and the path of calls that leads there.</p>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<a href="assets/screenshots/graph.png"><img src="assets/screenshots/graph.png" alt="Control flow graph of a function with coloured branches and a minimap"></a>
<p><b>Control flow graph.</b> Basic blocks with taken, not taken and loop edges. <kbd>Space</kbd> switches to the listing.</p>
</td>
<td width="50%" valign="top">
<a href="assets/screenshots/callmap.png"><img src="assets/screenshots/callmap.png" alt="Call map around the main function, with known behaviours written on the functions"></a>
<p><b>Call map.</b> Who calls a function and what it calls, with the known behaviours written on it.</p>
</td>
</tr>
</table>

## What it opens

| Kind | Supported |
| --- | --- |
| **Windows** | PE32 and PE32+, with resources, version info, manifest and Authenticode |
| **Linux** | ELF32 and ELF64, either byte order |
| **macOS, iOS** | Mach-O 32 and 64 bit, universal binaries |
| **.NET** | Assemblies as C# or IL, references, P/Invoke, resources, obfuscator detection |
| **Android** | APK and DEX: manifest, permissions, components, classes, signing scheme, native libraries |
| **Archives** | ZIP and 7z, also with a password. The usual sample passwords are tried first |
| **Packed programs** | UPX is unpacked in the page and checked against its stored checksums. PyInstaller contents are listed and can be opened |
| **Raw machine code** | Shellcode and memory dumps as x86, x64, ARM64, ARM, Thumb or MIPS32 |
| **Anything else** | Hex, strings, entropy and YARA |

Files can be up to 512 MB.

## Features

### Code

| Feature | Details |
| --- | --- |
| **Decompiler to C** | x86, x64, ARM64, ARM, Thumb and MIPS32. C next to its assembly, linked line by line. Functions and variables can be renamed |
| **Types** | 23,623 function prototypes, 45,745 COM methods and 15,559 types, so calls show named arguments, constants and structures |
| **Emulator** | Runs one function with your own arguments and shows its result, library calls and changed memory. The code is interpreted, nothing runs on your computer |
| **Library code** | Functions of the Microsoft C runtime and common libraries are named with FLIRT signatures and kept out of the way |
| **Jump to main** | Skips the compiler's startup code. Works for MSVC, MinGW, glibc, Mach-O and Go, even when a Go program is stripped |
| **Cross-references** | Who calls a function, which code uses an import, which code reads a string |
| **Your notes** | Names and comments are kept in your browser for each file |

### Triage

| Feature | Details |
| --- | --- |
| **Behaviours** | More than 1,000 [capa](https://github.com/mandiant/capa-rules) rules, mapped to MITRE ATT&CK |
| **Malware families** | 309 family rules and 931 abused certificates from [ReversingLabs](https://github.com/reversinglabs/reversinglabs-yara-rules), checked on every file |
| **YARA** | The real libyara with the `pe`, `elf` and `math` modules. Run your own rules, or let binkeep write one from the open file |
| **Hidden text** | Strings built on the stack, XOR strings, and strings the program decodes itself, found by running its functions in the emulator |
| **Packers** | UPX, Themida, VMProtect, ASPack, MPRESS, .NET obfuscators and more, by signature and by entropy |
| **Signatures** | Authenticode signer, issuer and timestamp, with the digest computed again to show later changes. Mach-O code signatures |
| **Mitigations** | ASLR, DEP, CFG, PIE, NX, RELRO, stack canary, FORTIFY, hardened runtime |

### Workflow

| Feature | Details |
| --- | --- |
| **Compare two builds** | Headers, sections, imports and strings, plus a function by function diff in C and assembly |
| **Share a report** | The report is packed into the link itself. The file is never part of it |
| **Export** | Markdown or JSON |
| **Install as an app** | Works offline. On Android it appears in the share menu |

<details>
<summary><b>Keyboard shortcuts</b></summary>

<br>

| Key | Action |
| --- | --- |
| <kbd>Ctrl</kbd> + <kbd>K</kbd> or <kbd>/</kbd> | Search functions, imports, strings, addresses and actions |
| <kbd>G</kbd> | Go to an address |
| <kbd>Space</kbd> | Switch between listing and graph |
| <kbd>M</kbd> | Jump to `main` |
| <kbd>N</kbd> | Rename |
| <kbd>;</kbd> | Comment |
| <kbd>X</kbd> | Cross-references |

</details>

## Command line

The same analysis in a terminal. It needs [Node](https://nodejs.org) 22 or newer and nothing else.

```sh
git clone https://github.com/kano92-dir/binkeep
cd binkeep
node cli/binkeep.mjs info program.exe
```

| Command | What it does |
| --- | --- |
| `info program.exe` | Format, hashes, sections, imports, protections and signature |
| `decompile program.exe main` | One function as C |
| `cs program.exe MyApp.Program` | One .NET type as C# |
| `behaviours program.exe` | What the code can do, and where |
| `families program.exe` | Known malware families and abused certificates |
| `hidden program.exe` | Text that a plain search misses |
| `emulate program.exe 0x401000 --args '"text", 5'` | Runs one function in the emulator |
| `compare old.exe new.exe` | Functions that changed between two builds |

`node cli/binkeep.mjs help` lists the rest. Add `--json` for scripts.

## AI assistants (MCP)

`node cli/binkeep.mjs mcp` starts a [Model Context Protocol](https://modelcontextprotocol.io) server, so an assistant can use the same tools. In most assistants the entry looks like this:

```json
{
  "mcpServers": {
    "binkeep": {
      "command": "node",
      "args": ["/path/to/binkeep/cli/binkeep.mjs", "mcp"]
    }
  }
}
```

> [!NOTE]
> The tools only read files. They cannot write, run programs or use the network. They can read any file your user account can, and text inside a hostile file may try to give instructions to an assistant. binkeep marks such text as data, but review calls as you would for any other tool.

## Privacy and security

```mermaid
flowchart LR
    F([Your file]) --> P
    subgraph B [Your browser tab]
        P[Page: parsers, views, notes] <--> D[Decompiler and emulator worker]
        P <--> N[.NET to C# worker]
        P <--> Y[Family rules and library name workers]
    end
    P -. blocked .-x W([Other hosts])
```

- **No uploads.** The only requests are for the app's own files, fonts included. There are no analytics.
- **Strict policy.** The Content-Security-Policy allows no inline script, no `eval` and no connection to another host.
- **Isolated engines.** The decompiler runs in a worker without network access, with time and memory limits, and its files are checked against known hashes first. The other workers drop network access before they analyse a file.
- **Untrusted input.** Everything read from a file is treated as hostile and escaped before it is shown. Tests cover crafted resources and crafted share links.
- **Share links** carry the report in the part after `#`, which browsers do not send to a server.
- **Hash lookups** on VirusTotal and similar sites send only the hash, and only when you click.

Found a security problem? Please open an [issue](https://github.com/kano92-dir/binkeep/issues) that says so, without the details, and we will find a private way to share them.

## Compared with other tools

| | **binkeep** | Binfera | Ghidra | IDA Free | Binary Ninja Free | Dogbolt |
|---|---|---|---|---|---|---|
| **Setup** | None, it is a page | None, it is a page | 543 MB archive and JDK 25 | Desktop app with a license | Desktop app | None, it is a page |
| **Your file** | Stays in the tab | Stays in the page | Stays on your computer | The decompiler runs in the cloud | Stays on your computer | Uploaded and kept |
| **C code from** | x86, x64, ARM, Thumb, ARM64, MIPS32 | Same six processors | These and dozens more | x86, x64 | x86, x64, ARM, Thumb, ARM64 | Depends on the engine, 13 of them |
| **.NET to C#** | Yes | IL only | No | No | No | No |
| **Behaviours and malware families** | Yes | Yes | No | No | No | No |
| **YARA engine** | Yes | No | Scripts that use your own YARA | No | No | No |
| **Debugger** | No, an emulator for single functions | Emulator in terminal and MCP | Yes | Yes, local | Yes | No |
| **Scripts and extensions** | No, but command line and MCP | Python package | Java and Python | C++ SDK | No, but MCP | No |
| **Commercial use** | Yes, MIT | Yes, open source | Yes, Apache-2.0 | No | No | Not stated |

Ghidra, IDA and Binary Ninja are full workbenches for long projects. binkeep is for the first look, and for reading a program without setting anything up. Pick a tool on the [start page](https://kano92-dir.github.io/binkeep/#duel) to see it next to binkeep.

<details>
<summary><b>Sources, and how the speed was measured</b></summary>

<br>

Read on December 23, 2026 from the makers' own pages: [Binfera](https://github.com/Karib0u/binfera/tree/f138bed4de5b5b5f107738a8d75e141501dbf7cc) (README, roadmap, documentation, source code and the requests of its website), [Ghidra](https://github.com/NationalSecurityAgency/ghidra) (README, source tree and release 12.2), [IDA Free](https://hex-rays.com/ida-free), Binary Ninja [Free](https://binary.ninja/free/) and [editions](https://binary.ninja/purchase/), [Dogbolt](https://dogbolt.org/) and its [FAQ](https://dogbolt.org/faq). "No" means the feature is not part of the tool as it comes, or was not found. Plugins can add some of them, for example capa for Ghidra. The start page counts features, and features do not all weigh the same.

Time from choosing a file to seeing the number of functions:

| File | binkeep | Binfera | Functions found | Until behaviours |
| --- | --- | --- | --- | --- |
| notepad.exe | 222 ms | 2,151 ms | 453 / 525 | 2.0 s / 2.3 s |
| cmd.exe | 262 ms | 2,385 ms | 857 / 838 | 5.4 s / 2.8 s |
| kernel32.dll | 644 ms | 4,228 ms | 2,643 / 2,681 | 5.9 s / 4.9 s |
| whoami.exe | 123 ms | 1,672 ms | 205 / 229 | 3.2 s / 1.8 s |
| git-wrapper.exe | 90 ms | 1,379 ms | 97 / 137 | 1.4 s / 1.7 s |
| moz-uninstall.exe | 101 ms | 1,612 ms | 93 / 103 | 3.8 s / 1.7 s |

In the last two columns binkeep is first. Binfera finds more functions in five of the six files and shows behaviours sooner in four. Each figure is the median of at least three runs in one Chromium browser on a Ryzen 9 7900X3D with Windows 11, with the engines already in the cache. Binfera 1.3.0 ran from binfera.io, binkeep 2.0 from a local server.

binkeep is not connected to any of these tools or their makers. Something wrong or out of date? Please [open an issue](https://github.com/kano92-dir/binkeep/issues).

</details>

## How well it works

| Check | Result |
| --- | --- |
| .NET to C# on six .NET Framework libraries | 100,028 of 100,038 methods. The other 10 use instructions C# has no words for |
| Behaviours on five Windows programs, against the official capa | 97 of its 98 results, plus 8 it did not report |
| Function list on six Windows programs, against Binfera 1.3.0 | A median of 11 times sooner |

The speed figures for each file are under [Compared with other tools](#compared-with-other-tools).

### Limits

- Decompiled C is a reconstruction. Names, types and structures are guesses, and very large functions can hit the time limit.
- Functions that are only reached through pointers may be missed, and data inside code can be misread.
- In C#, async methods and iterators appear as the state machine the compiler made.
- The emulator simulates common library calls. Others return 0, so a function can take another path than it would for real.
- Behaviours and hidden text are found by pattern: some are missed and some are wrong. No match with a malware family does not mean that a file is safe.
- The Authenticode certificate chain is not verified, only the file digest.

## Development

There is no build step and there are no packages to install.

```sh
python serve.py                  # then open http://localhost:8765
node --test test/*.test.mjs      # run the tests
```

Any static file server works, as long as it serves `.js` as `text/javascript` and `.wasm` as `application/wasm`. To host your own copy on GitHub Pages, fork the repository and pick the `main` branch and the root folder in Settings, Pages.

| Folder | Content |
| --- | --- |
| `js/` | The app: parsers, disassembly views, decompiler client, .NET, behaviours |
| `cli/` | Command line tool and MCP server, built on the same modules |
| `vendor/` | Bundled engines, rules and type data, each with its license |
| `tools/` | Scripts that rebuild `vendor/` from the official sources |
| `test/` | Tests and small sample programs with their source |

The [decompiler design notes](docs/decompiler.md) describe how the engine is built and isolated. `vendor/ghidra/manifest.json` lists the exact Ghidra commit and the hash of every file.

Bug reports are most useful with the file format, the processor, and a hash or a small sample that can be shared. Please do not attach live malware to an issue.

## Credits

binkeep stands on the work of these projects:

| Project | Used for | License |
| --- | --- | --- |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) 12.2 | Decompiler engine, processor definitions | Apache-2.0 |
| [Capstone](https://www.capstone-engine.org), as [capstone-wasm](https://github.com/CzBiX/disasm-web) 1.0.3 | Disassembly | BSD |
| [YARA](https://github.com/VirusTotal/yara), as [libyara-wasm](https://github.com/artemisbot/libyara-wasm) 1.2.1 | Rule matching | BSD-3-Clause, ISC |
| [capa](https://github.com/mandiant/capa) and [capa rules](https://github.com/mandiant/capa-rules) | Behaviours, FLIRT signatures | Apache-2.0 |
| [ReversingLabs YARA rules](https://github.com/reversinglabs/reversinglabs-yara-rules) | Malware families, certificates | MIT |
| [windows-rs](https://github.com/microsoft/windows-rs) | Windows functions and types | MIT or Apache-2.0 |
| C library headers shipped with [Zig](https://ziglang.org) | C function declarations | Declarations only |

## License

[MIT](LICENSE). Bundled third-party parts keep their own licenses, found next to them in `vendor/`.
