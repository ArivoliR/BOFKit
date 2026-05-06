# BOFKit — Complete Documentation

**BOFKit: Enhanced BOF Execution and Analysis Toolkit**
*Advanced Cross-Platform Loader for Modern C2 Frameworks*

> CS6570 · Secure Systems Engineering · Arivoli Ramamoorthy & N. Pranav Krishna

---

## Table of Contents

1. [Background — What is a BOF?](#1-background--what-is-a-bof)
2. [What BOFKit Is and Why It Exists](#2-what-bofkit-is-and-why-it-exists)
3. [Repository Layout](#3-repository-layout)
4. [Prerequisites](#4-prerequisites)
5. [Building the Tools](#5-building-the-tools)
6. [Tool Reference](#6-tool-reference)
   - 6.1 [bofkit-compat — Pre-Execution Compatibility Auditor](#61-bofkit-compat--pre-execution-compatibility-auditor)
   - 6.2 [bofkit-dump — COFF Relocation Diagnostics](#62-bofkit-dump--coff-relocation-diagnostics)
   - 6.3 [bofkit-loader — Cross-Platform COFF Loader](#63-bofkit-loader--cross-platform-coff-loader)
   - 6.4 [bofkit-ssn — Syscall Number Extractor](#64-bofkit-ssn--syscall-number-extractor)
   - 6.5 [bofkit-homomorphic — Zero-Knowledge BOF Demo](#65-bofkit-homomorphic--zero-knowledge-bof-demo)
7. [End-to-End Workflow](#7-end-to-end-workflow)
8. [Architecture Internals](#8-architecture-internals)
   - 8.1 [COFF File Format Primer](#81-coff-file-format-primer)
   - 8.2 [Relocation Engine](#82-relocation-engine)
   - 8.3 [Windows–Linux ABI Bridge](#83-windowslinux-abi-bridge)
   - 8.4 [GOT-Based External Symbol Resolution](#84-got-based-external-symbol-resolution)
   - 8.5 [Paillier Homomorphic Cryptosystem](#85-paillier-homomorphic-cryptosystem)
9. [Supported Beacon APIs](#9-supported-beacon-apis)
10. [Comparison with Existing Loaders](#10-comparison-with-existing-loaders)
11. [Troubleshooting](#11-troubleshooting)
12. [Glossary](#12-glossary)

---

## 1. Background — What is a BOF?

A **Beacon Object File (BOF)** is a position-independent Windows x64 COFF
(Common Object File Format) object — the same kind of file a C compiler
produces before linking. BOFs were popularised by Cobalt Strike as a way to
run short-lived capability inside a Beacon process without spawning a new
process or writing a DLL to disk.

Key properties of a BOF:

| Property | Detail |
|----------|--------|
| File format | Windows x64 COFF (`.o` / `.obj`) |
| Machine type | `IMAGE_FILE_MACHINE_AMD64` (0x8664) |
| Entry point | An exported C function named **`go`** |
| Signature | `void go(char *args, int len)` |
| API surface | Calls Cobalt Strike's **Beacon API** (`BeaconPrintf`, etc.) |
| Relocations | Uses `ADDR64`, `REL32`, `ADDR32NB` relocation types |

Because a BOF is an unlinked object file it contains **relocations** —
placeholder references that must be patched at load time with real runtime
addresses. Handling these relocations correctly is the central challenge
of any BOF loader.

The Cobalt Strike Community Kit contains 200+ ready-made BOFs for
enumeration, credential access, and lateral movement. BOFKit lets you use
this entire catalog from **any C2 framework on any platform**.

---

## 2. What BOFKit Is and Why It Exists

BOFKit is a **zero-dependency, pure-C toolkit** that solves three problems
that existing loaders leave unaddressed:

### Problem 1 — Existing loaders are Windows-only

Sliver's built-in loader is tightly coupled to a Go runtime. `bof-launcher`
requires a Zig toolchain. Neither runs on Linux. Modern red-team operations
frequently start from a Linux foothold (cloud VM, CI runner, container)
with no Windows host available.

**BOFKit runs Windows x64 BOFs natively on Linux.**

### Problem 2 — No pre-execution analysis

Every existing loader attempts execution blindly. If a BOF references a
symbol the loader cannot resolve, it either crashes or silently no-ops.
There is no way to know in advance whether a BOF will work.

**BOFKit's compatibility auditor (`bofkit-compat`) gives you a verdict
_before_ you run anything.**

### Problem 3 — No diagnostic tooling

When a BOF fails, operators have no visibility into why — which relocations
exist, which symbols are external, how sections are laid out.

**BOFKit's dump tool (`bofkit-dump`) exposes this information in a human-
readable format.**

Additionally, BOFKit adds two research-grade components:

- **`bofkit-ssn`** — parse `ntdll.dll` on disk to extract syscall numbers
  and detect EDR hooks, enabling version-independent indirect syscalls.
- **`bofkit-homomorphic`** — Paillier-based homomorphic encryption so that
  BOF results can be aggregated without the C2 server ever seeing plaintext.

---

## 3. Repository Layout

```
src/
├── bof_compat.c          # bofkit-compat  source  (~290 lines)
├── coff_reloc_dump.c     # bofkit-dump    source  (~273 lines)
├── coff_loader.c         # bofkit-loader  source  (~589 lines)
├── ssn_resolver.c        # bofkit-ssn     source  (~392 lines)
├── homomorphic_bof.c     # bofkit-homomorphic source (~407 lines)
├── bof_compat            # compiled binary
├── coff_reloc_dump       # compiled binary
├── coff_loader           # compiled binary
├── ssn_resolver          # compiled binary
├── homomorphic_bof       # compiled binary
└── demo.o                # pre-compiled Windows x64 BOF for testing
```

All five `.c` files are completely self-contained. Each one compiles to a
standalone binary with a single `gcc` command and zero external libraries.

---

## 4. Prerequisites

### To run the pre-compiled binaries

```
Linux x86-64 host
glibc 2.17+  (any modern distro: Ubuntu 20+, Arch, Fedora 35+, etc.)
```

That is all. The binaries in `src/` are ready to use immediately.

### To recompile from source

```
gcc  (any version supporting C11 and __attribute__((ms_abi)))
     Tested: GCC 10, 11, 12, 13, 14
make (optional, for convenience — each file compiles with one command)
```

### To compile new BOFs for testing

```
x86_64-w64-mingw32-gcc   (MinGW-w64 cross-compiler)

Ubuntu/Debian:  sudo apt install mingw-w64
Arch:           sudo pacman -S mingw-w64-gcc
Fedora:         sudo dnf install mingw64-gcc
```

### To use bofkit-ssn

```
A copy of ntdll.dll from the target Windows version.
This can be obtained from:
  - A Windows VM  (C:\Windows\System32\ntdll.dll)
  - A Wine installation (~/.wine/drive_c/windows/system32/ntdll.dll)
  - A prior implant on the target (download the file)
```

---

## 5. Building the Tools

Each tool is a single `.c` file. Compile them individually:

```bash
# bofkit-compat
gcc -O2 -std=c11 -Wall -o bof_compat      src/bof_compat.c

# bofkit-dump
gcc -O2 -std=c11 -Wall -o coff_reloc_dump src/coff_reloc_dump.c

# bofkit-loader
gcc -O2 -std=c11 -Wall -o coff_loader     src/coff_loader.c

# bofkit-ssn
gcc -O2 -std=c11 -Wall -o ssn_resolver    src/ssn_resolver.c

# bofkit-homomorphic
gcc -O2 -std=c11 -Wall -o homomorphic_bof src/homomorphic_bof.c
```

Or build all at once:

```bash
for f in bof_compat coff_reloc_dump coff_loader ssn_resolver homomorphic_bof; do
    gcc -O2 -std=c11 -Wall -o src/$f src/${f}.c && echo "OK: $f"
done
```

To compile a test BOF (requires MinGW):

```bash
x86_64-w64-mingw32-gcc -c my_bof.c -o my_bof.o
```

---

## 6. Tool Reference

---

### 6.1 bofkit-compat — Pre-Execution Compatibility Auditor

**Binary:** `src/bof_compat`
**Source:** `src/bof_compat.c`

#### What it does

Statically analyses a COFF object file and classifies every external symbol
the BOF references. It then issues a **verdict** telling you exactly what
will happen if you try to load this BOF with `bofkit-loader`.

No code is executed. This is pure static analysis.

#### Usage

```
./bof_compat <bof.o>
```

#### Symbol classification

| Status | Meaning |
|--------|---------|
| `[ OK ]` | Beacon API call — fully implemented by bofkit-loader |
| `[STUB]` | `DLL$Func` import (e.g. `KERNEL32$GetUserName`) — resolved to a no-op stub on Linux |
| `[ ERR]` | Unknown symbol — **will fail to resolve**, BOF will not run correctly |

#### Verdict meanings

| Verdict | What it means | Action |
|---------|--------------|--------|
| `FULLY LOADABLE` | All externals are Beacon API | Safe to run |
| `LOADS WITH STUBS` | Has `DLL$Func` calls | Runs, but Windows API calls are no-ops |
| `FULLY SELF-CONTAINED` | No external symbols at all | Safe to run |
| `WILL FAIL` | Has unresolved symbols | Do not run — identify which ERR symbols need adding to loader |

#### Example

```bash
$ ./bof_compat demo.o
```

```
BOF Compatibility Report
========================
File   : demo.o
Sections: 4   Symbols: 31

External symbols (4 unique):
  Status Refs   Symbol                                    Notes
  ------ ----   ------                                    -----
  [ OK ] 4      __imp_BeaconPrintf                        Beacon API -- supported
  [ OK ] 2      __imp_BeaconDataParse                     Beacon API -- supported
  [STUB] 1      KERNEL32$GetUserName                      DLL$Func   -- no-op stub
  [ ERR] 2      NtUnmapViewOfSection                      UNKNOWN    -- will fail

Relocation types used:
  ADDR64   : 6
  REL32    : 18
  ADDR32NB : 3  (exception tables -- skipped at runtime)

Summary : 2 OK, 1 stubbed, 1 unresolved
Verdict : WILL FAIL  -- 1 unresolved symbol(s) must be added to loader
```

#### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Fully loadable (OK or with stubs) |
| `2` | Unresolved symbols present |

This lets you use it in shell scripts:

```bash
./bof_compat my_bof.o && ./coff_loader my_bof.o || echo "BOF will not load cleanly"
```

---

### 6.2 bofkit-dump — COFF Relocation Diagnostics

**Binary:** `src/coff_reloc_dump`
**Source:** `src/coff_reloc_dump.c`

#### What it does

Parses a COFF object and prints the **relocation table** — the list of
addresses in the binary that need to be patched at load time. Specifically
focuses on `ADDR64` relocations, which are the most common cause of BOF
failures in loaders that do not handle them.

Use this when a BOF crashes and you want to understand its internal
structure.

#### Usage

```
./coff_reloc_dump [OPTIONS] <bof.o>

Options:
  -a, --all-sections    Scan all sections (default: .text only)
```

#### Example — inspect .text only (default)

```bash
$ ./coff_reloc_dump demo.o
```

```
COFF x64 object -- 4 section(s), 31 symbol(s)

Section [0]: .text  (312 bytes, 24 relocation(s))

  IMAGE_REL_AMD64_ADDR64 relocations:
  Offset      SymIdx    Type      Symbol
  ------      ------    ------    ------
  0x00000023  5         ADDR64    .rdata
  0x0000003b  7         ADDR64    .rdata

  Total ADDR64 relocations: 2 / 24
```

#### Example — inspect all sections

```bash
$ ./coff_reloc_dump -a demo.o
```

```
COFF x64 object -- 4 section(s), 31 symbol(s)

Section [0]: .text    (312 bytes, 24 relocation(s))
  ...
Section [1]: .rdata   (64 bytes, 0 relocation(s))
  (no relocations)
Section [2]: .pdata   (24 bytes, 6 relocation(s))
  ...
Section [3]: .xdata   (20 bytes, 0 relocation(s))
  (no relocations)
```

#### What to look for

- **`ADDR64` into `.rdata`** — the BOF uses a constant string pointer or
  global variable. The loader must handle `ADDR64` or this will be a null
  pointer at runtime.
- **Many `REL32` relocations** — normal function calls; expected in any BOF.
- **`ADDR32NB` in `.pdata`** — exception table entries; these are safe to
  skip (bofkit-loader skips them by design).

---

### 6.3 bofkit-loader — Cross-Platform COFF Loader

**Binary:** `src/coff_loader`
**Source:** `src/coff_loader.c`

#### What it does

Loads and executes a Windows x64 COFF BOF natively on Linux. It:

1. Reads the COFF file into memory.
2. Maps all sections into a single `mmap`'d executable region.
3. Resolves all external symbols (Beacon API → stub functions, `DLL$Func` → no-op).
4. Applies all relocations (`ADDR64`, `REL32`, `ADDR32NB`).
5. Finds the `go` entry point symbol.
6. Calls `go(args, len)` using the Windows x64 calling convention.
7. Prints all `BeaconPrintf` / `BeaconOutput` output to `stdout`.

#### Usage

```
./coff_loader <bof.o> [arg_string]
```

| Argument | Required | Description |
|----------|----------|-------------|
| `bof.o` | Yes | Path to the Windows x64 COFF object file |
| `arg_string` | No | Argument string passed to `go(args, len)` |

#### Example — no arguments

```bash
$ ./coff_loader demo.o
```

```
  [stub] DLL$Func   : KERNEL32$GetUserName

[loader] demo.o — go() @ 0x7f8b2c001000

Hello from the BOF!
Current user: (stub returned NULL)

[loader] exited cleanly.
```

#### Example — with arguments

```bash
$ ./coff_loader demo.o "some argument string"
```

#### Understanding the output

- Lines beginning with `[stub]` are printed to stderr and show external
  symbols that were resolved to no-op stubs. This is informational only.
- The `[loader]` lines are printed by bofkit-loader itself (address of
  `go`, and confirmation of clean exit).
- Everything else is output from the BOF's `BeaconPrintf` / `BeaconOutput`
  calls, printed to stdout.

#### Error messages and what they mean

| Message | Cause | Fix |
|---------|-------|-----|
| `not AMD64 COFF` | File is not a Windows x64 object | Recompile with `x86_64-w64-mingw32-gcc` |
| `'go' entry point not found` | BOF entry function is not named `go` or not exported | Ensure your BOF has `void go(char *args, int len)` with external linkage |
| `too many external symbols` | More than 128 unique externals | Unlikely in practice; increase `MAX_EXT` in source |
| `mmap: Permission denied` | `PROT_EXEC` denied (hardened kernel) | Check `/proc/sys/vm/mmap_min_addr`, SELinux, or AppArmor |

#### Limitations on Linux

Because we are on Linux, any BOF code that calls Windows API functions will
hit a no-op stub. The loader is designed for BOFs that:

- Use only Beacon API calls (`BeaconPrintf`, `BeaconDataParse`, etc.)
- Treat Windows API calls as optional (check return values)
- Are being **tested / developed** and need their logic verified before
  Windows deployment

For BOFs that critically depend on Windows APIs, use bofkit-compat first
to understand which calls will stub.

---

### 6.4 bofkit-ssn — Syscall Number Extractor

**Binary:** `src/ssn_resolver`
**Source:** `src/ssn_resolver.c`

#### What it does

Parses a Windows `ntdll.dll` PE file **on disk** (no Wine, no Windows
runtime required) and extracts System Service Numbers (SSNs) for every
`Nt`-prefixed and `Zw`-prefixed export. It also detects whether any
functions have been patched with an EDR hook (`jmp` instruction replacing
the standard stub prologue).

This is useful for building indirect-syscall payloads that do not hard-code
SSNs and are therefore version-independent.

#### Usage

```
./ssn_resolver <ntdll.dll>
```

#### Example

```bash
$ ./ssn_resolver /path/to/ntdll.dll
```

```
PE file  : /path/to/ntdll.dll
DLL name : ntdll.dll
Arch     : x64
Exports  : 2387 named, 2394 total

SSN     RVA       Status  Function
-----   --------  ------  --------
0x0000  0x09a2c0  clean   NtAccessCheck
0x0001  0x09a480  clean   NtWorkerFactoryWorkerReady
0x0002  0x09a640  clean   NtAcceptConnectPort
...
  ????  0x09b120  HOOKED  NtCreateFile
  ????  0x09d880  HOOKED  NtOpenProcess
...
0x01c0  0x0a1200  clean   ZwYieldExecution

-------- Summary --------
Total Nt/Zw exports : 463
Resolved SSNs       : 461
Hooked (EDR detour) : 2
```

#### How SSN extraction works

Each NT function in a clean (unhooked) `ntdll.dll` begins with a standard
stub:

```
4c 8b d1        mov r10, rcx
b8 XX XX XX XX  mov eax, <SSN>
0f 05           syscall
c3              ret
```

The tool reads the first 8 bytes of each `Nt`/`Zw` function and extracts
the 4-byte value after `b8` as the SSN. If instead the first byte is `e9`
(a `jmp`), an EDR has placed a detour there — the function is marked
`HOOKED`.

#### Supported stub variants

| Pattern | Interpretation |
|---------|---------------|
| `4c 8b d1 b8 [SSN]` | Standard Windows x64 clean stub |
| `49 89 ca b8 [SSN]` | Alternate encoding (some GAS builds) |
| `b8 [SSN]` | Compact stub (some NT versions) |
| `e9 ...` | EDR hook — JMP detour detected |

#### Practical use

```bash
# 1. Copy ntdll.dll from a target or VM
scp user@windows-host:'C:/Windows/System32/ntdll.dll' ./ntdll.dll

# 2. Extract all clean SSNs and look for hooked functions
./ssn_resolver ntdll.dll

# 3. Find a specific function's SSN
./ssn_resolver ntdll.dll | grep NtCreateFile
```

---

### 6.5 bofkit-homomorphic — Zero-Knowledge BOF Demo

**Binary:** `src/homomorphic_bof`
**Source:** `src/homomorphic_bof.c`

#### What it does

Demonstrates **Paillier homomorphic encryption** applied to BOF-style
reconnaissance operations. The key property: aggregation operations
(counting, summation) are performed entirely on **ciphertext**. The C2
server never sees plaintext data; only the operator (holding the private
key) can read results.

#### Usage

```
./homomorphic_bof [MODE]
```

| Mode | Description |
|------|-------------|
| *(no argument)* | Run all four demos in sequence |
| `arithmetic` | Encrypted add, subtract, scalar multiply |
| `files` | Count sensitive files without revealing paths |
| `registry` | Histogram over registry values without revealing keys |
| `ports` | Aggregate port scan results without revealing target details |

#### Example — all demos

```bash
$ ./homomorphic_bof
```

```
Homomorphic BOF demo
====================
Run a few toy operations over encrypted values

[Setup] Generating Paillier keypair...
[Setup] Public key (n=3233, g=3234) shared with C2
[Setup] Private key (λ=780, μ=2026) stays with client

=== Homomorphic Arithmetic Demo ===
Showing encrypted addition, subtraction, and scalar multiplication

  Encrypting: a=15, b=23, scalar k=3
  [HE] Performing encrypted operations...
  [Client] Decrypted a + b = 38 (expected 38)
  [Client] Decrypted a - b = 3225 (expected 3225 mod n)
  [Client] Decrypted k * a = 45 (expected 45)

=== Homomorphic File Reconnaissance ===
Scenario: Count sensitive files without revealing paths to C2

  [HE] Computing file count over 5 encrypted paths...
  [HE]   Processing encrypted path 0...
  [HE]   Processing encrypted path 1...
  ...
  [HE] Encrypted computation complete
  [Client] Decrypted result: 3 files found
  [C2] Only saw encrypted intermediate values

=== Homomorphic Registry Analysis ===
...

=== Homomorphic Port Scan Summary ===
...

Summary:
- The server only handled ciphertexts in this demo
- Final values were recovered with the private key
```

#### Example — single mode

```bash
$ ./homomorphic_bof arithmetic
$ ./homomorphic_bof files
$ ./homomorphic_bof registry
$ ./homomorphic_bof ports
```

#### Security model

```
┌─────────────────────────────────────────────────────┐
│  Client (operator)          C2 Server               │
│                                                      │
│  Public key ──────────────► shared                  │
│  Private key ──── kept local, never transmitted      │
│                                                      │
│  Encrypt data ──────────────► receives ciphertext   │
│                                ↓                     │
│                             homomorphic operations   │
│                             on ciphertext            │
│                                ↓                     │
│  Decrypt result ◄────────── encrypted result        │
│                                                      │
│  C2 sees: only ciphertexts, never plaintext values  │
└─────────────────────────────────────────────────────┘
```

---

## 7. End-to-End Workflow

This section shows the complete BOFKit workflow from zero to executing a BOF.

### Step 0 — Start with a BOF object file

Either compile your own:

```bash
# Write a simple BOF
cat > hello.c << 'EOF'
#include "beacon.h"
void go(char *args, int len) {
    BeaconPrintf(0, "Hello from BOF! args=%s\n", args ? args : "(none)");
}
EOF

# Compile it (cross-compile to Windows x64)
x86_64-w64-mingw32-gcc -c hello.c -o hello.o
```

Or use the included `demo.o`:

```bash
ls src/demo.o   # pre-compiled, ready to use
```

### Step 1 — Audit the BOF (always do this first)

```bash
./src/bof_compat src/demo.o
```

Read the verdict line at the bottom:

- `FULLY LOADABLE` or `LOADS WITH STUBS` → proceed to step 2
- `WILL FAIL` → the BOF references unknown symbols; running it will not
  work correctly. Check which `[ERR]` symbols appear and decide whether
  you can live without them.

### Step 2 — Inspect relocations (optional, for debugging)

```bash
./src/coff_reloc_dump src/demo.o
# or to see all sections:
./src/coff_reloc_dump -a src/demo.o
```

This confirms the BOF uses `ADDR64` relocations (absolute pointer patching)
and shows which symbols they reference. If `ADDR64` relocations are present
and the loader does not handle them, the BOF will segfault.

### Step 3 — Execute the BOF

```bash
./src/coff_loader src/demo.o
```

With arguments:

```bash
./src/coff_loader src/demo.o "argument_string_here"
```

BOF output appears on stdout. Loader diagnostics (stubs, entry point
address) appear on stderr, so you can separate them if needed:

```bash
./src/coff_loader src/demo.o 2>/dev/null    # suppress stub warnings
./src/coff_loader src/demo.o 2>&1 | tee log.txt   # capture everything
```

### Step 4 — (Optional) Extract SSNs from ntdll

If you have a copy of `ntdll.dll` from the target:

```bash
./src/ssn_resolver /path/to/ntdll.dll | tee ssn_table.txt
./src/ssn_resolver /path/to/ntdll.dll | grep HOOKED   # check for EDR hooks
./src/ssn_resolver /path/to/ntdll.dll | grep NtCreateFile  # find specific SSN
```

### Step 5 — (Optional) Homomorphic demo

```bash
./src/homomorphic_bof               # all scenarios
./src/homomorphic_bof arithmetic    # just the math demo
```

### Full pipeline as a one-liner

```bash
BOF=src/demo.o; \
./src/bof_compat $BOF && \
./src/coff_reloc_dump $BOF && \
./src/coff_loader $BOF
```

---

## 8. Architecture Internals

This section explains how the tools work internally. Skip it if you only
need to use the tools.

### 8.1 COFF File Format Primer

A COFF object file has the following layout on disk:

```
┌──────────────────────────┐  ← offset 0
│  COFF File Header (20 B) │
│  Machine, #Sections,     │
│  PointerToSymbolTable,   │
│  NumberOfSymbols         │
├──────────────────────────┤
│  Section Headers         │  ← 40 bytes each
│  (one per section)       │
│  .text, .rdata, .pdata…  │
├──────────────────────────┤
│  Raw Section Data        │
│  (code, constants, …)    │
├──────────────────────────┤
│  Relocation Tables       │  ← one table per section
│  (COFF relocations)      │
├──────────────────────────┤
│  Symbol Table            │  ← 18 bytes per symbol
│  (names + section refs)  │
├──────────────────────────┤
│  String Table            │
│  (names > 8 chars)       │
└──────────────────────────┘
```

All BOFKit tools parse this structure manually using packed C structs —
no external library (libelf, pefile, etc.) is needed.

### 8.2 Relocation Engine

A relocation entry says: *"at this offset in this section, patch in the
address of this symbol, adjusted by this formula."*

BOFKit handles three relocation types:

#### `IMAGE_REL_AMD64_ADDR64` (type 0x0001)

An 8-byte absolute address. Used when a function references a global
string or data pointer:

```c
// Before relocation: patch site contains an addend (often 0)
// After relocation:
uint64_t val = symbol_address + addend;
memcpy(patch_site, &val, 8);
```

This is what most loaders get wrong. Without `ADDR64` support, any BOF
that accesses `const char *` globals silently reads from address `0`.

#### `IMAGE_REL_AMD64_REL32` (type 0x0004)

A 4-byte PC-relative displacement. Used for `CALL rel32` instructions:

```
call  <target>
      ↑ assembler emits a 4-byte relative offset
```

The formula is:

```
displacement = target_address + addend - patch_site - 4
```

The `- 4` accounts for the fact that `rip` points to the instruction
after the 4-byte displacement when it is evaluated.

For external symbols, the target is the GOT thunk (see §8.4) rather than
the function directly.

#### `IMAGE_REL_AMD64_ADDR32NB` (type 0x0003)

Image-relative offset used in `.pdata` exception table entries. These
encode the bounds of each function for structured exception handling.
BOFKit skips them: exception handling is not needed for BOF execution.

### 8.3 Windows–Linux ABI Bridge

Windows x64 and Linux x64 pass function arguments in different registers:

| Argument | Windows x64 (MS ABI) | Linux x64 (SysV ABI) |
|----------|---------------------|----------------------|
| 1st | `rcx` | `rdi` |
| 2nd | `rdx` | `rsi` |
| 3rd | `r8`  | `rdx` |
| 4th | `r9`  | `rcx` |
| Shadow space | 32 bytes (caller allocates) | None |

BOF code is compiled for the Windows ABI. The Linux kernel runs Linux
ABI code. Every Beacon API stub in bofkit-loader is decorated with
`__attribute__((ms_abi))`, which tells GCC to generate a Windows-ABI-
compatible prologue:

```c
static void __attribute__((ms_abi))
bstub_Printf(int type, char *fmt,
             uintptr_t a0, uintptr_t a1,
             uintptr_t a2, uintptr_t a3)
{
    printf(fmt, a0, a1, a2, a3);
}
```

When the BOF calls `BeaconPrintf` with Windows register conventions, GCC's
generated code reads arguments from `rcx/rdx/r8/r9` (where the BOF left
them) and uses them correctly.

The `go()` function is also called with the Windows ABI:

```c
typedef void (*go_fn_t)(char *, int) __attribute__((ms_abi));
((go_fn_t)go_addr)(arg_buf, arg_len);
```

### 8.4 GOT-Based External Symbol Resolution

External symbols (Beacon API, DLL$Func imports) need to be callable via
both `REL32` (a `call rel32` instruction) and `ADDR64` (a raw pointer load).
A single **GOT (Global Offset Table) slot** serves both cases.

Each slot is 16 bytes:

```
Bytes 0–7:   64-bit function pointer
Bytes 8–15:  jmp [rip-14]  (machine code: ff 25 f2 ff ff ff 00 00)
```

- An `ADDR64` relocation targeting this slot loads the 8-byte pointer
  at bytes 0–7.
- A `REL32` relocation targets byte 8 (the `jmp` instruction), which
  immediately jumps to the function pointer stored at bytes 0–7.

```
           ┌────────────────────────┐
           │  fn_ptr (8 bytes)      │ ← ADDR64 points here
           │  jmp [rip-14] (8 bytes)│ ← REL32 call lands here
           └────────────────────────┘
                      │
                      └──► actual stub function
```

This design means a single GOT slot works for all relocation types without
any special-casing.

### 8.5 Paillier Homomorphic Cryptosystem

Paillier is a **partially homomorphic** cryptosystem: it supports arbitrary
additions (and therefore scalar multiplication) over ciphertexts without
decrypting them.

#### Key generation

Choose two primes `p` and `q`. Then:

```
n  = p × q
g  = n + 1          (simplified — works for any g coprime to n²)
λ  = lcm(p-1, q-1)
μ  = (L(g^λ mod n²))⁻¹ mod n    where L(x) = (x-1)/n
```

Public key: `(n, g)` — shared with the C2 server.
Private key: `(λ, μ)` — stays with the operator.

#### Encryption

For plaintext `m`, choose random `r` with `gcd(r, n) = 1`:

```
c = g^m × r^n  mod n²
```

#### Decryption

```
m = L(c^λ mod n²) × μ  mod n
```

#### Homomorphic operations

```
Enc(a) · Enc(b)  mod n²  =  Enc(a + b)      # addition
Enc(a)^k         mod n²  =  Enc(k × a)      # scalar multiply
Enc(a) · Enc(b)^(n-1)    =  Enc(a - b)      # subtraction (via additive inverse)
```

The C2 server performs only multiplications on ciphertexts — it never
needs the private key and never sees plaintext values.

---

## 9. Supported Beacon APIs

The following Beacon API functions are fully implemented as stubs in
bofkit-loader. All redirect their output to `stdout`.

| Function | Behaviour in bofkit-loader |
|----------|--------------------------|
| `BeaconPrintf(type, fmt, ...)` | `printf(fmt, ...)` to stdout |
| `BeaconOutput(type, data, len)` | `fwrite(data, 1, len, stdout)` |
| `BeaconDataParse(p, buf, size)` | Initialises a datap parser struct |
| `BeaconDataInt(p)` | Reads 4 bytes from the parse buffer |
| `BeaconDataShort(p)` | Reads 2 bytes from the parse buffer |
| `BeaconDataLength(p)` | Returns remaining bytes in buffer |
| `BeaconDataExtract(p, &size)` | Reads a length-prefixed blob |
| `BeaconFormatAlloc(f, maxsz)` | Allocates a format buffer |
| `BeaconFormatReset(f)` | Resets buffer position |
| `BeaconFormatAppend(f, text, len)` | Appends raw bytes |
| `BeaconFormatPrintf(f, fmt, ...)` | `snprintf` into format buffer |
| `BeaconFormatToString(f, &size)` | Returns buffer pointer |
| `BeaconFormatFree(f)` | Frees buffer |
| `BeaconFormatInt(f, value)` | Appends 4-byte int |
| `BeaconIsAdmin()` | Returns 0 always |
| `toWideChar(cp, src, &sz)` | Returns NULL always |

`DLL$Func` imports (e.g. `KERNEL32$VirtualAlloc`) are resolved to a
single no-op function that does nothing and returns nothing. They will not
crash the loader but will produce no useful result on Linux.

---

## 10. Comparison with Existing Loaders

| Feature | Sliver (built-in) | bof-launcher | BOFKit |
|---------|:-----------------:|:------------:|:------:|
| Cross-platform (Linux) | ✗ | ✓ | ✓ |
| Zero external dependencies | ✗ | ✗ (Zig) | ✓ |
| Pre-execution analysis | ✗ | ✗ | ✓ |
| COFF diagnostic tooling | ✗ | ✗ | ✓ |
| Full `ADDR64` relocation | partial | partial | ✓ |
| SSN extraction + hook detection | ✗ | ✗ | ✓ |
| Homomorphic aggregation | ✗ | ✗ | ✓ |
| Beacon API coverage | ✓ | ✓ | ✓ |

---

## 11. Troubleshooting

### `./coff_loader demo.o` → `error: 'go' entry point not found`

The COFF object does not export a symbol named `go`. BOFs must define:

```c
void go(char *args, int len) { ... }
```

with external linkage (not `static`). Verify with:

```bash
x86_64-w64-mingw32-nm demo.o | grep " go"
# should show: 0000000000000000 T go
```

### `./coff_loader demo.o` → `mmap: Operation not permitted`

Your kernel or security policy forbids `PROT_EXEC` on anonymous mappings.
Check:

```bash
cat /proc/sys/vm/mmap_min_addr          # should be 65536 or less
# SELinux: check audit log
sudo ausearch -m avc | grep mmap
# AppArmor: check profile
sudo aa-status
```

### BOF runs but produces no output

The BOF may be calling Windows APIs (e.g., `GetConsoleWindow`) that stub
to no-op. Run bofkit-compat first and look for `[STUB]` entries — those
calls will return NULL/0 on Linux.

### `./ssn_resolver ntdll.dll` → `not a PE file`

You have a 32-bit DLL or a corrupted file. BOFKit expects a 64-bit
`ntdll.dll`. Confirm:

```bash
file ntdll.dll
# should say: PE32+ executable (DLL) x86-64
```

### Numbers in homomorphic demo look strange (large values for subtraction)

Subtraction in Paillier is modular: `a - b` is computed as
`a + (n - b) mod n`. If `b > a` the result wraps around. The demo prints
the modular result, which is mathematically correct — verify with:
`result mod n == a - b mod n`.

### Compilation error: `error: target specific option mismatch`

You need GCC on an x86-64 host. The `ms_abi` attribute is only available
on x86-64 targets. Cross-compiling bofkit-loader itself for ARM or MIPS
is not supported.

---

## 12. Glossary

| Term | Definition |
|------|-----------|
| **BOF** | Beacon Object File — a Windows x64 COFF relocatable object with a `go` entry point, executed in-process by a C2 implant |
| **COFF** | Common Object File Format — the object file format used by Windows compilers (MSVC, MinGW) |
| **Relocation** | An instruction to the loader to patch a specific address in the loaded code at runtime |
| **ADDR64** | 8-byte absolute address relocation — patches a 64-bit pointer with a symbol's runtime address |
| **REL32** | 4-byte PC-relative relocation — patches a `CALL` displacement with the offset to the target |
| **ADDR32NB** | Image-relative relocation used in `.pdata` exception tables; safe to skip for BOF execution |
| **Beacon API** | The set of functions (`BeaconPrintf`, `BeaconOutput`, etc.) that BOFs call to communicate with the C2 implant |
| **DLL$Func** | Cobalt Strike convention for importing a Windows DLL function: `KERNEL32$CreateFile` |
| **SSN** | System Service Number — the index passed in `eax` to the `syscall` instruction to select a kernel function |
| **EAT** | Export Address Table — the section of a PE/DLL that lists exported function names and their RVAs |
| **RVA** | Relative Virtual Address — an offset from the PE image base |
| **GOT** | Global Offset Table — a table of function pointers used to resolve external symbols at load time |
| **ABI** | Application Binary Interface — the calling convention (which registers hold arguments, who allocates shadow space, etc.) |
| **ms_abi** | GCC attribute that makes a function use the Windows x64 calling convention instead of the default Linux SysV ABI |
| **Paillier** | A partially homomorphic public-key cryptosystem supporting additive operations over ciphertexts |
| **Homomorphic** | A property of a cryptosystem where computations on ciphertexts produce results that, when decrypted, match the result of the same computation on plaintexts |
| **EDR** | Endpoint Detection and Response — security software that often hooks NT functions in `ntdll.dll` to monitor syscalls |
| **Indirect syscall** | A technique that invokes the `syscall` instruction directly using a resolved SSN, bypassing EDR hooks on NT stubs |
| **Shadow space** | 32 bytes that the Windows x64 ABI requires the caller to allocate on the stack before a function call |
