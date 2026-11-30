# elfcheck

[![Coverage](https://codecov.io/gh/ElenaFri/elfcheck/branch/main/graph/badge.svg)](https://codecov.io/gh/ElenaFri/elfcheck)
[![Release](https://img.shields.io/github/v/release/ElenaFri/elfcheck?sort=semver)](https://github.com/ElenaFri/elfcheck/releases/latest)

A freestanding ELF64 inspector for Linux x86-64, written in NASM: raw syscalls,
no libc. It validates ELF structure, parses headers and tables, disassembles a
subset of x86-64 instructions, and reports security posture and triage findings.

## Examples

The SVGs below are understated, simulated terminal captures of elfcheck output
(no terminal-window chrome); regenerate them with `python3 docs/gen-examples.py`.
Triage colors are shown only on a terminal: HIGH red, MED yellow, LOW cyan and
INFO grey. Piped output and JSON remain uncolored.

A clean triage result: LOW/INFO findings are advisory and do not fail the gate.

<img src="docs/triage-clean.svg" width="708" alt="elfcheck triage of its installed binary: four LOW findings, one INFO finding, and exit code 0">

An executable stack is a HIGH finding and returns exit code 2.

<img src="docs/triage-vuln.svg" width="708" alt="elfcheck triage of a binary with an executable stack: a HIGH finding and exit code 2">

A MED finding also fails the gate. This sample combines high executable-section
entropy with command-execution and networking imports.

<img src="docs/triage-suspicious.svg" width="708" alt="elfcheck triage showing a MED, LOW and INFO finding, exiting 2">

`--entropy` reports per-section Shannon entropy; unusually high executable
entropy can indicate packed or encrypted code, but is not proof of either.

<img src="docs/entropy-packed.svg" width="708" alt="elfcheck entropy report with a high-entropy executable section">

Recent triage additions mark potentially unsafe string and temporary-name APIs
as non-gating INFO indicators. An imported symbol alone does not prove that the
function is called or used unsafely; this example exits 0.

<img src="docs/triage-new-imports.svg" width="708" alt="elfcheck triage showing non-gating INFO findings for imported APIs">

The disassembler now decodes all integer `CMOVcc` forms and `BSF`/`BSR`, including
the F3-prefixed `TZCNT`/`LZCNT` encodings:

<img src="docs/disasm-new-instructions.svg" width="708" alt="elfcheck disassembly of CMOVcc, BSF, TZCNT and LZCNT instructions">

## Capabilities

- Structural validation, including bounded table traversal and ELF extended
  header numbering; text and JSON reports.
- Program/section headers, dynamic dependencies, symbols, GNU symbol versions,
  relocations, notes, hex/string dumps and section-to-segment mapping.
- Disassembly of common x86-64 integer instructions and selected SSE/AVX forms.
- Security and hardening reports, severity-ranked triage, and per-section
  entropy; triage exits 2 on HIGH/MED findings for CI gating.
- Optional Bash completion for options and filesystem paths. `bash-completion`
  is not a runtime dependency.

## Build and test

Build requirements: Linux x86-64, NASM, GNU Binutils and GNU Make. The full test
suite also uses GCC and Python 3.

```bash
# Debian/Ubuntu
sudo apt install nasm binutils make gcc python3

# openSUSE
sudo zypper install nasm binutils make gcc python3

make
make test
```

The tests compare reports with `readelf`/`objdump` and exercise malformed inputs.
Optional fuzzing targets are `make fuzz-smoke`, `make fuzz-campaign`, and
`make fuzz-afl AFL_HOME=/path/to/AFLplusplus AFL_SECONDS=60`. The AFL++ target
needs `afl-fuzz`, `afl-showmap` and `afl-qemu-trace`; scheduled CI runs the
pinned configuration. `make coverage` generates an HTML report with `kcov`.

## Install

Install locally (the default prefix is `/usr/local`):

```bash
make
sudo make install
sudo make uninstall
make install PREFIX="$HOME/.local"
```

`PREFIX` and `DESTDIR` are supported. Installation includes the binary, man page
and Bash completion at `share/bash-completion/completions/elfcheck`. Bash loads
the completion when `bash-completion` is installed and enabled; it suggests
options and filesystem paths, not function names, section names or numeric
arguments. Test it in an interactive shell with `elfcheck --tri<Tab>`; if you
just installed `bash-completion`, open a new shell first.

### openSUSE via OBS

The signed OBS repository provides updates through `zypper`:

```bash
sudo zypper addrepo --refresh \
  https://download.opensuse.org/repositories/home:/ElenaFri/openSUSE_Tumbleweed/home:ElenaFri.repo
sudo zypper --gpg-auto-import-keys refresh
sudo zypper install elfcheck
```

For Leap or another OBS target, use the corresponding repository URL. Maintainer
instructions are in [`packaging/obs/`](packaging/obs/README.md).

### Packages attached to releases

Each release provides a static binary, a `.deb` and an `.rpm`. Install the Debian
package with:

```bash
sudo apt install ./elfcheck_<version>_amd64.deb
```

Standalone RPMs are signed when release signing is configured. Import the public
key attached to the release, then install:

```bash
sudo rpm --import ./RPM-GPG-KEY-elfcheck
sudo zypper install ./elfcheck-<version>-1.x86_64.rpm
```

The packages have no runtime dependencies; their optional Bash completion is
used when `bash-completion` is installed. Build locally with `make deb` (needs
`dpkg-deb`) or `make rpm` (needs `rpmbuild`). `python3 packaging/check_spec.py`
checks the RPM metadata and payload when the Python RPM bindings are available.

GitHub Actions signs the standalone RPM when the repository secret
`GPG_PRIVATE_KEY` is configured (and `GPG_PASSPHRASE` for a passphrase-protected
key). The matching public key is attached to the release. Without the secret,
the RPM is unsigned; OBS repository signing is managed separately by OBS.

## Usage

```bash
elfcheck FILE
elfcheck --triage FILE
elfcheck --hardening FILE
elfcheck --security FILE
elfcheck --disasm --function main FILE
elfcheck --disasm --start-address 0x401000 --count 40 FILE
elfcheck --entropy FILE
elfcheck --triage --json FILE
elfcheck --json FILE
elfcheck --hex-dump .rodata FILE
elfcheck --string-dump .comment FILE
```

Use `--help` for the complete option list. Report filters include `--header`,
`--segments`, `--sections`, `--validate`, `--security`, `--dynamic`,
`--hardening`, `--notes`, `--mapping`, `--symbols`, `--relocs` and `--entropy`.
`--symbols` and `--relocs` are opt-in because their output can be large. Filters
select text-report sections; JSON always contains the complete analysis.

`--function` needs a sized symbol in `.symtab` or `.dynsym`. `--start-address`
accepts a hexadecimal address inside executable code; `--count` is a positive
decimal instruction limit. Both imply disassembly. Unsupported instructions are
printed as `.byte` and may lose instruction boundaries; see
[Limitations](#scope-limitations-and-roadmap).

The `Security:` report highlights writable-and-executable segments/sections,
stack executability, an entry point outside executable segments, and stripped
section headers. `--hardening` reports RELRO, stack canaries, NX, PIE, CET
(IBT/SHSTK), RPATH/RUNPATH and fortified functions. Both are advisory and do not
change the exit code. CET properties describe ELF metadata, not runtime CPU or
loader enforcement.

The dynamic report lists required libraries and imported symbols, including GNU
symbol versions. `--dynamic` also prints the full `.dynamic` table. `--symbols`
and `--relocs` show static/dynamic symbol tables and REL/RELA entries; `--notes`
reports GNU build-id, ABI tag and x86 feature properties. `--mapping` shows
section-to-segment mapping.

### Triage and entropy

`--triage` ranks findings HIGH, MED, LOW or INFO. HIGH/MED findings return 2;
LOW/INFO do not fail the gate. It checks structural anomalies, W^X, executable
stacks, suspicious imports and hardening properties. An absent `PT_GNU_STACK`
declaration is INFO for `ET_EXEC`/`ET_DYN` (policy unknown), not for `ET_REL`.
Import indicators include `gets` (MED), command execution (LOW), and network,
unsafe string/format, and insecure temporary-name APIs (INFO). An import alone
is not proof that a function is called or used unsafely.

`--triage --json` includes the findings, summary and `gate_failed` value. The JSON
header also reports resolved ELF extended counts and indices; malformed escape
values are `null`. `--entropy` reports Shannon entropy in bits per byte; a
high-entropy executable section is a MED triage finding, not a malware verdict.

Color is enabled only for terminal output. Use `--no-color` or set `NO_COLOR` to
disable it; JSON is never colored.

### Exit status and manual

- `0`: valid ELF, with no structural issue or HIGH/MED triage finding.
- `1`: usage error, unreadable file or unsupported/non-ELF input.
- `2`: structural inconsistency or a HIGH/MED triage finding.

See `man elfcheck` for the concise command reference. Print the version with
`elfcheck --version`.

## Scope, limitations and roadmap

elfcheck targets 64-bit, little-endian ELF for Linux x86-64. Other architectures,
ELF32, big-endian ELF, PE and Mach-O are out of scope.

- The disassembler covers common integer instructions plus selected SSE/AVX
  forms; it is not a replacement for `objdump` or a full decoder such as
  Capstone.
- Hardening and triage are static and advisory. They do not prove runtime
  enforcement, code safety or exploitability; elfcheck is not a source auditor.
- The hand-written parser is tested against malformed inputs and fuzzed, but
  robustness against adversarial files remains ongoing work.
- Header extended numbering (`PN_XNUM`, extended `e_shnum`, and `SHN_XINDEX` in
  `e_shstrndx`) is supported. Extended symbol section indices using
  `SHT_SYMTAB_SHNDX` are not yet implemented.

Next priorities:

- Broader x86-64 instruction coverage in the disassembler.
- Additional triage indicators, with care to keep heuristic findings explicit.
