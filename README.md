# elfcheck

[![Coverage](https://codecov.io/gh/ElenaFri/elfcheck/branch/main/graph/badge.svg)](https://codecov.io/gh/ElenaFri/elfcheck)
[![Release](https://img.shields.io/github/v/release/ElenaFri/elfcheck?sort=semver)](https://github.com/ElenaFri/elfcheck/releases/latest)

A lightweight ELF64 inspector for Linux x86-64, written in NASM. It accepts ELF64 little-endian files, validates their structure, and parses headers, segments, sections, symbol and relocation tables. It also disassembles machine code and reports dynamic dependencies and hardening. Optional JSON output; no libc, direct syscalls only.

## `readelf` dumps, `elfcheck` judges

Where `readelf` and `objdump` show you *what* is in a binary, elfcheck also tells you *what it means*: a severity-ranked anomaly scan with a CI-friendly exit code (`--triage`), a checksec-style exploit-mitigation report (`--hardening`), detection of dangerous imports and writable-executable memory, and per-section Shannon entropy to flag packed or encrypted code (`--entropy`) — interpretation `readelf` simply doesn't do. You still get the usual header, section, symbol and relocation parsing and a disassembler underneath, and every report is available as JSON for scripting.

### Examples

On a terminal, `--triage` color-codes findings by severity (red HIGH, yellow
MED, cyan LOW, grey INFO). Output stays plain text when redirected or piped, and
`--json` is never colored.

A severity-ranked verdict with a CI-friendly exit code. The installed binary
trips no gate and exits 0 — the four LOW findings are the deliberate
cost of a hand-written, freestanding design, and the INFO one just notes the
shipped binary is stripped (no debug symbols):

![elfcheck triage of the installed binary: four cyan LOW findings, one grey INFO for the stripped symtab, and exit code 0](docs/triage-clean.svg)

A binary with an executable stack raises a HIGH finding and fails the gate
(exit 2), so `elfcheck -t` can block a build or deploy without parsing any text.
Here `./vuln` is a trivial do-nothing program whose only problem is the
executable stack forced by `-z execstack`
(`printf 'int main(void){return 0;}' | gcc -z execstack -no-pie -xc - -o ./vuln`)
— exactly what triage catches:

![elfcheck triage of a binary with an executable stack: a red HIGH finding over cyan LOW findings, and exit code 2](docs/triage-vuln.svg)

Medium findings gate CI too, not just HIGH. This binary is well-hardened (full
RELRO, canary, NX, PIE, CET) yet still suspicious: a high-entropy — likely
packed — executable section (MED), a `system()`-style command-execution import
(LOW) and networking imports (INFO). The MED alone trips the gate (exit 2):

![elfcheck triage of a suspicious binary: a yellow MED, a cyan LOW and a grey INFO finding, and exit code 2](docs/triage-suspicious.svg)

The same palette carries into `--entropy`: a high-entropy executable section —
the signature of packed, encrypted or compressed code — is flagged `[high]` in
red, while ordinary sections stay plain. Here `.packed` was injected with
`objcopy` to mimic a packer; the real `.text` and `.rodata` sit well below the
threshold:

![elfcheck entropy report: an injected high-entropy .packed section flagged high in red while .text and .rodata stay normal](docs/entropy-packed.svg)

## Features

- [x] Read ELF binary files
- [x] Validate ELF magic and header
- [x] Identify architecture, file type and endianness
- [x] Display ELF header information
- [x] Parse and display program headers
- [x] Parse and display section headers, including ELF extended counts and indices
- [x] Validate file offsets and structure boundaries
- [x] Detect malformed or truncated ELF files
- [x] Report structural inconsistencies
- [x] Export analysis results as JSON
- [x] Filter report sections from the CLI
- [x] Add automated tests with valid and malformed ELF files
- [x] Disassemble machine code sections or selected functions
- [x] Display assembly instructions with addresses and opcodes
- [x] Decode all 16 x86-64 conditional-move (`CMOVcc`) forms
- [x] Decode x86-64 bit scans (`BSF`/`BSR` and F3-prefixed `TZCNT`/`LZCNT`)
- [x] Decode selected 128- and 256-bit AVX/VEX arithmetic, packed integer operations and moves
- [x] Detect potentially suspicious ELF properties
- [x] Check segment permissions and executable stack settings
- [x] Identify imported functions and dynamic dependencies
- [x] Dump the full `.dynamic` tag table (readelf -d equivalent)
- [x] Dump raw section contents as hex or printable strings (readelf -x / -p equivalent)
- [x] Section to Segment mapping (readelf -l equivalent)
- [x] Display static and dynamic symbol tables, including GNU symbol versions
- [x] Display REL/RELA relocation entries and resolve symbol names
- [x] Report RELRO, NX, PIE and GNU x86 CET (IBT/SHSTK) hardening properties
- [x] Decode ELF notes: GNU build-id, ABI tag and x86 feature properties
- [x] Triage mode: flag anomalies by severity with a CI-friendly exit code
- [x] Per-section Shannon entropy to flag packed, encrypted or compressed code

## Requirements

- Linux x86-64
- NASM
- GNU Binutils (`ld`, `strip` and `readelf`)
- GNU Make
- GCC and Python 3 for the full test suite

On Debian/Ubuntu:

```bash
sudo apt install nasm binutils make gcc python3
```

On openSUSE:

```bash
sudo zypper install nasm binutils make gcc python3
```

## Build

```bash
make
```

Run the test suite:

```bash
make test
```

The suite also compares ELF headers, segments, sections, symbol tables and relocations against GNU `readelf`.
Run the bounded deterministic mutation smoke test with `make fuzz-smoke`, or
start the larger field-aware campaign with `make fuzz-campaign` (override the
random cases per input with `FUZZ_CASES=2048`). Pass `FUZZ_SEED=12345` to
reproduce a run; the campaign prints its seed. Weekly GitHub Actions runs use a
new seed each time and save the exact failing input and reproduction details as
a workflow artifact if they find a crash, timeout or malformed report.

For coverage-guided fuzzing, build AFL++ with its QEMU helper (the scheduled
workflow pins AFL++ v5.03c and builds it with `NO_NYX=1`), then run each parser
mode in a separate campaign:

```bash
make fuzz-afl AFL_HOME=/path/to/AFLplusplus AFL_SECONDS=60
```

The command requires `afl-fuzz`, `afl-showmap` and `afl-qemu-trace` in
`AFL_HOME`. It first checks that QEMU can collect coverage from `elfcheck`; the
four campaigns then run for the requested number of seconds each. Results go
under `build/afl-qemu/` by default. Choose a fresh `AFL_OUTPUT_DIR` for each
run; the script refuses to overwrite an existing output directory. See
`.github/workflows/fuzz.yml` for the pinned AFL++ build and its dependencies.

Install the binary, manpage and Bash completion (honours `PREFIX` and `DESTDIR`):

```bash
make install                # /usr/local/bin/elfcheck + man elfcheck + completion
make install PREFIX=~/.local
make uninstall
```

The completion file is installed under
`share/bash-completion/completions/elfcheck`. It completes command-line options
and filesystem paths (not function names, section names or numeric arguments).
Bash loads it automatically when `bash-completion` is installed and enabled;
neither the binary nor its packages require `bash-completion`.

### Install on openSUSE (recommended)

elfcheck is built and signed by the [openSUSE Build
Service](https://build.opensuse.org), so you install it from a repository and
get automatic updates — no key juggling:

```bash
sudo zypper addrepo --refresh \
  https://download.opensuse.org/repositories/home:/ElenaFri/openSUSE_Tumbleweed/home:ElenaFri.repo
sudo zypper --gpg-auto-import-keys refresh
sudo zypper install elfcheck
```

The one-time `addrepo` establishes trust in the repository's signing key; after
that, installs and updates need no extra flags. (Adjust the distribution in the
URL for Leap or Fedora.) Maintainer setup for this repository lives in
[`packaging/obs/`](packaging/obs/README.md).

### Standalone packages from a release

Releases also ship a dependency-free static binary, a `.deb` and an `.rpm`
(GPG-signed when a signing key is configured), built and attached automatically
from a version tag. The `.deb` installs directly, since `dpkg`/`apt` do not
GPG-check a local file:

```bash
sudo apt install ./elfcheck_<version>_amd64.deb
```

RPM tooling *does* verify signatures. Import the release's public key once, then
`zypper`/`dnf`/`rpm` install without warnings:

```bash
sudo rpm --import ./RPM-GPG-KEY-elfcheck                  # attached to the release
sudo zypper install ./elfcheck-<version>-1.x86_64.rpm     # or: dnf install / rpm -i
```

To install without importing the key, skip verification instead with
`sudo zypper --no-gpg-checks install ./elfcheck-<version>-1.x86_64.rpm` (or
`sudo rpm -i`, which does not verify signatures).

Both packages hold the same freestanding static binary and an optional Bash
completion file, so they carry no runtime dependencies. The completion is used
when `bash-completion` is installed and enabled. Build either locally with
`make deb` (needs `dpkg-deb`) or `make rpm` (needs `rpmbuild`, from `rpm-build` on openSUSE or `rpm` on
Debian/Ubuntu), and sign the RPM with `make rpm-sign GPG_NAME=<key>`; all read
the version from a single source of truth in the NASM source. Without
`rpmbuild`, `python3 packaging/check_spec.py` validates the spec (metadata,
payload and absence of runtime dependencies) using the `python3-rpm` bindings
alone.

Release signing is optional and automatic: set a `GPG_PRIVATE_KEY` secret (an
ASCII-armored private key, plus `GPG_PASSPHRASE` if the key has one) in the
repository's GitHub Actions secrets. CI then signs the `.rpm` and attaches the
matching `RPM-GPG-KEY-elfcheck` public key to the release; with no secret set it
ships an unsigned `.rpm` instead.

Measure NASM source-line coverage with `kcov` (the HTML report is written to
`coverage/index.html`):

```bash
sudo apt install kcov
make coverage
```

CI uploads the report to Codecov to update the badge. Enable the repository on
Codecov and add its `CODECOV_TOKEN` as a GitHub Actions secret.

## Usage

```bash
./elfcheck <file>
```

Emit the analysis as a single-line JSON object instead of the human-readable
report (pipe through `jq` to pretty-print):

```bash
./elfcheck --json <file>
```

The JSON `header` keeps the raw ELF fields and adds `resolved_phnum`,
`resolved_shnum` and `resolved_shstrndx`. These report values decoded from
section header zero when extended numbering is used; malformed escapes are
reported as `null`.

Disassemble the executable `.text` section (Intel syntax, with addresses and raw
opcodes). The decoder covers common x86-64 integer instructions, including all
16 conditional-move (`CMOVcc`) forms and the bit-scan instructions `BSF`/`BSR`
and their F3-prefixed `TZCNT`/`LZCNT` forms; selected SSE operations and a
subset of 128- and 256-bit AVX/VEX instructions:
packed/scalar floating-point arithmetic, selected packed integer operations
(`vpand`, `vpor`, `vpxor`, `vpadd*`, `vpsub*`), packed moves (`vmovups`,
`vmovupd`, `vmovaps`, `vmovapd`), and `vzeroupper`. Scalar VEX moves, EVEX and
unsupported forms fall back to `.byte` one byte at a time, so instruction
boundaries can be lost. For linked executables, direct branch targets that
exactly match a function symbol are annotated; for relocatable `.o` files,
PC-relative branch and RIP-relative data relocations show their symbol and type.

```bash
./elfcheck --disasm <file>   # or: ./elfcheck -d <file>
./elfcheck --function main <file>  # only a sized function from .symtab/.dynsym
./elfcheck --start-address 0x401000 --count 40 <file>
```

`--start-address` accepts a hexadecimal address within the selected executable
section; it also works without a function symbol. `--count` is a positive decimal
instruction limit. Both options imply disassembly, and can be combined with
`--function` when the address lies inside that function. The disassembly can also
be piped through a pager or the usual filters:

```bash
./elfcheck -d <file> | less
./elfcheck -d <file> | grep call
```

### Section filters

By default the report prints its standard sections. Pass one or more
filters to show only what you need (handy to keep the output short); symbol
and relocation tables are opt-in because they can be large:

```bash
./elfcheck --hardening <file>            # just the hardening report
./elfcheck --header --dynamic <file>     # header + dynamic linking only
./elfcheck --notes <file>                # GNU build-id, ABI tag and properties
./elfcheck --symbols <file>              # static and dynamic symbol tables
./elfcheck --relocs <file>               # REL/RELA relocations and symbols
./elfcheck -x .rodata <file>             # hex dump, byte for byte like readelf -x
./elfcheck -p .comment <file>            # printable strings, like readelf -p
./elfcheck --mapping <file>              # section to segment mapping (readelf -l)
./elfcheck --entropy <file>              # per-section Shannon entropy (packer hint)
```

Available filters: `--header`, `--segments`, `--sections`, `--validate`,
`--security`, `--dynamic`, `--hardening`, `--notes`, `--symbols`, `--relocs`,
`--entropy`.
They apply only to the text report; `--json` always emits the complete object,
including the `symbol_tables` and `relocation_tables` arrays. Structural
validation always runs so the exit code stays meaningful even when its section is
hidden. Use `--help` (or `-h`) to list every option.

The default report ends with a `Security:` section that highlights common red
flags:
writable and executable (`W^X`) `PT_LOAD` segments and sections, stack
executability via `PT_GNU_STACK`, an entry point that falls outside any
executable segment, and a stripped section header table. These findings are
advisory and do not change the exit code.

A `Dynamic:` section reports the shared libraries the file depends on (`DT_NEEDED`)
and imported symbols with GNU versions (`name@VERSION`); default exported
versions use `name@@VERSION`. Passing `--dynamic` additionally prints the full
`.dynamic` tag table (the `readelf -d` equivalent), with `DT_*` tag names and
string-valued tags (`NEEDED`/`SONAME`/`RPATH`/`RUNPATH`) resolved. In `--json`,
the `dynamic` object always carries an `entries` array of `{tag, type, value}`
(plus `name` for string tags), and each `.dynsym` entry has a `version` object
(or `null`) with its name, index, required/defined kind, provider library, and
GNU hidden-version flag.

Finally, a `Hardening:` section summarises the binary's exploit-mitigation
posture, checksec-style: `RELRO` (none/partial/full), stack canary, `NX`
(non-executable stack), `PIE`, GNU x86 CET properties (`IBT`/`SHSTK`),
`RPATH`/`RUNPATH`, and the number of fortified (`_chk`) functions. CET is
reported as enabled/disabled from the ELF feature bits, or unknown when the
GNU property is absent; this does not prove runtime CPU or loader enforcement.
The report is mirrored under `"hardening"` in `--json` output and, like
`Security:`, is advisory and does not change the exit code.

For a quick verdict, `--triage` (or `-t`) runs a single pass that flags
anomalies ranked by severity (`HIGH`/`MED`/`LOW`/`INFO`) and ends with a
summary line:

```bash
./elfcheck --triage <file>   # or: ./elfcheck -t <file>
```

`HIGH`/`MED` cover dangerous or weird traits (structural corruption, `W^X`
segments/sections, an executable stack, text relocations, an out-of-bounds entry
point); `LOW`/`INFO` cover hardening policy (no RELRO/PIE/canary/CET,
`RPATH`/`RUNPATH`, a stripped symbol/section table). For `ET_EXEC`/`ET_DYN`, a
missing `PT_GNU_STACK` declaration is reported as INFO because stack policy is
unspecified, not presumed executable. Triage also flags
dangerous or capability-revealing imports from the dynamic symbol table: the
banned `gets()` (MED, gates CI), command execution (`system`, `popen`, `exec*` —
LOW), networking (`socket`, `connect`, … — INFO), and potentially unsafe string
and format imports (`strcpy`, `strcat`, `sprintf`, `vsprintf` — INFO, non-gating),
plus insecure temporary-name APIs (`mktemp`, `tmpnam`, `tempnam` — INFO; prefer
`mkstemp`). An imported function is only a static indicator, not proof that it
is called or used unsafely. The process exits 2 when any HIGH or MEDIUM finding
is present and 0 otherwise, so `elfcheck -t file` gates a build or deploy
pipeline without parsing text.

Add `--json` to get the same verdict as a machine-readable object
(`triage.findings[]`, `triage.summary`, `triage.gate_failed`) for scripting,
e.g. `elfcheck -t --json file | jq .triage.gate_failed`.

When standard output is a terminal, the severity tags are color-coded (red
`HIGH`, yellow `MED`, cyan `LOW`, grey `INFO`) to make the verdict easier to
scan; redirected or piped output stays plain, and `--json` is never colored.
Disable color with `--no-color` or the `NO_COLOR` environment variable
([no-color.org](https://no-color.org)).

`--entropy` reports each section's Shannon entropy in bits/byte (0–8). High
entropy in an executable section is a classic sign of packed, encrypted or
compressed code — something `readelf` cannot tell you. Such a section is tagged
`[high]` in the report, carried as `entropy.sections[].packed` in `--json`, and
raised as a MED triage finding that gates CI.

### Exit codes

- `0`: valid with no structural issues (and no HIGH/MED triage
finding)
- `1`: usage/read error or not an ELF file
- `2`: structural
inconsistencies were found, or a HIGH/MED triage finding tripped the gate.

### Version

```bash
./elfcheck --version
```

Prints the version number and exits.

## Scope, limitations and roadmap

elfcheck is a learning-driven project: the whole stack, from raw syscalls up, is
hand-written in NASM to understand ELF, x86-64 and security tooling from the
ground up. That framing shapes what it is — and what it isn't.

Scope by design: 64-bit, little-endian ELF for x86-64 on Linux. 32-bit and
big-endian ELF, other architectures, and non-ELF formats (PE, Mach-O) are out of
scope, not oversights.

Limitations to keep in mind:

- The disassembler covers common x86-64 integer instructions (including all
  `CMOVcc` forms and bit scans `BSF`/`BSR`/`TZCNT`/`LZCNT`) plus selected
  SSE/AVX forms; unsupported encodings fall back to `.byte` and may lose
  instruction boundaries. It is not a general-purpose disassembler; use
  `objdump` or a Capstone-based tool when you need full coverage.
- Hardening and triage findings are advisory and static: they judge what the
  binary *declares*, not what a CPU or loader enforces at runtime, and a clean
  verdict does not prove the code is bug-free. elfcheck is not a source auditor
  or a general-purpose fuzzer; its parser is targeted by deterministic mutation
  tests and a scheduled AFL++ QEMU workflow.
- The parser reads untrusted input by hand in assembly. Header entry counts are
  bounded against the real file size, supported extended-numbering values are
  resolved, and malformed sentinels are rejected. This keeps malformed files
  from turning padding into phantom headers; robustness against adversarial input
  nonetheless remains an ongoing effort (see the roadmap).
- ELF header extended numbering is resolved for `PN_XNUM`, `e_shnum == 0` with
  a section table, and `SHN_XINDEX` in `e_shstrndx`. Symbol-table entries whose
  `st_shndx` uses `SHN_XINDEX` still require `SHT_SYMTAB_SHNDX` support, which
  elfcheck does not yet implement.

Roadmap / ideas for later:

- [x] Add coverage-guided AFL++ QEMU fuzzing for validation, JSON, triage and
  disassembly. The pinned weekly workflow has passed on GitHub Actions; the
  field-aware mutation campaign remains a useful complement.
- [x] Resolve ELF header extended numbering (`PN_XNUM`, extended `e_shnum` and
  `SHN_XINDEX` in `e_shstrndx`), with malformed-count regression tests.
- [x] Decode all 16 integer conditional-move (`CMOVcc`) forms.
- [x] Decode `BSF`/`BSR` and their F3-prefixed `TZCNT`/`LZCNT` encodings.
- [x] Report a missing `PT_GNU_STACK` declaration as non-gating INFO only for
  `ET_EXEC`/`ET_DYN` files.
- [ ] Wider instruction coverage in the disassembler
- [ ] Richer triage heuristics (more dangerous-import and anomaly patterns)
