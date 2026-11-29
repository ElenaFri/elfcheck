#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 3 ]]; then
    echo "usage: $0 <elfcheck-binary> <seconds-per-mode> <output-dir>" >&2
    exit 2
fi

runner="$(realpath "$1")"
seconds="$2"
out="$3"
corpus="$out/corpus"

if [[ ! "$seconds" =~ ^[1-9][0-9]*$ ]]; then
    echo "error: seconds-per-mode must be a positive integer" >&2
    exit 2
fi
if [[ ! -x "$runner" ]]; then
    echo "error: target is not executable: $runner" >&2
    exit 2
fi
if [[ -z "${AFL_HOME:-}" ]]; then
    echo "error: set AFL_HOME to the built AFL++ directory" >&2
    exit 2
fi
AFL_HOME="$(realpath "$AFL_HOME")"
if [[ ! -x "$AFL_HOME/afl-fuzz" || ! -x "$AFL_HOME/afl-showmap" || ! -x "$AFL_HOME/afl-qemu-trace" ]]; then
    echo "error: AFL++, afl-showmap and its QEMU trace helper must exist under $AFL_HOME" >&2
    exit 2
fi
if [[ -e "$out" ]]; then
    echo "error: output path already exists; choose another or remove it: $out" >&2
    exit 2
fi

mkdir -p "$corpus"
cp "$runner" "$corpus/elfcheck"
for seed in /bin/true /bin/ls /bin/sh build/fuzz-fixture.o; do
    if [[ -r "$seed" ]]; then
        cp "$seed" "$corpus/$(basename "$seed")"
    fi
done

export AFL_PATH="$AFL_HOME"
export AFL_QEMU_MODE=trace
export AFL_NO_UI=1
export AFL_SKIP_CPUFREQ=1

# Verify that QEMU mode can execute the real target and collect guest coverage
# before spending time on the fuzz campaigns.
"$AFL_HOME/afl-showmap" -Q -m none -t 5000 -o "$out/showmap-version.map" -- "$runner" --version
if [[ ! -s "$out/showmap-version.map" ]]; then
    echo "error: afl-showmap produced no QEMU coverage for $runner --version" >&2
    exit 1
fi

run_mode() {
    local name="$1"
    shift
    echo "Starting AFL++ QEMU campaign: $name (${seconds}s)"
    "$AFL_HOME/afl-fuzz" -Q -m none -t 2000+ -V "$seconds" \
        -i "$corpus" -o "$out/$name" -- "$runner" "$@" @@
}

run_mode validate --validate
run_mode json --json
run_mode triage --triage
run_mode disasm --disasm --count 128

if find "$out" -type f \
    \( -path '*/crashes/id:*' -o -path '*/hangs/id:*' \) \
    -print -quit | grep -q .; then
    echo "FAIL: AFL++ found one or more crashes or hangs; inputs are under $out" >&2
    exit 1
fi

echo "PASS: AFL++ QEMU fuzzed validate, JSON, triage and disassembly for ${seconds}s each"
