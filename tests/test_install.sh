#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

make -C "$ROOT" install PREFIX=/usr DESTDIR="$STAGE" >/dev/null

installed=(
    "$STAGE/usr/bin/elfcheck"
    "$STAGE/usr/share/man/man1/elfcheck.1"
    "$STAGE/usr/share/bash-completion/completions/elfcheck"
)
for path in "${installed[@]}"; do
    if [[ ! -f "$path" ]]; then
        echo "FAIL: make install did not stage $path" >&2
        exit 1
    fi
done
bash -n "$STAGE/usr/share/bash-completion/completions/elfcheck"

make -C "$ROOT" uninstall PREFIX=/usr DESTDIR="$STAGE" >/dev/null
for path in "${installed[@]}"; do
    if [[ -e "$path" ]]; then
        echo "FAIL: make uninstall left $path behind" >&2
        exit 1
    fi
done

echo "PASS: make install/uninstall stages and removes the binary, manpage and Bash completion via DESTDIR"
