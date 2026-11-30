#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/completions/elfcheck"

if ! complete -p elfcheck >/dev/null 2>&1; then
    echo "FAIL: completion was not registered for elfcheck" >&2
    exit 1
fi

COMP_WORDS=(elfcheck --tri)
COMP_CWORD=1
_elfcheck
if [[ " ${COMPREPLY[*]} " != *" --triage "* ]]; then
    echo "FAIL: --triage was not suggested for an option prefix" >&2
    exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
touch "$TMP/my-fixture.elf" "$TMP/other.txt"
COMP_WORDS=(elfcheck "$TMP/my-fi")
COMP_CWORD=1
_elfcheck
if [[ " ${COMPREPLY[*]} " != *"$TMP/my-fixture.elf"* ]]; then
    echo "FAIL: matching filesystem path was not suggested" >&2
    exit 1
fi

COMP_WORDS=(elfcheck --start-address 0x)
COMP_CWORD=2
_elfcheck
if ((${#COMPREPLY[@]} != 0)); then
    echo "FAIL: numeric argument unexpectedly received filesystem completions" >&2
    exit 1
fi

echo "PASS: Bash completion registers, suggests options and paths, and avoids path suggestions for numeric arguments"
