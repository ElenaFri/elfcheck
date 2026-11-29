"""Run bounded, deterministic mutations through elfcheck's CLI paths."""

import argparse
import json
import random
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

SEED = 0xE1FC0DE
TIMEOUT_SECONDS = 1.0
BASE_OUTPUT_BUDGET_BYTES = 2 * 1024 * 1024
OUTPUT_BUDGET_PER_INPUT_BYTE = 4
DEFAULT_RANDOM_CASES = 16
U64_MAX = (1 << 64) - 1

JSON_ARGS = ["--json"]
VALIDATE_ARGS = ["--validate"]
TRIAGE_ARGS = ["--triage"]
# Bounded disassembly keeps output growth under control on big binaries.
DISASM_ARGS = ["--disasm", "--count", "200"]
RANDOM_MODES = (JSON_ARGS, TRIAGE_ARGS, DISASM_ARGS, VALIDATE_ARGS)

ELF_HEADER_EDGES = (
    (16, "H", (0, 1, 2, 3, 0xFFFF)),       # e_type
    (18, "H", (0, 3, 62, 0xFFFF)),         # e_machine
    (20, "I", (0, 1, 0xFFFFFFFF)),         # e_version
    (24, "Q", (0, U64_MAX)),              # e_entry
    (32, "Q", (0, U64_MAX)),              # e_phoff
    (40, "Q", (0, U64_MAX)),              # e_shoff
    (48, "I", (0, 0xFFFFFFFF)),           # e_flags
    (52, "H", (0, 52, 0xFFFF)),           # e_ehsize
    (54, "H", (0, 56, 0xFFFF)),           # e_phentsize
    (56, "H", (0, 1, 0xFFFE, 0xFFFF)),    # e_phnum / PN_XNUM
    (58, "H", (0, 64, 0xFFFF)),           # e_shentsize
    (60, "H", (0, 1, 0xFEFF, 0xFF00, 0xFFFF)),  # e_shnum escapes
    (62, "H", (0, 0xFFFF)),               # e_shstrndx
)

PROGRAM_HEADER_FIELDS = (
    (0, "I", (0, 1, 4, 0x6474E551, 0xFFFFFFFF)),
    (4, "I", (0, 4, 6, 7, 0xFFFFFFFF)),
    (8, "Q", (0, U64_MAX)),
    (32, "Q", (0, U64_MAX)),
    (40, "Q", (0, U64_MAX)),
    (48, "Q", (0, 1, 4096, U64_MAX)),
)

SECTION_HEADER_FIELDS = (
    (0, "I", (0, 1, 2, 8, 0xFFFFFFFF)),
    (8, "Q", (0, 2, 4, 6, U64_MAX)),
    (24, "Q", (0, U64_MAX)),
    (32, "Q", (0, U64_MAX)),
    (40, "I", (0, 0xFFFFFFFF)),
    (56, "Q", (0, U64_MAX)),
)


def find_string_section(data):
    """Return (start, size) of .strtab, or .dynstr when there is no .strtab."""
    section_offset = struct.unpack_from("<Q", data, 40)[0]
    section_entry_size = struct.unpack_from("<H", data, 58)[0]
    section_count = struct.unpack_from("<H", data, 60)[0]
    names_index = struct.unpack_from("<H", data, 62)[0]
    if not section_offset or not section_entry_size or section_count <= names_index:
        return None
    names_header = section_offset + names_index * section_entry_size
    if names_header + 64 > len(data):
        return None
    names_start, names_size = struct.unpack_from("<QQ", data, names_header + 24)
    names = data[names_start : names_start + names_size]
    if len(names) != names_size:
        return None
    for wanted in (b".strtab", b".dynstr"):
        for index in range(section_count):
            section = section_offset + index * section_entry_size
            if section + 64 > len(data):
                return None
            name_offset = struct.unpack_from("<I", data, section)[0]
            name = names[name_offset:].split(b"\0", 1)[0] if name_offset < len(names) else b""
            if name != wanted:
                continue
            strings_start, strings_size = struct.unpack_from("<QQ", data, section + 24)
            if strings_start + strings_size > len(data) or strings_size < 3:
                continue
            return strings_start, strings_size
    return None


def corrupt_string_case(original):
    """Flip one printable string byte to a non-ASCII value in .strtab/.dynstr."""
    found = find_string_section(original)
    if found is None:
        return None
    strings_start, strings_size = found
    strings = original[strings_start : strings_start + strings_size]
    for marker in range(len(strings) - 1):
        if strings[marker : marker + 2].isalpha() and strings[marker + 1] != 0:
            data = bytearray(original)
            data[strings_start + marker] = 0xEA
            return bytes(data)
    return None


def build_cases(original, target_name, random_cases, seed=SEED):
    cases = []

    def add(name, data, args):
        cases.append((f"{target_name}:{name}", data, args))

    def changed(name, updates, args):
        data = bytearray(original)
        for offset, fmt, value in updates:
            struct.pack_into(fmt, data, offset, value)
        add(name, bytes(data), args)

    for length in (0, 3, 4, 63, 64, len(original) - 1):
        add(f"truncated-{length}", original[:length], JSON_ARGS)

    for offset, fmt, values in ELF_HEADER_EDGES:
        if offset + struct.calcsize(fmt) <= len(original):
            for value in values:
                changed(
                    f"header-{offset}-0x{value:x}",
                    [(offset, fmt, value)],
                    VALIDATE_ARGS,
                )

    # Mutate fields in a few real table entries too. Limit the walk and validate
    # each offset against both the declared entry size and the actual file.
    if len(original) >= 64:
        phoff, shoff = struct.unpack_from("<QQ", original, 32)
        phentsize, phnum, shentsize, shnum = struct.unpack_from("<HHHH", original, 54)
        for table_name, table_off, entry_size, count, fields, minimum in (
            ("program", phoff, phentsize, phnum, PROGRAM_HEADER_FIELDS, 56),
            ("section", shoff, shentsize, shnum, SECTION_HEADER_FIELDS, 64),
        ):
            if not table_off or entry_size < minimum or count in (0, 0xFFFF):
                continue
            for index in range(min(count, 3)):
                base = table_off + index * entry_size
                for field_off, fmt, values in fields:
                    field_size = struct.calcsize(fmt)
                    field_end = base + field_off + field_size
                    if field_off + field_size > entry_size or field_end > len(original):
                        continue
                    for value in values:
                        changed(
                            f"{table_name}-{index}-{field_off}-0x{value:x}",
                            [(base + field_off, fmt, value)],
                            VALIDATE_ARGS,
                        )

    changed("elf32-class", [(4, "B", 1)], JSON_ARGS)
    changed("big-endian-data", [(5, "B", 2)], JSON_ARGS)
    changed("bad-ident-version", [(6, "B", 0)], JSON_ARGS)
    changed("bad-elf-version", [(20, "I", 0)], JSON_ARGS)
    changed("bad-ehsize", [(52, "H", 0)], JSON_ARGS)

    changed("program-offset-overflow", [(32, "Q", U64_MAX)], VALIDATE_ARGS)
    changed("section-offset-overflow", [(40, "Q", U64_MAX)], VALIDATE_ARGS)
    changed("zero-program-entry-size", [(54, "H", 0)], VALIDATE_ARGS)
    changed("zero-section-entry-size", [(58, "H", 0)], VALIDATE_ARGS)
    changed("maximum-program-count", [(56, "H", 0xFFFF)], VALIDATE_ARGS)
    changed("maximum-section-count", [(60, "H", 0xFFFF)], VALIDATE_ARGS)
    changed(
        "maximum-program-count-zero-entry-size",
        [(54, "H", 0), (56, "H", 0xFFFF)],
        VALIDATE_ARGS,
    )
    changed(
        "maximum-section-count-zero-entry-size",
        [(58, "H", 0), (60, "H", 0xFFFF)],
        VALIDATE_ARGS,
    )

    # Large-file variants: pad so that a 0xffff*entsize header table *fits*
    # inside the file, then inject a reserved/escape or oversized count. The
    # parser must refuse to walk it (bounded output, meaningful exit) instead of
    # reading megabytes of padding as phantom headers -- the failure mode that
    # a count fitting a small file never exposes. Validate/triage output stays
    # tiny regardless of file size, so these respect MAX_OUTPUT_BYTES.
    def large(name, updates, mode_args):
        data = bytearray(original)
        pad = 5 * 1024 * 1024
        if len(data) < pad:
            data.extend(b"\x00" * (pad - len(data)))
        for offset, fmt, value in updates:
            struct.pack_into(fmt, data, offset, value)
        add(name, bytes(data), mode_args)

    large("large-program-count-pn-xnum", [(56, "H", 0xFFFF)], VALIDATE_ARGS)
    large("large-section-count-reserved", [(60, "H", 0xFF00)], VALIDATE_ARGS)
    large("large-section-count-maximum", [(60, "H", 0xFFFF)], TRIAGE_ARGS)
    large("large-program-count-pn-xnum-triage", [(56, "H", 0xFFFF)], TRIAGE_ARGS)

    corrupted = corrupt_string_case(original)
    if corrupted is not None:
        add("non-ascii-string", corrupted, JSON_ARGS)

    # Per-target seeded RNG: adding or reordering targets never changes the
    # mutations of the others, so failures stay reproducible from the case name.
    rng = random.Random(f"{seed}:{target_name}")
    for index in range(random_cases):
        data = bytearray(original)
        for _ in range(rng.randint(1, 4)):
            if rng.random() < 0.65 and len(data) > 16:
                offset = rng.randrange(16, min(64, len(data)))
            else:
                offset = rng.randrange(16, len(data))
            data[offset] ^= rng.randrange(1, 256)
        mode = RANDOM_MODES[index % len(RANDOM_MODES)]
        add(f"random-{index:02d}", bytes(data), mode)

    return cases


def run_case(runner, input_path, args):
    result = subprocess.run(
        [runner, *args, str(input_path)],
        capture_output=True,
        timeout=TIMEOUT_SECONDS,
        check=False,
    )
    code = result.returncode
    if code not in (0, 1, 2):
        raise ValueError(f"unexpected exit code {code}")
    output_budget = (
        BASE_OUTPUT_BUDGET_BYTES
        + input_path.stat().st_size * OUTPUT_BUDGET_PER_INPUT_BYTE
    )
    if len(result.stdout) + len(result.stderr) > output_budget:
        raise ValueError(f"output exceeded budget of {output_budget} bytes")

    # Malformed ELF strings can contain arbitrary bytes; output should never
    # make the Python harness itself crash while decoding a terminal stream.
    stdout = result.stdout.decode("utf-8", errors="replace")
    stderr = result.stderr.decode("utf-8", errors="replace")
    mode = args[0]
    if mode == "--json":
        if code in (0, 2):
            report = json.loads(stdout)
            validation = report.get("validation")
            if not isinstance(validation, dict):
                raise ValueError("JSON is missing the validation object")
            if validation.get("valid") is not (code == 0):
                raise ValueError("JSON validity does not match the exit code")
        elif stdout.strip():
            raise ValueError("error path unexpectedly wrote to stdout")
    elif mode == "--validate":
        if code == 0 and "no structural issues detected" not in stdout:
            raise ValueError("clean validation did not report success")
        elif code == 2 and "issue(s) found" not in stdout:
            raise ValueError("invalid structure did not produce a validation summary")
        elif code == 1 and not (stdout or stderr):
            raise ValueError("error exit produced no diagnostic")
    elif mode == "--triage":
        if code in (0, 2) and "Summary:" not in stdout:
            raise ValueError("triage did not produce a summary line")
        elif code == 1 and not (stdout or stderr):
            raise ValueError("error exit produced no diagnostic")
    # --disasm: exit code and output bounds are the invariants; the decoder
    # must cope with arbitrary bytes without crashing or hanging.


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cases",
        type=int,
        default=DEFAULT_RANDOM_CASES,
        help="random mutation cases per target (default: %(default)s)",
    )
    parser.add_argument(
        "--seed",
        type=lambda value: int(value, 0),
        default=SEED,
        help="reproducible random seed (default: %(default)#x)",
    )
    parser.add_argument(
        "--artifacts-dir",
        type=Path,
        help="directory where the exact failing input and details are saved",
    )
    parser.add_argument(
        "binaries",
        nargs="+",
        help="elfcheck binary (the runner), then extra mutation targets",
    )
    args = parser.parse_args()
    if args.cases < 0:
        parser.error("--cases must be >= 0")

    runner = Path(args.binaries[0])
    targets = [Path(p) for p in args.binaries]
    total = 0
    processed = 0
    if args.artifacts_dir is not None:
        args.artifacts_dir.mkdir(parents=True, exist_ok=True)

    try:
        with tempfile.TemporaryDirectory(prefix="elfcheck-fuzz-") as tmp:
            input_path = Path(tmp) / "mutated.elf"
            for target in targets:
                if not target.is_file():
                    print(f"note: skipping missing target {target}", file=sys.stderr)
                    continue
                original = target.read_bytes()
                cases = build_cases(original, target.name, args.cases, args.seed)
                for index, (name, data, case_args) in enumerate(cases):
                    input_path.write_bytes(data)
                    try:
                        run_case(str(runner.resolve()), input_path, case_args)
                    except (
                        OSError,
                        subprocess.TimeoutExpired,
                        ValueError,
                        json.JSONDecodeError,
                    ) as error:
                        detail = (
                            f"FAIL: case {index} ({name}, args={case_args}, "
                            f"seed={args.seed}): {error}"
                        )
                        print(detail, file=sys.stderr)
                        if args.artifacts_dir is not None:
                            failure_input = (
                                args.artifacts_dir / f"{target.name}-{name}.elf"
                            )
                            failure_input.write_bytes(data)
                            (args.artifacts_dir / "failure.txt").write_text(
                                detail + f"\ninput: {failure_input.name}\n",
                                encoding="utf-8",
                            )
                            print(
                                f"reproducer saved: {failure_input}",
                                file=sys.stderr,
                            )
                        return 1
                total += len(cases)
                processed += 1
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    print(f"PASS: {total} mutations across {processed} target(s) (seed={args.seed})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
