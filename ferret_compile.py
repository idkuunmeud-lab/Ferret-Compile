#!/usr/bin/env python3
import argparse
import json
import sys
import time
from pathlib import Path

from ferret.elf import parse_elf, file_offset_to_virtual_address, is_executable_file_offset, ElfParseError
from ferret.scanner import compile_pattern, find_all, PatternError
from ferret.sigfile import load_signature_file, SigFileError
from ferret.apk import extract_library, ApkError
from ferret.compare import load_result_file, compare_results, CompareError
from ferret.config_emit import emit_config
from ferret.mapping import load_mapping, MappingError


def build_arg_parser():
    p = argparse.ArgumentParser(
        prog="ferret-compile",
        description="Scan a .so file for byte-pattern signatures and resolve virtual addresses.",
    )
    p.add_argument("library", help="Path to the .so file to scan, or an .apk to extract it from")

    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "-p", "--pattern",
        help='Single pattern to search for, e.g. "E8 ?? ?? ?? ?? 45 8B"',
    )
    group.add_argument(
        "-s", "--sigfile",
        help="Path to a JSON signature file with multiple named patterns",
    )
    group.add_argument(
        "-m", "--mapping",
        help="Path to a mapping_loader.json listing multiple module signature files to scan together",
    )

    p.add_argument(
        "-n", "--name",
        default="pattern",
        help="Name to use for a single -p pattern in output (default: 'pattern')",
    )
    p.add_argument(
        "-o", "--output",
        default="signature_output.json",
        help="Output JSON file path (default: signature_output.json)",
    )
    p.add_argument(
        "--max-matches",
        type=int,
        default=10,
        help="Max matches to report per signature before flagging it as non-unique (default: 10)",
    )
    p.add_argument(
        "--no-file-output",
        action="store_true",
        help="Only print to terminal, don't write a results file",
    )
    p.add_argument(
        "--lib-name",
        default="libminecraftpe.so",
        help="Name of the .so to extract when the input is an .apk (default: libminecraftpe.so)",
    )
    p.add_argument(
        "--abi",
        help="ABI to extract when the APK contains multiple (e.g. arm64-v8a)",
    )
    p.add_argument(
        "--compare",
        help="Path to a previous signature_output.json to diff this scan against",
    )
    p.add_argument(
        "--emit-config",
        help="Write a flat name->address JSON config file for a client to load",
    )
    return p


def fmt_hex(n: int) -> str:
    return f"0x{n:x}"


def main():
    args = build_arg_parser().parse_args()

    lib_path = Path(args.library)
    if not lib_path.is_file():
        print(f"error: file not found: {lib_path}", file=sys.stderr)
        sys.exit(1)

    if lib_path.suffix.lower() == ".apk":
        try:
            lib_path, abi = extract_library(
                str(lib_path), lib_name=args.lib_name, abi=args.abi
            )
        except ApkError as e:
            print(f"error: {e}", file=sys.stderr)
            sys.exit(1)
        print(f"extracted {args.lib_name} ({abi}) -> {lib_path}")

    data = lib_path.read_bytes()

    try:
        elf = parse_elf(data)
    except ElfParseError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)

    print(f"{lib_path.name}  {len(data):,} bytes  {'64-bit' if elf.is_64bit else '32-bit'}  {elf.machine}")

    pattern_module = {}

    if args.mapping:
        try:
            modules = load_mapping(args.mapping)
        except MappingError as e:
            print(f"error: invalid mapping file -- {e}", file=sys.stderr)
            sys.exit(1)

        patterns = []
        for mod in modules:
            for pat in mod["patterns"]:
                patterns.append(pat)
                pattern_module[pat.name] = mod["name"]

        print(f"loaded {len(patterns)} signatures across {len(modules)} module(s)")
    elif args.sigfile:
        try:
            patterns = load_signature_file(args.sigfile)
        except SigFileError as e:
            print(f"error: invalid signature file -- {e}", file=sys.stderr)
            sys.exit(1)
    else:
        try:
            patterns = [compile_pattern(args.name, args.pattern)]
        except PatternError as e:
            print(f"error: {e}", file=sys.stderr)
            sys.exit(1)

    print()

    results = []
    start_time = time.time()

    for pat in patterns:
        offsets = find_all(data, pat, limit=args.max_matches)

        matches = []
        for off in offsets:
            vaddr = file_offset_to_virtual_address(elf, off)
            matches.append({
                "file_offset": off,
                "file_offset_hex": fmt_hex(off),
                "virtual_address": vaddr,
                "virtual_address_hex": fmt_hex(vaddr) if vaddr is not None else None,
                "executable_segment": is_executable_file_offset(elf, off, len(pat)),
            })

        status = "unique" if len(matches) == 1 else (
            "not found" if len(matches) == 0 else "ambiguous"
        )

        module_name = pattern_module.get(pat.name)

        results.append({
            "name": pat.name,
            "module": module_name,
            "pattern": pat.raw_pattern,
            "status": status,
            "matches": matches,
        })

        label = f"[{module_name}] {pat.name}" if module_name else pat.name

        if status == "unique":
            m = matches[0]
            vaddr_str = m["virtual_address_hex"] or "not mapped"
            segment_note = "executable" if m["executable_segment"] else "NOT executable/ambiguous"
            print(f"  {label:<36} offset {m['file_offset_hex']:<10} ELF-vaddr {vaddr_str} [{segment_note}]")
        elif status == "not found":
            print(f"  {label:<36} not found")
        else:
            print(f"  {label:<36} {len(matches)} matches, not unique")
            for m in matches[:3]:
                print(f"    offset {m['file_offset_hex']}  vaddr {m['virtual_address_hex']}")

    elapsed = time.time() - start_time

    found_results = [r for r in results if r["status"] == "unique"]
    skipped_results = [r for r in results if r["status"] != "unique"]

    print(f"\n{len(found_results)} found, {len(skipped_results)} skipped, {len(patterns)} total ({elapsed:.2f}s)")

    if found_results:
        print("\nfound:")
        for r in found_results:
            label = f"[{r['module']}] {r['name']}" if r["module"] else r["name"]
            print(f"  {label:<36} {r['matches'][0]['virtual_address_hex']}")

    if skipped_results:
        print("\nskipped:")
        for r in skipped_results:
            label = f"[{r['module']}] {r['name']}" if r["module"] else r["name"]
            reason = "not found in binary" if r["status"] == "not found" else f"{len(r['matches'])} matches, ambiguous"
            print(f"  {label:<36} {reason}")

    if not args.no_file_output:
        out_path = Path(args.output)
        output_doc = {
            "library": str(lib_path),
            "library_size": len(data),
            "elf": {
                "class": "64-bit" if elf.is_64bit else "32-bit",
                "machine": elf.machine,
                "type": "ET_DYN" if elf.e_type == 3 else "ET_EXEC",
                "address_note": "virtual_address is an ELF virtual address; runtime address requires the process load bias",
            },
            "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "results": results,
        }
        out_path.write_text(json.dumps(output_doc, indent=2))
        print(f"\nsaved to {out_path}")

    if args.emit_config:
        n = emit_config(results, args.emit_config)
        print(f"config written to {args.emit_config} ({n} offsets)")

    if args.compare:
        try:
            old_doc = load_result_file(args.compare)
        except CompareError as e:
            print(f"error: {e}", file=sys.stderr)
            sys.exit(1)

        new_doc = {"results": results}
        rows = compare_results(old_doc, new_doc)

        print(f"\ncompare against {args.compare}:")
        for row in rows:
            name = row["name"]
            change = row["change"]
            old_a = row["old_address"]
            new_a = row["new_address"]

            if change == "unchanged":
                print(f"  {name:<28} unchanged  {hex(new_a)}")
            elif change == "moved":
                print(f"  {name:<28} moved      {hex(old_a)} -> {hex(new_a)}")
            elif change == "broken":
                print(f"  {name:<28} broken     was {hex(old_a)}, now unresolved")
            elif change == "resolved":
                print(f"  {name:<28} resolved   now {hex(new_a)}")
            elif change == "new":
                print(f"  {name:<28} new        {hex(new_a) if new_a is not None else 'unresolved'}")
            elif change == "removed":
                print(f"  {name:<28} removed    was {hex(old_a) if old_a is not None else 'unresolved'}")
            else:
                print(f"  {name:<28} still unresolved")


if __name__ == "__main__":
    main()
