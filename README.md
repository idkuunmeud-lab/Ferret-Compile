# Ferret-Compile

Signature scanner for compiled .so libraries. Scans a binary for byte
patterns and resolves each match to a file offset and an ELF virtual address.
The runtime address is different: for a shared object it also requires
the process load bias, which this offline scanner cannot know.

Built for finding function offsets in native Android libraries like
libminecraftpe.so, where offsets shift between game versions. Works
on any ELF .so file. Pure Python, no dependencies, runs in Termux or
any Linux system with Python 3.

## How it works

An ELF file has program headers describing which parts of the file
get mapped into memory when it's loaded, and at what address. A byte signature can be located in the file and mapped to an ELF virtual
address through its PT_LOAD segment. For a shared object (ET_DYN), the
actual process address also depends on the runtime load bias; an offline
scan cannot determine that value.

The scanner:

1. Parses the ELF program headers to map file offsets to virtual
   addresses.
2. Searches the raw bytes for a pattern. A question mark in the
   pattern matches any byte, so a signature can skip over the parts
   of an instruction that change between builds while still matching
   the parts that don't.
3. Maps file offsets through PT_LOAD segments to ELF virtual addresses.
4. Reports whether the complete match lies in exactly one executable PT_LOAD segment.

A pattern can come back with zero matches (not found), one (unique),
or more than one (ambiguous, needs a tighter pattern). A unique match is
not proof that the signature identifies the intended function: verify the
instruction sequence, executable-segment status, ABI, and exact game build
before using it. ELF virtual addresses are not runtime addresses.

## Requirements

Python 3.8+, nothing else.

## Usage

Single pattern:

    python3 ferret_compile.py libminecraftpe.so -p "E8 ?? ?? ?? ?? 45 8B" -n some_function

Signature file:

    python3 ferret_compile.py libminecraftpe.so -s signatures.json

Multiple signature files as modules:

    python3 ferret_compile.py libminecraftpe.so -m mapping_loader.json

Straight from an APK, no manual extraction needed:

    python3 ferret_compile.py app.apk -m mapping_loader.json

Multiple ABIs in the APK need --abi, e.g. --abi arm64-v8a.

## Signature format

    {
      "signatures": [
        { "name": "some_function", "pattern": "E8 ?? ?? ?? ?? 45 8B" }
      ]
    }

## Module mapping

Groups several signature files together and scans them as one run:

    {
      "modules": [
        { "name": "ui", "file": "modules/ui.json" },
        { "name": "renderer", "file": "modules/renderer.json" }
      ]
    }

Output is grouped by module.

## Output

The output records the ELF type and explicitly notes that runtime load bias is unknown. A match outside one unambiguous executable PT_LOAD segment is flagged for review.\n\nWritten to signature_output.json by default (-o to change the path,
--no-file-output to skip it). Each signature comes back as found
(one match), ambiguous (multiple matches), or not found.

## Comparing scans

--compare <old-file> diffs a new scan against a previous
signature_output.json, so after a game update you can see which
offsets moved, which broke, and which are new.

    python3 ferret_compile.py libminecraftpe.so -m mapping_loader.json --compare old_output.json

## Config output

--emit-config <path> writes just the resolved name-to-address pairs
as flat JSON, for a client to load directly.

    python3 ferret_compile.py libminecraftpe.so -m mapping_loader.json --emit-config offsets.json

## Options

    -p, --pattern       single pattern to search for
    -s, --sigfile       signature file with multiple named patterns
    -m, --mapping       mapping file listing multiple signature files as modules
    -n, --name          name for a single -p pattern
    -o, --output        output file path (default: signature_output.json)
    --max-matches       max matches reported per signature before it's ambiguous (default: 10)
    --no-file-output    print only, skip writing the output file
    --lib-name          library filename to extract from an APK (default: libminecraftpe.so)
    --abi               ABI to extract when the APK has more than one
    --compare           diff against a previous signature_output.json
    --emit-config       write a flat name-to-address JSON file

## Layout

    ferret_compile.py    entry point
    ferret/elf.py         ELF parsing
    ferret/scanner.py     pattern matching
    ferret/sigfile.py     signature file loading
    ferret/mapping.py     module mapping loading
    ferret/apk.py         APK extraction
    ferret/compare.py     scan diffing
    ferret/config_emit.py config output
    modules/               default signature files
    mapping_loader.json   default module mapping

## License

BSD 3-Clause. See LICENSE.
