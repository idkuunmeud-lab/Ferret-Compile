import json
from pathlib import Path


def emit_config(results, out_path: str):
    """Emit only unique matches in one executable PT_LOAD segment.

    A unique byte-pattern match in a non-executable segment is not a safe
    function-hook target. Older result files without the executable flag are
    intentionally excluded rather than silently trusted.
    """
    offsets = {}
    for entry in results:
        matches = entry.get("matches", [])
        if len(matches) != 1:
            continue

        match = matches[0]
        if match.get("executable_segment") is not True:
            continue

        address = match.get("virtual_address_hex")
        if not isinstance(address, str) or not address:
            continue

        offsets[entry["name"]] = address

    Path(out_path).write_text(json.dumps(offsets, indent=2))
    return len(offsets)
