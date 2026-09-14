import json
from pathlib import Path


def emit_config(results, out_path: str):
    offsets = {}
    for entry in results:
        matches = entry.get("matches", [])
        if len(matches) == 1:
            offsets[entry["name"]] = matches[0]["virtual_address_hex"]

    Path(out_path).write_text(json.dumps(offsets, indent=2))
    return len(offsets)
