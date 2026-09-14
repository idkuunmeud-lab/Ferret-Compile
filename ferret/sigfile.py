import json

from .scanner import compile_pattern, PatternError


class SigFileError(Exception):
    pass


def load_signature_file(path: str):
    try:
        with open(path, "r") as f:
            data = json.load(f)
    except FileNotFoundError:
        raise SigFileError(f"Signature file not found: {path}")
    except json.JSONDecodeError as e:
        raise SigFileError(f"Signature file is not valid JSON: {e}")

    if "signatures" not in data or not isinstance(data["signatures"], list):
        raise SigFileError("Signature file must have a top-level 'signatures' array")

    if len(data["signatures"]) == 0:
        raise SigFileError("Signature file has no signatures defined")

    compiled = []
    seen_names = set()
    for i, entry in enumerate(data["signatures"]):
        if "name" not in entry or "pattern" not in entry:
            raise SigFileError(
                f"Signature entry #{i} is missing 'name' or 'pattern'"
            )
        name = entry["name"]
        if name in seen_names:
            raise SigFileError(f"Duplicate signature name: '{name}'")
        seen_names.add(name)

        try:
            compiled.append(compile_pattern(name, entry["pattern"]))
        except PatternError as e:
            raise SigFileError(str(e))

    return compiled
