import json
from pathlib import Path

from .sigfile import load_signature_file, SigFileError


class MappingError(Exception):
    pass


def load_mapping(mapping_path: str):
    mapping_file = Path(mapping_path)
    if not mapping_file.is_file():
        raise MappingError(f"Mapping file not found: {mapping_path}")

    try:
        raw_text = mapping_file.read_text()
    except OSError as e:
        raise MappingError(f"Could not read mapping file: {e}")

    try:
        doc = json.loads(raw_text)
    except json.JSONDecodeError as e:
        raise MappingError(f"Mapping file is not valid JSON ({e.msg} at line {e.lineno}, col {e.colno})")

    if not isinstance(doc, dict):
        raise MappingError("Mapping file must be a JSON object at the top level")

    if "modules" not in doc:
        raise MappingError("Mapping file is missing the top-level 'modules' key")

    if not isinstance(doc["modules"], list):
        raise MappingError("'modules' must be an array")

    if len(doc["modules"]) == 0:
        raise MappingError("Mapping file has no modules listed")

    base_dir = mapping_file.parent
    modules = []
    seen_names = set()

    for i, entry in enumerate(doc["modules"]):
        if not isinstance(entry, dict):
            raise MappingError(f"Module entry #{i} must be an object")
        if "name" not in entry:
            raise MappingError(f"Module entry #{i} is missing 'name'")
        if "file" not in entry:
            raise MappingError(f"Module entry #{i} is missing 'file'")

        name = entry["name"]
        if not isinstance(name, str) or not name.strip():
            raise MappingError(f"Module entry #{i} has an invalid 'name'")
        if name in seen_names:
            raise MappingError(f"Duplicate module name: '{name}'")
        seen_names.add(name)

        sig_path = base_dir / entry["file"]
        if not sig_path.is_file():
            raise MappingError(f"Module '{name}' points to a missing file: {sig_path}")

        try:
            patterns = load_signature_file(str(sig_path))
        except SigFileError as e:
            raise MappingError(f"Module '{name}' ({sig_path}): {e}")

        modules.append({"name": name, "file": str(sig_path), "patterns": patterns})

    return modules
