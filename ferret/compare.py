import json
from pathlib import Path


class CompareError(Exception):
    pass


def load_result_file(path: str):
    try:
        with open(path, "r") as f:
            return json.load(f)
    except FileNotFoundError:
        raise CompareError(f"Result file not found: {path}")
    except json.JSONDecodeError as e:
        raise CompareError(f"Result file is not valid JSON: {e}")


def _status_of(entry):
    matches = entry.get("matches", [])
    if len(matches) == 1:
        return "unique"
    if len(matches) == 0:
        return "not found"
    return "ambiguous"


def _addr_of(entry):
    matches = entry.get("matches", [])
    if len(matches) == 1:
        return matches[0].get("virtual_address")
    return None


def compare_results(old_doc, new_doc):
    old_by_name = {r["name"]: r for r in old_doc.get("results", [])}
    new_by_name = {r["name"]: r for r in new_doc.get("results", [])}

    all_names = sorted(set(old_by_name) | set(new_by_name))
    rows = []

    for name in all_names:
        old_entry = old_by_name.get(name)
        new_entry = new_by_name.get(name)

        if old_entry is None:
            rows.append({"name": name, "change": "new", "old_address": None, "new_address": _addr_of(new_entry)})
            continue
        if new_entry is None:
            rows.append({"name": name, "change": "removed", "old_address": _addr_of(old_entry), "new_address": None})
            continue

        old_status = _status_of(old_entry)
        new_status = _status_of(new_entry)
        old_addr = _addr_of(old_entry)
        new_addr = _addr_of(new_entry)

        if old_status == "unique" and new_status == "unique":
            change = "unchanged" if old_addr == new_addr else "moved"
        elif old_status == "unique" and new_status != "unique":
            change = "broken"
        elif old_status != "unique" and new_status == "unique":
            change = "resolved"
        else:
            change = "still-unresolved"

        rows.append({
            "name": name,
            "change": change,
            "old_address": old_addr,
            "new_address": new_addr,
        })

    return rows
