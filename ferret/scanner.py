from dataclasses import dataclass


class PatternError(Exception):
    pass


@dataclass
class CompiledPattern:
    name: str
    raw_pattern: str
    bytes_values: list

    def __len__(self):
        return len(self.bytes_values)


def compile_pattern(name: str, pattern: str) -> CompiledPattern:
    tokens = pattern.split()
    if not tokens:
        raise PatternError(f"Signature '{name}' has an empty pattern")

    values = []
    for tok in tokens:
        if tok in ("?", "??"):
            values.append(None)
            continue
        if len(tok) != 2:
            raise PatternError(
                f"Signature '{name}': bad token '{tok}' "
                f"(expected 2 hex digits or '?')"
            )
        try:
            values.append(int(tok, 16))
        except ValueError:
            raise PatternError(
                f"Signature '{name}': '{tok}' is not valid hex or a wildcard"
            )

    return CompiledPattern(name=name, raw_pattern=pattern, bytes_values=values)


def find_all(data: bytes, pattern: CompiledPattern, limit: int = None):
    plen = len(pattern)
    if plen == 0:
        return []

    data_len = len(data)
    results = []

    anchor_idx = next(
        (i for i, v in enumerate(pattern.bytes_values) if v is not None), None
    )

    if anchor_idx is None:
        raise PatternError(
            f"Signature '{pattern.name}' is all wildcards -- refusing to scan"
        )

    anchor_byte = pattern.bytes_values[anchor_idx]
    search_start = 0

    while True:
        idx = data.find(bytes([anchor_byte]), search_start)
        if idx == -1:
            break

        candidate_start = idx - anchor_idx
        if candidate_start < 0 or candidate_start + plen > data_len:
            search_start = idx + 1
            continue

        window = data[candidate_start:candidate_start + plen]
        if _matches(window, pattern.bytes_values):
            results.append(candidate_start)
            if limit is not None and len(results) >= limit:
                break

        search_start = idx + 1

    return results


def _matches(window: bytes, values: list) -> bool:
    for b, v in zip(window, values):
        if v is not None and b != v:
            return False
    return True
