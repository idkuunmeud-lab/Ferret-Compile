import zipfile
from pathlib import Path


class ApkError(Exception):
    pass


KNOWN_ABIS = ["arm64-v8a", "armeabi-v7a", "x86_64", "x86"]


def list_native_libs(apk_path: str, lib_name: str = "libminecraftpe.so"):
    try:
        z = zipfile.ZipFile(apk_path)
    except zipfile.BadZipFile:
        raise ApkError(f"Not a valid APK/zip file: {apk_path}")

    matches = []
    for entry in z.namelist():
        if entry.startswith("lib/") and entry.endswith(f"/{lib_name}"):
            parts = entry.split("/")
            abi = parts[1] if len(parts) > 1 else "unknown"
            matches.append((abi, entry))

    z.close()
    return matches


def extract_library(apk_path: str, lib_name: str = "libminecraftpe.so", abi: str = None, out_dir: str = "."):
    matches = list_native_libs(apk_path, lib_name)

    if not matches:
        raise ApkError(f"'{lib_name}' not found in {apk_path}")

    if abi:
        selected = next((m for m in matches if m[0] == abi), None)
        if selected is None:
            available = ", ".join(m[0] for m in matches)
            raise ApkError(f"ABI '{abi}' not found in APK. Available: {available}")
    elif len(matches) == 1:
        selected = matches[0]
    else:
        available = ", ".join(m[0] for m in matches)
        raise ApkError(
            f"Multiple ABIs found ({available}). Specify one with --abi."
        )

    abi_name, entry_path = selected

    z = zipfile.ZipFile(apk_path)
    data = z.read(entry_path)
    z.close()

    out_path = Path(out_dir) / f"{Path(lib_name).stem}-{abi_name}.so"
    out_path.write_bytes(data)

    return out_path, abi_name
