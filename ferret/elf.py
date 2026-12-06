import struct
from dataclasses import dataclass


class ElfParseError(Exception):
    pass


@dataclass
class LoadSegment:
    file_offset: int
    virtual_addr: int
    file_size: int
    mem_size: int
    flags: int = 0

    def contains_file_offset(self, offset: int) -> bool:
        return self.file_offset <= offset < self.file_offset + self.file_size

    def contains_file_range(self, offset: int, size: int) -> bool:
        return (
            size >= 0
            and self.file_offset <= offset
            and offset + size <= self.file_offset + self.file_size
        )

    def to_virtual_address(self, file_offset: int) -> int:
        return self.virtual_addr + (file_offset - self.file_offset)

    @property
    def executable(self) -> bool:
        return bool(self.flags & 0x1)


@dataclass
class ElfInfo:
    is_64bit: bool
    is_little_endian: bool
    e_type: int
    machine: str
    load_segments: list


EM_ARM = 40
EM_AARCH64 = 183
EM_386 = 3
EM_X86_64 = 62

MACHINE_NAMES = {
    EM_ARM: "ARM (32-bit)",
    EM_AARCH64: "AArch64 (ARM64)",
    EM_386: "x86",
    EM_X86_64: "x86-64",
}

PT_LOAD = 1
ET_EXEC = 2
ET_DYN = 3


def parse_elf(data: bytes) -> ElfInfo:
    if len(data) < 16 or data[:4] != b"\x7fELF":
        raise ElfParseError("Not a valid ELF file (bad magic or truncated identification)")

    ei_class = data[4]
    ei_data = data[5]
    ei_version = data[6]

    if ei_class not in (1, 2):
        raise ElfParseError(f"Unknown ELF class byte: {ei_class}")
    if ei_data not in (1, 2):
        raise ElfParseError(f"Unknown ELF data byte: {ei_data}")
    if ei_version != 1:
        raise ElfParseError(f"Unsupported ELF identification version: {ei_version}")

    is_64bit = ei_class == 2
    is_little_endian = ei_data == 1
    endian = "<" if is_little_endian else ">"

    header_fmt = endian + ("HHIQQQIHHHHHH" if is_64bit else "HHIIIIIHHHHHH")
    header_size = struct.calcsize(header_fmt)
    header_end = 16 + header_size
    if len(data) < header_end:
        raise ElfParseError("File too short for complete ELF header")

    (
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
        e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx
    ) = struct.unpack(header_fmt, data[16:header_end])

    if e_version != 1:
        raise ElfParseError(f"Unsupported ELF header version: {e_version}")
    if e_ehsize < header_end:
        raise ElfParseError("ELF header reports an invalid header size")
    if e_type not in (ET_EXEC, ET_DYN):
        raise ElfParseError(f"Unsupported ELF type: {e_type} (expected ET_EXEC or ET_DYN)")

    machine_name = MACHINE_NAMES.get(e_machine, f"unknown (0x{e_machine:x})")
    ph_fmt = endian + ("IIQQQQQQ" if is_64bit else "IIIIIIII")
    ph_size = struct.calcsize(ph_fmt)

    segments = []
    if e_phnum:
        if e_phentsize < ph_size:
            raise ElfParseError("Program-header entry size is smaller than the ELF ABI minimum")
        table_end = e_phoff + e_phnum * e_phentsize
        if e_phoff < header_end or table_end > len(data):
            raise ElfParseError("Program-header table is outside the file bounds")

        for i in range(e_phnum):
            start = e_phoff + i * e_phentsize
            raw = struct.unpack(ph_fmt, data[start:start + ph_size])

            if is_64bit:
                p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = raw
            else:
                p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = raw

            if p_type != PT_LOAD:
                continue
            if p_filesz > p_memsz:
                raise ElfParseError(f"PT_LOAD segment {i} has p_filesz greater than p_memsz")
            if p_align not in (0, 1):
                if p_align & (p_align - 1):
                    raise ElfParseError(f"PT_LOAD segment {i} has a non-power-of-two p_align")
                if p_vaddr % p_align != p_offset % p_align:
                    raise ElfParseError(f"PT_LOAD segment {i} has incongruent p_vaddr and p_offset")
            if p_offset + p_filesz > len(data):
                raise ElfParseError(f"PT_LOAD segment {i} extends beyond the file")

            segments.append(LoadSegment(
                file_offset=p_offset,
                virtual_addr=p_vaddr,
                file_size=p_filesz,
                mem_size=p_memsz,
                flags=p_flags,
            ))

    if not segments:
        raise ElfParseError("ELF contains no file-backed PT_LOAD segments")

    return ElfInfo(
        is_64bit=is_64bit,
        is_little_endian=is_little_endian,
        e_type=e_type,
        machine=machine_name,
        load_segments=segments,
    )


def file_offset_to_virtual_address(elf: ElfInfo, file_offset: int):
    matches = [
        seg.to_virtual_address(file_offset)
        for seg in elf.load_segments
        if seg.contains_file_offset(file_offset)
    ]
    if len(matches) > 1:
        # Overlapping PT_LOAD mappings are unusual; refuse to guess which mapping
        # should be used for an address consumed by a native hook.
        return None
    return matches[0] if matches else None


def is_executable_file_offset(elf: ElfInfo, file_offset: int, size: int = 1) -> bool:
    matches = [
        seg for seg in elf.load_segments
        if seg.contains_file_range(file_offset, size)
    ]
    return len(matches) == 1 and matches[0].executable
