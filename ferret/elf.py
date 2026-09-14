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

    def contains_file_offset(self, offset: int) -> bool:
        return self.file_offset <= offset < self.file_offset + self.file_size

    def to_virtual_address(self, file_offset: int) -> int:
        return self.virtual_addr + (file_offset - self.file_offset)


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


def parse_elf(data: bytes) -> ElfInfo:
    if len(data) < 20 or data[:4] != b"\x7fELF":
        raise ElfParseError("Not a valid ELF file (bad magic)")

    ei_class = data[4]
    ei_data = data[5]

    if ei_class not in (1, 2):
        raise ElfParseError(f"Unknown ELF class byte: {ei_class}")
    if ei_data not in (1, 2):
        raise ElfParseError(f"Unknown ELF data byte: {ei_data}")

    is_64bit = ei_class == 2
    is_little_endian = ei_data == 1
    endian = "<" if is_little_endian else ">"

    if is_64bit:
        header_fmt = endian + "HHIQQQIHHHHHH"
        header_size = struct.calcsize(header_fmt)
        if len(data) < header_size:
            raise ElfParseError("File too short for 64-bit ELF header")
        (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
         e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
         e_shstrndx) = struct.unpack(header_fmt, data[16:16 + header_size])
    else:
        header_fmt = endian + "HHIIIIIHHHHHH"
        header_size = struct.calcsize(header_fmt)
        if len(data) < header_size:
            raise ElfParseError("File too short for 32-bit ELF header")
        (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
         e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
         e_shstrndx) = struct.unpack(header_fmt, data[16:16 + header_size])

    machine_name = MACHINE_NAMES.get(e_machine, f"unknown (0x{e_machine:x})")

    segments = []
    if is_64bit:
        ph_fmt = endian + "IIQQQQQQ"
    else:
        ph_fmt = endian + "IIIIIIII"

    ph_size = struct.calcsize(ph_fmt)

    for i in range(e_phnum):
        start = e_phoff + i * e_phentsize
        end = start + ph_size
        if end > len(data):
            break
        raw = struct.unpack(ph_fmt, data[start:end])

        if is_64bit:
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = raw
        else:
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = raw

        if p_type == PT_LOAD:
            segments.append(LoadSegment(
                file_offset=p_offset,
                virtual_addr=p_vaddr,
                file_size=p_filesz,
                mem_size=p_memsz,
            ))

    return ElfInfo(
        is_64bit=is_64bit,
        is_little_endian=is_little_endian,
        e_type=e_type,
        machine=machine_name,
        load_segments=segments,
    )


def file_offset_to_virtual_address(elf: ElfInfo, file_offset: int):
    for seg in elf.load_segments:
        if seg.contains_file_offset(file_offset):
            return seg.to_virtual_address(file_offset)
    return None
