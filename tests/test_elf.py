import struct
import unittest

from ferret.elf import (
    ElfParseError,
    file_offset_to_virtual_address,
    is_executable_file_offset,
    parse_elf,
)


def make_elf64(*, p_offset=120, p_vaddr=0x1000, p_filesz=4,
               p_memsz=8, p_flags=5, p_align=8, e_phentsize=56, truncate=False):
    ident = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    header = struct.pack(
        "<HHIQQQIHHHHHH",
        3, 183, 1, 0, 64, 0, 0, 64, e_phentsize, 1, 0, 0, 0
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1, p_flags, p_offset, p_vaddr, 0, p_filesz, p_memsz, p_align
    )
    blob = bytearray(128)
    blob[:16] = ident
    blob[16:64] = header
    blob[64:120] = phdr
    if truncate:
        return bytes(blob[:80])
    return bytes(blob)


class ElfParserTests(unittest.TestCase):
    def test_maps_file_offset_to_elf_virtual_address(self):
        elf = parse_elf(make_elf64())
        self.assertEqual(file_offset_to_virtual_address(elf, 121), 0x1001)

    def test_reports_executable_segment(self):
        elf = parse_elf(make_elf64(p_flags=5))
        self.assertTrue(is_executable_file_offset(elf, 120, 4))

    def test_rejects_non_executable_segment_for_code_signature(self):
        elf = parse_elf(make_elf64(p_flags=4))
        self.assertFalse(is_executable_file_offset(elf, 120, 4))

    def test_rejects_truncated_program_header_table(self):
        with self.assertRaises(ElfParseError):
            parse_elf(make_elf64(truncate=True))

    def test_rejects_program_header_entry_smaller_than_abi(self):
        with self.assertRaises(ElfParseError):
            parse_elf(make_elf64(e_phentsize=40))

    def test_rejects_segment_file_size_larger_than_memory_size(self):
        with self.assertRaises(ElfParseError):
            parse_elf(make_elf64(p_filesz=9, p_memsz=8))

    def test_rejects_segment_extending_past_file(self):
        with self.assertRaises(ElfParseError):
            parse_elf(make_elf64(p_offset=126, p_filesz=8, p_memsz=8, p_align=2))

    def test_rejects_non_power_of_two_segment_alignment(self):
        with self.assertRaises(ElfParseError):
            parse_elf(make_elf64(p_align=3))

    def test_rejects_incongruent_segment_alignment(self):
        with self.assertRaises(ElfParseError):
            parse_elf(make_elf64(p_align=16))


if __name__ == "__main__":
    unittest.main()
