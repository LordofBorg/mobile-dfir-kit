import struct
import unittest
import uuid
import zlib

from mobile_dfir_kit.gpt_analyzer import parse_gpt


def build_synthetic_gpt(sector_size: int = 512, partitions: tuple[tuple[str, int, int], ...] = (("frp", 2048, 3071),)) -> bytes:
    """Create a valid protective MBR + GPT header + entry array for testing."""
    mbr = bytearray(sector_size)
    mbr[510:512] = b"\x55\xaa"

    entry_size = 128
    num_entries = max(4, len(partitions))
    entries = bytearray(entry_size * num_entries)
    type_bytes = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7").bytes_le
    for idx, (name, first_lba, last_lba) in enumerate(partitions):
        uniq_bytes = uuid.UUID(int=idx + 1).bytes_le
        name_utf16 = name.encode("utf-16-le").ljust(72, b"\x00")
        pos = idx * entry_size
        entries[pos : pos + 128] = type_bytes + uniq_bytes + struct.pack("<QQQ", first_lba, last_lba, 0) + name_utf16

    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF
    header = bytearray(92)
    struct.pack_into(
        "<8sIIIIQQQQ16sQIII",
        header,
        0,
        b"EFI PART",
        0x00010000,
        92,
        0,
        0,
        1,
        10000,
        34,
        9966,
        uuid.UUID("11111111-2222-3333-4444-555555555555").bytes_le,
        2,
        num_entries,
        entry_size,
        entries_crc,
    )
    hdr_crc = zlib.crc32(header) & 0xFFFFFFFF
    struct.pack_into("<I", header, 16, hdr_crc)
    lba1 = bytes(header).ljust(sector_size, b"\x00")
    return bytes(mbr) + lba1 + bytes(entries)


class TestGptAnalyzer(unittest.TestCase):
    def test_valid_gpt_512_emmc_and_4096_ufs(self) -> None:
        for sector_size in (512, 4096):
            table = parse_gpt(build_synthetic_gpt(sector_size), sector_size=sector_size)
            self.assertTrue(table.header_crc_verified)
            self.assertTrue(table.array_crc_verified)
            self.assertEqual(table.sector_size, sector_size)
            self.assertEqual(len(table.partitions), 1)
            self.assertEqual(table.partitions[0].name, "frp")
            self.assertEqual(table.partitions[0].size_bytes, 1024 * sector_size)

    def test_corrupted_header_crc_raises_value_error(self) -> None:
        corrupted = bytearray(build_synthetic_gpt(512))
        corrupted[512 + 24] ^= 0xFF  # flip a byte inside GPT header
        with self.assertRaises(ValueError):
            parse_gpt(bytes(corrupted), sector_size=512)


if __name__ == "__main__":
    unittest.main()
