import os
import struct
import tempfile
import unittest
import uuid
import zlib
from pathlib import Path
from mobile_dfir_kit.gpt_analyzer import analyze_dump, parse_gpt, shannon_entropy


def build_synthetic_gpt(sector_size: int = 512, truncate_entries: bool = False) -> bytes:
    """Create a valid GPT binary image for testing."""
    mbr = bytearray(sector_size)
    mbr[510:512] = b"\x55\xaa"

    entry_size = 128
    num_entries = 4
    entries = bytearray(entry_size * num_entries)
    type_bytes = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7").bytes_le
    uniq_bytes = uuid.UUID("00000000-0000-0000-0000-000000000001").bytes_le
    name_utf16 = "frp".encode("utf-16-le").ljust(72, b"\x00")
    entries[0:128] = type_bytes + uniq_bytes + struct.pack("<QQQ", 2048, 3071, 0) + name_utf16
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
    raw_entries = bytes(entries[:128]) if truncate_entries else bytes(entries)
    return bytes(mbr) + lba1 + raw_entries


class TestGptAnalyzer(unittest.TestCase):
    def test_parse_gpt_512_and_4096_sectors(self) -> None:
        for sec in (512, 4096):
            table = parse_gpt(build_synthetic_gpt(sec), sector_size=sec)
            self.assertTrue(table.header_crc_verified)
            self.assertTrue(table.array_crc_verified)
            self.assertEqual(len(table.partitions), 1)
            self.assertEqual(table.partitions[0].name, "frp")
            self.assertEqual(table.partitions[0].size_bytes, 1024 * sec)

    def test_parse_gpt_handles_truncated_entry_array_gracefully(self) -> None:
        table = parse_gpt(build_synthetic_gpt(512, truncate_entries=True), sector_size=512)
        self.assertTrue(table.header_crc_verified)
        self.assertFalse(table.array_crc_verified)
        self.assertEqual(table.partitions[0].name, "frp")

    def test_parse_gpt_rejects_missing_efi_signature(self) -> None:
        with self.assertRaises(ValueError):
            parse_gpt(b"\x00" * 2048, sector_size=512)

    def test_parse_gpt_rejects_invalid_mbr_signature_and_accepts_mbrless_lba1(self) -> None:
        valid = bytearray(build_synthetic_gpt(512))
        valid[510:512] = b"\x00\x00"
        with self.assertRaises(ValueError):
            parse_gpt(bytes(valid), sector_size=512)

        mbrless = build_synthetic_gpt(512)[512:]
        table = parse_gpt(mbrless, sector_size=512)
        self.assertTrue(table.header_crc_verified)
        self.assertEqual(table.partitions[0].name, "frp")

    def test_entropy_and_sparse_frp_flag_detection(self) -> None:
        self.assertEqual(shannon_entropy(b""), 0.0)
        self.assertEqual(shannon_entropy(b"\x00" * 1024), 0.0)
        self.assertGreater(shannon_entropy(os.urandom(8192)), 7.8)

        with tempfile.TemporaryDirectory() as tmp:
            frp = Path(tmp) / "frp.bin"
            frp.write_bytes(b"\x00" * 4095 + b"\x01")
            res = analyze_dump(frp)
            self.assertEqual(res.classification, "empty_or_uniform")
            self.assertEqual(res.non_zero_bytes, 1)
            self.assertEqual(res.last_byte, 1)


if __name__ == "__main__":
    unittest.main()
