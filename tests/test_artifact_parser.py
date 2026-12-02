import os
import struct
import tempfile
import unittest
from pathlib import Path

from mobile_dfir_kit.artifact_parser import analyze_dump, extract_jpeg_exif


def _build_jpeg_with_exif(dt_str: bytes, offset_str: bytes, model_str: bytes) -> bytes:
    """Build a minimal valid JPEG containing IFD0 (Model) and ExifIFD (DateTimeOriginal + OffsetTimeOriginal)."""
    # TIFF little-endian layout:
    # 0..8: header ("II*\x00", ifd0_off=8)
    # 8..: IFD0 with 2 entries (Model=0x0110, ExifIFDPtr=0x8769): 2 + 24 + 4 = 30 bytes (ends at 38)
    # 38..: model_str
    # 60..: ExifIFD with 2 entries (DateTimeOriginal=0x9003, OffsetTimeOriginal=0x9011): 30 bytes (ends at 90)
    # 90..: dt_str (20B)
    # 110..: offset_str (7B)
    tiff = bytearray(128)
    tiff[0:8] = b"II\x2a\x00\x08\x00\x00\x00"
    model_off = 38
    tiff[model_off : model_off + len(model_str)] = model_str
    exif_ifd_off = 60
    dt_off = 90
    tz_off = 110
    tiff[dt_off : dt_off + len(dt_str)] = dt_str
    tiff[tz_off : tz_off + len(offset_str)] = offset_str

    struct.pack_into("<H", tiff, 8, 2)
    struct.pack_into("<HHII", tiff, 10, 0x0110, 2, len(model_str), model_off)
    struct.pack_into("<HHII", tiff, 22, 0x8769, 4, 1, exif_ifd_off)
    struct.pack_into("<I", tiff, 34, 0)

    struct.pack_into("<H", tiff, exif_ifd_off, 2)
    struct.pack_into("<HHII", tiff, exif_ifd_off + 2, 0x9003, 2, len(dt_str), dt_off)
    struct.pack_into("<HHII", tiff, exif_ifd_off + 14, 0x9011, 2, len(offset_str), tz_off)
    struct.pack_into("<I", tiff, exif_ifd_off + 26, 0)

    app1_payload = b"Exif\x00\x00" + bytes(tiff)
    return b"\xff\xd8\xff\xe1" + struct.pack(">H", len(app1_payload) + 2) + app1_payload + b"\xff\xd9"


class TestArtifactParser(unittest.TestCase):
    def test_dump_entropy_classification_and_signatures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            zero_dump = tmp_dir / "zero.bin"
            zero_dump.write_bytes(b"\x00" * 4096)
            zero_res = analyze_dump(zero_dump)
            self.assertEqual(zero_res.classification, "empty_or_uniform")
            self.assertEqual(zero_res.zero_ratio, 1.0)

            boot_dump = tmp_dir / "boot.bin"
            boot_dump.write_bytes(b"ANDROID!" + (b"HONOR_CRT_LX1_META_" * 150))
            boot_res = analyze_dump(boot_dump)
            self.assertEqual(boot_res.classification, "plaintext_or_structured")
            self.assertIn("Android boot image", boot_res.signatures_found)

            enc_dump = tmp_dir / "userdata_sample.bin"
            enc_dump.write_bytes(os.urandom(8192))
            enc_res = analyze_dump(enc_dump)
            self.assertEqual(enc_res.classification, "compressed_or_encrypted")

    def test_extract_jpeg_exif_converts_to_utc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jpg = Path(tmp) / "photo.jpg"
            jpg.write_bytes(_build_jpeg_with_exif(b"2026:11:29 21:20:01\x00", b"+02:00\x00", b"CRT-LX1\x00"))
            ts_utc, model, notes = extract_jpeg_exif(jpg)
            self.assertEqual(ts_utc, "2026-11-29T19:20:01Z")
            self.assertEqual(model, "CRT-LX1")
            self.assertEqual(notes, [])


if __name__ == "__main__":
    unittest.main()
