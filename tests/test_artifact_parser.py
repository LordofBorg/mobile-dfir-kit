from contextlib import closing
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path
from mobile_dfir_kit.artifact_parser import (
    build_timeline,
    extract_jpeg_exif_datetime,
    inspect_pulled_files,
    parse_usagestats_text,
)


def _build_minimal_jpeg_with_exif(dt_str: str = "2026:11:29 18:15:00") -> bytes:
    """Construct a tiny valid JPEG APP1 Exif payload containing DateTime tag 0x0132."""
    dt_bytes = dt_str.encode("ascii") + b"\x00"
    tiff_header = b"II" + struct.pack("<HI", 42, 8)
    # 1 IFD entry: tag=0x0132 (DateTime), type=2 (ASCII), count=len, value_offset=8+2+12+4=26
    ifd_entry = struct.pack("<HHII", 0x0132, 2, len(dt_bytes), 26)
    ifd = struct.pack("<H", 1) + ifd_entry + struct.pack("<I", 0)
    tiff_data = tiff_header + ifd + dt_bytes
    app1_payload = b"Exif\x00\x00" + tiff_data
    app1 = struct.pack(">HH", 0xFFE1, len(app1_payload) + 2) + app1_payload
    return b"\xff\xd8" + app1 + b"\xff\xd9"


class TestArtifactParser(unittest.TestCase):
    def test_parse_usagestats_extracts_timestamped_events(self) -> None:
        sample = (
            '  time="2026-11-29 18:10:05" type=ACTIVITY_RESUMED package=com.android.contacts class=.Main\n'
            '  time="2026-11-29 18:12:40" type=ACTIVITY_RESUMED package=com.hihonor.notepad class=.Edit\n'
        )
        events = parse_usagestats_text(sample)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0].source, "usagestats")
        self.assertIn("com.android.contacts", events[0].detail)

    def test_inspect_pulled_files_handles_sqlite_valid_exif_and_corrupt_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / "notes.db"
            with closing(sqlite3.connect(db)) as conn:
                conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
                conn.execute("INSERT INTO notes (body) VALUES ('test-artifact')")
                conn.commit()

            good_jpg = root / "photo.jpg"
            good_jpg.write_bytes(_build_minimal_jpeg_with_exif("2026:11:29 18:15:00"))
            self.assertEqual(extract_jpeg_exif_datetime(good_jpg), "2026-11-29 18:15:00")

            bad_jpg = root / "corrupt.jpg"
            bad_jpg.write_bytes(b"not-a-real-jpeg")

            bad_db = root / "corrupt.db"
            bad_db.write_bytes(b"not-sqlite-data")

            entries = inspect_pulled_files(root)
            by_name = {e.rel_path: e for e in entries}
            self.assertEqual(by_name["notes.db"].sqlite_tables, {"notes": 1})
            self.assertEqual(by_name["photo.jpg"].exif_datetime, "2026-11-29 18:15:00")
            self.assertIsNone(by_name["corrupt.jpg"].exif_datetime)
            self.assertEqual(by_name["corrupt.db"].sqlite_tables, {})
            self.assertTrue(any("SQLite" in note for note in by_name["corrupt.db"].notes))

            timeline = build_timeline([], entries)
            self.assertEqual(len(timeline), 4)

    def test_inspect_sqlite_handles_hash_and_spaces_in_filename(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / "notes #1.db"
            with closing(sqlite3.connect(db)) as conn:
                conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY)")
                conn.execute("INSERT INTO items (id) VALUES (1)")
                conn.commit()
            entries = inspect_pulled_files(root)
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0].sqlite_tables, {"items": 1})


if __name__ == "__main__":
    unittest.main()
