"""Forensic artifact inspector (EXIF, SQLite, usagestats) and timeline builder."""

import re
import sqlite3
import struct
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from mobile_dfir_kit.custody import sha256_file
from mobile_dfir_kit.models import ArtifactEntry, TimelineEvent

_USAGESTATS_RE = re.compile(
    r'time="(?P<ts>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})"\s+type=(?P<etype>\S+)\s+package=(?P<pkg>\S+)'
)


def parse_usagestats_text(text: str) -> list[TimelineEvent]:
    """Extract timestamped activity events from Android dumpsys usagestats output."""
    events: list[TimelineEvent] = []
    for line in text.splitlines():
        match = _USAGESTATS_RE.search(line)
        if not match:
            continue
        events.append(
            TimelineEvent(
                timestamp=match.group("ts"),
                source="usagestats",
                detail=f"{match.group('etype')} -> {match.group('pkg')}",
            )
        )
    return events


def _read_exif_ifd_datetime(tiff: bytes, offset: int, endian: str) -> tuple[str | None, int | None]:
    """Read DateTimeOriginal/DateTime or ExifIFDPointer from a TIFF IFD."""
    if offset + 2 > len(tiff):
        return None, None
    count = struct.unpack_from(f"{endian}H", tiff, offset)[0]
    sub_ifd: int | None = None
    fallback_dt: str | None = None
    for i in range(count):
        entry_off = offset + 2 + i * 12
        if entry_off + 12 > len(tiff):
            break
        tag, dtype, val_count, val_or_off = struct.unpack_from(f"{endian}HHII", tiff, entry_off)
        if tag == 0x8769:
            sub_ifd = val_or_off
        elif tag in (0x9003, 0x0132) and dtype == 2 and val_count >= 19:
            if val_or_off + 19 <= len(tiff):
                raw_dt = tiff[val_or_off : val_or_off + 19].decode("ascii", errors="ignore")
                if len(raw_dt) == 19 and raw_dt[4] == ":" and raw_dt[7] == ":":
                    normalized = f"{raw_dt[:4]}-{raw_dt[5:7]}-{raw_dt[8:]}"
                    if tag == 0x9003:
                        return normalized, sub_ifd
                    fallback_dt = normalized
    return fallback_dt, sub_ifd


def extract_jpeg_exif_datetime(path: Path) -> str | None:
    """Safely extract DateTimeOriginal or DateTime from a JPEG APP1 Exif block."""
    try:
        data = path.read_bytes()
        if len(data) < 4 or data[0:2] != b"\xff\xd8":
            return None
        pos = 2
        while pos + 4 <= len(data):
            if data[pos] != 0xFF:
                break
            marker = data[pos + 1]
            if marker in (0xDA, 0xD9):
                break
            seg_len = struct.unpack_from(">H", data, pos + 2)[0]
            if seg_len < 2 or pos + 2 + seg_len > len(data):
                break
            if marker == 0xE1 and data[pos + 4 : pos + 10] == b"Exif\x00\x00":
                tiff = data[pos + 10 : pos + 2 + seg_len]
                if len(tiff) < 8:
                    return None
                endian = "<" if tiff[0:2] == b"II" else ">" if tiff[0:2] == b"MM" else ""
                if not endian:
                    return None
                ifd0_off = struct.unpack_from(f"{endian}I", tiff, 4)[0]
                dt0, sub_ifd = _read_exif_ifd_datetime(tiff, ifd0_off, endian)
                if sub_ifd is not None:
                    dt_sub, _ = _read_exif_ifd_datetime(tiff, sub_ifd, endian)
                    if dt_sub:
                        return dt_sub
                return dt0
            pos += 2 + seg_len
    except (OSError, struct.error, ValueError):
        return None
    return None


def inspect_sqlite_schema(path: Path) -> tuple[dict[str, int], list[str]]:
    """Inspect user tables and row counts in a SQLite file in read-only mode."""
    tables: dict[str, int] = {}
    notes: list[str] = []
    try:
        uri = f"file:{path.resolve().as_posix()}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as conn:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
            for (name,) in rows:
                safe_name = name.replace('"', '""')
                cnt = conn.execute(f'SELECT COUNT(*) FROM "{safe_name}"').fetchone()[0]
                tables[name] = int(cnt)
    except sqlite3.Error as exc:
        notes.append(f"SQLite inspection skipped ({exc})")
    return tables, notes


def inspect_pulled_files(files_dir: Path) -> list[ArtifactEntry]:
    """Scan pulled storage directory and extract file, EXIF, and SQLite metadata."""
    if not files_dir.exists():
        return []
    entries: list[ArtifactEntry] = []
    root_resolved = files_dir.resolve()
    for file_path in sorted(p for p in files_dir.rglob("*") if p.is_file()):
        stat = file_path.stat()
        mtime = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        suffix = file_path.suffix.lower()
        notes: list[str] = []
        exif_dt: str | None = None
        sqlite_tables: dict[str, int] = {}

        if suffix in (".jpg", ".jpeg"):
            exif_dt = extract_jpeg_exif_datetime(file_path)
            if exif_dt is None:
                notes.append("No readable EXIF timestamp")
        elif suffix in (".db", ".sqlite", ".sqlite3"):
            sqlite_tables, db_notes = inspect_sqlite_schema(file_path)
            notes.extend(db_notes)

        entries.append(
            ArtifactEntry(
                rel_path=file_path.resolve().relative_to(root_resolved).as_posix(),
                size_bytes=stat.st_size,
                mtime_utc=mtime,
                sha256=sha256_file(file_path),
                exif_datetime=exif_dt,
                sqlite_tables=sqlite_tables,
                notes=notes,
            )
        )
    return entries


def build_timeline(events: list[TimelineEvent], artifacts: list[ArtifactEntry]) -> list[TimelineEvent]:
    """Merge log events and artifact timestamps into a chronologically sorted timeline."""
    merged = list(events)
    for item in artifacts:
        if item.exif_datetime:
            merged.append(
                TimelineEvent(
                    timestamp=item.exif_datetime,
                    source="exif",
                    detail=f"Photo EXIF timestamp: {item.rel_path}",
                )
            )
        else:
            merged.append(
                TimelineEvent(
                    timestamp=item.mtime_utc,
                    source="file_mtime",
                    detail=f"File artifact: {item.rel_path} ({item.size_bytes} B)",
                )
            )
    return sorted(merged, key=lambda ev: (ev.timestamp, ev.source, ev.detail))
