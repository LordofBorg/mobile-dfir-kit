"""Offline dump entropy/signature analyzer, EXIF extractor, and UTC timeline builder."""

import json
import math
import re
import struct
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

from mobile_dfir_kit.custody import sha256_file
from mobile_dfir_kit.models import (
    ArtifactEntry,
    CustodyRecord,
    DumpAnalysis,
    TimelineEvent,
)

_TRIAGE_TELEMETRY_FILES = frozenset(
    {
        "airplane_mode.txt",
        "getenforce.txt",
        "getprop.txt",
        "packages.txt",
        "partitions.txt",
        "usagestats.txt",
    }
)
_USAGESTATS_RE = re.compile(
    r'time="(?P<ts>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})"\s+type=(?P<etype>\S+)\s+package=(?P<pkg>\S+)'
)
_TZ_OFFSET_RE = re.compile(r"^(?P<sign>[+-])(?P<hh>\d{2}):?(?P<mm>\d{2})$")


def shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    total = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        prob = count / total
        entropy -= prob * math.log2(prob)
    return round(entropy, 4)


def classify_entropy(entropy: float) -> str:
    """Classify dump payload by mathematical Shannon entropy intervals."""
    if entropy < 0.5:
        return "empty_or_uniform"
    if entropy < 7.2:
        return "plaintext_or_structured"
    return "compressed_or_encrypted"


def detect_signatures(data: bytes) -> list[str]:
    """Check known magic headers at standard offsets inside a raw dump."""
    found: list[str] = []
    if data[:8] == b"EFI PART" or data[512:520] == b"EFI PART" or data[4096:4104] == b"EFI PART":
        found.append("EFI PART")
    if data[:4] == b"\x3a\xff\x26\xed":
        found.append("Android sparse")
    if len(data) >= 1082 and data[1080:1082] == b"\x53\xef":
        found.append("ext4 superblock")
    if len(data) >= 1028 and data[1024:1028] == b"\x10\x20\xf5\xf2":
        found.append("F2FS")
    if data[:4] == b"\x7fELF":
        found.append("ELF")
    if data[:8] == b"ANDROID!":
        found.append("Android boot image")
    if data[:4] == b"MMM\x01":
        found.append("MTK Preloader")
    return found


def analyze_dump(path: Path) -> DumpAnalysis:
    """Compute SHA-256, zero ratio, Shannon entropy, classification, and magic headers."""
    raw = path.read_bytes()
    size = len(raw)
    entropy = shannon_entropy(raw)
    zero_ratio = round(raw.count(0) / size, 6) if size > 0 else 0.0
    return DumpAnalysis(
        file_name=path.name,
        size_bytes=size,
        sha256=sha256_file(path),
        shannon_entropy=entropy,
        zero_ratio=zero_ratio,
        classification=classify_entropy(entropy),
        signatures_found=detect_signatures(raw),
    )


def _read_exif_ascii(tiff: bytes, dtype: int, val_count: int, val_or_off: int, endian: str) -> str | None:
    if dtype != 2 or val_count <= 0:
        return None
    if val_count <= 4:
        raw = struct.pack(f"{endian}I", val_or_off)[:val_count]
    elif val_or_off + val_count <= len(tiff):
        raw = tiff[val_or_off : val_or_off + val_count]
    else:
        return None
    return raw.split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip() or None


def _read_ifd(tiff: bytes, offset: int, endian: str) -> dict[int, tuple[int, int, int]]:
    if offset + 2 > len(tiff):
        return {}
    count = struct.unpack_from(f"{endian}H", tiff, offset)[0]
    tags: dict[int, tuple[int, int, int]] = {}
    for i in range(count):
        entry_off = offset + 2 + i * 12
        if entry_off + 12 > len(tiff):
            break
        tag, dtype, val_count, val_or_off = struct.unpack_from(f"{endian}HHII", tiff, entry_off)
        tags[tag] = (dtype, val_count, val_or_off)
    return tags


def _exif_to_utc_iso(raw_dt: str, tz_offset: str | None) -> tuple[str | None, list[str]]:
    notes: list[str] = []
    try:
        dt = datetime.strptime(raw_dt, "%Y:%m:%d %H:%M:%S")
    except ValueError:
        return None, ["Unrecognized EXIF timestamp format"]

    if tz_offset:
        if tz_offset.upper() == "Z":
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), notes
        match = _TZ_OFFSET_RE.match(tz_offset)
        if match:
            sign = 1 if match.group("sign") == "+" else -1
            delta = timedelta(hours=int(match.group("hh")), minutes=int(match.group("mm"))) * sign
            utc_dt = dt.replace(tzinfo=timezone(delta)).astimezone(timezone.utc)
            return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ"), notes

    notes.append("EXIF offset absent; formatted as UTC")
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), notes


def extract_jpeg_exif(path: Path) -> tuple[str | None, str | None, list[str]]:
    """Safely extract (timestamp_utc, camera_model, notes) from a JPEG APP1 Exif block."""
    try:
        data = path.read_bytes()
        if len(data) < 4 or data[0:2] != b"\xff\xd8":
            return None, None, []
        pos = 2
        while pos + 4 <= len(data) and data[pos] == 0xFF:
            marker = data[pos + 1]
            if marker in (0xDA, 0xD9):
                break
            seg_len = struct.unpack_from(">H", data, pos + 2)[0]
            if seg_len < 2 or pos + 2 + seg_len > len(data):
                break
            if marker == 0xE1 and data[pos + 4 : pos + 10] == b"Exif\x00\x00":
                tiff = data[pos + 10 : pos + 2 + seg_len]
                if len(tiff) < 8:
                    return None, None, []
                endian = "<" if tiff[0:2] == b"II" else ">" if tiff[0:2] == b"MM" else ""
                if not endian:
                    return None, None, []
                ifd0_off = struct.unpack_from(f"{endian}I", tiff, 4)[0]
                ifd0 = _read_ifd(tiff, ifd0_off, endian)
                sub_ifd: dict[int, tuple[int, int, int]] = {}
                if 0x8769 in ifd0:
                    sub_ifd = _read_ifd(tiff, ifd0[0x8769][2], endian)

                camera_model = (
                    _read_exif_ascii(tiff, *ifd0[0x0110], endian) if 0x0110 in ifd0 else None
                )
                raw_dt = None
                for tag, src in ((0x9003, sub_ifd), (0x0132, ifd0)):
                    if tag in src:
                        raw_dt = _read_exif_ascii(tiff, *src[tag], endian)
                        if raw_dt:
                            break
                if not raw_dt:
                    return None, camera_model, ["No EXIF DateTimeOriginal tag"]

                tz_offset = None
                for tag, src in ((0x9011, sub_ifd), (0x9010, sub_ifd)):
                    if tag in src:
                        tz_offset = _read_exif_ascii(tiff, *src[tag], endian)
                        if tz_offset:
                            break

                ts_utc, notes = _exif_to_utc_iso(raw_dt, tz_offset)
                return ts_utc, camera_model, notes
            pos += 2 + seg_len
    except (OSError, struct.error, ValueError):
        return None, None, ["Malformed EXIF block"]
    return None, None, []


def inspect_pulled_files(adb_raw_dir: Path) -> list[ArtifactEntry]:
    """Recursively scan raw/adb/ for pulled artifacts and extract metadata + JPEG EXIF."""
    if not adb_raw_dir.is_dir():
        return []
    entries: list[ArtifactEntry] = []
    root_resolved = adb_raw_dir.resolve()

    for file_path in sorted(p for p in adb_raw_dir.rglob("*") if p.is_file()):
        rel = file_path.resolve().relative_to(root_resolved).as_posix()
        if rel in _TRIAGE_TELEMETRY_FILES:
            continue

        stat = file_path.stat()
        mtime_utc = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        suffix = file_path.suffix.lower()
        exif_ts: str | None = None
        camera_model: str | None = None
        notes: list[str] = []

        if suffix in (".jpg", ".jpeg"):
            exif_ts, camera_model, exif_notes = extract_jpeg_exif(file_path)
            notes.extend(exif_notes)
            if exif_ts is None and not exif_notes:
                notes.append("No readable EXIF metadata")

        entries.append(
            ArtifactEntry(
                rel_path=rel,
                size_bytes=stat.st_size,
                sha256=sha256_file(file_path),
                extension=suffix or "none",
                mtime_utc=mtime_utc,
                exif_timestamp_utc=exif_ts,
                camera_model=camera_model,
                notes=notes,
            )
        )
    return entries


_IGNORED_USAGESTATS_TYPES = frozenset({"STANDBY_BUCKET_CHANGED", "CONFIGURATION_CHANGE"})


def parse_usagestats_text(text: str) -> list[TimelineEvent]:
    """Extract timestamped user/app activity events from dumpsys usagestats in UTC ISO-8601."""
    events: list[TimelineEvent] = []
    for line in text.splitlines():
        match = _USAGESTATS_RE.search(line)
        if not match:
            continue
        if match.group("etype") in _IGNORED_USAGESTATS_TYPES:
            continue
        ts_iso = match.group("ts").replace(" ", "T") + "Z"
        events.append(
            TimelineEvent(
                timestamp_utc=ts_iso,
                source="usagestats",
                detail=f"{match.group('etype')} -> {match.group('pkg')}",
            )
        )
    return events


def build_timeline(
    artifacts: list[ArtifactEntry],
    custody_records: Iterable[CustodyRecord] = (),
    usagestats_events: Iterable[TimelineEvent] = (),
) -> list[TimelineEvent]:
    """Merge artifact EXIF/mtime, acquisition events, and usagestats into a sorted UTC timeline."""
    merged: list[TimelineEvent] = list(usagestats_events)

    for rec in custody_records:
        if rec.captured_at_utc:
            merged.append(
                TimelineEvent(
                    timestamp_utc=rec.captured_at_utc,
                    source=rec.method or rec.source or "acquisition",
                    detail=f"Evidence acquired: {rec.rel_path} ({rec.size_bytes} B)",
                )
            )

    for item in artifacts:
        if item.exif_timestamp_utc:
            cam = f" [{item.camera_model}]" if item.camera_model else ""
            merged.append(
                TimelineEvent(
                    timestamp_utc=item.exif_timestamp_utc,
                    source="exif",
                    detail=f"Photo EXIF{cam}: {item.rel_path}",
                )
            )
        else:
            merged.append(
                TimelineEvent(
                    timestamp_utc=item.mtime_utc,
                    source="file_mtime",
                    detail=f"File artifact: {item.rel_path} ({item.size_bytes} B)",
                )
            )

    return sorted(merged, key=lambda ev: (ev.timestamp_utc, ev.source, ev.detail))


def save_dumps_state(state_dir: Path, dumps: Iterable[DumpAnalysis]) -> Path:
    """Persist and merge dump analysis entries into state/dumps.json."""
    state_dir.mkdir(parents=True, exist_ok=True)
    dumps_path = state_dir / "dumps.json"
    existing: dict[str, DumpAnalysis] = {}
    if dumps_path.is_file():
        for item in json.loads(dumps_path.read_text(encoding="utf-8")):
            entry = DumpAnalysis(**item)
            existing[entry.file_name] = entry
    for dump in dumps:
        existing[dump.file_name] = dump
    ordered = [existing[k].to_dict() for k in sorted(existing)]
    dumps_path.write_text(json.dumps(ordered, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return dumps_path


def save_artifacts_state(state_dir: Path, artifacts: Iterable[ArtifactEntry]) -> Path:
    """Persist inspected artifact entries into state/artifacts.json."""
    state_dir.mkdir(parents=True, exist_ok=True)
    out = state_dir / "artifacts.json"
    out.write_text(
        json.dumps([a.to_dict() for a in artifacts], indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return out


def save_timeline_state(state_dir: Path, timeline: Iterable[TimelineEvent]) -> Path:
    """Persist unified UTC timeline into state/timeline.json."""
    state_dir.mkdir(parents=True, exist_ok=True)
    out = state_dir / "timeline.json"
    out.write_text(
        json.dumps([ev.to_dict() for ev in timeline], indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return out
