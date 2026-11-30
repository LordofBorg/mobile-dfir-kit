"""Pure-Python GUID Partition Table (GPT) parser and Shannon entropy dump analyzer."""

import json
import math
import struct
import uuid
import zlib
from collections import Counter
from pathlib import Path
from typing import Iterable

from mobile_dfir_kit.custody import sha256_file
from mobile_dfir_kit.models import DumpAnalysis, GptPartition, GptTable

_GPT_HEADER_FMT = "<8sIIIIQQQQ16sQIII"
_GPT_HEADER_MIN_SIZE = 92
_EMPTY_GUID = b"\x00" * 16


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


def classify_entropy(entropy: float, unique_bytes: int) -> str:
    """Classify dump payload randomness into plaintext, structured, or encrypted."""
    if entropy < 0.5 or unique_bytes <= 1:
        return "empty_or_uniform"
    if entropy < 6.8:
        return "plaintext_or_structured"
    return "compressed_or_encrypted"


def parse_gpt(data: bytes, sector_size: int = 512) -> GptTable:
    """Parse primary GPT header and partition entries from a raw binary image."""
    if sector_size not in (512, 4096):
        raise ValueError(f"Unsupported sector size: {sector_size}")

    if len(data) >= sector_size + _GPT_HEADER_MIN_SIZE and data[sector_size : sector_size + 8] == b"EFI PART":
        if data[510:512] != b"\x55\xaa":
            raise ValueError("Missing protective MBR 0x55AA signature at offset 510")
        header_offset = sector_size
    elif len(data) >= _GPT_HEADER_MIN_SIZE and data[0:8] == b"EFI PART":
        header_offset = 0
    else:
        raise ValueError("Valid 'EFI PART' GPT header signature not found")

    raw_hdr = data[header_offset : header_offset + _GPT_HEADER_MIN_SIZE]
    (
        _sig,
        _rev,
        header_size,
        header_crc32,
        _reserved,
        my_lba,
        _backup_lba,
        _first_usable_lba,
        last_usable_lba,
        disk_guid_raw,
        entry_lba,
        num_entries,
        entry_size,
        array_crc32,
    ) = struct.unpack(_GPT_HEADER_FMT, raw_hdr)

    if header_size < _GPT_HEADER_MIN_SIZE or header_offset + header_size > len(data):
        raise ValueError(f"Invalid GPT header size: {header_size}")
    if entry_size < 128:
        raise ValueError(f"Invalid GPT partition entry size: {entry_size}")

    crc_buf = bytearray(data[header_offset : header_offset + header_size])
    crc_buf[16:20] = b"\x00\x00\x00\x00"
    header_crc_verified = (zlib.crc32(crc_buf) & 0xFFFFFFFF) == header_crc32

    entry_offset = header_offset + max(1, entry_lba - my_lba) * sector_size
    expected_array_len = num_entries * entry_size
    available_bytes = max(0, len(data) - entry_offset)

    if available_bytes >= expected_array_len:
        array_crc_verified = (
            zlib.crc32(data[entry_offset : entry_offset + expected_array_len]) & 0xFFFFFFFF
        ) == array_crc32
        entries_to_read = num_entries
    else:
        array_crc_verified = False
        entries_to_read = available_bytes // entry_size

    partitions: list[GptPartition] = []
    for idx in range(entries_to_read):
        pos = entry_offset + idx * entry_size
        entry = data[pos : pos + entry_size]
        type_raw = entry[0:16]
        if type_raw == _EMPTY_GUID:
            continue
        uniq_raw = entry[16:32]
        first_lba, last_lba, attrs = struct.unpack("<QQQ", entry[32:56])
        raw_name = entry[56:128]
        name = raw_name.decode("utf-16-le", errors="replace").split("\x00", 1)[0].strip()
        size_bytes = (last_lba - first_lba + 1) * sector_size if last_lba >= first_lba else 0
        partitions.append(
            GptPartition(
                index=idx + 1,
                name=name or f"part_{idx + 1}",
                type_guid=str(uuid.UUID(bytes_le=type_raw)).upper(),
                unique_guid=str(uuid.UUID(bytes_le=uniq_raw)).upper(),
                first_lba=first_lba,
                last_lba=last_lba,
                size_bytes=size_bytes,
                attributes=attrs,
            )
        )

    return GptTable(
        sector_size=sector_size,
        disk_guid=str(uuid.UUID(bytes_le=disk_guid_raw)).upper(),
        last_usable_lba=last_usable_lba,
        header_crc_verified=header_crc_verified,
        array_crc_verified=array_crc_verified,
        partitions=partitions,
    )


def analyze_dump(path: Path) -> DumpAnalysis:
    """Compute SHA-256, Shannon entropy, and sparse byte markers for a binary dump."""
    raw = path.read_bytes()
    entropy = shannon_entropy(raw)
    unique_bytes = len(set(raw))
    non_zero = len(raw) - raw.count(0)
    non_ff = len(raw) - raw.count(0xFF)
    last_byte = raw[-1] if raw else None
    return DumpAnalysis(
        file_name=path.name,
        size_bytes=len(raw),
        sha256=sha256_file(path),
        shannon_entropy=entropy,
        unique_bytes=unique_bytes,
        non_zero_bytes=non_zero,
        non_ff_bytes=non_ff,
        last_byte=last_byte,
        classification=classify_entropy(entropy, unique_bytes),
    )


def save_dumps_state(state_dir: Path, dumps: Iterable[DumpAnalysis]) -> None:
    """Persist and merge analyzed dump summaries into state/dumps.json."""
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
