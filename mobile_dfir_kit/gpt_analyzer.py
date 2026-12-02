"""Pure-Python GUID Partition Table (GPT) parser for 512B eMMC and 4096B UFS dumps."""

import json
import struct
import uuid
import zlib
from pathlib import Path

from mobile_dfir_kit.models import GptPartition, GptTable

_GPT_HEADER_FMT = "<8sIIIIQQQQ16sQIII"
_GPT_HEADER_MIN_SIZE = 92
_EMPTY_GUID = b"\x00" * 16


def parse_gpt(data: bytes, sector_size: int = 512) -> GptTable:
    """Parse primary GPT header and partition entries from raw binary bytes.

    Raises ValueError if the protective MBR, EFI PART signature, or header CRC32 is invalid.
    """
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
    computed_hdr_crc = zlib.crc32(crc_buf) & 0xFFFFFFFF
    if computed_hdr_crc != header_crc32:
        raise ValueError(
            f"GPT header CRC32 mismatch: expected 0x{header_crc32:08X}, got 0x{computed_hdr_crc:08X}"
        )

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
        header_crc_verified=True,
        array_crc_verified=array_crc_verified,
        partitions=partitions,
    )


def save_gpt_state(state_dir: Path, table: GptTable) -> Path:
    """Write parsed GPT table into state/gpt.json."""
    state_dir.mkdir(parents=True, exist_ok=True)
    out = state_dir / "gpt.json"
    out.write_text(json.dumps(table.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out
