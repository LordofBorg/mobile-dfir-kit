"""SHA-256 Chain of Custody manifest utilities and identifier redaction."""

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from mobile_dfir_kit.models import (
    CustodyFileStatus,
    CustodyRecord,
    CustodyVerificationResult,
)

MANIFEST_FILENAME = "manifest.sha256.json"
_IMEI_RE = re.compile(r"\b\d{15}\b")
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")
_WIN_ABS_RE = re.compile(r"^[A-Za-z]:[/\\]")


def utc_now_iso() -> str:
    """Return current UTC timestamp in strict ISO-8601 format ending with Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    """Compute hex SHA-256 digest of a file using buffered reads."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _to_manifest_key(case_dir: Path, target: Path) -> str:
    """Return POSIX relative path when inside case_dir, else resolved POSIX path."""
    resolved_root = case_dir.resolve()
    resolved_target = target.resolve()
    try:
        return resolved_target.relative_to(resolved_root).as_posix()
    except ValueError:
        return resolved_target.as_posix()


def _atomic_write_text(path: Path, content: str) -> None:
    """Write text atomically using a temporary sibling file and os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    tmp_path.write_text(content, encoding="utf-8")
    os.replace(tmp_path, path)


def load_manifest_records(case_dir: Path) -> list[CustodyRecord]:
    """Load CustodyRecord entries from case_dir/manifest.sha256.json if present."""
    manifest_path = case_dir / MANIFEST_FILENAME
    if not manifest_path.is_file():
        return []
    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    records: list[CustodyRecord] = []
    for item in payload.get("records", []):
        records.append(
            CustodyRecord(
                rel_path=item["rel_path"],
                size_bytes=int(item["size_bytes"]),
                sha256=item["sha256"],
                captured_at_utc=item.get("captured_at_utc", payload.get("generated_at", "")),
                source=item.get("source", ""),
                method=item.get("method", ""),
            )
        )
    return records


def build_manifest(
    case_dir: Path,
    target_paths: list[Path],
    source: str = "manual",
    method: str = "manual",
    merge: bool = True,
    allow_overwrite: bool = False,
) -> Path:
    """Hash evidence files and atomically update manifest.sha256.json."""
    case_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = case_dir / MANIFEST_FILENAME
    records_by_path: dict[str, CustodyRecord] = {}

    if merge and manifest_path.is_file():
        for rec in load_manifest_records(case_dir):
            records_by_path[rec.rel_path] = rec

    now_utc = utc_now_iso()
    for path in target_paths:
        if not path.is_file():
            continue
        key = _to_manifest_key(case_dir, path)
        digest = sha256_file(path)
        size = path.stat().st_size

        existing = records_by_path.get(key)
        if existing is not None and not allow_overwrite:
            if existing.sha256 != digest or existing.size_bytes != size:
                raise ValueError(
                    f"Refusing to overwrite existing evidence record '{key}' with different hash "
                    "(pass allow_overwrite=True only when explicitly re-acquiring)."
                )
            continue

        records_by_path[key] = CustodyRecord(
            rel_path=key,
            size_bytes=size,
            sha256=digest,
            captured_at_utc=now_utc,
            source=source,
            method=method,
        )

    ordered = [records_by_path[k].to_dict() for k in sorted(records_by_path)]
    payload = {
        "algorithm": "SHA-256",
        "generated_at_utc": now_utc,
        "records": ordered,
    }
    _atomic_write_text(manifest_path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    return manifest_path


def _resolve_manifest_path(target: Path) -> Path:
    if target.is_dir():
        return target / MANIFEST_FILENAME
    return target


def verify_manifest(target: Path) -> CustodyVerificationResult:
    """Verify SHA-256 digests and sizes against manifest.sha256.json."""
    manifest_path = _resolve_manifest_path(target)
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Manifest not found: {manifest_path}")

    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    base_dir = manifest_path.parent
    verified: list[str] = []
    mismatch: list[str] = []
    missing: list[str] = []
    files: list[CustodyFileStatus] = []

    for item in payload.get("records", []):
        rel_path = item["rel_path"]
        expected_size = int(item["size_bytes"])
        expected_sha = item["sha256"]
        source = item.get("source", "")
        method = item.get("method", "")

        is_foreign_abs = rel_path.startswith("/") or bool(_WIN_ABS_RE.match(rel_path))
        if is_foreign_abs:
            file_path = Path(rel_path)
        else:
            file_path = base_dir.joinpath(*rel_path.replace("\\", "/").split("/"))

        if not file_path.is_file():
            missing.append(rel_path)
            status = "MISSING"
        elif file_path.stat().st_size == expected_size and sha256_file(file_path) == expected_sha:
            verified.append(rel_path)
            status = "VERIFIED"
        else:
            mismatch.append(rel_path)
            status = "MISMATCH"

        files.append(
            CustodyFileStatus(
                rel_path=rel_path,
                size_bytes=expected_size,
                sha256=expected_sha,
                status=status,
                source=source,
                method=method,
            )
        )

    return CustodyVerificationResult(
        valid=(not mismatch and not missing),
        verified=verified,
        mismatch=mismatch,
        missing=missing,
        files=files,
    )


def redact_sensitive(text: str, extra_secrets: list[str] | None = None) -> str:
    """Mask IMEI-like digits, MAC addresses, and explicit device serials."""
    result = _IMEI_RE.sub("[REDACTED]", text)
    result = _MAC_RE.sub("[REDACTED]", result)
    for secret in extra_secrets or []:
        cleaned = secret.strip()
        if len(cleaned) >= 4:
            result = result.replace(cleaned, "[REDACTED]")
    return result
