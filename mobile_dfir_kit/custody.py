"""SHA-256 Chain of Custody manifest utilities and sensitive identifier redaction."""

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from mobile_dfir_kit.models import CustodyRecord, CustodyVerificationResult

_IMEI_RE = re.compile(r"\b\d{15}\b")
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")
_WIN_ABS_RE = re.compile(r"^[A-Za-z]:[/\\]")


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


def build_manifest(case_dir: Path, target_paths: list[Path], merge: bool = True) -> Path:
    """Hash evidence files and write manifest.sha256.json inside case_dir."""
    case_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = case_dir / "manifest.sha256.json"
    records_by_path: dict[str, CustodyRecord] = {}

    if merge and manifest_path.exists():
        existing = json.loads(manifest_path.read_text(encoding="utf-8"))
        for item in existing.get("records", []):
            rec = CustodyRecord(
                rel_path=item["rel_path"],
                sha256=item["sha256"],
                size_bytes=int(item["size_bytes"]),
            )
            records_by_path[rec.rel_path] = rec

    for path in target_paths:
        if not path.is_file():
            continue
        key = _to_manifest_key(case_dir, path)
        records_by_path[key] = CustodyRecord(
            rel_path=key,
            sha256=sha256_file(path),
            size_bytes=path.stat().st_size,
        )

    ordered = [records_by_path[k].to_dict() for k in sorted(records_by_path)]
    payload = {
        "algorithm": "SHA-256",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "records": ordered,
    }
    manifest_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest_path


def verify_manifest(manifest_path: Path) -> CustodyVerificationResult:
    """Verify SHA-256 digests of all files recorded in manifest.sha256.json."""
    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    base_dir = manifest_path.parent
    matched: list[str] = []
    modified: list[str] = []
    missing: list[str] = []

    for item in payload.get("records", []):
        rel_path = item["rel_path"]
        is_foreign_abs = rel_path.startswith("/") or bool(_WIN_ABS_RE.match(rel_path))
        if is_foreign_abs:
            target = Path(rel_path)
        else:
            target = base_dir.joinpath(*rel_path.replace("\\", "/").split("/"))
        if not target.is_file():
            missing.append(rel_path)
            continue
        if sha256_file(target) == item["sha256"]:
            matched.append(rel_path)
        else:
            modified.append(rel_path)

    return CustodyVerificationResult(
        valid=(not modified and not missing),
        matched=matched,
        modified=modified,
        missing=missing,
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
