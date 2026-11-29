"""Markdown and JSON forensic & security report generator."""

import json
from pathlib import Path
from typing import Any

from mobile_dfir_kit.custody import redact_sensitive
from mobile_dfir_kit.models import CaseReport


def _collect_secrets(report: CaseReport) -> list[str]:
    secrets: list[str] = []
    if report.device and report.device.serial:
        secrets.append(report.device.serial)
    return secrets


def _redact_json_value(value: Any, extra_secrets: list[str]) -> Any:
    if isinstance(value, str):
        return redact_sensitive(value, extra_secrets=extra_secrets)
    if isinstance(value, list):
        return [_redact_json_value(item, extra_secrets) for item in value]
    if isinstance(value, dict):
        return {k: _redact_json_value(v, extra_secrets) for k, v in value.items()}
    return value


def render_markdown_report(report: CaseReport, redact: bool = True) -> str:
    """Render a complete forensic and security posture report in Markdown."""
    lines: list[str] = [
        f"# Mobile-DFIR-Kit Case Report: `{report.case_id}`",
        "",
        f"- **Generated (UTC):** {report.generated_at}",
        f"- **Redaction:** {'ENABLED' if redact else 'DISABLED'}",
        "",
    ]

    if report.device:
        d = report.device
        lines.extend(
            [
                "## 1. Device Profile & Logical Triage (ADB)",
                "",
                "| Parameter | Value |",
                "|---|---|",
                f"| Manufacturer / Model | {d.manufacturer} {d.model} |",
                f"| Serial | {d.serial} |",
                f"| SoC / Hardware | `{d.soc_hardware}` |",
                f"| Android / Security Patch | {d.android_version} ({d.security_patch}) |",
                f"| Crypto Type / State | `{d.crypto_type}` / `{d.crypto_state}` |",
                f"| Verified Boot | `{d.verified_boot_state}` |",
                f"| SELinux | `{d.selinux_mode}` |",
                f"| Airplane Mode (RF Isolated) | `{d.airplane_mode_on}` |",
                "",
            ]
        )
        if d.warnings:
            lines.append("**Collection Warnings:**")
            for warn in d.warnings:
                lines.append(f"- {warn}")
            lines.append("")

    if report.gpt:
        g = report.gpt
        lines.extend(
            [
                "## 2. Physical Flash Layout (GPT)",
                "",
                f"- **Sector Size:** {g.sector_size} bytes",
                f"- **Disk GUID:** `{g.disk_guid}`",
                f"- **Header CRC32 Valid:** `{g.header_crc_verified}` | **Array CRC32 Valid:** `{g.array_crc_verified}`",
                f"- **Parsed Partitions:** {len(g.partitions)}",
                "",
                "| # | Name | First LBA | Last LBA | Size (Bytes) |",
                "|---:|---|---:|---:|---:|",
            ]
        )
        for p in g.partitions:
            lines.append(f"| {p.index} | `{p.name}` | {p.first_lba} | {p.last_lba} | {p.size_bytes} |")
        lines.append("")

    if report.dumps:
        lines.extend(
            [
                "## 3. Binary Service Dump & Entropy Analysis",
                "",
                "| File | Size (B) | Shannon Entropy (bits/B) | Non-Zero B | Last Byte | Classification |",
                "|---|---:|---:|---:|---:|---|",
            ]
        )
        for dm in report.dumps:
            last_hex = f"0x{dm.last_byte:02X}" if dm.last_byte is not None else "N/A"
            lines.append(
                f"| `{dm.file_name}` | {dm.size_bytes} | {dm.shannon_entropy:.4f} | "
                f"{dm.non_zero_bytes} | `{last_hex}` | `{dm.classification}` |"
            )
        lines.append("")

    if report.artifacts:
        lines.extend(
            [
                "## 4. Pulled Storage Artifacts",
                "",
                "| Path | Size (B) | MTime (UTC) | EXIF DateTime | SQLite Tables |",
                "|---|---:|---|---|---|",
            ]
        )
        for art in report.artifacts:
            tables = ", ".join(f"{k}({v})" for k, v in art.sqlite_tables.items()) or "-"
            lines.append(
                f"| `{art.rel_path}` | {art.size_bytes} | {art.mtime_utc} | "
                f"{art.exif_datetime or '-'} | {tables} |"
            )
        lines.append("")

    if report.timeline:
        lines.extend(
            [
                "## 5. Unified Forensic Timeline (Top 50 Events)",
                "",
                "| Timestamp | Source | Detail |",
                "|---|---|---|",
            ]
        )
        for ev in report.timeline[:50]:
            lines.append(f"| {ev.timestamp} | `{ev.source}` | {ev.detail} |")
        lines.append("")

    if report.security:
        s = report.security
        lines.extend(
            [
                "## 6. Security Posture & Threat Model Assessment",
                "",
                f"**Overall Protection Score:** `{s.score}/100`",
                "",
                "| Control | Status | Severity | Detail | Recommendation |",
                "|---|---|---|---|---|",
            ]
        )
        for f in s.findings:
            lines.append(
                f"| {f.control} | `{f.status}` | `{f.severity}` | {f.detail} | {f.recommendation} |"
            )
        lines.append("")

    if report.custody:
        c = report.custody
        lines.extend(
            [
                "## 7. Chain of Custody (SHA-256 Verification)",
                "",
                f"- **Integrity Valid:** `{c.valid}`",
                f"- **Matched Files:** {len(c.matched)} | **Modified:** {len(c.modified)} | **Missing:** {len(c.missing)}",
                "",
            ]
        )

    text = "\n".join(lines)
    if redact:
        text = redact_sensitive(text, extra_secrets=_collect_secrets(report))
    return text


def write_reports(case_dir: Path, report: CaseReport, redact: bool = True) -> tuple[Path, Path]:
    """Write report.md and report.json inside case_dir with optional redaction."""
    case_dir.mkdir(parents=True, exist_ok=True)
    md_path = case_dir / "report.md"
    json_path = case_dir / "report.json"

    md_text = render_markdown_report(report, redact=redact)
    payload = report.to_dict()
    if redact:
        payload = _redact_json_value(payload, _collect_secrets(report))
    raw_json = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"

    md_path.write_text(md_text, encoding="utf-8")
    json_path.write_text(raw_json, encoding="utf-8")
    return md_path, json_path
