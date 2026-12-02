"""Forensic Markdown (8-section structure) and JSON report generator."""

import json
from pathlib import Path
from typing import Any

from mobile_dfir_kit.custody import redact_sensitive
from mobile_dfir_kit.models import CaseReport


def _collect_secrets(report: CaseReport) -> list[str]:
    secrets: list[str] = []
    if report.device and report.device.serial and report.device.serial != "unknown":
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
    """Render an 8-section forensic technical report in Markdown."""
    lines: list[str] = [
        f"# Mobile-DFIR-Kit Forensic Case Report: `{report.case_id}`",
        "",
        "## 1. Case Metadata & RF Isolation Status",
        "",
        "| Parameter | Value |",
        "|---|---|",
        f"| Case ID | `{report.case_id}` |",
        f"| Generated (UTC) | `{report.generated_at_utc}` |",
        f"| Tool Version | `mobile-dfir-kit {report.tool_version}` |",
        f"| Identifier Redaction | `{'ENABLED' if redact else 'DISABLED'}` |",
    ]
    if report.device is not None:
        iso_label = (
            "ENABLED (`1`, RF isolation verified)"
            if report.device.airplane_mode_on
            else "DISABLED (`0`, remote wipe risk!)"
        )
        lines.append(f"| Airplane Mode (`airplane_mode_on`) | {iso_label} |")
    else:
        lines.append("| Airplane Mode (`airplane_mode_on`) | Not tested (no ADB triage) |")
    lines.append("")

    if report.device and report.device.warnings:
        lines.append("**Collection Warnings:**")
        for warn in report.device.warnings:
            lines.append(f"- {warn}")
        lines.append("")

    lines.extend(["## 2. Device Identification", ""])
    if report.device:
        d = report.device
        lines.extend(
            [
                "| Parameter | Value |",
                "|---|---|",
                f"| Manufacturer / Model | {d.manufacturer} `{d.model}` |",
                f"| Serial (`ro.serialno`) | `{d.serial}` |",
                f"| SoC Platform / Model / ABI | `{d.soc_hardware}` / `{d.soc_model}` / `{d.abi}` |",
                f"| Android Version / Security Patch | Android {d.android_version} (`{d.security_patch}`) |",
                f"| Build Display ID (`ro.build.display.id`) | `{d.build_display}` |",
                f"| Bootloader / Verified Boot | `flash.locked={d.flash_locked}`, `verifiedbootstate={d.verified_boot_state}` |",
                f"| SELinux / Debuggable | `{d.selinux_mode}`, `ro.debuggable={d.debuggable}` |",
                f"| Encryption (`ro.crypto`) | `{d.crypto_state}` (`{d.crypto_type}`) |",
                "",
            ]
        )
    else:
        lines.extend(["*No logical ADB triage data recorded.*", ""])

    lines.extend(["## 3. Security Mechanism Verification Matrix", ""])
    if report.security and report.security.checks:
        lines.extend(
            [
                "| Layer | Mechanism | Status | Evidence |",
                "|---|---|---|---|",
            ]
        )
        for row in report.security.checks:
            lines.append(f"| {row.layer} | {row.control} | `{row.status}` | {row.evidence} |")
        lines.append("")
        if report.security.cross_layer_observation:
            lines.extend([f"> {report.security.cross_layer_observation}", ""])
    else:
        lines.extend(["*Security verification matrix is unavailable.*", ""])

    lines.extend(["## 4. Hardware BROM Extraction & Flash Partition Table (GPT)", ""])
    if report.brom:
        b = report.brom
        lines.extend(
            [
                "| BROM / eMMC Parameter | Value |",
                "|---|---|",
                f"| SoC HW Code / Chip | `{b.hw_code}` / `{b.chip_name}` |",
                f"| Target Config | `{b.target_config_hex}` (`SBC={b.sbc}`, `SLA={b.sla}`, `DAA={b.daa}`) |",
                f"| Exploit Type / Preloader | `{b.ptype}` (bypass=`{b.bypass_succeeded}`) / `{b.preloader_path or 'auto/none'}` |",
                f"| eMMC ID / CID | `{b.emmc_id}` / `{b.emmc_cid}` |",
                f"| eMMC USER Size | {b.emmc_user_size_bytes} B |",
                "",
            ]
        )
    if report.gpt:
        g = report.gpt
        lines.extend(
            [
                f"- **Sector Size:** {g.sector_size} B | **Disk GUID:** `{g.disk_guid}`",
                f"- **Header CRC32 Valid:** `{g.header_crc_verified}` | **Array CRC32 Valid:** `{g.array_crc_verified}` | **Partitions:** {len(g.partitions)}",
                "",
                "| # | Name | First LBA | Last LBA | Offset (B) | Size (B) |",
                "|---:|---|---:|---:|---:|---:|",
            ]
        )
        for p in g.partitions:
            offset_b = p.first_lba * g.sector_size
            lines.append(
                f"| {p.index} | `{p.name}` | {p.first_lba} | {p.last_lba} | {offset_b} | {p.size_bytes} |"
            )
        lines.append("")
    elif not report.brom:
        lines.extend(["*No BROM extraction or GPT layout recorded.*", ""])

    lines.extend(["## 5. Binary Dump & Entropy Analysis", ""])
    if report.dumps:
        lines.extend(
            [
                "| File | Size (B) | Shannon Entropy | Zero Ratio | Classification | Signatures | SHA-256 |",
                "|---|---:|---:|---:|---|---|---|",
            ]
        )
        for dm in report.dumps:
            sigs = ", ".join(dm.signatures_found) if dm.signatures_found else "-"
            lines.append(
                f"| `{dm.file_name}` | {dm.size_bytes} | {dm.shannon_entropy:.4f} | "
                f"{dm.zero_ratio:.4f} | `{dm.classification}` | {sigs} | `{dm.sha256[:16]}...` |"
            )
        lines.append("")
    else:
        lines.extend(["*No binary dumps analyzed.*", ""])

    lines.extend(["## 6. Unified Forensic Timeline (UTC)", ""])
    if report.timeline:
        core_events = [ev for ev in report.timeline if ev.source != "usagestats"]
        usage_events = [ev for ev in report.timeline if ev.source == "usagestats"]
        shown = sorted(
            core_events + usage_events[-40:],
            key=lambda ev: (ev.timestamp_utc, ev.source, ev.detail),
        )
        lines.extend(
            [
                "| Timestamp (UTC) | Source | Event Detail |",
                "|---|---|---|",
            ]
        )
        for ev in shown:
            lines.append(f"| `{ev.timestamp_utc}` | `{ev.source}` | {ev.detail} |")
        lines.append("")
    else:
        lines.extend(["*No timeline events recorded.*", ""])

    lines.extend(["## 7. Chain of Custody Register (SHA-256)", ""])
    if report.custody:
        c = report.custody
        lines.extend(
            [
                f"- **Overall Integrity Status:** `{'VALID' if c.valid else 'FAILED'}` "
                f"(VERIFIED={len(c.verified)}, MISMATCH={len(c.mismatch)}, MISSING={len(c.missing)})",
                "",
                "| File | Size (B) | Method | SHA-256 | Status |",
                "|---|---:|---|---|---|",
            ]
        )
        for item in c.files:
            lines.append(
                f"| `{item.rel_path}` | {item.size_bytes} | `{item.method or item.source or '-'}` | "
                f"`{item.sha256}` | `{item.status}` |"
            )
        lines.append("")
    else:
        lines.extend(["*Manifest `manifest.sha256.json` not found.*", ""])

    lines.extend(
        [
            "## 8. Scope & Limitations",
            "",
            "- **Logical Level (ADB):** On non-rooted Android devices, SELinux (`Enforcing`) blocks direct access to `/dev/block/*` and `/proc/partitions`; acquisition is limited to system properties, diagnostics, and accessible shared storage.",
            "- **`userdata` Policy & FBE:** Acquisition of `userdata` is blocked by default without `--allow-userdata`; even with physical BROM access, `userdata` contents remain protected by File-Based Encryption (FBE) keys.",
            "- **Hardware Level (BROM):** Physical BROM acquisition on MediaTek devices (e.g., HONOR X8a `MT6768/MT6769`, `HW 0x707`) requires entering BootROM via PCB test-point with battery attached, using `libusb0` (`libusb-win32`) on Windows or native `libusb` on Linux.",
            "",
        ]
    )

    text = "\n".join(lines)
    if redact:
        text = redact_sensitive(text, extra_secrets=_collect_secrets(report))
    return text


def write_reports(case_dir: Path, report: CaseReport, redact: bool = True) -> tuple[Path, Path]:
    """Write report.md and report.json inside case_dir."""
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
