"""Minimal 6-command CLI for Mobile-DFIR-Kit."""

import argparse
import json
import subprocess
import sys
from pathlib import Path

from mobile_dfir_kit import __version__
from mobile_dfir_kit.adb_collector import (
    collect_triage,
    profile_from_adb_outputs,
    pull_media,
    save_triage_state,
)
from mobile_dfir_kit.artifact_parser import (
    analyze_dump,
    build_timeline,
    inspect_pulled_files,
    parse_usagestats_text,
    save_artifacts_state,
    save_dumps_state,
    save_timeline_state,
)
from mobile_dfir_kit.brom_collector import (
    DEFAULT_BROM_PARTITIONS,
    collect_brom,
    parse_brom_log,
    save_brom_state,
)
from mobile_dfir_kit.custody import (
    MANIFEST_FILENAME,
    load_manifest_records,
    utc_now_iso,
    verify_manifest,
)
from mobile_dfir_kit.gpt_analyzer import parse_gpt, save_gpt_state
from mobile_dfir_kit.models import (
    BromAcquisition,
    BromPartitionDump,
    CaseReport,
    DeviceProfile,
    DumpAnalysis,
    GptPartition,
    GptTable,
)
from mobile_dfir_kit.reporter import write_reports
from mobile_dfir_kit.security_eval import evaluate_security


def build_parser() -> argparse.ArgumentParser:
    """Create the 6-command CLI parser."""
    parser = argparse.ArgumentParser(
        prog="mobile-dfir-kit",
        description="Cross-platform Android DFIR triage and MediaTek BROM/GPT toolkit.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_triage = sub.add_parser("triage", help="Collect read-only ADB profile and isolation status.")
    p_triage.add_argument("case_dir", type=Path, help="Case directory.")
    p_triage.add_argument("--serial", type=str, default=None, help="Target ADB device serial.")

    p_pull = sub.add_parser("pull-media", help="Read-only pull of media files with SHA-256 tracking.")
    p_pull.add_argument("case_dir", type=Path, help="Case directory.")
    p_pull.add_argument("--remote", type=str, default="/sdcard/DCIM/Camera", help="Remote directory path.")
    p_pull.add_argument("--serial", type=str, default=None, help="Target ADB device serial.")

    p_brom = sub.add_parser("brom", help="Physical MTK BROM extraction (GPT -> byte-offset partitions).")
    p_brom.add_argument("case_dir", type=Path, help="Case directory.")
    p_brom.add_argument(
        "--partitions",
        type=str,
        default=",".join(DEFAULT_BROM_PARTITIONS),
        help="Comma-separated partition names (default: frp,proinfo).",
    )
    p_brom.add_argument("--ptype", type=str, default="kamakiri", help="Exploit payload type (default: kamakiri).")
    p_brom.add_argument("--preloader", type=Path, default=None, help="Optional preloader binary path.")
    p_brom.add_argument("--sector-size", type=int, choices=(512, 4096), default=512, help="Flash sector size.")
    p_brom.add_argument("--allow-userdata", action="store_true", help="Explicitly permit reading userdata.")

    p_analyze = sub.add_parser("analyze", help="Offline analysis of raw/ and state/ files.")
    p_analyze.add_argument("case_dir", type=Path, help="Case directory.")

    p_report = sub.add_parser("report", help="Generate report.md and report.json with manifest verification.")
    p_report.add_argument("case_dir", type=Path, help="Case directory.")

    p_verify = sub.add_parser("verify", help="Verify evidence integrity against manifest.sha256.json.")
    p_verify.add_argument("case_dir", type=Path, help="Case directory (or path to manifest.sha256.json).")

    return parser


def _load_triage_state(state_dir: Path) -> DeviceProfile | None:
    path = state_dir / "triage.json"
    if not path.is_file():
        return None
    return DeviceProfile(**json.loads(path.read_text(encoding="utf-8")))


def _load_brom_state(state_dir: Path) -> BromAcquisition | None:
    path = state_dir / "brom.json"
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    parts = [BromPartitionDump(**p) for p in data.pop("extracted_partitions", [])]
    return BromAcquisition(**data, extracted_partitions=parts)


def _load_gpt_state(state_dir: Path) -> GptTable | None:
    path = state_dir / "gpt.json"
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    parts = [GptPartition(**p) for p in data.get("partitions", [])]
    return GptTable(
        sector_size=data["sector_size"],
        disk_guid=data["disk_guid"],
        last_usable_lba=data["last_usable_lba"],
        header_crc_verified=data["header_crc_verified"],
        array_crc_verified=data["array_crc_verified"],
        partitions=parts,
    )


def _detect_sector_size(gpt_bytes: bytes, brom: BromAcquisition | None) -> int:
    if brom is not None and brom.sector_size in (512, 4096):
        return brom.sector_size
    if len(gpt_bytes) >= 4104 and gpt_bytes[4096:4104] == b"EFI PART":
        return 4096
    return 512


def analyze_case(case_dir: Path) -> CaseReport:
    """Recompute GPT, dump entropy, artifacts, UTC timeline, and security matrix offline."""
    state_dir = case_dir / "state"
    raw_adb = case_dir / "raw" / "adb"
    raw_brom = case_dir / "raw" / "brom"
    state_dir.mkdir(parents=True, exist_ok=True)

    # 1. Device triage profile
    profile = _load_triage_state(state_dir)
    getprop_path = raw_adb / "getprop.txt"
    if getprop_path.is_file():
        existing_serial = profile.serial if profile else "unknown"
        existing_warnings = profile.warnings if profile else []
        plane_path = raw_adb / "airplane_mode.txt"
        enforce_path = raw_adb / "getenforce.txt"
        part_path = raw_adb / "partitions.txt"
        warnings = list(existing_warnings)
        if not warnings and part_path.is_file() and part_path.stat().st_size == 0:
            warnings.append("cat /proc/partitions returned empty output (non-root / SELinux Enforcing).")
        profile = profile_from_adb_outputs(
            serial=existing_serial,
            getprop_text=getprop_path.read_text(encoding="utf-8", errors="replace"),
            airplane_val=plane_path.read_text(encoding="utf-8", errors="replace") if plane_path.is_file() else "",
            getenforce_text=enforce_path.read_text(encoding="utf-8", errors="replace") if enforce_path.is_file() else "",
            warnings=warnings,
        )
        save_triage_state(state_dir, profile)

    # 2. BROM metadata
    brom = _load_brom_state(state_dir)
    brom_log_path = state_dir / "brom.log"
    if brom_log_path.is_file():
        parsed_brom = parse_brom_log(
            brom_log_path.read_text(encoding="utf-8", errors="replace"),
            ptype=brom.ptype if brom else "kamakiri",
            sector_size=brom.sector_size if brom else 512,
            preloader_path=brom.preloader_path if brom else None,
            gpt_bin_path=brom.gpt_bin_path if brom else None,
        )
        if brom is not None:
            parsed_brom.extracted_partitions = brom.extracted_partitions
            parsed_brom.warnings = brom.warnings
        brom = parsed_brom
        save_brom_state(state_dir, brom)

    # 3. GPT partition table
    gpt_bin = raw_brom / "gpt.bin"
    gpt: GptTable | None = None
    if gpt_bin.is_file():
        gpt_raw = gpt_bin.read_bytes()
        gpt = parse_gpt(gpt_raw, sector_size=_detect_sector_size(gpt_raw, brom))
        save_gpt_state(state_dir, gpt)
    else:
        gpt = _load_gpt_state(state_dir)

    # 4. Binary service dumps
    dumps: list[DumpAnalysis] = []
    if raw_brom.is_dir():
        for bin_path in sorted(raw_brom.glob("*.bin")):
            if bin_path.name == "gpt.bin":
                continue
            dumps.append(analyze_dump(bin_path))
        if dumps:
            save_dumps_state(state_dir, dumps)

    # 5. Pulled storage artifacts & unified UTC timeline
    artifacts = inspect_pulled_files(raw_adb)
    save_artifacts_state(state_dir, artifacts)

    usage_path = raw_adb / "usagestats.txt"
    usage_events = (
        parse_usagestats_text(usage_path.read_text(encoding="utf-8", errors="replace"))
        if usage_path.is_file()
        else []
    )
    custody_records = load_manifest_records(case_dir)
    timeline = build_timeline(artifacts, custody_records, usage_events)
    save_timeline_state(state_dir, timeline)

    # 6. Security verification matrix & optional manifest check
    security = evaluate_security(profile, brom=brom, gpt=gpt, dumps=dumps)
    manifest_path = case_dir / MANIFEST_FILENAME
    custody = verify_manifest(manifest_path) if manifest_path.is_file() else None

    return CaseReport(
        case_id=case_dir.resolve().name,
        generated_at_utc=utc_now_iso(),
        tool_version=__version__,
        device=profile,
        brom=brom,
        gpt=gpt,
        dumps=dumps,
        artifacts=artifacts,
        timeline=timeline,
        security=security,
        custody=custody,
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 on success and 1 on error."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "triage":
            profile = collect_triage(args.case_dir, serial=args.serial)
            print(f"[OK] Triage saved for {profile.manufacturer} {profile.model} ({profile.soc_hardware})")
            return 0

        if args.command == "pull-media":
            artifacts = pull_media(args.case_dir, remote_dir=args.remote, serial=args.serial)
            print(f"[OK] Pulled and cataloged {len(artifacts)} artifact(s).")
            return 0

        if args.command == "brom":
            parts = tuple(p.strip() for p in args.partitions.split(",") if p.strip())
            brom, gpt, dumps = collect_brom(
                args.case_dir,
                partitions=parts,
                ptype=args.ptype,
                preloader=args.preloader,
                sector_size=args.sector_size,
                allow_userdata=args.allow_userdata,
            )
            part_count = len(gpt.partitions) if gpt else 0
            print(f"[OK] BROM collected: HW={brom.hw_code}, GPT partitions={part_count}, dumps={len(dumps)}")
            for warn in brom.warnings:
                print(f"[WARN] {warn}", file=sys.stderr)
            return 0

        if args.command == "analyze":
            report = analyze_case(args.case_dir)
            part_count = len(report.gpt.partitions) if report.gpt else 0
            print(
                f"[OK] Analyzed case '{report.case_id}': GPT={part_count}, "
                f"dumps={len(report.dumps)}, artifacts={len(report.artifacts)}, timeline={len(report.timeline)}"
            )
            return 0

        if args.command == "report":
            report = analyze_case(args.case_dir)
            md_path, json_path = write_reports(args.case_dir, report, redact=True)
            print(f"[OK] Reports written: {md_path} and {json_path}")
            return 0

        if args.command == "verify":
            result = verify_manifest(args.case_dir)
            if len(result.mismatch) == 0 and len(result.missing) == 0:
                print(f"[OK] VERIFIED: {len(result.verified)} file(s) intact.")
                return 0
            print(
                f"[FAIL] MISMATCH={len(result.mismatch)} ({result.mismatch}), "
                f"MISSING={len(result.missing)} ({result.missing})",
                file=sys.stderr,
            )
            return 1
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    return 1
