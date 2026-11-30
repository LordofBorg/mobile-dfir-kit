"""Command-line interface for Mobile-DFIR-Kit."""

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from mobile_dfir_kit.adb_collector import collect_triage
from mobile_dfir_kit.artifact_parser import build_timeline, inspect_pulled_files, parse_usagestats_text
from mobile_dfir_kit.brom_collector import DEFAULT_BROM_PARTITIONS, collect_brom
from mobile_dfir_kit.custody import build_manifest, verify_manifest
from mobile_dfir_kit.gpt_analyzer import analyze_dump, parse_gpt, save_dumps_state
from mobile_dfir_kit.models import (
    CaseReport,
    DeviceProfile,
    DumpAnalysis,
    GptPartition,
    GptTable,
)
from mobile_dfir_kit.reporter import write_reports
from mobile_dfir_kit.security_eval import evaluate_security


def build_parser() -> argparse.ArgumentParser:
    """Create the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="mobile-dfir-kit",
        description="Cross-platform Android DFIR triage and low-level GPT analysis toolkit.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_triage = sub.add_parser("triage", help="Collect read-only ADB telemetry and bounded artifacts.")
    p_triage.add_argument("--case-dir", type=Path, required=True, help="Output case directory.")
    p_triage.add_argument("--serial", type=str, default=None, help="Target ADB device serial.")
    p_triage.add_argument("--no-pull", action="store_true", help="Skip pulling /sdcard artifacts.")
    p_triage.add_argument("--max-file-mb", type=int, default=25, help="Max pulled file size in MB.")
    p_triage.add_argument(
        "--require-airplane-mode",
        action="store_true",
        help="Abort triage if Airplane Mode is disabled on device.",
    )
    p_triage.add_argument(
        "--platform-tools",
        type=Path,
        default=None,
        help="Path to Android platform-tools directory (defaults to <project>/platform-tools).",
    )
    p_triage.add_argument(
        "--adb-path",
        type=Path,
        default=None,
        help="Explicit path to adb binary (overrides --platform-tools).",
    )

    p_brom = sub.add_parser("brom", help="Collect GPT and service partitions via local mtkclient (BROM).")
    p_brom.add_argument("--case-dir", type=Path, required=True, help="Output case directory.")
    p_brom.add_argument(
        "--partitions",
        nargs="+",
        default=list(DEFAULT_BROM_PARTITIONS),
        help="Partitions to dump via BROM (default: frp proinfo).",
    )
    p_brom.add_argument("--no-gpt", action="store_true", help="Skip reading raw GPT header/entries.")
    p_brom.add_argument("--sector-size", type=int, choices=(512, 4096), default=512, help="GPT sector size.")
    p_brom.add_argument("--allow-userdata", action="store_true", help="Explicitly permit reading userdata.")
    p_brom.add_argument(
        "--mtkclient-dir",
        type=Path,
        default=None,
        help="Path to local mtkclient directory (defaults to <project>/mtkclient).",
    )
    p_brom.add_argument(
        "--mtk-path",
        type=Path,
        default=None,
        help="Explicit path to mtk.py or mtk binary (overrides --mtkclient-dir).",
    )

    p_gpt = sub.add_parser("parse-gpt", help="Parse a raw binary GPT image (LBA 0..33).")
    p_gpt.add_argument("gpt_bin", type=Path, help="Path to raw GPT binary dump.")
    p_gpt.add_argument("--sector-size", type=int, choices=(512, 4096), default=512, help="Flash sector size.")
    p_gpt.add_argument("--case-dir", type=Path, default=None, help="Optional case dir to persist state.")
    p_gpt.add_argument("--out", type=Path, default=None, help="Optional output JSON path.")

    p_dump = sub.add_parser("analyze-dump", help="Analyze Shannon entropy and markers of a binary dump.")
    p_dump.add_argument("dump_path", type=Path, help="Path to raw service partition dump.")
    p_dump.add_argument("--case-dir", type=Path, default=None, help="Optional case dir to persist state.")
    p_dump.add_argument("--out", type=Path, default=None, help="Optional output JSON path.")

    p_verify = sub.add_parser("verify", help="Verify evidence hashes against manifest.sha256.json.")
    p_verify.add_argument("manifest_json", type=Path, help="Path to manifest.sha256.json.")

    p_report = sub.add_parser("report", help="Generate Markdown and JSON forensic & security reports.")
    p_report.add_argument("--case-dir", type=Path, required=True, help="Case directory containing state/raw.")
    p_report.add_argument("--gpt", type=Path, default=None, help="Optional raw GPT binary override.")
    p_report.add_argument("--dumps", type=Path, nargs="*", default=None, help="Optional raw dump overrides.")
    p_report.add_argument("--sector-size", type=int, choices=(512, 4096), default=512, help="GPT sector size.")
    p_report.add_argument("--no-redact", action="store_true", help="Disable serial/IMEI/MAC redaction.")

    return parser


def _load_triage_state(state_dir: Path) -> DeviceProfile | None:
    path = state_dir / "triage.json"
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    return DeviceProfile(**data)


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


def _load_dumps_state(state_dir: Path) -> list[DumpAnalysis]:
    path = state_dir / "dumps.json"
    if not path.is_file():
        return []
    items = json.loads(path.read_text(encoding="utf-8"))
    return [DumpAnalysis(**item) for item in items]


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 on success and 1 on error."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "triage":
            profile = collect_triage(
                case_dir=args.case_dir,
                serial=args.serial,
                pull_sdcard=not args.no_pull,
                max_file_mb=args.max_file_mb,
                require_airplane_mode=args.require_airplane_mode,
                adb_path=args.adb_path,
                platform_tools_dir=args.platform_tools,
            )
            print(f"[OK] Triage saved for {profile.manufacturer} {profile.model} ({profile.soc_hardware})")
            return 0

        if args.command == "brom":
            result = collect_brom(
                case_dir=args.case_dir,
                partitions=tuple(args.partitions),
                read_gpt=not args.no_gpt,
                sector_size=args.sector_size,
                allow_userdata=args.allow_userdata,
                mtk_path=args.mtk_path,
                mtkclient_dir=args.mtkclient_dir,
            )
            part_count = len(result.gpt.partitions) if result.gpt else 0
            print(f"[OK] BROM collected: GPT partitions={part_count}, dumps={len(result.dumps)}")
            for warn in result.warnings:
                print(f"[WARN] {warn}", file=sys.stderr)
            return 0

        if args.command == "parse-gpt":
            if not args.gpt_bin.is_file():
                print(f"[ERROR] GPT binary not found: {args.gpt_bin}", file=sys.stderr)
                return 1
            table = parse_gpt(args.gpt_bin.read_bytes(), sector_size=args.sector_size)
            payload = json.dumps(table.to_dict(), indent=2, ensure_ascii=False) + "\n"
            if args.out:
                args.out.parent.mkdir(parents=True, exist_ok=True)
                args.out.write_text(payload, encoding="utf-8")
            if args.case_dir:
                state_dir = args.case_dir / "state"
                state_dir.mkdir(parents=True, exist_ok=True)
                (state_dir / "gpt.json").write_text(payload, encoding="utf-8")
                build_manifest(args.case_dir, [args.gpt_bin], merge=True)
            print(f"[OK] Parsed {len(table.partitions)} GPT partitions (header CRC valid={table.header_crc_verified})")
            return 0

        if args.command == "analyze-dump":
            if not args.dump_path.is_file():
                print(f"[ERROR] Dump file not found: {args.dump_path}", file=sys.stderr)
                return 1
            analysis = analyze_dump(args.dump_path)
            payload = json.dumps(analysis.to_dict(), indent=2, ensure_ascii=False) + "\n"
            if args.out:
                args.out.parent.mkdir(parents=True, exist_ok=True)
                args.out.write_text(payload, encoding="utf-8")
            if args.case_dir:
                save_dumps_state(args.case_dir / "state", [analysis])
                build_manifest(args.case_dir, [args.dump_path], merge=True)
            print(
                f"[OK] {analysis.file_name}: entropy={analysis.shannon_entropy:.4f} "
                f"class={analysis.classification}"
            )
            return 0

        if args.command == "verify":
            if not args.manifest_json.is_file():
                print(f"[ERROR] Manifest not found: {args.manifest_json}", file=sys.stderr)
                return 1
            result = verify_manifest(args.manifest_json)
            if result.valid:
                print(f"[OK] Chain of Custody valid ({len(result.matched)} files matched).")
                return 0
            print(
                f"[FAIL] Chain of Custody mismatch! modified={result.modified}, missing={result.missing}",
                file=sys.stderr,
            )
            return 1

        if args.command == "report":
            case_dir: Path = args.case_dir
            state_dir = case_dir / "state"
            device = _load_triage_state(state_dir)
            gpt_table = (
                parse_gpt(args.gpt.read_bytes(), sector_size=args.sector_size)
                if args.gpt is not None
                else _load_gpt_state(state_dir)
            )
            dumps = (
                [analyze_dump(p) for p in args.dumps]
                if args.dumps
                else _load_dumps_state(state_dir)
            )
            extra_raw: list[Path] = []
            if args.gpt is not None:
                extra_raw.append(args.gpt)
            if args.dumps:
                extra_raw.extend(args.dumps)
            if extra_raw:
                build_manifest(case_dir, extra_raw, merge=True)

            usage_path = case_dir / "raw" / "adb" / "usagestats.txt"
            usage_events = (
                parse_usagestats_text(usage_path.read_text(encoding="utf-8", errors="replace"))
                if usage_path.is_file()
                else []
            )
            artifacts = inspect_pulled_files(case_dir / "raw" / "adb" / "sdcard")
            timeline = build_timeline(usage_events, artifacts)

            manifest_path = case_dir / "manifest.sha256.json"
            custody_res = verify_manifest(manifest_path) if manifest_path.is_file() else None
            security = evaluate_security(device, gpt=gpt_table, dumps=dumps)

            report = CaseReport(
                case_id=case_dir.resolve().name,
                generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                device=device,
                gpt=gpt_table,
                dumps=dumps,
                artifacts=artifacts,
                timeline=timeline,
                security=security,
                custody=custody_res,
            )
            md_path, json_path = write_reports(case_dir, report, redact=not args.no_redact)
            print(f"[OK] Reports written: {md_path} and {json_path}")
            return 0
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    return 1
