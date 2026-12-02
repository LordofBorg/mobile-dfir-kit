"""Cross-platform MediaTek BootROM (BROM) two-step extractor via local mtkclient."""

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Sequence

from mobile_dfir_kit.artifact_parser import analyze_dump, save_dumps_state
from mobile_dfir_kit.custody import build_manifest
from mobile_dfir_kit.gpt_analyzer import parse_gpt, save_gpt_state
from mobile_dfir_kit.models import (
    BromAcquisition,
    BromPartitionDump,
    DumpAnalysis,
    GptTable,
)

Runner = Callable[..., subprocess.CompletedProcess[str]]
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MTKCLIENT_DIR = PROJECT_ROOT / "mtkclient"
DEFAULT_BROM_PARTITIONS: tuple[str, ...] = ("frp", "proinfo")

# On Windows 11 (26100/26200), mtkclient's bundled libusb-1.0.dll (v1.0.24) crashes
# with 0xc0000005 on libusb-win32 devices; route PyUSB to libusb0 and enforce >=5000 ms timeout.
_WIN_LIBUSB0_SHIM = (
    "import os, runpy, sys, usb.backend.libusb0, usb.backend.libusb1, usb.core\n"
    "usb.backend.libusb1.get_backend = lambda *a, **kw: usb.backend.libusb0.get_backend()\n"
    "_orig_find = usb.core.find\n"
    "def _find_t(*a, **kw):\n"
    "    r = _orig_find(*a, **kw)\n"
    "    if kw.get('find_all'):\n"
    "        r = list(r)\n"
    "        for d in r:\n"
    "            d.default_timeout = 5000\n"
    "    elif r is not None:\n"
    "        r.default_timeout = 5000\n"
    "    return r\n"
    "usb.core.find = _find_t\n"
    "sys.argv = sys.argv[1:]\n"
    "mtk_dir = os.path.dirname(os.path.abspath(sys.argv[0]))\n"
    "if mtk_dir not in sys.path:\n"
    "    sys.path.insert(0, mtk_dir)\n"
    "runpy.run_path(sys.argv[0], run_name='__main__')\n"
)

_HW_CODE_RE = re.compile(r"HW code:\s*(0x[0-9a-fA-F]+|\d+)", re.IGNORECASE)
_CHIP_RE = re.compile(r"(?:Chip|CPU|Detected):\s*([A-Za-z0-9_/-]+)", re.IGNORECASE)
_TCFG_RE = re.compile(r"Target config:\s*(0x[0-9a-fA-F]+)", re.IGNORECASE)
_BOOL_FLAG_RE = {
    "sbc": re.compile(r"SBC enabled:\s*(True|False)", re.IGNORECASE),
    "sla": re.compile(r"SLA enabled:\s*(True|False)", re.IGNORECASE),
    "daa": re.compile(r"DAA enabled:\s*(True|False)", re.IGNORECASE),
    "mem_read_auth": re.compile(r"Mem read auth:\s*(True|False)", re.IGNORECASE),
    "mem_write_auth": re.compile(r"Mem write auth:\s*(True|False)", re.IGNORECASE),
    "cmd_c8_blocked": re.compile(r"Cmd 0xC8 blocked:\s*(True|False)", re.IGNORECASE),
}
_EMMC_ID_RE = re.compile(r"EMMC ID:\s*(\S+)", re.IGNORECASE)
_EMMC_CID_RE = re.compile(r"EMMC CID:\s*([0-9a-fA-F]+)", re.IGNORECASE)
_EMMC_USER_RE = re.compile(r"EMMC USER Size:\s*(0x[0-9a-fA-F]+|\d+)", re.IGNORECASE)


def _resolve_python_for_dir(tools_dir: Path) -> str:
    """Prefer local .venv/venv python inside mtkclient directory when present."""
    candidates = (
        (
            tools_dir / ".venv" / "Scripts" / "python.exe",
            tools_dir / "venv" / "Scripts" / "python.exe",
        )
        if sys.platform == "win32"
        else (
            tools_dir / ".venv" / "bin" / "python",
            tools_dir / "venv" / "bin" / "python",
        )
    )
    for cand in candidates:
        if cand.is_file():
            return str(cand)
    return sys.executable


def find_mtkclient(mtkclient_dir: Path | None = None) -> tuple[str, Path]:
    """Locate (python_exe, mtk.py) strictly inside <project_root>/mtkclient (no PATH lookup)."""
    tools_dir = mtkclient_dir if mtkclient_dir is not None else DEFAULT_MTKCLIENT_DIR
    mtk_py = tools_dir / "mtk.py"
    if mtk_py.is_file():
        return _resolve_python_for_dir(tools_dir), mtk_py
    raise FileNotFoundError(
        f"mtk.py not found in '{tools_dir}'. "
        f"Clone mtkclient into '{DEFAULT_MTKCLIENT_DIR}' before running BROM extraction."
    )


def build_mtk_command(
    python_exe: str,
    mtk_py: Path,
    mtk_args: Sequence[str],
    platform: str | None = None,
) -> list[str]:
    """Build cross-platform command; on Windows route PyUSB through libusb0 with 5000ms timeout."""
    plat = platform or sys.platform
    if plat == "win32":
        return [python_exe, "-c", _WIN_LIBUSB0_SHIM, str(mtk_py), *mtk_args]
    return [python_exe, str(mtk_py), *mtk_args]


def _default_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
        **kwargs,
    )


def _parse_bool_flag(pattern: re.Pattern[str], text: str) -> bool | None:
    match = pattern.search(text)
    if not match:
        return None
    return match.group(1).lower() == "true"


def parse_brom_log(
    log_text: str,
    ptype: str = "kamakiri",
    sector_size: int = 512,
    preloader_path: str | None = None,
    gpt_bin_path: str | None = None,
) -> BromAcquisition:
    """Parse mtkclient console log into structured BromAcquisition telemetry."""
    hw_m = _HW_CODE_RE.search(log_text)
    chip_m = _CHIP_RE.search(log_text)
    tcfg_m = _TCFG_RE.search(log_text)
    emmc_id_m = _EMMC_ID_RE.search(log_text)
    emmc_cid_m = _EMMC_CID_RE.search(log_text)
    emmc_user_m = _EMMC_USER_RE.search(log_text)

    user_size = 0
    if emmc_user_m:
        raw_val = emmc_user_m.group(1)
        user_size = int(raw_val, 16) if raw_val.lower().startswith("0x") else int(raw_val)

    bypassed = any(
        marker in log_text
        for marker in (
            "Successfully bypassed security",
            "DAXFlash",
            "Kamakiri Run",
            "Dumped offset",
            "EMMC ID:",
        )
    )
    exploit_used = ptype if bypassed and ptype else ("none" if not bypassed else ptype)

    return BromAcquisition(
        hw_code=hw_m.group(1) if hw_m else "unknown",
        chip_name=chip_m.group(1) if chip_m else "unknown",
        target_config_hex=tcfg_m.group(1) if tcfg_m else "unknown",
        sbc=_parse_bool_flag(_BOOL_FLAG_RE["sbc"], log_text),
        sla=_parse_bool_flag(_BOOL_FLAG_RE["sla"], log_text),
        daa=_parse_bool_flag(_BOOL_FLAG_RE["daa"], log_text),
        mem_read_auth=_parse_bool_flag(_BOOL_FLAG_RE["mem_read_auth"], log_text),
        mem_write_auth=_parse_bool_flag(_BOOL_FLAG_RE["mem_write_auth"], log_text),
        cmd_c8_blocked=_parse_bool_flag(_BOOL_FLAG_RE["cmd_c8_blocked"], log_text),
        exploit_used=exploit_used,
        bypass_succeeded=bypassed,
        emmc_id=emmc_id_m.group(1) if emmc_id_m else "unknown",
        emmc_cid=emmc_cid_m.group(1) if emmc_cid_m else "unknown",
        emmc_user_size_bytes=user_size,
        ptype=ptype,
        sector_size=sector_size,
        preloader_path=preloader_path,
        gpt_bin_path=gpt_bin_path,
    )


def save_brom_state(state_dir: Path, brom: BromAcquisition) -> Path:
    """Write BromAcquisition metadata into state/brom.json."""
    state_dir.mkdir(parents=True, exist_ok=True)
    out = state_dir / "brom.json"
    out.write_text(json.dumps(brom.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out


def collect_brom(
    case_dir: Path,
    partitions: Sequence[str] = DEFAULT_BROM_PARTITIONS,
    ptype: str = "kamakiri",
    preloader: Path | None = None,
    sector_size: int = 512,
    allow_userdata: bool = False,
    runner: Runner | None = None,
    mtkclient_dir: Path | None = None,
) -> tuple[BromAcquisition, GptTable | None, list[DumpAnalysis]]:
    """Run two-step read-only BROM extraction: (1) ro raw GPT -> (2) ro partitions by byte offset."""
    clean_parts = tuple(p.strip() for p in partitions if p.strip())
    if not allow_userdata and any(p.lower() == "userdata" for p in clean_parts):
        raise ValueError(
            "Refusing to dump 'userdata' via BROM (protected by policy and FBE; pass --allow-userdata explicitly)."
        )
    if sector_size not in (512, 4096):
        raise ValueError(f"Unsupported sector size: {sector_size}")

    python_exe, mtk_py = find_mtkclient(mtkclient_dir=mtkclient_dir)
    run = runner or _default_runner

    raw_brom = case_dir / "raw" / "brom"
    state_dir = case_dir / "state"
    raw_brom.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)

    base_flags: list[str] = ["--ptype", ptype]
    if preloader is not None:
        base_flags.extend(["--preloader", str(preloader)])
    if sector_size == 4096:
        base_flags.extend(["--sectorsize", "0x1000"])

    log_chunks: list[str] = []
    warnings: list[str] = []
    captured_bins: list[Path] = []

    # Step 1: Read raw protective MBR + primary GPT header + partition array
    gpt_bin = raw_brom / "gpt.bin"
    gpt_bytes_len = 34 * 512 if sector_size == 512 else 6 * 4096
    gpt_cmd = build_mtk_command(python_exe, mtk_py, [*base_flags, "ro", "0", str(gpt_bytes_len), str(gpt_bin)])
    gpt_res = run(gpt_cmd)
    log_chunks.append((gpt_res.stdout or "") + ("\n" + gpt_res.stderr if gpt_res.stderr else ""))

    gpt_table: GptTable | None = None
    if gpt_res.returncode == 0 and gpt_bin.is_file() and gpt_bin.stat().st_size > 0:
        gpt_table = parse_gpt(gpt_bin.read_bytes(), sector_size=sector_size)
        save_gpt_state(state_dir, gpt_table)
        captured_bins.append(gpt_bin)
    else:
        warnings.append(f"Failed to read raw GPT via BROM (rc={gpt_res.returncode}).")

    # Step 2: Point reads by exact byte offsets from our parsed GPT
    dumps: list[DumpAnalysis] = []
    extracted: list[BromPartitionDump] = []
    if clean_parts and gpt_table is not None:
        by_name = {p.name.lower(): p for p in gpt_table.partitions}
        for name in clean_parts:
            part = by_name.get(name.lower())
            if part is None:
                warnings.append(f"Partition '{name}' not found in parsed GPT.")
                continue
            start_byte = part.first_lba * sector_size
            out_path = raw_brom / f"{part.name}.bin"
            ro_cmd = build_mtk_command(
                python_exe,
                mtk_py,
                [*base_flags, "ro", str(start_byte), str(part.size_bytes), str(out_path)],
            )
            ro_res = run(ro_cmd)
            log_chunks.append((ro_res.stdout or "") + ("\n" + ro_res.stderr if ro_res.stderr else ""))
            if ro_res.returncode == 0 and out_path.is_file() and out_path.stat().st_size > 0:
                dumps.append(analyze_dump(out_path))
                captured_bins.append(out_path)
                extracted.append(
                    BromPartitionDump(
                        name=part.name,
                        start_byte=start_byte,
                        size_bytes=part.size_bytes,
                        output_path=f"raw/brom/{out_path.name}",
                    )
                )
            else:
                warnings.append(f"Failed to dump '{part.name}' at offset {start_byte} (rc={ro_res.returncode}).")

    # Keep raw/brom strictly limited to raw device binary dumps
    for temp_name in (".state", "hwparam.json"):
        temp_file = raw_brom / temp_name
        if temp_file.is_file():
            temp_file.unlink()

    full_log = "\n".join(c for c in log_chunks if c.strip())
    (state_dir / "brom.log").write_text(full_log + ("\n" if full_log else ""), encoding="utf-8")

    brom_info = parse_brom_log(
        full_log,
        ptype=ptype,
        sector_size=sector_size,
        preloader_path=str(preloader) if preloader else None,
        gpt_bin_path="raw/brom/gpt.bin" if gpt_bin.is_file() else None,
    )
    brom_info.extracted_partitions = extracted
    brom_info.warnings = warnings
    save_brom_state(state_dir, brom_info)

    if dumps:
        save_dumps_state(state_dir, dumps)
    if captured_bins:
        build_manifest(case_dir, captured_bins, source="brom", method="brom_ro", merge=True)

    return brom_info, gpt_table, dumps
