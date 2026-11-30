"""Cross-platform MediaTek BootROM (BROM) wrapper around local mtkclient."""

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Sequence

from mobile_dfir_kit.custody import build_manifest
from mobile_dfir_kit.gpt_analyzer import analyze_dump, parse_gpt, save_dumps_state
from mobile_dfir_kit.models import BromCollectionResult, DumpAnalysis, GptTable

Runner = Callable[..., subprocess.CompletedProcess[str]]
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MTKCLIENT_DIR = PROJECT_ROOT / "mtkclient"
DEFAULT_BROM_PARTITIONS: tuple[str, ...] = ("frp", "proinfo")


def _mtk_executable_name() -> str:
    return "mtk.exe" if sys.platform == "win32" else "mtk"


def _resolve_python_for_dir(tools_dir: Path) -> str:
    """Prefer a local venv python inside mtkclient directory when present."""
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


def _resolve_in_dir(tools_dir: Path) -> list[str] | None:
    mtk_py = tools_dir / "mtk.py"
    if mtk_py.is_file():
        return [_resolve_python_for_dir(tools_dir), str(mtk_py)]
    exe = tools_dir / _mtk_executable_name()
    if exe.is_file():
        return [str(exe)]
    return None


def find_mtkclient(
    explicit_path: Path | None = None,
    mtkclient_dir: Path | None = None,
) -> list[str]:
    """Locate mtkclient inside the project mtkclient folder or an explicit path."""
    if explicit_path is not None:
        if explicit_path.is_file():
            if explicit_path.suffix == ".py":
                return [_resolve_python_for_dir(explicit_path.parent), str(explicit_path)]
            return [str(explicit_path)]
        if explicit_path.is_dir():
            resolved = _resolve_in_dir(explicit_path)
            if resolved:
                return resolved
        raise FileNotFoundError(f"Explicit mtkclient path not found: {explicit_path}")

    tools_dir = mtkclient_dir if mtkclient_dir is not None else DEFAULT_MTKCLIENT_DIR
    if tools_dir.is_dir():
        resolved = _resolve_in_dir(tools_dir)
        if resolved:
            return resolved

    if mtkclient_dir is not None:
        raise FileNotFoundError(
            f"Could not locate mtk.py or '{_mtk_executable_name()}' in specified mtkclient directory: {tools_dir}"
        )
    raise FileNotFoundError(
        f"Could not locate mtk.py or '{_mtk_executable_name()}' in project mtkclient directory: {tools_dir}. "
        "Place 'mtkclient' inside the project folder or pass --mtkclient-dir / --mtk-path."
    )


def _default_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        **kwargs,
    )


def collect_brom(
    case_dir: Path,
    partitions: Sequence[str] = DEFAULT_BROM_PARTITIONS,
    read_gpt: bool = True,
    sector_size: int = 512,
    allow_userdata: bool = False,
    runner: Runner | None = None,
    mtk_path: Path | None = None,
    mtkclient_dir: Path | None = None,
) -> BromCollectionResult:
    """Acquire GPT and small service partitions via mtkclient, analyze, and hash them."""
    clean_parts = tuple(p.strip() for p in partitions if p.strip())
    if not allow_userdata and any(p.lower() == "userdata" for p in clean_parts):
        raise ValueError(
            "Refusing to dump 'userdata' via BROM (FBE-encrypted; pass --allow-userdata only if explicitly required)."
        )

    mtk_cmd = find_mtkclient(explicit_path=mtk_path, mtkclient_dir=mtkclient_dir)
    run = runner or _default_runner

    raw_brom = case_dir / "raw" / "brom"
    state_dir = case_dir / "state"
    raw_brom.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)

    captured_files: list[Path] = []
    warnings: list[str] = []
    gpt_table: GptTable | None = None

    if read_gpt:
        printgpt_res = run([*mtk_cmd, "printgpt"])
        printgpt_log = raw_brom / "printgpt.txt"
        printgpt_log.write_text(
            (printgpt_res.stdout or "") + ("\n" + printgpt_res.stderr if printgpt_res.stderr else ""),
            encoding="utf-8",
        )
        captured_files.append(printgpt_log)
        if printgpt_res.returncode != 0:
            warnings.append(f"mtkclient printgpt returned {printgpt_res.returncode}: {printgpt_res.stderr.strip()}")

        gpt_bin = raw_brom / "gpt.bin"
        gpt_bytes_len = str(34 * 512 if sector_size == 512 else 6 * 4096)
        ro_res = run([*mtk_cmd, "ro", "0", gpt_bytes_len, str(gpt_bin)])
        if ro_res.returncode == 0 and gpt_bin.is_file() and gpt_bin.stat().st_size > 0:
            gpt_table = parse_gpt(gpt_bin.read_bytes(), sector_size=sector_size)
            (state_dir / "gpt.json").write_text(
                json.dumps(gpt_table.to_dict(), indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            captured_files.append(gpt_bin)
        else:
            warnings.append(
                f"Failed to read raw GPT sectors via BROM (rc={ro_res.returncode}): {ro_res.stderr.strip()}"
            )

    dumps: list[DumpAnalysis] = []
    if clean_parts:
        out_paths = [raw_brom / f"{name}.bin" for name in clean_parts]
        read_res = run(
            [*mtk_cmd, "r", ",".join(clean_parts), ",".join(str(p) for p in out_paths)]
        )
        brom_log = raw_brom / "brom_read.log"
        brom_log.write_text(
            (read_res.stdout or "") + ("\n" + read_res.stderr if read_res.stderr else ""),
            encoding="utf-8",
        )
        captured_files.append(brom_log)
        if read_res.returncode != 0:
            warnings.append(f"mtkclient read returned {read_res.returncode}: {read_res.stderr.strip()}")

        for dump_path in out_paths:
            if dump_path.is_file() and dump_path.stat().st_size > 0:
                dumps.append(analyze_dump(dump_path))
                captured_files.append(dump_path)
            else:
                warnings.append(f"Expected BROM partition dump missing or empty: {dump_path.name}")

        if dumps:
            save_dumps_state(state_dir, dumps)

    if captured_files:
        build_manifest(case_dir, captured_files, merge=True)

    return BromCollectionResult(gpt=gpt_table, dumps=dumps, warnings=warnings)
