"""Cross-platform ADB logical triage and bounded artifact collector."""

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

from mobile_dfir_kit.custody import build_manifest
from mobile_dfir_kit.models import DeviceProfile

Runner = Callable[..., subprocess.CompletedProcess[str]]
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PLATFORM_TOOLS_DIR = PROJECT_ROOT / "platform-tools"
_GETPROP_RE = re.compile(r"^\[(?P<key>[^\]]+)\]:\s*\[(?P<val>.*)\]\s*$")
_LS_FILE_RE = re.compile(
    r"^-[rwxstST-]{9}[.+@]?\s+\S+\s+\S+\s+\S+\s+(?P<size>\d+)\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}\s+(?P<name>.+)$"
)


def _adb_executable_name() -> str:
    return "adb.exe" if sys.platform == "win32" else "adb"


def find_adb(
    explicit_path: Path | None = None,
    platform_tools_dir: Path | None = None,
) -> Path:
    """Locate adb executable inside the project platform-tools folder or an explicit path."""
    exe_name = _adb_executable_name()

    if explicit_path is not None:
        if explicit_path.is_file():
            return explicit_path
        if explicit_path.is_dir():
            candidate = explicit_path / exe_name
            if candidate.is_file():
                return candidate
        raise FileNotFoundError(f"Explicit adb path not found: {explicit_path}")

    tools_dir = platform_tools_dir if platform_tools_dir is not None else DEFAULT_PLATFORM_TOOLS_DIR
    candidate = tools_dir / exe_name
    if candidate.is_file():
        return candidate

    if platform_tools_dir is not None:
        raise FileNotFoundError(
            f"Could not locate '{exe_name}' in specified platform-tools directory: {tools_dir}"
        )
    raise FileNotFoundError(
        f"Could not locate '{exe_name}' in project platform-tools directory: {tools_dir}. "
        "Place 'platform-tools' inside the project folder or pass --platform-tools / --adb-path."
    )


def parse_getprop(text: str) -> dict[str, str]:
    """Parse `adb shell getprop` output into a key-value dictionary."""
    props: dict[str, str] = {}
    for line in text.splitlines():
        match = _GETPROP_RE.match(line.strip())
        if match:
            props[match.group("key")] = match.group("val")
    return props


def _default_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        **kwargs,
    )


def _select_device(adb: Path, serial: str | None, runner: Runner) -> str:
    res = runner([str(adb), "devices"])
    if res.returncode != 0:
        raise RuntimeError(f"adb devices failed: {res.stderr.strip()}")

    devices: dict[str, str] = {}
    in_device_list = False
    for line in res.stdout.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("*"):
            continue
        if stripped == "List of devices attached":
            in_device_list = True
            continue
        if not in_device_list:
            continue
        parts = stripped.split()
        if len(parts) >= 2:
            devices[parts[0]] = parts[1]

    if not devices:
        raise RuntimeError("No Android devices detected via adb. Enable USB Debugging and connect device.")

    if serial:
        state = devices.get(serial)
        if state != "device":
            raise RuntimeError(f"Device '{serial}' is not ready (state: {state or 'not found'}).")
        return serial

    ready = [dev for dev, st in devices.items() if st == "device"]
    if ready:
        return ready[0]

    states = ", ".join(f"{dev}={st}" for dev, st in devices.items())
    raise RuntimeError(f"No authorized adb device ready ({states}). Accept USB debugging prompt on device.")


def _pull_bounded_sdcard(
    adb: Path,
    serial: str,
    sdcard_local: Path,
    max_file_mb: int,
    runner: Runner,
    warnings: list[str],
) -> list[Path]:
    pulled: list[Path] = []
    max_bytes = max_file_mb * 1024 * 1024
    subdirs = ["Download", "Documents", "DCIM/Camera"]

    for sub in subdirs:
        remote_dir = f"/sdcard/{sub}"
        ls_res = runner([str(adb), "-s", serial, "shell", "ls", "-la", remote_dir])
        if ls_res.returncode != 0 or "No such file" in ls_res.stdout or "No such file" in ls_res.stderr:
            continue

        target_dir = sdcard_local / sub
        target_dir.mkdir(parents=True, exist_ok=True)
        for line in ls_res.stdout.splitlines():
            m = _LS_FILE_RE.match(line.strip())
            if not m:
                continue
            size = int(m.group("size"))
            name = m.group("name").strip()
            if not name or name in (".", "..") or Path(name).name != name:
                continue
            if size > max_bytes:
                warnings.append(f"Skipped oversized file {remote_dir}/{name} ({size} B > {max_bytes} B)")
                continue
            local_file = target_dir / name
            pull_res = runner([str(adb), "-s", serial, "pull", f"{remote_dir}/{name}", str(local_file)])
            if pull_res.returncode == 0 and local_file.is_file():
                pulled.append(local_file)
            elif pull_res.returncode != 0:
                warnings.append(f"Failed to pull {remote_dir}/{name}: {pull_res.stderr.strip()}")
    return pulled


def collect_triage(
    case_dir: Path,
    serial: str | None = None,
    pull_sdcard: bool = True,
    max_file_mb: int = 25,
    require_airplane_mode: bool = False,
    runner: Runner | None = None,
    adb_path: Path | None = None,
    platform_tools_dir: Path | None = None,
) -> DeviceProfile:
    """Run read-only ADB triage, persist raw outputs and state, and hash raw evidence."""
    run = runner or _default_runner
    adb = find_adb(explicit_path=adb_path, platform_tools_dir=platform_tools_dir)
    target_serial = _select_device(adb, serial, run)

    raw_dir = case_dir / "raw" / "adb"
    state_dir = case_dir / "state"
    raw_dir.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)

    warnings: list[str] = []
    plane_res = run([str(adb), "-s", target_serial, "shell", "settings", "get", "global", "airplane_mode_on"])
    plane_val = plane_res.stdout.strip()
    airplane_on = plane_val == "1"
    if not airplane_on:
        if require_airplane_mode:
            raise RuntimeError(
                f"Forensic isolation check failed: airplane_mode_on={plane_val!r} (expected '1')."
            )
        warnings.append(f"Airplane Mode is OFF (airplane_mode_on={plane_val!r}); device is not RF-isolated.")

    (raw_dir / "airplane_mode.txt").write_text(plane_val + "\n", encoding="utf-8")

    commands: dict[str, list[str]] = {
        "getprop.txt": ["shell", "getprop"],
        "getenforce.txt": ["shell", "getenforce"],
        "partitions.txt": ["shell", "cat", "/proc/partitions"],
        "packages.txt": ["shell", "pm", "list", "packages", "-f"],
        "usagestats.txt": ["shell", "dumpsys", "usagestats"],
    }
    captured_files: list[Path] = [raw_dir / "airplane_mode.txt"]
    outputs: dict[str, str] = {}

    for filename, args in commands.items():
        res = run([str(adb), "-s", target_serial, *args])
        out_path = raw_dir / filename
        out_path.write_text(res.stdout, encoding="utf-8")
        outputs[filename] = res.stdout
        captured_files.append(out_path)
        if res.returncode != 0 and res.stderr.strip():
            warnings.append(f"Command '{' '.join(args)}' returned {res.returncode}: {res.stderr.strip()}")

    if pull_sdcard:
        captured_files.extend(
            _pull_bounded_sdcard(adb, target_serial, raw_dir / "sdcard", max_file_mb, run, warnings)
        )

    props = parse_getprop(outputs.get("getprop.txt", ""))
    profile = DeviceProfile(
        serial=target_serial,
        manufacturer=props.get("ro.product.manufacturer", "unknown"),
        model=props.get("ro.product.model", "unknown"),
        soc_hardware=props.get("ro.hardware") or props.get("ro.board.platform", "unknown"),
        android_version=props.get("ro.build.version.release", "unknown"),
        security_patch=props.get("ro.build.version.security_patch", "unknown"),
        crypto_type=props.get("ro.crypto.type", "unknown"),
        crypto_state=props.get("ro.crypto.state", "unknown"),
        verified_boot_state=props.get("ro.boot.verifiedbootstate", "unknown"),
        selinux_mode=outputs.get("getenforce.txt", "").strip() or "unknown",
        debuggable=props.get("ro.debuggable", "unknown"),
        airplane_mode_on=airplane_on,
        warnings=warnings,
    )

    (state_dir / "triage.json").write_text(
        json.dumps(profile.to_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    build_manifest(case_dir, captured_files, merge=True)
    return profile
