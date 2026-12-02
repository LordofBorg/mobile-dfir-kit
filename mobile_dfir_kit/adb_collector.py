"""Cross-platform read-only ADB logical triage and media collector."""

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

from mobile_dfir_kit.artifact_parser import (
    build_timeline,
    inspect_pulled_files,
    parse_usagestats_text,
    save_artifacts_state,
    save_timeline_state,
)
from mobile_dfir_kit.custody import build_manifest, load_manifest_records
from mobile_dfir_kit.models import ArtifactEntry, DeviceProfile

Runner = Callable[..., subprocess.CompletedProcess[str]]
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PLATFORM_TOOLS_DIR = PROJECT_ROOT / "platform-tools"
_GETPROP_RE = re.compile(r"^\[(?P<key>[^\]]+)\]:\s*\[(?P<val>.*)\]\s*$")
_LS_FILE_RE = re.compile(
    r"^-[rwxstST-]{9}[.+@]?\s+\S+\s+\S+\s+\S+\s+(?P<size>\d+)\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}\s+(?P<name>.+)$"
)


def _adb_executable_name() -> str:
    return "adb.exe" if sys.platform == "win32" else "adb"


def find_adb(platform_tools_dir: Path | None = None) -> Path:
    """Locate adb strictly inside <project_root>/platform-tools (never searches PATH)."""
    exe_name = _adb_executable_name()
    tools_dir = platform_tools_dir if platform_tools_dir is not None else DEFAULT_PLATFORM_TOOLS_DIR
    candidate = tools_dir / exe_name
    if candidate.is_file():
        return candidate
    raise FileNotFoundError(
        f"ADB binary '{exe_name}' not found in '{tools_dir}'. "
        f"Download Android SDK Platform-Tools and place it at '{DEFAULT_PLATFORM_TOOLS_DIR}'."
    )


def parse_getprop(text: str) -> dict[str, str]:
    """Parse `adb shell getprop` output into a key-value dictionary."""
    props: dict[str, str] = {}
    for line in text.splitlines():
        match = _GETPROP_RE.match(line.strip())
        if match:
            props[match.group("key")] = match.group("val")
    return props


def profile_from_adb_outputs(
    serial: str,
    getprop_text: str,
    airplane_val: str,
    getenforce_text: str,
    warnings: list[str] | None = None,
) -> DeviceProfile:
    """Build DeviceProfile from raw ADB command outputs."""
    props = parse_getprop(getprop_text)
    plane_clean = airplane_val.strip()
    airplane_on = plane_clean == "1"
    warn_list = list(warnings or [])
    if not airplane_on and not any("Airplane Mode" in w for w in warn_list):
        warn_list.append(
            f"Airplane Mode is OFF (airplane_mode_on={plane_clean!r}); remote wipe risk exists."
        )

    return DeviceProfile(
        serial=props.get("ro.serialno") or props.get("ro.boot.serialno") or serial,
        manufacturer=props.get("ro.product.manufacturer", "unknown"),
        model=props.get("ro.product.model", "unknown"),
        soc_hardware=props.get("ro.hardware") or props.get("ro.board.platform", "unknown"),
        soc_model=props.get("ro.soc.model") or props.get("ro.vendor.soc.model", "unknown"),
        abi=props.get("ro.product.cpu.abi", "unknown"),
        android_version=props.get("ro.build.version.release", "unknown"),
        security_patch=props.get("ro.build.version.security_patch", "unknown"),
        build_display=props.get("ro.build.display.id", "unknown"),
        flash_locked=props.get("ro.boot.flash.locked", "unknown"),
        verified_boot_state=props.get("ro.boot.verifiedbootstate", "unknown"),
        selinux_mode=getenforce_text.strip() or "unknown",
        crypto_type=props.get("ro.crypto.type", "unknown"),
        crypto_state=props.get("ro.crypto.state", "unknown"),
        debuggable=props.get("ro.debuggable", "unknown"),
        airplane_mode_on=airplane_on,
        warnings=warn_list,
    )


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
    in_list = False
    for line in res.stdout.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("*"):
            continue
        if stripped == "List of devices attached":
            in_list = True
            continue
        if in_list:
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
    raise RuntimeError(f"No authorized adb device ready ({states}).")


def save_triage_state(state_dir: Path, profile: DeviceProfile) -> Path:
    """Persist DeviceProfile into state/triage.json."""
    state_dir.mkdir(parents=True, exist_ok=True)
    out = state_dir / "triage.json"
    out.write_text(json.dumps(profile.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out


def collect_triage(
    case_dir: Path,
    serial: str | None = None,
    runner: Runner | None = None,
    platform_tools_dir: Path | None = None,
) -> DeviceProfile:
    """Run read-only ADB triage, save raw dumps + state/triage.json, and register in manifest."""
    run = runner or _default_runner
    adb = find_adb(platform_tools_dir=platform_tools_dir)
    target_serial = _select_device(adb, serial, run)

    raw_dir = case_dir / "raw" / "adb"
    state_dir = case_dir / "state"
    raw_dir.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)

    commands: dict[str, list[str]] = {
        "airplane_mode.txt": ["shell", "settings", "get", "global", "airplane_mode_on"],
        "getprop.txt": ["shell", "getprop"],
        "getenforce.txt": ["shell", "getenforce"],
        "partitions.txt": ["shell", "cat", "/proc/partitions"],
        "packages.txt": ["shell", "pm", "list", "packages", "-f"],
        "usagestats.txt": ["shell", "dumpsys", "usagestats"],
    }

    captured: list[Path] = []
    outputs: dict[str, str] = {}
    warnings: list[str] = []

    for filename, args in commands.items():
        res = run([str(adb), "-s", target_serial, *args])
        out_path = raw_dir / filename
        out_path.write_text(res.stdout, encoding="utf-8")
        outputs[filename] = res.stdout
        captured.append(out_path)
        if res.returncode != 0 and res.stderr.strip():
            warnings.append(f"Command '{' '.join(args)}' returned {res.returncode}: {res.stderr.strip()}")

    profile = profile_from_adb_outputs(
        serial=target_serial,
        getprop_text=outputs.get("getprop.txt", ""),
        airplane_val=outputs.get("airplane_mode.txt", ""),
        getenforce_text=outputs.get("getenforce.txt", ""),
        warnings=warnings,
    )
    save_triage_state(state_dir, profile)
    build_manifest(case_dir, captured, source="adb", method="adb_triage", merge=True)
    return profile


def pull_media(
    case_dir: Path,
    remote_dir: str = "/sdcard/DCIM/Camera",
    serial: str | None = None,
    max_file_mb: int = 50,
    runner: Runner | None = None,
    platform_tools_dir: Path | None = None,
) -> list[ArtifactEntry]:
    """Read-only pull of media/files from remote_dir, register SHA-256, and update artifacts/timeline."""
    run = runner or _default_runner
    adb = find_adb(platform_tools_dir=platform_tools_dir)
    target_serial = _select_device(adb, serial, run)

    clean_remote = remote_dir.rstrip("/") or "/sdcard/DCIM/Camera"
    rel_sub = clean_remote.lstrip("/")
    if not rel_sub or ".." in Path(rel_sub).parts:
        raise ValueError(f"Unsafe remote directory path: {remote_dir}")

    raw_adb = case_dir / "raw" / "adb"
    local_dir = raw_adb / rel_sub
    local_dir.mkdir(parents=True, exist_ok=True)
    max_bytes = max_file_mb * 1024 * 1024

    ls_res = run([str(adb), "-s", target_serial, "shell", "ls", "-la", clean_remote])
    if ls_res.returncode != 0 or "No such file" in ls_res.stdout or "No such file" in ls_res.stderr:
        raise RuntimeError(f"Remote directory not accessible: {clean_remote}")

    pulled: list[Path] = []
    for line in ls_res.stdout.splitlines():
        match = _LS_FILE_RE.match(line.strip())
        if not match:
            continue
        size = int(match.group("size"))
        name = match.group("name").strip()
        if not name or name in (".", "..") or Path(name).name != name:
            continue
        if size > max_bytes:
            continue
        local_file = local_dir / name
        pull_res = run([str(adb), "-s", target_serial, "pull", f"{clean_remote}/{name}", str(local_file)])
        if pull_res.returncode == 0 and local_file.is_file():
            pulled.append(local_file)

    if pulled:
        build_manifest(case_dir, pulled, source="adb", method="adb_pull", merge=True)

    state_dir = case_dir / "state"
    artifacts = inspect_pulled_files(raw_adb)
    save_artifacts_state(state_dir, artifacts)

    usage_path = raw_adb / "usagestats.txt"
    usage_events = (
        parse_usagestats_text(usage_path.read_text(encoding="utf-8", errors="replace"))
        if usage_path.is_file()
        else []
    )
    timeline = build_timeline(artifacts, load_manifest_records(case_dir), usage_events)
    save_timeline_state(state_dir, timeline)
    return artifacts
