import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import mobile_dfir_kit.adb_collector as adb_collector
from mobile_dfir_kit.adb_collector import collect_triage, find_adb, parse_getprop


class TestAdbCollector(unittest.TestCase):
    def test_find_adb_discovers_project_platform_tools(self) -> None:
        adb = find_adb()
        expected_name = "adb.exe" if sys.platform == "win32" else "adb"
        self.assertEqual(adb, adb_collector.DEFAULT_PLATFORM_TOOLS_DIR / expected_name)
        self.assertTrue(adb.is_file())

    def test_find_adb_does_not_fallback_to_system_path(self) -> None:
        exe_name = "adb.exe" if sys.platform == "win32" else "adb"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            path_dir = tmp_path / "on_path"
            path_dir.mkdir()
            (path_dir / exe_name).write_text("", encoding="utf-8")
            missing_project_tools = tmp_path / "missing_platform_tools"

            with (
                patch.dict(os.environ, {"PATH": str(path_dir)}),
                patch.object(adb_collector, "DEFAULT_PLATFORM_TOOLS_DIR", missing_project_tools),
            ):
                with self.assertRaises(FileNotFoundError):
                    find_adb()

    def test_find_adb_accepts_custom_platform_tools_dir_and_explicit_path(self) -> None:
        exe_name = "adb.exe" if sys.platform == "win32" else "adb"
        with tempfile.TemporaryDirectory() as tmp:
            tools_dir = Path(tmp) / "custom-platform-tools"
            tools_dir.mkdir()
            custom_adb = tools_dir / exe_name
            custom_adb.write_text("", encoding="utf-8")

            self.assertEqual(find_adb(platform_tools_dir=tools_dir), custom_adb)
            self.assertEqual(find_adb(explicit_path=custom_adb), custom_adb)
            self.assertEqual(find_adb(explicit_path=tools_dir), custom_adb)

            with self.assertRaises(FileNotFoundError):
                find_adb(platform_tools_dir=Path(tmp) / "nonexistent")
            with self.assertRaises(FileNotFoundError):
                find_adb(explicit_path=Path(tmp) / "missing_adb")

    def test_parse_getprop_and_collect_triage_with_mock_runner(self) -> None:
        getprop_out = (
            "[ro.product.manufacturer]: [HONOR]\n"
            "[ro.product.model]: [CRT-LX1]\n"
            "[ro.hardware]: [mt6768]\n"
            "[ro.build.version.release]: [12]\n"
            "[ro.build.version.security_patch]: [2023-05-01]\n"
            "[ro.crypto.type]: [file]\n"
            "[ro.crypto.state]: [encrypted]\n"
            "[ro.boot.verifiedbootstate]: [green]\n"
            "[ro.debuggable]: [0]\n"
        )

        def fake_runner(cmd: list[str], **_kwargs) -> subprocess.CompletedProcess[str]:
            joined = " ".join(cmd)
            if joined.endswith("devices"):
                return subprocess.CompletedProcess(cmd, 0, "List of devices attached\nHONOR123\tdevice\n", "")
            if "getprop" in joined:
                return subprocess.CompletedProcess(cmd, 0, getprop_out, "")
            if "airplane_mode_on" in joined:
                return subprocess.CompletedProcess(cmd, 0, "1\n", "")
            if "getenforce" in joined:
                return subprocess.CompletedProcess(cmd, 0, "Enforcing\n", "")
            return subprocess.CompletedProcess(cmd, 0, "ok\n", "")

        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp)
            fake_adb = case_dir / "fake_adb"
            fake_adb.write_text("", encoding="utf-8")
            profile = collect_triage(
                case_dir,
                pull_sdcard=False,
                runner=fake_runner,
                adb_path=fake_adb,
            )
            self.assertEqual(profile.serial, "HONOR123")
            self.assertEqual(profile.soc_hardware, "mt6768")
            self.assertEqual(profile.crypto_type, "file")
            self.assertTrue(profile.airplane_mode_on)
            self.assertTrue((case_dir / "raw" / "adb" / "getprop.txt").exists())
            self.assertTrue((case_dir / "state" / "triage.json").exists())
            saved = json.loads((case_dir / "state" / "triage.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["model"], "CRT-LX1")

    def test_collect_triage_airplane_mode_warning_vs_strict_gate(self) -> None:
        def no_plane_runner(cmd: list[str], **_kwargs) -> subprocess.CompletedProcess[str]:
            joined = " ".join(cmd)
            if joined.endswith("devices"):
                return subprocess.CompletedProcess(cmd, 0, "List of devices attached\nHONOR123\tdevice\n", "")
            if "airplane_mode_on" in joined:
                return subprocess.CompletedProcess(cmd, 0, "0\n", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with tempfile.TemporaryDirectory() as tmp:
            fake_adb = Path(tmp) / "fake_adb"
            fake_adb.write_text("", encoding="utf-8")
            profile = collect_triage(
                Path(tmp),
                pull_sdcard=False,
                require_airplane_mode=False,
                runner=no_plane_runner,
                adb_path=fake_adb,
            )
            self.assertFalse(profile.airplane_mode_on)
            self.assertTrue(any("Airplane Mode" in w for w in profile.warnings))

            with self.assertRaises(RuntimeError):
                collect_triage(
                    Path(tmp),
                    pull_sdcard=False,
                    require_airplane_mode=True,
                    runner=no_plane_runner,
                    adb_path=fake_adb,
                )

    def test_collect_triage_raises_on_unauthorized_device(self) -> None:
        def unauth_runner(cmd: list[str], **_kwargs) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(cmd, 0, "List of devices attached\nX1\tunauthorized\n", "")

        with tempfile.TemporaryDirectory() as tmp:
            fake_adb = Path(tmp) / "fake_adb"
            fake_adb.write_text("", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                collect_triage(Path(tmp), pull_sdcard=False, runner=unauth_runner, adb_path=fake_adb)

    def test_select_device_ignores_adb_daemon_startup_banner(self) -> None:
        def banner_runner(cmd: list[str], **_kwargs) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                "* daemon not running; starting now at tcp:5037\n"
                "* daemon started successfully\n"
                "List of devices attached\n\n",
                "",
            )

        with tempfile.TemporaryDirectory() as tmp:
            fake_adb = Path(tmp) / "fake_adb"
            fake_adb.write_text("", encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx:
                collect_triage(Path(tmp), pull_sdcard=False, runner=banner_runner, adb_path=fake_adb)
            self.assertIn("No Android devices detected", str(ctx.exception))

    def test_collect_triage_pulls_sdcard_with_selinux_suffix_missing_dirs_and_size_limit(self) -> None:
        def sdcard_runner(cmd: list[str], **_kwargs) -> subprocess.CompletedProcess[str]:
            joined = " ".join(cmd)
            if joined.endswith("devices"):
                return subprocess.CompletedProcess(cmd, 0, "List of devices attached\nHONOR1\tdevice\n", "")
            if "airplane_mode_on" in joined:
                return subprocess.CompletedProcess(cmd, 0, "1\n", "")
            if "ls -la /sdcard/Download" in joined:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    "total 16\n"
                    "-rw-rw----. 1 u0_a123 media_rw 12 2026-11-29 18:10 note.txt\n"
                    "-rw-rw----. 1 u0_a123 media_rw 52428800 2026-11-29 18:11 huge.bin\n",
                    "",
                )
            if "ls -la /sdcard/" in joined:
                return subprocess.CompletedProcess(cmd, 1, "", "ls: /sdcard/Documents: No such file or directory")
            if " pull " in joined:
                dest = Path(cmd[-1])
                dest.write_text("hello-dfir", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, "1 file pulled.", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp)
            fake_adb = case_dir / "fake_adb"
            fake_adb.write_text("", encoding="utf-8")
            profile = collect_triage(
                case_dir,
                pull_sdcard=True,
                max_file_mb=25,
                runner=sdcard_runner,
                adb_path=fake_adb,
            )
            pulled = case_dir / "raw" / "adb" / "sdcard" / "Download" / "note.txt"
            self.assertTrue(pulled.is_file())
            self.assertFalse((case_dir / "raw" / "adb" / "sdcard" / "Download" / "huge.bin").exists())
            self.assertTrue(any("oversized" in w for w in profile.warnings))


if __name__ == "__main__":
    unittest.main()
