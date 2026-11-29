import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from mobile_dfir_kit.adb_collector import collect_triage, find_adb, parse_getprop


class TestAdbCollector(unittest.TestCase):
    def test_find_adb_discovers_sibling_platform_tools(self) -> None:
        adb = find_adb()
        self.assertTrue(adb.name.startswith("adb"))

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


if __name__ == "__main__":
    unittest.main()
