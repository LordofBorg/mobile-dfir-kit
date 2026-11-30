import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mobile_dfir_kit.cli import main
from mobile_dfir_kit.models import BromCollectionResult, DeviceProfile
from tests.test_gpt_analyzer import build_synthetic_gpt


class TestCli(unittest.TestCase):
    def test_cli_parse_gpt_analyze_dump_report_and_verify_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp) / "case_honor"
            raw_brom = case_dir / "raw" / "brom"
            raw_brom.mkdir(parents=True)
            gpt_file = raw_brom / "gpt.bin"
            gpt_file.write_bytes(build_synthetic_gpt(512))
            frp_file = raw_brom / "frp.bin"
            frp_file.write_bytes(b"\x00" * 512)

            rc1 = main(["parse-gpt", str(gpt_file), "--case-dir", str(case_dir)])
            rc2 = main(["analyze-dump", str(frp_file), "--case-dir", str(case_dir)])
            rc3 = main(["report", "--case-dir", str(case_dir)])
            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)
            self.assertEqual(rc3, 0)
            self.assertTrue((case_dir / "state" / "gpt.json").exists())
            self.assertTrue((case_dir / "state" / "dumps.json").exists())
            self.assertTrue((case_dir / "report.md").exists())
            self.assertTrue((case_dir / "report.json").exists())
            self.assertTrue((case_dir / "manifest.sha256.json").exists())

            rc4 = main(["verify", str(case_dir / "manifest.sha256.json")])
            self.assertEqual(rc4, 0)

            # Tampering with raw dump must fail verification even after report generation
            frp_file.write_bytes(b"\xff" * 512)
            rc5 = main(["verify", str(case_dir / "manifest.sha256.json")])
            self.assertEqual(rc5, 1)

    def test_cli_triage_forwards_platform_tools_and_adb_path(self) -> None:
        dummy_profile = DeviceProfile(
            serial="HONOR123",
            manufacturer="HONOR",
            model="CRT-LX1",
            soc_hardware="mt6768",
            android_version="14",
            security_patch="2024-12-01",
            crypto_type="file",
            crypto_state="encrypted",
            verified_boot_state="green",
            selinux_mode="Enforcing",
            debuggable="0",
            airplane_mode_on=True,
        )
        with patch("mobile_dfir_kit.cli.collect_triage", return_value=dummy_profile) as mock_collect:
            rc = main(
                [
                    "triage",
                    "--case-dir",
                    "cases/test_case",
                    "--platform-tools",
                    "custom/platform-tools",
                    "--adb-path",
                    "custom/adb.exe",
                ]
            )
        self.assertEqual(rc, 0)
        mock_collect.assert_called_once()
        kwargs = mock_collect.call_args.kwargs
        self.assertEqual(kwargs["platform_tools_dir"], Path("custom/platform-tools"))
        self.assertEqual(kwargs["adb_path"], Path("custom/adb.exe"))

    def test_cli_brom_forwards_mtkclient_args(self) -> None:
        dummy_res = BromCollectionResult(gpt=None, dumps=[], warnings=[])
        with patch("mobile_dfir_kit.cli.collect_brom", return_value=dummy_res) as mock_brom:
            rc = main(
                [
                    "brom",
                    "--case-dir",
                    "cases/honor_x8a",
                    "--partitions",
                    "frp",
                    "proinfo",
                    "--mtkclient-dir",
                    "custom/mtkclient",
                    "--mtk-path",
                    "custom/mtk.py",
                ]
            )
        self.assertEqual(rc, 0)
        mock_brom.assert_called_once()
        kwargs = mock_brom.call_args.kwargs
        self.assertEqual(kwargs["partitions"], ("frp", "proinfo"))
        self.assertEqual(kwargs["mtkclient_dir"], Path("custom/mtkclient"))
        self.assertEqual(kwargs["mtk_path"], Path("custom/mtk.py"))

    def test_cli_handles_subprocess_timeout_and_dot_case_dir_cleanly(self) -> None:
        with patch(
            "mobile_dfir_kit.cli.collect_triage",
            side_effect=subprocess.TimeoutExpired(cmd=["adb"], timeout=30),
        ):
            rc = main(["triage", "--case-dir", "cases/timeout_case"])
        self.assertEqual(rc, 1)

        with tempfile.TemporaryDirectory() as tmp:
            fake_root = Path(tmp) / "dot_case"
            fake_root.mkdir()
            with (
                patch.object(Path, "resolve", return_value=fake_root),
                patch("mobile_dfir_kit.cli.write_reports", return_value=(fake_root / "report.md", fake_root / "report.json")) as mock_write,
            ):
                rc_rep = main(["report", "--case-dir", "."])
            self.assertEqual(rc_rep, 0)
            written_report = mock_write.call_args.args[1]
            self.assertEqual(written_report.case_id, "dot_case")


if __name__ == "__main__":
    unittest.main()
