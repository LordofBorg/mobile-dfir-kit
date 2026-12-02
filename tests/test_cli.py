import tempfile
import unittest
from pathlib import Path

from mobile_dfir_kit.cli import main
from mobile_dfir_kit.custody import build_manifest
from tests.test_gpt_analyzer import build_synthetic_gpt


class TestCli(unittest.TestCase):
    def test_analyze_report_verify_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp) / "case_honor"
            raw_adb = case_dir / "raw" / "adb"
            raw_brom = case_dir / "raw" / "brom"
            raw_adb.mkdir(parents=True)
            raw_brom.mkdir(parents=True)

            (raw_adb / "airplane_mode.txt").write_text("1\n", encoding="utf-8")
            (raw_adb / "getenforce.txt").write_text("Enforcing\n", encoding="utf-8")
            (raw_adb / "getprop.txt").write_text(
                "[ro.product.manufacturer]: [HONOR]\n"
                "[ro.product.model]: [CRT-LX1]\n"
                "[ro.hardware]: [mt6768]\n"
                "[ro.crypto.type]: [file]\n"
                "[ro.crypto.state]: [encrypted]\n"
                "[ro.boot.flash.locked]: [1]\n"
                "[ro.boot.verifiedbootstate]: [green]\n"
                "[ro.debuggable]: [0]\n",
                encoding="utf-8",
            )
            gpt_file = raw_brom / "gpt.bin"
            gpt_file.write_bytes(build_synthetic_gpt(512))
            frp_file = raw_brom / "frp.bin"
            frp_file.write_bytes(b"\x00" * 1024)

            build_manifest(case_dir, [gpt_file, frp_file], source="brom", method="brom_ro")

            self.assertEqual(main(["analyze", str(case_dir)]), 0)
            self.assertEqual(main(["report", str(case_dir)]), 0)
            self.assertEqual(main(["verify", str(case_dir)]), 0)

            self.assertTrue((case_dir / "state" / "triage.json").is_file())
            self.assertTrue((case_dir / "state" / "gpt.json").is_file())
            self.assertTrue((case_dir / "state" / "dumps.json").is_file())
            self.assertTrue((case_dir / "state" / "timeline.json").is_file())
            self.assertTrue((case_dir / "report.md").is_file())
            self.assertTrue((case_dir / "report.json").is_file())

            # Tamper with evidence -> verify must return 1
            frp_file.write_bytes(b"\xff" * 1024)
            self.assertEqual(main(["verify", str(case_dir)]), 1)


if __name__ == "__main__":
    unittest.main()
