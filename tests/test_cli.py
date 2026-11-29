import tempfile
import unittest
from pathlib import Path
from mobile_dfir_kit.cli import main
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


if __name__ == "__main__":
    unittest.main()
