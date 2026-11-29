import json
import tempfile
import unittest
from pathlib import Path
from mobile_dfir_kit.models import CaseReport, DeviceProfile, DumpAnalysis
from mobile_dfir_kit.reporter import write_reports
from mobile_dfir_kit.security_eval import evaluate_security


class TestSecurityAndReporter(unittest.TestCase):
    def test_evaluate_security_and_write_redacted_reports(self) -> None:
        profile = DeviceProfile(
            serial="SECRET998877",
            manufacturer="HONOR",
            model="CRT-LX1",
            soc_hardware="mt6768",
            android_version="12",
            security_patch="2023-05-01",
            crypto_type="file",
            crypto_state="encrypted",
            verified_boot_state="green",
            selinux_mode="Enforcing",
            debuggable="0",
            airplane_mode_on=True,
        )
        dumps = [
            DumpAnalysis(
                file_name="frp.bin",
                size_bytes=524288,
                sha256="abc",
                shannon_entropy=0.01,
                unique_bytes=2,
                non_zero_bytes=1,
                non_ff_bytes=524288,
                last_byte=0,
                classification="empty_or_uniform",
            )
        ]
        assessment = evaluate_security(profile, gpt=None, dumps=dumps)
        self.assertGreaterEqual(len(assessment.findings), 6)
        self.assertTrue(0 <= assessment.score <= 100)

        report = CaseReport(
            case_id="honor-01",
            generated_at="2026-11-29T19:30:00Z",
            device=profile,
            dumps=dumps,
            security=assessment,
        )
        with tempfile.TemporaryDirectory() as tmp:
            md_path, json_path = write_reports(Path(tmp), report, redact=True)
            md_text = md_path.read_text(encoding="utf-8")
            json_text = json_path.read_text(encoding="utf-8")
            self.assertIn("CRT-LX1", md_text)
            self.assertIn("frp.bin", md_text)
            self.assertNotIn("SECRET998877", md_text)
            self.assertNotIn("SECRET998877", json_text)
            parsed = json.loads(json_text)
            self.assertEqual(parsed["device"]["serial"], "[REDACTED]")

    def test_write_reports_numeric_serial_preserves_valid_json(self) -> None:
        profile = DeviceProfile(
            serial="1024",
            manufacturer="HONOR",
            model="CRT-LX1",
            soc_hardware="mt6768",
            android_version="12",
            security_patch="2023-05-01",
            crypto_type="file",
            crypto_state="encrypted",
            verified_boot_state="green",
            selinux_mode="Enforcing",
            debuggable="0",
            airplane_mode_on=True,
        )
        dumps = [
            DumpAnalysis("a.bin", 1024, "abc", 1.0, 2, 10, 1024, 0, "plaintext_or_structured")
        ]
        report = CaseReport(
            case_id="honor-num",
            generated_at="2026-11-29T19:30:00Z",
            device=profile,
            dumps=dumps,
            security=evaluate_security(profile, dumps=dumps),
        )
        with tempfile.TemporaryDirectory() as tmp:
            _, json_path = write_reports(Path(tmp), report, redact=True)
            parsed = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["device"]["serial"], "[REDACTED]")
            self.assertEqual(parsed["dumps"][0]["size_bytes"], 1024)


if __name__ == "__main__":
    unittest.main()
