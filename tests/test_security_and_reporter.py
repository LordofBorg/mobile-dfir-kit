import json
import tempfile
import unittest
from pathlib import Path

from mobile_dfir_kit import __version__
from mobile_dfir_kit.models import (
    BromAcquisition,
    CaseReport,
    DeviceProfile,
    DumpAnalysis,
)
from mobile_dfir_kit.reporter import write_reports
from mobile_dfir_kit.security_eval import evaluate_security


class TestSecurityAndReporter(unittest.TestCase):
    def test_cross_layer_matrix_and_8_section_report(self) -> None:
        profile = DeviceProfile(
            serial="SECRET998877",
            manufacturer="HONOR",
            model="CRT-LX1",
            soc_hardware="mt6768",
            android_version="14",
            security_patch="2024-12-01",
            flash_locked="1",
            verified_boot_state="green",
            selinux_mode="Enforcing",
            crypto_type="file",
            crypto_state="encrypted",
            debuggable="0",
            airplane_mode_on=True,
        )
        brom = BromAcquisition(
            hw_code="0x707",
            target_config_hex="0xe5",
            sbc=True,
            sla=False,
            daa=True,
            exploit_used="kamakiri",
            bypass_succeeded=True,
            emmc_id="Y2P128",
        )
        dumps = [
            DumpAnalysis(
                file_name="frp.bin",
                size_bytes=1048576,
                sha256="deadbeef" * 8,
                shannon_entropy=0.0005,
                zero_ratio=0.9999,
                classification="empty_or_uniform",
                signatures_found=[],
            )
        ]

        assessment = evaluate_security(profile, brom=brom, gpt=None, dumps=dumps)
        statuses = {row.control: row.status for row in assessment.checks}
        self.assertEqual(statuses["File-Based Encryption (FBE)"], "ENFORCED")
        self.assertEqual(statuses["Lock State & Verified Boot"], "ENFORCED")
        self.assertEqual(statuses["SBC / DAA / SLA & BROM Exploit"], "BYPASSED")
        self.assertIn("Cross-Layer Observation", assessment.cross_layer_observation)

        report = CaseReport(
            case_id="honor_x8a",
            generated_at_utc="2026-12-01T20:00:00Z",
            tool_version=__version__,
            device=profile,
            brom=brom,
            dumps=dumps,
            security=assessment,
        )

        with tempfile.TemporaryDirectory() as tmp:
            md_path, json_path = write_reports(Path(tmp), report, redact=True)
            md_text = md_path.read_text(encoding="utf-8")
            json_data = json.loads(json_path.read_text(encoding="utf-8"))

            for section_num in range(1, 9):
                self.assertIn(f"## {section_num}. ", md_text)
            self.assertNotIn("SECRET998877", md_text)
            self.assertNotIn("/100", md_text)
            self.assertEqual(json_data["device"]["serial"], "[REDACTED]")
            self.assertNotIn("score", json_data["security"])


if __name__ == "__main__":
    unittest.main()
