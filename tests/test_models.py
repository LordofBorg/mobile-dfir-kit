import unittest
from mobile_dfir_kit.models import (
    ArtifactEntry,
    CaseReport,
    CustodyRecord,
    CustodyVerificationResult,
    DeviceProfile,
    DumpAnalysis,
    GptPartition,
    GptTable,
    SecurityAssessment,
    SecurityFinding,
    TimelineEvent,
)


class TestModels(unittest.TestCase):
    def test_device_profile_to_dict_serializes_fields(self) -> None:
        profile = DeviceProfile(
            serial="ABC123",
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
        data = profile.to_dict()
        self.assertEqual(data["model"], "CRT-LX1")
        self.assertTrue(data["airplane_mode_on"])

    def test_case_report_to_dict_roundtrip_structure(self) -> None:
        part = GptPartition(
            index=1,
            name="frp",
            type_guid="EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
            unique_guid="00000000-0000-0000-0000-000000000001",
            first_lba=2048,
            last_lba=3071,
            size_bytes=524288,
            attributes=0,
        )
        report = CaseReport(case_id="case-01", generated_at="2026-11-29T19:00:00Z")
        data = report.to_dict()
        self.assertEqual(data["case_id"], "case-01")
        self.assertEqual(part.to_dict()["name"], "frp")
        self.assertEqual(
            SecurityAssessment(score=80, findings=[SecurityFinding("low", "adb", "warn", "d", "r")]).to_dict()["score"],
            80,
        )
        self.assertEqual(CustodyRecord("raw/a.txt", "deadbeef", 4).to_dict()["size_bytes"], 4)
        self.assertTrue(CustodyVerificationResult(valid=True).to_dict()["valid"])
        self.assertEqual(TimelineEvent("2026-11-29 18:00:00", "file", "note.txt").to_dict()["source"], "file")
        self.assertEqual(ArtifactEntry("note.txt", 10, "2026-11-29 18:00:00", "abc").to_dict()["size_bytes"], 10)
        self.assertEqual(GptTable(512, "disk", 1000, True, True, [part]).to_dict()["sector_size"], 512)
        self.assertEqual(DumpAnalysis("frp.bin", 512, "abc", 0.0, 1, 0, 512, 0, "empty_or_uniform").to_dict()["file_name"], "frp.bin")


if __name__ == "__main__":
    unittest.main()
