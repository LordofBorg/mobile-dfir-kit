import json
import tempfile
import unittest
from pathlib import Path
from mobile_dfir_kit.custody import build_manifest, redact_sensitive, verify_manifest


class TestCustody(unittest.TestCase):
    def test_build_and_verify_manifest_detects_clean_modified_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp)
            f1 = case_dir / "raw" / "a.txt"
            f2 = case_dir / "raw" / "b.txt"
            f1.parent.mkdir(parents=True)
            f1.write_text("evidence-1", encoding="utf-8")
            f2.write_text("evidence-2", encoding="utf-8")

            manifest = build_manifest(case_dir, [f1, f2])
            res_ok = verify_manifest(manifest)
            self.assertTrue(res_ok.valid)
            self.assertEqual(res_ok.matched, ["raw/a.txt", "raw/b.txt"])

            f1.write_text("tampered", encoding="utf-8")
            f2.unlink()
            res_bad = verify_manifest(manifest)
            self.assertFalse(res_bad.valid)
            self.assertEqual(res_bad.modified, ["raw/a.txt"])
            self.assertEqual(res_bad.missing, ["raw/b.txt"])

    def test_build_manifest_merge_preserves_prior_raw_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp)
            adb_f = case_dir / "raw" / "adb" / "getprop.txt"
            brom_f = case_dir / "raw" / "brom" / "gpt.bin"
            adb_f.parent.mkdir(parents=True)
            brom_f.parent.mkdir(parents=True)
            adb_f.write_text("prop", encoding="utf-8")
            brom_f.write_bytes(b"gpt")

            build_manifest(case_dir, [adb_f], merge=True)
            manifest = build_manifest(case_dir, [brom_f], merge=True)
            data = json.loads(manifest.read_text(encoding="utf-8"))
            paths = [r["rel_path"] for r in data["records"]]
            self.assertEqual(paths, ["raw/adb/getprop.txt", "raw/brom/gpt.bin"])
            self.assertTrue(verify_manifest(manifest).valid)

    def test_redact_sensitive_masks_imei_mac_and_extra_secrets_preserving_soc(self) -> None:
        sample = "Device HONOR MT6768 IMEI=123456789012345 mac=AA:BB:CC:DD:EE:FF serial=SN99887766"
        redacted = redact_sensitive(sample, extra_secrets=["SN99887766"])
        self.assertIn("MT6768", redacted)
        self.assertNotIn("123456789012345", redacted)
        self.assertNotIn("AA:BB:CC:DD:EE:FF", redacted)
        self.assertNotIn("SN99887766", redacted)

    def test_verify_manifest_handles_foreign_absolute_and_backslash_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp)
            raw = case_dir / "raw" / "a.txt"
            raw.parent.mkdir(parents=True)
            raw.write_text("ok", encoding="utf-8")
            manifest = build_manifest(case_dir, [raw])
            payload = json.loads(manifest.read_text(encoding="utf-8"))
            payload["records"][0]["rel_path"] = "raw\\a.txt"
            payload["records"].append({"rel_path": "/nonexistent/linux/path.bin", "sha256": "00", "size_bytes": 1})
            payload["records"].append({"rel_path": "Z:/nonexistent/win/path.bin", "sha256": "00", "size_bytes": 1})
            manifest.write_text(json.dumps(payload), encoding="utf-8")

            res = verify_manifest(manifest)
            self.assertFalse(res.valid)
            self.assertEqual(res.matched, ["raw\\a.txt"])
            self.assertEqual(
                res.missing,
                ["/nonexistent/linux/path.bin", "Z:/nonexistent/win/path.bin"],
            )


if __name__ == "__main__":
    unittest.main()
