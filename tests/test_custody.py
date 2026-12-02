import tempfile
import unittest
from pathlib import Path

from mobile_dfir_kit.custody import build_manifest, verify_manifest


class TestCustody(unittest.TestCase):
    def test_manifest_verified_mismatch_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp) / "case_custody"
            raw_dir = case_dir / "raw" / "brom"
            raw_dir.mkdir(parents=True)
            frp = raw_dir / "frp.bin"
            proinfo = raw_dir / "proinfo.bin"
            frp.write_bytes(b"\x00" * 512)
            proinfo.write_bytes(b"PROINFO_DATA")

            build_manifest(case_dir, [frp, proinfo], source="brom", method="brom_ro")

            ok = verify_manifest(case_dir)
            self.assertTrue(ok.valid)
            self.assertEqual(sorted(ok.verified), ["raw/brom/frp.bin", "raw/brom/proinfo.bin"])

            # Flip 1 byte without changing size -> MISMATCH
            frp.write_bytes(b"\x00" * 511 + b"\x01")
            tampered = verify_manifest(case_dir)
            self.assertFalse(tampered.valid)
            self.assertEqual(tampered.mismatch, ["raw/brom/frp.bin"])

            # Delete file -> MISSING
            proinfo.unlink()
            missing = verify_manifest(case_dir)
            self.assertFalse(missing.valid)
            self.assertEqual(missing.missing, ["raw/brom/proinfo.bin"])


if __name__ == "__main__":
    unittest.main()
