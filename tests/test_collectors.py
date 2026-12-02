import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import mobile_dfir_kit.adb_collector as adb_collector
import mobile_dfir_kit.brom_collector as brom_collector
from mobile_dfir_kit.adb_collector import find_adb
from mobile_dfir_kit.brom_collector import collect_brom, find_mtkclient
from tests.test_gpt_analyzer import build_synthetic_gpt


class TestCollectors(unittest.TestCase):
    def test_userdata_blocked_without_allow_userdata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mtk_dir = Path(tmp) / "mtkclient"
            mtk_dir.mkdir()
            (mtk_dir / "mtk.py").write_text("", encoding="utf-8")

            with self.assertRaises(ValueError):
                collect_brom(
                    Path(tmp) / "case",
                    partitions=("frp", "userdata"),
                    mtkclient_dir=mtk_dir,
                )

    def test_brom_two_step_ro_commands_use_gpt_byte_offsets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mtk_dir = tmp_path / "mtkclient"
            mtk_dir.mkdir()
            (mtk_dir / "mtk.py").write_text("", encoding="utf-8")
            case_dir = tmp_path / "case_honor"

            gpt_bytes = build_synthetic_gpt(512, partitions=(("frp", 53312, 55359), ("proinfo", 180224, 182271)))
            seen_cmds: list[list[str]] = []

            def fake_runner(cmd: list[str], **_kwargs) -> subprocess.CompletedProcess[str]:
                seen_cmds.append(cmd)
                ro_idx = cmd.index("ro")
                offset = int(cmd[ro_idx + 1])
                length = int(cmd[ro_idx + 2])
                out_path = Path(cmd[ro_idx + 3])
                if offset == 0 and length == 17408:
                    out_path.write_bytes(gpt_bytes)
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        "HW code:\t0x707\nTarget config:\t0xe5\n\tSBC enabled:\tTrue\n\tDAA enabled:\tTrue\n"
                        "Kamakiri Run\nEMMC ID: Y2P128\nEMMC CID: 9b0100\nEMMC USER Size: 0x1d1f000000\n",
                        "",
                    )
                out_path.write_bytes(b"\x00" * min(length, 4096))
                return subprocess.CompletedProcess(cmd, 0, f"Dumped offset {hex(offset)}\n", "")

            brom, gpt, dumps = collect_brom(
                case_dir,
                partitions=("frp", "proinfo"),
                ptype="kamakiri",
                runner=fake_runner,
                mtkclient_dir=mtk_dir,
            )

            self.assertEqual(len(seen_cmds), 3)
            self.assertIn("--ptype", seen_cmds[0])
            self.assertEqual(seen_cmds[1][seen_cmds[1].index("ro") + 1 : seen_cmds[1].index("ro") + 3], [str(53312 * 512), str(2048 * 512)])
            self.assertEqual(seen_cmds[2][seen_cmds[2].index("ro") + 1 : seen_cmds[2].index("ro") + 3], [str(180224 * 512), str(2048 * 512)])
            self.assertEqual(brom.hw_code, "0x707")
            self.assertTrue(brom.bypass_succeeded)
            self.assertEqual(brom.emmc_id, "Y2P128")
            self.assertIsNotNone(gpt)
            self.assertEqual(len(dumps), 2)
            manifest = json.loads((case_dir / "manifest.sha256.json").read_text(encoding="utf-8"))
            self.assertEqual({r["rel_path"] for r in manifest["records"]}, {"raw/brom/gpt.bin", "raw/brom/frp.bin", "raw/brom/proinfo.bin"})

    def test_tools_strictly_ignore_system_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_path = tmp_path / "on_path"
            fake_path.mkdir()
            (fake_path / ("adb.exe" if sys.platform == "win32" else "adb")).write_text("", encoding="utf-8")
            (fake_path / "mtk.py").write_text("", encoding="utf-8")

            with (
                patch.dict(os.environ, {"PATH": str(fake_path)}),
                patch.object(adb_collector, "DEFAULT_PLATFORM_TOOLS_DIR", tmp_path / "missing_pt"),
                patch.object(brom_collector, "DEFAULT_MTKCLIENT_DIR", tmp_path / "missing_mtk"),
            ):
                with self.assertRaises(FileNotFoundError):
                    find_adb()
                with self.assertRaises(FileNotFoundError):
                    find_mtkclient()


if __name__ == "__main__":
    unittest.main()
