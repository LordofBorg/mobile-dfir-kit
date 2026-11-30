import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import mobile_dfir_kit.brom_collector as brom_collector
from mobile_dfir_kit.brom_collector import collect_brom, find_mtkclient
from tests.test_gpt_analyzer import build_synthetic_gpt


class TestBromCollector(unittest.TestCase):
    def test_find_mtkclient_prefers_project_dir_and_venv_without_path_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            path_dir = tmp_path / "on_path"
            path_dir.mkdir()
            exe_name = "mtk.exe" if sys.platform == "win32" else "mtk"
            (path_dir / exe_name).write_text("", encoding="utf-8")

            missing_dir = tmp_path / "missing_mtkclient"
            with (
                patch.dict(os.environ, {"PATH": str(path_dir)}),
                patch.object(brom_collector, "DEFAULT_MTKCLIENT_DIR", missing_dir),
            ):
                with self.assertRaises(FileNotFoundError):
                    find_mtkclient()

            mtk_dir = tmp_path / "mtkclient"
            mtk_dir.mkdir()
            mtk_py = mtk_dir / "mtk.py"
            mtk_py.write_text("# stub", encoding="utf-8")
            venv_py = (
                mtk_dir / ".venv" / "Scripts" / "python.exe"
                if sys.platform == "win32"
                else mtk_dir / ".venv" / "bin" / "python"
            )
            venv_py.parent.mkdir(parents=True)
            venv_py.write_text("", encoding="utf-8")

            cmd = find_mtkclient(mtkclient_dir=mtk_dir)
            self.assertEqual(cmd, [str(venv_py), str(mtk_py)])

    def test_collect_brom_refuses_userdata_unless_explicitly_allowed(self) -> None:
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

    def test_collect_brom_extracts_gpt_and_service_partitions_and_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mtk_dir = tmp_path / "mtkclient"
            mtk_dir.mkdir()
            (mtk_dir / "mtk.py").write_text("", encoding="utf-8")
            case_dir = tmp_path / "case_honor"

            def fake_runner(cmd: list[str], **_kwargs) -> subprocess.CompletedProcess[str]:
                if "printgpt" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, "GPT Table:\nfrp: 2048..3071\n", "")
                if "ro" in cmd:
                    self.assertEqual(cmd[-3:], ["0", "17408", str(case_dir / "raw" / "brom" / "gpt.bin")])
                    out_gpt = Path(cmd[-1])
                    out_gpt.write_bytes(build_synthetic_gpt(512))
                    return subprocess.CompletedProcess(cmd, 0, "Dumped offset 0x0 with length 0x4400\n", "")
                if "r" in cmd:
                    out_paths = cmd[-1].split(",")
                    Path(out_paths[0]).write_bytes(b"\x00" * 4095 + b"\x01")
                    Path(out_paths[1]).write_bytes(b"HONOR-CRT-LX1-PROINFO".ljust(512, b"\x00"))
                    return subprocess.CompletedProcess(cmd, 0, "Read partitions OK\n", "")
                return subprocess.CompletedProcess(cmd, 1, "", "unexpected cmd")

            result = collect_brom(
                case_dir,
                partitions=("frp", "proinfo"),
                runner=fake_runner,
                mtkclient_dir=mtk_dir,
            )
            self.assertIsNotNone(result.gpt)
            self.assertEqual(len(result.gpt.partitions), 1)
            self.assertEqual(len(result.dumps), 2)
            self.assertTrue((case_dir / "state" / "gpt.json").is_file())
            self.assertTrue((case_dir / "state" / "dumps.json").is_file())

            manifest = json.loads((case_dir / "manifest.sha256.json").read_text(encoding="utf-8"))
            rels = {r["rel_path"] for r in manifest["records"]}
            self.assertIn("raw/brom/gpt.bin", rels)
            self.assertIn("raw/brom/frp.bin", rels)
            self.assertIn("raw/brom/proinfo.bin", rels)


if __name__ == "__main__":
    unittest.main()
