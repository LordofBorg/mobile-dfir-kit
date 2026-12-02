# Mobile-DFIR-Kit (v2.0)

Cross-platform modular Python toolkit for forensic extraction and verification of Android devices across logical (`ADB`) and low-level hardware (`MediaTek BROM`) layers, designed for reproducible acquisition and evidentiary Chain of Custody (ISO/IEC 27037, NIST SP 800-101 Rev.1).

## Key Features
- **Logical ADB Triage & Media Pull** (`adb_collector.py`) — verifies `airplane_mode_on` (RF isolation), collects `getprop`, `getenforce`, `/proc/partitions`, `packages`, `usagestats`, and performs read-only media pulls with `SHA-256` registration.
- **MediaTek BROM Extraction** (`brom_collector.py`) — two-step read-only acquisition via local `mtkclient` (`ro` raw GPT -> independent GPT parsing -> `ro` partitions by byte offsets), enforcing a strict `userdata` block unless `--allow-userdata` is passed and using a `libusb0` (`default_timeout = 5000`) wrapper on Windows.
- **GPT, Dump & EXIF Analyzers** (`gpt_analyzer.py`, `artifact_parser.py`) — pure-Python GPT parser (`512` B eMMC / `4096` B UFS) with CRC32 verification, Shannon entropy & `zero_ratio` analysis, magic-header detection, EXIF UTC extraction, and unified UTC timeline generation.
- **Fact-Based Security Matrix** (`security_eval.py`) — three-layer verification table (`OS / Userland`, `Bootloader / AVB`, `SoC Hardware / BROM`) with no subjective scores, plus Cross-Layer Observation.
- **Chain of Custody & Reporting** (`custody.py`, `reporter.py`) — atomic `manifest.sha256.json`, `verify` (`VERIFIED` / `MISMATCH` / `MISSING`), and 8-section `report.md` / `report.json`.

## External Tool Placement
The toolkit never searches the system `PATH`:
- `mobile-dfir-kit/platform-tools/adb(.exe)` — Android SDK Platform-Tools;
- `mobile-dfir-kit/mtkclient/mtk.py` (with optional local `.venv`/`venv`) — MediaTek BROM client.

## CLI Commands (`python -m mobile_dfir_kit`)
```bash
# 1. Logical ADB triage
python -m mobile_dfir_kit triage cases/honor_x8a

# 2. Read-only media pull and EXIF timeline
python -m mobile_dfir_kit pull-media cases/honor_x8a --remote /sdcard/DCIM/Camera

# 3. Physical BROM extraction (GPT + service partitions, userdata blocked)
python -m mobile_dfir_kit brom cases/honor_x8a --partitions frp,proinfo --ptype kamakiri

# 4. Offline analysis of raw/ and state/
python -m mobile_dfir_kit analyze cases/honor_x8a

# 5. Generate 8-section forensic report (report.md and report.json)
python -m mobile_dfir_kit report cases/honor_x8a

# 6. Verify Chain of Custody against manifest.sha256.json
python -m mobile_dfir_kit verify cases/honor_x8a
```

## Testing
```bash
python -m unittest discover -s tests -v
```
