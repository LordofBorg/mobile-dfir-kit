# Mobile-DFIR-Kit

Кросплатформний модульний Python-комплекс для логічного (`ADB`) та низькорівневого (`MediaTek BROM / GPT`) криміналістичного тріажу, контролю цілісності доказів (Chain of Custody SHA-256) і оцінки захищеності мобільних пристроїв на базі ОС Android.

## Основні можливості
- **Логічний ADB-тріаж** (`adb_collector.py`) — перевірка авіарежиму (ізоляції пристрою), збір системних властивостей (`getprop`), стану шифрування (`FBE`), `Verified Boot`, `SELinux`, списку пакетів, `usagestats` та обмежених артефактів із `/sdcard` (Windows + Linux).
- **BROM-збір MediaTek** (`brom_collector.py`) — ізольована обгортка над локальним `mtkclient` (`mobile-dfir-kit/mtkclient/`) для зчитування `gpt.bin` та невеликих службових розділів (`frp`, `proinfo`) із захисним блокуванням читання `userdata` за замовчуванням.
- **Низькорівневий аналіз GPT та ентропії** (`gpt_analyzer.py`) — чистий Python-парсер таблиці розділів GPT (`MBR + LBA1 + Partition Entries`, 512/4096 байт) з валідацією CRC32 і розрахунком ентропії Шеннона для класифікації нешифрованих службових розділів (`frp`, `proinfo`, `misc`).
- **Аналіз артефактів і хронології** (`artifact_parser.py`) — вилучення метаданих файлів, JPEG EXIF, схем SQLite та побудова об'єднаного таймлайну подій.
- **Chain of Custody** (`custody.py`) — генерація та перевірка маніфесту цілісності `manifest.sha256.json` (SHA-256) і маскування чутливих ідентифікаторів у звітах.
- **Оцінка захищеності та звітність** (`security_eval.py`, `reporter.py`) — аналіз поверхні атаки й формування звітів у форматах Markdown та JSON.

## Швидкий старт
> **Примітка щодо зовнішніх утиліт:** проєкт не шукає інструменти по системному `PATH`. Очікується їх локальне розміщення в корені проєкту: `mobile-dfir-kit/platform-tools/` (для `adb`) та `mobile-dfir-kit/mtkclient/` (для BROM, опційно з власним `.venv`/`venv`), або явна передача через `--platform-tools` / `--adb-path` і `--mtkclient-dir` / `--mtk-path`.

```bash
# Збір логічного тріажу з підключеного пристрою
python -m mobile_dfir_kit triage --case-dir cases/honor_x8a --require-airplane-mode

# Або з явним шляхом до platform-tools / adb
python -m mobile_dfir_kit triage --case-dir cases/honor_x8a --platform-tools C:/path/to/platform-tools

# Зняття GPT та службових розділів (frp, proinfo) через локальний mtkclient (BROM / test-point)
python -m mobile_dfir_kit brom --case-dir cases/honor_x8a

# Розбір сирого GPT-дампа та аналіз службових розділів (автономно по файлах)
python -m mobile_dfir_kit parse-gpt cases/honor_x8a/raw/brom/gpt.bin --case-dir cases/honor_x8a
python -m mobile_dfir_kit analyze-dump cases/honor_x8a/raw/brom/frp.bin --case-dir cases/honor_x8a

# Формування фінального звіту та перевірка цілісності доказів
python -m mobile_dfir_kit report --case-dir cases/honor_x8a
python -m mobile_dfir_kit verify cases/honor_x8a/manifest.sha256.json
```

## Тестування
```bash
python -m unittest discover -s tests -v
```
