# Firmware Decrypt Web Platform (`FirmwareScope`)

A local-first, extensible web platform for embedded firmware static analysis, Shannon entropy visualization, automated pseudo-encryption repair, multi-vendor proprietary decryption, router configuration decryption, and guarded recursive filesystem extraction — with built-in AI Agent / MCP structured JSON export.

**English** | [中文](README_zh.md)

---

## Screenshots

### Home Upload Workbench & Task History
![Home Upload Workbench](docs/screenshots/01-home-upload.png)

### Analysis & Decryption Overview (`hikvision_ar336_digicap.dav`)
![Analysis Dashboard](docs/screenshots/02-analysis-dashboard.png)

### Interactive File Tree Explorer & Preview
![File Tree Explorer](docs/screenshots/03-file-tree.png)

---

## Key Features

1. **Static Analysis & Shannon Entropy Engine**
   - Streaming MD5 & SHA-256 hashing, `libmagic` file identification, vendor/format inference, and CPU architecture detection (U-Boot headers + extracted ELF scanning via `pyelftools`/header parsing).
   - 256-point sliding-window Shannon entropy curve (`0.0–8.0` bits/byte) with automatic plaintext / compressed / encrypted region segmentation and interactive ECharts visualization.
   - 45+ magic & encryption signature rules with exact hex offsets, confidence levels, and human-readable explanations.
2. **Pre-Decryption Pseudo-Encryption Auto-Repair**
   - **NAND 4-Byte Endian Swap**: detects `#IBU` / `!IBU` / `unil` and reverses 4-byte words to restore `UBI#` / `UBI!` / `linu`.
   - **HiWiFi (极路由) SquashFS XOR `0xFF`**: repairs XOR-obfuscated SquashFS superblock fields (`0x04–0x07`, `0x14–0x15`, `0x1C–0x1F`) as well as inverted `~hsqs`/`~sqsh` payloads.
   - **Dahua Modified ZIP (`DH` -> `PK`)**: repairs `DH\x03\x04` headers to standard `PK\x03\x04` ZIP containers.
   - **Tenda Magic Normalization**: restores modified SquashFS (`nice` -> `hsqs`) and modified XZ (`Tenda\x00` -> `\xfd7zXZ\x00`) headers.
3. **Extensible Proprietary Decryption Plugin Layer**
   - **Router / Gateway Parity**: D-Link (`SHRS` AES-128-CBC / `encrpted_img` / `FWHDR`), Buffalo (`bgn`/`start` via `buffalo-enc`), ZyXEL (encrypted ZIP / `.fwpkg`), DrayTek Vigor (`6216` TLV + ChaCha20 & legacy), Xiaomi (`HDR1`/`HDR2`/UBI/FIT), TP-Link (SafeLoader & v1–v3 header splitter), Netgear (`.chk` `*#$^`), ASUS (`.trx` `HDR0`).
   - **Expanded High-Value Vendors**: Hikvision (`digicap.dav` `SWKH`/`HKWS` 16-byte XOR + file-table unpacker), Dahua, QNAP (`QTS` PC1 stream cipher), Synology (`.pat`/`.spk`), Fortinet FortiOS (`.out`), Unitree Robotics (`.upk` TEA), DJI (`IM*H`/`xV4`), and generic OpenSSL `Salted__`.
   - **Config Decryption Module**: TP-Link `conf.bin` (DES-ECB + MD5 + zlib), ZTE `config.bin` (Type 1–5 via `zte-config-utility` + pure-Python), Huawei `hw_ctree.xml` (GZIP / AES-256-CBC), ASUS `HDR1`/`HDR2`, Hikvision `configurationFile` (AES-128-ECB + XOR), Netgear/D-Link `.cfg`, Cisco Type 7, and generic Base64/Zlib/GZIP/LZMA/BZip2/XOR/OpenSSL.
4. **Guarded Recursive Extraction & Interactive File Explorer**
   - Orchestrates `unblob`, `binwalk`, `sasquatch`, `unsquashfs`, `ubi_reader`, `jefferson`, `7z`, `lz4`, `dumpimage`, and guarded Python ZIP/TAR extractors.
   - **Security Guards**: blocks Zip Slip & TAR path traversal (`../`, absolute paths), strips escaping symlinks & special files (FIFO/device nodes), enforces max recursion depth, per-tool & total timeouts, max file count, and max extracted byte limits.
   - Interactive directory tree & flat list with instant search, category filters (`ELF`, `script`, `config`, `archive`, `crypto`, `symlink`), architecture filters, inline Text/Hex preview, single-file download, decrypted artifact download, and safe ZIP bundle export.
5. **Realtime Web UI, SQLite Persistence & Agent/MCP Readiness**
   - Single & batch upload with real-time SSE progress + logs (`/api/tasks/{id}/events`) and persistent SQLite task history (`backend/data/firmware_decrypt.db`).
   - Structured Agent/MCP JSON report endpoint (`/api/tasks/{id}/mcp-report`) and dynamic plugin/tool discovery (`/api/capabilities`).

---

## Directory Layout

```text
firmware-decrypt-web/
├── backend/                # FastAPI + Uvicorn + SQLite backend & plugin engines
│   ├── app/
│   │   ├── analyzers/      # Entropy engine, signature scanner, ELF inspector
│   │   ├── extractors/     # Guarded recursive extractor & file tree indexer
│   │   ├── plugins/        # Pre-decryptors, vendor decryptors, config decryptors
│   │   ├── routers/        # REST + SSE API endpoints
│   │   ├── services/       # Background task pipeline, SSE bus, MCP report builder
│   │   └── main.py         # Unified FastAPI app + SPA static serving
│   ├── tests/              # Pytest backend integration & security test suite
│   └── requirements.txt
├── frontend/               # React + Vite + TypeScript + Tailwind + ECharts SPA
├── tools/                  # Compiled native decryptors/extractors & CLI wrappers
│   └── tool_inventory.json # Machine-readable inventory of verified tools
├── scripts/
│   └── install_deps.sh     # Idempotent WSL/Ubuntu + .venv dependency installer
├── test_samples/           # Real firmware manifest & automated benchmark runner
├── docs/
│   ├── API_CONTRACT.md     # Complete REST & SSE API specification
│   └── TARGET_SPEC.md      # Target-site audit & 3-tier decryption matrix
├── COMPARISON_REPORT.md    # Competitive benchmark & gap analysis report
└── start.sh                # One-click unified platform launcher
```

---

## Quick Start (WSL / Ubuntu Linux)

### 1. Install Dependencies & Build Toolchain
```bash
./scripts/install_deps.sh
```
This installs required Ubuntu extraction packages, creates `.venv/` with `unblob`, `ubi_reader`, `jefferson`, FastAPI/Uvicorn, and crypto libraries, builds native tools (`sasquatch`, `buffalo-enc`, `dlink-imgdecrypt`, etc.) into `tools/bin/`, and generates `tools/tool_inventory.json`.

### 2. Build Frontend (if not already built)
```bash
cd frontend
npm install
npm run build
cd ..
```

### 3. One-Click Startup
```bash
./start.sh
```
Open **`http://127.0.0.1:8000`** in your browser (interactive OpenAPI docs at `http://127.0.0.1:8000/docs`).

Optional environment variables:
- `FDW_HOST` (default `127.0.0.1`)
- `FDW_PORT` (default `8000`)
- `FDW_MAX_UPLOAD_MB` (default `512`)
- `FDW_MAX_RECURSION_DEPTH` (default `4`)
- `FDW_PER_TOOL_TIMEOUT_S` (default `120`)
- `FDW_TOTAL_TIMEOUT_S` (default `300`)

### Development Mode (Frontend Hot Reload)
Run `./start.sh` in one terminal (port `8000`), and in another:
```bash
cd frontend && npm run dev
```
Vite proxies `/api/*` automatically to `http://127.0.0.1:8000`.

---

## Testing & Verification

Run the backend functional & security regression test suite (covers pre-decryption repairs, Hikvision decryption, config decryption, path traversal & Zip Slip blocking, and file/MCP endpoints):
```bash
cd backend
PYTHONPATH=. ../.venv/bin/pytest -v tests/test_backend.py
```

Run the real-firmware benchmark suite against the live server:
```bash
./.venv/bin/python test_samples/run_benchmark.py
```

---

## API Highlights

See [docs/API_CONTRACT.md](docs/API_CONTRACT.md) for full schemas:
- `GET /api/health` — Server status & tool counts
- `GET /api/capabilities` — Dynamic matrix of pre-decryptors, decryptors, config decryptors, extractors, and security limits
- `POST /api/tasks/upload` — Single or batch firmware upload
- `GET /api/tasks` / `GET /api/tasks/{id}` — Persistent task history & full analysis report
- `GET /api/tasks/{id}/events` — Real-time SSE progress & execution logs
- `GET /api/tasks/{id}/files` (+ `/preview`, `/download`) — File tree search, inline text/hex preview, single-file download
- `GET /api/tasks/{id}/download-all` / `/download-decrypted` — Safe ZIP bundle & decrypted firmware downloads
- `POST /api/config/decrypt` — Multi-vendor router/device config decryption (file upload or JSON text/Base64)
- `GET /api/tasks/{id}/mcp-report` — Structured Agent/MCP JSON report
