# Firmware Decrypt Web Platform — API Contract (v1.0)

Base URL (production & unified local serving): `http://127.0.0.1:8000`
- All API routes live under `/api/*`.
- Built frontend static assets from `frontend/dist/` are served at `/` with SPA fallback to `index.html`.
- During Vite development, proxy `/api` to `http://127.0.0.1:8000`.
- Error responses use standard FastAPI format: `{ "detail": "Human-readable error message" }`.

---

## 1. Health & Capabilities

### `GET /api/health`
Returns server status and quick tool availability counts.
```json
{
  "status": "ok",
  "version": "1.0.0",
  "uptime_seconds": 123.4,
  "tools_available": 14,
  "tools_total": 18,
  "tasks_total": 5
}
```

### `GET /api/capabilities`
Dynamic capability discovery for UI matrix and Agent/MCP clients.
```json
{
  "version": "1.0.0",
  "stages": [
    "queued",
    "hashing",
    "static_analysis",
    "pre_decrypt",
    "decrypt",
    "extract",
    "indexing",
    "completed"
  ],
  "pre_decryptors": [
    {
      "id": "nand_endian_swap",
      "name": "NAND 4-Byte Endian Swap",
      "vendor": "Generic / NAND",
      "description": "Detects byte-swapped UBI headers (#IBU / !IBU) and swaps every 4-byte word to UBI# / UBI!",
      "patterns": ["#IBU", "!IBU"],
      "available": true
    }
  ],
  "decryptors": [
    {
      "id": "dlink_shrs",
      "name": "D-Link SHRS Decryptor",
      "vendor": "D-Link",
      "formats": ["SHRS", "AES-128-CBC"],
      "description": "Decrypts D-Link SHRS firmware containers using known public keys/tools",
      "method": "native_or_python",
      "external_tool": "dlink-decrypt",
      "available": true,
      "requires_key": false
    }
  ],
  "config_decryptors": [
    {
      "id": "tplink_conf",
      "name": "TP-Link Config (conf.bin)",
      "vendor": "TP-Link",
      "formats": ["DES-ECB + MD5/zlib"],
      "description": "Decrypts TP-Link router backup conf.bin into XML/text",
      "available": true
    }
  ],
  "extractors": [
    {
      "id": "unblob",
      "name": "unblob",
      "description": "Recursive firmware & archive extractor",
      "path": "/home/lin/Work/FirmwareWork/firmware-decrypt-web/.venv/bin/unblob",
      "version": "24.x",
      "available": true
    }
  ],
  "limits": {
    "max_upload_mb": 512,
    "max_recursion_depth": 4,
    "max_extracted_files": 25000,
    "max_extracted_bytes": 1073741824,
    "per_tool_timeout_s": 120,
    "total_timeout_s": 300
  }
}
```

---

## 2. Firmware Analysis Tasks

### `POST /api/tasks/upload`
Upload one or multiple firmware images (`multipart/form-data`).

**Form fields:**
- `files`: `File[]` (required; backend also accepts single `file` field for convenience)
- `vendor_hint`: `string` (optional, default `"auto"`; e.g., `"auto"`, `"dlink"`, `"hikvision"`, `"dahua"`, `"buffalo"`, `"zyxel"`, `"draytek"`, `"xiaomi"`, `"tplink"`, `"netgear"`, `"asus"`, `"qnap"`, `"synology"`, `"fortios"`, `"unitree"`, `"dji"`, `"hiwifi"`, `"tenda"`)
- `password`: `string` (optional decryption key/password/model hint)
- `enable_pre_decrypt`: `boolean` (optional, default `true`)
- `enable_decrypt`: `boolean` (optional, default `true`)
- `enable_extract`: `boolean` (optional, default `true`)
- `max_depth`: `integer` (optional, default `3`, server-capped at `4`)

**Response (`201 Created`):**
```json
{
  "task": { "...TaskSummary (first task for single-upload convenience)..." },
  "tasks": [
    {
      "id": "tsk_20261224_a1b2c3d4",
      "filename": "DIR-882_REVA_FIRMWARE.bin",
      "size": 16777216,
      "md5": "",
      "sha256": "",
      "status": "queued",
      "stage": "queued",
      "progress": 0,
      "vendor_hint": "auto",
      "detected_vendor": "Unknown",
      "detected_format": "Analyzing...",
      "detected_arch": null,
      "decryption_status": "pending",
      "decryptor_used": null,
      "extracted_files_count": 0,
      "elf_count": 0,
      "filesystem_count": 0,
      "created_at": "2026-12-24T12:20:00Z",
      "finished_at": null,
      "duration_ms": null,
      "error_message": null
    }
  ]
}
```

### `GET /api/tasks`
List persisted task history (newest first).

**Query params:**
- `q`: `string` (optional search across filename, id, detected_vendor, detected_format, sha256)
- `status`: `string` (optional: `queued | running | completed | failed | cancelled`)
- `limit`: `int` (default `50`, max `200`)
- `offset`: `int` (default `0`)

**Response (`200 OK`):**
```json
{
  "total": 12,
  "items": [ "...TaskSummary[]" ]
}
```

### `GET /api/tasks/{task_id}`
Get complete analysis results for a task.

**Response (`200 OK` — `TaskDetail`):**
```json
{
  "id": "tsk_20261224_a1b2c3d4",
  "filename": "digicap.dav",
  "size": 24117248,
  "md5": "d41d8cd98f00b204e9800998ecf8427e",
  "sha256": "e3b0c44298fc1c149afbf4c8996fb924...",
  "file_magic": "data",
  "mime_type": "application/octet-stream",
  "status": "completed",
  "stage": "completed",
  "progress": 100,
  "vendor_hint": "auto",
  "options": {
    "enable_pre_decrypt": true,
    "enable_decrypt": true,
    "enable_extract": true,
    "max_depth": 3,
    "has_password": false
  },
  "detected_vendor": "Hikvision",
  "detected_format": "Hikvision digicap.dav (SWKH)",
  "detected_arch": "ARM (32-bit LE)",
  "architectures": [
    { "arch": "ARM (32-bit LE)", "count": 84 }
  ],
  "decryption_status": "decrypted",
  "decryption_summary": "Decrypted Hikvision digicap.dav header & payload via XOR keystream (hikvision_dav)",
  "decryptor_used": "hikvision_dav",
  "has_decrypted_output": true,
  "has_extracted_files": true,
  "extracted_files_count": 412,
  "extracted_dirs_count": 38,
  "extracted_size": 52428800,
  "elf_count": 84,
  "filesystem_count": 2,
  "signature_hits_count": 3,
  "created_at": "2026-12-24T12:20:00Z",
  "started_at": "2026-12-24T12:20:00Z",
  "finished_at": "2026-12-24T12:20:08Z",
  "duration_ms": 8120,
  "error_message": null,
  "entropy": {
    "sample_count": 256,
    "window_size": 94208,
    "min": 0.42,
    "max": 7.99,
    "mean": 7.18,
    "overall_class": "compressed",
    "thresholds": {
      "plaintext_max": 5.5,
      "compressed_max": 7.5
    },
    "regions": [
      {
        "start_offset": 0,
        "end_offset": 1024,
        "start_hex": "0x0",
        "end_hex": "0x400",
        "mean_entropy": 3.12,
        "classification": "plaintext"
      }
    ],
    "points": [
      {
        "offset": 0,
        "offset_hex": "0x0",
        "entropy": 3.12,
        "classification": "plaintext"
      }
    ]
  },
  "signatures": [
    {
      "offset": 0,
      "offset_hex": "0x0",
      "name": "Hikvision SWKH Header",
      "vendor": "Hikvision",
      "category": "encrypted_container",
      "confidence": "high",
      "description": "Hikvision digicap.dav encrypted firmware container magic (SWKH / XOR-obfuscated)",
      "matched_bytes_hex": "53574b48"
    }
  ],
  "pipeline": [
    {
      "step_index": 1,
      "stage": "static_analysis",
      "plugin_id": "signature_scanner",
      "plugin_name": "Magic & Signature Scanner",
      "action": "scan",
      "status": "success",
      "summary": "Detected Hikvision SWKH container at 0x0",
      "details": { "hits": 3 },
      "input_file": "digicap.dav",
      "output_file": null,
      "duration_ms": 42
    },
    {
      "step_index": 2,
      "stage": "decrypt",
      "plugin_id": "hikvision_dav",
      "plugin_name": "Hikvision digicap.dav Decryptor",
      "action": "decrypt",
      "status": "success",
      "summary": "Decrypted header & unpacked 5 internal firmware files",
      "details": { "method": "hikvision_xor_16" },
      "input_file": "digicap.dav",
      "output_file": "decrypted/digicap.dav.decrypted",
      "duration_ms": 210
    }
  ],
  "logs": [
    {
      "seq": 1,
      "timestamp": "2026-12-24T12:20:00.100Z",
      "level": "INFO",
      "stage": "hashing",
      "message": "Computed MD5 and SHA-256 for digicap.dav (24,117,248 bytes)"
    }
  ]
}
```

**`decryption_status` enum values:**
- `pending`: task not finished yet
- `not_encrypted`: firmware is plaintext/compressed archive, no decryption needed
- `repaired`: pseudo-encryption detected and repaired (e.g., NAND endian swap, XOR 0xFF, DH->PK)
- `decrypted`: proprietary encryption decrypted successfully
- `partially_decrypted`: outer layer decrypted or partially unpacked; inner encrypted layers remain
- `encrypted_unknown`: high entropy / unrecognized encryption; extraction attempted but encrypted payload remains
- `failed`: decryption or analysis failed

### `GET /api/tasks/{task_id}/events`
Server-Sent Events (`text/event-stream`) stream for real-time progress and logs.
- `event: snapshot` -> `{ status, stage, progress, logs: LogEntry[], pipeline: PipelineStep[] }`
- `event: progress` -> `{ status, stage, progress, message }`
- `event: log` -> `LogEntry`
- `event: pipeline` -> `PipelineStep`
- `event: complete` -> `{ task_id, status, decryption_status, extracted_files_count, elf_count, duration_ms }`
- `event: ping` -> `{ ts }`

### `POST /api/tasks/{task_id}/cancel`
Request cancellation of a queued or running task.
```json
{ "id": "tsk_...", "status": "cancelled" }
```

### `DELETE /api/tasks/{task_id}`
Delete task metadata from SQLite and remove all uploaded/decrypted/extracted files from disk.
```json
{ "deleted": true, "id": "tsk_..." }
```

---

## 3. Extracted Files, Preview & Downloads

### `GET /api/tasks/{task_id}/files`
Query extracted file tree or flat file list.

**Query params:**
- `q`: `string` (optional case-insensitive path/filename search)
- `category`: `string` (`all | elf | script | config | archive | crypto | symlink`, default `all`)
- `arch`: `string` (optional ELF architecture substring filter)
- `view`: `string` (`tree | flat`, default `tree`)
- `max_nodes`: `int` (default `5000`)

**Response (`200 OK`):**
```json
{
  "task_id": "tsk_...",
  "total_files": 412,
  "total_dirs": 38,
  "elf_count": 84,
  "filtered_count": 412,
  "truncated": false,
  "tree": {
    "path": "",
    "name": "/",
    "is_dir": true,
    "is_symlink": false,
    "symlink_target": null,
    "size": 0,
    "mime_type": "inode/directory",
    "category": "directory",
    "is_elf": false,
    "elf_arch": null,
    "elf_bits": null,
    "elf_endian": null,
    "elf_type": null,
    "children": []
  },
  "items": []
}
```

### `GET /api/tasks/{task_id}/files/preview`
Preview a single extracted file (small text or hex dump + ELF metadata).

**Query params:**
- `path`: `string` (required relative path inside extracted sandbox)
- `mode`: `string` (`auto | text | hex`, default `auto`)
- `max_bytes`: `int` (default `65536`, max `262144`)

**Response (`200 OK`):**
```json
{
  "path": "squashfs-root/etc/init.d/rcS",
  "name": "rcS",
  "size": 1420,
  "mime_type": "text/x-shellscript",
  "is_binary": false,
  "truncated": false,
  "encoding": "utf-8",
  "text_preview": "#!/bin/sh\n...",
  "hex_preview": "00000000  23 21 2f 62 69 6e 2f 73  68 0a ...  |#!/bin/sh.|",
  "elf_info": null
}
```

### `GET /api/tasks/{task_id}/files/download?path=<relative_path>`
Download a single extracted file. Rejects `..`, absolute paths, and symlinks pointing outside the task sandbox with `400`/`403`.

### `GET /api/tasks/{task_id}/download-all`
Stream a `.zip` bundle of all extracted regular files (preserving relative structure; symlinks are safely skipped or recorded in a manifest rather than followed outside sandbox).

### `GET /api/tasks/{task_id}/download-decrypted`
Download the decrypted/repaired firmware image produced by the pre-decryption or decryption stage (404 if none was produced).

---

## 4. Router / Device Config Decryption

### `POST /api/config/decrypt`
Decrypt an uploaded or pasted router/device config file.

**Option A — `multipart/form-data`:**
- `file`: `File`
- `vendor_hint`: `string` (default `"auto"`: `auto | zte | huawei | tplink | netgear | dlink | asus | hikvision | generic`)
- `password`: `string` (optional key/serial/password)
- `model_hint`: `string` (optional model name)

**Option B — `application/json`:**
```json
{
  "filename": "config.bin",
  "content_base64": "...",
  "content_text": "...",
  "vendor_hint": "auto",
  "password": "",
  "model_hint": ""
}
```

**Response (`200 OK`):**
```json
{
  "id": "cfg_20261224_9f8e7d6c",
  "success": true,
  "filename": "conf.bin",
  "input_size": 16384,
  "vendor": "TP-Link",
  "format": "TP-Link DES-ECB + zlib config",
  "plugin_id": "tplink_conf",
  "plugin_name": "TP-Link Config Decryptor",
  "confidence": "high",
  "output_filename": "conf.bin.decrypted.xml",
  "output_size": 62410,
  "is_text": true,
  "plaintext_preview": "<?xml version=\"1.0\"?>...",
  "hex_preview": "...",
  "download_url": "/api/config/download/cfg_20261224_9f8e7d6c",
  "attempts": [
    { "plugin_id": "tplink_conf", "plugin_name": "TP-Link Config Decryptor", "status": "success", "message": "Decrypted DES-ECB + decompressed zlib payload" }
  ],
  "logs": ["Detected TP-Link DES-ECB encrypted config..."],
  "duration_ms": 18,
  "created_at": "2026-12-24T12:25:00Z"
}
```

### `GET /api/config/history`
List recent config decryption jobs (`{ total, items }`).

### `GET /api/config/download/{config_id}`
Download the decrypted config file.

### `DELETE /api/config/{config_id}`
Delete a config decryption record and its files.

---

## 5. Agent / MCP Readiness

### `GET /api/tasks/{task_id}/mcp-report`
Structured, token-efficient JSON report tailored for AI Agents and future MCP servers.
```json
{
  "schema_version": "1.0",
  "generated_at": "2026-12-24T12:26:00Z",
  "task": {
    "id": "tsk_...",
    "filename": "digicap.dav",
    "size": 24117248,
    "md5": "...",
    "sha256": "...",
    "status": "completed",
    "duration_ms": 8120
  },
  "classification": {
    "vendor": "Hikvision",
    "format": "Hikvision digicap.dav (SWKH)",
    "primary_arch": "ARM (32-bit LE)",
    "architectures": [{ "arch": "ARM (32-bit LE)", "count": 84 }],
    "decryption_status": "decrypted",
    "decryptor_used": "hikvision_dav"
  },
  "entropy_summary": {
    "mean": 7.18,
    "max": 7.99,
    "overall_class": "compressed",
    "high_entropy_regions": []
  },
  "signature_hits": [],
  "decryption_trace": [],
  "filesystem_summary": {
    "total_files": 412,
    "total_dirs": 38,
    "elf_count": 84,
    "filesystem_count": 2,
    "key_binaries": [],
    "interesting_files": []
  },
  "suggested_next_steps": [
    "Inspect extracted init scripts and web server binaries under squashfs-root/"
  ]
}
```
