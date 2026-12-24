# Target Platform Specification & Competitive Decryption Matrix

> **Purpose**: Actionable engineering spec for `/home/lin/Work/FirmwareWork/firmware-decrypt-web` to match and surpass `https://zhiwanyuzhou.com/multiple_analyse/firmware/` and `/config/`.
> **Sources**: Live inspection of `zhiwanyuzhou.com` (public endpoints only; no CAPTCHA/login bypass) + local research corpus in `/mnt/d/xxwork/PoxiaoFirmwareWork/` (`WORK_REPORT.md`, `DECRYPTION_INVENTORY.md`, `firmware_decryption_guide.md`, `firmware_decryption_landscape.md`, and archived technical articles).

---

## 1. Target Site Inspection (`zhiwanyuzhou.com/multiple_analyse/`)

### 1.1 Public Pages & Observed Architecture
- **Hub (`/multiple_analyse/`)**: Bootstrap 4 card hub linking 3 tools:
  1. **固件分析工具 V2.08** (`/multiple_analyse/firmware/`) — "支持常规固件和加密固件的分析、解包、下载", claims 13,000+ firmware tested.
  2. **配置分析工具 V2.00** (`/multiple_analyse/config/` & `/multiple_analyse/config/encode`) — "支持100多种型号配置的解密" + `HUAWEI GPON` re-encryption, claims 200+ configs tested.
  3. **开发者工具集** (`/multiple_analyse/developer/`) — device developer-mode helpers (e.g., HiWiFi local SSH).
- **Upload & Queue UX (`/multiple_analyse/firmware/` & `/config/`)**:
  - Two-column layout: Left = drag-and-drop + file-picker zone (`jquery.dm-uploader`); Right = upload progress queue card (`#files`) showing per-file status + Bootstrap progress bar.
  - Supports **batch upload** (target site requires enabling browser popups to auto-open multiple result pages, or manually clicking "Go To Result Page").
  - Hard constraints stated on page: `< 150 MB` upload limit, ~60s for 40MB traditional firmware, **1-hour retention** before deletion, no persistent task history.
- **Result Page & Download Behavior (from public docs V2.00–V2.08)**:
  - Displays basic firmware metadata: kernel info, detected filesystem(s), CPU executable architecture (added v2.0.1), multi-layer output (added v2.0.4), vendor headers for TP-Link/Netgear (added v2.0.5), page title includes original filename (v2.0.6).
  - Bottom download links for extracted blobs + **"View all file list (single file download)"** tree view with hover tooltip showing full path & mtime (v2.0.2) and click-to-download single file.
- **Config Tool (`/multiple_analyse/config/` & `/config/encode`)**:
  - Two tabs: `配置解密` (drag-and-drop upload to `upload_config_decode.php`, `maxFileSize: 150MB`, redirects to `JSON.parse(data).path`) and `配置加密` (form POST to `upload_config_encode.php` with model dropdown currently listing `HUAWEI GPON`).
  - Covers ~100+ legacy/common router/ONT models (RouterPassView family: Linksys, NETGEAR, ASUS, D-Link, TP-Link, Huawei EchoLife/GPON, ZTE ZXHN, ZyXEL, Mercury, Belkin, Thomson, etc.).
- **Honest Live Inspection Notes (No Anti-Bot/Auth Bypass)**:
  - Landing pages (`/multiple_analyse/`, `/firmware/`, `/config/`, `/config/encode`) returned HTTP 200 with no CAPTCHA or login wall.
  - Note: On live GET, `/multiple_analyse/firmware/static/js/config.js` and `/firmware/static/js/ui.js` returned HTTP 404 (while `/config/static/js/config_decode.js` and `/config/static/js/ui.js` returned HTTP 200). No public REST API documentation exists.
  - Target site gaps we will **clearly surpass**:
    - No persistent task history (1-hour ephemeral storage vs. our SQLite history).
    - No Shannon entropy curve visualization or plaintext/compressed/encrypted region breakdown.
    - No magic/signature offset inspector or human-readable decryption pipeline trace.
    - No inline text/hex file preview or ELF/script/config filtering in file tree.
    - No automated **pseudo-encryption repair** (NAND 4B swap, HiWiFi XOR 0xFF, Dahua DH->PK, Tenda nice/Tenda).
    - **Hikvision `digicap.dav` explicitly unsupported** (confirmed by site author 2024-11-29); lacks QNAP, Synology, FortiOS, Unitree, DJI, Dahua, and Agent/MCP JSON export.

---

## 2. Vendor & Format Decryption Matrix (Target Parity + Surpass)

### 2.1 Tier 1 — Pseudo-Encryption Auto-Repair (Pre-Decryption Layer, Surpasses Target)

| ID | Technique / Target | Detection Signature | Exact Repair Algorithm |
| :--- | :--- | :--- | :--- |
| `nand_swap4` | NAND 4-byte endian swap (`H27U1G`/`MX30LF1G`) | Presence of `#IBU` (`23 49 42 55`), `!IBU` (`21 49 42 55`), or `unil` (`75 6E 69 6C`) when `UBI#` absent | Reverse every 4-byte chunk: `out[4*i:4*i+4] = data[4*i:4*i+4][::-1]` -> restores `UBI#`, `UBI!`, `linu` |
| `hiwifi_sqsh_xor` | HiWiFi (极路由 HC5861 etc.) modded SquashFS | `hsqs` magic at offset `pos`, with `pos+0x1C..0x1F == FB FF FF FF` (version `0x04000000 ^ 0xFF`) or `pos+0x14..0x15 == FB FF` (XZ compression `0x0400 ^ 0xFF`) | XOR `0xFF` on superblock fields: `pos+0x04..0x07` (inode count), `pos+0x14..0x15` (compression), `pos+0x1C..0x1F` (major/minor version); extract via `sasquatch`/`7z`/unsquashfs |
| `dahua_dh_zip` | Dahua IPC/NVR (`General_*.bin`) | Starts with `DH\x03\x04` (`44 48 03 04`) or contains ZIP EOCD (`PK\x05\x06` / `DH\x05\x06`) with `DH` header | Replace leading `DH\x03\x04` -> `PK\x03\x04` (and `DH\x01\x02`/`DH\x05\x06` if present) -> standard ZIP extraction -> recurse into uImage/SquashFS/CramFS |
| `tenda_magic` | Tenda modded SquashFS & XZ | `nice` (`6E 69 63 65`) at SquashFS superblock (valid version/blocksize following) and/or `Tenda\x00` (`54 65 6E 64 61 00`) replacing XZ magic | Replace `nice` -> `hsqs` (`68 73 71 73`) at valid superblock; replace `54 65 6E 64 61 00` -> `FD 37 7A 58 5A 00` (standard XZ header) |
| `nand_oob_strip` | Raw NAND Flash with OOB spare bytes | Optional heuristic / user toggle when page+OOB stride (e.g., 2048+64, 4096+128/224) detected with repeating ECC bands | Strip OOB spare bytes per page (retain data bytes per page), then re-run signature + `nand_swap4` checks |

### 2.2 Tier 2 — Target-Site Vendor Parity (Must Match 100%)

| Vendor | Formats / Magic / Models | Algorithm & Extraction Mechanism | Recommended Tool / Implementation |
| :--- | :--- | :--- | :--- |
| **D-Link** | `SHRS` (`0x53485253`, DIR-882/878/3060/850L), `encrpted_img` (DIR-822/850L), `FWHDR`, `Salted__` AES-128-CBC (M30A1) | AES-128-CBC with known `imgdecrypt` keys/IVs + `EVP_BytesToKey(SHA-256)` | **`unblob`** (built-in `dlink` handler for `shrs`, `encrpted_img`, `alpha_encimg`, `fpkg`) + **`0xricksanchez/dlink-decrypt`** + pure-Python `cryptography` fallback |
| **Buffalo** | `bgn\x00` / `start\x00` (`WHR`/`WZR`/`WSR` factory `.bin`) | Seed XOR/obfuscation + CRC (`buffalo-enc` header) | **`buffalo-enc`** (compile C from OpenWrt `firmware-utils` into `tools/`) + pure-Python `buffalo_dec` fallback |
| **ZyXEL** | `.fwpkg`, encrypted `.zip` (`USG`/`VPN`/`ATP`), `Salted__` AES-256-CBC, `.rom` / `rom-0` | Known ZIP passwords (EMBA `P22_Zyxel_zip_decrypt.sh`), OpenSSL AES-CBC, LZS (`rom0Decoder`) | **EMBA `P22_Zyxel_zip_decrypt.sh` wordlist** + Python `zipfile`/`pyzipper` + `lorenzodifuccia/ZyxelAES` + `rom0Decoder` |
| **DrayTek** | Legacy `.all`/`.rst` (LZO/Rext); New Vigor 3910/2962 (`6216` magic at `0x00`, CRC32 `0xEDB88320`, TLV `nonce` 12B + `enc_Image`) | Legacy: `draytools`; New ARM64: **ChaCha20** (`nonce` from TLV, known Vigor key `0DraytekKd5Eason3DraytekKd5Eason` & variants) -> PE/uImage -> LZ4 CPIO | **`gckrol/draytools`** (Python) + pure-Python DrayTek `6216` TLV parser & ChaCha20 decryptor (`cryptography`/`pycryptodome`) + `lz4` |
| **Xiaomi** | `HDR1`/`HDR2` (`.bin`), UBI (`UBI#`) / FIT (`0xD00DFEED`) (AX1800/AX3600/Mi Router 3G/Pro) | Unencrypted container + UBI/UBIFS/FIT extraction | **`unblob`** (built-in `xiaomi` HDR handler) + **`ubi_reader`** (`ubireader_extract_files`/`ubireader_extract_images`) + `dumpimage` (`u-boot-tools`) |
| **TP-Link** | Header Ver 1.0/2.0, SafeLoader (`tplink-safeloader`), `conf.bin` | Header parse + partition carve (`os-image`, `file-system`), DES (`478DA50BF9E3D2CF`) for `conf.bin` | Pure-Python TP-Link header & SafeLoader parser + `unblob`/`binwalk` + **`sta-c0000/tpconf_bin_xml`** |
| **Netgear** | `.chk` (`*#$^` / `0x2A23245E`), `.img` (uImage/DNI), `.cfg` | Strip `.chk` header -> TRX/SquashFS; `.cfg` config decrypt | **`unblob`** (built-in `netgear` `chk`/`trx` handlers) + pure-Python `.chk` metadata parser + `orbicfg` |
| **ASUS** | `.trx` (`HDR0`), `.w`, `.pkgtb` (FIT/UBI) | TRX header parse (`HDR0`, offsets to loader/kernel/rootfs) + `unblob`/`dumpimage` | **`unblob`** + pure-Python TRX (`HDR0`) & FIT parser |

### 2.3 Tier 3 — High-Value Surpass Additions (Beyond Target Site)

| Vendor / Category | Formats / Magic | Algorithm / Mechanism | Recommended Tool / Implementation |
| :--- | :--- | :--- | :--- |
| **Hikvision** | `digicap.dav` (`HKWS`, `HK20`, `HK30`, `SWKH`) | 16-byte rotating XOR key table (`\xBA\xCD\xBC\xFE\xD6\xCA\xDD\xD3\xBA\xB9\xA3\xAB\xBF\xCB\xB5\xBE`) + header checksum + dav file table; newer R2/G0 AES | **`MatrixEditor/hiktools`** (pip/git) + pure-Python `digicap.dav` XOR unpacker fallback |
| **Dahua** | `General_*.bin` (`DH\x03\x04` ZIP + uImage/SquashFS) | `DH->PK` repair + `Dahua-Firmware-Mod-Kit` partition parser | Tier-1 `dahua_dh_zip` + **`BotoX/Dahua-Firmware-Mod-Kit`** |
| **QNAP** | QTS `.img` (PC1 cipher + footer model/version tag) | PC1 symmetric stream cipher with QTS keys (`QNAPNASVERSION4`, `QNAPNASVERSION5`, `QNAPNASVERSION6`, etc.) | **`unblob`** (built-in `qnap` handler!) + pure-Python PC1 (`qnap-qts-fw-cryptor.py`) |
| **Synology** | `.pat` / `.spk` encrypted archive | Symmetric archive decryption / tar extraction | **`synacktiv/synodecrypt`** (if key/build available) + tar/xz inspection |
| **Fortinet FortiOS** | `.out` (outer XOR + inner `flatkc`/encrypted `rootfs.gz`) | Outer XOR / gzip / ext2 / ChaCha20-AES | **`mosajjal/fortitool`** (Go binary if buildable) + pure-Python FortiOS header/XOR detector |
| **Unitree Robotics** | `.upk` firmware update package | TEA (Tiny Encryption Algorithm) with known Unitree keys/seed | **`Bin4ry/UniTEABag`** (pure Python!) |
| **DJI** | `IM*H` / `xV4` / `.tar` / `.sig` | Header parser + known AES keys (`dji_imah_fwsig.py`) | **`o-gs/dji-firmware-tools`** (Python) |
| **Router / ONT Configs** | `conf.bin` (TP-Link), `config.bin` (ZTE Type 1–5), `hw_ctree.xml` (Huawei), `rom-0` (ZyXEL), Netgear `.cfg`, Cisco Type 7, Juniper `$9$`, OpenSSL `Salted__`, Base64/Zlib/XOR | Multi-format auto-detector + decryptor returning plaintext XML/text/credentials + download | `tpconf_bin_xml.py`, `mkst/zte-config-utility`, pure-Python Huawei `hw_ctree.xml` (AES-256-CBC/GZIP), ZyXEL `rom-0` LZS, Cisco Type 7, Juniper `$9$`, generic zlib/gzip/base64/XOR |

---

## 3. Recommended Toolchain for `@toolsmith` & `@backend`

### 3.1 System Packages (`apt`)
`python3-venv`, `python3-dev`, `build-essential`, `cmake`, `pkg-config`, `libmagic1`, `liblz4-tool` (`lz4`), `p7zip-full` (`7z`), `squashfs-tools` (`unsquashfs`), `mtd-utils`, `u-boot-tools` (`dumpimage`), `device-tree-compiler` (`dtc`), `cpio`, `gzip`, `bzip2`, `xz-utils`, `zstd`, `unzip`, `file`, `binutils` (`readelf`, `strings`), `openssl`, `lzo`/`lzop`, `e2fsprogs` (`debugfs`), `cramfsswap`/`util-linux`, `liblzo2-dev`, `zlib1g-dev`, `libssl-dev`, `git`, `curl`.

### 3.2 Python Venv (`.venv`) Packages (`pip`)
- **Extraction core**: `unblob` (installs `unblob-native`, `pyfatfs`, `jefferson` / `ubi_reader` compatibility—verify `unblob --show-external-dependencies`), `binwalk` (or system `binwalk`), `ubi_reader`, `jefferson`, `pyelftools`, `python-magic`
- **Crypto & Backend**: `fastapi`, `uvicorn[standard]`, `python-multipart`, `sse-starlette`, `cryptography`, `pycryptodome`, `pyzipper`, `lz4`
- **Vendor tools (pip / git into `tools/`)**:
  - `https://github.com/0xricksanchez/dlink-decrypt` (C/Python D-Link `SHRS`)
  - `https://github.com/openwrt/firmware-utils` (compile `src/buffalo-enc.c` & `src/tplink-safeloader.c` or vendor standalone C files)
  - `https://github.com/gckrol/draytools` (DrayTek legacy `.all`/`.rst` & `.cfg`)
  - `https://github.com/MatrixEditor/hiktools` (Hikvision `digicap.dav`)
  - `https://github.com/BotoX/Dahua-Firmware-Mod-Kit` (Dahua `.bin`)
  - `https://github.com/Bin4ry/UniTEABag` (Unitree `.upk` TEA)
  - `https://github.com/sta-c0000/tpconf_bin_xml` (TP-Link `conf.bin` DES)
  - `https://github.com/mkst/zte-config-utility` (ZTE `config.bin` Type 1–5)
  - `https://github.com/devttys0/sasquatch` (or `onekey-sec/sasquatch` fork for modern GCC/glibc!) — **IMPORTANT**: original `devttys0/sasquatch` often fails on GCC 11+; prefer `onekey-sec/sasquatch` or `unblob`'s packaged sasquatch!

---

## 4. Verified Public Real-Firmware Test Corpus for `@benchmarker`

All URLs below were verified live (HTTP 200 / 302 GitHub release) during research:

| # | Category | Vendor / Model | Format / Protection | Direct Public URL (Verified) | Size |
| :-: | :--- | :--- | :--- | :--- | :---: |
| 1 | **Pseudo-Encryption (Real)** | **HiWiFi 极路由 HC5861** | SquashFS Superblock **XOR 0xFF** (`.7z` containing `.bin`) | `https://www.zhiwanyuzhou.com/download/Firmware/Router/hiwifi%EF%BC%88%E6%9E%81%E8%B7%AF%E7%94%B1%EF%BC%89/HC5861-sysupgrade-20180310-c38d25c4.7z` | ~12.5 MB |
| 2 | **Target Encrypted (SHRS)** | **D-Link DIR-882 Rev A** | `SHRS` AES-128-CBC encrypted (`.zip` -> `.bin`) | `https://support.dlink.com/resource/PRODUCTS/DIR-882/REVA/DIR-882_REVA_FIRMWARE_v1.20B06.zip` | 13.9 MB |
| 3 | **Target Encrypted (encimg)** | **D-Link DIR-822 Rev C** | Encrypted D-Link firmware (`encimg`/high entropy, `.zip` -> `.bin`) | `https://support.dlink.com/resource/PRODUCTS/DIR-822-US/REVC/DIR-822_REVC_FIRMWARE_v3.15B02.zip` | 6.9 MB |
| 4 | **Target Encrypted (Buffalo)** | **Buffalo WZR-900DHP (OpenWrt)** | Real **`bgn`/`start` `buffalo-enc`** encrypted factory image | `https://downloads.openwrt.org/releases/23.05.5/targets/bcm53xx/generic/openwrt-23.05.5-bcm53xx-generic-buffalo_wzr-900dhp-squashfs.factory-DHP-EU.bin` | ~9 MB |
| 5 | **Target Encrypted (DrayTek)** | **DrayTek Vigor 3910 v4.3.2.1** | `6216` TLV + **ChaCha20** encrypted (`.zip` -> `.all`) | `https://fw.draytek.com.tw/Vigor3910/Firmware/v4.3.2.1/Vigor3910_v4.3.2.1.zip` | 59.5 MB |
| 6 | **Target Unencrypted Baseline (LZ4)** | **DrayTek Vigor 3910 v3.9.6.2** | Unencrypted LZ4/CPIO baseline (`.zip` -> `.all`) | `https://fw.draytek.com.tw/Vigor3910/Firmware/v3.9.6.2/Vigor3910_v3.9.6.2.zip` | ~45 MB |
| 7 | **Target UBI (Xiaomi)** | **Xiaomi Mi Router 3G (OpenWrt)** | Real **`UBI#`** (`55 42 49 23`) UBIFS/SquashFS image | `https://downloads.openwrt.org/releases/23.05.5/targets/ramips/mt7621/openwrt-23.05.5-ramips-mt7621-xiaomi_mi-router-3g-squashfs-rootfs0.bin` | ~6 MB |
| 8 | **Target ASUS TRX** | **ASUS RT-AC68U (OpenWrt)** | **`HDR0` `.trx`** + LZMA Kernel + SquashFS | `https://downloads.openwrt.org/releases/23.05.5/targets/bcm53xx/generic/openwrt-23.05.5-bcm53xx-generic-asus_rt-ac68u-squashfs.trx` | ~9 MB |
| 9 | **Target Netgear CHK** | **Netgear R7000 (OpenWrt)** | **`*#$^` `.chk`** + TRX + SquashFS | `https://downloads.openwrt.org/releases/23.05.5/targets/bcm53xx/generic/openwrt-23.05.5-bcm53xx-generic-netgear_r7000-squashfs.chk` | ~9 MB |
| 10 | **Target TP-Link Header** | **TP-Link Archer C7 v2 (OpenWrt)** | TP-Link factory header + uImage/LZMA + SquashFS | `https://downloads.openwrt.org/releases/23.05.5/targets/ath79/generic/openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-factory.bin` | ~7 MB |
| 11 | **Target ZyXEL FIT/UBI** | **ZyXEL NBG6617 (OpenWrt)** | ZyXEL factory container / FIT `uImage.itb` + SquashFS | `https://downloads.openwrt.org/releases/23.05.5/targets/ipq40xx/generic/openwrt-23.05.5-ipq40xx-generic-zyxel_nbg6617-squashfs-factory.bin` | ~9 MB |
| 12 | **Real Router Config** | **ZTE F600W (`zte-config-utility`)** | Real ZTE encrypted/compressed `config.bin` (`F600W.bin`) | `https://raw.githubusercontent.com/mkst/zte-config-utility/master/resources/F600W.bin` | <50 KB |

### Bonus Real-Vendor / Synthetic Regression Notes for `@benchmarker`
- **Hikvision / Dahua / QNAP**: Check `onekey-sec/unblob` repo `tests/integration/archive/{qnap,dlink,netgear,xiaomi,moxa}` (clone shallow or inspect via git) and `renaudallard/hikvision_R2_firmware` / Hikvision EU portal for small real `digicap.dav` / Dahua `.bin` samples if available without login.
- **Synthetic Regression Fixtures (label explicitly as `synthetic` in `manifest.json` — NEVER mix with real firmware counts)**:
  - **NAND 4-byte swap (`#IBU`/`!IBU`)**: Byte-swap every 4 bytes of Sample #7 (`xiaomi_mi-router-3g-squashfs-rootfs0.bin`) to verify auto-repair -> `UBI#` -> full UBIFS/SquashFS extraction.
  - **Dahua `DH->PK`**, **Tenda `nice`/`Tenda\0`**, **Hikvision `digicap.dav` XOR**, **Unitree `.upk` TEA**, **TP-Link `conf.bin` DES**, **Zip Slip (`../evil.txt`) & symlink escape** fixtures for `@verifier` & regression suite.
