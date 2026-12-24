from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

from .base import LogCallback, PluginResult, PreDecryptPlugin


class NandEndianSwapPlugin(PreDecryptPlugin):
    id = "nand_endian_swap"
    name = "NAND 4-Byte Endian Swap"
    vendor = "Generic / NAND"
    description = "Detects 4-byte endian-swapped NAND dumps (#IBU / !IBU / unil) and swaps every 4-byte word to restore UBI# / UBI! / linu."
    patterns = ["#IBU", "!IBU", "unil"]

    def detect(self, input_path: Path, signatures: list[dict[str, Any]], vendor_hint: str = "auto") -> bool:
        has_normal_ubi = any(s["name"] == "UBI Erase Counter Header (UBI#)" for s in signatures)
        has_swapped = any(
            s["name"] in (
                "NAND 4-Byte Swapped UBI (#IBU)",
                "NAND 4-Byte Swapped UBI (!IBU)",
                "NAND 4-Byte Swapped Linux/Kernel (unil)",
            )
            for s in signatures
        )
        if has_swapped and not has_normal_ubi:
            return True
        # Quick direct scan of first 256 KiB in case signature cap skipped it
        with open(input_path, "rb") as f:
            head = f.read(262144)
        if b"UBI#" in head:
            return False
        return (b"#IBU" in head) or (b"!IBU" in head)

    def apply(
        self,
        input_path: Path,
        work_dir: Path,
        signatures: list[dict[str, Any]],
        log_cb: LogCallback,
    ) -> PluginResult:
        out_path = work_dir / f"{input_path.stem}.nand_swapped{input_path.suffix or '.bin'}"
        total_words = 0
        restored_ubi = 0
        chunk_size = 4 * 1024 * 1024  # multiple of 4

        with open(input_path, "rb") as src, open(out_path, "wb") as dst:
            while True:
                buf = src.read(chunk_size)
                if not buf:
                    break
                rem = len(buf) % 4
                aligned_len = len(buf) - rem
                mv = memoryview(buf)
                out = bytearray(len(buf))
                # Fast slice-step 4-byte swap in C
                out[0:aligned_len:4] = mv[3:aligned_len:4]
                out[1:aligned_len:4] = mv[2:aligned_len:4]
                out[2:aligned_len:4] = mv[1:aligned_len:4]
                out[3:aligned_len:4] = mv[0:aligned_len:4]
                if rem:
                    out[aligned_len:] = buf[aligned_len:]
                total_words += aligned_len // 4
                restored_ubi += out.count(b"UBI#")
                dst.write(out)

        log_cb("INFO", f"[nand_endian_swap] Swapped {total_words:,} 4-byte words -> restored {restored_ubi} UBI# headers")
        return PluginResult(
            applied=True,
            success=True,
            plugin_id=self.id,
            plugin_name=self.name,
            summary=f"Reversed 4-byte word endianness across {total_words:,} words; restored {restored_ubi} UBI# erase-counter headers.",
            output_path=out_path,
            details={"words_swapped": total_words, "restored_ubi_headers": restored_ubi},
            vendor="Generic / NAND",
            format_name="Repaired UBI NAND Image",
        )


class HiWiFiSquashFSXorPlugin(PreDecryptPlugin):
    id = "hiwifi_squashfs_xor_ff"
    name = "HiWiFi SquashFS XOR 0xFF Repair"
    vendor = "HiWiFi (极路由)"
    description = "Repairs HiWiFi/极路由 SquashFS superblock XOR 0xFF obfuscation (either obfuscated header fields 0x04-0x07/0x14-0x15/0x1C-0x1F or full ~hsqs/~sqsh XOR 0xFF)."
    patterns = ["hsqs + FBFFFFFF", "~hsqs (978C8E8C)", "~sqsh (8C8E8C97)"]

    def detect(self, input_path: Path, signatures: list[dict[str, Any]], vendor_hint: str = "auto") -> bool:
        for s in signatures:
            if "HiWiFi" in s.get("name", "") or "HiWiFi" in s.get("vendor", ""):
                return True
        if vendor_hint.lower() in ("hiwifi", "jilu", "极路由"):
            return True
        return False

    def apply(
        self,
        input_path: Path,
        work_dir: Path,
        signatures: list[dict[str, Any]],
        log_cb: LogCallback,
    ) -> PluginResult:
        raw = bytearray(input_path.read_bytes())
        repaired_mode = ""
        repaired_offsets: list[str] = []

        # Case A: Real HiWiFi (HC5861 etc.) — 'hsqs' intact, superblock fields XOR 0xFF
        pos = 0
        while True:
            idx = raw.find(b"hsqs", pos)
            if idx == -1 or idx + 32 > len(raw):
                break
            pos = idx + 4
            ver_bytes = bytes(raw[idx + 0x1C : idx + 0x20])
            comp_bytes = bytes(raw[idx + 0x14 : idx + 0x16])
            if ver_bytes == b"\xfb\xff\xff\xff" or comp_bytes == b"\xfb\xff":
                # XOR 0xFF on inode count (0x04..0x07), compression (0x14..0x15), version (0x1C..0x1F)
                for rng in (range(0x04, 0x08), range(0x14, 0x16), range(0x1C, 0x20)):
                    for off in rng:
                        raw[idx + off] ^= 0xFF
                repaired_mode = "superblock_fields_xor_ff"
                repaired_offsets.append(hex(idx))
                log_cb(
                    "INFO",
                    f"[hiwifi_squashfs_xor_ff] Repaired HiWiFi SquashFS superblock at {hex(idx)} (XOR 0xFF on 0x04-0x07, 0x14-0x15, 0x1C-0x1F)",
                )

        # Case B: Full inverted SquashFS (~hsqs / ~sqsh)
        if not repaired_offsets:
            inv_le = bytes(b ^ 0xFF for b in b"hsqs")
            inv_be = bytes(b ^ 0xFF for b in b"sqsh")
            inv_idx = raw.find(inv_le)
            if inv_idx == -1:
                inv_idx = raw.find(inv_be)
            if inv_idx != -1:
                # Invert from inv_idx to end (or entire buffer if inv_idx == 0)
                for i in range(inv_idx, len(raw)):
                    raw[i] ^= 0xFF
                repaired_mode = "payload_xor_ff"
                repaired_offsets.append(hex(inv_idx))
                log_cb(
                    "INFO",
                    f"[hiwifi_squashfs_xor_ff] Applied XOR 0xFF from offset {hex(inv_idx)} ({len(raw) - inv_idx:,} bytes) to restore SquashFS",
                )

        if not repaired_offsets:
            return PluginResult(
                applied=False,
                success=False,
                plugin_id=self.id,
                plugin_name=self.name,
                summary="No HiWiFi XOR 0xFF SquashFS pattern confirmed in image.",
            )

        out_path = work_dir / f"{input_path.stem}.hiwifi_repaired{input_path.suffix or '.bin'}"
        out_path.write_bytes(raw)
        return PluginResult(
            applied=True,
            success=True,
            plugin_id=self.id,
            plugin_name=self.name,
            summary=f"Repaired HiWiFi SquashFS XOR 0xFF ({repaired_mode}) at {', '.join(repaired_offsets)}.",
            output_path=out_path,
            details={"mode": repaired_mode, "offsets": repaired_offsets},
            vendor="HiWiFi (极路由)",
            format_name="Repaired HiWiFi SquashFS Firmware",
        )


class DahuaDhZipRepairPlugin(PreDecryptPlugin):
    id = "dahua_dh_to_pk"
    name = "Dahua DH -> PK ZIP Header Repair"
    vendor = "Dahua"
    description = "Restores Dahua modified ZIP headers (DH\\x03\\x04 -> PK\\x03\\x04) so standard ZIP extractors can unpack the firmware container."
    patterns = ["DH\\x03\\x04"]

    def detect(self, input_path: Path, signatures: list[dict[str, Any]], vendor_hint: str = "auto") -> bool:
        with open(input_path, "rb") as f:
            head = f.read(16)
        return head.startswith(b"DH\x03\x04")

    def apply(
        self,
        input_path: Path,
        work_dir: Path,
        signatures: list[dict[str, Any]],
        log_cb: LogCallback,
    ) -> PluginResult:
        raw = bytearray(input_path.read_bytes())
        if not raw.startswith(b"DH\x03\x04"):
            return PluginResult(
                applied=False,
                success=False,
                plugin_id=self.id,
                plugin_name=self.name,
                summary="Header does not start with DH\\x03\\x04.",
            )

        raw[0:2] = b"PK"
        # Check tail for DH\x05\x06 EOCD just in case
        tail_fixed = False
        eocd_idx = raw.rfind(b"DH\x05\x06", max(0, len(raw) - 65557))
        if eocd_idx != -1 and raw.rfind(b"PK\x05\x06", max(0, len(raw) - 65557)) == -1:
            raw[eocd_idx : eocd_idx + 2] = b"PK"
            tail_fixed = True

        out_path = work_dir / f"{input_path.stem}.dahua_repaired.zip"
        out_path.write_bytes(raw)
        log_cb(
            "INFO",
            f"[dahua_dh_to_pk] Replaced leading DH\\x03\\x04 -> PK\\x03\\x04 (EOCD repaired: {tail_fixed})",
        )
        return PluginResult(
            applied=True,
            success=True,
            plugin_id=self.id,
            plugin_name=self.name,
            summary="Repaired Dahua DH\\x03\\x04 header to standard PK\\x03\\x04 ZIP magic.",
            output_path=out_path,
            details={"header_repaired": True, "eocd_repaired": tail_fixed},
            vendor="Dahua",
            format_name="Repaired Dahua ZIP Firmware",
        )


class TendaMagicRepairPlugin(PreDecryptPlugin):
    id = "tenda_magic_repair"
    name = "Tenda Magic Normalization (nice / Tenda)"
    vendor = "Tenda"
    description = "Normalizes Tenda modified SquashFS magic ('nice' -> 'hsqs') and modified XZ magic ('Tenda\\x00' -> '\\xfd7zXZ\\x00')."
    patterns = ["nice (SquashFS)", "Tenda\\x00 (XZ)"]

    def detect(self, input_path: Path, signatures: list[dict[str, Any]], vendor_hint: str = "auto") -> bool:
        for s in signatures:
            if s.get("vendor") == "Tenda" and s.get("category") == "pseudo_encrypted":
                return True
        if vendor_hint.lower() == "tenda":
            return True
        return False

    def apply(
        self,
        input_path: Path,
        work_dir: Path,
        signatures: list[dict[str, Any]],
        log_cb: LogCallback,
    ) -> PluginResult:
        raw = bytearray(input_path.read_bytes())
        nice_fixes: list[str] = []
        xz_fixes: list[str] = []

        # Fix validated 'nice' SquashFS superblocks
        pos = 0
        while True:
            idx = raw.find(b"nice", pos)
            if idx == -1 or idx + 32 > len(raw):
                break
            pos = idx + 4
            s_major, s_minor = struct.unpack_from("<HH", raw, idx + 28)
            if s_major == 4 and s_minor == 0:
                raw[idx : idx + 4] = b"hsqs"
                nice_fixes.append(hex(idx))

        # Fix Tenda modified XZ headers: '\xfdTenda\x00' or 'Tenda\x00' followed by XZ stream flags (0x00 0x01/0x04/0x0a)
        pos = 0
        while True:
            idx = raw.find(b"Tenda\x00", pos)
            if idx == -1 or idx + 8 > len(raw):
                break
            pos = idx + 6
            # Check XZ stream flags right after 6-byte magic: byte0 == 0x00 and byte1 in (0x00, 0x01, 0x04, 0x0a)
            if raw[idx + 6] == 0x00 and raw[idx + 7] in (0x00, 0x01, 0x04, 0x0A):
                raw[idx : idx + 6] = b"\xfd7zXZ\x00"
                xz_fixes.append(hex(idx))

        if not nice_fixes and not xz_fixes:
            return PluginResult(
                applied=False,
                success=False,
                plugin_id=self.id,
                plugin_name=self.name,
                summary="No Tenda modified SquashFS/XZ magic headers confirmed.",
            )

        out_path = work_dir / f"{input_path.stem}.tenda_repaired{input_path.suffix or '.bin'}"
        out_path.write_bytes(raw)
        summary = f"Normalized Tenda magic headers (SquashFS 'nice'->'hsqs': {len(nice_fixes)}, XZ 'Tenda'->7zXZ: {len(xz_fixes)})."
        log_cb("INFO", f"[tenda_magic_repair] {summary}")
        return PluginResult(
            applied=True,
            success=True,
            plugin_id=self.id,
            plugin_name=self.name,
            summary=summary,
            output_path=out_path,
            details={"nice_offsets": nice_fixes, "xz_offsets": xz_fixes},
            vendor="Tenda",
            format_name="Repaired Tenda Firmware",
        )


PRE_DECRYPT_PLUGINS: list[PreDecryptPlugin] = [
    NandEndianSwapPlugin(),
    DahuaDhZipRepairPlugin(),
    HiWiFiSquashFSXorPlugin(),
    TendaMagicRepairPlugin(),
]
