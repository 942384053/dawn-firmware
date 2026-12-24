from __future__ import annotations

import struct
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from ..tool_registry import tool_registry


@dataclass(frozen=True)
class SignatureRule:
    name: str
    pattern: bytes
    vendor: str
    category: str  # encrypted_container | pseudo_encrypted | vendor_container | filesystem | archive | kernel | bootloader
    confidence: str  # high | medium | low
    description: str
    header_only: bool = False  # If True, only match within first 4096 bytes
    exact_offset: Optional[int] = None


SIGNATURE_RULES: list[SignatureRule] = [
    # --- Pseudo-encryption signatures ---
    SignatureRule(
        name="NAND 4-Byte Swapped UBI (#IBU)",
        pattern=b"#IBU",
        vendor="Generic / NAND",
        category="pseudo_encrypted",
        confidence="high",
        description="Byte-swapped UBI Erase Counter header (#IBU instead of UBI#); requires 4-byte endian swap repair.",
    ),
    SignatureRule(
        name="NAND 4-Byte Swapped UBI (!IBU)",
        pattern=b"!IBU",
        vendor="Generic / NAND",
        category="pseudo_encrypted",
        confidence="high",
        description="Byte-swapped UBI Volume ID header (!IBU instead of UBI!); requires 4-byte endian swap repair.",
    ),
    SignatureRule(
        name="NAND 4-Byte Swapped Linux/Kernel (unil)",
        pattern=b"unil",
        vendor="Generic / NAND",
        category="pseudo_encrypted",
        confidence="medium",
        description="Byte-swapped string 'unil' (reversed 'linu' from 'linux'); indicates 4-byte NAND endianness swap.",
        header_only=True,
    ),
    SignatureRule(
        name="HiWiFi SquashFS XOR 0xFF (~hsqs)",
        pattern=bytes(b ^ 0xFF for b in b"hsqs"),
        vendor="HiWiFi (极路由)",
        category="pseudo_encrypted",
        confidence="high",
        description="Bitwise-inverted (XOR 0xFF) SquashFS little-endian magic (97 8c 8e 8c) commonly used by HiWiFi/极路由.",
    ),
    SignatureRule(
        name="HiWiFi SquashFS XOR 0xFF (~sqsh)",
        pattern=bytes(b ^ 0xFF for b in b"sqsh"),
        vendor="HiWiFi (极路由)",
        category="pseudo_encrypted",
        confidence="high",
        description="Bitwise-inverted (XOR 0xFF) SquashFS big-endian magic (8c 8e 8c 97) commonly used by HiWiFi/极路由.",
    ),
    SignatureRule(
        name="Dahua Modified ZIP Header (DH\\x03\\x04)",
        pattern=b"DH\x03\x04",
        vendor="Dahua",
        category="pseudo_encrypted",
        confidence="high",
        description="Dahua firmware ZIP archive with first two magic bytes altered from 'PK' (50 4B) to 'DH' (44 48).",
        header_only=True,
    ),
    SignatureRule(
        name="Tenda Modified SquashFS Magic (nice)",
        pattern=b"nice",
        vendor="Tenda",
        category="pseudo_encrypted",
        confidence="medium",
        description="Tenda modified SquashFS magic ('nice' replacing 'hsqs'); validated with SquashFS version fields.",
    ),
    SignatureRule(
        name="Tenda Modified XZ Magic (Tenda\\x00)",
        pattern=b"Tenda\x00",
        vendor="Tenda",
        category="pseudo_encrypted",
        confidence="high",
        description="Tenda modified XZ header ('Tenda\\x00' replacing '\\xfd7zXZ\\x00').",
    ),
    # --- Proprietary encrypted / vendor containers ---
    SignatureRule(
        name="D-Link SHRS Encrypted Firmware",
        pattern=b"SHRS",
        vendor="D-Link",
        category="encrypted_container",
        confidence="high",
        description="D-Link SHRS AES-128-CBC encrypted firmware container header.",
        exact_offset=0,
    ),
    SignatureRule(
        name="D-Link encrpted_img Firmware",
        pattern=b"encrpted_img",
        vendor="D-Link",
        category="encrypted_container",
        confidence="high",
        description="D-Link encrpted_img encrypted firmware container (AES/OpenSSL EVP).",
        header_only=True,
    ),
    SignatureRule(
        name="D-Link FWHDR Container",
        pattern=b"FWHDR",
        vendor="D-Link",
        category="vendor_container",
        confidence="high",
        description="D-Link FWHDR firmware package header.",
        header_only=True,
    ),
    SignatureRule(
        name="Hikvision digicap.dav (SWKH)",
        pattern=b"SWKH",
        vendor="Hikvision",
        category="encrypted_container",
        confidence="high",
        description="Hikvision digicap.dav firmware header (SWKH / XOR-encrypted Hikvision container).",
        exact_offset=0,
    ),
    SignatureRule(
        name="Hikvision digicap.dav (HKWS)",
        pattern=b"HKWS",
        vendor="Hikvision",
        category="encrypted_container",
        confidence="high",
        description="Hikvision digicap.dav plaintext/legacy firmware container magic (HKWS).",
        exact_offset=0,
    ),
    SignatureRule(
        name="Hikvision digicap.dav (HK20)",
        pattern=b"HK20",
        vendor="Hikvision",
        category="encrypted_container",
        confidence="high",
        description="Hikvision HK20 encrypted firmware header.",
        exact_offset=0,
    ),
    SignatureRule(
        name="Buffalo Encrypted Firmware (bgn)",
        pattern=b"bgn\x00",
        vendor="Buffalo",
        category="encrypted_container",
        confidence="high",
        description="Buffalo AirStation encrypted firmware header ('bgn\\x00' / buffalo-enc format).",
        exact_offset=0,
    ),
    SignatureRule(
        name="Buffalo Encrypted Firmware (start)",
        pattern=b"start\x00",
        vendor="Buffalo",
        category="encrypted_container",
        confidence="high",
        description="Buffalo AirStation firmware encryption header ('start\\x00' + seed + product string).",
        exact_offset=0,
    ),
    SignatureRule(
        name="Buffalo Encapsulated Header (BHR/WZR)",
        pattern=b"start",
        vendor="Buffalo",
        category="encrypted_container",
        confidence="medium",
        description="Potential Buffalo firmware header starting with 'start'.",
        exact_offset=0,
    ),
    SignatureRule(
        name="Netgear CHK Firmware Header",
        pattern=b"*#$^",
        vendor="Netgear",
        category="vendor_container",
        confidence="high",
        description="Netgear .chk firmware wrapper header (*#$^ magic).",
        exact_offset=0,
    ),
    SignatureRule(
        name="Broadcom / ASUS TRX Header (HDR0)",
        pattern=b"HDR0",
        vendor="ASUS / Broadcom",
        category="vendor_container",
        confidence="high",
        description="Broadcom/ASUS TRX firmware image header (HDR0).",
        header_only=True,
    ),
    SignatureRule(
        name="Xiaomi Firmware Header (HDR1)",
        pattern=b"HDR1",
        vendor="Xiaomi",
        category="vendor_container",
        confidence="high",
        description="Xiaomi router firmware container header (HDR1).",
        exact_offset=0,
    ),
    SignatureRule(
        name="Xiaomi Firmware Header (HDR2)",
        pattern=b"HDR2",
        vendor="Xiaomi",
        category="vendor_container",
        confidence="high",
        description="Xiaomi router firmware container header (HDR2).",
        exact_offset=0,
    ),
    SignatureRule(
        name="TP-Link SafeLoader Image",
        pattern=b"TP-LINK",
        vendor="TP-Link",
        category="vendor_container",
        confidence="medium",
        description="TP-Link firmware header / SafeLoader metadata signature.",
        header_only=True,
    ),
    SignatureRule(
        name="TP-Link SafeLoader Partition Table",
        pattern=b"fwup-ptn ",
        vendor="TP-Link",
        category="vendor_container",
        confidence="high",
        description="TP-Link SafeLoader partition table entry ('fwup-ptn ').",
        header_only=True,
    ),
    SignatureRule(
        name="QNAP Encrypted Firmware (icpnas)",
        pattern=b"icpnas",
        vendor="QNAP",
        category="encrypted_container",
        confidence="high",
        description="QNAP QTS PC1-encrypted firmware footer/header marker ('icpnas').",
    ),
    SignatureRule(
        name="DJI IM*H Firmware Container",
        pattern=b"IM*H",
        vendor="DJI",
        category="encrypted_container",
        confidence="high",
        description="DJI IM*H signed/encrypted firmware module header.",
        header_only=True,
    ),
    SignatureRule(
        name="DJI xV4 Firmware Container",
        pattern=b"xV4\x12",
        vendor="DJI",
        category="vendor_container",
        confidence="high",
        description="DJI xV4 firmware container header.",
        exact_offset=0,
    ),
    SignatureRule(
        name="FortiOS Firmware Header (FGT/FVM)",
        pattern=b"FGT",
        vendor="Fortinet",
        category="encrypted_container",
        confidence="low",
        description="Potential Fortinet FortiOS firmware header prefix.",
        exact_offset=0,
    ),
    SignatureRule(
        name="Unitree UPK Firmware Package",
        pattern=b"UPK\x00",
        vendor="Unitree",
        category="encrypted_container",
        confidence="medium",
        description="Unitree robotics .upk firmware package header (TEA encrypted).",
        exact_offset=0,
    ),
    SignatureRule(
        name="ZyXEL Firmware / BootBase Marker",
        pattern=b"ZyXEL",
        vendor="ZyXEL",
        category="vendor_container",
        confidence="medium",
        description="ZyXEL firmware metadata string in header.",
        header_only=True,
    ),
    SignatureRule(
        name="DrayTek Vigor Firmware Marker",
        pattern=b"DrayTek",
        vendor="DrayTek",
        category="vendor_container",
        confidence="medium",
        description="DrayTek Vigor firmware marker in header.",
        header_only=True,
    ),
    SignatureRule(
        name="OpenSSL Salted Ciphertext",
        pattern=b"Salted__",
        vendor="Generic / OpenSSL",
        category="encrypted_container",
        confidence="high",
        description="OpenSSL 'Salted__' encrypted stream header (AES/DES/ChaCha20 with EVP_BytesToKey/PBKDF2).",
        header_only=True,
    ),
    # --- Standard filesystems, kernels & archives ---
    SignatureRule(
        name="SquashFS Filesystem (LE hsqs)",
        pattern=b"hsqs",
        vendor="Generic / Linux",
        category="filesystem",
        confidence="high",
        description="SquashFS little-endian read-only compressed Linux root filesystem.",
    ),
    SignatureRule(
        name="SquashFS Filesystem (BE sqsh)",
        pattern=b"sqsh",
        vendor="Generic / Linux",
        category="filesystem",
        confidence="high",
        description="SquashFS big-endian read-only compressed Linux root filesystem.",
    ),
    SignatureRule(
        name="UBI Erase Counter Header (UBI#)",
        pattern=b"UBI#",
        vendor="Generic / Linux MTD",
        category="filesystem",
        confidence="high",
        description="Unsorted Block Images (UBI) NAND flash container header.",
    ),
    SignatureRule(
        name="U-Boot Legacy uImage",
        pattern=b"\x27\x05\x19\x56",
        vendor="Generic / U-Boot",
        category="kernel",
        confidence="high",
        description="Das U-Boot legacy uImage header containing kernel/ramdisk/script.",
    ),
    SignatureRule(
        name="Flattened Device Tree / FIT Image (FDT)",
        pattern=b"\xd0\x0d\xfe\xed",
        vendor="Generic / U-Boot FIT",
        category="kernel",
        confidence="high",
        description="Device Tree Blob (DTB) or U-Boot Flattened Image Tree (FIT) container.",
    ),
    SignatureRule(
        name="JFFS2 Filesystem (LE)",
        pattern=b"\x85\x19\x01\xe0",
        vendor="Generic / Linux MTD",
        category="filesystem",
        confidence="medium",
        description="JFFS2 little-endian inode node signature.",
    ),
    SignatureRule(
        name="JFFS2 Filesystem (BE)",
        pattern=b"\x19\x85\xe0\x01",
        vendor="Generic / Linux MTD",
        category="filesystem",
        confidence="medium",
        description="JFFS2 big-endian inode node signature.",
    ),
    SignatureRule(
        name="CramFS Filesystem",
        pattern=b"\x45\x3d\xcd\x28",
        vendor="Generic / Linux",
        category="filesystem",
        confidence="high",
        description="Compressed ROM filesystem (CramFS) little-endian magic.",
    ),
    SignatureRule(
        name="ZIP Archive (PK\\x03\\x04)",
        pattern=b"PK\x03\x04",
        vendor="Generic",
        category="archive",
        confidence="high",
        description="Standard ZIP archive local file header.",
    ),
    SignatureRule(
        name="GZIP Compressed Stream",
        pattern=b"\x1f\x8b\x08",
        vendor="Generic",
        category="archive",
        confidence="medium",
        description="GZIP compressed data stream.",
        header_only=True,
    ),
    SignatureRule(
        name="XZ Compressed Stream",
        pattern=b"\xfd7zXZ\x00",
        vendor="Generic",
        category="archive",
        confidence="high",
        description="XZ (LZMA2) compressed stream header.",
    ),
    SignatureRule(
        name="7-Zip Archive",
        pattern=b"7z\xbc\xaf\x27\x1c",
        vendor="Generic",
        category="archive",
        confidence="high",
        description="7-Zip compressed archive header.",
    ),
    SignatureRule(
        name="LZ4 Frame",
        pattern=b"\x04\x22\x4d\x18",
        vendor="Generic",
        category="archive",
        confidence="high",
        description="LZ4 standard frame format magic.",
    ),
    SignatureRule(
        name="POSIX tar Archive (ustar)",
        pattern=b"ustar",
        vendor="Generic",
        category="archive",
        confidence="high",
        description="POSIX tar archive header at offset 0x101.",
        exact_offset=257,
    ),
    SignatureRule(
        name="CPIO Newc Archive",
        pattern=b"070701",
        vendor="Generic / Linux",
        category="archive",
        confidence="high",
        description="SVR4 portable CPIO archive (initramfs).",
    ),
    SignatureRule(
        name="ELF Executable / Library",
        pattern=b"\x7fELF",
        vendor="Generic / Linux",
        category="binary",
        confidence="high",
        description="Executable and Linkable Format (ELF) binary.",
        header_only=True,
    ),
]


UBOOT_ARCH_MAP = {
    1: "Alpha",
    2: "ARM (32-bit)",
    3: "x86",
    4: "IA64",
    5: "MIPS",
    6: "MIPS64",
    7: "PowerPC",
    8: "S390",
    9: "SuperH",
    10: "SPARC",
    11: "SPARC64",
    12: "M68K",
    15: "MicroBlaze",
    22: "ARM64 (AArch64)",
    26: "RISC-V",
}


def run_file_magic(file_path: Path) -> tuple[str, str]:
    file_exe = tool_registry.get_path("file") or "file"
    magic_desc = "data"
    mime_type = "application/octet-stream"
    try:
        r1 = subprocess.run([file_exe, "-b", str(file_path)], capture_output=True, text=True, timeout=5)
        if r1.returncode == 0 and r1.stdout.strip():
            magic_desc = r1.stdout.strip()[:240]
        r2 = subprocess.run([file_exe, "-b", "--mime-type", str(file_path)], capture_output=True, text=True, timeout=5)
        if r2.returncode == 0 and r2.stdout.strip():
            mime_type = r2.stdout.strip().splitlines()[0]
    except Exception:
        pass
    return magic_desc, mime_type


def _is_valid_tenda_nice(data: bytes, offset: int) -> bool:
    """Validate 'nice' is actually a SquashFS v4 superblock (major version 4 at +28)."""
    if offset + 32 > len(data):
        return False
    s_major, s_minor = struct.unpack_from("<HH", data, offset + 28)
    return s_major == 4 and s_minor == 0


def _is_valid_squashfs(data: bytes, offset: int, le: bool = True) -> bool:
    if offset + 32 > len(data):
        return False
    fmt = "<HH" if le else ">HH"
    s_major, s_minor = struct.unpack_from(fmt, data, offset + 28)
    return s_major in (2, 3, 4) and s_minor < 16


def _check_hikvision_xor_magic(head: bytes) -> Optional[dict[str, Any]]:
    """Hikvision digicap.dav XORs the header with the rotated 16-byte keystream key[(i + (i >> 4)) & 0xF]."""
    if len(head) < 16:
        return None
    key = bytes([0xBA, 0xCD, 0xBC, 0xFE, 0xD6, 0xCA, 0xDD, 0xD3, 0xBA, 0xB9, 0xA3, 0xAB, 0xBF, 0xCB, 0xB5, 0xBE])
    dec = bytes(head[i] ^ key[(i + (i >> 4)) & 0xF] for i in range(min(32, len(head))))
    if dec[:4] in (b"SWKH", b"HKWS", b"HK20", b"HIKV"):
        return {
            "offset": 0,
            "offset_hex": "0x0",
            "name": f"Hikvision XOR-Obfuscated Header ({dec[:4].decode('ascii', 'ignore')})",
            "vendor": "Hikvision",
            "category": "encrypted_container",
            "confidence": "high",
            "description": f"Hikvision digicap.dav rotated XOR-16 obfuscated container; decodes to '{dec[:4].decode('ascii', 'ignore')}' magic at 0x0.",
            "matched_bytes_hex": head[:8].hex(),
        }
    return None


def _check_tplink_legacy_header(head: bytes, file_size: int) -> Optional[dict[str, Any]]:
    """Detect TP-Link v1/v2/v3 firmware header (512-byte header starting with version 0x01000000/0x02000000)."""
    if len(head) < 512 or file_size < 1024:
        return None
    ver = struct.unpack_from(">I", head, 0)[0]
    if ver in (0x01000000, 0x02000000, 0x03000000):
        # Vendor string at offset 4..28 is usually printable ASCII like "TP-LINK" or model name
        vendor_bytes = head[4:28].split(b"\x00", 1)[0]
        if len(vendor_bytes) >= 3 and all(32 <= b < 127 for b in vendor_bytes):
            vendor_str = vendor_bytes.decode("ascii", errors="ignore")
            if any(k in vendor_str.upper() for k in ("TP-LINK", "TL-", "ARCHER", "MERCURY", "FAST", "OPENWRT", "LEDE")):
                return {
                    "offset": 0,
                    "offset_hex": "0x0",
                    "name": f"TP-Link Firmware Header v{ver >> 24}",
                    "vendor": "TP-Link",
                    "category": "vendor_container",
                    "confidence": "high",
                    "description": f"TP-Link 512-byte legacy firmware header (v{ver >> 24}, tag='{vendor_str}').",
                    "matched_bytes_hex": head[:12].hex(),
                }
    return None


def _check_draytek_header(head: bytes, filename: str) -> Optional[dict[str, Any]]:
    fn_low = filename.lower()
    if len(head) >= 64:
        if head[:4] == b"6216" or (
            head[:2] in (b"\x62\x16", b"\x16\x62")
            and (fn_low.endswith((".all", ".rst")) or "vigor" in fn_low or "draytek" in fn_low)
        ):
            return {
                "offset": 0,
                "offset_hex": "0x0",
                "name": "DrayTek Vigor ChaCha20 Header (6216)",
                "vendor": "DrayTek",
                "category": "encrypted_container",
                "confidence": "high",
                "description": "DrayTek Vigor 3910/2962 TLV + ChaCha20 encrypted firmware header (magic 6216).",
                "matched_bytes_hex": head[:16].hex(),
            }
        if b"rDkmfaaryTedecz" in head[:64]:
            idx = head[:64].find(b"rDkmfaaryTedecz")
            return {
                "offset": idx,
                "offset_hex": hex(idx),
                "name": "DrayTek Legacy .all Header (rDkmfaaryTedecz)",
                "vendor": "DrayTek",
                "category": "vendor_container",
                "confidence": "high",
                "description": "DrayTek Vigor legacy RTOS .all container header ('rDkmfaaryTedecz' interleaved DrayTek signature).",
                "matched_bytes_hex": head[idx : idx + 15].hex(),
            }
        if b"Vigor" in head[:512] or fn_low.endswith((".all", ".rst")):
            idx = head[:512].find(b"Vigor")
            if idx != -1:
                return {
                    "offset": idx,
                    "offset_hex": hex(idx),
                    "name": "DrayTek Vigor Header",
                    "vendor": "DrayTek",
                    "category": "vendor_container",
                    "confidence": "high",
                    "description": "DrayTek Vigor firmware container header.",
                    "matched_bytes_hex": head[idx : idx + 12].hex(),
                }
    return None


def _check_hiwifi_superblock(data: bytes) -> Optional[dict[str, Any]]:
    """Detect real HiWiFi/极路由 SquashFS where 'hsqs' is intact but superblock fields are XOR 0xFF."""
    start = 0
    while True:
        idx = data.find(b"hsqs", start)
        if idx == -1 or idx + 32 > len(data):
            return None
        start = idx + 4
        if data[idx + 0x1C : idx + 0x20] == b"\xfb\xff\xff\xff" or data[idx + 0x14 : idx + 0x16] == b"\xfb\xff":
            return {
                "offset": idx,
                "offset_hex": hex(idx),
                "name": "HiWiFi SquashFS Superblock XOR 0xFF",
                "vendor": "HiWiFi (极路由)",
                "category": "pseudo_encrypted",
                "confidence": "high",
                "description": "HiWiFi/极路由 SquashFS superblock with XOR 0xFF obfuscated version (FBFFFFFF->04000000) and compression (FBFF->0400) fields.",
                "matched_bytes_hex": data[idx : idx + 32].hex()[:24],
            }


def scan_signatures(file_path: Path, filename: str = "") -> dict[str, Any]:
    """
    Scan firmware image for magic signatures, vendor headers, pseudo-encryption patterns,
    and embedded filesystems/kernels. Returns hits + inferred vendor/format/arch.
    """
    file_size = file_path.stat().st_size
    fname = filename or file_path.name
    hits: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, int]] = set()

    # Read up to first 16 MiB in chunks (plus tail 4 KiB for footers like QNAP icpnas)
    max_scan = min(file_size, 16 * 1024 * 1024)
    with open(file_path, "rb") as f:
        data = f.read(max_scan)
        tail = b""
        tail_offset = 0
        if file_size > max_scan:
            tail_offset = max(0, file_size - 8192)
            f.seek(tail_offset)
            tail = f.read(8192)

    head = data[:4096]

    # Specialized structured header checks
    for special in (
        _check_hikvision_xor_magic(head),
        _check_tplink_legacy_header(head, file_size),
        _check_draytek_header(head, fname),
        _check_hiwifi_superblock(data),
    ):
        if special:
            key = (special["name"], special["offset"])
            if key not in seen_keys:
                seen_keys.add(key)
                hits.append(special)

    # Rule-based pattern scanning
    for rule in SIGNATURE_RULES:
        pat = rule.pattern
        if rule.exact_offset is not None:
            off = rule.exact_offset
            if off + len(pat) <= len(data) and data[off : off + len(pat)] == pat:
                if (rule.name, off) not in seen_keys:
                    seen_keys.add((rule.name, off))
                    hits.append(
                        {
                            "offset": off,
                            "offset_hex": hex(off),
                            "name": rule.name,
                            "vendor": rule.vendor,
                            "category": rule.category,
                            "confidence": rule.confidence,
                            "description": rule.description,
                            "matched_bytes_hex": data[off : off + min(12, len(pat) + 4)].hex(),
                        }
                    )
            continue

        buf = head if rule.header_only else data
        start = 0
        matches_for_rule = 0
        while matches_for_rule < 3:
            idx = buf.find(pat, start)
            if idx == -1:
                break
            start = idx + len(pat)
            # Filter false positives on short 4-byte patterns
            if rule.name == "Tenda Modified SquashFS Magic (nice)" and not _is_valid_tenda_nice(buf, idx):
                continue
            if rule.name == "SquashFS Filesystem (LE hsqs)" and not _is_valid_squashfs(buf, idx, le=True):
                continue
            if rule.name == "SquashFS Filesystem (BE sqsh)" and not _is_valid_squashfs(buf, idx, le=False):
                continue
            if rule.name == "UBI Erase Counter Header (UBI#)" and idx % 512 != 0 and idx > 4096:
                continue
            if rule.name in ("NAND 4-Byte Swapped UBI (#IBU)", "NAND 4-Byte Swapped UBI (!IBU)") and idx % 4 != 0:
                continue
            if (rule.name, idx) not in seen_keys:
                seen_keys.add((rule.name, idx))
                hits.append(
                    {
                        "offset": idx,
                        "offset_hex": hex(idx),
                        "name": rule.name,
                        "vendor": rule.vendor,
                        "category": rule.category,
                        "confidence": rule.confidence,
                        "description": rule.description,
                        "matched_bytes_hex": buf[idx : idx + min(12, len(pat) + 4)].hex(),
                    }
                )
                matches_for_rule += 1

    # Tail check for QNAP footer ('icpnas') or Synology / trailer markers
    if tail:
        idx = tail.find(b"icpnas")
        if idx != -1:
            abs_off = tail_offset + idx
            hits.append(
                {
                    "offset": abs_off,
                    "offset_hex": hex(abs_off),
                    "name": "QNAP Encrypted Firmware Footer (icpnas)",
                    "vendor": "QNAP",
                    "category": "encrypted_container",
                    "confidence": "high",
                    "description": "QNAP QTS PC1-encrypted firmware footer ('icpnas').",
                    "matched_bytes_hex": tail[idx : idx + 12].hex(),
                }
            )

    # Sort hits by offset ascending
    hits.sort(key=lambda h: (h["offset"], 0 if h["confidence"] == "high" else 1))

    # Extract uImage CPU architecture if present
    header_arch: Optional[str] = None
    for h in hits:
        if h["name"] == "U-Boot Legacy uImage":
            off = h["offset"]
            if off + 32 <= len(data):
                arch_code = data[off + 29]
                if arch_code in UBOOT_ARCH_MAP:
                    header_arch = UBOOT_ARCH_MAP[arch_code]
                    break

    # Infer vendor and format from hits + filename heuristics
    detected_vendor, detected_format = _infer_vendor_and_format(hits, fname, head)
    magic_desc, mime_type = run_file_magic(file_path)

    return {
        "file_magic": magic_desc,
        "mime_type": mime_type,
        "detected_vendor": detected_vendor,
        "detected_format": detected_format,
        "header_arch": header_arch,
        "signatures": hits[:64],
    }


def _infer_vendor_and_format(hits: list[dict[str, Any]], filename: str, head: bytes) -> tuple[str, str]:
    fn = filename.lower()

    # Priority 1: Specific vendor encrypted/pseudo-encrypted/container hits
    priority_cats = ("pseudo_encrypted", "encrypted_container", "vendor_container")
    for cat in priority_cats:
        for h in hits:
            if h["category"] == cat and not h["vendor"].startswith("Generic"):
                return h["vendor"], h["name"]

    # Priority 2: Generic pseudo-encrypted (e.g., NAND swap) or OpenSSL
    for cat in ("pseudo_encrypted", "encrypted_container"):
        for h in hits:
            if h["category"] == cat:
                return h["vendor"], h["name"]

    # Priority 3: Filename hints combined with standard filesystem/archive hits
    vendor_hints = [
        ("openwrt", "OpenWrt"),
        ("dlink", "D-Link"),
        ("dir-", "D-Link"),
        ("dap-", "D-Link"),
        ("hikvision", "Hikvision"),
        ("digicap", "Hikvision"),
        ("dahua", "Dahua"),
        ("dh_", "Dahua"),
        ("buffalo", "Buffalo"),
        ("wzr", "Buffalo"),
        ("whr", "Buffalo"),
        ("zyxel", "ZyXEL"),
        ("draytek", "DrayTek"),
        ("vigor", "DrayTek"),
        ("xiaomi", "Xiaomi"),
        ("miwifi", "Xiaomi"),
        ("tplink", "TP-Link"),
        ("tp-link", "TP-Link"),
        ("archer", "TP-Link"),
        ("tl-", "TP-Link"),
        ("netgear", "Netgear"),
        ("asus", "ASUS"),
        ("rt-", "ASUS"),
        ("qnap", "QNAP"),
        ("synology", "Synology"),
        ("dsm_", "Synology"),
        ("forti", "Fortinet"),
        ("fgt_", "Fortinet"),
        ("unitree", "Unitree"),
        ("dji", "DJI"),
        ("hiwifi", "HiWiFi (极路由)"),
        ("tenda", "Tenda"),
    ]
    inferred_vendor = "Generic"
    for kw, vname in vendor_hints:
        if kw in fn:
            inferred_vendor = vname
            break

    # Check standard filesystem/kernel/archive hits
    for cat in ("filesystem", "kernel", "archive", "binary"):
        for h in hits:
            if h["category"] == cat:
                return inferred_vendor, h["name"]

    if fn.endswith(".dav"):
        return "Hikvision", "Hikvision DAV Container"
    if fn.endswith(".chk"):
        return "Netgear", "Netgear CHK Image"
    if fn.endswith(".trx"):
        return "ASUS / Broadcom", "TRX Firmware Image"
    if fn.endswith(".pat") or fn.endswith(".spk"):
        return "Synology", "Synology PAT/SPK Package"
    if fn.endswith(".upk"):
        return "Unitree", "Unitree UPK Package"
    if fn.endswith(".out") and "fgt" in fn:
        return "Fortinet", "FortiOS .out Image"

    return inferred_vendor, "Raw Binary / Unknown Container"
