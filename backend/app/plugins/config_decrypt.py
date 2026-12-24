from __future__ import annotations

import base64
import bz2
import gzip
import hashlib
import lzma
import re
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path
from typing import Optional

from ..tool_registry import tool_registry
from .base import ConfigDecryptOutput, ConfigDecryptPlugin

try:
    from Crypto.Cipher import AES, DES
except Exception:
    AES = None  # type: ignore[assignment]
    DES = None  # type: ignore[assignment]

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except Exception:
    Cipher = None  # type: ignore[assignment]
    algorithms = None  # type: ignore[assignment]
    modes = None  # type: ignore[assignment]


def _text_score(buf: bytes) -> float:
    if not buf:
        return 0.0
    sample = buf[:8192]
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(sample)


def _looks_like_config_text(buf: bytes) -> bool:
    if len(buf) < 8:
        return False
    score = _text_score(buf)
    if score < 0.78:
        return False
    low = buf[:4096].lower()
    markers = (
        b"<?xml",
        b"<dm",
        b"<config",
        b"<internetgatewaydevice",
        b"<device",
        b"password",
        b"username",
        b"admin",
        b"ssid",
        b"lan_ipaddr",
        b"wan_",
        b"=",
        b"\n",
    )
    return any(m in low for m in markers) or score > 0.92


def _guess_ext(buf: bytes) -> str:
    head = buf[:256].lstrip()
    if head.startswith((b"<?xml", b"<")):
        return ".xml"
    if head.startswith((b"{", b"[")):
        return ".json"
    if _text_score(buf) >= 0.8:
        return ".txt"
    return ".bin"


def _try_zlib_decompress(buf: bytes) -> Optional[bytes]:
    for off in (0, 4, 8, 12, 16, 20):
        if off >= len(buf):
            break
        if buf[off : off + 2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01", b"\x78\x5e"):
            try:
                return zlib.decompress(buf[off:])
            except Exception:
                pass
    # Also scan first 128 bytes for zlib magic
    for magic in (b"\x78\x9c", b"\x78\xda"):
        idx = buf[:128].find(magic)
        if idx != -1:
            try:
                return zlib.decompress(buf[idx:])
            except Exception:
                pass
    return None


def _aes_decrypt(key: bytes, data: bytes, iv: Optional[bytes] = None) -> bytes:
    aligned = len(data) - (len(data) % 16)
    ct = data[:aligned]
    if not ct:
        return b""
    if Cipher is not None and algorithms is not None and modes is not None:
        mode = modes.CBC(iv) if iv is not None else modes.ECB()
        dec = Cipher(algorithms.AES(key), mode).decryptor()
        return dec.update(ct) + dec.finalize()
    if AES is not None:
        cipher = AES.new(key, AES.MODE_CBC, iv=iv) if iv is not None else AES.new(key, AES.MODE_ECB)
        return cipher.decrypt(ct)
    raise RuntimeError("No AES library available")


# ---------------------------------------------------------------------------
# 1. TP-Link conf.bin (DES-ECB key 478DA50BF9E3D2CF + MD5 + zlib/raw XML)
# ---------------------------------------------------------------------------
class TpLinkConfigPlugin(ConfigDecryptPlugin):
    id = "tplink_conf"
    name = "TP-Link Config Decryptor (conf.bin)"
    vendor = "TP-Link"
    formats = ["conf.bin (DES-ECB + MD5 + zlib)", "AES-CBC TP-Link"]
    description = "Decrypts TP-Link router backup conf.bin using DES-ECB (key 478DA50BF9E3D2CF), verifies MD5 header, and decompresses XML/text."
    priority = 10

    DES_KEY = bytes.fromhex("478DA50BF9E3D2CF")

    def try_decrypt(
        self, data: bytes, filename: str, vendor_hint: str, password: str, model_hint: str
    ) -> Optional[ConfigDecryptOutput]:
        if vendor_hint not in ("auto", "tplink", "tp-link"):
            return None
        if len(data) < 24 or len(data) % 8 != 0 or DES is None:
            return None

        try:
            dec = DES.new(self.DES_KEY, DES.MODE_ECB).decrypt(data)
        except Exception:
            return None

        # Strip PKCS#7 / zero padding
        unpadded = dec.rstrip(b"\x00")
        # TP-Link conf.bin commonly has 16-byte MD5 prefix followed by XML or zlib-compressed XML
        candidates: list[tuple[bytes, str]] = []
        if len(dec) > 16:
            body = dec[16:]
            # Check MD5 match (classic TP-Link v1/v2)
            md5_ok = hashlib.md5(body.rstrip(b"\x00")).digest() == dec[:16] or hashlib.md5(body).digest() == dec[:16]
            z = _try_zlib_decompress(body)
            if z and _looks_like_config_text(z):
                candidates.append((z, f"DES-ECB + zlib decompressed (MD5 match: {md5_ok})"))
            if _looks_like_config_text(body.rstrip(b"\x00")):
                candidates.append((body.rstrip(b"\x00"), f"DES-ECB plaintext XML/config (MD5 match: {md5_ok})"))

        # Check without 16-byte MD5 header
        z0 = _try_zlib_decompress(dec)
        if z0 and _looks_like_config_text(z0):
            candidates.append((z0, "DES-ECB + zlib decompressed"))
        if _looks_like_config_text(unpadded):
            candidates.append((unpadded, "DES-ECB plaintext config"))

        if candidates:
            out_bytes, msg = candidates[0]
            return ConfigDecryptOutput(
                success=True,
                plugin_id=self.id,
                plugin_name=self.name,
                vendor="TP-Link",
                format_name="TP-Link conf.bin (DES-ECB)",
                confidence="high",
                output_bytes=out_bytes,
                suggested_ext=_guess_ext(out_bytes),
                message=msg,
            )
        return None


# ---------------------------------------------------------------------------
# 2. ZTE config.bin (Type 1-5 zlib/AES + zte-config-utility CLI)
# ---------------------------------------------------------------------------
class ZteConfigPlugin(ConfigDecryptPlugin):
    id = "zte_conf"
    name = "ZTE Router / ONT Config Decryptor"
    vendor = "ZTE"
    formats = ["ZTE config.bin (Type 1-5 / zlib / AES)"]
    description = "Decrypts ZTE ZXHN / F600W / F660 config.bin backups (Type 1-5 chunked zlib and AES-CBC/ECB) using zte-config-utility or pure-Python decoder."
    priority = 12

    # Known public ZTE config.bin AES keys (from mkst/zte-config-utility)
    ZTE_KEYS = [
        b"MIK@0STzKpB%qJZe",
        b"Wj%2$CjM",
        b"Zte521",
        b"Renjx%2$CjM",
        b"tHG@Ti&GVh@ql3XN",
        b"402c38de39bed665",
        b"8cc72b05705d5c46",
    ]

    def try_decrypt(
        self, data: bytes, filename: str, vendor_hint: str, password: str, model_hint: str
    ) -> Optional[ConfigDecryptOutput]:
        if vendor_hint not in ("auto", "zte"):
            return None

        # Check ZTE magic header (0x99999999 / 0x04030201 / 0x01020304 / 'ZXHN')
        is_zte_magic = (
            data[:4] in (b"\x99\x99\x99\x99", b"\x04\x03\x02\x01", b"\x01\x02\x03\x04")
            or b"\x01\x02\x03\x04" in data[:128]
            or b"ZXHN" in data[:256]
            or "f600" in filename.lower()
            or "zxhn" in filename.lower()
            or vendor_hint == "zte"
        )
        if not is_zte_magic:
            return None

        # Path A: Verified zte_config_decrypt.py CLI (wraps zte-config-utility Type 1-5)
        zcu_exe = tool_registry.get_path("zte_config")
        if zcu_exe:
            with tempfile.TemporaryDirectory() as td:
                in_p = Path(td) / "in.bin"
                out_p = Path(td) / "out.xml"
                in_p.write_bytes(data)
                cmd = [tool_registry.get_python_executable(), zcu_exe, "-i", str(in_p), "-o", str(out_p), "--json"]
                if password:
                    cmd.extend(["-k", password])
                try:
                    proc = subprocess.run(cmd, env=tool_registry.get_env(), capture_output=True, text=True, timeout=15)
                    if proc.returncode == 0 and out_p.is_file() and out_p.stat().st_size > 16:
                        out_bytes = out_p.read_bytes()
                        return ConfigDecryptOutput(
                            success=True,
                            plugin_id=self.id,
                            plugin_name=self.name,
                            vendor="ZTE",
                            format_name="ZTE config.bin (zte-config-utility)",
                            confidence="high",
                            output_bytes=out_bytes,
                            suggested_ext=_guess_ext(out_bytes),
                            message="Decrypted ZTE config.bin via zte_config_decrypt",
                        )
                except Exception:
                    pass

        # Path B: Pure-Python ZTE chunked zlib extractor (Type 1 / payload after header)
        chunked = self._extract_zte_zlib_chunks(data)
        if chunked and _looks_like_config_text(chunked):
            return ConfigDecryptOutput(
                success=True,
                plugin_id=self.id,
                plugin_name=self.name,
                vendor="ZTE",
                format_name="ZTE config.bin (Type 1 Chunked Zlib)",
                confidence="high",
                output_bytes=chunked,
                suggested_ext=_guess_ext(chunked),
                message=f"Decompressed ZTE chunked zlib payload ({len(chunked):,} bytes)",
            )

        # Path C: Pure-Python ZTE AES-ECB / AES-CBC (Type 2/3/4/5)
        payload_start = self._find_zte_payload_offset(data)
        ct = data[payload_start:]
        keys_to_try: list[bytes] = []
        if password:
            keys_to_try.append(password.encode("utf-8"))
        keys_to_try.extend(self.ZTE_KEYS)

        for raw_key in keys_to_try:
            k16 = raw_key.ljust(16, b"\x00")[:16]
            k32 = hashlib.sha256(raw_key).digest()
            for key, iv in ((k16, None), (k16, b"\x00" * 16), (k32, b"\x00" * 16)):
                try:
                    dec = _aes_decrypt(key, ct, iv=iv)
                    z = self._extract_zte_zlib_chunks(dec) or _try_zlib_decompress(dec)
                    if z and _looks_like_config_text(z):
                        return ConfigDecryptOutput(
                            success=True,
                            plugin_id=self.id,
                            plugin_name=self.name,
                            vendor="ZTE",
                            format_name="ZTE config.bin (AES + Zlib)",
                            confidence="high",
                            output_bytes=z,
                            suggested_ext=_guess_ext(z),
                            message=f"Decrypted ZTE AES payload & decompressed zlib ({len(z):,} bytes)",
                        )
                    if _looks_like_config_text(dec):
                        return ConfigDecryptOutput(
                            success=True,
                            plugin_id=self.id,
                            plugin_name=self.name,
                            vendor="ZTE",
                            format_name="ZTE config.bin (AES)",
                            confidence="high",
                            output_bytes=dec.rstrip(b"\x00"),
                            suggested_ext=_guess_ext(dec),
                            message="Decrypted ZTE AES plaintext XML config",
                        )
                except Exception:
                    continue
        return None

    @staticmethod
    def _find_zte_payload_offset(data: bytes) -> int:
        # ZTE header typically starts with 0x99999999 + signature + 0x04030201 / 0x01020304 + 60-byte payload header
        idx = data[:256].find(b"\x01\x02\x03\x04")
        if idx != -1 and idx + 60 < len(data):
            return idx + 60
        idx2 = data[:256].find(b"\x04\x03\x02\x01")
        if idx2 != -1 and idx2 + 60 < len(data):
            return idx2 + 60
        return 0

    @staticmethod
    def _extract_zte_zlib_chunks(data: bytes) -> Optional[bytes]:
        """Decompress concatenated ZTE 0x78 0x9C zlib chunks (each chunk preceded by 12B chunk header)."""
        out = bytearray()
        pos = 0
        # Find first zlib header
        first = data[:512].find(b"\x78\x9c")
        if first == -1:
            first = data[:512].find(b"\x78\xda")
        if first == -1:
            return None
        pos = first
        chunks = 0
        while pos < len(data) and chunks < 512:
            if data[pos : pos + 2] not in (b"\x78\x9c", b"\x78\xda"):
                nxt = data.find(b"\x78\x9c", pos, min(len(data), pos + 64))
                if nxt == -1:
                    break
                pos = nxt
            try:
                dobj = zlib.decompressobj()
                part = dobj.decompress(data[pos:])
                out.extend(part)
                consumed = len(data[pos:]) - len(dobj.unused_data)
                if consumed <= 0:
                    break
                pos += consumed
                chunks += 1
            except Exception:
                break
        return bytes(out) if out else None


# ---------------------------------------------------------------------------
# 3. Huawei hw_ctree.xml (GZIP / AES-256-CBC / XOR)
# ---------------------------------------------------------------------------
class HuaweiConfigPlugin(ConfigDecryptPlugin):
    id = "huawei_conf"
    name = "Huawei ONT Config Decryptor (hw_ctree.xml)"
    vendor = "Huawei"
    formats = ["hw_ctree.xml (GZIP / AES-256-CBC)"]
    description = "Decrypts Huawei EchoLife / HG8xxx hw_ctree.xml configuration files (GZIP and AES-256-CBC)."
    priority = 15

    # Known public Huawei EchoLife AES-256-CBC key & IV (from huaweiXML_CFG / public ONT research)
    HUAWEI_AES_KEYS = [
        (
            bytes.fromhex("7e9407f95c78b337f92b285c9460c61a7e9407f95c78b337f92b285c9460c61a"),
            bytes.fromhex("00000000000000000000000000000000"),
        ),
    ]

    def try_decrypt(
        self, data: bytes, filename: str, vendor_hint: str, password: str, model_hint: str
    ) -> Optional[ConfigDecryptOutput]:
        if vendor_hint not in ("auto", "huawei"):
            return None
        is_huawei = "ctree" in filename.lower() or "huawei" in filename.lower() or vendor_hint == "huawei"
        if not is_huawei and not data.startswith(b"\x1f\x8b\x08"):
            return None

        # Plain GZIP-wrapped hw_ctree.xml
        if data.startswith(b"\x1f\x8b\x08"):
            try:
                dec = gzip.decompress(data)
                if b"InternetGatewayDevice" in dec or b"X_HW_" in dec or is_huawei:
                    return ConfigDecryptOutput(
                        success=True,
                        plugin_id=self.id,
                        plugin_name=self.name,
                        vendor="Huawei",
                        format_name="Huawei hw_ctree.xml (GZIP)",
                        confidence="high",
                        output_bytes=dec,
                        suggested_ext=".xml",
                        message=f"Decompressed Huawei GZIP hw_ctree.xml ({len(dec):,} bytes)",
                    )
            except Exception:
                pass

        # AES-256-CBC with user password or known key
        keys = list(self.HUAWEI_AES_KEYS)
        if password:
            keys.insert(0, (hashlib.sha256(password.encode()).digest(), b"\x00" * 16))

        for key, iv in keys:
            for offset in (0, 16, 32):
                if offset >= len(data):
                    continue
                try:
                    dec = _aes_decrypt(key, data[offset:], iv=iv)
                    if dec.startswith(b"\x1f\x8b\x08"):
                        dec = gzip.decompress(dec)
                    if _looks_like_config_text(dec):
                        return ConfigDecryptOutput(
                            success=True,
                            plugin_id=self.id,
                            plugin_name=self.name,
                            vendor="Huawei",
                            format_name="Huawei hw_ctree.xml (AES-256-CBC)",
                            confidence="high",
                            output_bytes=dec.rstrip(b"\x00"),
                            suggested_ext=_guess_ext(dec),
                            message="Decrypted Huawei AES-256-CBC config",
                        )
                except Exception:
                    continue
        return None


# ---------------------------------------------------------------------------
# 4. ASUS Router Config (HDR1 / HDR2 / CFG2)
# ---------------------------------------------------------------------------
class AsusConfigPlugin(ConfigDecryptPlugin):
    id = "asus_cfg"
    name = "ASUS Router Config Decryptor (HDR1/HDR2)"
    vendor = "ASUS"
    formats = ["Settings_*.CFG (HDR1 / HDR2)"]
    description = "Decrypts ASUSWRT router configuration backups (HDR1 plaintext NVRAM and HDR2 rand-byte obfuscated NVRAM)."
    priority = 15

    def try_decrypt(
        self, data: bytes, filename: str, vendor_hint: str, password: str, model_hint: str
    ) -> Optional[ConfigDecryptOutput]:
        if vendor_hint not in ("auto", "asus"):
            return None
        if len(data) < 16 or data[:4] not in (b"HDR1", b"HDR2"):
            return None

        if data[:4] == b"HDR1":
            # 8-byte header (HDR1 + 4B length), followed by null-separated key=value pairs
            body = data[8:].replace(b"\x00", b"\n").strip()
            if _looks_like_config_text(body):
                return ConfigDecryptOutput(
                    success=True,
                    plugin_id=self.id,
                    plugin_name=self.name,
                    vendor="ASUS",
                    format_name="ASUSWRT Config (HDR1)",
                    confidence="high",
                    output_bytes=body,
                    suggested_ext=".txt",
                    message=f"Parsed ASUS HDR1 NVRAM config ({len(body):,} bytes)",
                )

        if data[:4] == b"HDR2":
            # ASUSWRT HDR2 format: 4B 'HDR2' + 3B length + 1B randkey, then each byte:
            # if b >= 0xFD -> '\0' (or special), else (0xFF + rand - b) & 0xFF
            rand = data[7]
            body = data[8:]
            out = bytearray()
            for b in body:
                if b >= 0xFD:
                    out.append(0x0A)  # newline separator for null terminator
                else:
                    c = (0xFF + rand - b) & 0xFF
                    out.append(0x0A if c == 0 else c)
            decoded = bytes(out).strip()
            if _looks_like_config_text(decoded):
                return ConfigDecryptOutput(
                    success=True,
                    plugin_id=self.id,
                    plugin_name=self.name,
                    vendor="ASUS",
                    format_name="ASUSWRT Config (HDR2)",
                    confidence="high",
                    output_bytes=decoded,
                    suggested_ext=".txt",
                    message=f"Decrypted ASUS HDR2 config (rand=0x{rand:02x}, {len(decoded):,} bytes)",
                )
        return None


# ---------------------------------------------------------------------------
# 5. Hikvision configurationFile (AES-128-ECB + 4-byte XOR)
# ---------------------------------------------------------------------------
class HikvisionConfigPlugin(ConfigDecryptPlugin):
    id = "hikvision_cfg"
    name = "Hikvision IPC Config Decryptor (configurationFile)"
    vendor = "Hikvision"
    formats = ["configurationFile (AES-128-ECB + XOR)"]
    description = "Decrypts Hikvision IPC/NVR configurationFile backups using AES-128-ECB and the 4-byte XOR key (73 8B 55 44)."
    priority = 16

    HIK_CFG_AES_KEY = bytes.fromhex("279977f62f6cfd2d91cd75b889ce0c9a")
    HIK_CFG_XOR_KEY = bytes([0x73, 0x8B, 0x55, 0x44])

    def try_decrypt(
        self, data: bytes, filename: str, vendor_hint: str, password: str, model_hint: str
    ) -> Optional[ConfigDecryptOutput]:
        if vendor_hint not in ("auto", "hikvision"):
            return None
        if len(data) < 32 or len(data) % 16 != 0:
            return None
        if vendor_hint == "auto" and "config" not in filename.lower() and "hik" not in filename.lower():
            # Still fast to check if output starts with valid Hikvision header/XML
            pass

        try:
            aes_dec = _aes_decrypt(self.HIK_CFG_AES_KEY, data, iv=None)
            xored = bytes(b ^ self.HIK_CFG_XOR_KEY[i % 4] for i, b in enumerate(aes_dec))
            # Check for Hikvision config strings (e.g. 'SWKH', '<?xml', 'admin', 'Hikvision')
            if _looks_like_config_text(xored) or b"<?xml" in xored[:512] or b"SWKH" in xored[:64]:
                return ConfigDecryptOutput(
                    success=True,
                    plugin_id=self.id,
                    plugin_name=self.name,
                    vendor="Hikvision",
                    format_name="Hikvision configurationFile (AES-128-ECB + XOR)",
                    confidence="high",
                    output_bytes=xored.rstrip(b"\x00"),
                    suggested_ext=_guess_ext(xored),
                    message=f"Decrypted Hikvision configurationFile ({len(xored):,} bytes)",
                )
        except Exception:
            pass
        return None


# ---------------------------------------------------------------------------
# 6. Netgear & D-Link Config Decryptor
# ---------------------------------------------------------------------------
class NetgearDlinkConfigPlugin(ConfigDecryptPlugin):
    id = "netgear_dlink_cfg"
    name = "Netgear / D-Link Config Decryptor"
    vendor = "Netgear / D-Link"
    formats = ["Netgear .cfg", "D-Link config.bin"]
    description = "Unwraps Netgear .cfg headers/checksums and D-Link compressed/obfuscated configuration backups."
    priority = 20

    def try_decrypt(
        self, data: bytes, filename: str, vendor_hint: str, password: str, model_hint: str
    ) -> Optional[ConfigDecryptOutput]:
        if vendor_hint not in ("auto", "netgear", "dlink", "d-link"):
            return None

        # Netgear .cfg often starts with a 4-byte magic (e.g., 0x12345678 / 'NETGEAR') or 16-byte header + zlib/text
        if b"NETGEAR" in data[:64] or filename.lower().endswith(".cfg") or vendor_hint == "netgear":
            z = _try_zlib_decompress(data)
            if z and _looks_like_config_text(z):
                return ConfigDecryptOutput(
                    success=True,
                    plugin_id=self.id,
                    plugin_name=self.name,
                    vendor="Netgear",
                    format_name="Netgear .cfg (Zlib)",
                    confidence="high",
                    output_bytes=z,
                    suggested_ext=_guess_ext(z),
                    message=f"Decompressed Netgear .cfg zlib stream ({len(z):,} bytes)",
                )
            # Null-delimited key=value pairs after binary header
            for off in (0, 8, 12, 16, 20, 32, 64):
                if off < len(data):
                    cand = data[off:].replace(b"\x00", b"\n").strip()
                    if len(cand) > 32 and _looks_like_config_text(cand) and b"=" in cand[:512]:
                        return ConfigDecryptOutput(
                            success=True,
                            plugin_id=self.id,
                            plugin_name=self.name,
                            vendor="Netgear",
                            format_name="Netgear .cfg (Header-Stripped NVRAM)",
                            confidence="medium",
                            output_bytes=cand,
                            suggested_ext=".txt",
                            message=f"Stripped {off}-byte header from Netgear .cfg",
                        )
        return None


# ---------------------------------------------------------------------------
# 7. Cisco Type 7 & Network Password Decoder
# ---------------------------------------------------------------------------
class CiscoType7ConfigPlugin(ConfigDecryptPlugin):
    id = "cisco_type7"
    name = "Cisco Type 7 Password Decoder"
    vendor = "Cisco / Generic"
    formats = ["Cisco Type 7 (password 7 / key 7)"]
    description = "Detects and decodes Cisco Type 7 obfuscated passwords inside router configuration text."
    priority = 30

    XLAT = "dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87"
    PATTERN = re.compile(rb"\b(password|key|secret)\s+7\s+([0-9a-fA-F]{4,})")

    def try_decrypt(
        self, data: bytes, filename: str, vendor_hint: str, password: str, model_hint: str
    ) -> Optional[ConfigDecryptOutput]:
        if _text_score(data) < 0.85:
            return None
        matches = list(self.PATTERN.finditer(data))
        if not matches:
            return None

        decoded_lines: list[str] = []
        annotated = data.decode("utf-8", errors="replace")
        for m in matches:
            enc = m.group(2).decode("ascii")
            plain = self._decode_type7(enc)
            if plain is not None:
                decoded_lines.append(f"{m.group(0).decode('ascii')}  -->  {plain}")
                annotated = annotated.replace(
                    m.group(0).decode("ascii"),
                    f"{m.group(0).decode('ascii')}  ! [DECODED: {plain}]",
                    1,
                )

        if not decoded_lines:
            return None
        return ConfigDecryptOutput(
            success=True,
            plugin_id=self.id,
            plugin_name=self.name,
            vendor="Cisco / IOS",
            format_name="Cisco Type 7 Config",
            confidence="high",
            output_bytes=annotated.encode("utf-8"),
            suggested_ext=".txt",
            message=f"Decoded {len(decoded_lines)} Cisco Type 7 password(s)",
        )

    @classmethod
    def _decode_type7(cls, enc: str) -> Optional[str]:
        if len(enc) < 4 or len(enc) % 2 != 0:
            return None
        try:
            seed = int(enc[:2])
            if seed > 52:
                return None
            out = []
            for i in range(2, len(enc), 2):
                val = int(enc[i : i + 2], 16)
                ch = val ^ ord(cls.XLAT[(seed + (i - 2) // 2) % len(cls.XLAT)])
                out.append(chr(ch))
            return "".join(out)
        except Exception:
            return None


# ---------------------------------------------------------------------------
# 8. Generic Config Decoder (OpenSSL Salted__ / Base64 / Gzip / Zlib / LZMA / BZ2 / Single-Byte XOR)
# ---------------------------------------------------------------------------
class GenericConfigPlugin(ConfigDecryptPlugin):
    id = "generic_config"
    name = "Generic Config Decoder (Base64 / Zlib / GZIP / XOR / OpenSSL)"
    vendor = "Generic"
    formats = ["Base64", "GZIP", "Zlib", "LZMA", "BZip2", "Single-Byte XOR", "OpenSSL Salted__"]
    description = "Auto-detects and decodes common config wrappers: OpenSSL Salted__ (with password), Base64, GZIP, Zlib, LZMA, BZip2, and single-byte XOR."
    priority = 90

    def try_decrypt(
        self, data: bytes, filename: str, vendor_hint: str, password: str, model_hint: str
    ) -> Optional[ConfigDecryptOutput]:
        # 1. OpenSSL Salted__ with password
        if data.startswith(b"Salted__") and password:
            openssl_exe = tool_registry.get_path("openssl") or "openssl"
            with tempfile.TemporaryDirectory() as td:
                in_p = Path(td) / "in.enc"
                out_p = Path(td) / "out.dec"
                in_p.write_bytes(data)
                for flags in (
                    ["-aes-256-cbc", "-pbkdf2"],
                    ["-aes-128-cbc", "-pbkdf2"],
                    ["-aes-256-cbc", "-md", "md5"],
                    ["-aes-128-cbc", "-md", "md5"],
                ):
                    try:
                        res = subprocess.run(
                            [openssl_exe, "enc", "-d", *flags, "-in", str(in_p), "-out", str(out_p), "-pass", f"pass:{password}"],
                            capture_output=True,
                            timeout=10,
                        )
                        if res.returncode == 0 and out_p.is_file() and out_p.stat().st_size > 0:
                            dec = out_p.read_bytes()
                            if dec.startswith(b"\x1f\x8b\x08"):
                                try:
                                    dec = gzip.decompress(dec)
                                except Exception:
                                    pass
                            if _looks_like_config_text(dec):
                                return ConfigDecryptOutput(
                                    success=True,
                                    plugin_id=self.id,
                                    plugin_name=self.name,
                                    vendor="Generic / OpenSSL",
                                    format_name=f"OpenSSL Salted__ ({' '.join(flags)})",
                                    confidence="high",
                                    output_bytes=dec,
                                    suggested_ext=_guess_ext(dec),
                                    message=f"Decrypted OpenSSL Salted__ config using {' '.join(flags)}",
                                )
                    except Exception:
                        continue

        # 2. Direct compression streams (GZIP / Zlib / LZMA / BZ2)
        if data.startswith(b"\x1f\x8b\x08"):
            try:
                dec = gzip.decompress(data)
                return ConfigDecryptOutput(
                    success=True,
                    plugin_id=self.id,
                    plugin_name=self.name,
                    vendor="Generic",
                    format_name="GZIP Compressed Config",
                    confidence="high",
                    output_bytes=dec,
                    suggested_ext=_guess_ext(dec),
                    message=f"Decompressed GZIP stream ({len(dec):,} bytes)",
                )
            except Exception:
                pass

        z = _try_zlib_decompress(data)
        if z and len(z) > 8:
            return ConfigDecryptOutput(
                success=True,
                plugin_id=self.id,
                plugin_name=self.name,
                vendor="Generic",
                format_name="Zlib Compressed Config",
                confidence="high",
                output_bytes=z,
                suggested_ext=_guess_ext(z),
                message=f"Decompressed Zlib stream ({len(z):,} bytes)",
            )

        if data.startswith((b"\xfd7zXZ\x00", b"\x5d\x00\x00")):
            try:
                dec = lzma.decompress(data)
                return ConfigDecryptOutput(
                    success=True,
                    plugin_id=self.id,
                    plugin_name=self.name,
                    vendor="Generic",
                    format_name="LZMA/XZ Compressed Config",
                    confidence="high",
                    output_bytes=dec,
                    suggested_ext=_guess_ext(dec),
                    message=f"Decompressed LZMA/XZ stream ({len(dec):,} bytes)",
                )
            except Exception:
                pass

        if data.startswith(b"BZh"):
            try:
                dec = bz2.decompress(data)
                return ConfigDecryptOutput(
                    success=True,
                    plugin_id=self.id,
                    plugin_name=self.name,
                    vendor="Generic",
                    format_name="BZip2 Compressed Config",
                    confidence="high",
                    output_bytes=dec,
                    suggested_ext=_guess_ext(dec),
                    message=f"Decompressed BZip2 stream ({len(dec):,} bytes)",
                )
            except Exception:
                pass

        # 3. Base64 (possibly wrapping gzip/zlib/text)
        stripped = b"".join(data.split())
        if len(stripped) >= 16 and re.fullmatch(rb"[A-Za-z0-9+/=_-]+", stripped):
            try:
                padded = stripped + b"=" * ((4 - len(stripped) % 4) % 4)
                b64_dec = base64.b64decode(padded, validate=False)
                if b64_dec:
                    if b64_dec.startswith(b"\x1f\x8b\x08"):
                        b64_dec = gzip.decompress(b64_dec)
                    else:
                        z2 = _try_zlib_decompress(b64_dec)
                        if z2:
                            b64_dec = z2
                    if _looks_like_config_text(b64_dec):
                        return ConfigDecryptOutput(
                            success=True,
                            plugin_id=self.id,
                            plugin_name=self.name,
                            vendor="Generic",
                            format_name="Base64 (+ Compression) Config",
                            confidence="medium",
                            output_bytes=b64_dec,
                            suggested_ext=_guess_ext(b64_dec),
                            message=f"Decoded Base64 config payload ({len(b64_dec):,} bytes)",
                        )
            except Exception:
                pass

        # 4. Single-byte XOR auto-scorer (only if input itself is NOT already readable plaintext)
        if _text_score(data) < 0.70 and len(data) <= 512 * 1024:
            probe = data[:2048]
            best_key = None
            best_score = 0.0
            for k in range(1, 256):
                cand = bytes(b ^ k for b in probe)
                sc = _text_score(cand)
                if sc > best_score and _looks_like_config_text(cand):
                    best_score = sc
                    best_key = k
            if best_key is not None and best_score >= 0.88:
                full = bytes(b ^ best_key for b in data)
                return ConfigDecryptOutput(
                    success=True,
                    plugin_id=self.id,
                    plugin_name=self.name,
                    vendor="Generic",
                    format_name=f"Single-Byte XOR (key=0x{best_key:02x})",
                    confidence="medium",
                    output_bytes=full,
                    suggested_ext=_guess_ext(full),
                    message=f"Decoded single-byte XOR stream with key 0x{best_key:02x} (text score={best_score:.2f})",
                )

        # 5. Already readable plaintext config
        if _looks_like_config_text(data):
            return ConfigDecryptOutput(
                success=True,
                plugin_id=self.id,
                plugin_name=self.name,
                vendor="Generic",
                format_name="Plaintext Configuration",
                confidence="low",
                output_bytes=data,
                suggested_ext=_guess_ext(data),
                message="Input appears to already be plaintext configuration data.",
            )

        return None


CONFIG_DECRYPT_PLUGINS: list[ConfigDecryptPlugin] = sorted(
    [
        TpLinkConfigPlugin(),
        ZteConfigPlugin(),
        HuaweiConfigPlugin(),
        AsusConfigPlugin(),
        HikvisionConfigPlugin(),
        NetgearDlinkConfigPlugin(),
        CiscoType7ConfigPlugin(),
        GenericConfigPlugin(),
    ],
    key=lambda p: p.priority,
)
