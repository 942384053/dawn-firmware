#!/usr/bin/env python3
"""Standalone QNAP QTS PC1 stream cipher firmware decryptor.

Supports QNAP NAS / QNAP Networking footer formats (74-byte trailer) and
known QTS keys (QNAPNASVERSION4/5/6/7 + custom key override).
"""
from __future__ import annotations

import argparse
import io
import json
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional

FOOTER_LEN = 74
KNOWN_QNAP_KEYS: List[str] = [
    "QNAPNASVERSION4",
    "QNAPNASVERSION5",
    "QNAPNASVERSION6",
    "QNAPNASVERSION7",
    "QNAPNASVERSION3",
]


class QnapPC1:
    """PC1 stream cipher used by QNAP QTS firmware images."""

    def __init__(self, secret: str) -> None:
        self.secret = list(secret.encode("ascii"))
        self.n = len(secret) // 2
        if self.n % 2 == 0:
            self.secret.append(0)
        self.k = {acc: self._table_for_acc(acc) for acc in range(256)}
        self.acc = 0
        self.y = 0
        self.z = 0

    @staticmethod
    def _promote(ch: int) -> int:
        return ch if ch < 0x80 else ch - 0x101

    @staticmethod
    def _lcg(x: int) -> int:
        return 0xFFFF & (0x4E35 * x + 1)

    def _table_for_acc(self, a: int):
        ks = [
            0xFFFFFFFF & ((self._promote(self.secret[2 * i] ^ a) << 8) + (self.secret[2 * i + 1] ^ a))
            for i in range(self.n)
        ]
        out = []
        st = 0
        for q in ks:
            x = st ^ q
            y = self._lcg(x)
            z = 0xFFFF & (0x15A * x)
            out.append((z, y))
            st = y
        return out

    def _kdf(self) -> int:
        tt = self.k[self.acc]
        res = 0
        for i in range(self.n):
            yy = self.y
            self.y, t2 = tt[i]
            self.z = 0xFFFF & (self.y + yy + 0x4E35 * (self.z + i))
            res = res ^ t2 ^ self.z
        return (res >> 8) ^ (res & 0xFF)

    def decrypt_bytes(self, data: bytes) -> bytes:
        out = bytearray(len(data))
        for idx, v in enumerate(data):
            k = self._kdf()
            r = 0xFF & (v ^ k)
            self.acc ^= r
            out[idx] = r
        return bytes(out)

    def encrypt_bytes(self, data: bytes) -> bytes:
        out = bytearray(len(data))
        for idx, r in enumerate(data):
            k = self._kdf()
            v = 0xFF & (r ^ k)
            self.acc ^= r
            out[idx] = v
        return bytes(out)


def parse_footer(data: bytes) -> Optional[Dict[str, object]]:
    if len(data) < FOOTER_LEN:
        return None
    footer = data[-FOOTER_LEN:]
    magic, enc_len, dev_id, fw_ver, fw_date, rev = struct.unpack("<6sI16s16s16s16s", footer)
    if magic != b"icpnas":
        return None
    return {
        "magic": magic.decode("ascii", errors="replace"),
        "encrypted_len": enc_len,
        "device_id": dev_id.split(b"\x00", 1)[0].decode("ascii", errors="replace"),
        "file_version": fw_ver.split(b"\x00", 1)[0].decode("ascii", errors="replace"),
        "firmware_date": fw_date.split(b"\x00", 1)[0].decode("ascii", errors="replace"),
        "revision": rev.split(b"\x00", 1)[0].decode("ascii", errors="replace"),
    }


def decrypt_qnap(in_path: Path, out_path: Path, custom_key: Optional[str] = None) -> Dict[str, object]:
    data = in_path.read_bytes()
    footer = parse_footer(data)
    enc_len = len(data)
    tail_offset = len(data)
    candidate_keys: List[str] = []

    if custom_key:
        candidate_keys.append(custom_key)
    if footer:
        enc_len = min(int(footer["encrypted_len"]), len(data) - FOOTER_LEN)
        tail_offset = len(data) - FOOTER_LEN
        dev_id = str(footer["device_id"])
        if dev_id:
            candidate_keys.append(dev_id)
    candidate_keys.extend(k for k in KNOWN_QNAP_KEYS if k not in candidate_keys)

    chosen_key = candidate_keys[0]
    for k in candidate_keys:
        probe = QnapPC1(k).decrypt_bytes(data[: min(64, enc_len)])
        if probe.startswith((b"\x1f\x8b\x08", b"BZh", b"\xfd7zXZ\x00", b"ustar", b"PK\x03\x04", b"\x27\x05\x19\x56")):
            chosen_key = k
            break

    cryptor = QnapPC1(chosen_key)
    dec = cryptor.decrypt_bytes(data[:enc_len]) + data[enc_len:tail_offset]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(dec)

    return {
        "status": "ok",
        "key_used": chosen_key,
        "footer": footer,
        "encrypted_len": enc_len,
        "output_file": str(out_path),
        "output_size": len(dec),
        "output_magic_hex": dec[:8].hex(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="QNAP QTS PC1 firmware decryptor")
    parser.add_argument("-i", "--input", required=True, help="Input QNAP .img file")
    parser.add_argument("-o", "--output", required=True, help="Output decrypted file")
    parser.add_argument("-k", "--key", default=None, help="Optional PC1 key string (e.g. QNAPNASVERSION4)")
    parser.add_argument("--json", action="store_true", help="Print JSON output")
    args = parser.parse_args()

    res = decrypt_qnap(Path(args.input), Path(args.output), args.key)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"[+] QNAP decrypted using key={res['key_used']} -> {res['output_file']} ({res['output_size']} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
