#!/usr/bin/env python3
"""Unified D-Link firmware decryptor CLI.

Supports:
  - SHRS (AES-128-CBC, known static key C05FBF1936C99429CE2A0781F08D6AD8)
  - encrpted_img / alpha_encimg / FWHDR (via unblob native D-Link handlers)
  - Salted__ OpenSSL EVP_BytesToKey(SHA-256) AES-128-CBC when password provided
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Dict, Optional

from Crypto.Cipher import AES

SHRS_KEY = bytes.fromhex("C05FBF1936C99429CE2A0781F08D6AD8")
SHRS_CIPHERTEXT_OFF = 0x6DC
SHRS_IVEC_OFF = 0xC
SHRS_LEN_DEC_OFF = 0x4
SHRS_LEN_NOPAD_OFF = 0x8


def decrypt_shrs(in_path: Path, out_path: Path) -> Dict[str, object]:
    data = in_path.read_bytes()
    if not data.startswith(b"SHRS") or len(data) <= SHRS_CIPHERTEXT_OFF:
        raise ValueError("Not a valid D-Link SHRS image")
    dec_len = struct.unpack_from(">I", data, SHRS_LEN_DEC_OFF)[0]
    enc_len = struct.unpack_from(">I", data, SHRS_LEN_NOPAD_OFF)[0]
    iv = data[SHRS_IVEC_OFF : SHRS_IVEC_OFF + 16]

    # Pick usable payload slice (some models swap padded/unpadded fields)
    avail = len(data) - SHRS_CIPHERTEXT_OFF
    ct_len = enc_len if (0 < enc_len <= avail and enc_len % 16 == 0) else (avail - (avail % 16))
    ct = data[SHRS_CIPHERTEXT_OFF : SHRS_CIPHERTEXT_OFF + ct_len]
    pt = AES.new(SHRS_KEY, AES.MODE_CBC, iv).decrypt(ct)
    if 0 < dec_len <= len(pt):
        pt = pt[:dec_len]

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(pt)
    return {
        "status": "ok",
        "format": "SHRS",
        "output_file": str(out_path),
        "output_size": len(pt),
        "iv_hex": iv.hex(),
        "output_magic_hex": pt[:8].hex(),
    }


def decrypt_openssl_salted(in_path: Path, out_path: Path, password: str) -> Dict[str, object]:
    data = in_path.read_bytes()
    if not data.startswith(b"Salted__") or len(data) < 32:
        raise ValueError("Not an OpenSSL Salted__ container")
    salt = data[8:16]
    ct = data[16:]
    # EVP_BytesToKey with SHA-256 (used by D-Link M30A1 / newer builds) and MD5 fallback
    for digest_name in ("sha256", "md5"):
        d = b""
        derived = b""
        while len(derived) < 32:
            h = hashlib.new(digest_name)
            h.update(d + password.encode("utf-8") + salt)
            d = h.digest()
            derived += d
        key, iv = derived[:16], derived[16:32]
        ct_aligned = ct[: len(ct) - (len(ct) % 16)]
        pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct_aligned)
        if pt[:4] in (b"hsqs", b"sqsh", b"UBI#", b"\x27\x05\x19\x56", b"\xd0\x0d\xfe\xed", b"PK\x03\x04") or pt[:2] == b"\x1f\x8b":
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(pt)
            return {
                "status": "ok",
                "format": f"Salted__({digest_name})",
                "output_file": str(out_path),
                "output_size": len(pt),
                "output_magic_hex": pt[:8].hex(),
            }
    raise ValueError("OpenSSL Salted__ decryption did not yield recognized firmware magic")


def decrypt_via_unblob(in_path: Path, out_dir: Path) -> Dict[str, object]:
    unblob_bin = shutil.which("unblob") or str(Path(sys.executable).parent / "unblob")
    out_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [unblob_bin, "--depth", "1", "-e", str(out_dir), str(in_path)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    files = [p for p in out_dir.rglob("*") if p.is_file()]
    return {
        "status": "ok" if files else "failed",
        "format": "unblob_dlink",
        "returncode": proc.returncode,
        "extracted_count": len(files),
        "files": [str(p) for p in files[:50]],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Unified D-Link firmware decryptor")
    parser.add_argument("-i", "--input", required=True, help="Input encrypted D-Link firmware")
    parser.add_argument("-o", "--output", required=True, help="Output file (for SHRS/Salted__) or directory")
    parser.add_argument("-p", "--password", default=None, help="Optional password for OpenSSL Salted__ images")
    parser.add_argument("--json", action="store_true", help="Output JSON summary")
    args = parser.parse_args()

    in_path = Path(args.input)
    out_path = Path(args.output)
    head = in_path.read_bytes()[:32]

    if head.startswith(b"SHRS"):
        res = decrypt_shrs(in_path, out_path)
    elif head.startswith(b"Salted__") and args.password:
        res = decrypt_openssl_salted(in_path, out_path, args.password)
    else:
        target_dir = out_path if out_path.is_dir() or not out_path.suffix else out_path.parent / f"{in_path.stem}_dlink_out"
        res = decrypt_via_unblob(in_path, target_dir)

    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"[+] D-Link decrypt ({res.get('format')}): status={res.get('status')}")
    return 0 if res.get("status") == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
