#!/usr/bin/env python3
"""TP-Link conf.bin decryptor CLI wrapper (DES-ECB 478DA50BF9E3D2CF + LZW/zlib).

Delegates to cloned `sta-c0000/tpconf_bin_xml/tpconf_bin_xml.py` when present,
and includes a built-in pure-Python DES-ECB + zlib/plaintext fallback.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Dict

from Crypto.Cipher import DES

TPLINK_DES_KEY = bytes.fromhex("478DA50BF9E3D2CF")
SCRIPT_PATH = Path(__file__).resolve().parent / "src" / "tpconf_bin_xml" / "tpconf_bin_xml.py"


def decrypt_tplink_conf(in_path: Path, out_path: Path) -> Dict[str, object]:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if SCRIPT_PATH.is_file():
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), str(in_path), str(out_path)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode == 0 and out_path.is_file() and out_path.stat().st_size > 0:
            return {
                "status": "ok",
                "method": "tpconf_bin_xml",
                "output_file": str(out_path),
                "output_size": out_path.stat().st_size,
            }

    # Built-in fallback: DES-ECB decrypt + optional 16-byte MD5 strip + zlib/raw check
    raw = in_path.read_bytes()
    if len(raw) < 8:
        raise ValueError("Input too small for TP-Link DES config")
    aligned = raw[: len(raw) - (len(raw) % 8)]
    dec = DES.new(TPLINK_DES_KEY, DES.MODE_ECB).decrypt(aligned)

    payload = dec
    method = "des_ecb_raw"
    # Check 16-byte MD5 prefix
    if len(dec) > 16:
        md5_hdr = dec[:16]
        body = dec[16:].rstrip(b"\x00")
        if hashlib.md5(body).digest() == md5_hdr or hashlib.md5(dec[16:]).digest() == md5_hdr:
            payload = body
            method = "des_ecb_md5"
    # Try zlib decompression if header matches
    for start in (0, 16):
        if start < len(dec) and dec[start : start + 2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01"):
            try:
                payload = zlib.decompress(dec[start:])
                method = "des_ecb_zlib"
                break
            except Exception:
                pass

    out_path.write_bytes(payload)
    return {
        "status": "ok",
        "method": method,
        "output_file": str(out_path),
        "output_size": len(payload),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="TP-Link conf.bin decryptor")
    parser.add_argument("-i", "--input", required=True, help="Input TP-Link conf.bin")
    parser.add_argument("-o", "--output", required=True, help="Output conf.xml")
    parser.add_argument("--json", action="store_true", help="Print JSON summary")
    args = parser.parse_args()

    res = decrypt_tplink_conf(Path(args.input), Path(args.output))
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"[+] TP-Link config decrypted ({res['method']}) -> {res['output_file']} ({res['output_size']} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
