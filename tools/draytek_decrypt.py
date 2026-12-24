#!/usr/bin/env python3
"""Unified DrayTek Vigor firmware decryptor & unpacker (Python 3).

Supports:
  1. DrayTek Vigor 3910 / 2962 new format ("6216" TLV container + 12B nonce +
     ChaCha20-encrypted enc_Image / enc_* sections).
  2. Legacy / RTOS / Linux DrayTek .all / .rst firmware images via installed
     `draytek_arsenal` (`extract_rtos` -> decompressed RTOS kernel + PFS/1.0 FS
     + DLMs, and `extract_linux` fallback).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

KNOWN_KEYS: List[bytes] = [
    b"0DraytekKd5Eason3DraytekKd5Eason",
    b"0DraytekKd5Jason3DraytekKd5Jason",
]

PLAINTEXT_MAGICS: Tuple[Tuple[bytes, str], ...] = (
    (b"MZ", "PE/ARM64 Image"),
    (b"\x27\x05\x19\x56", "U-Boot uImage"),
    (b"\xd0\x0d\xfe\xed", "FIT / FDT"),
    (b"hsqs", "SquashFS LE"),
    (b"sqsh", "SquashFS BE"),
    (b"UBI#", "UBI EC Header"),
    (b"\x1f\x8b\x08", "GZIP"),
    (b"\xfd7zXZ\x00", "XZ"),
    (b"\x04\x22\x4d\x18", "LZ4 Frame"),
    (b"070701", "CPIO newc"),
    (b"\x7fELF", "ELF"),
    (b"PK\x03\x04", "ZIP"),
    (b"BZh", "BZIP2"),
    (b"\x28\xb5\x2f\xfd", "ZSTD"),
)


def parse_6216_sections(data: bytes) -> Tuple[Dict[str, str], Dict[str, bytes]]:
    """Parse DrayTek '6216' container into metadata and named TLV sections."""
    if not data.startswith(b"6216"):
        raise ValueError("Not a DrayTek 6216 firmware container")

    meta: Dict[str, str] = {"magic": "6216"}
    if len(data) > 0x48:
        ver_raw = data[0x0D:0x40].split(b"\x00", 1)[0]
        meta["firmware_version"] = ver_raw.decode("ascii", errors="replace")
        model_len = struct.unpack_from(">I", data, 0x40)[0]
        if 0 < model_len <= 64 and 0x44 + model_len <= len(data):
            meta["model"] = data[0x44 : 0x44 + model_len].decode("ascii", errors="replace")

    sections: Dict[str, bytes] = {}
    known_names = [
        b"nonce",
        b"enc_Image",
        b"enc_thunder-bootfs-uboot-t81.img",
        b"fw_release",
        b"fw_ver",
        b"pid",
    ]
    pos = 0x44 + (struct.unpack_from(">I", data, 0x40)[0] if len(data) > 0x44 else 0)
    n = len(data)
    cursor = pos
    while cursor + 0x48 < n:
        if data[cursor : cursor + 4] == b"\x00\x00\x00\x00" and data[cursor + 12 : cursor + 64] == b"\x00" * 52:
            name_len = struct.unpack_from(">I", data, cursor + 64)[0]
            if 1 <= name_len <= 128 and cursor + 68 + name_len + 4 <= n:
                name_bytes = data[cursor + 68 : cursor + 68 + name_len]
                val_off = cursor + 68 + name_len
                if val_off < n and data[val_off] == 0:
                    cand0 = struct.unpack_from(">I", data, val_off)[0] if val_off + 4 <= n else n + 1
                    cand1 = struct.unpack_from(">I", data, val_off + 1)[0] if val_off + 5 <= n else n + 1
                    if cand0 > n - val_off and cand1 <= n - (val_off + 5):
                        val_off += 1
                if val_off + 4 <= n:
                    val_len = struct.unpack_from(">I", data, val_off)[0]
                    payload_start = val_off + 4
                    payload_end = payload_start + val_len
                    if payload_end <= n and all(32 <= b < 127 for b in name_bytes):
                        name = name_bytes.decode("ascii")
                        sections[name] = data[payload_start:payload_end]
                        cursor = payload_end
                        continue
        cursor += 1
        if "nonce" in sections and "enc_Image" in sections and cursor > 0x10000:
            break

    for target in known_names:
        key = target.decode("ascii")
        if key in sections:
            continue
        pat = struct.pack(">I", len(target)) + target
        idx = data.find(pat)
        if idx != -1:
            val_off = idx + len(pat)
            if val_off < n and data[val_off] == 0:
                cand0 = struct.unpack_from(">I", data, val_off)[0] if val_off + 4 <= n else n + 1
                cand1 = struct.unpack_from(">I", data, val_off + 1)[0] if val_off + 5 <= n else n + 1
                if cand0 > n - val_off and cand1 <= n - (val_off + 5):
                    val_off += 1
            if val_off + 4 <= n:
                val_len = struct.unpack_from(">I", data, val_off)[0]
                if 0 < val_len <= n - (val_off + 4):
                    sections[key] = data[val_off + 4 : val_off + 4 + val_len]

    return meta, sections


def detect_magic(buf: bytes) -> Optional[str]:
    head = buf[:4096]
    for magic, label in PLAINTEXT_MAGICS:
        if head.startswith(magic):
            return label
    if len(head) >= 0x3C and head[0x38:0x3C] == b"ARMd":
        return "ARM64 Linux Kernel Image"
    for magic, label in PLAINTEXT_MAGICS:
        if magic in head[:512]:
            return f"Embedded {label}"
    return None


def chacha20_decrypt(ciphertext: bytes, key: bytes, nonce12: bytes, counter: int = 0) -> bytes:
    if len(key) != 32:
        raise ValueError(f"ChaCha20 key must be 32 bytes, got {len(key)}")
    if len(nonce12) != 12:
        raise ValueError(f"ChaCha20 nonce must be 12 bytes, got {len(nonce12)}")
    nonce16 = struct.pack("<I", counter) + nonce12
    cipher = Cipher(algorithms.ChaCha20(key, nonce16), mode=None)
    return cipher.decryptor().update(ciphertext)


def decrypt_draytek_6216(
    in_path: Path,
    out_dir: Path,
    custom_key: Optional[str] = None,
) -> Dict[str, object]:
    data = in_path.read_bytes()
    meta, sections = parse_6216_sections(data)
    out_dir.mkdir(parents=True, exist_ok=True)

    nonce = sections.get("nonce")
    if nonce is None or len(nonce) != 12:
        raise ValueError(f"Valid 12-byte nonce section not found (sections: {list(sections.keys())})")

    keys_to_try: List[bytes] = []
    if custom_key:
        k = custom_key.encode("utf-8")
        if len(k) == 64 and re.fullmatch(r"[0-9a-fA-F]{64}", custom_key):
            keys_to_try.append(bytes.fromhex(custom_key))
        elif len(k) == 32:
            keys_to_try.append(k)
    keys_to_try.extend(KNOWN_KEYS)

    outputs: List[Dict[str, object]] = []
    chosen_key: Optional[str] = None
    chosen_counter: Optional[int] = None

    for name, payload in sections.items():
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", name)
        if not name.startswith("enc_"):
            (out_dir / safe_name).write_bytes(payload)
            continue

        best: Optional[Tuple[bytes, int, str]] = None
        probe = payload[:4096]
        for k in keys_to_try:
            for ctr in (0, 1):
                sample = chacha20_decrypt(probe, k, nonce, counter=ctr)
                hit = detect_magic(sample)
                if hit:
                    best = (k, ctr, hit)
                    break
            if best:
                break

        k, ctr, hit = best if best is not None else (keys_to_try[0], 0, "unverified")
        decrypted = chacha20_decrypt(payload, k, nonce, counter=ctr)
        out_name = safe_name[4:] if safe_name.startswith("enc_") else f"{safe_name}.dec"
        out_path = out_dir / out_name
        out_path.write_bytes(decrypted)
        chosen_key = k.decode("ascii", errors="replace")
        chosen_counter = ctr
        outputs.append(
            {
                "section": name,
                "output_file": str(out_path),
                "size": len(decrypted),
                "detected_magic": hit,
                "counter": ctr,
            }
        )

    return {
        "status": "ok" if outputs else "no_encrypted_sections",
        "format": "draytek_6216_chacha20",
        "meta": meta,
        "nonce": nonce.decode("ascii", errors="replace"),
        "nonce_hex": nonce.hex(),
        "key_used": chosen_key,
        "counter_used": chosen_counter,
        "sections": list(sections.keys()),
        "decrypted": outputs,
    }


def extract_draytek_legacy(in_path: Path, out_dir: Path) -> Dict[str, object]:
    """Extract DrayTek RTOS/Linux .all/.rst firmware via installed `draytek_arsenal`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    rtos_path = out_dir / "rtos.bin"
    fs_dir = out_dir / "fs"
    dlm_dir = out_dir / "dlm"

    # Attempt 1: DrayTek RTOS firmware (PFS/1.0 + compressed RTOS kernel + DLMs)
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "draytek_arsenal",
            "extract_rtos",
            "--rtos",
            str(rtos_path),
            "--fs",
            str(fs_dir),
            "--dlm",
            str(dlm_dir),
            str(in_path),
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    files = [p for p in out_dir.rglob("*") if p.is_file() and p.stat().st_size > 0]
    if files:
        return {
            "status": "ok",
            "format": "draytek_rtos_all",
            "method": "draytek_arsenal.extract_rtos",
            "files_extracted": len(files),
            "rtos_size": rtos_path.stat().st_size if rtos_path.is_file() else 0,
            "sample_files": [str(p.relative_to(out_dir)) for p in files[:30]],
        }

    # Attempt 2: DrayTek Linux firmware (`extract_linux`)
    linux_dir = out_dir / "linux"
    linux_dir.mkdir(parents=True, exist_ok=True)
    proc2 = subprocess.run(
        [
            sys.executable,
            "-m",
            "draytek_arsenal",
            "extract_linux",
            "--output",
            str(linux_dir),
            str(in_path),
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    files2 = [p for p in out_dir.rglob("*") if p.is_file() and p.stat().st_size > 0]
    if files2:
        return {
            "status": "ok",
            "format": "draytek_linux_all",
            "method": "draytek_arsenal.extract_linux",
            "files_extracted": len(files2),
            "sample_files": [str(p.relative_to(out_dir)) for p in files2[:30]],
        }

    raise ValueError(
        f"DrayTek extraction yielded no files (rtos rc={proc.returncode}, linux rc={proc2.returncode}): "
        f"{(proc.stderr or proc.stdout)[-300:]}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Unified DrayTek Vigor firmware decryptor & unpacker")
    parser.add_argument("-i", "--input", required=True, help="Input DrayTek .all/.rst/.bin firmware")
    parser.add_argument("-o", "--output-dir", required=True, help="Output directory")
    parser.add_argument("-k", "--key", default=None, help="Optional 32-byte ASCII or 64-hex ChaCha20 key")
    parser.add_argument("--json", action="store_true", help="Print JSON summary")
    args = parser.parse_args()

    in_path = Path(args.input)
    out_dir = Path(args.output_dir)
    head = in_path.read_bytes()[:16]

    if head.startswith(b"6216"):
        result = decrypt_draytek_6216(in_path, out_dir, args.key)
    else:
        result = extract_draytek_legacy(in_path, out_dir)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"[+] DrayTek ({result.get('format')}): status={result.get('status')}")
    return 0 if result.get("status") == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
