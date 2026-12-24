#!/usr/bin/env python3
"""Unified Hikvision digicap.dav decryptor & unpacker CLI wrapper.

Supports:
  1. Real Hikvision `SWKH` / `HKWS` rotated-XOR header format:
     header bytes 0..hlen decoded via `key[(i + (i >> 4)) & 0xF]`,
     hlen = u32_le(hdr[8:12]), nfiles = u32_le(hdr[12:16]),
     44-byte file table at 0x40 (`32s name + <III off, len, csum`),
     with raw un-XORed member payloads at `data[off:off+len]`.
  2. `hiktools.fmod.DigiCap` (HKWS + HK20/HK30 AES-256-ECB platform keys).
  3. Simple XOR-16 stream fallback for synthetic/raw fixtures.
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional

HIK_XOR16_KEY = bytes(
    [0xBA, 0xCD, 0xBC, 0xFE, 0xD6, 0xCA, 0xDD, 0xD3, 0xBA, 0xB9, 0xA3, 0xAB, 0xBF, 0xCB, 0xB5, 0xBE]
)


def xor16_simple(data: bytes) -> bytes:
    k = HIK_XOR16_KEY
    return bytes(b ^ k[i & 0xF] for i, b in enumerate(data))


def xor16_rotated(data: bytes) -> bytes:
    """Hikvision digicap.dav header XOR: key[(i + (i >> 4)) & 0xF]."""
    k = HIK_XOR16_KEY
    return bytes(b ^ k[(i + (i >> 4)) & 0xF] for i, b in enumerate(data))


def safe_relname(name: str) -> str:
    cleaned = name.replace("\\", "/").strip("/")
    parts = [p for p in cleaned.split("/") if p and p not in (".", "..")]
    if not parts:
        return "unnamed.bin"
    return "/".join(re.sub(r"[^A-Za-z0-9._-]", "_", p) for p in parts)


def try_unpack_swkh_rotated(raw: bytes, out_dir: Path) -> Optional[Dict[str, object]]:
    """Parse real Hikvision SWKH/HKWS digicap.dav with rotated-XOR header & raw member slices."""
    if len(raw) < 0x6C:
        return None

    head16_rot = xor16_rotated(raw[:16])
    head16_raw = raw[:16]
    if head16_rot[:4] in (b"SWKH", b"HKWS"):
        decode_fn = xor16_rotated
        hdr16 = head16_rot
    elif head16_raw[:4] in (b"SWKH", b"HKWS"):
        decode_fn = lambda b: b
        hdr16 = head16_raw
    else:
        return None

    magic = hdr16[:4].decode("ascii", errors="replace")
    hlen = struct.unpack_from("<I", hdr16, 8)[0]
    nfiles = struct.unpack_from("<I", hdr16, 12)[0]
    if not (0x40 + 44 <= hlen <= min(len(raw), 1024 * 1024)) or not (1 <= nfiles <= 2048):
        return None
    if 0x40 + nfiles * 44 > hlen:
        return None

    hdr = decode_fn(raw[:hlen])
    extracted: List[Dict[str, object]] = []
    out_root = out_dir.resolve()

    for idx in range(nfiles):
        entry_off = 0x40 + idx * 44
        name_raw, offset, length, csum = struct.unpack_from("<32sIII", hdr, entry_off)
        name_str = name_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
        if not name_str or offset >= len(raw) or length == 0 or offset + length > len(raw):
            continue
        rel = safe_relname(name_str)
        dest = (out_root / rel).resolve()
        if not str(dest).startswith(str(out_root)):
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        payload = raw[offset : offset + length]
        dest.write_bytes(payload)
        extracted.append(
            {
                "name": rel,
                "path": str(dest),
                "offset": offset,
                "size": length,
                "checksum": hex(csum),
            }
        )

    if not extracted:
        return None

    return {
        "status": "ok",
        "method": "swkh_rotated_xor_header",
        "header": {
            "magic": magic,
            "header_len": hlen,
            "file_count": nfiles,
        },
        "files_extracted": len(extracted),
        "files": extracted,
    }


def decrypt_dav(in_path: Path, out_dir: Path) -> Dict[str, object]:
    out_dir.mkdir(parents=True, exist_ok=True)
    raw = in_path.read_bytes()

    # Path 1: Real SWKH/HKWS rotated-XOR header + raw member slices
    swkh_res = try_unpack_swkh_rotated(raw, out_dir)
    if swkh_res is not None:
        return swkh_res

    # Path 2: hiktools.fmod.DigiCap (supports HK20/HK30 AES-256-ECB + platform keys)
    extracted: List[Dict[str, object]] = []
    header_info: Dict[str, object] = {}
    try:
        from hiktools.fmod import DigiCap

        with DigiCap(str(in_path)) as dav:
            hdr = dav.header
            header_info = {
                "magic": getattr(hdr, "magic", None),
                "magic_number": hex(hdr.magic_number) if hasattr(hdr, "magic_number") else None,
                "file_count": getattr(hdr, "files", None),
            }
            for item in dav:
                rel = safe_relname(getattr(item, "name", "part.bin"))
                dest = (out_dir / rel).resolve()
                if not str(dest).startswith(str(out_dir.resolve())):
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                content = dav.read(item)
                dest.write_bytes(content)
                extracted.append({"name": rel, "path": str(dest), "size": len(content)})
        if extracted:
            return {
                "status": "ok",
                "method": "hiktools",
                "header": header_info,
                "files_extracted": len(extracted),
                "files": extracted,
            }
    except Exception as exc:
        header_info["hiktools_error"] = str(exc)

    # Path 3: Simple XOR-16 stream fallback (synthetic/raw streams)
    dec = xor16_simple(raw)
    out_blob = out_dir / f"{in_path.name}.decrypted"
    out_blob.write_bytes(dec)
    return {
        "status": "ok",
        "method": "xor16_fallback",
        "header": {"decrypted_magic": dec[:4].hex(), **header_info},
        "files_extracted": 1,
        "files": [{"name": out_blob.name, "path": str(out_blob), "size": len(dec)}],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Hikvision digicap.dav decryptor & unpacker")
    parser.add_argument("-i", "--input", required=True, help="Input digicap.dav file")
    parser.add_argument("-o", "--output-dir", required=True, help="Output directory")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    args = parser.parse_args()

    result = decrypt_dav(Path(args.input), Path(args.output_dir))
    if args.json:
        print(json.dumps(result, indent=2, default=str))
    else:
        print(f"[+] Hikvision decrypt ({result['method']}): {result['files_extracted']} file(s)")
        for f in result["files"][:25]:
            print(f"    - {f['name']} ({f['size']} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
