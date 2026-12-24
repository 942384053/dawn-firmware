#!/usr/bin/env python3
"""Non-destructive Dahua firmware unpacker (DH->PK ZIP repair + safe extraction).

Fixes the leading 'DH' magic to 'PK' on a copy (never mutates the source file),
validates ZIP members against path traversal (Zip Slip), and extracts contents.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import zipfile
from pathlib import Path
from typing import Dict, List


def repair_dahua_bytes(data: bytes) -> tuple[bytes, bool]:
    if data.startswith(b"DH\x03\x04") or data.startswith(b"DH"):
        return b"PK" + data[2:], True
    return data, False


def unpack_dahua(in_path: Path, out_dir: Path) -> Dict[str, object]:
    raw = in_path.read_bytes()
    repaired, was_dh = repair_dahua_bytes(raw)
    out_dir.mkdir(parents=True, exist_ok=True)
    repaired_zip = out_dir / f"{in_path.stem}.repaired.zip"
    repaired_zip.write_bytes(repaired)

    extracted: List[Dict[str, object]] = []
    blocked: List[str] = []
    out_root = out_dir.resolve()

    with zipfile.ZipFile(repaired_zip, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            target = (out_root / info.filename).resolve()
            if not str(target).startswith(str(out_root) + os.sep):
                blocked.append(info.filename)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(target, "wb") as dst:
                content = src.read()
                dst.write(content)
            extracted.append({"name": info.filename, "path": str(target), "size": len(content)})

    return {
        "status": "ok",
        "repaired_dh_to_pk": was_dh,
        "repaired_zip": str(repaired_zip),
        "extracted_count": len(extracted),
        "blocked_traversal": blocked,
        "files": extracted,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Non-destructive Dahua firmware unpacker")
    parser.add_argument("-i", "--input", required=True, help="Input Dahua .bin firmware")
    parser.add_argument("-o", "--output-dir", required=True, help="Output directory")
    parser.add_argument("--json", action="store_true", help="Print JSON summary")
    args = parser.parse_args()

    res = unpack_dahua(Path(args.input), Path(args.output_dir))
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"[+] Dahua unpack (DH->PK={res['repaired_dh_to_pk']}): {res['extracted_count']} file(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
