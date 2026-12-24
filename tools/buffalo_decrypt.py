#!/usr/bin/env python3
"""Buffalo AirStation multi-section (bgn\\0 + start\\0) decryptor wrapper.

Many Buffalo factory images begin with a 20-byte `bgn\\0` header followed by a
small metadata `start\\0` block and then the main encrypted `start\\0` firmware
payload (e.g. at offset 0xc8). This wrapper scans `start\\0` offsets within the
first 4KB, invokes `buffalo-enc -d` on each candidate slice, and writes the
largest valid decrypted payload.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional


def find_buffalo_enc() -> str:
    here = Path(__file__).resolve().parent
    for cand in (here / "bin" / "buffalo-enc", Path(sys.executable).parent / "buffalo-enc"):
        if cand.is_file():
            return str(cand)
    found = shutil.which("buffalo-enc")
    if found:
        return found
    raise FileNotFoundError("buffalo-enc binary not found")


def decrypt_buffalo(in_path: Path, out_path: Path) -> Dict[str, object]:
    exe = find_buffalo_enc()
    data = in_path.read_bytes()
    scan_limit = min(len(data), 4096)

    offsets: List[int] = []
    pos = 0
    while True:
        idx = data.find(b"start\x00", pos, scan_limit)
        if idx == -1:
            break
        offsets.append(idx)
        pos = idx + 6
    if 0 not in offsets:
        offsets.insert(0, 0)

    best_bytes: Optional[bytes] = None
    best_offset: Optional[int] = None
    attempts: List[Dict[str, object]] = []

    with tempfile.TemporaryDirectory(prefix="buffalo_dec_") as tmp:
        td = Path(tmp)
        for off in offsets:
            slice_in = in_path if off == 0 else td / f"slice_{off:x}.bin"
            if off != 0:
                slice_in.write_bytes(data[off:])
            cand_out = td / f"out_{off:x}.bin"
            proc = subprocess.run(
                [exe, "-d", "-i", str(slice_in), "-o", str(cand_out)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            size = cand_out.stat().st_size if cand_out.is_file() else 0
            attempts.append({"offset": hex(off), "returncode": proc.returncode, "output_size": size})
            if proc.returncode == 0 and size > 0:
                if best_bytes is None or size > len(best_bytes):
                    best_bytes = cand_out.read_bytes()
                    best_offset = off

    if best_bytes is None:
        raise ValueError(f"buffalo-enc failed on all candidate offsets: {attempts}")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(best_bytes)
    return {
        "status": "ok",
        "offset_used": hex(best_offset or 0),
        "output_file": str(out_path),
        "output_size": len(best_bytes),
        "output_magic_hex": best_bytes[:16].hex(),
        "attempts": attempts,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Buffalo AirStation firmware decryptor (multi-offset buffalo-enc wrapper)")
    parser.add_argument("-i", "--input", required=True, help="Input Buffalo .bin firmware")
    parser.add_argument("-o", "--output", required=True, help="Output decrypted firmware file")
    parser.add_argument("--json", action="store_true", help="Print JSON summary")
    args = parser.parse_args()

    res = decrypt_buffalo(Path(args.input), Path(args.output))
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"[+] Buffalo decrypted from offset {res['offset_used']} -> {res['output_file']} ({res['output_size']} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
