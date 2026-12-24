#!/usr/bin/env python3
"""Unitree .upk (UTPK) TEA firmware decryptor CLI wrapper around Bin4ry/UniTEABag."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

UNITEABAG_SCRIPT = Path(__file__).resolve().parent / "src" / "UniTEABag" / "UniTEABag.py"


def main() -> int:
    parser = argparse.ArgumentParser(description="Unitree .upk TEA firmware decryptor")
    parser.add_argument("-i", "--input", required=True, help="Input Unitree .upk file")
    parser.add_argument("-o", "--output-dir", required=True, help="Output directory")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    args = parser.parse_args()

    if not UNITEABAG_SCRIPT.is_file():
        print(json.dumps({"status": "error", "detail": "UniTEABag.py not installed"}))
        return 1

    in_path = Path(args.input).resolve()
    out_dir = Path(args.output_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    out_tar = out_dir / f"{in_path.stem}.tar"

    proc = subprocess.run(
        [sys.executable, str(UNITEABAG_SCRIPT), "-d", "-i", str(in_path), "-o", str(out_tar), "-x"],
        cwd=str(out_dir),
        capture_output=True,
        text=True,
        timeout=120,
    )
    files = [str(p) for p in out_dir.rglob("*") if p.is_file()]
    result = {
        "status": "ok" if proc.returncode == 0 and files else "failed",
        "returncode": proc.returncode,
        "files_count": len(files),
        "files": files[:100],
        "stdout": proc.stdout[-1000:],
        "stderr": proc.stderr[-1000:],
    }
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"[+] Unitree UPK decrypt: status={result['status']} files={result['files_count']}")
    return 0 if result["status"] == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
