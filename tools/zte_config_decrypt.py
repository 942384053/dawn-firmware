#!/usr/bin/env python3
"""CLI wrapper around installed `zcu` (zte-config-utility) for ZTE config.bin decryption."""
from __future__ import annotations

import argparse
import io
import json
import sys
from pathlib import Path
from typing import Dict, Optional

import zcu
from zcu.known_keys import KNOWN_KEYS, KNOWN_SIGNATURES
from zcu.xcryptors import CBCXcryptor, Xcryptor


KNOWN_KEYPAIR_SUFFIXES = [
    ("", ""),
    ("key", "IV"),
    ("Key02660004", "Iv02660004"),
    ("Key02670001", "Iv02670001"),
    ("Key02710001", "Iv02710001"),
    ("Key02710010", "Iv02710010"),
    ("Key02721401", "Iv02721401"),
    ("8cc72b05705d5c46f412af8cbed55aa", "667b02a85c61c786def4521b060265e"),
]

KNOWN_KEYPAIRS = [
    ("H267AV1_CZkey", "H267AV1_CZIV"),
    ("8cc72b05705d5c46f412af8cbed55aad", "667b02a85c61c786def4521b060265e8"),
    ("8dc79b15726d5c46d412af8cbed65aad", "678b02a85c63c786def4523b061265e8"),
    ("L04&Product@5A238dc79b15726d5c06", "ZTE%FN$GponNJ025678b02a85c63c706"),
    ("f680v9.0", "ZTE%FN$GponNJ025"),
    ("H6107AV10Key20102021", "ZTE%FN$GponNJ025"),
    ("SR7410Key80748010", "SR7410Iv80748010"),
    ("SR7110Key80718010", "SR7110Iv80718010"),
]


def decrypt_zte_config(
    in_path: Path,
    out_path: Path,
    key: Optional[str] = None,
    iv: Optional[str] = None,
    signature: Optional[str] = None,
    serial: Optional[str] = None,
) -> Dict[str, object]:
    raw = in_path.read_bytes()
    buf = io.BytesIO(raw)

    payload_type = zcu.zte.read_payload_type(buf)
    detected_sig = zcu.zte.read_signature(buf).decode("utf-8", errors="replace") if payload_type in (3, 4) else ""
    sig_to_use = signature or detected_sig

    def try_decompress(stream: io.BytesIO) -> bytes:
        res, _ = zcu.compression.decompress(stream)
        return res.read()

    if payload_type == 0:
        plaintext = try_decompress(buf)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(plaintext)
        return {
            "status": "ok",
            "payload_type": payload_type,
            "signature": sig_to_use,
            "method": "unencrypted_zlib",
            "output_file": str(out_path),
            "output_size": len(plaintext),
        }

    candidates = []
    if key:
        candidates.append((key, iv))
    if payload_type == 2:
        for k in KNOWN_KEYS:
            candidates.append((k, None))
    else:
        sigs = [s for s in (sig_to_use, sig_to_use.replace(" ", "")) if s] + list(KNOWN_SIGNATURES)
        for s in sigs:
            for ks, ivs in KNOWN_KEYPAIR_SUFFIXES:
                candidates.append((f"{s}{ks}", f"{s}{ivs}"))
        candidates.extend(KNOWN_KEYPAIRS)
        if serial:
            for kp, ip in [("", ""), ("8cc72b05705d5c46", "667b02a85c61c786"), ("8dc79b15726d5c46", "678b02a85c63c786")]:
                candidates.append((f"{kp}{serial}", f"{ip}{serial}"))
        for k in KNOWN_KEYS:
            candidates.append((k, None))

    for cand_key, cand_iv in candidates:
        for cls in (Xcryptor, CBCXcryptor):
            try:
                stream = io.BytesIO(raw)
                zcu.zte.read_payload_type(stream)
                if payload_type in (3, 4):
                    zcu.zte.read_signature(stream)
                if cls is CBCXcryptor:
                    if not cand_iv:
                        continue
                    dec_cls = CBCXcryptor()
                    dec_cls.set_key(cand_key, cand_iv)
                else:
                    dec_cls = Xcryptor(cand_key, chunk_size=65536 if payload_type in (3, 4) else 65536)
                decrypted = dec_cls.decrypt(stream)
                if decrypted is None:
                    continue
                plaintext = try_decompress(decrypted)
                if plaintext and (b"<DB" in plaintext[:256] or b"<?xml" in plaintext[:256] or b"<" in plaintext[:64]):
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    out_path.write_bytes(plaintext)
                    return {
                        "status": "ok",
                        "payload_type": payload_type,
                        "signature": sig_to_use,
                        "method": cls.__name__,
                        "key_used": cand_key,
                        "output_file": str(out_path),
                        "output_size": len(plaintext),
                    }
            except Exception:
                continue

    raise ValueError(f"Failed to decrypt ZTE config (payload_type={payload_type}, signature={sig_to_use!r})")


def main() -> int:
    parser = argparse.ArgumentParser(description="ZTE config.bin decryptor (zcu wrapper)")
    parser.add_argument("-i", "--input", required=True, help="Input ZTE config.bin")
    parser.add_argument("-o", "--output", required=True, help="Output XML file")
    parser.add_argument("-k", "--key", default=None, help="Optional decryption key")
    parser.add_argument("--iv", default=None, help="Optional IV")
    parser.add_argument("-s", "--signature", default=None, help="Optional model signature")
    parser.add_argument("--serial", default=None, help="Optional device serial number")
    parser.add_argument("--json", action="store_true", help="Print JSON output")
    args = parser.parse_args()

    res = decrypt_zte_config(Path(args.input), Path(args.output), args.key, args.iv, args.signature, args.serial)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"[+] ZTE config decrypted (type={res['payload_type']}, method={res['method']}) -> {res['output_file']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
