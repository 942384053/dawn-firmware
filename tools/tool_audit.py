#!/usr/bin/env python3
"""Smoke-test all extraction & decryption tools and generate tools/tool_inventory.json."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
VENV_BIN = REPO_ROOT / ".venv" / "bin"
TOOLS_DIR = REPO_ROOT / "tools"
TOOLS_BIN = TOOLS_DIR / "bin"
TOOLS_SRC = TOOLS_DIR / "src"
VENV_PY = VENV_BIN / "python"
INVENTORY_PATH = TOOLS_DIR / "tool_inventory.json"


def build_env() -> Dict[str, str]:
    env = os.environ.copy()
    extra = [str(VENV_BIN), str(TOOLS_BIN)]
    env["PATH"] = ":".join(extra + [env.get("PATH", "")])
    return env


def resolve_bin(name: str) -> Optional[str]:
    for cand in (TOOLS_BIN / name, VENV_BIN / name):
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    found = shutil.which(name, path=build_env()["PATH"])
    return found


def probe_version(cmd: List[str], timeout: int = 10) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=build_env(),
        )
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        version_line = lines[0][:160] if lines else f"exit={proc.returncode}"
        # Many CLI utilities exit 0, 1, or 2 on --help/-h/-V
        ok = proc.returncode in (0, 1, 2) and bool(lines)
        return ok, version_line
    except Exception as exc:
        return False, str(exc)


def run_functional_smoke_tests() -> Dict[str, Dict[str, Any]]:
    """Run real synthetic round-trip smoke tests for decryptors and extractors."""
    results: Dict[str, Dict[str, Any]] = {}
    env = build_env()
    py = str(VENV_PY) if VENV_PY.is_file() else sys.executable

    with tempfile.TemporaryDirectory(prefix="fw_tool_smoke_") as tmp:
        td = Path(tmp)

        # 1. unblob external dependencies check
        unblob_bin = resolve_bin("unblob")
        if unblob_bin:
            p = subprocess.run([unblob_bin, "--show-external-dependencies"], capture_output=True, text=True, env=env, timeout=20)
            ok_cnt = p.stdout.count("✓")
            miss_cnt = p.stdout.count("✗")
            results["unblob_external_deps"] = {
                "ok": p.returncode == 0 and miss_cnt == 0,
                "available_deps": ok_cnt,
                "missing_deps": miss_cnt,
            }

        # 2. D-Link SHRS roundtrip via dlink_decrypt.py
        try:
            from Crypto.Cipher import AES

            shrs_key = bytes.fromhex("C05FBF1936C99429CE2A0781F08D6AD8")
            iv = bytes.fromhex("67C6697351FF4AEC29CDBAABF2FBE346")
            plain = b"hsqs" + b"\x00" * 124
            ct = AES.new(shrs_key, AES.MODE_CBC, iv).encrypt(plain)
            hdr = bytearray(0x6DC)
            hdr[0:4] = b"SHRS"
            struct.pack_into(">II", hdr, 4, len(plain), len(ct))
            hdr[0xC:0x1C] = iv
            in_f = td / "test_shrs.bin"
            out_f = td / "test_shrs.dec"
            in_f.write_bytes(bytes(hdr) + ct)
            p = subprocess.run([py, str(TOOLS_DIR / "dlink_decrypt.py"), "-i", str(in_f), "-o", str(out_f), "--json"], capture_output=True, text=True, env=env, timeout=15)
            ok = p.returncode == 0 and out_f.is_file() and out_f.read_bytes() == plain
            results["dlink_shrs_roundtrip"] = {"ok": ok, "detail": "AES-128-CBC SHRS verified" if ok else p.stderr[:200]}
        except Exception as exc:
            results["dlink_shrs_roundtrip"] = {"ok": False, "detail": str(exc)}

        # 3. DrayTek 6216 ChaCha20 roundtrip via draytek_decrypt.py
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

            key = b"0DraytekKd5Eason3DraytekKd5Eason"
            nonce12 = b"xRDYwRMx0B7u"
            plain = b"MZ\x90\x00" + b"\x00" * 52 + b"ARMd" + b"\x00" * 64
            ct = Cipher(algorithms.ChaCha20(key, struct.pack("<I", 0) + nonce12), mode=None).encryptor().update(plain)
            buf = bytearray(0x49)
            buf[0:4] = b"6216"
            buf[0x0D:0x17] = b"4.3.2_TEST"
            struct.pack_into(">I", buf, 0x40, 5)
            buf[0x44:0x49] = b"v3910"
            # Add nonce TLV & enc_Image TLV
            buf += b"\x00" * 64 + struct.pack(">I", 5) + b"nonce" + struct.pack(">I", 12) + nonce12
            buf += b"\x00" * 64 + struct.pack(">I", 9) + b"enc_Image" + struct.pack(">I", len(ct)) + ct
            in_f = td / "vigor_test.all"
            out_d = td / "vigor_out"
            in_f.write_bytes(bytes(buf))
            p = subprocess.run([py, str(TOOLS_DIR / "draytek_decrypt.py"), "-i", str(in_f), "-o", str(out_d), "--json"], capture_output=True, text=True, env=env, timeout=15)
            dec_img = out_d / "Image"
            ok = p.returncode == 0 and dec_img.is_file() and dec_img.read_bytes() == plain
            results["draytek_6216_chacha20"] = {"ok": ok, "detail": "6216 TLV + ChaCha20 verified" if ok else (p.stdout + p.stderr)[:200]}
        except Exception as exc:
            results["draytek_6216_chacha20"] = {"ok": False, "detail": str(exc)}

        # 4. Hikvision XOR-16 via hikvision_decrypt.py
        try:
            xk = bytes([0xBA, 0xCD, 0xBC, 0xFE, 0xD6, 0xCA, 0xDD, 0xD3, 0xBA, 0xB9, 0xA3, 0xAB, 0xBF, 0xCB, 0xB5, 0xBE])
            plain = b"SWKH" + b"\x00" * 60
            enc = bytes(b ^ xk[i % 16] for i, b in enumerate(plain))
            in_f = td / "digicap.dav"
            out_d = td / "hik_out"
            in_f.write_bytes(enc)
            p = subprocess.run([py, str(TOOLS_DIR / "hikvision_decrypt.py"), "-i", str(in_f), "-o", str(out_d), "--json"], capture_output=True, text=True, env=env, timeout=15)
            dec_files = list(out_d.glob("*"))
            ok = p.returncode == 0 and any(f.read_bytes().startswith(b"SWKH") for f in dec_files if f.is_file())
            results["hikvision_dav_xor16"] = {"ok": ok, "detail": "XOR-16 SWKH verified" if ok else (p.stdout + p.stderr)[:200]}
        except Exception as exc:
            results["hikvision_dav_xor16"] = {"ok": False, "detail": str(exc)}

        # 5. Dahua DH->PK + Zip Slip guard via dahua_unpack.py
        try:
            zbuf = td / "dahua_raw.zip"
            with zipfile.ZipFile(zbuf, "w") as zf:
                zf.writestr("Install", b'{"Commands":[]}')
                zf.writestr("../evil_escape.txt", b"blocked")
            dh_bytes = b"DH" + zbuf.read_bytes()[2:]
            dh_file = td / "General_Test.bin"
            dh_file.write_bytes(dh_bytes)
            out_d = td / "dahua_out"
            p = subprocess.run([py, str(TOOLS_DIR / "dahua_unpack.py"), "-i", str(dh_file), "-o", str(out_d), "--json"], capture_output=True, text=True, env=env, timeout=15)
            escaped = (td / "evil_escape.txt").exists()
            ok = p.returncode == 0 and (out_d / "Install").is_file() and not escaped
            results["dahua_dh_zip_and_zipslip"] = {"ok": ok, "detail": "DH->PK + Zip Slip blocked" if ok else (p.stdout + p.stderr)[:200]}
        except Exception as exc:
            results["dahua_dh_zip_and_zipslip"] = {"ok": False, "detail": str(exc)}

        # 6. QNAP PC1 roundtrip via qnap_decrypt.py
        try:
            sys.path.insert(0, str(TOOLS_DIR))
            import qnap_decrypt

            plain = b"\x1f\x8b\x08\x00" + b"QNAP_TEST_PAYLOAD" * 4
            enc = qnap_decrypt.QnapPC1("QNAPNASVERSION4").encrypt_bytes(plain)
            footer = struct.pack("<6sI16s16s16s16s", b"icpnas", len(enc), b"QNAPNASVERSION4", b"5.0.0", b"20260101", b"0001")
            in_f = td / "qnap_test.img"
            out_f = td / "qnap_test.dec"
            in_f.write_bytes(enc + footer)
            p = subprocess.run([py, str(TOOLS_DIR / "qnap_decrypt.py"), "-i", str(in_f), "-o", str(out_f), "--json"], capture_output=True, text=True, env=env, timeout=15)
            ok = p.returncode == 0 and out_f.is_file() and out_f.read_bytes() == plain
            results["qnap_pc1_roundtrip"] = {"ok": ok, "detail": "QNAP PC1 cipher verified" if ok else (p.stdout + p.stderr)[:200]}
        except Exception as exc:
            results["qnap_pc1_roundtrip"] = {"ok": False, "detail": str(exc)}

        # 7. TP-Link conf.bin DES-ECB + zlib via tplink_config_decrypt.py
        try:
            from Crypto.Cipher import DES

            xml = b"<DslCpeConfig><Admin>test</Admin></DslCpeConfig>"
            comp = zlib.compress(xml)
            pad_len = (8 - len(comp) % 8) % 8
            ct = DES.new(bytes.fromhex("478DA50BF9E3D2CF"), DES.MODE_ECB).encrypt(comp + b"\x00" * pad_len)
            in_f = td / "conf.bin"
            out_f = td / "conf.xml"
            in_f.write_bytes(ct)
            p = subprocess.run([py, str(TOOLS_DIR / "tplink_config_decrypt.py"), "-i", str(in_f), "-o", str(out_f), "--json"], capture_output=True, text=True, env=env, timeout=15)
            ok = p.returncode == 0 and out_f.is_file() and b"<DslCpeConfig>" in out_f.read_bytes()
            results["tplink_conf_des_roundtrip"] = {"ok": ok, "detail": "DES-ECB + zlib verified" if ok else (p.stdout + p.stderr)[:200]}
        except Exception as exc:
            results["tplink_conf_des_roundtrip"] = {"ok": False, "detail": str(exc)}

        # 8. Buffalo buffalo-enc roundtrip
        buffalo_bin = resolve_bin("buffalo-enc")
        if buffalo_bin:
            plain_f = td / "buf_plain.bin"
            enc_f = td / "buf_enc.bin"
            dec_f = td / "buf_dec.bin"
            payload = b"BUFFALO_TEST_FIRMWARE_PAYLOAD_1234567890" * 8
            plain_f.write_bytes(payload)
            p1 = subprocess.run([buffalo_bin, "-p", "WZR-HP-G300NH", "-v", "1.00", "-i", str(plain_f), "-o", str(enc_f)], capture_output=True, text=True, env=env, timeout=15)
            p2 = subprocess.run([buffalo_bin, "-d", "-i", str(enc_f), "-o", str(dec_f)], capture_output=True, text=True, env=env, timeout=15)
            ok = p1.returncode == 0 and p2.returncode == 0 and dec_f.is_file() and dec_f.read_bytes() == payload
            results["buffalo_enc_roundtrip"] = {"ok": ok, "detail": "buffalo-enc encrypt+decrypt verified" if ok else (p1.stderr + p2.stderr)[:200]}

    return results


def build_inventory() -> Dict[str, Any]:
    py = str(VENV_PY) if VENV_PY.is_file() else sys.executable

    binary_specs = [
        # Core recursive extractors
        ("unblob", "extractor", "Generic", ["--version"], "unblob --depth 3 -e {outdir} {input}"),
        ("binwalk", "extractor", "Generic", ["--help"], "binwalk -e -M -C {outdir} {input}"),
        ("sasquatch", "extractor", "Generic / SquashFS", ["-version"], "sasquatch -d {outdir} {input}"),
        ("sasquatch-v4be", "extractor", "Generic / SquashFS BE", ["-version"], "sasquatch-v4be -d {outdir} {input}"),
        ("unsquashfs", "extractor", "Generic / SquashFS", ["-version"], "unsquashfs -d {outdir} {input}"),
        ("ubireader_extract_files", "extractor", "Generic / UBI", ["--help"], "ubireader_extract_files -o {outdir} {input}"),
        ("ubireader_extract_images", "extractor", "Generic / UBI", ["--help"], "ubireader_extract_images -o {outdir} {input}"),
        ("ubireader_display_info", "analyzer", "Generic / UBI", ["--help"], "ubireader_display_info {input}"),
        ("jefferson", "extractor", "Generic / JFFS2", ["--help"], "jefferson -d {outdir} {input}"),
        ("7z", "extractor", "Generic / Archive", ["--help"], "7z x -y -o{outdir} {input}"),
        ("lz4", "extractor", "Generic / LZ4", ["--version"], "lz4 -d -f {input} {output}"),
        ("zstd", "extractor", "Generic / ZSTD", ["--version"], "zstd -d -f {input} -o {output}"),
        ("lzip", "extractor", "Generic / LZIP", ["--version"], "lzip -d -k {input}"),
        ("lziprecover", "extractor", "Generic / LZIP", ["--version"], "lziprecover -d {input}"),
        ("lzop", "extractor", "Generic / LZO", ["--version"], "lzop -d {input}"),
        ("unar", "extractor", "Generic / Archive", ["--version"], "unar -o {outdir} {input}"),
        ("cpio", "extractor", "Generic / CPIO", ["--version"], "cpio -idmv --no-absolute-filenames"),
        ("dumpimage", "extractor", "U-Boot / FIT", ["-V"], "dumpimage -l {input}"),
        ("mkimage", "analyzer", "U-Boot", ["-V"], "mkimage -l {input}"),
        ("dtc", "analyzer", "Device Tree", ["--version"], "dtc -I dtb -O dts {input}"),
        ("debugfs", "extractor", "Generic / extFS", ["-V"], "debugfs -R 'rdump / {outdir}' {input}"),
        ("fsck.erofs", "extractor", "Android / EROFS", ["--help"], "fsck.erofs --extract={outdir} {input}"),
        ("simg2img", "extractor", "Android / Sparse", [], "simg2img {input} {output}"),
        ("partclone.restore", "extractor", "Generic / Partclone", ["-v"], "partclone.restore -s {input} -o {output}"),
        ("cabextract", "extractor", "Generic / CAB", ["--version"], "cabextract -d {outdir} {input}"),
        ("cramfsswap", "extractor", "Generic / CramFS", [], "cramfsswap {input} {output}"),
        ("lha", "extractor", "Generic / LHA", [], "lha xw={outdir} {input}"),
        ("unrar-free", "extractor", "Generic / RAR", ["--version"], "unrar-free -x {input} {outdir}"),
        # Static binary & crypto utilities
        ("file", "analyzer", "Generic", ["--version"], "file -b {input}"),
        ("strings", "analyzer", "Generic", ["--version"], "strings -n 6 {input}"),
        ("readelf", "analyzer", "Generic / ELF", ["--version"], "readelf -h {input}"),
        ("openssl", "crypto", "Generic", ["version"], "openssl enc -d -aes-128-cbc -in {input} -out {output}"),
        # Compiled OpenWrt firmware-utils & vendor C binaries
        ("buffalo-enc", "decryptor", "Buffalo", ["-h"], "buffalo-enc -d -i {input} -o {output}"),
        ("buffalo-tag", "analyzer", "Buffalo", ["-h"], "buffalo-tag -h"),
        ("tplink-safeloader", "decryptor", "TP-Link", ["-h"], "tplink-safeloader -z {input} -o {output}"),
        ("mktplinkfw", "analyzer", "TP-Link", ["-h"], "mktplinkfw -i {input}"),
        ("mktplinkfw2", "analyzer", "TP-Link", ["-h"], "mktplinkfw2 -i {input}"),
        ("asustrx", "analyzer", "ASUS", [], "asustrx -i {input}"),
        ("otrx", "decryptor", "ASUS / Broadcom TRX", [], "otrx extract {input}"),
        ("trx", "analyzer", "ASUS / Broadcom TRX", [], "trx"),
        ("mkchkimg", "analyzer", "Netgear", ["-h"], "mkchkimg -h"),
        ("zytrx", "analyzer", "ZyXEL", [], "zytrx"),
        ("zyimage", "analyzer", "ZyXEL", [], "zyimage"),
        ("dlink-sge-image", "decryptor", "D-Link SGE", ["-h"], "dlink-sge-image -h"),
        ("mkdlinkfw", "analyzer", "D-Link", ["-h"], "mkdlinkfw -h"),
        ("dlink-imgdecrypt", "decryptor", "D-Link SHRS", [], "dlink-imgdecrypt {input}"),
    ]

    tools: Dict[str, Dict[str, Any]] = {}
    for name, category, vendor, vargs, cmd_tpl in binary_specs:
        path = resolve_bin(name)
        if not path:
            tools[name] = {
                "name": name,
                "category": category,
                "vendor": vendor,
                "path": None,
                "version": None,
                "status": "missing",
                "command": cmd_tpl,
            }
            continue
        ok, ver = probe_version([path] + vargs) if vargs else (True, "binary present (no --version flag)")
        if not vargs:
            # Verify ELF binary is executable by running without args
            try:
                p = subprocess.run([path], capture_output=True, text=True, timeout=5, env=build_env())
                out = ((p.stdout or "") + "\n" + (p.stderr or "")).strip().splitlines()
                ver = out[0][:160] if out else f"executable (exit={p.returncode})"
                ok = True
            except Exception as exc:
                ok = False
                ver = str(exc)
        tools[name] = {
            "name": name,
            "category": category,
            "vendor": vendor,
            "description": f"{vendor} {category} ({name})",
            "path": path,
            "version": ver,
            "status": "available" if ok else "error",
            "command": cmd_tpl,
        }

    # Tracked CLI wrappers and cloned Python vendor decryptors
    script_specs = [
        ("dlink_decrypt", "decryptor", "D-Link", TOOLS_DIR / "dlink_decrypt.py", f"{py} {TOOLS_DIR / 'dlink_decrypt.py'} -i {{input}} -o {{output}} --json"),
        ("buffalo_decrypt", "decryptor", "Buffalo", TOOLS_DIR / "buffalo_decrypt.py", f"{py} {TOOLS_DIR / 'buffalo_decrypt.py'} -i {{input}} -o {{output}} --json"),
        ("draytek_decrypt", "decryptor", "DrayTek", TOOLS_DIR / "draytek_decrypt.py", f"{py} {TOOLS_DIR / 'draytek_decrypt.py'} -i {{input}} -o {{outdir}} --json"),
        ("hikvision_decrypt", "decryptor", "Hikvision", TOOLS_DIR / "hikvision_decrypt.py", f"{py} {TOOLS_DIR / 'hikvision_decrypt.py'} -i {{input}} -o {{outdir}} --json"),
        ("dahua_unpack", "decryptor", "Dahua", TOOLS_DIR / "dahua_unpack.py", f"{py} {TOOLS_DIR / 'dahua_unpack.py'} -i {{input}} -o {{outdir}} --json"),
        ("qnap_decrypt", "decryptor", "QNAP", TOOLS_DIR / "qnap_decrypt.py", f"{py} {TOOLS_DIR / 'qnap_decrypt.py'} -i {{input}} -o {{output}} --json"),
        ("zte_config_decrypt", "config_decryptor", "ZTE", TOOLS_DIR / "zte_config_decrypt.py", f"{py} {TOOLS_DIR / 'zte_config_decrypt.py'} -i {{input}} -o {{output}} --json"),
        ("tplink_config_decrypt", "config_decryptor", "TP-Link", TOOLS_DIR / "tplink_config_decrypt.py", f"{py} {TOOLS_DIR / 'tplink_config_decrypt.py'} -i {{input}} -o {{output}} --json"),
        ("unitree_decrypt", "decryptor", "Unitree", TOOLS_DIR / "unitree_decrypt.py", f"{py} {TOOLS_DIR / 'unitree_decrypt.py'} -i {{input}} -o {{outdir}} --json"),
        ("dlink-dec.py", "decryptor", "D-Link", TOOLS_SRC / "dlink-decrypt" / "dlink-dec.py", f"{py} {TOOLS_SRC / 'dlink-decrypt' / 'dlink-dec.py'} -i {{input}} -o {{output}} -m dec"),
        ("UniTEABag.py", "decryptor", "Unitree", TOOLS_SRC / "UniTEABag" / "UniTEABag.py", f"{py} {TOOLS_SRC / 'UniTEABag' / 'UniTEABag.py'} -d -i {{input}} -o {{output}} -x"),
        ("tpconf_bin_xml.py", "config_decryptor", "TP-Link", TOOLS_SRC / "tpconf_bin_xml" / "tpconf_bin_xml.py", f"{py} {TOOLS_SRC / 'tpconf_bin_xml' / 'tpconf_bin_xml.py'} {{input}} {{output}}"),
        ("synodecrypt.py", "decryptor", "Synology", TOOLS_SRC / "synodecrypt" / "synodecrypt.py", f"{py} {TOOLS_SRC / 'synodecrypt' / 'synodecrypt.py'} -o {{output}} {{input}}"),
        ("zyxel_decrypter.py", "config_decryptor", "ZyXEL", TOOLS_SRC / "zyxel_password_decrypter" / "zyxel_decrypter.py", f"{py} {TOOLS_SRC / 'zyxel_password_decrypter' / 'zyxel_decrypter.py'} --in {{input}}"),
        ("forticrack_v8.py", "decryptor", "Fortinet FortiOS", TOOLS_SRC / "forticrack_v8" / "forticrack_v8.py", f"{py} {TOOLS_SRC / 'forticrack_v8' / 'forticrack_v8.py'} {{input}} FGT"),
        ("dji_imah_fwsig.py", "decryptor", "DJI", TOOLS_SRC / "dji-firmware-tools" / "dji_imah_fwsig.py", f"{py} {TOOLS_SRC / 'dji-firmware-tools' / 'dji_imah_fwsig.py'} -u -i {{input}}"),
        ("dji_xv4_fwcon.py", "decryptor", "DJI", TOOLS_SRC / "dji-firmware-tools" / "dji_xv4_fwcon.py", f"{py} {TOOLS_SRC / 'dji-firmware-tools' / 'dji_xv4_fwcon.py'} -x -p {{input}}"),
    ]

    for name, category, vendor, script_path, cmd_tpl in script_specs:
        if not script_path.is_file():
            tools[name] = {
                "name": name,
                "category": category,
                "vendor": vendor,
                "path": None,
                "version": None,
                "status": "missing",
                "command": cmd_tpl,
            }
            continue
        ok, ver = probe_version([py, str(script_path), "--help"])
        tools[name] = {
            "name": name,
            "category": category,
            "vendor": vendor,
            "description": f"{vendor} {category} ({name})",
            "path": str(script_path),
            "version": ver,
            "status": "available" if ok else "error",
            "command": cmd_tpl,
        }

    # Python libraries in .venv
    py_libs: Dict[str, Dict[str, Any]] = {}
    for mod in (
        "unblob",
        "hiktools",
        "zcu",
        "draytek_arsenal",
        "cryptography",
        "Crypto",
        "elftools",
        "magic",
        "pyzipper",
        "lief",
        "lz4",
        "zstandard",
        "lzo",
        "pysodium",
        "fastapi",
        "uvicorn",
        "sse_starlette",
    ):
        p = subprocess.run(
            [py, "-c", f"import {mod}; print(getattr({mod}, '__version__', 'installed'))"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        py_libs[mod] = {
            "available": p.returncode == 0,
            "version": p.stdout.strip() if p.returncode == 0 else None,
        }

    smoke_tests = run_functional_smoke_tests()

    avail_count = sum(1 for t in tools.values() if t["status"] == "available")
    smoke_pass = sum(1 for s in smoke_tests.values() if s.get("ok"))

    inventory = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "repo_root": str(REPO_ROOT),
        "venv_python": py,
        "venv_bin": str(VENV_BIN),
        "tools_bin": str(TOOLS_BIN),
        "summary": {
            "tools_total": len(tools),
            "tools_available": avail_count,
            "tools_missing": len(tools) - avail_count,
            "python_libs_total": len(py_libs),
            "python_libs_available": sum(1 for v in py_libs.values() if v["available"]),
            "smoke_tests_passed": smoke_pass,
            "smoke_tests_total": len(smoke_tests),
        },
        "tools": tools,
        "python_libraries": py_libs,
        "smoke_tests": smoke_tests,
    }
    return inventory


def main() -> int:
    inv = build_inventory()
    INVENTORY_PATH.write_text(json.dumps(inv, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    s = inv["summary"]
    print(
        f"[+] Wrote {INVENTORY_PATH}: "
        f"tools={s['tools_available']}/{s['tools_total']}, "
        f"py_libs={s['python_libs_available']}/{s['python_libs_total']}, "
        f"smoke_tests={s['smoke_tests_passed']}/{s['smoke_tests_total']}"
    )
    missing = [k for k, v in inv["tools"].items() if v["status"] != "available"]
    if missing:
        print(f"[!] Non-available tools: {missing}")
    failed_smoke = {k: v for k, v in inv["smoke_tests"].items() if not v.get("ok")}
    if failed_smoke:
        print(f"[!] Failed smoke tests: {json.dumps(failed_smoke, indent=2)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
