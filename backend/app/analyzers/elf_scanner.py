from __future__ import annotations

import mimetypes
import struct
from pathlib import Path
from typing import Any, Optional

ELF_MACHINE_MAP = {
    0x02: "SPARC",
    0x03: "x86 (32-bit)",
    0x08: "MIPS",
    0x14: "PowerPC (32-bit)",
    0x15: "PowerPC (64-bit)",
    0x28: "ARM (32-bit)",
    0x2A: "SuperH",
    0x3E: "x86-64",
    0xB7: "ARM64 (AArch64)",
    0xF3: "RISC-V",
    0x5E: "Xtensa",
    0xBD: "MicroBlaze",
    0x102: "LoongArch",
}

ELF_TYPE_MAP = {
    1: "REL",
    2: "EXEC",
    3: "DYN",
    4: "CORE",
}

SCRIPT_EXTENSIONS = {".sh", ".bash", ".ash", ".py", ".lua", ".pl", ".php", ".js", ".cgi", ".awk"}
CONFIG_EXTENSIONS = {".conf", ".cfg", ".ini", ".xml", ".json", ".yaml", ".yml", ".env", ".txt", ".properties", ".toml"}
ARCHIVE_EXTENSIONS = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".lz4", ".7z", ".cpio", ".sqsh", ".squashfs", ".ubi", ".jffs2", ".cramfs", ".img", ".bin"}
CRYPTO_EXTENSIONS = {".pem", ".crt", ".cer", ".key", ".der", ".p12", ".pfx", ".pub", ".jks", ".gpg", ".asc"}


def inspect_elf(file_path: Path) -> Optional[dict[str, Any]]:
    """Fast ELF header parser (zero subprocess overhead, works on any endianness/bitness)."""
    try:
        with open(file_path, "rb") as f:
            hdr = f.read(64)
    except OSError:
        return None

    if len(hdr) < 20 or hdr[:4] != b"\x7fELF":
        return None

    ei_class = hdr[4]  # 1 = 32-bit, 2 = 64-bit
    ei_data = hdr[5]  # 1 = LE, 2 = BE
    bits = 32 if ei_class == 1 else (64 if ei_class == 2 else None)
    endian_short = "LE" if ei_data == 1 else ("BE" if ei_data == 2 else "?")
    fmt = "<HH" if ei_data == 1 else ">HH"

    try:
        e_type, e_machine = struct.unpack_from(fmt, hdr, 16)
    except struct.error:
        return None

    base_arch = ELF_MACHINE_MAP.get(e_machine, f"ELF-Machine-0x{e_machine:x}")
    if "bit" not in base_arch and bits:
        arch_label = f"{base_arch} ({bits}-bit {endian_short})"
    else:
        arch_label = f"{base_arch} {endian_short}".strip()

    return {
        "is_elf": True,
        "elf_arch": arch_label,
        "elf_bits": bits,
        "elf_endian": endian_short,
        "elf_type": ELF_TYPE_MAP.get(e_type, f"TYPE-{e_type}"),
        "e_machine": e_machine,
    }


def categorize_file(
    file_path: Path,
    is_dir: bool,
    is_symlink: bool,
    elf_info: Optional[dict[str, Any]],
) -> tuple[str, str]:
    """Return (category, mime_type) for an extracted filesystem entry."""
    if is_dir:
        return "directory", "inode/directory"
    if is_symlink:
        return "symlink", "inode/symlink"
    if elf_info and elf_info.get("is_elf"):
        return "elf", "application/x-elf"

    name = file_path.name
    low = name.lower()
    suffix = file_path.suffix.lower()

    if suffix in CRYPTO_EXTENSIONS or any(k in low for k in ("id_rsa", "id_ed25519", "ca-cert", "privkey")):
        return "crypto", "application/x-x509-ca-cert"
    if suffix in ARCHIVE_EXTENSIONS:
        return "archive", mimetypes.guess_type(name)[0] or "application/octet-stream"
    if suffix in SCRIPT_EXTENSIONS:
        return "script", "text/x-script"
    if suffix in CONFIG_EXTENSIONS or low in {"passwd", "shadow", "group", "hosts", "fstab", "inittab", "profile", "rc.local", "rcs"}:
        return "config", "text/plain"

    # Quick shebang / text probe on small header
    try:
        with open(file_path, "rb") as f:
            head = f.read(64)
        if head.startswith(b"#!"):
            return "script", "text/x-shellscript"
        if head.startswith((b"-----BEGIN ", b"ssh-rsa ", b"ssh-ed25519 ")):
            return "crypto", "application/x-pem-file"
        if head.startswith((b"<?xml", b"{", b"[")) and b"\x00" not in head:
            return "config", "text/plain"
    except OSError:
        pass

    mime = mimetypes.guess_type(name)[0] or "application/octet-stream"
    if mime.startswith("text/"):
        return "config", mime
    return "other", mime
