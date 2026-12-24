from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from .config import PROJECT_ROOT, TOOL_INVENTORY_PATH, TOOLS_DIR, VENV_BIN_DIR


@dataclass
class ToolInfo:
    id: str
    name: str
    description: str
    path: Optional[str] = None
    version: Optional[str] = None
    available: bool = False
    category: str = "extractor"
    command_template: Optional[str] = None


CORE_TOOLS: list[tuple[str, str, str, list[str]]] = [
    ("unblob", "unblob", "Universal recursive firmware & archive extractor", ["unblob"]),
    ("binwalk", "binwalk", "Firmware signature scanner and extractor", ["binwalk"]),
    ("sasquatch", "sasquatch", "Non-standard SquashFS filesystem extractor", ["sasquatch"]),
    ("unsquashfs", "unsquashfs", "Standard SquashFS filesystem extractor", ["unsquashfs"]),
    (
        "ubi_reader",
        "ubireader_extract_files",
        "UBI / UBIFS firmware image extractor",
        ["ubireader_extract_files", "ubireader_extract_images"],
    ),
    ("jefferson", "jefferson", "JFFS2 filesystem extractor", ["jefferson"]),
    ("7z", "7z", "7-Zip multi-format archive & filesystem extractor", ["7z", "7zz"]),
    ("lz4", "lz4", "LZ4 high-speed compression decompressor", ["lz4", "unlz4"]),
    ("openssl", "openssl", "OpenSSL symmetric/asymmetric cipher CLI", ["openssl"]),
    ("readelf", "readelf", "ELF binary header & architecture analyzer", ["readelf"]),
    ("file", "file", "libmagic file type identifier", ["file"]),
    ("cpio", "cpio", "CPIO archive extractor", ["cpio"]),
    ("dumpimage", "dumpimage", "U-Boot uImage / FIT image extractor", ["dumpimage"]),
    ("dtc", "dtc", "Device Tree Compiler / DTB parser", ["dtc"]),
    ("dlink_decrypt", "dlink-decrypt", "D-Link SHRS / encrpted_img firmware decryptor", ["dlink-decrypt", "dlink_decrypt.py"]),
    ("buffalo_enc", "buffalo-enc", "Buffalo firmware decryptor", ["buffalo-enc", "buffalo_enc"]),
    ("draytek_decrypt", "draytek-decrypt", "DrayTek Vigor ChaCha20 & legacy firmware decryptor", ["draytools", "draytek_decrypt.py"]),
    ("tplink_safeloader", "tplink-safeloader", "TP-Link SafeLoader parser", ["tplink-safeloader"]),
    ("hikvision_decrypt", "hikvision-decrypt", "Hikvision digicap.dav unpacker/decryptor", ["hikpack", "hikvision_decrypt.py"]),
    ("dahua_unpack", "dahua-unpack", "Dahua firmware unpacker", ["dahua-unpack", "dahua_unpack.py"]),
    ("qnap_decrypt", "qnap-qts-fw-cryptor", "QNAP PC1 firmware decryptor", ["qnap-qts-fw-cryptor", "qnap_decrypt.py"]),
    ("dji_tools", "dji_imah_fwsig.py", "DJI IM*H firmware parser/decryptor", ["dji_imah_fwsig.py"]),
    ("forticrack", "forticrack", "FortiOS firmware decryptor", ["forticrack", "forticrack_v8.py"]),
    ("synodecrypt", "synodecrypt.py", "Synology PAT/SPK decryptor", ["synodecrypt.py"]),
    ("unitree_decrypt", "UniTEABag", "Unitree .upk TEA firmware decryptor", ["UniTEABag", "unitree_decrypt.py"]),
    ("zte_config", "zte-config-decrypt", "ZTE router config.bin decryptor", ["zcu-decode", "zte_config_decrypt.py"]),
    ("tplink_config", "tplink-config-decrypt", "TP-Link router conf.bin decryptor", ["tplink-config-decrypt", "tplink_config_decrypt.py"]),
]


class ToolRegistry:
    def __init__(self) -> None:
        self._cache: dict[str, ToolInfo] = {}
        self._inventory_raw: dict[str, Any] = {}
        self.refresh()

    def _build_search_path(self) -> str:
        extra_dirs = [
            str(VENV_BIN_DIR),
            str(TOOLS_DIR / "bin"),
            str(TOOLS_DIR),
            "/usr/local/bin",
            "/usr/bin",
            "/bin",
        ]
        existing = os.environ.get("PATH", "")
        parts = [d for d in extra_dirs if Path(d).exists()]
        if existing:
            parts.append(existing)
        return os.pathsep.join(parts)

    def _find_executable(self, candidates: list[str]) -> Optional[str]:
        search_path = self._build_search_path()
        for name in candidates:
            # Direct check inside tools/ subdirs
            direct = TOOLS_DIR / name
            if direct.is_file() and (os.access(direct, os.X_OK) or direct.suffix == ".py"):
                return str(direct)
            bin_direct = TOOLS_DIR / "bin" / name
            if bin_direct.is_file() and (os.access(bin_direct, os.X_OK) or bin_direct.suffix == ".py"):
                return str(bin_direct)
            found = shutil.which(name, path=search_path)
            if found:
                return found
        return None

    def _probe_version(self, exe_path: str) -> Optional[str]:
        if exe_path.endswith(".py"):
            return "python-script"
        for flag in ("--version", "-V", "-v"):
            try:
                proc = subprocess.run(
                    [exe_path, flag],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                )
                out = (proc.stdout or proc.stderr or "").strip()
                if out:
                    first_line = out.splitlines()[0].strip()
                    if len(first_line) > 80:
                        first_line = first_line[:80] + "..."
                    return first_line
            except Exception:
                continue
        return None

    def refresh(self) -> None:
        self._inventory_raw = {}
        if TOOL_INVENTORY_PATH.is_file():
            try:
                self._inventory_raw = json.loads(TOOL_INVENTORY_PATH.read_text(encoding="utf-8"))
            except Exception:
                self._inventory_raw = {}

        # Normalize inventory entries from toolsmith's tool_inventory.json (supports list or dict formats)
        inv_map: dict[str, dict[str, Any]] = {}
        if isinstance(self._inventory_raw, dict):
            tools_node = self._inventory_raw.get("tools", self._inventory_raw)
            if isinstance(tools_node, dict):
                for k, v in tools_node.items():
                    if isinstance(v, dict):
                        inv_map[k.lower()] = v
            elif isinstance(tools_node, list):
                for item in tools_node:
                    if isinstance(item, dict):
                        key = str(item.get("id") or item.get("name") or "").lower()
                        if key:
                            inv_map[key] = item

        new_cache: dict[str, ToolInfo] = {}
        alias_map = {
            "ubi_reader": "ubireader_extract_files",
            "buffalo_enc": "buffalo-enc",
            "tplink_safeloader": "tplink-safeloader",
            "dji_tools": "dji_imah_fwsig.py",
            "forticrack": "forticrack_v8.py",
            "synodecrypt": "synodecrypt.py",
            "zte_config": "zte_config_decrypt",
            "tplink_config": "tplink_config_decrypt",
        }
        for tool_id, name, desc, candidates in CORE_TOOLS:
            inv_entry = (
                inv_map.get(tool_id.lower())
                or inv_map.get(name.lower())
                or inv_map.get(alias_map.get(tool_id, "").lower())
            )
            exe_path: Optional[str] = None
            version: Optional[str] = None
            cmd_tmpl: Optional[str] = None

            if inv_entry:
                p = inv_entry.get("path")
                if p and Path(p).exists():
                    exe_path = str(p)
                version = inv_entry.get("version")
                cmd_tmpl = inv_entry.get("command") or inv_entry.get("invocation")

            if not exe_path:
                exe_path = self._find_executable(candidates)

            available = bool(exe_path and Path(exe_path).exists())
            if available and not version and exe_path:
                version = self._probe_version(exe_path)

            category = "extractor" if tool_id in {
                "unblob", "binwalk", "sasquatch", "unsquashfs", "ubi_reader",
                "jefferson", "7z", "lz4", "cpio", "dumpimage", "dtc",
            } else ("utility" if tool_id in {"openssl", "readelf", "file"} else "decryptor")

            new_cache[tool_id] = ToolInfo(
                id=tool_id,
                name=name,
                description=desc,
                path=exe_path,
                version=version,
                available=available,
                category=category,
                command_template=cmd_tmpl,
            )

        # Also incorporate any extra custom tools declared in tool_inventory.json
        for key, item in inv_map.items():
            if key not in new_cache:
                p = item.get("path")
                avail = bool(p and Path(p).exists()) or bool(item.get("status") in {"ok", "installed", "available", True})
                new_cache[key] = ToolInfo(
                    id=key,
                    name=str(item.get("name") or key),
                    description=str(item.get("description") or "External firmware tool"),
                    path=str(p) if p else None,
                    version=item.get("version"),
                    available=avail,
                    category=str(item.get("category") or "decryptor"),
                    command_template=item.get("command") or item.get("invocation"),
                )

        self._cache = new_cache

    def get(self, tool_id: str) -> Optional[ToolInfo]:
        return self._cache.get(tool_id)

    def get_path(self, tool_id: str) -> Optional[str]:
        t = self._cache.get(tool_id)
        if t and t.available and t.path:
            return t.path
        return None

    def get_python_executable(self) -> str:
        venv_py = VENV_BIN_DIR / "python3"
        if venv_py.is_file():
            return str(venv_py)
        return shutil.which("python3") or "python3"

    def get_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["PATH"] = self._build_search_path()
        return env

    def list_extractors(self) -> list[dict[str, Any]]:
        out = []
        for t in self._cache.values():
            if t.category in {"extractor", "utility"}:
                out.append(
                    {
                        "id": t.id,
                        "name": t.name,
                        "description": t.description,
                        "path": t.path,
                        "version": t.version,
                        "available": t.available,
                        "category": t.category,
                    }
                )
        return out

    def list_all(self) -> list[dict[str, Any]]:
        return [
            {
                "id": t.id,
                "name": t.name,
                "description": t.description,
                "path": t.path,
                "version": t.version,
                "available": t.available,
                "category": t.category,
            }
            for t in self._cache.values()
        ]

    def summary_counts(self) -> tuple[int, int]:
        avail = sum(1 for t in self._cache.values() if t.available)
        return avail, len(self._cache)


tool_registry = ToolRegistry()
