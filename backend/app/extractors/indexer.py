from __future__ import annotations

import hashlib
import os
import stat
from collections import Counter
from pathlib import Path
from typing import Any, Optional

from ..analyzers.elf_scanner import categorize_file, inspect_elf


def index_extracted_directory(extracted_root: Path) -> dict[str, Any]:
    """
    Walk `extracted_root` safely (never following symlinks) and return a flat index list
    plus summary metrics (counts, ELF architectures, interesting files).
    """
    if not extracted_root.exists():
        return {
            "entries": [],
            "files_count": 0,
            "dirs_count": 0,
            "total_size": 0,
            "elf_count": 0,
            "architectures": [],
        }

    root_real = extracted_root.resolve()
    entries: list[dict[str, Any]] = []
    files_count = 0
    dirs_count = 0
    total_size = 0
    elf_count = 0
    arch_counter: Counter[str] = Counter()

    for dirpath, dirnames, filenames in os.walk(root_real, topdown=True, followlinks=False):
        dp = Path(dirpath)
        dirnames.sort()
        filenames.sort()

        safe_next_dirs: list[str] = []
        for d in dirnames:
            full = dp / d
            rel = str(full.relative_to(root_real)).replace("\\", "/")
            if full.is_symlink():
                target = os.readlink(full)
                entries.append(
                    {
                        "path": rel,
                        "name": d,
                        "is_dir": False,
                        "is_symlink": True,
                        "symlink_target": target,
                        "size": 0,
                        "mime_type": "inode/symlink",
                        "category": "symlink",
                        "is_elf": False,
                        "elf_arch": None,
                        "elf_bits": None,
                        "elf_endian": None,
                        "elf_type": None,
                        "sha256_short": None,
                    }
                )
                continue
            dirs_count += 1
            safe_next_dirs.append(d)
            entries.append(
                {
                    "path": rel,
                    "name": d,
                    "is_dir": True,
                    "is_symlink": False,
                    "symlink_target": None,
                    "size": 0,
                    "mime_type": "inode/directory",
                    "category": "directory",
                    "is_elf": False,
                    "elf_arch": None,
                    "elf_bits": None,
                    "elf_endian": None,
                    "elf_type": None,
                    "sha256_short": None,
                }
            )
        dirnames[:] = safe_next_dirs

        for fn in filenames:
            full = dp / fn
            rel = str(full.relative_to(root_real)).replace("\\", "/")
            try:
                st = os.lstat(full)
            except OSError:
                continue

            if stat.S_ISLNK(st.st_mode):
                target = os.readlink(full)
                entries.append(
                    {
                        "path": rel,
                        "name": fn,
                        "is_dir": False,
                        "is_symlink": True,
                        "symlink_target": target,
                        "size": 0,
                        "mime_type": "inode/symlink",
                        "category": "symlink",
                        "is_elf": False,
                        "elf_arch": None,
                        "elf_bits": None,
                        "elf_endian": None,
                        "elf_type": None,
                        "sha256_short": None,
                    }
                )
                continue

            if not stat.S_ISREG(st.st_mode):
                continue

            files_count += 1
            sz = st.st_size
            total_size += sz
            elf_info = inspect_elf(full)
            category, mime_type = categorize_file(full, False, False, elf_info)

            sha_short: Optional[str] = None
            if elf_info:
                elf_count += 1
                arch_counter[elf_info["elf_arch"]] += 1
                # Compute quick short hash for ELF binaries (up to 8 MiB)
                if sz <= 8 * 1024 * 1024:
                    try:
                        h = hashlib.sha256()
                        with open(full, "rb") as f:
                            for chunk in iter(lambda: f.read(65536), b""):
                                h.update(chunk)
                        sha_short = h.hexdigest()[:12]
                    except OSError:
                        pass

            entries.append(
                {
                    "path": rel,
                    "name": fn,
                    "is_dir": False,
                    "is_symlink": False,
                    "symlink_target": None,
                    "size": sz,
                    "mime_type": mime_type,
                    "category": category,
                    "is_elf": bool(elf_info),
                    "elf_arch": elf_info["elf_arch"] if elf_info else None,
                    "elf_bits": elf_info["elf_bits"] if elf_info else None,
                    "elf_endian": elf_info["elf_endian"] if elf_info else None,
                    "elf_type": elf_info["elf_type"] if elf_info else None,
                    "sha256_short": sha_short,
                }
            )

    architectures = [{"arch": a, "count": c} for a, c in arch_counter.most_common()]
    return {
        "entries": entries,
        "files_count": files_count,
        "dirs_count": dirs_count,
        "total_size": total_size,
        "elf_count": elf_count,
        "architectures": architectures,
    }


def filter_and_build_tree(
    entries: list[dict[str, Any]],
    q: Optional[str] = None,
    category: str = "all",
    arch: Optional[str] = None,
    view: str = "tree",
    max_nodes: int = 5000,
) -> dict[str, Any]:
    """Filter flat file entries and optionally reconstruct a nested directory tree."""
    q_low = q.strip().lower() if q else ""
    arch_low = arch.strip().lower() if arch else ""
    filtering = bool(q_low or (category and category != "all") or arch_low)

    matched_files: list[dict[str, Any]] = []
    dir_map: dict[str, dict[str, Any]] = {}

    for e in entries:
        if e["is_dir"]:
            dir_map[e["path"]] = e
            continue
        if category and category != "all" and e["category"] != category:
            continue
        if arch_low and not (e.get("elf_arch") and arch_low in e["elf_arch"].lower()):
            continue
        if q_low and q_low not in e["path"].lower() and q_low not in e["name"].lower():
            continue
        matched_files.append(e)

    filtered_count = len(matched_files)
    truncated = filtered_count > max_nodes
    capped_files = matched_files[:max_nodes]

    if view == "flat":
        return {
            "filtered_count": filtered_count,
            "truncated": truncated,
            "tree": None,
            "items": capped_files,
        }

    # Build tree structure cleanly
    root_node: dict[str, Any] = {
        "path": "",
        "name": "/",
        "is_dir": True,
        "is_symlink": False,
        "symlink_target": None,
        "size": 0,
        "mime_type": "inode/directory",
        "category": "directory",
        "is_elf": False,
        "elf_arch": None,
        "elf_bits": None,
        "elf_endian": None,
        "elf_type": None,
        "sha256_short": None,
        "children": [],
    }
    node_by_path: dict[str, dict[str, Any]] = {"": root_node}

    def ensure_dir(path_str: str) -> dict[str, Any]:
        if path_str in node_by_path:
            return node_by_path[path_str]
        parent_path = path_str.rsplit("/", 1)[0] if "/" in path_str else ""
        parent_node = ensure_dir(parent_path)
        name = path_str.rsplit("/", 1)[-1]
        base = dir_map.get(path_str)
        node = dict(base) if base else {
            "path": path_str,
            "name": name,
            "is_dir": True,
            "is_symlink": False,
            "symlink_target": None,
            "size": 0,
            "mime_type": "inode/directory",
            "category": "directory",
            "is_elf": False,
            "elf_arch": None,
            "elf_bits": None,
            "elf_endian": None,
            "elf_type": None,
            "sha256_short": None,
        }
        node["children"] = []
        node_by_path[path_str] = node
        parent_node["children"].append(node)
        return node

    # If not filtering, include empty directories too (up to cap)
    if not filtering:
        for dp in list(dir_map.keys())[:max_nodes]:
            ensure_dir(dp)

    for fe in capped_files:
        parent_path = fe["path"].rsplit("/", 1)[0] if "/" in fe["path"] else ""
        parent_node = ensure_dir(parent_path)
        leaf = dict(fe)
        leaf["children"] = []
        parent_node["children"].append(leaf)

    # Sort directories first, then files alphabetically
    def sort_tree(node: dict[str, Any]) -> None:
        node["children"].sort(key=lambda c: (0 if c["is_dir"] else 1, c["name"].lower()))
        for ch in node["children"]:
            if ch["is_dir"]:
                sort_tree(ch)

    sort_tree(root_node)

    return {
        "filtered_count": filtered_count,
        "truncated": truncated,
        "tree": root_node,
        "items": capped_files if len(capped_files) <= 500 else [],
    }
