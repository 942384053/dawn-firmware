from __future__ import annotations

from typing import Any

from ..database import utc_now_iso


INTERESTING_PATTERNS = (
    "etc/passwd",
    "etc/shadow",
    "etc/init.d/",
    "etc/rc",
    "etc/config/",
    "etc/dropbear",
    "etc/ssh",
    "httpd",
    "uhttpd",
    "lighttpd",
    "nginx",
    "boa",
    "goahead",
    "mini_httpd",
    "busybox",
    "nvram",
    ".pem",
    ".key",
    ".crt",
    ".conf",
    ".cfg",
)


def build_mcp_report(task_detail: dict[str, Any], file_entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Produce a token-efficient, structured JSON report for AI Agents & MCP integration."""
    entropy = task_detail.get("entropy") or {}
    high_entropy_regions = [
        {
            "start_hex": r["start_hex"],
            "end_hex": r["end_hex"],
            "size": r["end_offset"] - r["start_offset"],
            "mean_entropy": r["mean_entropy"],
            "classification": r["classification"],
        }
        for r in entropy.get("regions", [])
        if r.get("classification") == "encrypted"
    ]

    elfs = [e for e in file_entries if e.get("is_elf")]
    elfs.sort(key=lambda e: e.get("size", 0), reverse=True)
    key_binaries = [
        {
            "path": e["path"],
            "size": e["size"],
            "arch": e.get("elf_arch"),
            "type": e.get("elf_type"),
            "sha256_short": e.get("sha256_short"),
        }
        for e in elfs[:25]
    ]

    interesting_files: list[dict[str, Any]] = []
    for e in file_entries:
        if e.get("is_dir"):
            continue
        p_low = e["path"].lower()
        if any(pat in p_low for pat in INTERESTING_PATTERNS) or e.get("category") == "crypto":
            interesting_files.append(
                {
                    "path": e["path"],
                    "category": e["category"],
                    "size": e["size"],
                }
            )
            if len(interesting_files) >= 40:
                break

    next_steps: list[str] = []
    dec_status = task_detail.get("decryption_status")
    if dec_status == "encrypted_unknown":
        next_steps.append(
            "High-entropy unknown encryption detected: inspect header bytes and search prior-generation plaintext firmware for decryption binary/key (e.g., imgdecrypt/decry_firm)."
        )
        if high_entropy_regions:
            r0 = high_entropy_regions[0]
            next_steps.append(
                f"Primary encrypted payload spans {r0['start_hex']}..{r0['end_hex']} ({r0['size']:,} bytes, entropy {r0['mean_entropy']:.2f})."
            )
    elif task_detail.get("extracted_files_count", 0) > 0:
        if interesting_files:
            next_steps.append(f"Review {len(interesting_files)} high-interest config/init/crypto files via /api/tasks/{task_detail['id']}/files/preview.")
        if key_binaries:
            next_steps.append(f"Inspect primary {task_detail.get('detected_arch') or 'ELF'} executables (e.g., {key_binaries[0]['path']}).")
    else:
        next_steps.append("No filesystem extracted; review signature hits and consider custom vendor header offset or NAND OOB stripping.")

    return {
        "schema_version": "1.0",
        "generated_at": utc_now_iso(),
        "task": {
            "id": task_detail["id"],
            "filename": task_detail["filename"],
            "size": task_detail["size"],
            "md5": task_detail["md5"],
            "sha256": task_detail["sha256"],
            "status": task_detail["status"],
            "duration_ms": task_detail.get("duration_ms"),
        },
        "classification": {
            "vendor": task_detail.get("detected_vendor"),
            "format": task_detail.get("detected_format"),
            "file_magic": task_detail.get("file_magic"),
            "primary_arch": task_detail.get("detected_arch"),
            "architectures": task_detail.get("architectures", []),
            "decryption_status": dec_status,
            "decryption_summary": task_detail.get("decryption_summary"),
            "decryptor_used": task_detail.get("decryptor_used"),
        },
        "entropy_summary": {
            "min": entropy.get("min", 0.0),
            "max": entropy.get("max", 0.0),
            "mean": entropy.get("mean", 0.0),
            "overall_class": entropy.get("overall_class", "plaintext"),
            "high_entropy_regions": high_entropy_regions[:10],
        },
        "signature_hits": task_detail.get("signatures", [])[:20],
        "decryption_trace": [
            {
                "step": s["step_index"],
                "stage": s["stage"],
                "plugin_id": s["plugin_id"],
                "status": s["status"],
                "summary": s["summary"],
                "duration_ms": s["duration_ms"],
            }
            for s in task_detail.get("pipeline", [])
        ],
        "filesystem_summary": {
            "total_files": task_detail.get("extracted_files_count", 0),
            "total_dirs": task_detail.get("extracted_dirs_count", 0),
            "total_size": task_detail.get("extracted_size", 0),
            "elf_count": task_detail.get("elf_count", 0),
            "filesystem_count": task_detail.get("filesystem_count", 0),
            "key_binaries": key_binaries,
            "interesting_files": interesting_files,
        },
        "suggested_next_steps": next_steps,
    }
