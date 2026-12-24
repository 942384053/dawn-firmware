from __future__ import annotations

import mimetypes
from pathlib import Path
from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import FileResponse

from ..analyzers.elf_scanner import inspect_elf
from ..config import TASKS_DIR
from ..database import db
from ..extractors.indexer import filter_and_build_tree, index_extracted_directory
from ..security import (
    SandboxSecurityError,
    create_safe_zip_bundle,
    resolve_within_sandbox,
)

router = APIRouter(prefix="/api/tasks", tags=["files"])


def _format_hex_dump(data: bytes, max_len: int = 4096) -> str:
    chunk = data[:max_len]
    lines: list[str] = []
    for off in range(0, len(chunk), 16):
        row = chunk[off : off + 16]
        hex_left = " ".join(f"{b:02x}" for b in row[:8])
        hex_right = " ".join(f"{b:02x}" for b in row[8:])
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"{off:08x}  {hex_left:<23}  {hex_right:<23}  |{ascii_part}|")
    return "\n".join(lines)


@router.get("/{task_id}/files")
def get_task_files(
    task_id: str,
    q: Optional[str] = Query(default=None),
    category: str = Query(default="all"),
    arch: Optional[str] = Query(default=None),
    view: str = Query(default="tree"),
    max_nodes: int = Query(default=5000, ge=1, le=20000),
) -> dict[str, Any]:
    detail = db.get_task_summary(task_id)
    if not detail:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found.")

    raw = db.get_task_raw_paths(task_id)
    entries = (raw or {}).get("files_index")
    if entries is None:
        extracted_dir = TASKS_DIR / task_id / "extracted"
        idx = index_extracted_directory(extracted_dir)
        entries = idx["entries"]

    built = filter_and_build_tree(
        entries=entries,
        q=q,
        category=category,
        arch=arch,
        view=view,
        max_nodes=max_nodes,
    )
    return {
        "task_id": task_id,
        "total_files": detail["extracted_files_count"],
        "total_dirs": sum(1 for e in entries if e.get("is_dir")),
        "elf_count": detail["elf_count"],
        "filtered_count": built["filtered_count"],
        "truncated": built["truncated"],
        "tree": built["tree"],
        "items": built["items"],
    }


@router.get("/{task_id}/files/preview")
def preview_task_file(
    task_id: str,
    path: str = Query(..., min_length=1),
    mode: str = Query(default="auto"),
    max_bytes: int = Query(default=65536, ge=256, le=262144),
) -> dict[str, Any]:
    if not db.get_task_summary(task_id):
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found.")

    extracted_dir = TASKS_DIR / task_id / "extracted"
    try:
        resolved = resolve_within_sandbox(extracted_dir, path)
    except SandboxSecurityError as exc:
        raise HTTPException(status_code=403, detail=str(exc))

    if not resolved.exists() or not resolved.is_file():
        raise HTTPException(status_code=404, detail=f"Extracted file not found: {path}")

    size = resolved.stat().st_size
    with open(resolved, "rb") as f:
        data = f.read(max_bytes)

    truncated = size > len(data)
    mime = mimetypes.guess_type(resolved.name)[0] or "application/octet-stream"
    elf_info = inspect_elf(resolved)

    # Determine binary vs text cleanly
    sample = data[:4096]
    has_null = b"\x00" in sample
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    ratio = printable / max(1, len(sample))
    is_binary = bool(elf_info or has_null or ratio < 0.72)

    text_preview: Optional[str] = None
    if mode == "text" or (mode == "auto" and not is_binary):
        text_preview = data.decode("utf-8", errors="replace")

    hex_preview = _format_hex_dump(data, max_len=min(len(data), 8192))

    return {
        "path": path,
        "name": resolved.name,
        "size": size,
        "mime_type": "application/x-elf" if elf_info else mime,
        "is_binary": is_binary,
        "truncated": truncated,
        "encoding": "utf-8" if not is_binary else "binary",
        "text_preview": text_preview,
        "hex_preview": hex_preview,
        "elf_info": elf_info,
    }


@router.get("/{task_id}/files/download")
def download_task_file(task_id: str, path: str = Query(..., min_length=1)) -> FileResponse:
    if not db.get_task_summary(task_id):
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found.")

    extracted_dir = TASKS_DIR / task_id / "extracted"
    try:
        resolved = resolve_within_sandbox(extracted_dir, path)
    except SandboxSecurityError as exc:
        raise HTTPException(status_code=403, detail=str(exc))

    if not resolved.exists() or not resolved.is_file():
        raise HTTPException(status_code=404, detail=f"Extracted file not found: {path}")

    return FileResponse(
        path=str(resolved),
        filename=resolved.name,
        media_type="application/octet-stream",
    )


@router.get("/{task_id}/download-all")
def download_all_extracted(task_id: str) -> FileResponse:
    summary = db.get_task_summary(task_id)
    if not summary:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found.")

    tdir = TASKS_DIR / task_id
    extracted_dir = tdir / "extracted"
    bundle_dir = tdir / "bundles"
    bundle_dir.mkdir(parents=True, exist_ok=True)
    stem = Path(summary["filename"]).stem or task_id
    zip_path = bundle_dir / f"{stem}_extracted.zip"

    source_dir = extracted_dir
    if not extracted_dir.exists() or not any(extracted_dir.rglob("*")):
        # Fallback to decrypted dir if extraction yielded nothing
        dec_dir = tdir / "decrypted"
        if dec_dir.exists() and any(dec_dir.rglob("*")):
            source_dir = dec_dir
        else:
            raise HTTPException(status_code=404, detail="No extracted or decrypted files available for download.")

    count = create_safe_zip_bundle(source_dir, zip_path)
    if count == 0:
        raise HTTPException(status_code=404, detail="No regular files available to package into ZIP bundle.")

    return FileResponse(
        path=str(zip_path),
        filename=f"{stem}_extracted.zip",
        media_type="application/zip",
    )


@router.get("/{task_id}/download-decrypted")
def download_decrypted_artifact(task_id: str) -> FileResponse:
    raw = db.get_task_raw_paths(task_id)
    if not raw:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found.")

    rel = raw.get("decrypted_rel_path")
    if not rel:
        raise HTTPException(status_code=404, detail="No decrypted or repaired firmware artifact was produced for this task.")

    tdir = TASKS_DIR / task_id
    try:
        resolved = resolve_within_sandbox(tdir, rel)
    except SandboxSecurityError as exc:
        raise HTTPException(status_code=403, detail=str(exc))

    if not resolved.is_file():
        raise HTTPException(status_code=404, detail="Decrypted artifact file is missing on disk.")

    return FileResponse(
        path=str(resolved),
        filename=resolved.name,
        media_type="application/octet-stream",
    )
