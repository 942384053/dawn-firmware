from __future__ import annotations

import base64
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import FileResponse
from starlette.datastructures import UploadFile as StarletteUploadFile

from ..config import CONFIGS_DIR, MAX_UPLOAD_BYTES
from ..database import db, utc_now_iso
from ..plugins.config_decrypt import CONFIG_DECRYPT_PLUGINS, _text_score
from ..security import sanitize_filename

router = APIRouter(prefix="/api/config", tags=["config"])


def _new_config_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    return f"cfg_{stamp}_{secrets.token_hex(4)}"


def _hex_preview(data: bytes, max_len: int = 2048) -> str:
    chunk = data[:max_len]
    lines: list[str] = []
    for off in range(0, len(chunk), 16):
        row = chunk[off : off + 16]
        hl = " ".join(f"{b:02x}" for b in row[:8])
        hr = " ".join(f"{b:02x}" for b in row[8:])
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"{off:08x}  {hl:<23}  {hr:<23}  |{asc}|")
    return "\n".join(lines)


@router.post("/decrypt")
async def decrypt_config(request: Request) -> dict[str, Any]:
    t0 = time.monotonic()
    content_type = (request.headers.get("content-type") or "").lower()

    filename = "config.bin"
    vendor_hint = "auto"
    password = ""
    model_hint = ""
    raw_bytes = b""

    if "application/json" in content_type:
        body = await request.json()
        filename = sanitize_filename(str(body.get("filename") or "config.bin"))
        vendor_hint = str(body.get("vendor_hint") or "auto").strip().lower() or "auto"
        password = str(body.get("password") or "")
        model_hint = str(body.get("model_hint") or "")
        if body.get("content_base64"):
            try:
                raw_bytes = base64.b64decode(body["content_base64"])
            except Exception as exc:
                raise HTTPException(status_code=400, detail=f"Invalid content_base64: {exc}")
        elif body.get("content_text") is not None:
            raw_bytes = str(body["content_text"]).encode("utf-8")
        else:
            raise HTTPException(status_code=400, detail="Provide either 'content_base64' or 'content_text'.")
    else:
        form = await request.form()
        up = form.get("file")
        vendor_hint = str(form.get("vendor_hint") or "auto").strip().lower() or "auto"
        password = str(form.get("password") or "")
        model_hint = str(form.get("model_hint") or "")
        if isinstance(up, StarletteUploadFile):
            filename = sanitize_filename(up.filename or "config.bin")
            raw_bytes = await up.read()
            await up.close()
        elif form.get("content_text"):
            filename = sanitize_filename(str(form.get("filename") or "pasted_config.txt"))
            raw_bytes = str(form.get("content_text")).encode("utf-8")
        else:
            raise HTTPException(status_code=400, detail="No config file uploaded (form field 'file' required).")

    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded config payload is empty.")
    if len(raw_bytes) > min(MAX_UPLOAD_BYTES, 64 * 1024 * 1024):
        raise HTTPException(status_code=413, detail="Config file exceeds 64 MB limit.")

    cfg_id = _new_config_id()
    attempts: list[dict[str, Any]] = []
    logs: list[str] = [f"Received '{filename}' ({len(raw_bytes):,} bytes, vendor_hint='{vendor_hint}')"]
    winner = None

    for plugin in CONFIG_DECRYPT_PLUGINS:
        try:
            out = plugin.try_decrypt(raw_bytes, filename, vendor_hint, password, model_hint)
        except Exception as exc:
            attempts.append({"plugin_id": plugin.id, "plugin_name": plugin.name, "status": "failed", "message": str(exc)})
            logs.append(f"[{plugin.id}] Error: {exc}")
            continue
        if out and out.success:
            attempts.append({"plugin_id": plugin.id, "plugin_name": plugin.name, "status": "success", "message": out.message})
            logs.append(f"[{plugin.id}] SUCCESS: {out.message}")
            winner = out
            break
        else:
            attempts.append({"plugin_id": plugin.id, "plugin_name": plugin.name, "status": "skipped", "message": "Format did not match"})

    duration_ms = int((time.monotonic() - t0) * 1000)
    created_at = utc_now_iso()

    output_filename: Optional[str] = None
    output_path_str: Optional[str] = None
    output_size = 0
    is_text = False
    plaintext_preview: Optional[str] = None
    hex_prev: Optional[str] = None

    if winner:
        out_bytes = winner.output_bytes
        output_size = len(out_bytes)
        stem = Path(filename).stem or "config"
        output_filename = f"{stem}.decrypted{winner.suggested_ext}"
        cdir = CONFIGS_DIR / cfg_id
        cdir.mkdir(parents=True, exist_ok=True)
        out_file = cdir / output_filename
        out_file.write_bytes(out_bytes)
        output_path_str = str(out_file)

        is_text = _text_score(out_bytes) >= 0.75
        if is_text:
            plaintext_preview = out_bytes[:65536].decode("utf-8", errors="replace")
        hex_prev = _hex_preview(out_bytes)
    else:
        logs.append("No config decryption plugin matched this file format. Try specifying vendor_hint or password/model_hint.")
        hex_prev = _hex_preview(raw_bytes)

    record = {
        "id": cfg_id,
        "success": bool(winner),
        "filename": filename,
        "input_size": len(raw_bytes),
        "vendor": winner.vendor if winner else "Unknown",
        "format": winner.format_name if winner else "Unrecognized Config Format",
        "plugin_id": winner.plugin_id if winner else None,
        "plugin_name": winner.plugin_name if winner else None,
        "confidence": winner.confidence if winner else "low",
        "output_filename": output_filename,
        "output_path": output_path_str,
        "output_size": output_size,
        "is_text": is_text,
        "plaintext_preview": plaintext_preview,
        "hex_preview": hex_prev,
        "download_url": f"/api/config/download/{cfg_id}" if output_path_str else None,
        "attempts": attempts,
        "logs": logs,
        "duration_ms": duration_ms,
        "created_at": created_at,
    }
    db.save_config_job(record)

    # Strip internal filesystem path before returning to API client
    resp = dict(record)
    resp.pop("output_path", None)
    return resp


@router.get("/history")
def list_config_history(
    limit: int = Query(default=30, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    total, items = db.list_config_jobs(limit=limit, offset=offset)
    clean_items = []
    for it in items:
        c = dict(it)
        c.pop("output_path", None)
        clean_items.append(c)
    return {"total": total, "items": clean_items}


@router.get("/download/{config_id}")
def download_config_result(config_id: str) -> FileResponse:
    job = db.get_config_job(config_id)
    if not job or not job.get("output_path"):
        raise HTTPException(status_code=404, detail=f"Decrypted config '{config_id}' not found.")
    p = Path(job["output_path"]).resolve()
    if not p.is_file():
        raise HTTPException(status_code=404, detail="Decrypted config file missing on disk.")
    return FileResponse(
        path=str(p),
        filename=job.get("output_filename") or p.name,
        media_type="application/octet-stream",
    )


@router.delete("/{config_id}")
def delete_config_job(config_id: str) -> dict[str, Any]:
    out_path = db.delete_config_job(config_id)
    if out_path is None:
        # Check if record didn't exist vs had no output file
        cdir = CONFIGS_DIR / config_id
        if cdir.exists():
            import shutil
            shutil.rmtree(cdir, ignore_errors=True)
        return {"deleted": True, "id": config_id}
    cdir = CONFIGS_DIR / config_id
    if cdir.exists():
        import shutil
        shutil.rmtree(cdir, ignore_errors=True)
    return {"deleted": True, "id": config_id}
