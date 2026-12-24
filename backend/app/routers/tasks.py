from __future__ import annotations

import asyncio
import json
import secrets
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from starlette.datastructures import UploadFile as StarletteUploadFile

from ..config import (
    DEFAULT_RECURSION_DEPTH,
    MAX_RECURSION_DEPTH,
    MAX_UPLOAD_BYTES,
    TASKS_DIR,
)
from ..database import db
from ..security import safe_rmtree, sanitize_filename
from ..services.event_bus import event_bus
from ..services.mcp_report import build_mcp_report
from ..services.pipeline import pipeline_manager

router = APIRouter(prefix="/api/tasks", tags=["tasks"])


def _parse_bool(val: Any, default: bool = True) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() not in ("false", "0", "no", "off", "")


def _new_task_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    return f"tsk_{stamp}_{secrets.token_hex(4)}"


@router.post("/upload", status_code=201)
async def upload_firmware(request: Request) -> dict[str, Any]:
    form = await request.form()
    uploads: list[StarletteUploadFile] = []
    for key in ("files", "file"):
        for item in form.getlist(key):
            if isinstance(item, StarletteUploadFile) and item.filename:
                uploads.append(item)

    if not uploads:
        raise HTTPException(status_code=400, detail="No firmware file provided (expected form field 'files' or 'file').")

    vendor_hint = str(form.get("vendor_hint") or "auto").strip() or "auto"
    password = str(form.get("password") or "")
    enable_pre_decrypt = _parse_bool(form.get("enable_pre_decrypt"), True)
    enable_decrypt = _parse_bool(form.get("enable_decrypt"), True)
    enable_extract = _parse_bool(form.get("enable_extract"), True)
    try:
        raw_depth = int(form.get("max_depth") or DEFAULT_RECURSION_DEPTH)
    except ValueError:
        raw_depth = DEFAULT_RECURSION_DEPTH
    max_depth = min(max(1, raw_depth), MAX_RECURSION_DEPTH)

    created_tasks: list[dict[str, Any]] = []

    for up in uploads:
        task_id = _new_task_id()
        safe_name = sanitize_filename(up.filename or "firmware.bin")
        tdir = TASKS_DIR / task_id
        in_dir = tdir / "input"
        in_dir.mkdir(parents=True, exist_ok=True)
        in_path = in_dir / safe_name

        total_written = 0
        try:
            with open(in_path, "wb") as dst:
                while True:
                    chunk = await up.read(1024 * 1024)
                    if not chunk:
                        break
                    total_written += len(chunk)
                    if total_written > MAX_UPLOAD_BYTES:
                        dst.close()
                        safe_rmtree(tdir)
                        raise HTTPException(
                            status_code=413,
                            detail=f"File '{safe_name}' exceeds maximum upload size ({MAX_UPLOAD_BYTES // (1024 * 1024)} MB).",
                        )
                    dst.write(chunk)
        finally:
            await up.close()

        options = {
            "enable_pre_decrypt": enable_pre_decrypt,
            "enable_decrypt": enable_decrypt,
            "enable_extract": enable_extract,
            "max_depth": max_depth,
            "has_password": bool(password),
        }
        summary = db.create_task(
            task_id=task_id,
            filename=safe_name,
            size=total_written,
            vendor_hint=vendor_hint,
            options=options,
        )
        pipeline_manager.submit(
            task_id=task_id,
            input_path=in_path,
            filename=safe_name,
            vendor_hint=vendor_hint,
            password=password,
            enable_pre_decrypt=enable_pre_decrypt,
            enable_decrypt=enable_decrypt,
            enable_extract=enable_extract,
            max_depth=max_depth,
        )
        created_tasks.append(summary)

    return {
        "task": created_tasks[0],
        "tasks": created_tasks,
    }


@router.get("")
def list_tasks(
    q: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    total, items = db.list_tasks(q=q, status=status, limit=limit, offset=offset)
    return {"total": total, "items": items}


@router.get("/{task_id}")
def get_task(task_id: str) -> dict[str, Any]:
    detail = db.get_task_detail(task_id)
    if not detail:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found.")
    return detail


@router.get("/{task_id}/events")
async def stream_task_events(task_id: str, request: Request) -> StreamingResponse:
    detail = db.get_task_detail(task_id)
    if not detail:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found.")

    async def event_generator():
        loop = asyncio.get_running_loop()
        q = event_bus.subscribe(task_id, loop)
        try:
            # Send immediate snapshot so late subscribers catch up completely
            snap = db.get_task_detail(task_id)
            if snap:
                snapshot_payload = {
                    "status": snap["status"],
                    "stage": snap["stage"],
                    "progress": snap["progress"],
                    "logs": snap["logs"],
                    "pipeline": snap["pipeline"],
                }
                yield f"event: snapshot\ndata: {json.dumps(snapshot_payload, ensure_ascii=False)}\n\n"
                if snap["status"] in ("completed", "failed", "cancelled"):
                    done_payload = {
                        "task_id": task_id,
                        "status": snap["status"],
                        "decryption_status": snap["decryption_status"],
                        "extracted_files_count": snap["extracted_files_count"],
                        "elf_count": snap["elf_count"],
                        "duration_ms": snap["duration_ms"],
                    }
                    yield f"event: complete\ndata: {json.dumps(done_payload, ensure_ascii=False)}\n\n"
                    return

            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(q.get(), timeout=15.0)
                    ev = msg["event"]
                    data = json.dumps(msg["data"], ensure_ascii=False)
                    yield f"event: {ev}\ndata: {data}\n\n"
                    if ev == "complete":
                        break
                except asyncio.TimeoutError:
                    # Heartbeat ping
                    yield f"event: ping\ndata: {json.dumps({'ts': datetime.now(timezone.utc).isoformat()})}\n\n"
                    # Re-check terminal DB state in case event raced
                    cur = db.get_task_summary(task_id)
                    if cur and cur["status"] in ("completed", "failed", "cancelled"):
                        yield f"event: complete\ndata: {json.dumps({'task_id': task_id, 'status': cur['status']})}\n\n"
                        break
        finally:
            event_bus.unsubscribe(task_id, q)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.post("/{task_id}/cancel")
def cancel_task(task_id: str) -> dict[str, Any]:
    summary = db.get_task_summary(task_id)
    if not summary:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found.")
    if summary["status"] in ("completed", "failed", "cancelled"):
        return {"id": task_id, "status": summary["status"]}
    pipeline_manager.cancel(task_id)
    db.update_task(task_id, status="cancelled", stage="cancelled", error_message="Cancelled by user")
    return {"id": task_id, "status": "cancelled"}


@router.delete("/{task_id}")
def delete_task(task_id: str) -> dict[str, Any]:
    summary = db.get_task_summary(task_id)
    if not summary:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found.")
    pipeline_manager.cancel(task_id)
    db.delete_task(task_id)
    safe_rmtree(TASKS_DIR / task_id)
    return {"deleted": True, "id": task_id}


@router.get("/{task_id}/mcp-report")
def get_mcp_report(task_id: str) -> dict[str, Any]:
    detail = db.get_task_detail(task_id)
    if not detail:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found.")
    raw = db.get_task_raw_paths(task_id)
    entries = (raw or {}).get("files_index") or []
    return build_mcp_report(detail, entries)
