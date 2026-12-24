from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import DB_PATH, ensure_data_dirs


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class TaskDatabase:
    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        ensure_data_dirs()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS tasks (
                        id TEXT PRIMARY KEY,
                        filename TEXT NOT NULL,
                        size INTEGER NOT NULL,
                        md5 TEXT DEFAULT '',
                        sha256 TEXT DEFAULT '',
                        file_magic TEXT DEFAULT '',
                        mime_type TEXT DEFAULT 'application/octet-stream',
                        status TEXT NOT NULL DEFAULT 'queued',
                        stage TEXT NOT NULL DEFAULT 'queued',
                        progress INTEGER NOT NULL DEFAULT 0,
                        vendor_hint TEXT NOT NULL DEFAULT 'auto',
                        options_json TEXT NOT NULL DEFAULT '{}',
                        detected_vendor TEXT NOT NULL DEFAULT 'Unknown',
                        detected_format TEXT NOT NULL DEFAULT 'Pending',
                        detected_arch TEXT,
                        architectures_json TEXT NOT NULL DEFAULT '[]',
                        decryption_status TEXT NOT NULL DEFAULT 'pending',
                        decryption_summary TEXT NOT NULL DEFAULT '',
                        decryptor_used TEXT,
                        decrypted_rel_path TEXT,
                        extracted_files_count INTEGER NOT NULL DEFAULT 0,
                        extracted_dirs_count INTEGER NOT NULL DEFAULT 0,
                        extracted_size INTEGER NOT NULL DEFAULT 0,
                        elf_count INTEGER NOT NULL DEFAULT 0,
                        filesystem_count INTEGER NOT NULL DEFAULT 0,
                        signature_hits_count INTEGER NOT NULL DEFAULT 0,
                        entropy_json TEXT,
                        signatures_json TEXT NOT NULL DEFAULT '[]',
                        pipeline_json TEXT NOT NULL DEFAULT '[]',
                        logs_json TEXT NOT NULL DEFAULT '[]',
                        files_index_json TEXT,
                        created_at TEXT NOT NULL,
                        started_at TEXT,
                        finished_at TEXT,
                        duration_ms INTEGER,
                        error_message TEXT
                    );

                    CREATE INDEX IF NOT EXISTS idx_tasks_created_at ON tasks(created_at DESC);
                    CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);

                    CREATE TABLE IF NOT EXISTS config_jobs (
                        id TEXT PRIMARY KEY,
                        success INTEGER NOT NULL DEFAULT 0,
                        filename TEXT NOT NULL,
                        input_size INTEGER NOT NULL,
                        vendor TEXT NOT NULL DEFAULT 'Unknown',
                        format TEXT NOT NULL DEFAULT 'Unknown',
                        plugin_id TEXT,
                        plugin_name TEXT,
                        confidence TEXT NOT NULL DEFAULT 'low',
                        output_filename TEXT,
                        output_path TEXT,
                        output_size INTEGER NOT NULL DEFAULT 0,
                        is_text INTEGER NOT NULL DEFAULT 0,
                        plaintext_preview TEXT,
                        hex_preview TEXT,
                        attempts_json TEXT NOT NULL DEFAULT '[]',
                        logs_json TEXT NOT NULL DEFAULT '[]',
                        duration_ms INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_config_jobs_created_at ON config_jobs(created_at DESC);
                    """
                )
                conn.commit()
            finally:
                conn.close()

    def recover_interrupted_tasks(self) -> int:
        """Mark any leftover queued/running tasks from previous process crash as failed."""
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    UPDATE tasks
                    SET status='failed', stage='failed',
                        error_message='Task interrupted by server restart',
                        finished_at=?
                    WHERE status IN ('queued', 'running')
                    """,
                    (utc_now_iso(),),
                )
                conn.commit()
                return cur.rowcount
            finally:
                conn.close()

    def create_task(
        self,
        task_id: str,
        filename: str,
        size: int,
        vendor_hint: str,
        options: dict[str, Any],
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO tasks (
                        id, filename, size, status, stage, progress,
                        vendor_hint, options_json, created_at
                    ) VALUES (?, ?, ?, 'queued', 'queued', 0, ?, ?, ?)
                    """,
                    (task_id, filename, size, vendor_hint, json.dumps(options), now),
                )
                conn.commit()
            finally:
                conn.close()
        return self.get_task_summary(task_id)  # type: ignore[return-value]

    def update_task(self, task_id: str, **fields: Any) -> None:
        if not fields:
            return
        json_map = {
            "options": "options_json",
            "architectures": "architectures_json",
            "entropy": "entropy_json",
            "signatures": "signatures_json",
            "pipeline": "pipeline_json",
            "logs": "logs_json",
            "files_index": "files_index_json",
        }
        cols: list[str] = []
        vals: list[Any] = []
        for k, v in fields.items():
            if k in json_map:
                cols.append(f"{json_map[k]}=?")
                vals.append(json.dumps(v, ensure_ascii=False) if v is not None else None)
            else:
                cols.append(f"{k}=?")
                vals.append(v)
        vals.append(task_id)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(f"UPDATE tasks SET {', '.join(cols)} WHERE id=?", vals)
                conn.commit()
            finally:
                conn.close()

    def _row_to_summary(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "filename": row["filename"],
            "size": row["size"],
            "md5": row["md5"] or "",
            "sha256": row["sha256"] or "",
            "status": row["status"],
            "stage": row["stage"],
            "progress": row["progress"],
            "vendor_hint": row["vendor_hint"],
            "detected_vendor": row["detected_vendor"],
            "detected_format": row["detected_format"],
            "detected_arch": row["detected_arch"],
            "decryption_status": row["decryption_status"],
            "decryptor_used": row["decryptor_used"],
            "extracted_files_count": row["extracted_files_count"],
            "elf_count": row["elf_count"],
            "filesystem_count": row["filesystem_count"],
            "created_at": row["created_at"],
            "finished_at": row["finished_at"],
            "duration_ms": row["duration_ms"],
            "error_message": row["error_message"],
        }

    def _row_to_detail(self, row: sqlite3.Row) -> dict[str, Any]:
        data = self._row_to_summary(row)
        data.update(
            {
                "file_magic": row["file_magic"] or "",
                "mime_type": row["mime_type"] or "application/octet-stream",
                "options": json.loads(row["options_json"] or "{}"),
                "architectures": json.loads(row["architectures_json"] or "[]"),
                "decryption_summary": row["decryption_summary"] or "",
                "has_decrypted_output": bool(row["decrypted_rel_path"]),
                "has_extracted_files": row["extracted_files_count"] > 0,
                "extracted_dirs_count": row["extracted_dirs_count"],
                "extracted_size": row["extracted_size"],
                "signature_hits_count": row["signature_hits_count"],
                "started_at": row["started_at"],
                "entropy": json.loads(row["entropy_json"]) if row["entropy_json"] else None,
                "signatures": json.loads(row["signatures_json"] or "[]"),
                "pipeline": json.loads(row["pipeline_json"] or "[]"),
                "logs": json.loads(row["logs_json"] or "[]"),
            }
        )
        return data

    def get_task_summary(self, task_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
                return self._row_to_summary(row) if row else None
            finally:
                conn.close()

    def get_task_detail(self, task_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
                return self._row_to_detail(row) if row else None
            finally:
                conn.close()

    def get_task_raw_paths(self, task_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT id, filename, status, decrypted_rel_path, files_index_json FROM tasks WHERE id=?",
                    (task_id,),
                ).fetchone()
                if not row:
                    return None
                return {
                    "id": row["id"],
                    "filename": row["filename"],
                    "status": row["status"],
                    "decrypted_rel_path": row["decrypted_rel_path"],
                    "files_index": json.loads(row["files_index_json"]) if row["files_index_json"] else None,
                }
            finally:
                conn.close()

    def list_tasks(
        self,
        q: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[dict[str, Any]]]:
        where: list[str] = []
        params: list[Any] = []
        if status and status != "all":
            where.append("status=?")
            params.append(status)
        if q:
            like = f"%{q.strip()}%"
            where.append(
                "(filename LIKE ? OR id LIKE ? OR detected_vendor LIKE ? OR detected_format LIKE ? OR sha256 LIKE ?)"
            )
            params.extend([like, like, like, like, like])
        where_sql = f"WHERE {' AND '.join(where)}" if where else ""
        with self._lock:
            conn = self._connect()
            try:
                total = conn.execute(f"SELECT COUNT(*) FROM tasks {where_sql}", params).fetchone()[0]
                rows = conn.execute(
                    f"SELECT * FROM tasks {where_sql} ORDER BY created_at DESC LIMIT ? OFFSET ?",
                    params + [limit, offset],
                ).fetchall()
                return total, [self._row_to_summary(r) for r in rows]
            finally:
                conn.close()

    def count_tasks(self) -> int:
        with self._lock:
            conn = self._connect()
            try:
                return int(conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0])
            finally:
                conn.close()

    def delete_task(self, task_id: str) -> bool:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute("DELETE FROM tasks WHERE id=?", (task_id,))
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    # --- Config decryption history ---

    def save_config_job(self, record: dict[str, Any]) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO config_jobs (
                        id, success, filename, input_size, vendor, format,
                        plugin_id, plugin_name, confidence, output_filename,
                        output_path, output_size, is_text, plaintext_preview,
                        hex_preview, attempts_json, logs_json, duration_ms, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record["id"],
                        1 if record["success"] else 0,
                        record["filename"],
                        record["input_size"],
                        record["vendor"],
                        record["format"],
                        record.get("plugin_id"),
                        record.get("plugin_name"),
                        record.get("confidence", "low"),
                        record.get("output_filename"),
                        record.get("output_path"),
                        record.get("output_size", 0),
                        1 if record.get("is_text") else 0,
                        record.get("plaintext_preview"),
                        record.get("hex_preview"),
                        json.dumps(record.get("attempts", []), ensure_ascii=False),
                        json.dumps(record.get("logs", []), ensure_ascii=False),
                        record.get("duration_ms", 0),
                        record["created_at"],
                    ),
                )
                conn.commit()
            finally:
                conn.close()

    def _row_to_config_job(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "success": bool(row["success"]),
            "filename": row["filename"],
            "input_size": row["input_size"],
            "vendor": row["vendor"],
            "format": row["format"],
            "plugin_id": row["plugin_id"],
            "plugin_name": row["plugin_name"],
            "confidence": row["confidence"],
            "output_filename": row["output_filename"],
            "output_path": row["output_path"],
            "output_size": row["output_size"],
            "is_text": bool(row["is_text"]),
            "plaintext_preview": row["plaintext_preview"],
            "hex_preview": row["hex_preview"],
            "download_url": f"/api/config/download/{row['id']}" if row["output_path"] else None,
            "attempts": json.loads(row["attempts_json"] or "[]"),
            "logs": json.loads(row["logs_json"] or "[]"),
            "duration_ms": row["duration_ms"],
            "created_at": row["created_at"],
        }

    def get_config_job(self, config_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM config_jobs WHERE id=?", (config_id,)).fetchone()
                return self._row_to_config_job(row) if row else None
            finally:
                conn.close()

    def list_config_jobs(self, limit: int = 50, offset: int = 0) -> tuple[int, list[dict[str, Any]]]:
        with self._lock:
            conn = self._connect()
            try:
                total = conn.execute("SELECT COUNT(*) FROM config_jobs").fetchone()[0]
                rows = conn.execute(
                    "SELECT * FROM config_jobs ORDER BY created_at DESC LIMIT ? OFFSET ?",
                    (limit, offset),
                ).fetchall()
                return total, [self._row_to_config_job(r) for r in rows]
            finally:
                conn.close()

    def delete_config_job(self, config_id: str) -> Optional[str]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT output_path FROM config_jobs WHERE id=?", (config_id,)).fetchone()
                if not row:
                    return None
                conn.execute("DELETE FROM config_jobs WHERE id=?", (config_id,))
                conn.commit()
                return row["output_path"]
            finally:
                conn.close()


db = TaskDatabase()
