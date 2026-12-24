from __future__ import annotations

import concurrent.futures
import hashlib
import shutil
import threading
import time
import traceback
from pathlib import Path
from typing import Any, Optional

from ..analyzers.entropy import compute_file_entropy
from ..analyzers.signatures import scan_signatures
from ..config import (
    DEFAULT_RECURSION_DEPTH,
    MAX_CONCURRENT_TASKS,
    MAX_RECURSION_DEPTH,
    TASKS_DIR,
)
from ..database import db, utc_now_iso
from ..extractors.indexer import index_extracted_directory
from ..extractors.recursive import run_recursive_extraction
from ..plugins.decryptors import DECRYPT_PLUGINS
from ..plugins.pre_decrypt import PRE_DECRYPT_PLUGINS
from ..tool_registry import tool_registry
from .event_bus import event_bus


class TaskPipelineManager:
    def __init__(self) -> None:
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=MAX_CONCURRENT_TASKS,
            thread_name_prefix="fw-worker",
        )
        self._cancel_events: dict[str, threading.Event] = {}
        self._lock = threading.RLock()

    def task_dir(self, task_id: str) -> Path:
        return TASKS_DIR / task_id

    def submit(
        self,
        task_id: str,
        input_path: Path,
        filename: str,
        vendor_hint: str = "auto",
        password: str = "",
        enable_pre_decrypt: bool = True,
        enable_decrypt: bool = True,
        enable_extract: bool = True,
        max_depth: int = DEFAULT_RECURSION_DEPTH,
    ) -> None:
        cancel_ev = threading.Event()
        with self._lock:
            self._cancel_events[task_id] = cancel_ev
        self._executor.submit(
            self._run_task,
            task_id,
            input_path,
            filename,
            vendor_hint,
            password,
            enable_pre_decrypt,
            enable_decrypt,
            enable_extract,
            min(max(1, max_depth), MAX_RECURSION_DEPTH),
            cancel_ev,
        )

    def cancel(self, task_id: str) -> bool:
        with self._lock:
            ev = self._cancel_events.get(task_id)
            if ev is not None:
                ev.set()
                return True
        return False

    def shutdown(self) -> None:
        with self._lock:
            for ev in self._cancel_events.values():
                ev.set()
        self._executor.shutdown(wait=False, cancel_futures=True)

    def _run_task(
        self,
        task_id: str,
        input_path: Path,
        filename: str,
        vendor_hint: str,
        password: str,
        enable_pre_decrypt: bool,
        enable_decrypt: bool,
        enable_extract: bool,
        max_depth: int,
        cancel_ev: threading.Event,
    ) -> None:
        t0 = time.monotonic()
        started_iso = utc_now_iso()
        logs: list[dict[str, Any]] = []
        pipeline: list[dict[str, Any]] = []
        tdir = self.task_dir(task_id)
        work_dir = tdir / "work"
        decrypted_dir = tdir / "decrypted"
        extracted_dir = tdir / "extracted"
        work_dir.mkdir(parents=True, exist_ok=True)
        decrypted_dir.mkdir(parents=True, exist_ok=True)
        extracted_dir.mkdir(parents=True, exist_ok=True)

        # Refresh tool registry in case toolsmith updated tools/tool_inventory.json
        tool_registry.refresh()

        def emit_log(level: str, stage: str, message: str) -> None:
            entry = {
                "seq": len(logs) + 1,
                "timestamp": utc_now_iso(),
                "level": level,
                "stage": stage,
                "message": message,
            }
            logs.append(entry)
            db.update_task(task_id, logs=logs)
            event_bus.publish(task_id, "log", entry)

        def set_stage(stage: str, progress: int, message: str, status: str = "running") -> None:
            db.update_task(task_id, status=status, stage=stage, progress=progress)
            event_bus.publish(
                task_id,
                "progress",
                {"status": status, "stage": stage, "progress": progress, "message": message},
            )

        def add_step(
            stage: str,
            plugin_id: str,
            plugin_name: str,
            action: str,
            status: str,
            summary: str,
            details: Optional[dict[str, Any]] = None,
            input_file: Optional[str] = None,
            output_file: Optional[str] = None,
            duration_ms: int = 0,
        ) -> None:
            step = {
                "step_index": len(pipeline) + 1,
                "stage": stage,
                "plugin_id": plugin_id,
                "plugin_name": plugin_name,
                "action": action,
                "status": status,
                "summary": summary,
                "details": details or {},
                "input_file": input_file,
                "output_file": output_file,
                "duration_ms": duration_ms,
            }
            pipeline.append(step)
            db.update_task(task_id, pipeline=pipeline)
            event_bus.publish(task_id, "pipeline", step)

        def check_cancelled() -> bool:
            if cancel_ev.is_set():
                dur = int((time.monotonic() - t0) * 1000)
                emit_log("WARN", "cancelled", "Task cancelled by user request")
                db.update_task(
                    task_id,
                    status="cancelled",
                    stage="cancelled",
                    decryption_status="failed",
                    finished_at=utc_now_iso(),
                    duration_ms=dur,
                    error_message="Cancelled by user",
                )
                event_bus.publish(
                    task_id,
                    "complete",
                    {"task_id": task_id, "status": "cancelled", "duration_ms": dur},
                )
                return True
            return False

        try:
            db.update_task(task_id, status="running", started_at=started_iso)
            if check_cancelled():
                return

            # ---------------------------------------------------------------
            # Stage 1: Hashing (10%)
            # ---------------------------------------------------------------
            set_stage("hashing", 8, f"Computing MD5 & SHA-256 for {filename}")
            s1 = time.monotonic()
            md5_hex, sha256_hex, file_size = self._compute_hashes(input_path)
            db.update_task(task_id, md5=md5_hex, sha256=sha256_hex, size=file_size)
            emit_log("INFO", "hashing", f"File '{filename}' ({file_size:,} bytes) | MD5={md5_hex} | SHA256={sha256_hex[:16]}...")
            add_step(
                "hashing",
                "hash_engine",
                "Cryptographic Hash Engine",
                "hash",
                "success",
                f"Computed MD5 and SHA-256 ({file_size:,} bytes)",
                {"md5": md5_hex, "sha256": sha256_hex, "size": file_size},
                input_file=filename,
                duration_ms=int((time.monotonic() - s1) * 1000),
            )
            if check_cancelled():
                return

            # ---------------------------------------------------------------
            # Stage 2: Static Analysis — Entropy & Signatures (25%)
            # ---------------------------------------------------------------
            set_stage("static_analysis", 20, "Running Shannon entropy & magic signature analysis")
            s2 = time.monotonic()
            entropy_report = compute_file_entropy(input_path)
            sig_report = scan_signatures(input_path, filename=filename)
            signatures = sig_report["signatures"]
            detected_vendor = sig_report["detected_vendor"]
            detected_format = sig_report["detected_format"]
            detected_arch = sig_report["header_arch"]

            if vendor_hint and vendor_hint != "auto" and detected_vendor == "Generic":
                detected_vendor = vendor_hint.upper() if len(vendor_hint) <= 4 else vendor_hint.capitalize()

            db.update_task(
                task_id,
                file_magic=sig_report["file_magic"],
                mime_type=sig_report["mime_type"],
                detected_vendor=detected_vendor,
                detected_format=detected_format,
                detected_arch=detected_arch,
                entropy=entropy_report,
                signatures=signatures,
                signature_hits_count=len(signatures),
            )
            emit_log(
                "INFO",
                "static_analysis",
                f"Entropy mean={entropy_report['mean']:.2f} max={entropy_report['max']:.2f} ({entropy_report['overall_class']}); "
                f"detected vendor='{detected_vendor}', format='{detected_format}', {len(signatures)} signature hit(s)",
            )
            add_step(
                "static_analysis",
                "signature_entropy",
                "Static Entropy & Magic Scanner",
                "scan",
                "success",
                f"Detected {detected_vendor} / {detected_format} ({len(signatures)} signature hit(s), mean entropy {entropy_report['mean']:.2f})",
                {
                    "vendor": detected_vendor,
                    "format": detected_format,
                    "overall_entropy_class": entropy_report["overall_class"],
                    "signature_count": len(signatures),
                },
                input_file=filename,
                duration_ms=int((time.monotonic() - s2) * 1000),
            )
            if check_cancelled():
                return

            # Track active file flowing through pre-decrypt -> decrypt -> extract
            current_file = input_path
            current_sigs = signatures
            repaired_any = False
            decrypted_any = False
            decrypted_partial = False
            decryptor_failed = False
            decryptors_chain: list[str] = []
            decryptor_used: Optional[str] = None
            decryption_summary_parts: list[str] = []
            decrypted_rel_path: Optional[str] = None
            extraction_targets: list[Path] = []
            had_encrypted_sig = any(s.get("category") == "encrypted_container" for s in signatures)
            had_pseudo_sig = any(s.get("category") == "pseudo_encrypted" for s in signatures)

            # ---------------------------------------------------------------
            # Stage 3: Pre-decryption Pseudo-Encryption Repair (40%)
            # ---------------------------------------------------------------
            if enable_pre_decrypt:
                set_stage("pre_decrypt", 36, "Checking pseudo-encryption patterns (NAND swap, XOR 0xFF, DH->PK, Tenda)")
                for plugin in PRE_DECRYPT_PLUGINS:
                    if check_cancelled():
                        return
                    try:
                        matched = plugin.detect(current_file, current_sigs, vendor_hint=vendor_hint)
                    except Exception as exc:
                        emit_log("WARN", "pre_decrypt", f"Plugin {plugin.id} detect error: {exc}")
                        continue
                    if not matched:
                        continue

                    sp = time.monotonic()
                    emit_log("INFO", "pre_decrypt", f"Applying pseudo-encryption repair: {plugin.name}")
                    res = plugin.apply(
                        current_file,
                        work_dir,
                        current_sigs,
                        log_cb=lambda lvl, msg: emit_log(lvl, "pre_decrypt", msg),
                    )
                    dur_ms = int((time.monotonic() - sp) * 1000)
                    if res.applied and res.success and res.output_path and res.output_path.is_file():
                        repaired_any = True
                        if not decryptor_used:
                            decryptor_used = plugin.id
                        decryption_summary_parts.append(res.summary)
                        # Copy repaired output to decrypted/ for user download
                        saved_out = decrypted_dir / res.output_path.name
                        shutil.copy2(res.output_path, saved_out)
                        decrypted_rel_path = f"decrypted/{saved_out.name}"
                        prev_name = current_file.name
                        current_file = res.output_path
                        if res.vendor:
                            detected_vendor = res.vendor
                        if res.format_name:
                            detected_format = res.format_name
                        add_step(
                            "pre_decrypt",
                            plugin.id,
                            plugin.name,
                            "repair",
                            "success",
                            res.summary,
                            res.details,
                            input_file=prev_name,
                            output_file=decrypted_rel_path,
                            duration_ms=dur_ms,
                        )
                        # Re-scan signatures on the repaired file so downstream stages see restored magics!
                        rescan = scan_signatures(current_file, filename=current_file.name)
                        current_sigs = rescan["signatures"]
                        db.update_task(
                            task_id,
                            detected_vendor=detected_vendor,
                            detected_format=detected_format,
                            decrypted_rel_path=decrypted_rel_path,
                        )
                    elif res.applied:
                        add_step(
                            "pre_decrypt",
                            plugin.id,
                            plugin.name,
                            "repair",
                            "failed",
                            res.summary,
                            res.details,
                            input_file=current_file.name,
                            duration_ms=dur_ms,
                        )
            else:
                emit_log("INFO", "pre_decrypt", "Pre-decryption stage disabled by user options")

            if check_cancelled():
                return

            # ---------------------------------------------------------------
            # Stage 4: Proprietary Decryption Plugin Layer (60%)
            # Allows up to 2 chained decryption/unwrap rounds (e.g., Netgear CHK -> ASUS TRX)
            # ---------------------------------------------------------------
            if enable_decrypt:
                set_stage("decrypt", 52, "Evaluating proprietary vendor decryption plugins")
                attempted_ids: set[str] = set()
                for round_idx in range(2):
                    if check_cancelled():
                        return
                    scored: list[tuple[int, Any]] = []
                    for plugin in DECRYPT_PLUGINS:
                        if plugin.id in attempted_ids:
                            continue
                        try:
                            score = plugin.match(current_file, filename if round_idx == 0 else current_file.name, current_sigs, vendor_hint=vendor_hint)
                        except Exception as exc:
                            emit_log("WARN", "decrypt", f"Plugin {plugin.id} match error: {exc}")
                            score = 0
                        if score > 0:
                            scored.append((score, plugin))

                    scored.sort(key=lambda x: (-x[0], x[1].priority))
                    if not scored:
                        break

                    round_progressed = False
                    for score, plugin in scored:
                        if check_cancelled():
                            return
                        attempted_ids.add(plugin.id)
                        sd = time.monotonic()
                        emit_log("INFO", "decrypt", f"Trying decryptor '{plugin.name}' (confidence score={score})")
                        try:
                            res = plugin.decrypt(
                                current_file,
                                work_dir,
                                filename if round_idx == 0 else current_file.name,
                                password,
                                log_cb=lambda lvl, msg: emit_log(lvl, "decrypt", msg),
                            )
                        except Exception as exc:
                            emit_log("ERROR", "decrypt", f"Plugin {plugin.id} crashed: {exc}")
                            add_step(
                                "decrypt",
                                plugin.id,
                                plugin.name,
                                "decrypt",
                                "failed",
                                f"Exception during decryption: {exc}",
                                input_file=current_file.name,
                                duration_ms=int((time.monotonic() - sd) * 1000),
                            )
                            continue

                        dur_ms = int((time.monotonic() - sd) * 1000)
                        if res.applied and res.success:
                            decrypted_any = True
                            if res.partial:
                                decrypted_partial = True
                            decryptors_chain.append(plugin.id)
                            decryptor_used = " -> ".join(decryptors_chain)
                            decryption_summary_parts.append(res.summary)
                            # Preserve specific outer vendor (e.g. Netgear / Buffalo) when chaining generic inner unpackers (e.g. TRX)
                            if res.vendor and (
                                detected_vendor in ("Generic", "Unknown", "")
                                or (round_idx == 0 and len(decryptors_chain) == 1)
                            ):
                                detected_vendor = res.vendor
                            if res.format_name and (round_idx == 0 and len(decryptors_chain) == 1):
                                detected_format = res.format_name

                            out_rel: Optional[str] = None
                            if res.output_path and res.output_path.is_file():
                                saved_out = decrypted_dir / res.output_path.name
                                if saved_out.resolve() != res.output_path.resolve():
                                    shutil.copy2(res.output_path, saved_out)
                                decrypted_rel_path = f"decrypted/{saved_out.name}"
                                out_rel = decrypted_rel_path

                            add_step(
                                "decrypt",
                                plugin.id,
                                plugin.name,
                                "decrypt",
                                "success",
                                res.summary,
                                res.details,
                                input_file=current_file.name,
                                output_file=out_rel,
                                duration_ms=dur_ms,
                            )

                            # Preserve multi-file plugin outputs directly into extracted_dir
                            if res.output_dir and res.output_dir.is_dir():
                                dest_sub = extracted_dir / f"decrypted_{plugin.id}"
                                shutil.copytree(res.output_dir, dest_sub, dirs_exist_ok=True)
                                skip_exts = {".htm", ".html", ".css", ".js", ".gif", ".jpg", ".jpeg", ".png", ".ico", ".svg", ".txt", ".xml", ".json", ".sh", ".cfg", ".conf"}
                                container_magics = (
                                    b"hsqs", b"sqsh", b"UBI#", b"PK\x03\x04", b"\x1f\x8b\x08",
                                    b"\xfd7zXZ\x00", b"\x04\x22\x4d\x18", b"\x27\x05\x19\x56",
                                    b"\xd0\x0d\xfe\xed", b"070701", b"HDR0", b"7z\xbc\xaf\x27\x1c", b"\x5d\x00\x00",
                                )
                                cands: list[Path] = []
                                for f_item in dest_sub.rglob("*"):
                                    if not f_item.is_file() or f_item.is_symlink():
                                        continue
                                    if f_item.suffix.lower() in skip_exts:
                                        continue
                                    try:
                                        sz = f_item.stat().st_size
                                        with open(f_item, "rb") as ff:
                                            h16 = ff.read(16)
                                    except OSError:
                                        continue
                                    if h16.startswith(container_magics) or (sz >= 65536 and f_item.suffix.lower() in {".bin", ".img", ".trx", ".zip", ".tar", ".gz", ".lzma", ".xz", ".squashfs", ".ubi", ".jffs2", ".cramfs", ".uimage"}):
                                        cands.append(f_item)
                                cands.sort(key=lambda p: p.stat().st_size, reverse=True)
                                extraction_targets.extend(cands[:12])

                            if res.output_path and res.output_path.is_file():
                                current_file = res.output_path
                                rescan = scan_signatures(current_file, filename=current_file.name)
                                current_sigs = rescan["signatures"]

                            db.update_task(
                                task_id,
                                detected_vendor=detected_vendor,
                                detected_format=detected_format,
                                decryptor_used=decryptor_used,
                                decrypted_rel_path=decrypted_rel_path,
                            )
                            round_progressed = True
                            break
                        elif res.applied:
                            decryptor_failed = True
                            add_step(
                                "decrypt",
                                plugin.id,
                                plugin.name,
                                "decrypt",
                                "failed",
                                res.summary,
                                res.details,
                                input_file=current_file.name,
                                duration_ms=dur_ms,
                            )
                        else:
                            add_step(
                                "decrypt",
                                plugin.id,
                                plugin.name,
                                "decrypt",
                                "skipped",
                                res.summary,
                                res.details,
                                input_file=current_file.name,
                                duration_ms=dur_ms,
                            )
                    if not round_progressed:
                        break
            else:
                emit_log("INFO", "decrypt", "Proprietary decryption stage disabled by user options")

            if check_cancelled():
                return

            # ---------------------------------------------------------------
            # Stage 5: Generic Recursive Extraction (80%)
            # ---------------------------------------------------------------
            filesystems_found = 0
            if enable_extract:
                set_stage("extract", 72, f"Running recursive extraction (max_depth={max_depth})")
                se = time.monotonic()
                targets = extraction_targets if extraction_targets else [current_file]
                if not extraction_targets and current_file.is_file():
                    targets = [current_file]

                ext_summary = run_recursive_extraction(
                    input_targets=targets,
                    extracted_root=extracted_dir,
                    max_depth=max_depth,
                    cancel_event=cancel_ev,
                    log_cb=lambda lvl, msg: emit_log(lvl, "extract", msg),
                )
                if ext_summary.cancelled or check_cancelled():
                    return
                filesystems_found = ext_summary.filesystems_found
                tools_str = ", ".join(ext_summary.extractors_used) if ext_summary.extractors_used else "none"
                add_step(
                    "extract",
                    "recursive_extractor",
                    "Recursive Extraction Engine",
                    "extract",
                    "success" if ext_summary.extractors_used else "info",
                    f"Extractors used: {tools_str}; filesystems detected: {filesystems_found}; security blocks: {len(ext_summary.blocked_security_events)}",
                    {
                        "extractors_used": ext_summary.extractors_used,
                        "filesystems_found": filesystems_found,
                        "blocked_security_events": ext_summary.blocked_security_events[:20],
                        "timed_out": ext_summary.timed_out,
                    },
                    input_file=current_file.name,
                    duration_ms=int((time.monotonic() - se) * 1000),
                )
            else:
                emit_log("INFO", "extract", "Recursive extraction stage disabled by user options")

            if check_cancelled():
                return

            # ---------------------------------------------------------------
            # Stage 6: Indexing & ELF Architecture Scan (95%)
            # ---------------------------------------------------------------
            set_stage("indexing", 92, "Indexing extracted filesystem & scanning ELF binaries")
            si = time.monotonic()
            idx_data = index_extracted_directory(extracted_dir)
            architectures = idx_data["architectures"]
            if architectures:
                detected_arch = architectures[0]["arch"]

            emit_log(
                "INFO",
                "indexing",
                f"Indexed {idx_data['files_count']:,} file(s), {idx_data['dirs_count']:,} dir(s), "
                f"{idx_data['elf_count']:,} ELF binary(ies); primary arch={detected_arch or 'N/A'}",
            )
            add_step(
                "indexing",
                "file_elf_indexer",
                "File Tree & ELF Indexer",
                "index",
                "success",
                f"Indexed {idx_data['files_count']:,} files ({idx_data['elf_count']:,} ELFs, primary arch: {detected_arch or 'N/A'})",
                {
                    "files_count": idx_data["files_count"],
                    "dirs_count": idx_data["dirs_count"],
                    "elf_count": idx_data["elf_count"],
                    "architectures": architectures[:8],
                },
                duration_ms=int((time.monotonic() - si) * 1000),
            )

            # Determine final decryption status honestly
            decryption_status, decryption_summary = self._classify_decryption_outcome(
                repaired_any=repaired_any,
                decrypted_any=decrypted_any,
                decrypted_partial=decrypted_partial,
                decryptor_failed=decryptor_failed,
                had_encrypted_sig=had_encrypted_sig,
                had_pseudo_sig=had_pseudo_sig,
                entropy_report=entropy_report,
                extracted_files_count=idx_data["files_count"],
                elf_count=idx_data["elf_count"],
                filesystems_found=filesystems_found,
                summary_parts=decryption_summary_parts,
            )

            duration_ms = int((time.monotonic() - t0) * 1000)
            db.update_task(
                task_id,
                status="completed",
                stage="completed",
                progress=100,
                detected_vendor=detected_vendor,
                detected_format=detected_format,
                detected_arch=detected_arch,
                architectures=architectures,
                decryption_status=decryption_status,
                decryption_summary=decryption_summary,
                decryptor_used=decryptor_used,
                decrypted_rel_path=decrypted_rel_path,
                extracted_files_count=idx_data["files_count"],
                extracted_dirs_count=idx_data["dirs_count"],
                extracted_size=idx_data["total_size"],
                elf_count=idx_data["elf_count"],
                filesystem_count=filesystems_found,
                files_index=idx_data["entries"],
                finished_at=utc_now_iso(),
                duration_ms=duration_ms,
            )
            emit_log("INFO", "completed", f"Analysis completed in {duration_ms / 1000:.2f}s (status={decryption_status})")
            event_bus.publish(
                task_id,
                "complete",
                {
                    "task_id": task_id,
                    "status": "completed",
                    "decryption_status": decryption_status,
                    "extracted_files_count": idx_data["files_count"],
                    "elf_count": idx_data["elf_count"],
                    "duration_ms": duration_ms,
                },
            )
        except Exception as exc:
            dur = int((time.monotonic() - t0) * 1000)
            tb = traceback.format_exc()
            emit_log("ERROR", "failed", f"Unexpected pipeline failure: {exc}")
            db.update_task(
                task_id,
                status="failed",
                stage="failed",
                decryption_status="failed",
                error_message=f"{exc}",
                finished_at=utc_now_iso(),
                duration_ms=dur,
            )
            event_bus.publish(
                task_id,
                "complete",
                {"task_id": task_id, "status": "failed", "error_message": str(exc), "duration_ms": dur},
            )
            _ = tb
        finally:
            with self._lock:
                self._cancel_events.pop(task_id, None)

    @staticmethod
    def _compute_hashes(file_path: Path) -> tuple[str, str, int]:
        md5 = hashlib.md5()
        sha256 = hashlib.sha256()
        total = 0
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                md5.update(chunk)
                sha256.update(chunk)
                total += len(chunk)
        return md5.hexdigest(), sha256.hexdigest(), total

    @staticmethod
    def _classify_decryption_outcome(
        repaired_any: bool,
        decrypted_any: bool,
        decrypted_partial: bool,
        decryptor_failed: bool,
        had_encrypted_sig: bool,
        had_pseudo_sig: bool,
        entropy_report: dict[str, Any],
        extracted_files_count: int,
        elf_count: int,
        filesystems_found: int,
        summary_parts: list[str],
    ) -> tuple[str, str]:
        joined = " | ".join(summary_parts)
        if decrypted_any and decrypted_partial:
            return "partially_decrypted", joined or "Outer firmware container unpacked; inner proprietary compression/encryption remains."
        if decrypted_any:
            return "decrypted", joined or "Proprietary firmware decrypted successfully."
        if repaired_any:
            return "repaired", joined or "Pseudo-encryption detected and repaired successfully."
        if had_encrypted_sig:
            if elf_count > 0 or filesystems_found > 0 or extracted_files_count >= 10:
                return (
                    "partially_decrypted",
                    "Outer encrypted container was processed via extractor; verify whether inner payloads remain encrypted.",
                )
            return (
                "encrypted_unknown",
                "Encrypted firmware signature detected, but no matching decryption key/plugin yielded plaintext filesystem files.",
            )
        if decryptor_failed and extracted_files_count <= 2 and elf_count == 0:
            return (
                "encrypted_unknown" if entropy_report.get("overall_class") == "encrypted" else "failed",
                "Matched vendor decryptor failed and generic extraction yielded no filesystem.",
            )
        if entropy_report.get("overall_class") == "encrypted" and extracted_files_count <= 2 and elf_count == 0:
            return (
                "encrypted_unknown",
                f"High mean entropy ({entropy_report.get('mean', 0):.2f} bits/byte) with no extracted filesystem suggests unknown encryption or unsupported compression.",
            )
        if had_pseudo_sig and extracted_files_count == 0:
            return "failed", "Pseudo-encryption pattern noted, but repair did not yield extractable filesystem."
        return "not_encrypted", "Firmware container is unencrypted or uses standard compression; unpacked directly."


pipeline_manager = TaskPipelineManager()
