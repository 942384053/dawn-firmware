from __future__ import annotations

import gzip
import lzma
import os
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from ..config import (
    DEFAULT_RECURSION_DEPTH,
    MAX_EXTRACTED_BYTES,
    MAX_EXTRACTED_FILES,
    MAX_RECURSION_DEPTH,
    PER_TOOL_TIMEOUT_S,
    TOTAL_TIMEOUT_S,
)
from ..security import (
    SanitizeReport,
    safe_extract_tar,
    safe_extract_zip,
    sanitize_extracted_tree,
)
from ..tool_registry import tool_registry


LogCb = Callable[[str, str], None]


@dataclass
class ExtractionSummary:
    extractors_used: list[str] = field(default_factory=list)
    filesystems_found: int = 0
    blocked_security_events: list[str] = field(default_factory=list)
    timed_out: bool = False
    cancelled: bool = False
    sanitize_report: Optional[SanitizeReport] = None
    notes: list[str] = field(default_factory=list)


def _count_files(directory: Path) -> int:
    if not directory.exists():
        return 0
    total = 0
    for _, _, files in os.walk(directory, followlinks=False):
        total += len(files)
    return total


def _run_subprocess_guarded(
    cmd: list[str],
    cwd: Path,
    timeout: int,
    cancel_event: threading.Event,
) -> tuple[int, str, str, bool]:
    """Run subprocess with timeout and cooperative cancellation."""
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=tool_registry.get_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + timeout
    while proc.poll() is None:
        if cancel_event.is_set():
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            return -2, "", "Cancelled by user", False
        if time.monotonic() > deadline:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            return -1, "", f"Timed out after {timeout}s", True
        time.sleep(0.15)
    stdout, stderr = proc.communicate()
    return proc.returncode or 0, stdout or "", stderr or "", False


def _detect_head_magic(file_path: Path) -> bytes:
    try:
        with open(file_path, "rb") as f:
            return f.read(512)
    except OSError:
        return b""


def _extract_single_target(
    target_file: Path,
    out_dir: Path,
    depth: int,
    max_depth: int,
    deadline: float,
    cancel_event: threading.Event,
    summary: ExtractionSummary,
    log_cb: LogCb,
) -> bool:
    """Attempt extraction of a single firmware/archive/filesystem file into `out_dir`."""
    if cancel_event.is_set():
        summary.cancelled = True
        return False
    remaining = int(deadline - time.monotonic())
    if remaining <= 2:
        summary.timed_out = True
        log_cb("WARN", "[extract] Total extraction timeout reached; stopping further recursion")
        return False

    tool_timeout = min(PER_TOOL_TIMEOUT_S, max(10, remaining))
    out_dir.mkdir(parents=True, exist_ok=True)
    head = _detect_head_magic(target_file)
    before_count = _count_files(out_dir)

    # 1. Pure-Python guarded ZIP extraction FIRST (enforces strict Zip Slip & symlink blocking!)
    if head.startswith(b"PK\x03\x04"):
        log_cb("INFO", f"[extract] Safe ZIP extraction on {target_file.name} (depth={depth})")
        try:
            cnt, blocked = safe_extract_zip(target_file, out_dir / "zip_extracted", log_cb=log_cb)
            summary.blocked_security_events.extend(blocked)
            if cnt > 0 or blocked:
                if "safe_zip" not in summary.extractors_used:
                    summary.extractors_used.append("safe_zip")
                log_cb("INFO", f"[extract] safe_zip extracted {cnt} file(s), blocked {len(blocked)} unsafe entry(ies)")
                if cnt > 0:
                    return True
                # If ZIP had ONLY blocked Zip Slip entries, do NOT pass it to external unblob/7z to bypass our guard!
                if blocked:
                    return False
        except Exception as exc:
            log_cb("WARN", f"[extract] safe_zip error on {target_file.name}: {exc}")

    # 2. Pure-Python guarded TAR extraction FIRST (blocks TAR traversal & symlink escapes)
    is_tar = (len(head) >= 265 and head[257:262] == b"ustar") or target_file.name.lower().endswith(
        (".tar", ".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2")
    )
    if is_tar:
        log_cb("INFO", f"[extract] Safe TAR extraction on {target_file.name} (depth={depth})")
        try:
            cnt, blocked = safe_extract_tar(target_file, out_dir / "tar_extracted", log_cb=log_cb)
            summary.blocked_security_events.extend(blocked)
            if cnt > 0 or blocked:
                if "safe_tar" not in summary.extractors_used:
                    summary.extractors_used.append("safe_tar")
                log_cb("INFO", f"[extract] safe_tar extracted {cnt} file(s), blocked {len(blocked)} unsafe entry(ies)")
                if cnt > 0:
                    return True
                if blocked:
                    return False
        except Exception as exc:
            log_cb("DEBUG", f"[extract] safe_tar fallback for {target_file.name}: {exc}")

    # 3. Direct specialized filesystem extractors when magic matches at offset 0
    if head.startswith((b"hsqs", b"sqsh")):
        if _try_squashfs(target_file, out_dir / "squashfs-root", tool_timeout, cancel_event, summary, log_cb):
            summary.filesystems_found += 1
            return True

    if head.startswith(b"UBI#"):
        if _try_ubi(target_file, out_dir / "ubi_extracted", tool_timeout, cancel_event, summary, log_cb):
            summary.filesystems_found += 1
            return True

    if head[:4] in (b"\x85\x19\x01\xe0", b"\x19\x85\xe0\x01"):
        if _try_jefferson(target_file, out_dir / "jffs2-root", tool_timeout, cancel_event, summary, log_cb):
            summary.filesystems_found += 1
            return True

    if head.startswith(b"\x04\x22\x4d\x18"):
        if _try_lz4(target_file, out_dir, tool_timeout, cancel_event, summary, log_cb):
            return True

    # 4. Primary universal extractor: unblob (handles nested FS, UBI, SquashFS, JFFS2, LZMA, CPIO, TRX, CHK, FIT, etc.)
    unblob_exe = tool_registry.get_path("unblob")
    if unblob_exe:
        unblob_out = out_dir / "unblob_out"
        unblob_out.mkdir(parents=True, exist_ok=True)
        # Bound unblob internal depth by our remaining depth budget
        rem_depth = max(1, max_depth - depth + 1)
        cmd = [
            unblob_exe,
            "-e",
            str(unblob_out),
            "-d",
            str(rem_depth),
            "-p",
            "2",
            str(target_file),
        ]
        log_cb("INFO", f"[extract] Running unblob (depth_limit={rem_depth}) on {target_file.name}")
        rc, stdout, stderr, timed_out = _run_subprocess_guarded(cmd, out_dir, tool_timeout, cancel_event)
        if timed_out:
            summary.timed_out = True
            log_cb("WARN", f"[extract] unblob timed out on {target_file.name}")
        elif rc == -2:
            summary.cancelled = True
            return False
        after_unblob = _count_files(unblob_out)
        if after_unblob > 0:
            if "unblob" not in summary.extractors_used:
                summary.extractors_used.append("unblob")
            log_cb("INFO", f"[extract] unblob extracted {after_unblob} file(s) from {target_file.name}")
            # Sanitize immediately after external tool runs!
            rep = sanitize_extracted_tree(unblob_out)
            summary.blocked_security_events.extend(rep.blocked_entries)
            return True
        else:
            log_cb("DEBUG", f"[extract] unblob produced 0 files (rc={rc}): {(stderr or stdout)[:180]}")

    # 5. Fallback / complementary universal extractor: binwalk -e --run-as=root
    binwalk_exe = tool_registry.get_path("binwalk")
    if binwalk_exe and not cancel_event.is_set():
        bw_dir = out_dir / "binwalk_out"
        bw_dir.mkdir(parents=True, exist_ok=True)
        cmd = [
            binwalk_exe,
            "-e",
            "--directory",
            str(bw_dir),
            "-d",
            str(max(1, max_depth - depth + 1)),
            "--run-as=root",
            str(target_file),
        ]
        log_cb("INFO", f"[extract] Running binwalk fallback on {target_file.name}")
        rc, stdout, stderr, timed_out = _run_subprocess_guarded(cmd, bw_dir, tool_timeout, cancel_event)
        if timed_out:
            summary.timed_out = True
            log_cb("WARN", f"[extract] binwalk timed out on {target_file.name}")
        elif rc == -2:
            summary.cancelled = True
            return False
        after_bw = _count_files(bw_dir)
        if after_bw > 0:
            if "binwalk" not in summary.extractors_used:
                summary.extractors_used.append("binwalk")
            log_cb("INFO", f"[extract] binwalk extracted {after_bw} file(s) from {target_file.name}")
            rep = sanitize_extracted_tree(bw_dir)
            summary.blocked_security_events.extend(rep.blocked_entries)
            return True
        else:
            log_cb("DEBUG", f"[extract] binwalk produced 0 files (rc={rc}): {(stderr or stdout)[:180]}")

    # 6. Fallback: 7z for multi-format archives / squashfs / cramfs / ext2 / fat / iso
    sevenz_exe = tool_registry.get_path("7z")
    if sevenz_exe and not cancel_event.is_set():
        z_dir = out_dir / "7z_out"
        z_dir.mkdir(parents=True, exist_ok=True)
        cmd = [sevenz_exe, "x", "-y", "-bd", f"-o{z_dir}", str(target_file)]
        rc, stdout, stderr, timed_out = _run_subprocess_guarded(cmd, out_dir, min(60, tool_timeout), cancel_event)
        if not timed_out and _count_files(z_dir) > 0:
            if "7z" not in summary.extractors_used:
                summary.extractors_used.append("7z")
            rep = sanitize_extracted_tree(z_dir)
            summary.blocked_security_events.extend(rep.blocked_entries)
            log_cb("INFO", f"[extract] 7z extracted {_count_files(z_dir)} file(s) from {target_file.name}")
            return True

    # 7. Fallback: raw gzip / xz / lzma single-file decompression
    if head.startswith(b"\x1f\x8b\x08"):
        try:
            dec = gzip.decompress(target_file.read_bytes())
            if dec:
                out_f = out_dir / f"{target_file.stem}.gunzip"
                out_f.write_bytes(dec)
                if "gzip" not in summary.extractors_used:
                    summary.extractors_used.append("gzip")
                return True
        except Exception:
            pass
    if head.startswith(b"\xfd7zXZ\x00"):
        try:
            dec = lzma.decompress(target_file.read_bytes())
            if dec:
                out_f = out_dir / f"{target_file.stem}.unxz"
                out_f.write_bytes(dec)
                if "lzma" not in summary.extractors_used:
                    summary.extractors_used.append("lzma")
                return True
        except Exception:
            pass

    return _count_files(out_dir) > before_count


def _try_squashfs(
    target_file: Path,
    dest_dir: Path,
    timeout: int,
    cancel_event: threading.Event,
    summary: ExtractionSummary,
    log_cb: LogCb,
) -> bool:
    for tool_id, flag_builder in (
        ("sasquatch", lambda exe: [exe, "-d", str(dest_dir), str(target_file)]),
        ("unsquashfs", lambda exe: [exe, "-f", "-no-xattrs", "-d", str(dest_dir), str(target_file)]),
    ):
        exe = tool_registry.get_path(tool_id)
        if not exe:
            continue
        cmd = flag_builder(exe)
        rc, _, stderr, timed_out = _run_subprocess_guarded(cmd, dest_dir.parent, timeout, cancel_event)
        if not timed_out and _count_files(dest_dir) > 0:
            if tool_id not in summary.extractors_used:
                summary.extractors_used.append(tool_id)
            log_cb("INFO", f"[extract] {tool_id} extracted {_count_files(dest_dir)} file(s) from SquashFS {target_file.name}")
            rep = sanitize_extracted_tree(dest_dir)
            summary.blocked_security_events.extend(rep.blocked_entries)
            return True
        log_cb("DEBUG", f"[extract] {tool_id} rc={rc}: {stderr[:140]}")
    return False


def _try_ubi(
    target_file: Path,
    dest_dir: Path,
    timeout: int,
    cancel_event: threading.Event,
    summary: ExtractionSummary,
    log_cb: LogCb,
) -> bool:
    exe = tool_registry.get_path("ubi_reader")
    if not exe:
        return False
    dest_dir.mkdir(parents=True, exist_ok=True)
    # Try ubireader_extract_files first; also try ubireader_extract_images for SquashFS-in-UBI volumes!
    extracted_any = False
    for bin_name in ("ubireader_extract_files", "ubireader_extract_images"):
        cand = Path(exe).parent / bin_name
        tool_path = str(cand) if cand.is_file() else (shutil.which(bin_name, path=tool_registry.get_env()["PATH"]) or None)
        if not tool_path:
            continue
        sub = dest_dir / bin_name.replace("ubireader_extract_", "")
        sub.mkdir(parents=True, exist_ok=True)
        rc, _, _, timed_out = _run_subprocess_guarded([tool_path, "-o", str(sub), str(target_file)], dest_dir, timeout, cancel_event)
        if not timed_out and _count_files(sub) > 0:
            extracted_any = True
            if "ubi_reader" not in summary.extractors_used:
                summary.extractors_used.append("ubi_reader")
            log_cb("INFO", f"[extract] {bin_name} extracted {_count_files(sub)} file(s) from UBI {target_file.name}")
            rep = sanitize_extracted_tree(sub)
            summary.blocked_security_events.extend(rep.blocked_entries)
    return extracted_any


def _try_jefferson(
    target_file: Path,
    dest_dir: Path,
    timeout: int,
    cancel_event: threading.Event,
    summary: ExtractionSummary,
    log_cb: LogCb,
) -> bool:
    exe = tool_registry.get_path("jefferson")
    if not exe:
        return False
    rc, _, _, timed_out = _run_subprocess_guarded([exe, "-d", str(dest_dir), str(target_file)], dest_dir.parent, timeout, cancel_event)
    if not timed_out and _count_files(dest_dir) > 0:
        if "jefferson" not in summary.extractors_used:
            summary.extractors_used.append("jefferson")
        log_cb("INFO", f"[extract] jefferson extracted {_count_files(dest_dir)} file(s) from JFFS2 {target_file.name}")
        rep = sanitize_extracted_tree(dest_dir)
        summary.blocked_security_events.extend(rep.blocked_entries)
        return True
    return False


def _try_lz4(
    target_file: Path,
    dest_dir: Path,
    timeout: int,
    cancel_event: threading.Event,
    summary: ExtractionSummary,
    log_cb: LogCb,
) -> bool:
    exe = tool_registry.get_path("lz4")
    if not exe:
        return False
    out_file = dest_dir / f"{target_file.stem}.unlz4"
    rc, _, _, timed_out = _run_subprocess_guarded([exe, "-d", "-f", str(target_file), str(out_file)], dest_dir, timeout, cancel_event)
    if not timed_out and rc == 0 and out_file.is_file() and out_file.stat().st_size > 0:
        if "lz4" not in summary.extractors_used:
            summary.extractors_used.append("lz4")
        log_cb("INFO", f"[extract] lz4 decompressed {target_file.name} -> {out_file.stat().st_size:,} bytes")
        return True
    return False


def _find_nested_candidates(root_dir: Path, already_processed: set[str]) -> list[Path]:
    """Locate nested firmware/filesystem/archive blobs inside `root_dir` for next recursion level."""
    candidates: list[Path] = []
    container_magics = (
        b"hsqs",
        b"sqsh",
        b"UBI#",
        b"PK\x03\x04",
        b"\x1f\x8b\x08",
        b"\xfd7zXZ\x00",
        b"\x04\x22\x4d\x18",
        b"\x27\x05\x19\x56",
        b"\xd0\x0d\xfe\xed",
        b"070701",
        b"HDR0",
        b"7z\xbc\xaf\x27\x1c",
    )
    for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False):
        dp = Path(dirpath)
        dirnames[:] = [d for d in dirnames if not (dp / d).is_symlink()]
        for fn in filenames:
            p = dp / fn
            if p.is_symlink() or not p.is_file():
                continue
            key = str(p.resolve())
            if key in already_processed:
                continue
            try:
                sz = p.stat().st_size
            except OSError:
                continue
            if sz < 256 or sz > 300 * 1024 * 1024:
                continue
            head = _detect_head_magic(p)
            if head.startswith(container_magics) or (len(head) >= 265 and head[257:262] == b"ustar"):
                candidates.append(p)
    # Prioritize largest blobs first, limit to 16 per recursion level for predictability
    candidates.sort(key=lambda x: x.stat().st_size, reverse=True)
    return candidates[:16]


def run_recursive_extraction(
    input_targets: list[Path],
    extracted_root: Path,
    max_depth: int = DEFAULT_RECURSION_DEPTH,
    cancel_event: Optional[threading.Event] = None,
    log_cb: Optional[LogCb] = None,
) -> ExtractionSummary:
    """
    Recursively extract `input_targets` into `extracted_root` using our guarded toolchain.
    Enforces:
      - Zip Slip & TAR traversal blocking
      - Symlink escape removal & special file removal
      - Per-tool & total timeouts
      - Max recursion depth, max extracted files, max extracted bytes
    """
    if cancel_event is None:
        cancel_event = threading.Event()
    if log_cb is None:
        log_cb = lambda _lvl, _msg: None

    bounded_depth = min(max(1, max_depth), MAX_RECURSION_DEPTH)
    deadline = time.monotonic() + TOTAL_TIMEOUT_S
    extracted_root.mkdir(parents=True, exist_ok=True)
    summary = ExtractionSummary()
    processed: set[str] = set()

    # Depth 1: primary input target(s)
    for idx, target in enumerate(input_targets):
        if cancel_event.is_set():
            summary.cancelled = True
            break
        if not target.is_file():
            continue
        processed.add(str(target.resolve()))
        sub_out = extracted_root if len(input_targets) == 1 else (extracted_root / f"part_{idx}_{target.stem}")
        _extract_single_target(target, sub_out, 1, bounded_depth, deadline, cancel_event, summary, log_cb)

    # Subsequent recursive passes for nested SquashFS/UBI/CPIO/LZ4/TAR/ZIP blobs not yet unpacked
    for depth in range(2, bounded_depth + 1):
        if cancel_event.is_set() or summary.timed_out:
            break
        nested = _find_nested_candidates(extracted_root, processed)
        if not nested:
            break
        log_cb("INFO", f"[extract] Depth {depth}: found {len(nested)} nested container(s) to inspect")
        progressed = False
        for cand in nested:
            if cancel_event.is_set() or time.monotonic() >= deadline:
                break
            processed.add(str(cand.resolve()))
            sub_dir = cand.parent / f"{cand.name}_extracted"
            if sub_dir.exists() and _count_files(sub_dir) > 0:
                continue
            ok = _extract_single_target(cand, sub_dir, depth, bounded_depth, deadline, cancel_event, summary, log_cb)
            if ok:
                progressed = True
        if not progressed:
            break

    # Final strict sandbox sanitization pass
    san_report = sanitize_extracted_tree(
        extracted_root,
        max_files=MAX_EXTRACTED_FILES,
        max_bytes=MAX_EXTRACTED_BYTES,
    )
    summary.sanitize_report = san_report
    summary.blocked_security_events.extend(san_report.blocked_entries)
    if san_report.removed_symlinks or san_report.removed_special_files or san_report.removed_oversize_or_excess:
        log_cb(
            "WARN",
            f"[security] Sandbox sanitizer removed {san_report.removed_symlinks} escaping symlink(s), "
            f"{san_report.removed_special_files} special file(s), {san_report.removed_oversize_or_excess} excess file(s)",
        )

    # Estimate filesystems found by checking classic rootfs markers (bin/ + etc/ or squashfs/ubi/jffs2 dirs)
    fs_markers = 0
    for dirpath, dirnames, _ in os.walk(extracted_root, followlinks=False):
        dset = set(dirnames)
        if ("etc" in dset and ("bin" in dset or "sbin" in dset or "usr" in dset)):
            fs_markers += 1
    summary.filesystems_found = max(summary.filesystems_found, fs_markers)
    return summary
