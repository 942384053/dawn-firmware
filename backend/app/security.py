from __future__ import annotations

import os
import posixpath
import re
import shutil
import stat
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from .config import MAX_EXTRACTED_BYTES, MAX_EXTRACTED_FILES


class SandboxSecurityError(Exception):
    """Raised when path traversal, Zip Slip, or sandbox escape is detected."""


def sanitize_filename(filename: str) -> str:
    """Keep a safe basename without directory traversal characters."""
    raw = os.path.basename(filename.replace("\\", "/")).strip()
    raw = re.sub(r"[\x00-\x1f<>:\"|?*]", "_", raw)
    if not raw or raw in {".", ".."}:
        return "firmware.bin"
    return raw[:180]


def resolve_within_sandbox(sandbox_root: Path, rel_path: str, allow_symlink_self: bool = False) -> Path:
    """
    Validate and resolve `rel_path` strictly inside `sandbox_root`.
    Blocks absolute paths, null bytes, '..' traversal, and symlink escapes.
    """
    if "\x00" in rel_path:
        raise SandboxSecurityError("Null byte in path")
    norm = rel_path.replace("\\", "/").lstrip("/")
    if not norm or norm in {".", ".."}:
        raise SandboxSecurityError("Empty or root path not allowed")

    # Check raw segments before resolution
    parts = [p for p in norm.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise SandboxSecurityError(f"Path traversal blocked: {rel_path}")

    root_real = sandbox_root.resolve()
    candidate = root_real.joinpath(*parts)

    # Check every parent component so no intermediate symlink escapes sandbox
    cur = root_real
    for idx, part in enumerate(parts):
        cur = cur / part
        is_last = idx == len(parts) - 1
        if cur.is_symlink():
            if is_last and allow_symlink_self:
                return cur
            target_real = cur.resolve()
            if not _is_subpath(target_real, root_real):
                raise SandboxSecurityError(f"Symlink escape blocked: {rel_path}")
        elif not is_last:
            # Ensure intermediate path stays inside root
            if not _is_subpath(cur.resolve(), root_real):
                raise SandboxSecurityError(f"Path escape blocked: {rel_path}")

    resolved = candidate.resolve()
    if not _is_subpath(resolved, root_real):
        raise SandboxSecurityError(f"Resolved path escapes sandbox: {rel_path}")
    return resolved


def _is_subpath(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def is_safe_archive_member_name(name: str) -> bool:
    """Return True iff an archive entry path stays strictly relative and inside destination."""
    if not name or "\x00" in name:
        return False
    cleaned = name.replace("\\", "/")
    if cleaned.startswith("/") or re.match(r"^[A-Za-z]:", cleaned):
        return False
    norm = posixpath.normpath(cleaned)
    if norm in (".", "..") or norm.startswith("../") or "/../" in norm:
        return False
    return True


@dataclass
class SanitizeReport:
    removed_symlinks: int = 0
    removed_special_files: int = 0
    removed_oversize_or_excess: int = 0
    total_files: int = 0
    total_bytes: int = 0
    blocked_entries: list[str] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.blocked_entries is None:
            self.blocked_entries = []


def sanitize_extracted_tree(
    root: Path,
    max_files: int = MAX_EXTRACTED_FILES,
    max_bytes: int = MAX_EXTRACTED_BYTES,
) -> SanitizeReport:
    """
    Post-extraction security audit & cleanup inside `root`:
    - Removes symlinks whose resolved target points outside `root` (or absolute symlinks escaping sandbox).
    - Removes device nodes / FIFOs / sockets.
    - Fixes restrictive permissions (chmod u+rX) so indexer & zip packer can read cleanly.
    - Enforces max file count and max total size.
    """
    report = SanitizeReport()
    root_real = root.resolve()
    if not root_real.exists():
        return report

    # First pass: make directories readable/traversable without following symlinks
    for dirpath, dirnames, filenames in os.walk(root_real, topdown=True, followlinks=False):
        dp = Path(dirpath)
        try:
            st = os.lstat(dp)
            if not (st.st_mode & stat.S_IRWXU):
                os.chmod(dp, st.st_mode | stat.S_IRWXU)
        except OSError:
            pass

        # Prune symlinked directories from traversal and validate them
        safe_dirs: list[str] = []
        for d in dirnames:
            full = dp / d
            if full.is_symlink():
                target_str = os.readlink(full)
                resolved_target = (dp / target_str).resolve() if not os.path.isabs(target_str) else Path(target_str).resolve()
                if os.path.isabs(target_str) or not _is_subpath(resolved_target, root_real):
                    try:
                        full.unlink()
                        report.removed_symlinks += 1
                        report.blocked_entries.append(f"symlink-dir-escape:{full.relative_to(root_real)}->{target_str}")
                    except OSError:
                        pass
                # Never descend into symlinks
                continue
            safe_dirs.append(d)
        dirnames[:] = safe_dirs

        for fn in filenames:
            full = dp / fn
            try:
                st = os.lstat(full)
            except OSError:
                continue

            mode = st.st_mode
            if stat.S_ISLNK(mode):
                target_str = os.readlink(full)
                resolved_target = (dp / target_str).resolve() if not os.path.isabs(target_str) else Path(target_str).resolve()
                if os.path.isabs(target_str) or not _is_subpath(resolved_target, root_real):
                    try:
                        full.unlink()
                        report.removed_symlinks += 1
                        report.blocked_entries.append(f"symlink-escape:{full.relative_to(root_real)}->{target_str}")
                    except OSError:
                        pass
                continue

            if not stat.S_ISREG(mode):
                # Block FIFO, sockets, char/block devices
                try:
                    full.unlink()
                    report.removed_special_files += 1
                    report.blocked_entries.append(f"special-file:{full.relative_to(root_real)}")
                except OSError:
                    pass
                continue

            # Ensure readable
            if not (mode & stat.S_IRUSR):
                try:
                    os.chmod(full, mode | stat.S_IRUSR)
                except OSError:
                    pass

            report.total_files += 1
            report.total_bytes += st.st_size
            if report.total_files > max_files or report.total_bytes > max_bytes:
                try:
                    full.unlink()
                    report.removed_oversize_or_excess += 1
                except OSError:
                    pass

    return report


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    password: Optional[bytes] = None,
    max_files: int = MAX_EXTRACTED_FILES,
    max_bytes: int = MAX_EXTRACTED_BYTES,
    log_cb: Optional[Callable[[str, str], None]] = None,
) -> tuple[int, list[str]]:
    """Extract a ZIP archive while strictly blocking Zip Slip, symlinks, and zip bombs."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_real = dest_dir.resolve()
    extracted = 0
    total_written = 0
    blocked: list[str] = []

    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            name = info.filename
            if not is_safe_archive_member_name(name):
                msg = f"Blocked Zip Slip member: {name}"
                blocked.append(msg)
                if log_cb:
                    log_cb("WARN", msg)
                continue

            # Check unix symlink bit in external_attr
            unix_mode = info.external_attr >> 16
            if stat.S_ISLNK(unix_mode):
                msg = f"Blocked symlink member in ZIP: {name}"
                blocked.append(msg)
                if log_cb:
                    log_cb("WARN", msg)
                continue

            target = (dest_real / name.replace("\\", "/")).resolve()
            if not _is_subpath(target, dest_real):
                msg = f"Blocked resolved Zip Slip member: {name}"
                blocked.append(msg)
                if log_cb:
                    log_cb("WARN", msg)
                continue

            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue

            if extracted >= max_files:
                msg = f"Max file limit ({max_files}) reached during ZIP extraction"
                blocked.append(msg)
                if log_cb:
                    log_cb("WARN", msg)
                break

            target.parent.mkdir(parents=True, exist_ok=True)
            try:
                with zf.open(info, "r", pwd=password) as src, open(target, "wb") as dst:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        total_written += len(chunk)
                        if total_written > max_bytes:
                            dst.close()
                            target.unlink(missing_ok=True)
                            msg = f"Max extracted bytes ({max_bytes}) exceeded during ZIP extraction"
                            blocked.append(msg)
                            if log_cb:
                                log_cb("WARN", msg)
                            return extracted, blocked
                        dst.write(chunk)
                extracted += 1
            except RuntimeError as exc:
                # Encrypted zip entry with wrong/missing password
                if log_cb:
                    log_cb("WARN", f"ZIP member {name} extraction failed: {exc}")
                blocked.append(f"zip-error:{name}:{exc}")
                break

    return extracted, blocked


def safe_extract_tar(
    tar_path: Path,
    dest_dir: Path,
    max_files: int = MAX_EXTRACTED_FILES,
    max_bytes: int = MAX_EXTRACTED_BYTES,
    log_cb: Optional[Callable[[str, str], None]] = None,
) -> tuple[int, list[str]]:
    """Extract a TAR (plain/gz/bz2/xz) archive while strictly blocking path traversal and escaping symlinks."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_real = dest_dir.resolve()
    extracted = 0
    total_written = 0
    blocked: list[str] = []

    with tarfile.open(tar_path, "r:*") as tf:
        for member in tf.getmembers():
            name = member.name
            if not is_safe_archive_member_name(name):
                msg = f"Blocked TAR path traversal member: {name}"
                blocked.append(msg)
                if log_cb:
                    log_cb("WARN", msg)
                continue

            target = (dest_real / name.replace("\\", "/")).resolve()
            if not _is_subpath(target, dest_real):
                msg = f"Blocked resolved TAR path escape: {name}"
                blocked.append(msg)
                if log_cb:
                    log_cb("WARN", msg)
                continue

            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue

            if member.issym() or member.islnk():
                link_target = member.linkname
                if os.path.isabs(link_target):
                    msg = f"Blocked absolute TAR symlink/hardlink: {name} -> {link_target}"
                    blocked.append(msg)
                    if log_cb:
                        log_cb("WARN", msg)
                    continue
                resolved_link = (target.parent / link_target).resolve()
                if not _is_subpath(resolved_link, dest_real):
                    msg = f"Blocked escaping TAR symlink/hardlink: {name} -> {link_target}"
                    blocked.append(msg)
                    if log_cb:
                        log_cb("WARN", msg)
                    continue
                # Safe internal symlink only
                if member.issym():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    try:
                        if target.exists() or target.is_symlink():
                            target.unlink()
                        os.symlink(link_target, target)
                    except OSError:
                        pass
                continue

            if not member.isfile():
                blocked.append(f"Blocked special TAR member: {name}")
                continue

            if extracted >= max_files:
                blocked.append(f"Max file limit ({max_files}) reached during TAR extraction")
                break

            target.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(member)
            if src is None:
                continue
            with src, open(target, "wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    total_written += len(chunk)
                    if total_written > max_bytes:
                        dst.close()
                        target.unlink(missing_ok=True)
                        blocked.append(f"Max extracted bytes ({max_bytes}) exceeded during TAR extraction")
                        return extracted, blocked
                    dst.write(chunk)
            extracted += 1

    return extracted, blocked


def create_safe_zip_bundle(source_dir: Path, output_zip: Path) -> int:
    """Create a ZIP bundle from `source_dir` including only regular files strictly within sandbox."""
    root_real = source_dir.resolve()
    count = 0
    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for dirpath, dirnames, filenames in os.walk(root_real, topdown=True, followlinks=False):
            dp = Path(dirpath)
            dirnames[:] = [d for d in dirnames if not (dp / d).is_symlink()]
            for fn in filenames:
                full = dp / fn
                if full.is_symlink() or not full.is_file():
                    continue
                resolved = full.resolve()
                if not _is_subpath(resolved, root_real):
                    continue
                arcname = str(full.relative_to(root_real)).replace("\\", "/")
                try:
                    zf.write(full, arcname=arcname)
                    count += 1
                except OSError:
                    continue
    return count


def safe_rmtree(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path, ignore_errors=True)
