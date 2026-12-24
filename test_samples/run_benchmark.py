#!/usr/bin/env python3
"""
Real-Firmware & Config Corpus Benchmark Runner
Runs all samples listed in test_samples/manifest.json against the live
Firmware Decrypt Web Platform HTTP API and records structured metrics.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_MANIFEST = SCRIPT_DIR / "manifest.json"
DEFAULT_OUTPUT = SCRIPT_DIR / "benchmark_results.json"


def compute_hashes(file_path: Path) -> tuple[str, str, int]:
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    size = 0
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            md5.update(chunk)
            sha256.update(chunk)
            size += len(chunk)
    return md5.hexdigest(), sha256.hexdigest(), size


def http_json(url: str, method: str = "GET", timeout: int = 30) -> tuple[int, Any]:
    req = urllib.request.Request(url, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(body)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(body)
        except Exception:
            return exc.code, {"detail": body}


def build_multipart(
    fields: dict[str, str],
    file_field: str,
    file_path: Path,
) -> tuple[bytes, str]:
    boundary = f"----FirmwareBenchBoundary{int(time.time() * 1000)}"
    parts: list[bytes] = []
    for k, v in fields.items():
        parts.append(f"--{boundary}\r\n".encode())
        parts.append(f'Content-Disposition: form-data; name="{k}"\r\n\r\n'.encode())
        parts.append(f"{v}\r\n".encode())

    filename = file_path.name
    file_bytes = file_path.read_bytes()
    parts.append(f"--{boundary}\r\n".encode())
    parts.append(
        f'Content-Disposition: form-data; name="{file_field}"; filename="{filename}"\r\n'.encode()
    )
    parts.append(b"Content-Type: application/octet-stream\r\n\r\n")
    parts.append(file_bytes)
    parts.append(b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    body = b"".join(parts)
    content_type = f"multipart/form-data; boundary={boundary}"
    return body, content_type


def http_multipart_json(
    url: str,
    fields: dict[str, str],
    file_field: str,
    file_path: Path,
    timeout: int = 120,
) -> tuple[int, Any]:
    body, content_type = build_multipart(fields, file_field, file_path)
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": content_type,
            "Content-Length": str(len(body)),
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, {"detail": raw}


def run_firmware_sample(
    base_url: str,
    sample: dict[str, Any],
    poll_timeout: int = 300,
) -> dict[str, Any]:
    file_path = SCRIPT_DIR / sample["local_path"]
    if not file_path.exists():
        return {
            "id": sample["id"],
            "name": sample["name"],
            "corpus_type": sample.get("corpus_type", "real"),
            "status": "missing_file",
            "error_message": f"Local file not found: {file_path}",
        }

    md5, sha256, size = compute_hashes(file_path)
    t0 = time.monotonic()

    fields = {
        "vendor_hint": sample.get("vendor_hint", "auto"),
        "enable_pre_decrypt": "true",
        "enable_decrypt": "true",
        "enable_extract": "true",
        "max_depth": str(sample.get("max_depth", 3)),
    }
    if sample.get("password"):
        fields["password"] = sample["password"]

    status_code, resp = http_multipart_json(
        f"{base_url}/api/tasks/upload",
        fields=fields,
        file_field="files",
        file_path=file_path,
        timeout=120,
    )
    if status_code not in (200, 201):
        return {
            "id": sample["id"],
            "name": sample["name"],
            "corpus_type": sample.get("corpus_type", "real"),
            "filename": file_path.name,
            "size": size,
            "md5": md5,
            "sha256": sha256,
            "status": "upload_failed",
            "http_status": status_code,
            "error_message": str(resp),
        }

    task_obj = resp.get("task") or (resp.get("tasks") or [{}])[0]
    task_id = task_obj.get("id")
    if not task_id:
        return {
            "id": sample["id"],
            "name": sample["name"],
            "corpus_type": sample.get("corpus_type", "real"),
            "status": "upload_failed",
            "error_message": f"No task id in response: {resp}",
        }

    detail: dict[str, Any] = {}
    deadline = time.monotonic() + poll_timeout
    while time.monotonic() < deadline:
        code, data = http_json(f"{base_url}/api/tasks/{task_id}", timeout=30)
        if code == 200 and isinstance(data, dict):
            detail = data
            st = detail.get("status")
            if st in ("completed", "failed", "cancelled"):
                break
        time.sleep(1.0)

    wall_ms = int((time.monotonic() - t0) * 1000)

    # Also verify MCP report endpoint
    mcp_code, mcp_data = http_json(
        f"{base_url}/api/tasks/{task_id}/mcp-report", timeout=30
    )
    mcp_ok = mcp_code == 200 and isinstance(mcp_data, dict) and "task" in mcp_data

    # Extract concise metrics
    entropy = detail.get("entropy") or {}
    signatures = detail.get("signatures") or []
    pipeline = detail.get("pipeline") or []
    logs = detail.get("logs") or []

    key_logs = [
        f"[{entry.get('stage', '')}] {entry.get('message', '')}"
        for entry in logs
        if entry.get("level") in ("INFO", "WARNING", "ERROR")
    ]
    # Keep first 6 + last 6 log highlights if verbose
    if len(key_logs) > 12:
        key_logs = key_logs[:6] + ["..."] + key_logs[-6:]

    return {
        "id": sample["id"],
        "name": sample["name"],
        "category": sample.get("category", ""),
        "corpus_type": sample.get("corpus_type", "real"),
        "vendor_expected": sample.get("vendor", ""),
        "format_expected": sample.get("format", ""),
        "filename": file_path.name,
        "size": size,
        "md5": md5,
        "sha256": sha256,
        "task_id": task_id,
        "status": detail.get("status", "timeout"),
        "stage": detail.get("stage"),
        "detected_vendor": detail.get("detected_vendor"),
        "detected_format": detail.get("detected_format"),
        "detected_arch": detail.get("detected_arch"),
        "architectures": detail.get("architectures") or [],
        "decryption_status": detail.get("decryption_status"),
        "decryptor_used": detail.get("decryptor_used"),
        "decryption_summary": detail.get("decryption_summary"),
        "has_decrypted_output": detail.get("has_decrypted_output", False),
        "has_extracted_files": detail.get("has_extracted_files", False),
        "filesystem_count": detail.get("filesystem_count", 0),
        "extracted_files_count": detail.get("extracted_files_count", 0),
        "extracted_dirs_count": detail.get("extracted_dirs_count", 0),
        "extracted_size": detail.get("extracted_size", 0),
        "elf_count": detail.get("elf_count", 0),
        "duration_ms": detail.get("duration_ms"),
        "wall_time_ms": wall_ms,
        "entropy_summary": {
            "min": entropy.get("min"),
            "max": entropy.get("max"),
            "mean": entropy.get("mean"),
            "overall_class": entropy.get("overall_class"),
            "sample_count": entropy.get("sample_count"),
        },
        "signature_hits": [
            {
                "offset_hex": s.get("offset_hex"),
                "name": s.get("name"),
                "vendor": s.get("vendor"),
                "category": s.get("category"),
                "confidence": s.get("confidence"),
            }
            for s in signatures[:15]
        ],
        "signature_hits_total": len(signatures),
        "pipeline_steps": [
            {
                "stage": p.get("stage"),
                "plugin_id": p.get("plugin_id"),
                "status": p.get("status"),
                "summary": p.get("summary"),
                "duration_ms": p.get("duration_ms"),
            }
            for p in pipeline
        ],
        "key_logs": key_logs,
        "mcp_report_ok": mcp_ok,
        "error_message": detail.get("error_message"),
    }


def run_config_sample(base_url: str, sample: dict[str, Any]) -> dict[str, Any]:
    file_path = SCRIPT_DIR / sample["local_path"]
    if not file_path.exists():
        return {
            "id": sample["id"],
            "name": sample["name"],
            "corpus_type": sample.get("corpus_type", "real"),
            "success": False,
            "error_message": f"Local file not found: {file_path}",
        }

    md5, sha256, size = compute_hashes(file_path)
    fields = {"vendor_hint": sample.get("vendor_hint", "auto")}
    if sample.get("password"):
        fields["password"] = sample["password"]
    if sample.get("model_hint"):
        fields["model_hint"] = sample["model_hint"]

    t0 = time.monotonic()
    code, resp = http_multipart_json(
        f"{base_url}/api/config/decrypt",
        fields=fields,
        file_field="file",
        file_path=file_path,
        timeout=60,
    )
    wall_ms = int((time.monotonic() - t0) * 1000)

    if code != 200 or not isinstance(resp, dict):
        return {
            "id": sample["id"],
            "name": sample["name"],
            "corpus_type": sample.get("corpus_type", "real"),
            "filename": file_path.name,
            "size": size,
            "md5": md5,
            "sha256": sha256,
            "success": False,
            "http_status": code,
            "error_message": str(resp),
            "wall_time_ms": wall_ms,
        }

    preview = (resp.get("plaintext_preview") or "")[:240]
    return {
        "id": sample["id"],
        "name": sample["name"],
        "category": sample.get("category", "config"),
        "corpus_type": sample.get("corpus_type", "real"),
        "filename": file_path.name,
        "size": size,
        "md5": md5,
        "sha256": sha256,
        "config_id": resp.get("id"),
        "success": resp.get("success", False),
        "vendor": resp.get("vendor"),
        "format": resp.get("format"),
        "plugin_id": resp.get("plugin_id"),
        "plugin_name": resp.get("plugin_name"),
        "confidence": resp.get("confidence"),
        "output_size": resp.get("output_size"),
        "is_text": resp.get("is_text"),
        "plaintext_preview": preview,
        "duration_ms": resp.get("duration_ms"),
        "wall_time_ms": wall_ms,
        "logs": resp.get("logs") or [],
    }


def print_summary_table(results: dict[str, Any]) -> None:
    print("\n=== FIRMWARE BENCHMARK SUMMARY ===")
    header = (
        f"{'ID':<22} | {'Type':<9} | {'Vendor':<12} | {'Arch':<16} | "
        f"{'Entropy':<12} | {'DecStatus':<18} | {'Plugin':<18} | "
        f"{'FS':>3} | {'Files':>6} | {'ELFs':>5} | {'Time(s)':>7}"
    )
    print(header)
    print("-" * len(header))
    for r in results.get("firmware_results", []):
        ent = r.get("entropy_summary") or {}
        ent_str = (
            f"{ent.get('mean', 0):.2f}({(ent.get('overall_class') or '?')[:4]})"
            if ent.get("mean") is not None
            else "-"
        )
        dur_s = (
            f"{(r.get('duration_ms') or r.get('wall_time_ms') or 0) / 1000:.2f}"
        )
        print(
            f"{str(r.get('id', ''))[:22]:<22} | "
            f"{str(r.get('corpus_type', ''))[:9]:<9} | "
            f"{str(r.get('detected_vendor') or '-')[:12]:<12} | "
            f"{str(r.get('detected_arch') or '-')[:16]:<16} | "
            f"{ent_str:<12} | "
            f"{str(r.get('decryption_status') or r.get('status') or '-')[:18]:<18} | "
            f"{str(r.get('decryptor_used') or '-')[:18]:<18} | "
            f"{int(r.get('filesystem_count') or 0):>3} | "
            f"{int(r.get('extracted_files_count') or 0):>6} | "
            f"{int(r.get('elf_count') or 0):>5} | "
            f"{dur_s:>7}"
        )

    cfg_results = results.get("config_results", [])
    if cfg_results:
        print("\n=== CONFIG DECRYPTION SUMMARY ===")
        for c in cfg_results:
            print(
                f"- {c.get('id')} ({c.get('corpus_type')}): success={c.get('success')} "
                f"vendor={c.get('vendor')} plugin={c.get('plugin_id')} "
                f"out_bytes={c.get('output_size')} time={c.get('duration_ms')}ms"
            )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run real firmware corpus benchmark against local web platform."
    )
    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:8000",
        help="Base URL of the local firmware-decrypt-web server",
    )
    parser.add_argument(
        "--manifest",
        default=str(DEFAULT_MANIFEST),
        help="Path to manifest.json",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT),
        help="Path to write structured benchmark_results.json",
    )
    parser.add_argument(
        "--only",
        nargs="*",
        help="Optional list of sample IDs to run",
    )
    parser.add_argument(
        "--real-only",
        action="store_true",
        help="Skip synthetic regression fixtures",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=300,
        help="Per-sample polling timeout in seconds",
    )
    args = parser.parse_args()

    base_url = args.base_url.rstrip("/")
    manifest_path = Path(args.manifest)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    # Health & capabilities check
    h_code, health = http_json(f"{base_url}/api/health", timeout=15)
    if h_code != 200:
        print(f"ERROR: Server health check failed ({h_code}): {health}", file=sys.stderr)
        return 1
    c_code, capabilities = http_json(f"{base_url}/api/capabilities", timeout=15)

    print(
        f"Connected to {base_url} | status={health.get('status')} "
        f"tools={health.get('tools_available')}/{health.get('tools_total')}"
    )

    samples = manifest.get("samples", [])
    if args.only:
        only_set = set(args.only)
        samples = [s for s in samples if s["id"] in only_set]
    if args.real_only:
        samples = [s for s in samples if s.get("corpus_type") == "real"]

    firmware_results: list[dict[str, Any]] = []
    config_results: list[dict[str, Any]] = []

    for idx, sample in enumerate(samples, 1):
        stype = sample.get("sample_type", "firmware")
        print(
            f"[{idx}/{len(samples)}] Running {sample['id']} "
            f"({sample.get('corpus_type', 'real')}, {stype}) -> {sample['local_path']} ..."
        )
        if stype == "config":
            res = run_config_sample(base_url, sample)
            config_results.append(res)
            print(
                f"    -> success={res.get('success')} vendor={res.get('vendor')} "
                f"plugin={res.get('plugin_id')} out={res.get('output_size')}B"
            )
        else:
            res = run_firmware_sample(base_url, sample, poll_timeout=args.timeout)
            firmware_results.append(res)
            print(
                f"    -> status={res.get('status')} dec={res.get('decryption_status')} "
                f"plugin={res.get('decryptor_used')} vendor={res.get('detected_vendor')} "
                f"arch={res.get('detected_arch')} files={res.get('extracted_files_count')} "
                f"elfs={res.get('elf_count')} time={res.get('duration_ms')}ms"
            )

    output_data = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "base_url": base_url,
        "health": health,
        "capabilities_summary": {
            "pre_decryptors": len(capabilities.get("pre_decryptors", []))
            if isinstance(capabilities, dict)
            else 0,
            "decryptors": len(capabilities.get("decryptors", []))
            if isinstance(capabilities, dict)
            else 0,
            "config_decryptors": len(capabilities.get("config_decryptors", []))
            if isinstance(capabilities, dict)
            else 0,
            "extractors": len(capabilities.get("extractors", []))
            if isinstance(capabilities, dict)
            else 0,
        },
        "firmware_results": firmware_results,
        "config_results": config_results,
    }

    out_path = Path(args.output)
    out_path.write_text(
        json.dumps(output_data, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print_summary_table(output_data)
    print(f"\nSaved full benchmark results to: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
