from __future__ import annotations

import math
from pathlib import Path
from typing import Any

from ..config import (
    ENTROPY_COMPRESSED_MAX,
    ENTROPY_PLAINTEXT_MAX,
    ENTROPY_TARGET_POINTS,
)


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte (0.0 to 8.0)."""
    n = len(data)
    if n == 0:
        return 0.0
    # Fast byte frequency counting in C via bytes.count for 256 byte values
    ent = 0.0
    for b in range(256):
        c = data.count(b)
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(min(max(ent, 0.0), 8.0), 4)


def classify_entropy(val: float) -> str:
    if val < ENTROPY_PLAINTEXT_MAX:
        return "plaintext"
    if val < ENTROPY_COMPRESSED_MAX:
        return "compressed"
    return "encrypted"


def compute_file_entropy(
    file_path: Path,
    target_points: int = ENTROPY_TARGET_POINTS,
) -> dict[str, Any]:
    """
    Compute sliding-window Shannon entropy curve across `file_path`.
    Produces up to `target_points` (256-512) sampled points with byte offset,
    entropy (0.0-8.0), and region classification (plaintext / compressed / encrypted),
    plus merged contiguous region segments and summary statistics.
    """
    file_size = file_path.stat().st_size
    if file_size == 0:
        return {
            "sample_count": 0,
            "window_size": 0,
            "min": 0.0,
            "max": 0.0,
            "mean": 0.0,
            "overall_class": "plaintext",
            "thresholds": {
                "plaintext_max": ENTROPY_PLAINTEXT_MAX,
                "compressed_max": ENTROPY_COMPRESSED_MAX,
            },
            "regions": [],
            "points": [],
        }

    # Choose sampling window so large files (up to 512MB) remain super fast (<150ms)
    num_samples = min(max(target_points, 64), 512)
    if file_size <= 4096:
        num_samples = max(1, min(64, file_size // 64 or 1))
        step = max(1, file_size // num_samples)
        window_size = min(256, file_size)
    else:
        step = max(1, file_size // num_samples)
        # Cap read window to 64 KiB per point for speed while staying statistically exact
        window_size = min(max(step, 1024), 65536)

    points: list[dict[str, Any]] = []
    with open(file_path, "rb") as f:
        for i in range(num_samples):
            offset = i * step
            if offset >= file_size:
                break
            f.seek(offset)
            chunk = f.read(window_size)
            if not chunk:
                break
            ent = shannon_entropy(chunk)
            cls = classify_entropy(ent)
            points.append(
                {
                    "offset": offset,
                    "offset_hex": hex(offset),
                    "entropy": ent,
                    "classification": cls,
                }
            )

    if not points:
        ent_vals = [0.0]
    else:
        ent_vals = [p["entropy"] for p in points]

    mean_ent = round(sum(ent_vals) / len(ent_vals), 4)
    min_ent = round(min(ent_vals), 4)
    max_ent = round(max(ent_vals), 4)

    # Merge contiguous points of the same classification into readable regions
    regions: list[dict[str, Any]] = []
    if points:
        cur_cls = points[0]["classification"]
        cur_start = points[0]["offset"]
        cur_vals = [points[0]["entropy"]]

        for idx in range(1, len(points)):
            pt = points[idx]
            if pt["classification"] == cur_cls:
                cur_vals.append(pt["entropy"])
            else:
                end_off = pt["offset"]
                regions.append(
                    {
                        "start_offset": cur_start,
                        "end_offset": end_off,
                        "start_hex": hex(cur_start),
                        "end_hex": hex(end_off),
                        "mean_entropy": round(sum(cur_vals) / len(cur_vals), 4),
                        "classification": cur_cls,
                    }
                )
                cur_cls = pt["classification"]
                cur_start = pt["offset"]
                cur_vals = [pt["entropy"]]

        regions.append(
            {
                "start_offset": cur_start,
                "end_offset": file_size,
                "start_hex": hex(cur_start),
                "end_hex": hex(file_size),
                "mean_entropy": round(sum(cur_vals) / len(cur_vals), 4),
                "classification": cur_cls,
            }
        )

    return {
        "sample_count": len(points),
        "window_size": window_size,
        "min": min_ent,
        "max": max_ent,
        "mean": mean_ent,
        "overall_class": classify_entropy(mean_ent),
        "thresholds": {
            "plaintext_max": ENTROPY_PLAINTEXT_MAX,
            "compressed_max": ENTROPY_COMPRESSED_MAX,
        },
        "regions": regions,
        "points": points,
    }
