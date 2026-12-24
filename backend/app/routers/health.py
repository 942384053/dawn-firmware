from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter

from ..config import APP_VERSION, get_limits_dict
from ..database import db
from ..plugins.config_decrypt import CONFIG_DECRYPT_PLUGINS
from ..plugins.decryptors import DECRYPT_PLUGINS
from ..plugins.pre_decrypt import PRE_DECRYPT_PLUGINS
from ..tool_registry import tool_registry

router = APIRouter(prefix="/api", tags=["health"])
_START_TIME = time.monotonic()


@router.get("/health")
def get_health() -> dict[str, Any]:
    avail, total = tool_registry.summary_counts()
    return {
        "status": "ok",
        "version": APP_VERSION,
        "uptime_seconds": round(time.monotonic() - _START_TIME, 2),
        "tools_available": avail,
        "tools_total": total,
        "tasks_total": db.count_tasks(),
    }


@router.get("/capabilities")
def get_capabilities() -> dict[str, Any]:
    tool_registry.refresh()
    return {
        "version": APP_VERSION,
        "stages": [
            "queued",
            "hashing",
            "static_analysis",
            "pre_decrypt",
            "decrypt",
            "extract",
            "indexing",
            "completed",
        ],
        "pre_decryptors": [p.capability_info() for p in PRE_DECRYPT_PLUGINS],
        "decryptors": [p.capability_info() for p in DECRYPT_PLUGINS],
        "config_decryptors": [p.capability_info() for p in CONFIG_DECRYPT_PLUGINS],
        "extractors": tool_registry.list_extractors(),
        "tools": tool_registry.list_all(),
        "limits": get_limits_dict(),
    }
