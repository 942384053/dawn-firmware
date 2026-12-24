from __future__ import annotations

import os
from pathlib import Path

APP_VERSION = "1.0.0"

# Paths
BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent
DATA_DIR = Path(os.environ.get("FDW_DATA_DIR", str(BACKEND_DIR / "data"))).resolve()
TASKS_DIR = DATA_DIR / "tasks"
CONFIGS_DIR = DATA_DIR / "configs"
DB_PATH = DATA_DIR / "firmware_decrypt.db"
TOOLS_DIR = PROJECT_ROOT / "tools"
TOOL_INVENTORY_PATH = TOOLS_DIR / "tool_inventory.json"
FRONTEND_DIST_DIR = PROJECT_ROOT / "frontend" / "dist"
VENV_BIN_DIR = PROJECT_ROOT / ".venv" / "bin"

# Security & resource limits
MAX_UPLOAD_MB = int(os.environ.get("FDW_MAX_UPLOAD_MB", "512"))
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024
MAX_RECURSION_DEPTH = int(os.environ.get("FDW_MAX_RECURSION_DEPTH", "4"))
DEFAULT_RECURSION_DEPTH = int(os.environ.get("FDW_DEFAULT_RECURSION_DEPTH", "3"))
MAX_EXTRACTED_FILES = int(os.environ.get("FDW_MAX_EXTRACTED_FILES", "25000"))
MAX_EXTRACTED_BYTES = int(os.environ.get("FDW_MAX_EXTRACTED_BYTES", str(1024 * 1024 * 1024)))  # 1 GiB
PER_TOOL_TIMEOUT_S = int(os.environ.get("FDW_PER_TOOL_TIMEOUT_S", "120"))
TOTAL_TIMEOUT_S = int(os.environ.get("FDW_TOTAL_TIMEOUT_S", "300"))
MAX_CONCURRENT_TASKS = int(os.environ.get("FDW_MAX_CONCURRENT_TASKS", "3"))

# Entropy defaults
ENTROPY_TARGET_POINTS = 256
ENTROPY_PLAINTEXT_MAX = 5.5
ENTROPY_COMPRESSED_MAX = 7.5


def ensure_data_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    TASKS_DIR.mkdir(parents=True, exist_ok=True)
    CONFIGS_DIR.mkdir(parents=True, exist_ok=True)


def get_limits_dict() -> dict:
    return {
        "max_upload_mb": MAX_UPLOAD_MB,
        "max_recursion_depth": MAX_RECURSION_DEPTH,
        "max_extracted_files": MAX_EXTRACTED_FILES,
        "max_extracted_bytes": MAX_EXTRACTED_BYTES,
        "per_tool_timeout_s": PER_TOOL_TIMEOUT_S,
        "total_timeout_s": TOTAL_TIMEOUT_S,
    }
