from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional


LogCallback = Callable[[str, str], None]  # (level, message)


@dataclass
class PluginResult:
    applied: bool
    success: bool
    plugin_id: str
    plugin_name: str
    summary: str
    output_path: Optional[Path] = None
    output_dir: Optional[Path] = None
    extra_outputs: list[Path] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    vendor: Optional[str] = None
    format_name: Optional[str] = None
    partial: bool = False


class PreDecryptPlugin:
    id: str = ""
    name: str = ""
    vendor: str = "Generic"
    description: str = ""
    patterns: list[str] = []

    def capability_info(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "vendor": self.vendor,
            "description": self.description,
            "patterns": list(self.patterns),
            "available": True,
        }

    def detect(self, input_path: Path, signatures: list[dict[str, Any]], vendor_hint: str = "auto") -> bool:
        raise NotImplementedError

    def apply(
        self,
        input_path: Path,
        work_dir: Path,
        signatures: list[dict[str, Any]],
        log_cb: LogCallback,
    ) -> PluginResult:
        raise NotImplementedError


class DecryptPlugin:
    id: str = ""
    name: str = ""
    vendor: str = "Generic"
    formats: list[str] = []
    description: str = ""
    method: str = "python"  # python | native | native_or_python
    external_tool: Optional[str] = None
    requires_key: bool = False
    priority: int = 50  # lower runs earlier

    def is_available(self) -> bool:
        return True

    def capability_info(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "vendor": self.vendor,
            "formats": list(self.formats),
            "description": self.description,
            "method": self.method,
            "external_tool": self.external_tool,
            "available": self.is_available(),
            "requires_key": self.requires_key,
        }

    def match(
        self,
        input_path: Path,
        filename: str,
        signatures: list[dict[str, Any]],
        vendor_hint: str = "auto",
    ) -> int:
        """Return match score (0 = no match, 1-100 = confidence)."""
        raise NotImplementedError

    def decrypt(
        self,
        input_path: Path,
        work_dir: Path,
        filename: str,
        password: str,
        log_cb: LogCallback,
    ) -> PluginResult:
        raise NotImplementedError


@dataclass
class ConfigDecryptOutput:
    success: bool
    plugin_id: str
    plugin_name: str
    vendor: str
    format_name: str
    confidence: str = "high"
    output_bytes: bytes = b""
    suggested_ext: str = ".txt"
    message: str = ""


class ConfigDecryptPlugin:
    id: str = ""
    name: str = ""
    vendor: str = "Generic"
    formats: list[str] = []
    description: str = ""
    priority: int = 50

    def capability_info(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "vendor": self.vendor,
            "formats": list(self.formats),
            "description": self.description,
            "available": True,
        }

    def try_decrypt(
        self,
        data: bytes,
        filename: str,
        vendor_hint: str,
        password: str,
        model_hint: str,
    ) -> Optional[ConfigDecryptOutput]:
        raise NotImplementedError
