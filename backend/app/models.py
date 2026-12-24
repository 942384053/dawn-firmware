from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


TaskStatus = Literal["queued", "running", "completed", "failed", "cancelled"]
DecryptionStatus = Literal[
    "pending",
    "not_encrypted",
    "repaired",
    "decrypted",
    "partially_decrypted",
    "encrypted_unknown",
    "failed",
]


class ArchCount(BaseModel):
    arch: str
    count: int


class EntropyPoint(BaseModel):
    offset: int
    offset_hex: str
    entropy: float
    classification: Literal["plaintext", "compressed", "encrypted"]


class EntropyRegion(BaseModel):
    start_offset: int
    end_offset: int
    start_hex: str
    end_hex: str
    mean_entropy: float
    classification: Literal["plaintext", "compressed", "encrypted"]


class EntropyReport(BaseModel):
    sample_count: int = 0
    window_size: int = 0
    min: float = 0.0
    max: float = 0.0
    mean: float = 0.0
    overall_class: Literal["plaintext", "compressed", "encrypted"] = "plaintext"
    thresholds: dict[str, float] = Field(
        default_factory=lambda: {"plaintext_max": 5.5, "compressed_max": 7.5}
    )
    regions: list[EntropyRegion] = Field(default_factory=list)
    points: list[EntropyPoint] = Field(default_factory=list)


class SignatureHit(BaseModel):
    offset: int
    offset_hex: str
    name: str
    vendor: str
    category: str
    confidence: Literal["high", "medium", "low"] = "high"
    description: str
    matched_bytes_hex: str = ""


class PipelineStep(BaseModel):
    step_index: int
    stage: str
    plugin_id: str
    plugin_name: str
    action: str
    status: Literal["success", "skipped", "failed", "info"]
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)
    input_file: Optional[str] = None
    output_file: Optional[str] = None
    duration_ms: int = 0


class LogEntry(BaseModel):
    seq: int
    timestamp: str
    level: Literal["DEBUG", "INFO", "WARN", "ERROR"] = "INFO"
    stage: str
    message: str


class TaskSummary(BaseModel):
    id: str
    filename: str
    size: int
    md5: str = ""
    sha256: str = ""
    status: TaskStatus = "queued"
    stage: str = "queued"
    progress: int = 0
    vendor_hint: str = "auto"
    detected_vendor: str = "Unknown"
    detected_format: str = "Pending"
    detected_arch: Optional[str] = None
    decryption_status: DecryptionStatus = "pending"
    decryptor_used: Optional[str] = None
    extracted_files_count: int = 0
    elf_count: int = 0
    filesystem_count: int = 0
    created_at: str
    finished_at: Optional[str] = None
    duration_ms: Optional[int] = None
    error_message: Optional[str] = None


class TaskDetail(TaskSummary):
    file_magic: str = ""
    mime_type: str = "application/octet-stream"
    options: dict[str, Any] = Field(default_factory=dict)
    architectures: list[ArchCount] = Field(default_factory=list)
    decryption_summary: str = ""
    has_decrypted_output: bool = False
    has_extracted_files: bool = False
    extracted_dirs_count: int = 0
    extracted_size: int = 0
    signature_hits_count: int = 0
    started_at: Optional[str] = None
    entropy: Optional[EntropyReport] = None
    signatures: list[SignatureHit] = Field(default_factory=list)
    pipeline: list[PipelineStep] = Field(default_factory=list)
    logs: list[LogEntry] = Field(default_factory=list)


class FileEntry(BaseModel):
    path: str
    name: str
    is_dir: bool = False
    is_symlink: bool = False
    symlink_target: Optional[str] = None
    size: int = 0
    mime_type: str = "application/octet-stream"
    category: str = "other"
    is_elf: bool = False
    elf_arch: Optional[str] = None
    elf_bits: Optional[int] = None
    elf_endian: Optional[str] = None
    elf_type: Optional[str] = None
    sha256_short: Optional[str] = None


class FileNode(FileEntry):
    children: list["FileNode"] = Field(default_factory=list)


FileNode.model_rebuild()


class ConfigDecryptRequestJson(BaseModel):
    filename: str = "config.bin"
    content_base64: Optional[str] = None
    content_text: Optional[str] = None
    vendor_hint: str = "auto"
    password: str = ""
    model_hint: str = ""


class ConfigAttempt(BaseModel):
    plugin_id: str
    plugin_name: str
    status: Literal["success", "skipped", "failed"]
    message: str


class ConfigDecryptResult(BaseModel):
    id: str
    success: bool
    filename: str
    input_size: int
    vendor: str = "Unknown"
    format: str = "Unknown"
    plugin_id: Optional[str] = None
    plugin_name: Optional[str] = None
    confidence: Literal["high", "medium", "low"] = "low"
    output_filename: Optional[str] = None
    output_size: int = 0
    is_text: bool = False
    plaintext_preview: Optional[str] = None
    hex_preview: Optional[str] = None
    download_url: Optional[str] = None
    attempts: list[ConfigAttempt] = Field(default_factory=list)
    logs: list[str] = Field(default_factory=list)
    duration_ms: int = 0
    created_at: str
