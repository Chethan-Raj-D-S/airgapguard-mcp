"""Data models for AirgapGuard detection, redaction, and audit reports."""
from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class DetectedSecret(BaseModel):
    category: str  # CREDENTIAL, PII, KEY, DATABASE_URI, HIGH_ENTROPY
    pattern_name: str
    match_preview: str  # e.g. "AKIA************"
    placeholder: str  # e.g. "<REDACTED_AWS_ACCESS_KEY_1>"
    start_index: int
    end_index: int
    line_number: int
    entropy: Optional[float] = None


class SanitizeResult(BaseModel):
    original_length: int
    sanitized_length: int
    detections_count: int
    detected_categories: List[str]
    sanitized_text: str
    mapping_session_id: str
    elapsed_ms: float


class DesanitizeResult(BaseModel):
    mapping_session_id: str
    restored_length: int
    replacements_count: int
    restored_text: str
    elapsed_ms: float


class ExposedFileItem(BaseModel):
    file_path: str
    relative_path: str
    file_type: str  # ENV_FILE, PRIVATE_KEY, CERTIFICATE, CREDENTIALS_JSON
    size_bytes: int
    severity: str  # CRITICAL, HIGH, MEDIUM


class WorkspaceAuditReport(BaseModel):
    scanned_path: str
    total_files_scanned: int
    exposed_files_count: int
    exposed_files: List[ExposedFileItem]
    risk_level: str  # CLEAN, ELEVATED, CRITICAL
    recommendations: List[str]
    elapsed_ms: float


class EntropyMatch(BaseModel):
    token: str
    token_preview: str
    entropy_score: float
    threshold: float
    line_number: int
