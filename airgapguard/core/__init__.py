"""Core AirgapGuard security and audit modules."""
from airgapguard.core.auditor import WorkspaceAuditor
from airgapguard.core.entropy import EntropyScanner, calculate_shannon_entropy
from airgapguard.core.models import (
    DesanitizeResult,
    DetectedSecret,
    EntropyMatch,
    ExposedFileItem,
    SanitizeResult,
    WorkspaceAuditReport,
)
from airgapguard.core.patterns import SECRET_PATTERNS
from airgapguard.core.sanitizer import SecretSanitizer

__all__ = [
    "SecretSanitizer",
    "WorkspaceAuditor",
    "EntropyScanner",
    "calculate_shannon_entropy",
    "SECRET_PATTERNS",
    "DetectedSecret",
    "SanitizeResult",
    "DesanitizeResult",
    "WorkspaceAuditReport",
    "ExposedFileItem",
    "EntropyMatch",
]
