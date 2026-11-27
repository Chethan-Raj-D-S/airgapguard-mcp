"""Workspace exposure auditor detecting uncommitted secrets and dangerous credentials."""
from __future__ import annotations

import pathlib
import time
from typing import List

from airgapguard.core.models import ExposedFileItem, WorkspaceAuditReport

DANGEROUS_PATTERNS = [
    (".env", "ENV_FILE", "CRITICAL"),
    (".env.local", "ENV_FILE", "CRITICAL"),
    (".env.production", "ENV_FILE", "CRITICAL"),
    (".env.development", "ENV_FILE", "CRITICAL"),
    ("id_rsa", "PRIVATE_KEY", "CRITICAL"),
    ("id_ed25519", "PRIVATE_KEY", "CRITICAL"),
    ("id_ecdsa", "PRIVATE_KEY", "CRITICAL"),
    ("credentials.json", "CREDENTIALS_JSON", "CRITICAL"),
    ("service_account.json", "CREDENTIALS_JSON", "CRITICAL"),
    ("client_secret.json", "CREDENTIALS_JSON", "CRITICAL"),
    (".npmrc", "CONFIG_TOKEN", "HIGH"),
    (".pypirc", "CONFIG_TOKEN", "HIGH"),
]

DANGEROUS_EXTENSIONS = {
    ".pem": ("CERTIFICATE_KEY", "CRITICAL"),
    ".key": ("PRIVATE_KEY", "CRITICAL"),
    ".p12": ("CERTIFICATE_KEY", "CRITICAL"),
    ".pfx": ("CERTIFICATE_KEY", "CRITICAL"),
    ".kdbx": ("PASSWORD_DATABASE", "CRITICAL"),
}


class WorkspaceAuditor:
    """Scans workspace directory trees to detect accidentally exposed sensitive credential files."""

    def __init__(self, root_dir: str = "."):
        self.root_dir = pathlib.Path(root_dir).resolve()

    def audit(self, max_depth: int = 4) -> WorkspaceAuditReport:
        """Audits directory and flags sensitive files before an AI agent reads them into context."""
        start = time.perf_counter()
        exposed: List[ExposedFileItem] = []
        total_files = 0

        ignored_dirs = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build"}

        for p in self.root_dir.rglob("*"):
            if any(part in ignored_dirs for part in p.parts):
                continue
            if not p.is_file():
                continue

            total_files += 1
            rel_path = str(p.relative_to(self.root_dir))
            file_name = p.name.lower()
            ext = p.suffix.lower()

            matched = False
            # Check exact names
            for pat, ftype, sev in DANGEROUS_PATTERNS:
                if file_name == pat or file_name.startswith(pat + "."):
                    exposed.append(
                        ExposedFileItem(
                            file_path=str(p),
                            relative_path=rel_path,
                            file_type=ftype,
                            size_bytes=p.stat().st_size,
                            severity=sev,
                        )
                    )
                    matched = True
                    break

            if not matched and ext in DANGEROUS_EXTENSIONS:
                ftype, sev = DANGEROUS_EXTENSIONS[ext]
                exposed.append(
                    ExposedFileItem(
                        file_path=str(p),
                        relative_path=rel_path,
                        file_type=ftype,
                        size_bytes=p.stat().st_size,
                        severity=sev,
                    )
                )

        elapsed_ms = (time.perf_counter() - start) * 1000.0

        if any(e.severity == "CRITICAL" for e in exposed):
            risk_level = "CRITICAL"
        elif exposed:
            risk_level = "ELEVATED"
        else:
            risk_level = "CLEAN"

        recommendations = []
        if exposed:
            recommendations.append(
                f"Found {len(exposed)} sensitive credential/key files in workspace."
            )
            recommendations.append(
                "Ensure `.env*` and private key extensions (`*.pem`, `*.key`) are added to `.gitignore`."
            )
            recommendations.append(
                "Use AirgapGuard to sanitize sensitive variables before passing code or logs to the AI agent."
            )
        else:
            recommendations.append("Workspace directory is clean of exposed credential and key files.")

        return WorkspaceAuditReport(
            scanned_path=str(self.root_dir),
            total_files_scanned=total_files,
            exposed_files_count=len(exposed),
            exposed_files=exposed,
            risk_level=risk_level,
            recommendations=recommendations,
            elapsed_ms=round(elapsed_ms, 2),
        )
