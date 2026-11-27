"""Unit tests for workspace directory credential auditor."""
from pathlib import Path
from airgapguard.core.auditor import WorkspaceAuditor


def test_audit_dirty_workspace(mock_dirty_workspace: Path):
    auditor = WorkspaceAuditor(str(mock_dirty_workspace))
    report = auditor.audit()

    assert report.total_files_scanned >= 3
    assert report.exposed_files_count == 2
    assert report.risk_level == "CRITICAL"
    assert len(report.recommendations) >= 2

    types = [f.file_type for f in report.exposed_files]
    assert "ENV_FILE" in types
    assert "PRIVATE_KEY" in types


def test_audit_clean_workspace(tmp_path: Path):
    clean_ws = tmp_path / "clean_ws"
    clean_ws.mkdir()
    (clean_ws / "index.js").write_text("console.log('clean');", encoding="utf-8")

    auditor = WorkspaceAuditor(str(clean_ws))
    report = auditor.audit()

    assert report.exposed_files_count == 0
    assert report.risk_level == "CLEAN"
