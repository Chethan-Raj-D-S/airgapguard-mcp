"""Pytest fixtures providing mock credentials, dirty text, and simulated workspace trees."""
from pathlib import Path
import pytest


@pytest.fixture
def mock_sensitive_text():
    return (
        "Deployment Configuration:\n"
        "AWS_KEY=AKIAIOSFODNN7EXAMPLE\n"
        "OPENAI_KEY=sk-proj-abc1234567890123456789012345678901234567890\n"
        "DATABASE_URL=postgres://app_user:super_secret_pwd_99@prod-db.internal:5432/app_prod\n"
        "ADMIN_EMAIL=security_lead@enterprise-corp.com\n"
        "BEARER_AUTH=Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n"
        "RAW_SECRET=qZ8$vL2#mP9!xK4@wT7^bN1*\n"
    )


@pytest.fixture
def mock_dirty_workspace(tmp_path: Path):
    ws = tmp_path / "dirty_ws"
    ws.mkdir()

    # Create safe source file
    src = ws / "main.py"
    src.write_text("print('hello world')", encoding="utf-8")

    # Create dangerous files
    env_file = ws / ".env"
    env_file.write_text("DB_PASS=12345\n", encoding="utf-8")

    key_file = ws / "server.key"
    key_file.write_text("-----BEGIN PRIVATE KEY-----\nMOCKKEY\n-----END PRIVATE KEY-----\n", encoding="utf-8")

    return ws
