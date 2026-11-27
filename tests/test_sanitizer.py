"""Unit tests for reversible secret and PII sanitization."""
from airgapguard.core.sanitizer import SecretSanitizer


def test_sanitize_credentials(mock_sensitive_text: str):
    sanitizer = SecretSanitizer(enable_entropy=True)
    res = sanitizer.sanitize(mock_sensitive_text)

    assert res.detections_count >= 5
    assert "<AIRGAP_CREDENTIAL_" in res.sanitized_text
    assert "<AIRGAP_DATABASE_URI_" in res.sanitized_text
    assert "<AIRGAP_PII_" in res.sanitized_text

    # Verify no raw secrets survive in sanitized text
    assert "AKIAIOSFODNN7EXAMPLE" not in res.sanitized_text
    assert "super_secret_pwd_99" not in res.sanitized_text
    assert "security_lead@enterprise-corp.com" not in res.sanitized_text


def test_desanitize_round_trip(mock_sensitive_text: str):
    sanitizer = SecretSanitizer(enable_entropy=True)
    san_res = sanitizer.sanitize(mock_sensitive_text)

    # Simulate an AI agent creating a patch using the sanitized text
    generated_patch = f"# AI Code Suggestion\n{san_res.sanitized_text}"

    desan_res = sanitizer.desanitize(generated_patch, session_id=san_res.mapping_session_id)

    assert desan_res.replacements_count == san_res.detections_count
    assert "AKIAIOSFODNN7EXAMPLE" in desan_res.restored_text
    assert "super_secret_pwd_99" in desan_res.restored_text
    assert "security_lead@enterprise-corp.com" in desan_res.restored_text


def test_clean_text_no_op():
    sanitizer = SecretSanitizer()
    clean_code = "def add(a, b):\n    return a + b\n"
    res = sanitizer.sanitize(clean_code)

    assert res.detections_count == 0
    assert res.sanitized_text == clean_code
