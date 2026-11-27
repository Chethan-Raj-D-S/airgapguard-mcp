"""Unit tests for Shannon entropy calculation and detection."""
from airgapguard.core.entropy import EntropyScanner, calculate_shannon_entropy


def test_shannon_entropy_simple_text():
    # Repetitive or standard English words have low entropy
    low_ent = calculate_shannon_entropy("aaaaaaaaaaaaaaaa")
    assert low_ent == 0.0

    std_ent = calculate_shannon_entropy("standard_configuration_settings_parameter")
    assert std_ent < 4.0


def test_shannon_entropy_random_secret():
    # High random base64 string
    high_ent = calculate_shannon_entropy("8fA3$zP9#qL1!mK2@wT7^bN0&vC5*xY")
    assert high_ent >= 4.5


def test_entropy_scanner_detects_tokens():
    scanner = EntropyScanner(threshold=4.3)
    text = "CONFIG_KEY=8fA3$zP9#qL1!mK2@wT7^bN0&vC5*xY\nNORMAL_LINE=hello_world_variable"
    matches = scanner.scan(text)

    assert len(matches) == 1
    assert matches[0].entropy_score >= 4.3
    assert matches[0].line_number == 1
