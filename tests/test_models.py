import pytest

from secret_scanner.models import Finding


def finding(secret: str) -> Finding:
    return Finding("config.env", 3, ("API Key",), secret)


def test_redaction_hides_the_whole_value_by_default() -> None:
    assert finding("Sup3rSecretValue123!").redacted() == "[REDACTED]"


@pytest.mark.parametrize(
    ("secret", "expected"),
    [
        ("abcdefghij", "ab***"),
        ("Sup3rSecretValue123!", "Su***"),
        ("abcdefghi", "[REDACTED]"),  # too short to reveal a prefix safely
    ],
)
def test_partial_redaction_only_for_long_values(secret: str, expected: str) -> None:
    assert finding(secret).redacted(show_partial=True) == expected


def test_finding_keeps_metadata_without_exposing_value() -> None:
    result = finding("Sup3rSecretValue123!")
    assert result.file == "config.env"
    assert result.line == 3
    assert result.rule_names == ("API Key",)
    assert "Sup3rSecretValue123!" not in repr(result.redacted())
