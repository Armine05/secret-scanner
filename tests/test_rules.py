import pytest

from secret_scanner.rules import RULES


def rule_names(line: str) -> list[str]:
    return [rule.name for rule in RULES if rule.pattern.search(line)]


@pytest.mark.parametrize(
    "line",
    [
        "DB_PASSWORD=SuperSecret123!",
        "DB_PASSWORD: SuperSecret123!",
        'password = "Sup3r!Secret"',
        'api_key: "abcdefgh12345678"',
        "api_key: abcdefgh12345678",
    ],
)
def test_quoted_and_unquoted_assignments(line: str) -> None:
    assert rule_names(line)


def test_jwt_secret_and_laravel_key() -> None:
    assert "JWT Secret" in rule_names('jwt_secret = "abcdefghijklmnop"')
    assert "Laravel APP_KEY" in rule_names(
        "APP_KEY=base64:abcdefghijklmnopqrstuvwx"
    )


def test_git_sha_is_not_an_aws_secret() -> None:
    sha = "0123456789abcdef0123456789abcdef01234567"
    assert rule_names(f"commit {sha}") == []


def test_aws_secret_requires_aws_context() -> None:
    secret = "0123456789abcdef0123456789abcdef01234567"
    assert "AWS Secret Key" in rule_names(f"aws_secret_access_key={secret}")
    assert "AWS Secret Key" in rule_names(f'AWS_SECRET="{secret}"')


def test_aws_access_key_prefix_is_case_sensitive() -> None:
    assert "AWS Access Key" in rule_names("AKIAIOSFODNN7EXAMPLE")
    assert "AWS Access Key" in rule_names("ASIAIOSFODNN7EXAMPLE")
    assert rule_names("akiaiosfodnn7example012345") == []


def test_generic_key_does_not_match_inside_words() -> None:
    assert rule_names('monkey = "abcdefghijklmnop"') == []


def test_telegram_token() -> None:
    token = "123456789:" + "a" * 35
    assert "Telegram Bot Token" in rule_names(token)
