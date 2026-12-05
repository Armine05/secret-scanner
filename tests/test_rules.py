import pytest

from secret_scanner.rules import RULES, is_placeholder


def rule_names(line: str) -> list[str]:
    return [rule.name for rule in RULES if rule.pattern.search(line)]


def aws_secret_sample() -> str:
    """Build a synthetic 40-character value without embedding a real-looking key."""
    return "0123456789" + "abcdef0123456789" + "abcdef01234567"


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
    assert rule_names(f"commit {aws_secret_sample()}") == []


def test_aws_secret_requires_aws_context() -> None:
    secret = aws_secret_sample()
    assert "AWS Secret Key" in rule_names(f"aws_secret_access_key={secret}")
    assert "AWS Secret Key" in rule_names(f'AWS_SECRET="{secret}"')


def test_aws_access_key_prefix_is_case_sensitive() -> None:
    assert "AWS Access Key" in rule_names("AKIA" + "IOSFODNN7EXAMPLE")
    assert "AWS Access Key" in rule_names("ASIA" + "IOSFODNN7EXAMPLE")
    assert rule_names("akia" + "iosfodnn7example012345") == []


def test_generic_key_does_not_match_inside_words() -> None:
    assert rule_names('monkey = "abcdefghijklmnop"') == []


def test_telegram_token() -> None:
    token = "123" + "456789:" + "a" * 35
    assert "Telegram Bot Token" in rule_names(token)


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("token = gh" + "p_" + "a" * 36, "GitHub Token"),
        ("token = github_p" + "at_" + "a" * 40, "GitHub Token"),
        (
            "token = xoxb-"
            + "123456789012"
            + "-"
            + "1234567890123-"
            + "abcdefghijklmnopqrstuvwx",
            "Slack Token",
        ),
        ("token = sk_" + "live_" + "a" * 24, "Stripe Live Key"),
        ("token = rk_" + "live_" + "a" * 24, "Stripe Live Key"),
        ("key = AI" + "za" + "a" * 35, "Google API Key"),
        ("-----BEGIN " + "RSA " + "PRIVATE KEY-----", "Private Key"),
    ],
)
def test_provider_patterns(line: str, expected: str) -> None:
    assert expected in rule_names(line)


@pytest.mark.parametrize(
    "value",
    [
        "your_api_key_here",
        "changeme",
        "EXAMPLE",
        "placeholder",
        "dummy",
        "xxxx",
    ],
)
def test_placeholder_values(value: str) -> None:
    assert is_placeholder(value)


def test_realistic_secret_is_not_a_placeholder() -> None:
    assert not is_placeholder("Sup3rSecretValue123!")


def test_rules_carry_severity_and_confidence() -> None:
    assert all(
        rule.severity in ("low", "medium", "high")
        and rule.confidence in ("low", "medium", "high")
        for rule in RULES
    )
    generic = next(rule for rule in RULES if rule.name == "Generic Secret")
    assert generic.severity == "low"
    assert generic.confidence == "low"


@pytest.mark.parametrize(
    "line",
    [
        "self.result = {key: var.get().strip() for key, var in self.vars.items()}",
        "roots.sort(key=root_key)",
        "node: sorted(graph.successors(node), key=child_key)",
        "key = root_key",
        "key: child_key,",
        "token = my_function()",
        "api_key = os.environ.get('API_KEY')",
        "password = get_password()",
    ],
)
def test_python_code_is_not_a_secret(line: str) -> None:
    assert rule_names(line) == []


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("DB_PASSWORD=SuperSecret123!", "Database Password"),
        ("api_key: abcdefgh12345678", "API Key"),
        ("secret=MySecret123!", "Generic Secret"),
        ('password = "Sup3r!Secret"', "Database Password"),
        ('api_key: "abcdefgh12345678"', "API Key"),
        ('secret = "MySecret123!"', "Generic Secret"),
    ],
)
def test_valid_unquoted_and_quoted_secrets(line: str, expected: str) -> None:
    assert expected in rule_names(line)
