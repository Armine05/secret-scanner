"""Detection rules for hard-coded credentials.

Rules are line-oriented: each rule's regex captures exactly one credential
value in a named ``secret`` group. Case-insensitivity is scoped to variable
names only, so provider prefixes such as ``AKIA``, ``ghp_`` and ``AIza`` stay
case-sensitive.
"""

from __future__ import annotations

import re

from .models import Rule

# Unquoted values stop at whitespace and common delimiters, but allow symbols
# frequently found in passwords (e.g. "Sup3r!Secret"). Quoted values may not
# span lines. Both require at least eight characters.
_VALUE = r"[^\s\"';,#]{8,}"
_AWS_VALUE = r"(?<![0-9A-Za-z/+])[0-9A-Za-z/+]{40}(?![0-9A-Za-z/+])"
_APP_KEY_VALUE = r"(?:base64:)?[A-Za-z0-9:+/=_-]{20,}"

PLACEHOLDER_VALUES = frozenset(
    {
        "your_api_key_here",
        "your-token-here",
        "your_password_here",
        "your_secret_here",
        "changeme",
        "change_me",
        "example",
        "example_key",
        "placeholder",
        "dummy",
        "sample",
        "test",
        "none",
        "null",
        "true",
        "false",
        "todo",
        "fixme",
        "xxx",
        "xxxx",
    }
)
_PLACEHOLDER_RE = re.compile(
    r"(?:your[_-].*[_-]here|x{4,}|(?:example|placeholder|dummy|sample)[_-]?\w*)",
    re.IGNORECASE,
)

# Inline suppression works on a whole line: `# nosecret` or `// nosecret`.
SUPPRESSION_RE = re.compile(r"(?:#|//)\s*nosecret\b", re.IGNORECASE)


def assignment(key: str, value: str) -> str:
    """Build a regex for ``KEY=value``, ``KEY: value`` and quoted variants."""
    return (
        rf"(?:export\s+)?(?:{key})[\"']?\s*[:=]\s*"
        rf"(?P<secret>\"{value}\"|'{value}'|{value})"
    )


def is_placeholder(value: str) -> bool:
    """Return whether a captured value is an obvious documentation sample."""
    candidate = value.strip().strip("'\"").lower()
    return candidate in PLACEHOLDER_VALUES or bool(
        _PLACEHOLDER_RE.fullmatch(candidate)
    )


RULES: tuple[Rule, ...] = (
    Rule(
        "Telegram Bot Token",
        re.compile(r"(?P<secret>\b\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-]))"),
        "Telegram bot API token",
        "high",
        "high",
    ),
    Rule(
        "AWS Access Key",
        re.compile(r"(?P<secret>\b(?:AKIA|ASIA)[0-9A-Z]{16}\b)"),
        "AWS access key ID (case-sensitive prefix)",
        "high",
        "high",
    ),
    Rule(
        "AWS Secret Key",
        re.compile(
            assignment(
                r"(?i:(?:aws[_-]?secret[_-]?access[_-]?key|aws[_-]?secret))",
                _AWS_VALUE,
            )
        ),
        "40-character AWS secret access key with explicit AWS context",
        "high",
        "high",
    ),
    Rule(
        "GitHub Token",
        re.compile(
            r"(?P<secret>(?<![A-Za-z0-9_])"
            r"(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})"
            r"(?![A-Za-z0-9_]))"
        ),
        "GitHub personal access token (ghp_ or github_pat_)",
        "high",
        "high",
    ),
    Rule(
        "Slack Token",
        re.compile(
            r"(?P<secret>(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}"
            r"(?![A-Za-z0-9-]))"
        ),
        "Slack bot/user/app token",
        "high",
        "high",
    ),
    Rule(
        "Stripe Live Key",
        re.compile(
            r"(?P<secret>(?<![A-Za-z0-9_])(?:sk|rk)_live_[A-Za-z0-9]{10,}"
            r"(?![A-Za-z0-9_]))"
        ),
        "Stripe live secret or restricted key",
        "high",
        "high",
    ),
    Rule(
        "Google API Key",
        re.compile(
            r"(?P<secret>(?<![A-Za-z0-9_])AIza[0-9A-Za-z_-]{35}"
            r"(?![A-Za-z0-9_-]))"
        ),
        "Google API key",
        "medium",
        "high",
    ),
    Rule(
        "Private Key",
        re.compile(
            r"(?P<secret>-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?"
            r"PRIVATE KEY-----)"
        ),
        "PEM private key header (key material spans multiple lines)",
        "high",
        "high",
    ),
    Rule(
        "JWT Secret",
        re.compile(assignment(r"(?i:jwt[_-]?secret)", _VALUE)),
        "JWT signing secret assignment",
        "high",
        "medium",
    ),
    Rule(
        "API Key",
        re.compile(assignment(r"(?i:api[_-]?key)", _VALUE)),
        "Generic API key assignment",
        "medium",
        "medium",
    ),
    Rule(
        "Database Password",
        re.compile(
            assignment(
                r"(?i:(?<![A-Za-z0-9])(?:db[_-]?password|password|passwd)(?![A-Za-z0-9]))",
                _VALUE,
            )
        ),
        "Database or application password assignment",
        "high",
        "medium",
    ),
    Rule(
        "Laravel APP_KEY",
        re.compile(assignment(r"(?i:APP_KEY)", _APP_KEY_VALUE)),
        "Laravel application key",
        "high",
        "high",
    ),
    Rule(
        "Generic Secret",
        re.compile(
            assignment(
                r"(?i:(?<![A-Za-z0-9])(?:secret|token|key)(?![A-Za-z0-9]))",
                _VALUE,
            )
        ),
        "Generic secret/token/key assignment",
        "low",
        "low",
    ),
)

__all__ = [
    "PLACEHOLDER_VALUES",
    "RULES",
    "SUPPRESSION_RE",
    "assignment",
    "is_placeholder",
]
