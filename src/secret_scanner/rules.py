"""Detection rules for hard-coded credentials.

Rules are line-oriented: each rule's regex captures exactly one credential
value in a named ``secret`` group. Case-insensitivity is scoped to variable
names only, so provider prefixes such as ``AKIA`` stay case-sensitive.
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


def assignment(key: str, value: str) -> str:
    """Build a regex for ``KEY=value``, ``KEY: value`` and quoted variants."""
    return (
        rf"(?:export\s+)?(?:{key})[\"']?\s*[:=]\s*"
        rf"(?P<secret>\"{value}\"|'{value}'|{value})"
    )


RULES: tuple[Rule, ...] = (
    Rule(
        "Telegram Bot Token",
        re.compile(r"(?P<secret>\b\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-]))"),
        "Telegram bot API token",
    ),
    Rule(
        "AWS Access Key",
        re.compile(r"(?P<secret>\b(?:AKIA|ASIA)[0-9A-Z]{16}\b)"),
        "AWS access key ID (case-sensitive prefix)",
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
    ),
    Rule(
        "JWT Secret",
        re.compile(assignment(r"(?i:jwt[_-]?secret)", _VALUE)),
        "JWT signing secret assignment",
    ),
    Rule(
        "API Key",
        re.compile(assignment(r"(?i:api[_-]?key)", _VALUE)),
        "Generic API key assignment",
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
    ),
    Rule(
        "Laravel APP_KEY",
        re.compile(assignment(r"(?i:APP_KEY)", _APP_KEY_VALUE)),
        "Laravel application key",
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
    ),
)

__all__ = ["RULES", "assignment"]
