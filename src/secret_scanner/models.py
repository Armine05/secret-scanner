"""Data types shared by the scanner and its reporters."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

Severity = Literal["high", "medium", "low"]
Confidence = Literal["high", "medium", "low"]

SEVERITY_ORDER: dict[Severity, int] = {"low": 0, "medium": 1, "high": 2}
CONFIDENCE_ORDER: dict[Confidence, int] = {"low": 0, "medium": 1, "high": 2}


def highest_severity(values: Iterable[Severity]) -> Severity:
    """Return the most severe value from an iterable."""
    return max(values, key=SEVERITY_ORDER.__getitem__)  # nosecret


def highest_confidence(values: Iterable[Confidence]) -> Confidence:
    """Return the most confident value from an iterable."""
    return max(values, key=CONFIDENCE_ORDER.__getitem__)  # nosecret


@dataclass(frozen=True, slots=True)
class Rule:
    """A named detection rule backed by a precompiled regex.

    Every pattern must expose a named capture group ``secret`` holding only
    the credential value, never the surrounding variable name or quotes.
    """

    name: str
    pattern: re.Pattern[str]
    description: str = ""
    severity: Severity = "medium"
    confidence: Confidence = "medium"

    def extract(self, match: re.Match[str]) -> str:
        """Return the unquoted secret value captured by this rule."""
        value = match.group("secret")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            return value[1:-1]
        return value


@dataclass(frozen=True, slots=True)
class Finding:
    """One secret candidate, with all rules that matched the same value.

    The raw ``secret`` is kept in memory only so reporters can redact it
    consistently. It is never written to stdout or stderr by default.
    """

    file: str
    line: int
    rule_names: tuple[str, ...]
    secret: str
    severity: Severity = "medium"
    confidence: Confidence = "medium"

    def redacted(self, show_partial: bool = False) -> str:
        """Return a safe representation of the secret value.

        By default the value is hidden completely. With ``show_partial`` a
        two-character prefix is shown, but only for values of at least ten
        characters so short secrets cannot be reconstructed from the output.
        """
        if show_partial and len(self.secret) >= 10:
            return f"{self.secret[:2]}***"
        return "[REDACTED]"


@dataclass(slots=True)
class ScanStats:
    """Counters collected during a scan, used for the CLI summary."""

    files_scanned: int = 0
    files_skipped: int = 0
    suppressed_lines: int = 0

    def summary(self, findings: int) -> str:
        """Return a one-line, deterministic summary."""
        return (
            f"Scanned {self.files_scanned} file(s), "
            f"skipped {self.files_skipped}, "
            f"suppressed {self.suppressed_lines} line(s), "
            f"findings: {findings}."
        )
