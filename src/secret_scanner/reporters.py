"""Output formatters: plain text, JSON and SARIF 2.1.0."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .models import Finding, ScanStats, Severity
from .rules import RULES

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "Schemas/sarif-schema-2.1.0.json"
)
INFORMATION_URI = "https://github.com/Armine05/secret-scanner"
_SARIF_LEVEL: dict[Severity, str] = {
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def rule_id(name: str) -> str:
    """Convert a human-readable rule name to a stable SARIF rule id."""
    return re.sub(r"[^A-Za-z0-9]+", "_", name.upper()).strip("_")


def render_text(
    findings: Sequence[Finding],
    show_partial: bool = False,
    stats: ScanStats | None = None,
) -> str:
    """Render plain ASCII output with fully redacted values by default."""
    if findings:
        lines = [f"Found {len(findings)} potential secret(s):", ""]
        for finding in findings:
            rules = ", ".join(finding.rule_names)
            value = finding.redacted(show_partial)
            lines.append(f"[{rules}] {finding.file}:{finding.line} -> {value}")
    else:
        lines = ["No hard-coded secrets found."]

    if stats is not None:
        lines.extend(["", stats.summary(len(findings))])
    return "\n".join(lines)


def render_json(
    findings: Sequence[Finding],
    show_partial: bool = False,
    stats: ScanStats | None = None,
) -> str:
    """Render a machine-readable report with the same redaction rules."""
    payload = [
        {
            "file": finding.file,
            "line": finding.line,
            "rules": list(finding.rule_names),
            "severity": finding.severity,
            "confidence": finding.confidence,
            "value": finding.redacted(show_partial),
        }
        for finding in findings
    ]
    return json.dumps(payload, indent=2, sort_keys=True)


def _relative_uri(path: str, source_root: Path) -> str:
    resolved = Path(path).resolve()
    try:
        return resolved.relative_to(source_root).as_posix()
    except ValueError:
        return resolved.as_posix()


def render_sarif(
    findings: Sequence[Finding],
    source_root: Path,
    show_partial: bool = False,
) -> str:
    """Render a SARIF 2.1.0 document accepted by GitHub code scanning."""
    ids = {rule.name: rule_id(rule.name) for rule in RULES}
    driver_rules = [
        {
            "id": ids[rule.name],
            "name": rule.name,
            "shortDescription": {"text": rule.name},
            "fullDescription": {"text": rule.description},
            "defaultConfiguration": {"level": _SARIF_LEVEL[rule.severity]},
            "properties": {"confidence": rule.confidence},
        }
        for rule in RULES
    ]
    index = {entry["id"]: position for position, entry in enumerate(driver_rules)}

    base = (source_root if source_root.is_dir() else source_root.parent).resolve()
    results = []
    for finding in findings:
        primary = finding.rule_names[0]
        identifier = ids.get(primary, rule_id(primary))
        rules = ", ".join(finding.rule_names)
        results.append(
            {
                "ruleId": identifier,
                "ruleIndex": index.get(identifier, 0),
                "level": _SARIF_LEVEL[finding.severity],
                "message": {
                    "text": (
                        f"Potential {rules} found; value {finding.redacted(show_partial)}."
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": _relative_uri(finding.file, base),
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {"startLine": finding.line},
                        }
                    }
                ],
            }
        )

    document = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "secret-scanner",
                        "version": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": driver_rules,
                    }
                },
                "columnKind": "utf16CodeUnits",
                "originalUriBaseIds": {
                    "%SRCROOT%": {"uri": base.as_uri().rstrip("/") + "/"}
                },
                "results": results,
            }
        ],
    }
    return json.dumps(document, indent=2, sort_keys=True)


__all__ = ["render_json", "render_sarif", "render_text", "rule_id"]
