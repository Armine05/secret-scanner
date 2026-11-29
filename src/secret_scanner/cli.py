"""Command-line interface and reporters for the secret scanner."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .models import Finding
from .scanner import scan_path

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

_LOGGER = logging.getLogger("secret_scanner")


def configure_logging() -> None:
    """Send scanner warnings (skipped files) to stderr once per invocation."""
    for handler in list(_LOGGER.handlers):
        _LOGGER.removeHandler(handler)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("secret-scanner: %(message)s"))
    _LOGGER.addHandler(handler)
    _LOGGER.setLevel(logging.WARNING)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secret-scanner",
        description="Scan a file or directory for hard-coded secrets.",
    )
    parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=Path("."),
        help="file or directory to scan (default: current directory)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--show-partial",
        action="store_true",
        help="show the first two characters of long secret values (off by default)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def render_text(findings: Sequence[Finding], show_partial: bool = False) -> str:
    """Render plain ASCII output with fully redacted values by default."""
    if not findings:
        return "No hard-coded secrets found."
    lines = [f"Found {len(findings)} potential secret(s):", ""]
    for finding in findings:
        rules = ", ".join(finding.rule_names)
        value = finding.redacted(show_partial)
        lines.append(f"[{rules}] {finding.file}:{finding.line} -> {value}")
    return "\n".join(lines)


def render_json(findings: Sequence[Finding], show_partial: bool = False) -> str:
    """Render a machine-readable report with the same redaction rules."""
    payload = [
        {
            "file": finding.file,
            "line": finding.line,
            "rules": list(finding.rule_names),
            "value": finding.redacted(show_partial),
        }
        for finding in findings
    ]
    return json.dumps(payload, indent=2, sort_keys=True)


def _resolve_target(raw: Path) -> Path | None:
    try:
        target = raw.expanduser()
        if not target.exists():
            print(f"error: path does not exist: {raw}", file=sys.stderr)
            return None
        if not (target.is_file() or target.is_dir()):
            print(f"error: not a file or directory: {raw}", file=sys.stderr)
            return None
    except OSError as exc:
        print(f"error: cannot access {raw}: {exc}", file=sys.stderr)
        return None
    return target


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return the process exit code."""
    args = build_parser().parse_args(argv)
    configure_logging()

    target = _resolve_target(args.path)
    if target is None:
        return EXIT_ERROR

    try:
        findings = scan_path(target)
    except OSError as exc:
        print(f"error: scan failed: {exc}", file=sys.stderr)
        return EXIT_ERROR

    renderer = render_json if args.format == "json" else render_text
    print(renderer(findings, args.show_partial))
    return EXIT_FINDINGS if findings else EXIT_CLEAN


if __name__ == "__main__":
    raise SystemExit(main())
