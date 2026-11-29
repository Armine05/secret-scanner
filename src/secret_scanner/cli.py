"""Command-line interface for the secret scanner."""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .models import SEVERITY_ORDER, ScanStats
from .reporters import render_json, render_sarif, render_text
from .scanner import scan_path

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

_LOGGER = logging.getLogger("secret_scanner")


def _positive_int(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if value <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return value


def configure_logging(level: int = logging.WARNING) -> None:
    """Send logs to stderr once per invocation, at the requested level."""
    for handler in list(_LOGGER.handlers):
        _LOGGER.removeHandler(handler)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("secret-scanner: %(message)s"))
    _LOGGER.addHandler(handler)
    _LOGGER.setLevel(level)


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
        choices=("text", "json", "sarif"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--show-partial",
        action="store_true",
        help="show the first two characters of long secret values (off by default)",
    )
    parser.add_argument(
        "--include",
        action="append",
        default=[],
        metavar="GLOB",
        help="only scan paths matching this glob (repeatable)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="skip paths matching this glob, in addition to .gitignore (repeatable)",
    )
    parser.add_argument(
        "--max-file-size",
        type=_positive_int,
        default=2048,
        metavar="KB",
        help="skip files larger than this many kilobytes (default: 2048)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high"),
        default="low",
        help="minimum severity that causes exit code 1 (default: low)",
    )
    verbosity = parser.add_mutually_exclusive_group()
    verbosity.add_argument(
        "--verbose", action="store_true", help="log skipped and binary files to stderr"
    )
    verbosity.add_argument(
        "--quiet", action="store_true", help="suppress non-fatal warnings"
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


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
    level = logging.DEBUG if args.verbose else logging.ERROR if args.quiet else logging.WARNING
    configure_logging(level)
    _LOGGER.debug("scan target: %s", args.path)

    target = _resolve_target(args.path)
    if target is None:
        return EXIT_ERROR

    stats = ScanStats()
    try:
        findings = scan_path(
            target,
            max_file_bytes=args.max_file_size * 1024,
            include=args.include,
            exclude=args.exclude,
            stats=stats,
        )
    except OSError as exc:
        print(f"error: scan failed: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.format == "json":
        print(render_json(findings, args.show_partial))
        print(f"secret-scanner: {stats.summary(len(findings))}", file=sys.stderr)
    elif args.format == "sarif":
        print(render_sarif(findings, target, args.show_partial))
        print(f"secret-scanner: {stats.summary(len(findings))}", file=sys.stderr)
    else:
        print(render_text(findings, args.show_partial, stats))

    threshold = SEVERITY_ORDER[args.fail_on]
    blocking = [item for item in findings if SEVERITY_ORDER[item.severity] >= threshold]
    return EXIT_FINDINGS if blocking else EXIT_CLEAN


if __name__ == "__main__":
    raise SystemExit(main())
