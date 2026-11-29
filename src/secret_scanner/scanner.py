"""Filesystem traversal, detection, and deterministic finding collection."""

from __future__ import annotations

import logging
import os
from pathlib import Path

from .models import Finding
from .rules import RULES

LOGGER = logging.getLogger("secret_scanner.scanner")

DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024

SCAN_SUFFIXES = frozenset(
    {
        ".php", ".env", ".js", ".jsx", ".ts", ".tsx", ".json", ".yaml",
        ".yml", ".toml", ".ini", ".properties", ".py", ".txt", ".md",
        ".tf", ".tfvars", ".pem", ".key", ".sh",
    }
)

# Simple names match any directory level; names containing a slash match a
# relative path (anywhere in the tree). The original "bootstrap/cache" entry
# could never match because os.walk only yields directory *basenames*.
EXCLUDED_DIRS = frozenset(
    {
        ".git", ".hg", ".svn", ".venv", "venv", "__pycache__",
        "node_modules", "vendor", "storage", "dist", "build",
        ".pytest_cache", ".mypy_cache", ".ruff_cache",
        "bootstrap/cache",
    }
)


def is_scannable(path: Path) -> bool:
    """Return whether a filename is in scope for text scanning."""
    name = path.name
    if name == "Dockerfile" or name.startswith(".env."):
        return True
    return name.endswith(".env") or path.suffix.lower() in SCAN_SUFFIXES


def _is_excluded_dir(parent: str, name: str) -> bool:
    relative = f"{parent}/{name}" if parent else name
    for excluded in EXCLUDED_DIRS:
        if "/" in excluded:
            if (
                relative == excluded
                or relative.endswith("/" + excluded)
                or relative.startswith(excluded + "/")
            ):
                return True
        elif name == excluded:
            return True
    return False


def _on_walk_error(exc: OSError) -> None:
    """Treat directory-level I/O failures as fatal (propagate to the CLI)."""
    raise exc


def is_binary(path: Path) -> bool:
    """Detect likely binary files by looking for NUL in the first KiB."""
    try:
        with path.open("rb") as stream:
            return b"\0" in stream.read(1024)
    except OSError as exc:
        LOGGER.warning("skipping unreadable file %s: %s", path, exc)
        return True


def scan_file(
    path: Path, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
) -> list[Finding]:
    """Scan one file and return its unredacted findings."""
    try:
        size = path.stat().st_size
    except OSError as exc:
        LOGGER.warning("skipping unreadable file %s: %s", path, exc)
        return []

    if size > max_file_bytes:
        LOGGER.warning(
            "skipping oversized file %s (%d bytes > %d limit)",
            path,
            size,
            max_file_bytes,
        )
        return []
    if is_binary(path):
        LOGGER.debug("skipping binary file %s", path)
        return []

    findings: list[Finding] = []
    try:
        with path.open("r", encoding="utf-8") as stream:
            for line_number, line in enumerate(stream, start=1):
                for rule in RULES:
                    match = rule.pattern.search(line)
                    if match:
                        findings.append(
                            Finding(
                                file=str(path),
                                line=line_number,
                                rule_names=(rule.name,),
                                secret=rule.extract(match),
                            )
                        )
    except (OSError, UnicodeError) as exc:
        LOGGER.warning("skipping unreadable file %s: %s", path, exc)
    return findings


def merge_findings(findings: list[Finding]) -> list[Finding]:
    """Merge rules matching the same (file, line, secret) and sort results."""
    merged: dict[tuple[str, int, str], list[str]] = {}
    for finding in findings:
        merged.setdefault((finding.file, finding.line, finding.secret), []).extend(
            finding.rule_names
        )

    results = [
        Finding(
            file=file,
            line=line,
            rule_names=tuple(dict.fromkeys(names)),
            secret=secret,
        )
        for (file, line, secret), names in merged.items()
    ]
    results.sort(key=lambda f: (f.file, f.line, f.rule_names, f.secret))
    return results


def scan_path(
    target: str | Path, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
) -> list[Finding]:
    """Scan a file or directory tree, returning merged, sorted findings."""
    root = Path(target)
    if root.is_file():
        return merge_findings(
            scan_file(root, max_file_bytes) if is_scannable(root) else []
        )
    if not root.is_dir():
        raise NotADirectoryError(f"not a file or directory: {root}")

    collected: list[Finding] = []
    for current, dirs, files in os.walk(root, onerror=_on_walk_error):
        relative = Path(current).relative_to(root).as_posix()
        if relative == ".":
            relative = ""
        dirs[:] = [name for name in dirs if not _is_excluded_dir(relative, name)]

        for name in sorted(files):
            path = Path(current) / name
            if is_scannable(path):
                collected.extend(scan_file(path, max_file_bytes))
    return merge_findings(collected)


__all__ = [
    "DEFAULT_MAX_FILE_BYTES",
    "EXCLUDED_DIRS",
    "SCAN_SUFFIXES",
    "is_binary",
    "is_scannable",
    "merge_findings",
    "scan_file",
    "scan_path",
]
