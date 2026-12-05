"""A small, pure-stdlib subset of gitignore-style path filtering."""

from __future__ import annotations

import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

# Directories never worth walking just to find nested ignore files.
_SKIP_DIRS = frozenset({".git", ".venv", "node_modules", "__pycache__"})


@dataclass(frozen=True, slots=True)
class _Pattern:
    regex: re.Pattern[str]
    negate: bool
    dir_only: bool


def _raise_error(exc: OSError) -> None:
    """Propagate directory-level I/O failures to the caller."""
    raise exc


def _translate(pattern: str) -> str:
    """Translate gitignore wildcards into a regex fragment."""
    result: list[str] = []
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "*":
            if pattern[index : index + 2] == "**":
                if pattern[index : index + 3] == "**/":
                    result.append("(?:.*/)?")
                    index += 3
                else:
                    result.append(".*")
                    index += 2
            else:
                result.append("[^/]*")
                index += 1
        elif char == "?":
            result.append("[^/]")
            index += 1
        else:
            result.append(re.escape(char))
            index += 1
    return "".join(result)


def compile_pattern(raw: str) -> _Pattern | None:
    """Compile one gitignore line; return None for blanks and comments."""
    pattern = raw.strip()
    if not pattern or pattern.startswith("#"):
        return None
    negate = pattern.startswith("!")
    if negate:
        pattern = pattern[1:]
    dir_only = pattern.endswith("/")
    if dir_only:
        pattern = pattern[:-1]
    anchored = pattern.startswith("/")
    if anchored:
        pattern = pattern[1:]
    if not pattern:
        return None
    body = _translate(pattern)
    if anchored or "/" in pattern:
        regex = re.compile("^" + body + "$")
    else:
        regex = re.compile("(?:^|/)" + body + "$")
    return _Pattern(regex, negate, dir_only)


class GitIgnoreMatcher:
    """Match paths against .gitignore files and extra glob patterns.

    Supports the common subset: comments, negation, anchored patterns,
    directory-only patterns, ``*``, ``?`` and ``**``. A later match wins,
    matching gitignore's last-match rule.
    """

    def __init__(self, root: Path, extra_patterns: Sequence[str] = ()) -> None:
        base_dir = root if root.is_dir() else root.parent
        self._groups: list[tuple[Path, list[_Pattern]]] = []

        candidates: list[Path] = []
        for parent in (base_dir, *base_dir.parents):
            candidate = parent / ".gitignore"
            if candidate.is_file():
                candidates.append(candidate)

        for current, dirs, files in os.walk(base_dir, onerror=_raise_error):
            dirs[:] = [name for name in dirs if name not in _SKIP_DIRS]
            if ".gitignore" in files:
                candidates.append(Path(current) / ".gitignore")

        unique = sorted(set(candidates), key=lambda p: (len(p.parts), str(p)))
        for path in unique:
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                continue
            rules = [
                rule
                for line in text.splitlines()
                if (rule := compile_pattern(line)) is not None
            ]
            if rules:
                self._groups.append((path.parent, rules))

        extra = [
            rule
            for raw in extra_patterns
            if (rule := compile_pattern(raw)) is not None
        ]
        if extra:
            self._groups.append((base_dir, extra))

    def ignored(self, path: Path, is_dir: bool = False) -> bool:
        """Return whether the path is excluded by any pattern."""
        result = False
        candidates: list[Path] = [path] if is_dir else [path, *path.parents]
        for base, rules in self._groups:
            for candidate in candidates:
                if not candidate.is_relative_to(base):
                    continue
                relative = candidate.relative_to(base).as_posix()
                if relative in ("", "."):
                    continue
                for rule in rules:
                    if rule.dir_only and candidate == path and not is_dir:
                        continue
                    if rule.regex.search(relative):
                        result = not rule.negate
        return result


__all__ = ["GitIgnoreMatcher", "compile_pattern"]
