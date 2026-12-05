"""Smoke tests for the ``python -m secret_scanner`` entry point."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

SRC = str(Path(__file__).resolve().parents[1] / "src")


def _environment() -> dict[str, str]:
    environment = dict(os.environ)
    existing = environment.get("PYTHONPATH", "")
    environment["PYTHONPATH"] = SRC + (os.pathsep + existing if existing else "")
    return environment


def test_module_entry_point_clean(tmp_path: Path) -> None:
    result = subprocess.run(
        [sys.executable, "-B", "-m", "secret_scanner", str(tmp_path)],
        capture_output=True,
        text=True,
        env=_environment(),
        check=False,
    )

    assert result.returncode == 0
    assert "No hard-coded secrets found." in result.stdout


def test_module_entry_point_with_secret(tmp_path: Path) -> None:
    (tmp_path / "config.env").write_text("DB_PASSWORD=Sup3rSecret!\n", encoding="utf-8")

    result = subprocess.run(
        [sys.executable, "-B", "-m", "secret_scanner", str(tmp_path)],
        capture_output=True,
        text=True,
        env=_environment(),
        check=False,
    )

    assert result.returncode == 1
    assert "[REDACTED]" in result.stdout
    assert "Sup3rSecret!" not in result.stdout
