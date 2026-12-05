import logging
from pathlib import Path

import pytest

from secret_scanner.models import ScanStats
from secret_scanner.scanner import scan_file, scan_path


@pytest.mark.parametrize(
    "name", [".env", ".env.local", ".env.production", ".env.example"]
)
def test_dotenv_variants_are_scanned(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_text("DB_PASSWORD=SuperSecret123!\n", encoding="utf-8")

    findings = scan_path(tmp_path)

    assert len(findings) == 1
    assert findings[0].secret == "SuperSecret123!"
    assert "Database Password" in findings[0].rule_names


def test_overlapping_rules_are_merged(tmp_path: Path) -> None:
    (tmp_path / "config.env").write_text(
        'jwt_secret = "abcdefghijklmnop"\n', encoding="utf-8"
    )

    findings = scan_path(tmp_path)

    assert len(findings) == 1
    assert set(findings[0].rule_names) >= {"JWT Secret", "Generic Secret"}
    assert findings[0].secret == "abcdefghijklmnop"


def test_bootstrap_cache_directory_is_excluded(tmp_path: Path) -> None:
    cached = tmp_path / "bootstrap" / "cache"
    cached.mkdir(parents=True)
    (cached / "config.php").write_text(
        'password = "abcdefghijklmnop"\n', encoding="utf-8"
    )
    app = tmp_path / "app"
    app.mkdir()
    (app / "config.php").write_text(
        'password = "abcdefghijklmnop"\n', encoding="utf-8"
    )

    findings = scan_path(tmp_path)

    assert len(findings) == 1
    path = Path(findings[0].file)
    assert "bootstrap" not in path.parts
    assert path.parts[-2:] == ("app", "config.php")


def test_unreadable_file_is_logged_and_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    blocked = tmp_path / "blocked.env"
    blocked.write_text("DB_PASSWORD=SuperSecret123!\n", encoding="utf-8")
    real_open = Path.open

    def guarded_open(self: Path, *args: object, **kwargs: object) -> object:
        if self.name == "blocked.env":
            raise PermissionError("permission denied")
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", guarded_open)
    with caplog.at_level(logging.WARNING, logger="secret_scanner.scanner"):
        findings = scan_path(tmp_path)

    assert findings == []
    assert any(
        "blocked.env" in record.message and "permission denied" in record.message
        for record in caplog.records
    )


def test_oversized_file_is_skipped(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    target = tmp_path / "huge.txt"
    target.write_text("DB_PASSWORD=SuperSecret123!\n", encoding="utf-8")

    with caplog.at_level(logging.WARNING, logger="secret_scanner.scanner"):
        findings = scan_file(target, max_file_bytes=5)

    assert findings == []
    assert any("oversized" in record.message.lower() for record in caplog.records)


def test_findings_are_sorted_by_file_and_line(tmp_path: Path) -> None:
    (tmp_path / "b.env").write_text(
        "DB_PASSWORD=SecretValue123!\nDB_PASSWORD=AnotherSecret123!\n",
        encoding="utf-8",
    )
    (tmp_path / "a.env").write_text("DB_PASSWORD=SecretValue123!\n", encoding="utf-8")

    findings = scan_path(tmp_path)

    assert [
        (Path(f.file).name, f.line) for f in findings
    ] == [("a.env", 1), ("b.env", 1), ("b.env", 2)]


def test_invalid_target_raises(tmp_path: Path) -> None:
    with pytest.raises(NotADirectoryError):
        scan_path(tmp_path / "missing")


@pytest.mark.parametrize("comment", ["# nosecret", "// nosecret"])
def test_inline_suppression(tmp_path: Path, comment: str) -> None:
    (tmp_path / "app.py").write_text(
        f'api_key = "abcdefgh12345678" {comment}\n', encoding="utf-8"
    )
    stats = ScanStats()

    assert scan_path(tmp_path, stats=stats) == []
    assert stats.suppressed_lines == 1


@pytest.mark.parametrize(
    "value", ["your_api_key_here", "changeme", "example", "placeholder", "dummy"]
)
def test_placeholder_values_are_ignored(tmp_path: Path, value: str) -> None:
    (tmp_path / "config.env").write_text(f'api_key = "{value}"\n', encoding="utf-8")

    assert scan_path(tmp_path) == []


def test_gitignore_rules_are_respected(tmp_path: Path) -> None:
    (tmp_path / ".gitignore").write_text("*.env\n!keep.env\n", encoding="utf-8")
    (tmp_path / "secret.env").write_text("DB_PASSWORD=Sup3rSecret!\n", encoding="utf-8")
    (tmp_path / "keep.env").write_text("DB_PASSWORD=Sup3rSecret!\n", encoding="utf-8")

    findings = scan_path(tmp_path)

    assert [Path(f.file).name for f in findings] == ["keep.env"]


def test_include_and_exclude_globs(tmp_path: Path) -> None:
    for name in ("a.env", "b.env"):
        (tmp_path / name).write_text("DB_PASSWORD=Sup3rSecret!\n", encoding="utf-8")

    included = scan_path(tmp_path, include=["a.env"])
    excluded = scan_path(tmp_path, exclude=["b.env"])

    assert [Path(f.file).name for f in included] == ["a.env"]
    assert [Path(f.file).name for f in excluded] == ["a.env"]


def test_scan_stats_are_collected(tmp_path: Path) -> None:
    (tmp_path / "config.env").write_text("DB_PASSWORD=Sup3rSecret!\n", encoding="utf-8")
    (tmp_path / "data.bin").write_bytes(b"\x00binary")
    stats = ScanStats()

    findings = scan_path(tmp_path, stats=stats)

    assert len(findings) == 1
    assert stats.files_scanned == 1
    assert stats.files_skipped == 1
    assert "Scanned 1 file(s)" in stats.summary(len(findings))


def test_python_code_idioms_are_not_reported(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "self.result = {key: var.get().strip() for key, var in self.vars.items()}\n"
        "roots.sort(key=root_key)\n"
        "node: sorted(graph.successors(node), key=child_key)\n",
        encoding="utf-8",
    )

    assert scan_path(tmp_path) == []


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("DB_PASSWORD=SuperSecret123!", "Database Password"),
        ("api_key: abcdefgh12345678", "API Key"),
        ("secret=MySecret123!", "Generic Secret"),
        ('password = "Sup3r!Secret"', "Database Password"),
        ('api_key: "abcdefgh12345678"', "API Key"),
    ],
)
def test_valid_secrets_are_still_reported(
    tmp_path: Path, line: str, expected: str
) -> None:
    (tmp_path / "config.env").write_text(f"{line}\n", encoding="utf-8")

    findings = scan_path(tmp_path)

    assert len(findings) == 1
    assert expected in findings[0].rule_names
