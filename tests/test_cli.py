import json
from pathlib import Path

import pytest

from secret_scanner import __version__, cli


def test_clean_directory_exits_zero(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([str(tmp_path)]) == cli.EXIT_CLEAN
    assert "No hard-coded secrets found." in capsys.readouterr().out


def test_findings_exit_one_and_are_redacted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".env").write_text("DB_PASSWORD=SuperSecret123!\n", encoding="utf-8")

    assert cli.main([str(tmp_path)]) == cli.EXIT_FINDINGS
    output = capsys.readouterr().out
    assert "[REDACTED]" in output
    assert "SuperSecret123!" not in output
    assert "DB_PASSWORD" not in output


def test_show_partial_reveals_only_two_characters(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "config.env").write_text(
        "DB_PASSWORD=Sup3rSecretValue123!\n", encoding="utf-8"
    )

    assert cli.main([str(tmp_path), "--show-partial"]) == cli.EXIT_FINDINGS
    output = capsys.readouterr().out
    assert "Su***" in output
    assert "Sup3rSecretValue123!" not in output


def test_invalid_path_exits_two(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([str(tmp_path / "missing")]) == cli.EXIT_ERROR
    assert "error:" in capsys.readouterr().err


def test_fatal_io_error_exits_two(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def fail(*_: object, **__: object) -> None:
        raise OSError("disk unavailable")

    monkeypatch.setattr(cli, "scan_path", fail)
    assert cli.main([str(tmp_path)]) == cli.EXIT_ERROR
    assert "error:" in capsys.readouterr().err


def test_invalid_argument_exits_two() -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["--format", "xml"])
    assert exc.value.code == 2


def test_version_option(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_json_format_uses_same_redaction(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "config.env").write_text(
        "DB_PASSWORD=Sup3rSecretValue123!\n", encoding="utf-8"
    )

    assert cli.main([str(tmp_path), "--format", "json"]) == cli.EXIT_FINDINGS
    payload = json.loads(capsys.readouterr().out)
    assert len(payload) == 1
    assert payload[0]["value"] == "[REDACTED]"
    assert "rules" in payload[0]
    assert payload[0]["severity"] == "high"


@pytest.mark.parametrize(
    ("line", "options", "expected"),
    [
        ('secret = "abcdefghijklmnop"\n', ["--fail-on", "high"], 0),
        ('secret = "abcdefghijklmnop"\n', ["--fail-on", "medium"], 0),
        ('secret = "abcdefghijklmnop"\n', ["--fail-on", "low"], 1),
        ("DB_PASSWORD=Sup3rSecret!\n", ["--fail-on", "high"], 1),
    ],
)
def test_fail_on_threshold(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    line: str,
    options: list[str],
    expected: int,
) -> None:
    (tmp_path / "config.env").write_text(line, encoding="utf-8")

    assert cli.main([str(tmp_path), *options]) == expected
    capsys.readouterr()


def test_sarif_output_and_stderr_summary(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "config.env").write_text("DB_PASSWORD=Sup3rSecret!\n", encoding="utf-8")

    assert cli.main([str(tmp_path), "--format", "sarif"]) == cli.EXIT_FINDINGS
    captured = capsys.readouterr()
    document = json.loads(captured.out)
    assert document["version"] == "2.1.0"
    assert "Sup3rSecret!" not in captured.out
    assert "Scanned" in captured.err


def test_max_file_size_must_be_positive() -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["--max-file-size", "0"])
    assert exc.value.code == 2


def test_verbose_and_quiet_flags_are_accepted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main([str(tmp_path), "--quiet"]) == cli.EXIT_CLEAN
    capsys.readouterr()
    assert cli.main([str(tmp_path), "--verbose"]) == cli.EXIT_CLEAN
    capsys.readouterr()
