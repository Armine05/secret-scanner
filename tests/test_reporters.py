import json
from pathlib import Path

from secret_scanner.models import Finding, ScanStats, Severity
from secret_scanner.reporters import render_json, render_sarif, render_text


def sample(severity: Severity = "medium") -> Finding:
    return Finding(
        "src/app.py",
        12,
        ("API Key",),
        "abcdefgh12345678",
        severity,
        "medium",
    )


def test_text_output_is_redacted_and_summarised() -> None:
    output = render_text([sample()], stats=ScanStats(files_scanned=2))

    assert "[REDACTED]" in output
    assert "src/app.py:12" in output
    assert "Scanned 2 file(s)" in output
    assert "abcdefgh12345678" not in output


def test_json_output_contains_metadata() -> None:
    payload = json.loads(render_json([sample()]))

    assert payload[0]["line"] == 12
    assert payload[0]["rules"] == ["API Key"]
    assert payload[0]["severity"] == "medium"
    assert payload[0]["value"] == "[REDACTED]"


def test_sarif_document_structure(tmp_path: Path) -> None:
    document = json.loads(render_sarif([sample()], tmp_path))

    assert document["version"] == "2.1.0"
    assert document["$schema"].startswith("https://")
    run = document["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "secret-scanner"
    assert driver["rules"]
    assert "%SRCROOT%" in run["originalUriBaseIds"]

    result = run["results"][0]
    assert result["ruleId"] == "API_KEY"
    assert result["level"] == "warning"
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uriBaseId"] == "%SRCROOT%"
    assert location["region"]["startLine"] == 12
    assert "abcdefgh12345678" not in json.dumps(document)


def test_sarif_severity_mapping(tmp_path: Path) -> None:
    document = json.loads(render_sarif([sample("high"), sample("low")], tmp_path))
    levels = [result["level"] for result in document["runs"][0]["results"]]

    assert levels == ["error", "note"]
