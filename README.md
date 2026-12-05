# secret-scanner

A small, dependency-free command-line tool that scans a file or directory for
hard-coded credentials. It uses only the Python 3.10+ standard library, emits
redacted reports, and returns meaningful exit codes so it can be used as a CI
gate.

## Overview

The scanner walks a target path, selects text-like source and configuration
files, applies precompiled regular expressions, groups overlapping matches
into a single finding, and reports the location with the secret value fully
redacted. It is designed to be readable, testable and honest about its limits:
it finds *candidates* for human review, not validated credentials.

## Installation

With pip:

```sh
python -m pip install -e .          # editable install, `secret-scanner` command
python -m pip install -e '.[dev]'   # plus pytest, ruff and mypy
```

With [uv](https://docs.astral.sh/uv/):

```sh
uv venv
uv pip install -e '.[dev]'
# or, from a synced project:
uv sync --extra dev
```

## CLI usage

```text
secret-scanner [OPTIONS] [PATH]
```

`PATH` defaults to the current directory. It may be a file or a directory.

| Option | Meaning |
| --- | --- |
| `--format {text,json,sarif}` | Output format (default: `text`). |
| `--show-partial` | Reveal the first two characters of values at least 10 chars long. Off by default. |
| `--include GLOB` | Only scan matching paths; repeatable. |
| `--exclude GLOB` | Skip matching paths, in addition to `.gitignore`; repeatable. |
| `--max-file-size KB` | Skip files larger than this (default: `2048`, i.e. 2 MB). |
| `--fail-on {low,medium,high}` | Minimum severity that triggers exit code `1` (default: `low`). |
| `--verbose` / `--quiet` | Adjust stderr logging; mutually exclusive. |
| `--version` | Print the version and exit. |

Examples:

```sh
secret-scanner .                                  # plain text report
secret-scanner src --format json > report.json    # machine-readable report
secret-scanner . --format sarif > results.sarif   # GitHub code scanning
secret-scanner . --include '*.py' --include '*.env'
secret-scanner . --exclude 'tests/**' --fail-on high
secret-scanner . --max-file-size 512 --show-partial
python -m secret_scanner .                        # module entry point
```

Text output is plain ASCII and never contains a full secret:

```text
Found 1 potential secret(s):

[Database Password] config/.env:4 -> [REDACTED]

Scanned 12 file(s), skipped 3, suppressed 1 line(s), findings: 1.
```

With `--format json` or `--format sarif`, only the report goes to stdout; the
summary and warnings go to stderr so the document stays parseable. SARIF output
is version 2.1.0 and includes `originalUriBaseIds`, rule descriptors and
physical locations, making it suitable for upload to GitHub code scanning.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean, or findings below the `--fail-on` threshold. |
| `1` | At least one finding at or above the threshold. |
| `2` | Invalid path/arguments or a fatal I/O error. |

### Suppression and allowlisting

- Append `# nosecret` or `// nosecret` to a line to skip that whole line.
- Obvious documentation placeholders (`your_api_key_here`, `changeme`,
  `example`, `placeholder`, `dummy`, `xxxx`, ...) are ignored automatically.
- `.gitignore` files are honoured, including nested ones and negation rules.
- `.git`, `node_modules`, `vendor`, `.venv`, `build`, `dist`,
  `bootstrap/cache` and similar directories are skipped by default.

## Rule catalog

| Rule | Severity | Confidence |
| --- | --- | --- |
| Telegram Bot Token | high | high |
| AWS Access Key (`AKIA`/`ASIA`) | high | high |
| AWS Secret Key (requires AWS context) | high | high |
| GitHub Token (`ghp_`, `github_pat_`) | high | high |
| Slack Token (`xox[baprs]-`) | high | high |
| Stripe Live Key (`sk_live_`, `rk_live_`) | high | high |
| Google API Key (`AIza`) | medium | high |
| Private Key (PEM header) | high | high |
| JWT Secret | high | medium |
| API Key | medium | medium |
| Database Password | high | medium |
| Laravel `APP_KEY` | high | high |
| Generic `secret` / `token` / `key` | low | low |

Provider prefixes are case-sensitive by design. Assignment-style rules accept
`KEY=value`, `KEY: value` and quoted variants. Findings on the same line with
the same value are merged, keeping the highest severity and confidence and all
matching rule names.

## Architecture

```text
src/secret_scanner/
├── __init__.py     version metadata
├── __main__.py     `python -m secret_scanner`
├── models.py       Rule, Finding, ScanStats, severity/confidence types
├── rules.py        rule catalog, placeholder allowlist, suppression regex
├── ignore.py       pure-stdlib gitignore-style pattern matching
├── scanner.py      traversal, filtering, detection, deduplication, sorting
├── reporters.py    text, JSON and SARIF 2.1.0 formatters
└── cli.py          argparse, logging, thresholds, exit codes
```

Detection is line-oriented and separated from traversal and presentation, so
adding a rule or a reporter does not require changing the scanner. All rules
are frozen dataclasses with precompiled regexes and a named `secret` capture
group; reporters receive only `Finding` objects.

## Development

```sh
python -m pytest
ruff check src tests
mypy
```

Continuous integration runs those three checks plus a dogfood self-scan of the
repository (`secret-scanner . --format sarif`). Test fixtures contain fake
credentials on purpose, so they are excluded from that self-scan.

## Limitations & Threat Model

- **Regex-based, not semantic.** The tool matches textual patterns. It does not
  parse language ASTs, resolve variables, follow generated files, or detect
  obfuscated and encoded secrets. A clean report is not proof that no secret
  exists.
- **No live validation.** Credentials are never sent to any provider or
  API. Nothing is checked for whether it is currently valid, active or
  authorised; a real-looking string may be expired and a harmless string may
  look real.
- **False positives and false negatives are expected.** Hashes, sample data,
  test fixtures and unusual formats can trigger noise; custom secret formats
  and multi-line keys can be missed. Use severity, confidence, allowlisting
  and inline suppression to tune results.
- **Redaction is a mitigation, not a guarantee.** Values are hidden by default
  and `--show-partial` reveals only two characters of long values, but scan
  output should still be treated as sensitive and stored accordingly.
- **Local threat model.** The scanner reads files with the permissions of the
  invoking user and writes nothing into the scanned tree. It does not follow
  symlink directories by default and skips binary or very large files.
- **Private keys are detected only by their PEM header.** The key material is
  multi-line and is not parsed or validated.

## License

MIT — see [LICENSE](LICENSE).
