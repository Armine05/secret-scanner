# secret-scanner

A small, dependency-free command-line tool that scans a file or directory for
hard-coded credentials. It uses the Python 3.10+ standard library only.

## Install

```sh
pip install -e .          # install the `secret-scanner` command
pip install -e '.[dev]'   # with pytest, ruff and mypy
```

## Usage

```sh
secret-scanner PATH                 # PATH defaults to the current directory
secret-scanner --format json PATH   # machine-readable output
secret-scanner --show-partial PATH  # show first 2 chars of long secrets
secret-scanner --version
```

Example output:

```text
Found 1 potential secret(s):

[Database Password] config/.env:4 -> [REDACTED]
```

Secrets are redacted by default. `--show-partial` reveals only the first two
characters of values that are at least ten characters long; it never prints
the variable name or quotes. Skipped (unreadable, binary or oversized) files
are reported on stderr.

Exit codes: `0` = clean, `1` = secrets found, `2` = invalid path/arguments or
fatal I/O error. This makes the tool usable as a CI gate.

## What it detects

- Unquoted and quoted assignments: `KEY=value`, `KEY: value`, `KEY="value"`
- `.env`, `.env.local`, `.env.production`, `.env.example`, and common source,
  config and infrastructure file types (`.py`, `.php`, `.js`, `.ts`, `.json`,
  `.yaml`, `.toml`, `.ini`, `.properties`, `.tf`, `.pem`, `Dockerfile`, ...)
- Telegram bot tokens, AWS access key IDs (case-sensitive `AKIA`/`ASIA`),
  AWS secret keys (only with AWS context), JWT/API/database credentials,
  Laravel `APP_KEY`, and generic `secret`/`token`/`key` assignments

Overlapping rules that match the same value on the same line are merged into
one finding. Results are sorted by file and line.

## Limitations

This is a regex-based candidate finder, not a validator: it does not call
provider APIs, it cannot find every secret format, and it can still produce
false positives. Findings require human review. Private keys split across
lines are out of scope.

## Development

```sh
pytest
ruff check src tests
mypy
```
