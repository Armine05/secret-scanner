"""Allow ``python -m secret_scanner`` to run the CLI."""

from __future__ import annotations

from .cli import main

raise SystemExit(main())
