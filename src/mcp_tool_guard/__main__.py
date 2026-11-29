"""Module entrypoint for ``python -m mcp_tool_guard``."""

from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
