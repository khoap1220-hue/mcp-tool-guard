#!/usr/bin/env python3
"""Zero-dependency .mcpb entrypoint for mcp-tool-guard (safe from any external cwd)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True

_SRC = str(Path(__file__).resolve().parent / "src")
if sys.path[:1] != [_SRC]:
    if _SRC in sys.path:
        sys.path.remove(_SRC)
    sys.path.insert(0, _SRC)

from mcp_tool_guard.mcp_server import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
