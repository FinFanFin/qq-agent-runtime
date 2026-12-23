#!/usr/bin/env python3
"""向后兼容轻量 CLI 包装器（主逻辑已迁移至 `qq_bot.cli:main`）。"""

from __future__ import annotations

import sys
from pathlib import Path

_COMPONENT_ROOT = Path(__file__).resolve().parent
_SRC_DIR = (_COMPONENT_ROOT / "src").resolve()
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from qq_bot import ensure_group_history_importable  # noqa: E402

ensure_group_history_importable(_COMPONENT_ROOT)

from qq_bot.cli import build_parser, main  # noqa: E402

__all__ = ["build_parser", "main"]

if __name__ == "__main__":
    raise SystemExit(main())
