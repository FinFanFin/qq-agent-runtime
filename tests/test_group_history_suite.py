"""自动将 tests/group_history/ 下的通用账本与媒体缓存单测纳入 `unittest discover -s tests`。"""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_SRC = _ROOT / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))


def load_tests(
    loader: unittest.TestLoader,
    standard_tests: unittest.TestSuite,
    pattern: str | None,
) -> unittest.TestSuite:
    _ = pattern
    gh_tests_dir = Path(__file__).resolve().parent / "group_history"
    suite = unittest.TestSuite()
    suite.addTests(standard_tests)
    for py_file in sorted(gh_tests_dir.glob("test_*.py")):
        mod_name = f"_oss_gh_tests_{py_file.stem}"
        spec = importlib.util.spec_from_file_location(mod_name, str(py_file))
        if spec is not None and spec.loader is not None:
            mod = importlib.util.module_from_spec(spec)
            sys.modules[mod_name] = mod
            spec.loader.exec_module(mod)
            suite.addTests(loader.loadTestsFromModule(mod))
    return suite
