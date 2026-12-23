"""qq-agent-runtime (qq_bot): 轻量级高扩展官方 QQ Bot API v2 群聊与私聊 Agent Runtime。"""

from __future__ import annotations

import sys
from pathlib import Path

__version__ = "0.4.0"


def ensure_group_history_importable(component_root: Path | None = None) -> Path:
    """按优先级自动发现并挂载 group_history 公共库路径：
    1. 已安装进 Python 环境或同级 src/group_history
    2. ./vendor             (export_release.py 独立发行包内联目录)
    3. /opt/app/shared_libs (容器挂载或镜像内置公共库目录)
    4. ../../shared/libs    (Monorepo 源码相对路径)
    """
    try:
        import group_history  # type: ignore  # noqa: F401

        return Path(group_history.__file__).resolve().parent
    except ImportError:
        pass

    pkg_src_dir = Path(__file__).resolve().parents[1]
    root = (
        component_root.resolve()
        if component_root is not None
        else Path(__file__).resolve().parents[2]
    )
    candidates = (
        pkg_src_dir,
        root / "src",
        root / "vendor",
        Path("/opt/app/shared_libs"),
        root.parent.parent / "shared" / "libs",
    )
    for base in candidates:
        pkg_init = base / "group_history" / "__init__.py"
        if pkg_init.is_file():
            base_str = str(base.resolve())
            if base_str not in sys.path:
                sys.path.insert(0, base_str)
            return pkg_init.parent.resolve()

    raise ImportError(
        "Unable to locate 'group_history' library in installed packages, ./src, ./vendor, /opt/app/shared_libs, or ../../shared/libs"
    )


GROUP_HISTORY_DIR = ensure_group_history_importable()
