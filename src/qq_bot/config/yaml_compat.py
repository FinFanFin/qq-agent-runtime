"""零外部依赖的轻量 .env 与 YAML 解析回退（保障纯标准库环境也可完整运行与单测）。"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from .schema import ConfigError


def load_dotenv_file(dotenv_path: str | Path, *, override: bool = False) -> Dict[str, str]:
    """解析标准 .env 文件并按需注入 os.environ（绝不打印任何键值）。"""
    path = Path(dotenv_path).expanduser()
    if not path.is_file():
        return {}
    loaded: Dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        k = key.strip()
        v = val.strip()
        if not k:
            continue
        if (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
            v = v[1:-1]
        else:
            v = _strip_yaml_comment(v).strip()
        loaded[k] = v
        if override or k not in os.environ:
            os.environ[k] = v
    return loaded


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _split_inline_items(inner: str) -> List[str]:
    items: List[str] = []
    buf: List[str] = []
    in_single = False
    in_double = False
    depth = 0
    for ch in inner:
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
        elif not in_single and not in_double:
            if ch in ("[", "{"):
                depth += 1
                buf.append(ch)
            elif ch in ("]", "}"):
                depth = max(0, depth - 1)
                buf.append(ch)
            elif ch == "," and depth == 0:
                token = "".join(buf).strip()
                if token:
                    items.append(token)
                buf.clear()
            else:
                buf.append(ch)
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _parse_yaml_scalar(raw: str) -> Any:
    s = raw.strip()
    if s == "":
        return ""
    if s == "[]":
        return []
    if s == "{}":
        return {}
    if s.startswith("[") and s.endswith("]"):
        return [_parse_yaml_scalar(part) for part in _split_inline_items(s[1:-1])]
    if s.startswith("{") and s.endswith("}"):
        result: Dict[str, Any] = {}
        for part in _split_inline_items(s[1:-1]):
            if ":" in part:
                k, v = part.split(":", 1)
                result[str(_parse_yaml_scalar(k))] = _parse_yaml_scalar(v)
        return result
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return s[1:-1]
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    if re.fullmatch(r"-?\d+\.\d+", s):
        return float(s)
    return s


def parse_yaml_text(text: str) -> Dict[str, Any]:
    """优先使用 PyYAML；若当前环境未安装 PyYAML 则使用内置解析器（支持嵌套/列表/多行块 `|` `>`）。"""
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
        if loaded is None:
            return {}
        if not isinstance(loaded, dict):
            raise ConfigError("Top-level YAML configuration must be a mapping")
        return loaded
    except ImportError:
        pass

    lines = text.splitlines()
    n = len(lines)

    def next_significant(idx: int) -> int:
        while idx < n:
            stripped = _strip_yaml_comment(lines[idx]).strip()
            if stripped:
                return idx
            idx += 1
        return n

    def parse_multiline(start_idx: int, parent_indent: int, folded: bool) -> tuple[str, int]:
        collected: List[str] = []
        block_indent: Optional[int] = None
        i = start_idx
        while i < n:
            raw = lines[i]
            if not raw.strip():
                collected.append("")
                i += 1
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            if indent <= parent_indent:
                break
            if block_indent is None:
                block_indent = indent
            collected.append(raw[min(len(raw), block_indent) :])
            i += 1
        while collected and collected[-1] == "":
            collected.pop()
        joiner = " " if folded else "\n"
        return (joiner.join(collected) + ("\n" if collected else "")), i

    def parse_node(start_idx: int, min_indent: int) -> tuple[Any, int]:
        i = next_significant(start_idx)
        if i >= n:
            return {}, i
        first_clean = _strip_yaml_comment(lines[i])
        first_indent = len(first_clean) - len(first_clean.lstrip(" "))
        if first_indent < min_indent:
            return {}, i

        if first_clean.strip().startswith("- ") or first_clean.strip() == "-":
            arr: List[Any] = []
            while True:
                i = next_significant(i)
                if i >= n:
                    break
                clean = _strip_yaml_comment(lines[i])
                indent = len(clean) - len(clean.lstrip(" "))
                stripped = clean.strip()
                if indent < first_indent or not (stripped.startswith("- ") or stripped == "-"):
                    break
                item_body = stripped[1:].strip()
                if not item_body:
                    val, i = parse_node(i + 1, indent + 1)
                    arr.append(val)
                elif ":" in item_body and not item_body.startswith(('"', "'", "[", "{")):
                    k, v = item_body.split(":", 1)
                    obj: Dict[str, Any] = {}
                    v_str = v.strip()
                    if v_str in ("|", "|-", ">", ">-"):
                        sval, i = parse_multiline(i + 1, indent, v_str.startswith(">"))
                        if v_str.endswith("-"):
                            sval = sval.rstrip("\n")
                        obj[k.strip()] = sval
                    elif v_str == "":
                        sub, i = parse_node(i + 1, indent + 1)
                        obj[k.strip()] = sub
                    else:
                        obj[k.strip()] = _parse_yaml_scalar(v_str)
                        i += 1
                    next_i = next_significant(i)
                    if next_i < n:
                        next_clean = _strip_yaml_comment(lines[next_i])
                        next_indent = len(next_clean) - len(next_clean.lstrip(" "))
                        if next_indent > indent and not next_clean.strip().startswith("- "):
                            rest_map, i = parse_node(next_i, next_indent)
                            if isinstance(rest_map, dict):
                                obj.update(rest_map)
                    arr.append(obj)
                else:
                    arr.append(_parse_yaml_scalar(item_body))
                    i += 1
            return arr, i

        mapping: Dict[str, Any] = {}
        while True:
            i = next_significant(i)
            if i >= n:
                break
            clean = _strip_yaml_comment(lines[i])
            indent = len(clean) - len(clean.lstrip(" "))
            stripped = clean.strip()
            if indent < first_indent or stripped.startswith("- "):
                break
            if ":" not in stripped:
                raise ConfigError(f"Invalid YAML line {i + 1}: {stripped!r}")
            k, v = stripped.split(":", 1)
            key = str(_parse_yaml_scalar(k.strip()))
            v_str = v.strip()
            if v_str in ("|", "|-", ">", ">-"):
                sval, i = parse_multiline(i + 1, indent, v_str.startswith(">"))
                if v_str.endswith("-"):
                    sval = sval.rstrip("\n")
                mapping[key] = sval
            elif v_str == "":
                next_i = next_significant(i + 1)
                if next_i < n:
                    next_clean = _strip_yaml_comment(lines[next_i])
                    next_indent = len(next_clean) - len(next_clean.lstrip(" "))
                    if next_indent > indent:
                        val, i = parse_node(next_i, next_indent)
                        mapping[key] = val
                    else:
                        mapping[key] = None
                        i += 1
                else:
                    mapping[key] = None
                    i += 1
            else:
                mapping[key] = _parse_yaml_scalar(v_str)
                i += 1
        return mapping, i

    parsed, _ = parse_node(0, 0)
    if not isinstance(parsed, dict):
        raise ConfigError("Top-level YAML configuration must be a mapping")
    return parsed
