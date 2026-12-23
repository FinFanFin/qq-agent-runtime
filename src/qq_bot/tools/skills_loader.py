"""双层渐进式技能目录扫描、分类目录与受控配套文件按需加载（load_skill）及技能自进化管理（skill_manage）。

v0.3.0 核心能力（对照 Hermes skills_tool.py & skill_manager_tool.py）：
1. 目录结构：支持 `<skills>/[category/]<skill>/SKILL.md` 单层可选分类目录（如 `general/`、`dev/`、`fun/`），
   完全向后兼容扁平 `<skills>/<skill>/SKILL.md`。
2. 受控配套子目录（`ALLOWED_SUPPORT_SUBDIRS = {"references", "templates", "scripts", "assets"}`）：
   通过 `validate_skill_support_path()` 与逐段 `resolve()` 边界校验阻断 `..` 穿越、反斜杠绕过、非法子目录与符号链接逃逸。
3. 渐进式披露读取（`load_skill`）：
   - 不传 `file_path`：仅返回 `SKILL.md` 正文、`category`、`source` 与 `supporting_files` 相对路径列表；
   - 传入 `file_path`：按需读取指定配套文本文件（上限 16,384 字符，自动识别并拒绝二进制乱码）。
4. 完整用户层配套管理（`skill_manage`）：
   - 支持 `list | create | patch | edit | delete | write_file | remove_file`；
   - `create` 支持可选 `category`（`^[a-z0-9][a-z0-9_-]{0,31}$`）；
   - `write_file` / `remove_file` 严格限定在可写 `user_skills_dir` 的 `ALLOWED_SUPPORT_SUBDIRS` 内（单文件 <= 16,384 字节、
     单技能最多 10 个配套文件、写前 `content_safety` 扫描、原子写盘、内置只读技能保护）。
"""

from __future__ import annotations

import os
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from qq_bot.config import ConfigError, parse_yaml_text
from qq_bot.types import TurnContext

from .content_safety import scan_untrusted_mutation
from .registry import ToolDefinition, json_tool_result

SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
SKILL_CATEGORY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
ALLOWED_SUPPORT_SUBDIRS = frozenset({"references", "templates", "scripts", "assets"})

MAX_SKILL_FILE_BYTES = 16_384  # 16 KiB single SKILL.md or supporting file write cap
MAX_SUPPORT_FILE_CHARS = 16_384  # 16,384 chars single supporting file read cap
MAX_SUPPORT_FILES_PER_SKILL = 10  # max supporting files per user skill


class SkillValidationError(ValueError):
    """技能名称、分类、路径边界、frontmatter、体积上限或内容安全扫描未通过时抛出的结构化异常。"""

    def __init__(self, message: str, *, code: str = "invalid_skill") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class SkillEntry:
    name: str
    description: str
    skill_file: Path
    skill_dir: Path
    profiles: List[str] = field(default_factory=list)  # 空列表代表所有 Profile 可见
    body: str = ""
    source: str = "bundled"  # bundled | user
    writable: bool = False
    overrides_bundled: bool = False
    category: str = ""

    def is_visible_to(self, profile_name: str) -> bool:
        return not self.profiles or profile_name in self.profiles


def _extract_frontmatter_and_body(raw: str) -> tuple[Optional[Dict[str, Any]], str]:
    cleaned = raw.lstrip("\ufeff")
    if not cleaned.startswith("---"):
        return None, cleaned
    lines = cleaned.splitlines()
    if lines[0].strip() != "---":
        return None, cleaned
    end_idx: Optional[int] = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return None, cleaned
    fm_text = "\n".join(lines[1:end_idx])
    parsed = parse_yaml_text(fm_text)
    body = "\n".join(lines[end_idx + 1 :]).strip()
    return parsed, body


def parse_skill_markdown(
    skill_file: Path,
    *,
    source: str = "bundled",
    writable: bool = False,
    overrides_bundled: bool = False,
    category: str = "",
) -> SkillEntry:
    raw = skill_file.read_text(encoding="utf-8")
    frontmatter, body = _extract_frontmatter_and_body(raw)
    fm = frontmatter or {}

    name = str(fm.get("name") or skill_file.parent.name).strip()
    description = str(fm.get("description") or "No description provided.").strip()
    raw_profiles = fm.get("profiles")
    profiles: List[str] = []
    if isinstance(raw_profiles, list):
        profiles = [str(p).strip() for p in raw_profiles if str(p).strip()]
    elif isinstance(raw_profiles, str) and raw_profiles.strip():
        profiles = [p.strip() for p in raw_profiles.split(",") if p.strip()]

    eff_category = str(category or "").strip()
    if not eff_category:
        fm_cat = str(fm.get("category") or "").strip()
        if fm_cat and SKILL_CATEGORY_RE.fullmatch(fm_cat) and fm_cat not in ALLOWED_SUPPORT_SUBDIRS:
            eff_category = fm_cat

    return SkillEntry(
        name=name,
        description=description,
        skill_file=skill_file.resolve(),
        skill_dir=skill_file.parent.resolve(),
        profiles=profiles,
        body=body,
        source=source,
        writable=writable,
        overrides_bundled=overrides_bundled,
        category=eff_category,
    )


def validate_skill_slug(name: str) -> str:
    slug = str(name or "").strip()
    if not SKILL_NAME_RE.fullmatch(slug) or slug in ALLOWED_SUPPORT_SUBDIRS:
        raise SkillValidationError(
            "Skill name must match ^[a-z0-9][a-z0-9_-]{0,63}$ (lowercase alphanumeric, '-', '_'; no path separators or reserved subdir names).",
            code="invalid_skill_name",
        )
    return slug


def validate_skill_category(category: Optional[str]) -> str:
    """校验可选单层技能分类名（为空返回 ''，非空必须匹配 ^[a-z0-9][a-z0-9_-]{0,31}$ 且非保留子目录）。"""
    if category is None:
        return ""
    cat = str(category).strip()
    if not cat:
        return ""
    if not SKILL_CATEGORY_RE.fullmatch(cat) or cat in ALLOWED_SUPPORT_SUBDIRS:
        raise SkillValidationError(
            "Skill category must match ^[a-z0-9][a-z0-9_-]{0,31}$ and must not be a reserved support subdir name.",
            code="invalid_skill_category",
        )
    return cat


def validate_skill_support_path(file_path: str) -> Path:
    """校验技能配套文件相对路径：拒绝空路径、绝对路径、`..` 穿越、反斜杠及非 ALLOWED_SUPPORT_SUBDIRS 首段。"""
    raw = str(file_path if file_path is not None else "").strip()
    if not raw:
        raise SkillValidationError(
            "Supporting file_path must not be empty.",
            code="invalid_support_path",
        )
    if "\\" in raw:
        raise SkillValidationError(
            "Backslashes are not allowed in supporting file_path; use forward slashes (e.g. 'references/guide.md').",
            code="invalid_support_path",
        )
    if any(ord(ch) < 32 for ch in raw):
        raise SkillValidationError(
            "Control characters are not allowed in supporting file_path.",
            code="invalid_support_path",
        )
    if raw.startswith(("/", "~")) or ":" in raw or Path(raw).is_absolute():
        raise SkillValidationError(
            "Supporting file_path must be a relative path inside references/, templates/, scripts/, or assets/.",
            code="invalid_support_path",
        )

    parts = raw.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise SkillValidationError(
            "Supporting file_path must not contain '..', '.', or empty path segments.",
            code="invalid_support_path",
        )
    if len(parts) < 2:
        raise SkillValidationError(
            f"Supporting file_path must be inside one of {sorted(ALLOWED_SUPPORT_SUBDIRS)} (e.g. 'references/checklist.md').",
            code="invalid_support_path",
        )
    if len(parts) > 6:
        raise SkillValidationError(
            "Supporting file_path directory nesting is too deep (maximum 6 segments).",
            code="invalid_support_path",
        )
    if parts[0] not in ALLOWED_SUPPORT_SUBDIRS:
        raise SkillValidationError(
            f"Supporting file_path must reside under one of {sorted(ALLOWED_SUPPORT_SUBDIRS)} (got {parts[0]!r}).",
            code="invalid_support_path",
        )
    return Path(*parts)


def _resolve_within_skill_dir(
    skill_dir: Path,
    layer_root: Path,
    rel_path: Path,
) -> Path:
    """将已通过语法校验的相对配套路径解析到目标技能目录内，阻断任何符号链接越界逃逸。"""
    resolved_skill_dir = skill_dir.resolve()
    resolved_layer_root = layer_root.resolve()
    if not resolved_skill_dir.is_relative_to(resolved_layer_root):
        raise SkillValidationError(
            "Skill directory resolved outside skills root.",
            code="path_escape_blocked",
        )

    cursor = skill_dir
    for part in rel_path.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            link_resolved = cursor.resolve()
            if (
                not link_resolved.is_relative_to(resolved_skill_dir)
                or not link_resolved.is_relative_to(resolved_layer_root)
            ):
                raise SkillValidationError(
                    "Supporting file path escaped skill directory via symlink.",
                    code="path_escape_blocked",
                )

    resolved_target = (resolved_skill_dir / rel_path).resolve()
    if (
        resolved_target == resolved_skill_dir
        or not resolved_target.is_relative_to(resolved_skill_dir)
        or not resolved_target.is_relative_to(resolved_layer_root)
    ):
        raise SkillValidationError(
            "Supporting file path escaped skill directory boundary.",
            code="path_escape_blocked",
        )
    return resolved_target


def _read_supporting_text_file(resolved_file: Path) -> Tuple[str, bool, int]:
    """安全读取配套文本文件（拒绝二进制/乱码，返回 (content, truncated, total_chars)）。"""
    max_probe_bytes = MAX_SUPPORT_FILE_CHARS * 4 + 4096
    with resolved_file.open("rb") as fp:
        raw_bytes = fp.read(max_probe_bytes)

    if b"\x00" in raw_bytes:
        raise SkillValidationError(
            f"Supporting file {resolved_file.name!r} appears to be binary (null byte detected) and cannot be read as text.",
            code="binary_file_not_supported",
        )
    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SkillValidationError(
            f"Supporting file {resolved_file.name!r} is not valid UTF-8 text (binary or unsupported encoding).",
            code="binary_file_not_supported",
        ) from exc

    if decoded.startswith("\ufeff"):
        decoded = decoded.lstrip("\ufeff")

    for ch in decoded[:8192]:
        cp = ord(ch)
        if cp < 32 and ch not in ("\n", "\r", "\t", "\f"):
            raise SkillValidationError(
                f"Supporting file {resolved_file.name!r} contains binary control characters and cannot be read as text.",
                code="binary_file_not_supported",
            )

    normalized = decoded.replace("\r\n", "\n").replace("\r", "\n")
    total_chars = len(normalized)
    if total_chars > MAX_SUPPORT_FILE_CHARS:
        return normalized[:MAX_SUPPORT_FILE_CHARS], True, total_chars
    return normalized, False, total_chars


def validate_skill_markdown_content(
    raw_content: str,
    *,
    expected_name: str,
    extra_blocked_markers: Sequence[str] = (),
) -> Dict[str, Any]:
    """校验即将写入用户层的 SKILL.md（字节上限、写前安全扫描、YAML frontmatter 必填字段）。"""
    text = str(raw_content or "")
    if not text.strip():
        raise SkillValidationError("Skill content must not be empty", code="empty_content")

    byte_len = len(text.encode("utf-8"))
    if byte_len > MAX_SKILL_FILE_BYTES:
        raise SkillValidationError(
            f"SKILL.md size ({byte_len} bytes) exceeds {MAX_SKILL_FILE_BYTES} bytes limit.",
            code="skill_too_large",
        )

    safety_violation = scan_untrusted_mutation(
        text,
        extra_blocked_markers=extra_blocked_markers,
    )
    if safety_violation is not None:
        raise SkillValidationError(
            f"Skill content rejected by safety scanner ({safety_violation}).",
            code="content_safety_blocked",
        )

    try:
        frontmatter, body = _extract_frontmatter_and_body(text)
    except ConfigError as exc:
        raise SkillValidationError(
            f"Invalid YAML frontmatter: {exc}",
            code="invalid_frontmatter",
        ) from exc

    if frontmatter is None:
        raise SkillValidationError(
            "SKILL.md must begin with a YAML frontmatter block delimited by '---'.",
            code="missing_frontmatter",
        )

    fm_name = str(frontmatter.get("name") or "").strip()
    fm_desc = str(frontmatter.get("description") or "").strip()
    if not fm_name or not fm_desc:
        raise SkillValidationError(
            "YAML frontmatter must contain non-empty 'name' and 'description'.",
            code="invalid_frontmatter",
        )
    if fm_name != expected_name:
        raise SkillValidationError(
            f"Frontmatter name {fm_name!r} must match target skill name {expected_name!r}.",
            code="frontmatter_name_mismatch",
        )
    if not body:
        raise SkillValidationError(
            "SKILL.md instructions body after frontmatter must not be empty.",
            code="empty_skill_body",
        )

    return {
        "name": fm_name,
        "description": fm_desc,
        "bytes": byte_len,
    }


def _atomic_write_utf8(target_path: Path, content: str) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    normalized = content.replace("\r\n", "\n")
    if not normalized.endswith("\n"):
        normalized += "\n"
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target_path.name}.",
        dir=str(target_path.parent),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fp:
            fp.write(normalized)
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(tmp_name, target_path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


class SkillsLoader:
    """支持只读内置层 (`bundled_skills_dir`) + 可写自进化层 (`user_skills_dir`) 的技能与配套资源加载管理器。"""

    def __init__(
        self,
        skills_dir: str | Path,
        *,
        user_skills_dir: Optional[str | Path] = None,
        extra_blocked_markers: Sequence[str] = (),
    ) -> None:
        self.bundled_skills_dir = Path(skills_dir).expanduser().resolve()
        self.skills_dir = self.bundled_skills_dir  # 兼容旧属性引用
        self.user_skills_dir = (
            Path(user_skills_dir).expanduser().resolve()
            if user_skills_dir is not None
            else None
        )
        self._extra_blocked_markers: Tuple[str, ...] = tuple(
            str(m).strip().lower() for m in extra_blocked_markers if str(m).strip()
        )
        self._last_index: Dict[str, SkillEntry] = {}
        self._initialized: bool = False

    @staticmethod
    def _discover_layer_skill_files(root_dir: Path) -> List[Tuple[Path, str]]:
        """扫描 `<root>/<skill>/SKILL.md`（扁平）与 `<root>/<category>/<skill>/SKILL.md`（单层分类）。"""
        discovered: List[Tuple[Path, str]] = []
        if not root_dir.exists() or not root_dir.is_dir():
            return discovered
        resolved_root = root_dir.resolve()

        try:
            top_children = sorted(root_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            return discovered

        for child in top_children:
            if child.name.startswith("."):
                continue
            try:
                if not child.is_dir():
                    continue
                resolved_child = child.resolve()
                if not resolved_child.is_relative_to(resolved_root):
                    continue
            except OSError:
                continue

            # 1. 扁平布局：<root>/<skill>/SKILL.md
            flat_md = child / "SKILL.md"
            try:
                if flat_md.is_file():
                    resolved_md = flat_md.resolve()
                    if resolved_md.is_relative_to(resolved_root):
                        discovered.append((resolved_md, ""))
                    continue
            except OSError:
                continue

            # 2. 单层分类目录布局：<root>/<category>/<skill>/SKILL.md
            cat_name = child.name
            if not SKILL_CATEGORY_RE.fullmatch(cat_name) or cat_name in ALLOWED_SUPPORT_SUBDIRS:
                continue
            try:
                sub_children = sorted(child.iterdir(), key=lambda p: p.name)
            except OSError:
                continue

            for sub in sub_children:
                if sub.name.startswith(".") or sub.name in ALLOWED_SUPPORT_SUBDIRS:
                    continue
                cat_md = sub / "SKILL.md"
                try:
                    if not sub.is_dir() or not cat_md.is_file():
                        continue
                    resolved_sub = sub.resolve()
                    resolved_md = cat_md.resolve()
                    if resolved_sub.is_relative_to(resolved_root) and resolved_md.is_relative_to(
                        resolved_root
                    ):
                        discovered.append((resolved_md, cat_name))
                except OSError:
                    continue

        return discovered

    def _scan_layer(
        self,
        root_dir: Optional[Path],
        *,
        source: str,
        writable: bool,
        bundled_names: Optional[set[str]] = None,
    ) -> Dict[str, SkillEntry]:
        layer: Dict[str, SkillEntry] = {}
        if root_dir is None or not root_dir.is_dir():
            return layer
        for resolved_md, category in self._discover_layer_skill_files(root_dir):
            try:
                entry = parse_skill_markdown(
                    resolved_md,
                    source=source,
                    writable=writable,
                    overrides_bundled=False,
                    category=category,
                )
                if bundled_names and entry.name in bundled_names:
                    entry = parse_skill_markdown(
                        resolved_md,
                        source=source,
                        writable=writable,
                        overrides_bundled=True,
                        category=category,
                    )
                layer[entry.name] = entry
            except Exception:
                continue
        return layer

    @staticmethod
    def _list_supporting_files(skill_dir: Path, layer_root: Path) -> List[str]:
        """枚举技能目录下受控子目录（references/templates/scripts/assets）内的配套文件相对路径。"""
        resolved_skill_dir = skill_dir.resolve()
        resolved_root = layer_root.resolve()
        found: List[str] = []
        for subdir_name in sorted(ALLOWED_SUPPORT_SUBDIRS):
            subdir = skill_dir / subdir_name
            try:
                if not subdir.exists() or not subdir.is_dir():
                    continue
                if subdir.is_symlink() and not subdir.resolve().is_relative_to(resolved_skill_dir):
                    continue
            except OSError:
                continue

            for item in sorted(subdir.rglob("*")):
                try:
                    if not item.is_file():
                        continue
                    rel = item.relative_to(skill_dir)
                    # 校验路径语法与符号链接不越界
                    validate_skill_support_path(rel.as_posix())
                    _resolve_within_skill_dir(skill_dir, resolved_root, rel)
                    found.append(rel.as_posix())
                except (OSError, ValueError):
                    continue
        return sorted(found)

    def refresh(self) -> Dict[str, SkillEntry]:
        bundled = self._scan_layer(
            self.bundled_skills_dir,
            source="bundled",
            writable=False,
        )
        merged = dict(bundled)
        user_entries = self._scan_layer(
            self.user_skills_dir,
            source="user",
            writable=True,
            bundled_names=set(bundled.keys()),
        )
        merged.update(user_entries)
        self._last_index = merged
        self._initialized = True
        return dict(merged)

    def scan(self, *, profile_name: Optional[str] = None) -> Dict[str, SkillEntry]:
        if not self._initialized:
            merged = self.refresh()
        else:
            merged = dict(self._last_index)
        if not profile_name:
            return dict(merged)
        return {
            name: entry
            for name, entry in merged.items()
            if entry.is_visible_to(profile_name)
        }

    def list_entries(self, *, profile_name: Optional[str] = None) -> List[SkillEntry]:
        found = self.scan(profile_name=profile_name)
        return [found[k] for k in sorted(found.keys())]

    def format_catalog_for_prompt(self, profile_name: str) -> str:
        skills = self.scan(profile_name=profile_name)
        if not skills:
            return ""
        lines = ["<available_skills>"]
        for name, entry in sorted(skills.items()):
            cat_tag = f" ({entry.category})" if entry.category else ""
            src_tag = " [user]" if entry.source == "user" else ""
            lines.append(f"- {name}{cat_tag}{src_tag}: {entry.description}")
        lines.append("</available_skills>")
        return "\n".join(lines)

    def load_skill_detail(
        self,
        name: str,
        *,
        profile_name: str,
        file_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        skills = self.scan(profile_name=profile_name)
        target = skills.get(str(name or "").strip())
        if target is None:
            raise KeyError(
                f"Skill {name!r} not found or not enabled for profile {profile_name!r}"
            )

        layer_root = (
            self.user_skills_dir
            if target.source == "user" and self.user_skills_dir is not None
            else self.bundled_skills_dir
        )

        # 按需读取指定配套文件（渐进式披露第 2 阶段）
        if file_path is not None and str(file_path).strip() != "":
            rel_path = validate_skill_support_path(str(file_path))
            resolved_file = _resolve_within_skill_dir(target.skill_dir, layer_root, rel_path)
            if not resolved_file.exists() or not resolved_file.is_file():
                raise FileNotFoundError(
                    f"Supporting file {rel_path.as_posix()!r} not found in skill {target.name!r}"
                )
            content, truncated, total_chars = _read_supporting_text_file(resolved_file)
            return {
                "name": target.name,
                "category": target.category,
                "source": target.source,
                "file_path": rel_path.as_posix(),
                "content": content,
                "truncated": truncated,
                "total_chars": total_chars,
            }

        # 默认仅返回 SKILL.md 正文与配套文件清单（不一次性加载附属文件正文）
        supporting_files = self._list_supporting_files(target.skill_dir, layer_root)[:50]
        payload: Dict[str, Any] = {
            "name": target.name,
            "category": target.category,
            "description": target.description,
            "source": target.source,
            "writable": target.writable,
            "overrides_bundled": target.overrides_bundled,
            "instructions": target.body,
            "skill_dir": str(target.skill_dir),
            "supporting_files": supporting_files,
            "resources": supporting_files,  # 兼容旧字段引用
        }
        if supporting_files:
            payload["supporting_files_hint"] = (
                "Call load_skill(name=..., file_path=...) to read any supporting file on demand."
            )
        return payload

    # ------------------------------------------------------------------
    # 用户层技能自进化写操作（create / edit / patch / delete / write_file / remove_file）
    # ------------------------------------------------------------------

    def _require_writable_user_root(self) -> Path:
        if self.user_skills_dir is None:
            raise SkillValidationError(
                "user_skills_dir is not configured; skills are read-only.",
                code="readonly_skills_store",
            )
        self.user_skills_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        return self.user_skills_dir

    def _build_user_skill_file_path(self, slug: str, *, category: str = "") -> Path:
        user_root = self._require_writable_user_root()
        if category:
            skill_dir = (user_root / category / slug).resolve()
        else:
            skill_dir = (user_root / slug).resolve()
        if skill_dir == user_root or not skill_dir.is_relative_to(user_root):
            raise SkillValidationError(
                "Skill path escaped user_skills_dir.",
                code="invalid_skill_name",
            )
        return skill_dir / "SKILL.md"

    def _find_bundled_entry(self, slug: str) -> Optional[SkillEntry]:
        bundled = self._scan_layer(self.bundled_skills_dir, source="bundled", writable=False)
        return bundled.get(slug)

    def _find_user_entry(self, slug: str) -> Optional[SkillEntry]:
        if self.user_skills_dir is None or not self.user_skills_dir.is_dir():
            return None
        user_entries = self._scan_layer(self.user_skills_dir, source="user", writable=True)
        return user_entries.get(slug)

    def create_skill(
        self,
        name: str,
        content: str,
        *,
        category: Optional[str] = None,
    ) -> Dict[str, Any]:
        slug = validate_skill_slug(name)
        cat = validate_skill_category(category)
        self._require_writable_user_root()
        existing_user = self._find_user_entry(slug)
        if existing_user is not None:
            raise SkillValidationError(
                f"User skill {slug!r} already exists; use action='edit' or action='patch' instead.",
                code="skill_already_exists",
            )
        target_file = self._build_user_skill_file_path(slug, category=cat)
        meta = validate_skill_markdown_content(
            content,
            expected_name=slug,
            extra_blocked_markers=self._extra_blocked_markers,
        )
        _atomic_write_utf8(target_file, content)
        refreshed = self.refresh()
        entry = refreshed[slug]
        return {
            "ok": True,
            "action": "create",
            "name": slug,
            "category": entry.category,
            "description": meta["description"],
            "source": "user",
            "overrides_bundled": entry.overrides_bundled,
            "bytes": meta["bytes"],
        }

    def edit_skill(self, name: str, content: str) -> Dict[str, Any]:
        slug = validate_skill_slug(name)
        self._require_writable_user_root()
        existing_user = self._find_user_entry(slug)
        bundled_entry = self._find_bundled_entry(slug)

        if existing_user is None and bundled_entry is None:
            raise SkillValidationError(
                f"Skill {slug!r} does not exist yet; use action='create' to create a new skill.",
                code="skill_not_found",
            )

        if existing_user is not None:
            target_file = existing_user.skill_file
        else:
            assert bundled_entry is not None
            target_file = self._build_user_skill_file_path(
                slug, category=bundled_entry.category
            )

        meta = validate_skill_markdown_content(
            content,
            expected_name=slug,
            extra_blocked_markers=self._extra_blocked_markers,
        )
        _atomic_write_utf8(target_file, content)
        refreshed = self.refresh()
        entry = refreshed[slug]
        result: Dict[str, Any] = {
            "ok": True,
            "action": "edit",
            "name": slug,
            "category": entry.category,
            "description": meta["description"],
            "source": "user",
            "overrides_bundled": entry.overrides_bundled,
            "bytes": meta["bytes"],
        }
        if existing_user is None and bundled_entry is not None:
            result["note"] = (
                f"Bundled skill {slug!r} is read-only; created a user-layer override without modifying bundled files."
            )
        return result

    def patch_skill(self, name: str, old_string: str, new_string: str) -> Dict[str, Any]:
        slug = validate_skill_slug(name)
        if not old_string:
            raise SkillValidationError(
                "old_string must be non-empty for action='patch'.",
                code="missing_old_string",
            )
        self._require_writable_user_root()
        existing_user = self._find_user_entry(slug)
        bundled_entry = self._find_bundled_entry(slug)

        if existing_user is not None:
            target_file = existing_user.skill_file
            raw = target_file.read_text(encoding="utf-8")
        elif bundled_entry is not None:
            target_file = self._build_user_skill_file_path(
                slug, category=bundled_entry.category
            )
            raw = bundled_entry.skill_file.read_text(encoding="utf-8")
        else:
            raise SkillValidationError(
                f"Skill {slug!r} not found.",
                code="skill_not_found",
            )

        occurrences = raw.count(old_string)
        if occurrences == 0:
            raise SkillValidationError(
                f"old_string not found in SKILL.md of {slug!r}.",
                code="patch_target_not_found",
            )
        if occurrences > 1:
            raise SkillValidationError(
                f"old_string matched {occurrences} times in {slug!r}; must match uniquely once.",
                code="patch_target_not_unique",
            )

        patched = raw.replace(old_string, new_string, 1)
        meta = validate_skill_markdown_content(
            patched,
            expected_name=slug,
            extra_blocked_markers=self._extra_blocked_markers,
        )
        _atomic_write_utf8(target_file, patched)
        refreshed = self.refresh()
        entry = refreshed[slug]
        result: Dict[str, Any] = {
            "ok": True,
            "action": "patch",
            "name": slug,
            "category": entry.category,
            "description": meta["description"],
            "source": "user",
            "overrides_bundled": entry.overrides_bundled,
            "bytes": meta["bytes"],
        }
        if existing_user is None and bundled_entry is not None:
            result["note"] = (
                f"Bundled skill {slug!r} is read-only; saved patched copy as a user-layer override."
            )
        return result

    def delete_skill(self, name: str) -> Dict[str, Any]:
        slug = validate_skill_slug(name)
        user_root = self._require_writable_user_root()
        existing_user = self._find_user_entry(slug)
        bundled_entry = self._find_bundled_entry(slug)

        if existing_user is None:
            if bundled_entry is not None:
                raise SkillValidationError(
                    f"Skill {slug!r} is a read-only bundled skill and cannot be deleted; use action='create' to create a user-layer override or new skill.",
                    code="readonly_bundled_skill",
                )
            raise SkillValidationError(
                f"Skill {slug!r} not found.",
                code="skill_not_found",
            )

        skill_dir = existing_user.skill_dir.resolve()
        if skill_dir == user_root or not skill_dir.is_relative_to(user_root):
            raise SkillValidationError(
                "Skill path escaped user_skills_dir.",
                code="path_escape_blocked",
            )
        parent_dir = skill_dir.parent
        shutil.rmtree(skill_dir)
        if parent_dir != user_root and parent_dir.is_relative_to(user_root):
            try:
                if not any(parent_dir.iterdir()):
                    parent_dir.rmdir()
            except OSError:
                pass
        self.refresh()
        return {
            "ok": True,
            "action": "delete",
            "name": slug,
            "reverted_to_bundled": bundled_entry is not None,
        }

    def write_support_file(
        self,
        name: str,
        file_path: str,
        content: str,
    ) -> Dict[str, Any]:
        """向可写用户技能的 references/templates/scripts/assets 写入配套文件。"""
        slug = validate_skill_slug(name)
        user_root = self._require_writable_user_root()
        existing_user = self._find_user_entry(slug)
        if existing_user is None:
            if self._find_bundled_entry(slug) is not None:
                raise SkillValidationError(
                    f"Skill {slug!r} is a read-only bundled skill and cannot be modified directly; "
                    "use action='create' in user layer to create a same-name override or new skill first.",
                    code="readonly_bundled_skill",
                )
            raise SkillValidationError(
                f"User skill {slug!r} not found; use action='create' to create the skill first.",
                code="skill_not_found",
            )

        rel_path = validate_skill_support_path(file_path)
        target_file = _resolve_within_skill_dir(existing_user.skill_dir, user_root, rel_path)

        text = str(content if content is not None else "")
        if not text.strip():
            raise SkillValidationError(
                "Supporting file content must not be empty.",
                code="empty_content",
            )
        if "\x00" in text:
            raise SkillValidationError(
                "Binary null bytes are not allowed in supporting files.",
                code="binary_file_not_supported",
            )

        byte_len = len(text.encode("utf-8"))
        if byte_len > MAX_SKILL_FILE_BYTES:
            raise SkillValidationError(
                f"Supporting file size ({byte_len} bytes) exceeds {MAX_SKILL_FILE_BYTES} bytes limit.",
                code="support_file_too_large",
            )

        safety_violation = scan_untrusted_mutation(
            text,
            extra_blocked_markers=self._extra_blocked_markers,
        )
        if safety_violation is not None:
            raise SkillValidationError(
                f"Supporting file content rejected by safety scanner ({safety_violation}).",
                code="content_safety_blocked",
            )

        rel_posix = rel_path.as_posix()
        current_files = self._list_supporting_files(existing_user.skill_dir, user_root)
        if rel_posix not in current_files and len(current_files) >= MAX_SUPPORT_FILES_PER_SKILL:
            raise SkillValidationError(
                f"Skill {slug!r} already has {len(current_files)} supporting files "
                f"(maximum {MAX_SUPPORT_FILES_PER_SKILL} supporting files per skill).",
                code="too_many_support_files",
            )

        _atomic_write_utf8(target_file, text)
        self.refresh()
        updated_files = self._list_supporting_files(existing_user.skill_dir, user_root)
        return {
            "ok": True,
            "action": "write_file",
            "name": slug,
            "category": existing_user.category,
            "file_path": rel_posix,
            "bytes": byte_len,
            "supporting_files": updated_files,
        }

    def remove_support_file(
        self,
        name: str,
        file_path: str,
    ) -> Dict[str, Any]:
        """删除可写用户技能下的指定配套文件（严禁修改只读内置技能）。"""
        slug = validate_skill_slug(name)
        user_root = self._require_writable_user_root()
        existing_user = self._find_user_entry(slug)
        if existing_user is None:
            if self._find_bundled_entry(slug) is not None:
                raise SkillValidationError(
                    f"Skill {slug!r} is a read-only bundled skill and cannot be modified directly; "
                    "use action='create' in user layer to create a same-name override or new skill first.",
                    code="readonly_bundled_skill",
                )
            raise SkillValidationError(
                f"User skill {slug!r} not found.",
                code="skill_not_found",
            )

        rel_path = validate_skill_support_path(file_path)
        target_file = _resolve_within_skill_dir(existing_user.skill_dir, user_root, rel_path)
        if not target_file.exists() or not target_file.is_file():
            raise SkillValidationError(
                f"Supporting file {rel_path.as_posix()!r} not found in user skill {slug!r}.",
                code="support_file_not_found",
            )

        target_file.unlink()
        cursor = target_file.parent
        resolved_skill_dir = existing_user.skill_dir.resolve()
        while cursor != resolved_skill_dir and cursor.is_relative_to(resolved_skill_dir):
            try:
                if any(cursor.iterdir()):
                    break
                cursor.rmdir()
            except OSError:
                break
            cursor = cursor.parent

        self.refresh()
        updated_files = self._list_supporting_files(existing_user.skill_dir, user_root)
        return {
            "ok": True,
            "action": "remove_file",
            "name": slug,
            "category": existing_user.category,
            "file_path": rel_path.as_posix(),
            "supporting_files": updated_files,
        }

    # ------------------------------------------------------------------
    # 工具构建（load_skill 渐进式只读 / skill_manage 可写自进化与配套文件管理）
    # ------------------------------------------------------------------

    def build_tool(self) -> ToolDefinition:
        def _handler(args: Dict[str, Any], ctx: TurnContext) -> Any:
            sname = str(args.get("name") or "").strip()
            if not sname:
                return json_tool_result(
                    {"error": "missing_name", "message": "name is required"},
                    is_error=True,
                )
            raw_fp = args.get("file_path")
            fp_arg = str(raw_fp).strip() if raw_fp is not None and str(raw_fp).strip() else None
            try:
                detail = self.load_skill_detail(
                    sname,
                    profile_name=ctx.profile_name,
                    file_path=fp_arg,
                )
                return json_tool_result(detail)
            except KeyError as exc:
                return json_tool_result(
                    {"error": "skill_not_found", "message": str(exc)},
                    is_error=True,
                )
            except FileNotFoundError as exc:
                return json_tool_result(
                    {"error": "file_not_found", "message": str(exc)},
                    is_error=True,
                )
            except SkillValidationError as exc:
                return json_tool_result(
                    {"error": exc.code, "message": str(exc)},
                    is_error=True,
                )

        return ToolDefinition(
            name="load_skill",
            description=(
                "渐进式加载 <available_skills> 中的技能：不传 file_path 时返回 SKILL.md 核心指令与 supporting_files 清单；"
                "传入 file_path（如 references/... 或 templates/...）时按需读取对应配套文本文件。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "技能名称"},
                    "file_path": {
                        "type": "string",
                        "description": "可选：按需读取 supporting_files 中的配套文件相对路径（仅限 references/、templates/、scripts/、assets/）",
                    },
                },
                "required": ["name"],
            },
            handler=_handler,
            read_only=True,
        )

    def build_manage_tool(self) -> ToolDefinition:
        def _handler(args: Dict[str, Any], ctx: TurnContext) -> Any:
            action = str(args.get("action") or "").strip().lower()
            try:
                if action == "list":
                    entries = self.list_entries(profile_name=ctx.profile_name)
                    skills_payload = []
                    for e in entries:
                        layer_root = (
                            self.user_skills_dir
                            if e.source == "user" and self.user_skills_dir is not None
                            else self.bundled_skills_dir
                        )
                        skills_payload.append(
                            {
                                "name": e.name,
                                "category": e.category,
                                "description": e.description,
                                "source": e.source,
                                "writable": e.writable,
                                "overrides_bundled": e.overrides_bundled,
                                "profiles": list(e.profiles),
                                "supporting_files": self._list_supporting_files(
                                    e.skill_dir, layer_root
                                ),
                            }
                        )
                    return json_tool_result(
                        {
                            "ok": True,
                            "action": "list",
                            "skills": skills_payload,
                        }
                    )
                if action == "create":
                    return json_tool_result(
                        self.create_skill(
                            str(args.get("name") or ""),
                            str(args.get("content") or ""),
                            category=(
                                str(args["category"])
                                if args.get("category") is not None
                                else None
                            ),
                        )
                    )
                if action == "edit":
                    return json_tool_result(
                        self.edit_skill(
                            str(args.get("name") or ""),
                            str(args.get("content") or ""),
                        )
                    )
                if action == "patch":
                    if args.get("new_string") is None:
                        return json_tool_result(
                            {
                                "ok": False,
                                "error": "missing_new_string",
                                "message": "new_string is required for action='patch'.",
                            },
                            is_error=True,
                        )
                    return json_tool_result(
                        self.patch_skill(
                            str(args.get("name") or ""),
                            str(args.get("old_string") or ""),
                            str(args["new_string"]),
                        )
                    )
                if action == "delete":
                    return json_tool_result(self.delete_skill(str(args.get("name") or "")))
                if action == "write_file":
                    return json_tool_result(
                        self.write_support_file(
                            str(args.get("name") or ""),
                            str(args.get("file_path") or ""),
                            str(args.get("content") if args.get("content") is not None else ""),
                        )
                    )
                if action == "remove_file":
                    return json_tool_result(
                        self.remove_support_file(
                            str(args.get("name") or ""),
                            str(args.get("file_path") or ""),
                        )
                    )
                return json_tool_result(
                    {
                        "ok": False,
                        "error": "invalid_action",
                        "message": "action must be list, create, patch, edit, delete, write_file, or remove_file",
                    },
                    is_error=True,
                )
            except SkillValidationError as exc:
                return json_tool_result(
                    {"ok": False, "error": exc.code, "message": str(exc)},
                    is_error=True,
                )

        return ToolDefinition(
            name="skill_manage",
            description=(
                "管理可持久化的自进化过程技能及配套文件（action=list|create|patch|edit|delete|write_file|remove_file）。"
                "支持可选 category 分类目录以及在用户技能的 references/、templates/、scripts/、assets/ 下维护配套清单或模板；"
                "内置只读技能不可直接修改或删除，可通过 create 创建同名覆盖或新技能。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            "list",
                            "create",
                            "patch",
                            "edit",
                            "delete",
                            "write_file",
                            "remove_file",
                        ],
                    },
                    "name": {
                        "type": "string",
                        "description": "技能标识 slug（^[a-z0-9][a-z0-9_-]{0,63}$）",
                    },
                    "category": {
                        "type": "string",
                        "description": "create 时可选的单层分类名（^[a-z0-9][a-z0-9_-]{0,31}$，如 general / dev / fun）",
                    },
                    "file_path": {
                        "type": "string",
                        "description": "write_file / remove_file 时配套文件相对路径（必须位于 references/、templates/、scripts/ 或 assets/ 下）",
                    },
                    "content": {
                        "type": "string",
                        "description": "create/edit 完整 SKILL.md 内容，或 write_file 的配套文本内容（<=16KB）",
                    },
                    "old_string": {
                        "type": "string",
                        "description": "patch 时在目标 SKILL.md 中唯一命中的原文本片段",
                    },
                    "new_string": {
                        "type": "string",
                        "description": "patch 替换后的新文本片段",
                    },
                },
                "required": ["action"],
            },
            handler=_handler,
            read_only=False,
        )
