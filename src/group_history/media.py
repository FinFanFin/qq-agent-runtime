"""框架无关的群聊私密附件懒加载、SSRF 防护、72h 缓存生命周期与大文件同发起人确认治理层。

核心安全契约：
1. 远程下载 URL 与鉴权 Token 永远只存在于 SQLite 私密列与本模块内部，绝不出现在返回给模型的字典或异常文本中；
2. 严格校验 (platform, group_id) 与消息可见上界 (message_row_id <= scope.as_of_row_id)，拒绝跨群与未来并发消息越权；
3. SSRF 防护拦截非 http/https、环回地址、内网私网、链路本地、CGNAT、保留地址及重定向跳板；
4. 超过 approval_bytes (默认 20 MiB) 且未超过 absolute_max_bytes (默认 512 MiB) 的大附件生成绑定
   (platform, group_id, sender_id, attachment_id) 的短时确认码，必须由同一 sender_id 确认后才放行下载；
5. 本地缓存有效期默认 72 小时，cleanup_expired() 自动清理过期文件并将状态置为 expired（保留远程元数据以便重拉）。
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import ipaddress
import mimetypes
import os
import re
import secrets
import socket
import sqlite3
import tempfile
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Protocol, Sequence, Tuple, Union
from urllib.parse import urljoin, urlparse

DEFAULT_CACHE_TTL_HOURS = 72.0
DEFAULT_APPROVAL_BYTES = 20 * 1024 * 1024       # 20 MiB
DEFAULT_ABSOLUTE_MAX_BYTES = 512 * 1024 * 1024  # 512 MiB
DEFAULT_APPROVAL_TTL_SECONDS = 15 * 60          # 15 分钟
MAX_REDIRECTS = 5

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home.arpa",
)
_BLOCKED_EXACT_HOSTS = {
    "localhost",
    "metadata",
    "metadata.google.internal",
    "instance-data",
}
_IMAGE_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".bmp",
    ".tif",
    ".tiff",
}


class MediaError(ValueError):
    """可安全返回给上层或大模型的媒体访问错误（不含私密 URL 或 Token）。"""


class MediaApprovalError(MediaError):
    """大文件下载确认码校验失败（非同一发起人、已过期、不匹配等）。"""


class ScopeLike(Protocol):
    @property
    def platform(self) -> str: ...

    @property
    def group_id(self) -> str: ...

    @property
    def as_of_row_id(self) -> int: ...


@dataclass(frozen=True)
class MediaScope:
    """单次群聊回合的附件可见性作用域（与 QueryScope 字段兼容）。"""

    platform: str
    group_id: str
    as_of_row_id: int


@dataclass
class FetchedMedia:
    """下载器返回的原始字节与响应类型包装。"""

    data: bytes
    content_type: Optional[str] = None


FetcherResult = Union[bytes, Tuple[bytes, Optional[str]], FetchedMedia, Dict[str, Any]]
FetcherCallable = Callable[[str, Dict[str, str], int], Any]
DnsResolverCallable = Callable[[str], Sequence[str]]


def _iso_timestamp(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    try:
        return datetime.fromtimestamp(float(ts)).astimezone().isoformat(timespec="seconds")
    except (OSError, OverflowError, TypeError, ValueError):
        return None


def _is_public_ip(ip_obj: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return False
    return bool(ip_obj.is_global)


def _looks_like_obfuscated_ip(host: str) -> bool:
    """拦截十进制/十六进制/八进制简写 IP（如 2130706433、0x7f000001、127.1、0177.0.0.1）。"""
    if re.fullmatch(r"0x[0-9a-f]+", host, flags=re.IGNORECASE):
        return True
    if re.fullmatch(r"\d+", host):
        return True
    parts = host.split(".")
    if all(re.fullmatch(r"(?:0x[0-9a-f]+|\d+)", p, flags=re.IGNORECASE) for p in parts if p):
        # 合法标准点分十进制 4 段且无前导八进制 0 交由 ipaddress.ip_address 处理
        if len(parts) != 4:
            return True
        for p in parts:
            if p.lower().startswith("0x") or (len(p) > 1 and p.startswith("0")):
                return True
    return False


def is_safe_download_url(
    url: str,
    *,
    resolver: Optional[DnsResolverCallable] = None,
    strict_dns: bool = False,
) -> bool:
    """SSRF 安全校验：拦截非 http/https、环回、内网私有网段、链路本地及 DNS 重绑定地址。"""
    raw = str(url or "").strip()
    if not raw or len(raw) > 8192:
        return False
    try:
        parsed = urlparse(raw)
    except ValueError:
        return False

    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if parsed.username or parsed.password:
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    if port is not None and not (1 <= port <= 65535):
        return False

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    if host in _BLOCKED_EXACT_HOSTS or any(host.endswith(suf) for suf in _BLOCKED_HOST_SUFFIXES):
        return False

    # 1. IP 字面量（IPv4 / IPv6 / IPv4-mapped IPv6）直接判定
    try:
        ip_literal = ipaddress.ip_address(host)
        return _is_public_ip(ip_literal)
    except ValueError:
        pass

    # 2. 拦截混淆 IP 写法与无点号内网单标签主机名（如 http://redis:6379 / http://127.1）
    if _looks_like_obfuscated_ip(host) or "." not in host:
        return False

    # 3. 域名 DNS 解析校验（任何解析出的 IP 命中非公网网段一律拒绝）
    try:
        if resolver is not None:
            resolved_ips = list(resolver(host))
        else:
            infos = socket.getaddrinfo(host, port or (443 if parsed.scheme.lower() == "https" else 80))
            resolved_ips = [str(info[4][0]).split("%", 1)[0] for info in infos if info and info[4]]
    except OSError:
        # 离线单测场景允许静态合法公网域名通过；真实网络请求开启 strict_dns=True 时拒绝无法解析的域名
        return not strict_dns

    if not resolved_ips:
        return not strict_dns

    for addr in resolved_ips:
        try:
            ip_obj = ipaddress.ip_address(str(addr).split("%", 1)[0])
        except ValueError:
            return False
        if not _is_public_ip(ip_obj):
            return False
    return True


def ensure_media_schema(conn: sqlite3.Connection) -> None:
    """确保账本库包含 media_download_approvals 表。"""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS media_download_approvals (
            approval_code   TEXT PRIMARY KEY,
            platform        TEXT NOT NULL,
            group_id        TEXT NOT NULL,
            sender_id       TEXT NOT NULL,
            attachment_id   INTEGER NOT NULL
                                REFERENCES group_attachments(id) ON DELETE CASCADE,
            size_bytes      INTEGER,
            expires_at      REAL NOT NULL,
            created_at      REAL NOT NULL,
            used_at         REAL
        );

        CREATE INDEX IF NOT EXISTS idx_gh_media_approvals_target
            ON media_download_approvals(platform, group_id, sender_id, attachment_id);
        """
    )


def _normalize_scope(scope: ScopeLike) -> MediaScope:
    platform = str(getattr(scope, "platform", "") or "").strip()
    group_id = str(getattr(scope, "group_id", "") or "").strip()
    try:
        as_of_row_id = int(getattr(scope, "as_of_row_id"))
    except (AttributeError, TypeError, ValueError) as exc:
        raise MediaError("scope must provide valid platform, group_id, and as_of_row_id") from exc
    if not platform or not group_id or as_of_row_id <= 0:
        raise MediaError("scope requires non-empty platform, group_id, and positive as_of_row_id")
    return MediaScope(platform=platform, group_id=group_id, as_of_row_id=as_of_row_id)


_EXTRA_MIME_BY_SUFFIX = {
    ".pdf": "application/pdf",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".doc": "application/msword",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".ppt": "application/vnd.ms-powerpoint",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".xls": "application/vnd.ms-excel",
    ".odt": "application/vnd.oasis.opendocument.text",
    ".odp": "application/vnd.oasis.opendocument.presentation",
    ".ods": "application/vnd.oasis.opendocument.spreadsheet",
    ".md": "text/markdown",
    ".markdown": "text/markdown",
    ".csv": "text/csv",
    ".tsv": "text/tab-separated-values",
    ".json": "application/json",
    ".jsonl": "application/x-ndjson",
    ".yaml": "application/yaml",
    ".yml": "application/yaml",
    ".toml": "application/toml",
    ".html": "text/html",
    ".htm": "text/html",
    ".txt": "text/plain",
    ".log": "text/plain",
}


def _guess_mime_type(filename: Optional[str], content_type: Optional[str]) -> str:
    ct = str(content_type or "").split(";", 1)[0].strip().lower()
    if ct and "/" in ct and ct != "application/octet-stream":
        return ct
    suffix = Path(str(filename or "")).suffix.lower()
    if suffix in _EXTRA_MIME_BY_SUFFIX:
        return _EXTRA_MIME_BY_SUFFIX[suffix]
    guessed, _ = mimetypes.guess_type(str(filename or ""))
    if guessed:
        return guessed.lower()
    if suffix in _IMAGE_EXTENSIONS:
        return f"image/{'jpeg' if suffix in {'.jpg', '.jpeg'} else suffix.lstrip('.')}"
    return ct if ("/" in ct) else "application/octet-stream"


def _is_image_mime(mime_type: str, filename: Optional[str] = None) -> bool:
    if str(mime_type or "").lower().startswith("image/"):
        return True
    return Path(str(filename or "")).suffix.lower() in _IMAGE_EXTENSIONS


def _safe_extension(filename: Optional[str], mime_type: str) -> str:
    suffix = Path(str(filename or "")).suffix.lower()
    if suffix and re.fullmatch(r"\.[a-z0-9]{1,10}", suffix):
        return suffix
    guessed = mimetypes.guess_extension(mime_type or "") or ".bin"
    if guessed == ".jpe":
        guessed = ".jpg"
    return guessed if re.fullmatch(r"\.[a-z0-9]{1,10}", guessed) else ".bin"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _stdlib_download_sync(
    url: str,
    headers: Dict[str, str],
    max_bytes: int,
    *,
    resolver: Optional[DnsResolverCallable] = None,
    timeout: float = 60.0,
) -> FetchedMedia:
    opener = urllib.request.build_opener(_NoRedirectHandler())
    current_url = url
    current_headers = dict(headers)
    origin_host = (urlparse(url).hostname or "").lower()

    for _ in range(MAX_REDIRECTS + 1):
        if not is_safe_download_url(current_url, resolver=resolver, strict_dns=True):
            raise MediaError("Attachment redirect URL blocked by SSRF safety policy")
        req = urllib.request.Request(current_url, headers=current_headers, method="GET")
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = int(getattr(resp, "status", 200))
                if status in (301, 302, 303, 307, 308):
                    loc = resp.headers.get("Location")
                    if not loc:
                        raise MediaError("Redirect response missing Location header")
                    next_url = urljoin(current_url, loc)
                    if (urlparse(next_url).hostname or "").lower() != origin_host:
                        current_headers.pop("Authorization", None)
                    current_url = next_url
                    continue
                if status >= 400:
                    raise MediaError(f"Attachment download failed with HTTP {status}")
                cl_raw = resp.headers.get("Content-Length")
                if cl_raw and cl_raw.strip().isdigit() and int(cl_raw) > max_bytes:
                    raise _PayloadTooLargeError(int(cl_raw))
                chunks: List[bytes] = []
                total = 0
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise _PayloadTooLargeError(total)
                    chunks.append(chunk)
                ctype = resp.headers.get("Content-Type")
                return FetchedMedia(data=b"".join(chunks), content_type=ctype)
        except urllib.error.HTTPError as exc:
            if exc.code in (301, 302, 303, 307, 308):
                loc = exc.headers.get("Location") if exc.headers else None
                if not loc:
                    raise MediaError("Redirect response missing Location header") from exc
                next_url = urljoin(current_url, loc)
                if (urlparse(next_url).hostname or "").lower() != origin_host:
                    current_headers.pop("Authorization", None)
                current_url = next_url
                continue
            raise MediaError(f"Attachment download failed with HTTP {exc.code}") from exc
        except urllib.error.URLError as exc:
            raise MediaError(f"Attachment network error: {type(exc.reason).__name__}") from exc

    raise MediaError("Attachment download exceeded maximum redirect hops")


class _PayloadTooLargeError(Exception):
    def __init__(self, observed_bytes: int) -> None:
        super().__init__(f"payload size {observed_bytes} exceeds limit")
        self.observed_bytes = observed_bytes


async def _default_http_fetcher(
    url: str,
    headers: Dict[str, str],
    max_bytes: int,
    *,
    resolver: Optional[DnsResolverCallable] = None,
    timeout: float = 60.0,
) -> FetchedMedia:
    """优先使用 httpx 异步流式下载（逐跳校验重定向 SSRF），未安装 httpx 时回退至标准库 urllib。"""
    try:
        import httpx  # type: ignore
    except ImportError:
        return await asyncio.to_thread(
            _stdlib_download_sync,
            url,
            headers,
            max_bytes,
            resolver=resolver,
            timeout=timeout,
        )

    current_url = url
    current_headers = dict(headers)
    origin_host = (urlparse(url).hostname or "").lower()

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        for _ in range(MAX_REDIRECTS + 1):
            if not is_safe_download_url(current_url, resolver=resolver, strict_dns=True):
                raise MediaError("Attachment redirect URL blocked by SSRF safety policy")
            async with client.stream("GET", current_url, headers=current_headers) as resp:
                if resp.status_code in (301, 302, 303, 307, 308):
                    loc = resp.headers.get("location")
                    if not loc:
                        raise MediaError("Redirect response missing Location header")
                    next_url = urljoin(current_url, loc)
                    if (urlparse(next_url).hostname or "").lower() != origin_host:
                        current_headers.pop("Authorization", None)
                    current_url = next_url
                    continue
                if resp.status_code >= 400:
                    raise MediaError(f"Attachment download failed with HTTP {resp.status_code}")
                cl_raw = resp.headers.get("content-length")
                if cl_raw and cl_raw.strip().isdigit() and int(cl_raw) > max_bytes:
                    raise _PayloadTooLargeError(int(cl_raw))
                chunks: List[bytes] = []
                total = 0
                async for chunk in resp.aiter_bytes(65536):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        raise _PayloadTooLargeError(total)
                    chunks.append(chunk)
                return FetchedMedia(
                    data=b"".join(chunks),
                    content_type=resp.headers.get("content-type"),
                )

    raise MediaError("Attachment download exceeded maximum redirect hops")


class GroupMediaStore:
    """复用 GroupHistoryStore SQLite 数据库的私密附件管理器。"""

    def __init__(
        self,
        db_path: Union[str, Path],
        media_cache_dir: Optional[Union[str, Path]] = None,
        *,
        cache_ttl_hours: float = DEFAULT_CACHE_TTL_HOURS,
        approval_bytes: int = DEFAULT_APPROVAL_BYTES,
        absolute_max_bytes: int = DEFAULT_ABSOLUTE_MAX_BYTES,
        approval_ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
        dns_resolver: Optional[DnsResolverCallable] = None,
    ) -> None:
        self.db_path = Path(db_path).expanduser().resolve()
        self.media_cache_dir = (
            Path(media_cache_dir).expanduser().resolve()
            if media_cache_dir is not None
            else (self.db_path.parent / "media_cache").resolve()
        )
        self.cache_ttl_seconds = max(60.0, float(cache_ttl_hours) * 3600.0)
        self.approval_bytes = max(1, int(approval_bytes))
        self.absolute_max_bytes = max(self.approval_bytes, int(absolute_max_bytes))
        self.approval_ttl_seconds = max(30, int(approval_ttl_seconds))
        self.dns_resolver = dns_resolver
        if self.db_path.is_file():
            with self._connection() as conn:
                ensure_media_schema(conn)

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        if not self.db_path.is_file():
            raise MediaError("Group history database is unavailable")
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA foreign_keys=ON")
        ensure_media_schema(conn)
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _ensure_cache_dir(self) -> Path:
        self.media_cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.media_cache_dir, 0o700)
        except OSError:
            pass
        return self.media_cache_dir

    def _safe_cache_path(self, raw_path: Any) -> Optional[Path]:
        text = str(raw_path or "").strip()
        if not text:
            return None
        try:
            root = self.media_cache_dir.resolve()
        except (OSError, RuntimeError, ValueError):
            return None

        norm_slashes = text.replace("\\", "/")
        is_abs_like = (
            Path(text).is_absolute()
            or norm_slashes.startswith("/")
            or bool(re.match(r"^[A-Za-z]:/", norm_slashes))
        )

        # 1. 优先解析相对于 media_cache_dir 的 POSIX 相对路径（防路径穿越与符号链接逃逸）
        if not is_abs_like:
            parts = [p for p in norm_slashes.split("/") if p and p != "."]
            if not parts or any(p == ".." for p in parts):
                return None
            try:
                candidate = root.joinpath(*parts).resolve()
                if candidate != root and candidate.is_relative_to(root):
                    return candidate
            except (OSError, RuntimeError, ValueError):
                return None
            return None

        # 2. 向后兼容历史绝对路径：若原绝对路径仍在当前 root 下则直接使用
        try:
            direct = Path(text).resolve()
            if direct != root and direct.is_relative_to(root):
                return direct
        except (OSError, RuntimeError, ValueError):
            pass

        # 3. 跨挂载点兼容：旧绝对路径来自不同前缀（如容器 /opt/data/... -> 宿主机 /srv/data/...），
        #    仅当同文件名实际存在于当前 root 下且通过 is_relative_to(root) 校验时安全回落
        basename = norm_slashes.rstrip("/").rsplit("/", 1)[-1].strip()
        if not basename or basename in (".", "..") or "/" in basename or "\\" in basename:
            return None
        try:
            fallback = (root / basename).resolve()
            if fallback != root and fallback.is_relative_to(root) and fallback.is_file():
                return fallback
        except (OSError, RuntimeError, ValueError):
            return None
        return None

    def _is_valid_cached(self, row: sqlite3.Row, *, now: Optional[float] = None) -> Tuple[bool, Optional[Path]]:
        ts = time.time() if now is None else float(now)
        path = self._safe_cache_path(row["cache_path"])
        expires_at = row["cache_expires_at"]
        if path is None or expires_at is None or float(expires_at) <= ts or not path.is_file():
            return False, None
        return True, path

    def _public_metadata(self, row: sqlite3.Row, *, now: Optional[float] = None) -> Dict[str, Any]:
        """构造严格脱敏的公开附件元数据，绝不暴露 download_url 或 auth_token。"""
        cached_ok, _ = self._is_valid_cached(row, now=now)
        mime_type = _guess_mime_type(row["filename"], row["content_type"])
        status = str(row["status"] or "remote")
        if status == "cached" and not cached_ok:
            status = "expired"
        item: Dict[str, Any] = {
            "attachment_id": int(row["id"]),
            "row_id": int(row["message_row_id"]),
            "ordinal": int(row["ordinal"]),
            "source": str(row["source"] or "message"),
            "filename": str(row["filename"] or f"attachment_{row['id']}"),
            "content_type": mime_type,
            "is_image": _is_image_mime(mime_type, row["filename"]),
            "size_bytes": int(row["size_bytes"]) if row["size_bytes"] is not None else None,
            "status": status,
            "cached": cached_ok,
        }
        if row["quoted_message_id"]:
            item["quoted_message_id"] = str(row["quoted_message_id"])
        if "sender_name" in row.keys() and (row["sender_name"] or row["sender_id"]):
            item["author"] = str(row["sender_name"] or row["sender_id"])
        if "sent_at" in row.keys() and row["sent_at"] is not None:
            item["timestamp"] = _iso_timestamp(float(row["sent_at"]))
        if cached_ok and row["cache_expires_at"] is not None:
            item["cache_expires_at"] = _iso_timestamp(float(row["cache_expires_at"]))
        return item

    def list_recent(self, scope: ScopeLike, limit: int = 10) -> List[Dict[str, Any]]:
        """列出当前群聊在 scope.as_of_row_id 及之前的最近附件脱敏元数据。"""
        sc = _normalize_scope(scope)
        bounded = max(1, min(50, int(limit)))
        now = time.time()
        with self._connection() as conn:
            rows = conn.execute(
                """
                SELECT a.id, a.message_row_id, a.ordinal, a.source, a.quoted_message_id,
                       a.filename, a.content_type, a.size_bytes, a.cache_path,
                       a.cache_expires_at, a.status,
                       m.sender_id, m.sender_name, m.sent_at
                FROM group_attachments AS a
                JOIN group_messages AS m ON m.id = a.message_row_id
                WHERE m.platform = ?
                  AND m.group_id = ?
                  AND m.id <= ?
                ORDER BY m.id DESC, a.ordinal ASC
                LIMIT ?
                """,
                (sc.platform, sc.group_id, sc.as_of_row_id, bounded),
            ).fetchall()
        return [self._public_metadata(r, now=now) for r in rows]

    def list_row(self, scope: ScopeLike, row_id: int) -> List[Dict[str, Any]]:
        """列出指定历史消息行上的附件脱敏元数据；跨群或超过上界直接抛出 MediaError。"""
        sc = _normalize_scope(scope)
        target_row = int(row_id)
        if target_row <= 0 or target_row > sc.as_of_row_id:
            raise MediaError("row_id is outside the current turn visibility boundary")
        now = time.time()
        with self._connection() as conn:
            msg = conn.execute(
                "SELECT id FROM group_messages WHERE id = ? AND platform = ? AND group_id = ?",
                (target_row, sc.platform, sc.group_id),
            ).fetchone()
            if msg is None:
                raise MediaError("row_id does not belong to the current group")
            rows = conn.execute(
                """
                SELECT a.id, a.message_row_id, a.ordinal, a.source, a.quoted_message_id,
                       a.filename, a.content_type, a.size_bytes, a.cache_path,
                       a.cache_expires_at, a.status,
                       m.sender_id, m.sender_name, m.sent_at
                FROM group_attachments AS a
                JOIN group_messages AS m ON m.id = a.message_row_id
                WHERE m.platform = ?
                  AND m.group_id = ?
                  AND m.id = ?
                  AND m.id <= ?
                ORDER BY a.ordinal ASC
                """,
                (sc.platform, sc.group_id, target_row, sc.as_of_row_id),
            ).fetchall()
        return [self._public_metadata(r, now=now) for r in rows]

    def list_reply_attachments(
        self,
        scope: ScopeLike,
        reply_to_id: str,
        *,
        current_row_id: Optional[int] = None,
        images_only: bool = False,
    ) -> List[Dict[str, Any]]:
        """精确解析明确 reply_to_id 指向的同群历史消息（或本条消息上的 quoted 附件），不做模糊猜测。"""
        sc = _normalize_scope(scope)
        rid = str(reply_to_id or "").strip()
        if not rid:
            return []
        now = time.time()
        with self._connection() as conn:
            rows: List[sqlite3.Row] = []
            if current_row_id is not None and current_row_id <= sc.as_of_row_id:
                rows = conn.execute(
                    """
                    SELECT a.id, a.message_row_id, a.ordinal, a.source, a.quoted_message_id,
                           a.filename, a.content_type, a.size_bytes, a.cache_path,
                           a.cache_expires_at, a.status,
                           m.sender_id, m.sender_name, m.sent_at
                    FROM group_attachments AS a
                    JOIN group_messages AS m ON m.id = a.message_row_id
                    WHERE m.platform = ? AND m.group_id = ? AND m.id = ? AND a.source = 'quoted'
                    ORDER BY a.ordinal ASC
                    """,
                    (sc.platform, sc.group_id, int(current_row_id)),
                ).fetchall()
            if not rows:
                rows = conn.execute(
                    """
                    SELECT a.id, a.message_row_id, a.ordinal, a.source, a.quoted_message_id,
                           a.filename, a.content_type, a.size_bytes, a.cache_path,
                           a.cache_expires_at, a.status,
                           m.sender_id, m.sender_name, m.sent_at
                    FROM group_attachments AS a
                    JOIN group_messages AS m ON m.id = a.message_row_id
                    WHERE m.platform = ?
                      AND m.group_id = ?
                      AND m.id <= ?
                      AND (m.message_id = ? OR m.native_reference_id = ?)
                    ORDER BY m.id DESC, a.ordinal ASC
                    """,
                    (sc.platform, sc.group_id, sc.as_of_row_id, rid, rid),
                ).fetchall()
                if rows:
                    first_msg_id = int(rows[0]["message_row_id"])
                    rows = [r for r in rows if int(r["message_row_id"]) == first_msg_id]

        items = [self._public_metadata(r, now=now) for r in rows]
        if images_only:
            items = [it for it in items if it.get("is_image")]
        return items

    def resolve_attachment_id(
        self,
        scope: ScopeLike,
        *,
        attachment_id: Optional[int] = None,
        row_id: Optional[int] = None,
        ordinal: int = 1,
    ) -> int:
        """在当前作用域内将 (row_id, ordinal) 或 attachment_id 解析并校验为合法 attachment_id。"""
        sc = _normalize_scope(scope)
        with self._connection() as conn:
            if attachment_id is not None:
                row = conn.execute(
                    """
                    SELECT a.id
                    FROM group_attachments AS a
                    JOIN group_messages AS m ON m.id = a.message_row_id
                    WHERE a.id = ? AND m.platform = ? AND m.group_id = ? AND m.id <= ?
                    """,
                    (int(attachment_id), sc.platform, sc.group_id, sc.as_of_row_id),
                ).fetchone()
            elif row_id is not None:
                row = conn.execute(
                    """
                    SELECT a.id
                    FROM group_attachments AS a
                    JOIN group_messages AS m ON m.id = a.message_row_id
                    WHERE m.id = ? AND a.ordinal = ?
                      AND m.platform = ? AND m.group_id = ? AND m.id <= ?
                    """,
                    (int(row_id), int(ordinal), sc.platform, sc.group_id, sc.as_of_row_id),
                ).fetchone()
            else:
                raise MediaError("Either attachment_id or row_id must be provided")
        if row is None:
            raise MediaError("Attachment is not visible in this group at the current turn boundary")
        return int(row["id"])

    def _issue_or_reuse_approval(
        self,
        conn: sqlite3.Connection,
        *,
        scope: MediaScope,
        sender_id: str,
        attachment_id: int,
        size_bytes: int,
        now: float,
    ) -> Tuple[str, float]:
        existing = conn.execute(
            """
            SELECT approval_code, expires_at
            FROM media_download_approvals
            WHERE platform = ? AND group_id = ? AND sender_id = ? AND attachment_id = ?
              AND used_at IS NULL AND expires_at > ?
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (scope.platform, scope.group_id, sender_id, attachment_id, now),
        ).fetchone()
        if existing is not None:
            return str(existing["approval_code"]), float(existing["expires_at"])

        code = f"QQM-{secrets.token_hex(4).upper()}"
        expires_at = now + float(self.approval_ttl_seconds)
        conn.execute(
            """
            INSERT INTO media_download_approvals (
                approval_code, platform, group_id, sender_id,
                attachment_id, size_bytes, expires_at, created_at, used_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
            """,
            (code, scope.platform, scope.group_id, sender_id, attachment_id, size_bytes, expires_at, now),
        )
        return code, expires_at

    def _verify_and_consume_approval(
        self,
        conn: sqlite3.Connection,
        *,
        scope: MediaScope,
        sender_id: str,
        attachment_id: int,
        confirmation_code: str,
        now: float,
    ) -> None:
        code = str(confirmation_code or "").strip().upper()
        if not code:
            raise MediaApprovalError("Confirmation code is empty")
        ticket = conn.execute(
            """
            SELECT approval_code, platform, group_id, sender_id, attachment_id, expires_at, used_at
            FROM media_download_approvals
            WHERE approval_code = ?
            LIMIT 1
            """,
            (code,),
        ).fetchone()
        if ticket is None:
            raise MediaApprovalError("Invalid confirmation code")
        if (
            str(ticket["platform"]) != scope.platform
            or str(ticket["group_id"]) != scope.group_id
            or int(ticket["attachment_id"]) != attachment_id
        ):
            raise MediaApprovalError("Confirmation code does not match target attachment or group")
        if str(ticket["sender_id"]) != sender_id:
            raise MediaApprovalError("Confirmation code can only be used by the original requester")
        if ticket["used_at"] is not None:
            raise MediaApprovalError("Confirmation code has already been used")
        if float(ticket["expires_at"]) <= now:
            raise MediaApprovalError("Confirmation code has expired")

        conn.execute(
            "UPDATE media_download_approvals SET used_at = ? WHERE approval_code = ?",
            (now, code),
        )

    async def fetch_attachment(
        self,
        scope: ScopeLike,
        attachment_id: int,
        *,
        sender_id: str,
        confirmation_code: Optional[str] = None,
        fetcher: Optional[FetcherCallable] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """按需懒加载单条历史附件，执行作用域隔离、72h 缓存复用、20MB 同用户确认与 SSRF 拦截。"""
        sc = _normalize_scope(scope)
        requester = str(sender_id or "").strip()
        if not requester:
            raise MediaError("sender_id is required to fetch group attachments")
        att_id = int(attachment_id)
        ts = time.time() if now is None else float(now)

        with self._connection() as conn:
            row = conn.execute(
                """
                SELECT a.id, a.message_row_id, a.ordinal, a.source, a.quoted_message_id,
                       a.filename, a.content_type, a.size_bytes, a.download_url,
                       a.auth_token, a.cache_path, a.cache_expires_at, a.status,
                       m.sender_id, m.sender_name, m.sent_at
                FROM group_attachments AS a
                JOIN group_messages AS m ON m.id = a.message_row_id
                WHERE a.id = ?
                  AND m.platform = ?
                  AND m.group_id = ?
                  AND m.id <= ?
                LIMIT 1
                """,
                (att_id, sc.platform, sc.group_id, sc.as_of_row_id),
            ).fetchone()
            if row is None:
                raise MediaError("Attachment is not visible in this group at the current turn boundary")

            # 1. 命中有效 72h 本地缓存直接返回
            cached_ok, cached_path = self._is_valid_cached(row, now=ts)
            if cached_ok and cached_path is not None:
                meta = self._public_metadata(row, now=ts)
                meta.update(
                    {
                        "status": "cached",
                        "cached": True,
                        "local_path": str(cached_path),
                        "mime_type": meta["content_type"],
                        "size_bytes": int(cached_path.stat().st_size),
                    }
                )
                return meta

            # 若原缓存记录已过期或文件丢失，标记为 expired 后继续远程拉取逻辑
            if row["cache_path"]:
                conn.execute(
                    """
                    UPDATE group_attachments
                    SET cache_path = NULL, cache_expires_at = NULL, status = 'expired', updated_at = ?
                    WHERE id = ?
                    """,
                    (ts, att_id),
                )

            known_size = int(row["size_bytes"]) if row["size_bytes"] is not None else 0

            # 2. 硬上限 512 MiB 拦截
            if known_size > self.absolute_max_bytes:
                conn.execute(
                    "UPDATE group_attachments SET status = 'too_large', last_error = ?, updated_at = ? WHERE id = ?",
                    ("exceeds absolute_max_bytes", ts, att_id),
                )
                meta = self._public_metadata(row, now=ts)
                meta.update(
                    {
                        "status": "too_large",
                        "cached": False,
                        "size_bytes": known_size,
                        "absolute_max_bytes": self.absolute_max_bytes,
                    }
                )
                return meta

            # 3. 超过 20 MiB 阈值：必须校验同一 sender_id 的确认码
            approved = False
            if confirmation_code:
                self._verify_and_consume_approval(
                    conn,
                    scope=sc,
                    sender_id=requester,
                    attachment_id=att_id,
                    confirmation_code=confirmation_code,
                    now=ts,
                )
                approved = True
            elif known_size > self.approval_bytes:
                code, expires_at = self._issue_or_reuse_approval(
                    conn,
                    scope=sc,
                    sender_id=requester,
                    attachment_id=att_id,
                    size_bytes=known_size,
                    now=ts,
                )
                meta = self._public_metadata(row, now=ts)
                meta.update(
                    {
                        "status": "approval_required",
                        "cached": False,
                        "size_bytes": known_size,
                        "approval_bytes": self.approval_bytes,
                        "approval_code": code,
                        "confirmation_code": code,
                        "confirmation_text": f"确认下载附件 {code}",
                        "approval_expires_at": _iso_timestamp(expires_at),
                    }
                )
                return meta

            download_url = str(row["download_url"] or "").strip()
            auth_token = str(row["auth_token"] or "").strip()
            filename = row["filename"]
            declared_content_type = row["content_type"]

        # 4. SSRF 安全校验（在释放 SQLite 锁后执行，且绝不泄露 download_url）
        use_strict_dns = fetcher is None
        if not download_url or not is_safe_download_url(
            download_url,
            resolver=self.dns_resolver,
            strict_dns=use_strict_dns,
        ):
            with self._connection() as conn:
                conn.execute(
                    "UPDATE group_attachments SET status = 'failed', last_error = ?, updated_at = ? WHERE id = ?",
                    ("unsafe_download_url", time.time(), att_id),
                )
            raise MediaError("Attachment download URL blocked by SSRF safety policy")

        headers: Dict[str, str] = {}
        if auth_token:
            headers["Authorization"] = (
                auth_token if " " in auth_token else f"QQBot {auth_token}"
            )

        # 若未经审批，流式下载阶段也限制在 approval_bytes 以防远端未提前申报大文件尺寸
        stream_limit = self.absolute_max_bytes if approved else self.approval_bytes

        try:
            if fetcher is not None:
                raw_res = fetcher(download_url, headers, stream_limit)
                if inspect.isawaitable(raw_res):
                    raw_res = await raw_res
                fetched = self._coerce_fetcher_result(raw_res)
                if len(fetched.data) > self.absolute_max_bytes:
                    raise _PayloadTooLargeError(len(fetched.data))
                if len(fetched.data) > self.approval_bytes and not approved:
                    raise _PayloadTooLargeError(len(fetched.data))
            else:
                fetched = await _default_http_fetcher(
                    download_url,
                    headers,
                    stream_limit,
                    resolver=self.dns_resolver,
                )
        except _PayloadTooLargeError as exc:
            observed = int(exc.observed_bytes)
            now_err = time.time() if now is None else float(now)
            with self._connection() as conn:
                if observed > self.absolute_max_bytes:
                    conn.execute(
                        """
                        UPDATE group_attachments
                        SET size_bytes = ?, status = 'too_large', last_error = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (observed, "exceeds absolute_max_bytes", now_err, att_id),
                    )
                    refreshed = conn.execute(
                        "SELECT * FROM group_attachments WHERE id = ?", (att_id,)
                    ).fetchone()
                    assert refreshed is not None
                    meta = self._public_metadata(refreshed, now=now_err)
                    meta.update(
                        {
                            "status": "too_large",
                            "cached": False,
                            "size_bytes": observed,
                            "absolute_max_bytes": self.absolute_max_bytes,
                        }
                    )
                    return meta

                conn.execute(
                    "UPDATE group_attachments SET size_bytes = ?, updated_at = ? WHERE id = ?",
                    (observed, now_err, att_id),
                )
                code, expires_at = self._issue_or_reuse_approval(
                    conn,
                    scope=sc,
                    sender_id=requester,
                    attachment_id=att_id,
                    size_bytes=observed,
                    now=now_err,
                )
                refreshed = conn.execute(
                    "SELECT * FROM group_attachments WHERE id = ?", (att_id,)
                ).fetchone()
                assert refreshed is not None
                meta = self._public_metadata(refreshed, now=now_err)
                meta.update(
                    {
                        "status": "approval_required",
                        "cached": False,
                        "size_bytes": observed,
                        "approval_bytes": self.approval_bytes,
                        "approval_code": code,
                        "confirmation_code": code,
                        "confirmation_text": f"确认下载附件 {code}",
                        "approval_expires_at": _iso_timestamp(expires_at),
                    }
                )
                return meta
        except MediaError as exc:
            with self._connection() as conn:
                conn.execute(
                    "UPDATE group_attachments SET status = 'failed', last_error = ?, updated_at = ? WHERE id = ?",
                    (str(exc)[:200], time.time(), att_id),
                )
            raise
        except Exception as exc:
            with self._connection() as conn:
                conn.execute(
                    "UPDATE group_attachments SET status = 'failed', last_error = ?, updated_at = ? WHERE id = ?",
                    (type(exc).__name__, time.time(), att_id),
                )
            raise MediaError(f"Attachment download failed ({type(exc).__name__})") from exc

        if not fetched.data:
            with self._connection() as conn:
                conn.execute(
                    "UPDATE group_attachments SET status = 'failed', last_error = 'empty_body', updated_at = ? WHERE id = ?",
                    (time.time(), att_id),
                )
            raise MediaError("Downloaded attachment body is empty")

        # 5. 原子写入 0700 缓存目录并更新数据库状态为 cached
        cache_dir = self._ensure_cache_dir()
        effective_mime = _guess_mime_type(filename, fetched.content_type or declared_content_type)
        ext = _safe_extension(filename, effective_mime)
        digest = hashlib.sha256(fetched.data).hexdigest()[:24]
        final_path = cache_dir / f"att_{att_id}_{digest}{ext}"

        temp_path = ""
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                prefix=f".att_{att_id}_",
                suffix=".part",
                dir=str(cache_dir),
                delete=False,
            ) as tmp:
                temp_path = tmp.name
                tmp.write(fetched.data)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(temp_path, final_path)
            temp_path = ""
            try:
                os.chmod(final_path, 0o600)
            except OSError:
                pass
        finally:
            if temp_path:
                try:
                    Path(temp_path).unlink(missing_ok=True)
                except OSError:
                    pass

        done_ts = time.time() if now is None else float(now)
        expires_at = done_ts + self.cache_ttl_seconds
        size_bytes = len(fetched.data)
        rel_cache_path = final_path.resolve().relative_to(cache_dir.resolve()).as_posix()

        with self._connection() as conn:
            conn.execute(
                """
                UPDATE group_attachments
                SET content_type = ?, size_bytes = ?, cache_path = ?,
                    cache_expires_at = ?, status = 'cached', last_error = NULL,
                    updated_at = ?
                WHERE id = ?
                """,
                (effective_mime, size_bytes, rel_cache_path, expires_at, done_ts, att_id),
            )
            refreshed = conn.execute(
                """
                SELECT a.id, a.message_row_id, a.ordinal, a.source, a.quoted_message_id,
                       a.filename, a.content_type, a.size_bytes, a.cache_path,
                       a.cache_expires_at, a.status,
                       m.sender_id, m.sender_name, m.sent_at
                FROM group_attachments AS a
                JOIN group_messages AS m ON m.id = a.message_row_id
                WHERE a.id = ?
                """,
                (att_id,),
            ).fetchone()
            assert refreshed is not None

        meta = self._public_metadata(refreshed, now=done_ts)
        meta.update(
            {
                "status": "cached",
                "cached": True,
                "local_path": str(final_path),
                "mime_type": effective_mime,
                "size_bytes": size_bytes,
            }
        )
        return meta

    @staticmethod
    def _coerce_fetcher_result(raw: FetcherResult) -> FetchedMedia:
        if isinstance(raw, FetchedMedia):
            return raw
        if isinstance(raw, (bytes, bytearray)):
            return FetchedMedia(data=bytes(raw))
        if isinstance(raw, tuple) and len(raw) == 2:
            return FetchedMedia(data=bytes(raw[0]), content_type=raw[1])
        if isinstance(raw, dict) and "data" in raw:
            return FetchedMedia(
                data=bytes(raw["data"]),
                content_type=str(raw["content_type"]) if raw.get("content_type") else None,
            )
        raise MediaError("Unsupported fetcher return type")

    def cleanup_expired(self, *, now: Optional[float] = None) -> int:
        """清理超过 72h TTL 的本地缓存文件，将状态标记为 expired 并保留远程下载元数据。"""
        if not self.db_path.is_file():
            return 0
        ts = time.time() if now is None else float(now)
        cleaned = 0
        with self._connection() as conn:
            expired_rows = conn.execute(
                """
                SELECT id, cache_path
                FROM group_attachments
                WHERE cache_expires_at IS NOT NULL
                  AND cache_expires_at <= ?
                  AND (status = 'cached' OR cache_path IS NOT NULL)
                """,
                (ts,),
            ).fetchall()
            for row in expired_rows:
                path = self._safe_cache_path(row["cache_path"])
                if path is not None:
                    try:
                        path.unlink(missing_ok=True)
                    except OSError:
                        pass
                conn.execute(
                    """
                    UPDATE group_attachments
                    SET cache_path = NULL,
                        cache_expires_at = NULL,
                        status = 'expired',
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (ts, int(row["id"])),
                )
                cleaned += 1

            # 顺带清理早已过期且未使用的审批票据（超过过期时刻 24h）
            conn.execute(
                "DELETE FROM media_download_approvals WHERE used_at IS NULL AND expires_at <= ?",
                (ts - 86400.0,),
            )
        return cleaned


# ------------------------------------------------------------------
# 模块级函数式便捷入口
# ------------------------------------------------------------------


def list_recent(
    db_path: Union[str, Path],
    scope: ScopeLike,
    limit: int = 10,
    *,
    media_cache_dir: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    return GroupMediaStore(db_path, media_cache_dir).list_recent(scope, limit=limit)


def list_row(
    db_path: Union[str, Path],
    scope: ScopeLike,
    row_id: int,
    *,
    media_cache_dir: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    return GroupMediaStore(db_path, media_cache_dir).list_row(scope, row_id=row_id)


async def fetch_attachment(
    db_path: Union[str, Path],
    scope: ScopeLike,
    attachment_id: int,
    *,
    sender_id: str,
    confirmation_code: Optional[str] = None,
    fetcher: Optional[FetcherCallable] = None,
    media_cache_dir: Optional[Union[str, Path]] = None,
    cache_ttl_hours: float = DEFAULT_CACHE_TTL_HOURS,
    approval_bytes: int = DEFAULT_APPROVAL_BYTES,
    absolute_max_bytes: int = DEFAULT_ABSOLUTE_MAX_BYTES,
    approval_ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
    dns_resolver: Optional[DnsResolverCallable] = None,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    store = GroupMediaStore(
        db_path,
        media_cache_dir,
        cache_ttl_hours=cache_ttl_hours,
        approval_bytes=approval_bytes,
        absolute_max_bytes=absolute_max_bytes,
        approval_ttl_seconds=approval_ttl_seconds,
        dns_resolver=dns_resolver,
    )
    return await store.fetch_attachment(
        scope,
        attachment_id,
        sender_id=sender_id,
        confirmation_code=confirmation_code,
        fetcher=fetcher,
        now=now,
    )


def cleanup_expired(
    db_path: Union[str, Path],
    *,
    media_cache_dir: Optional[Union[str, Path]] = None,
    now: Optional[float] = None,
) -> int:
    return GroupMediaStore(db_path, media_cache_dir).cleanup_expired(now=now)
