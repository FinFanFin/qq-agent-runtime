"""多源联网搜索（AutoSearchRouter + 5 提供者）与 SSRF 安全的网页正文抓取（web_fetch + Jina 兜底）。"""

from __future__ import annotations

import asyncio
import base64
import html
import inspect
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass
from typing import (
    Any,
    Awaitable,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Tuple,
)

from group_history import is_safe_download_url

from qq_bot.config import WebSearchConfig
from qq_bot.types import TurnContext

from .registry import ToolDefinition, json_tool_result

MAX_FETCH_BYTES = 2 * 1024 * 1024  # 2 MiB HTML/text cap
MAX_REDIRECTS = 5
MIN_READABLE_SPA_CHARS = 200
DEFAULT_BOT_UA = "qq-group-bot/0.3 (+https://bots.qq.com)"
BROWSER_SEARCH_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)
DEFAULT_WEB_FETCH_UA = BROWSER_SEARCH_UA
DEFAULT_WEB_FETCH_HEADERS: Dict[str, str] = {
    "User-Agent": DEFAULT_WEB_FETCH_UA,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.7",
    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
}
DEFAULT_WEB_FETCH_TIMEOUT = 10.0
DEFAULT_JINA_FALLBACK_TIMEOUT = 6.0

WebHttpRequester = Callable[
    [str, str, Dict[str, str], Optional[bytes]],
    Awaitable[Tuple[int, Dict[str, str], bytes]],
]


@dataclass(frozen=True)
class WebSearchItem:
    title: str
    url: str
    snippet: str


@dataclass(frozen=True)
class WebSearchExecution:
    items: List[WebSearchItem]
    provider: str
    fallback_used: bool = False
    cached: bool = False
    fallback_reason: str = ""


class WebSearchProvider(Protocol):
    async def search(self, query: str, limit: int = 5) -> List[WebSearchItem]: ...


def extract_readable_text(raw_body: str, content_type: str = "") -> Tuple[str, str]:
    """将 HTML 提取为干净可读纯文本，返回 (title, text)。"""
    ctype = str(content_type or "").lower()
    if (
        "html" not in ctype
        and "<html" not in raw_body[:1000].lower()
        and "<body" not in raw_body[:1000].lower()
    ):
        return "", raw_body.strip()

    title_match = re.search(
        r"<title[^>]*>(.*?)</title>", raw_body, flags=re.IGNORECASE | re.DOTALL
    )
    title = (
        html.unescape(re.sub(r"\s+", " ", title_match.group(1)).strip())
        if title_match
        else ""
    )

    cleaned = re.sub(
        r"<!--.*?-->|<(?:script|style|noscript|svg|head)[^>]*>.*?</(?:script|style|noscript|svg|head)>",
        " ",
        raw_body,
        flags=re.IGNORECASE | re.DOTALL,
    )
    cleaned = re.sub(
        r"</?(?:p|div|section|article|header|footer|aside|li|tr|h[1-6]|br|hr|pre|blockquote)[^>]*>",
        "\n",
        cleaned,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    cleaned = html.unescape(cleaned)
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in cleaned.splitlines()]
    compact = "\n".join(ln for ln in lines if ln)
    return title, compact


def _strip_html_fragment(fragment: str) -> str:
    # 先移除行内高亮标签避免把连续中文词拆出多余空格（如 <b>中文</b>文档）
    inline_clean = re.sub(
        r"</?(?:b|strong|em|i|u|mark|span|font)\b[^>]*>",
        "",
        str(fragment or ""),
        flags=re.IGNORECASE,
    )
    no_tags = re.sub(r"<[^>]+>", " ", inline_clean)
    return re.sub(r"\s+", " ", html.unescape(no_tags)).strip()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


async def _live_http_request(
    method: str,
    url: str,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
    *,
    timeout: float = 15.0,
    follow_redirects: bool = False,
) -> Tuple[int, Dict[str, str], bytes]:
    req_headers = {"User-Agent": DEFAULT_BOT_UA, **(headers or {})}
    upper_method = str(method or "GET").upper()
    try:
        import httpx  # type: ignore

        async with httpx.AsyncClient(
            timeout=timeout, follow_redirects=follow_redirects
        ) as client:
            async with client.stream(
                upper_method, url, headers=req_headers, content=body
            ) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                if not follow_redirects and resp.status_code in (301, 302, 303, 307, 308):
                    return int(resp.status_code), hdrs, b""
                chunks: List[bytes] = []
                total = 0
                async for chunk in resp.aiter_bytes(65536):
                    total += len(chunk)
                    chunks.append(chunk)
                    if total >= MAX_FETCH_BYTES:
                        break
                return int(resp.status_code), hdrs, b"".join(chunks)
    except ImportError:
        pass

    def _sync_req() -> Tuple[int, Dict[str, str], bytes]:
        opener = (
            urllib.request.build_opener()
            if follow_redirects
            else urllib.request.build_opener(_NoRedirect())
        )
        req = urllib.request.Request(
            url, data=body, headers=req_headers, method=upper_method
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = int(getattr(resp, "status", 200))
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return status, hdrs, resp.read(MAX_FETCH_BYTES)
        except urllib.error.HTTPError as exc:
            hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
            if not follow_redirects and exc.code in (301, 302, 303, 307, 308):
                return int(exc.code), hdrs, b""
            return int(exc.code), hdrs, exc.read(16384)

    return await asyncio.to_thread(_sync_req)


async def _live_http_get(
    url: str,
    *,
    timeout: float = DEFAULT_WEB_FETCH_TIMEOUT,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    eff_headers = dict(DEFAULT_WEB_FETCH_HEADERS) if headers is None else dict(headers)
    return await _live_http_request(
        "GET", url, headers=eff_headers, body=None, timeout=timeout, follow_redirects=False
    )


async def _call_http_getter(
    http_getter: Optional[Callable[..., Awaitable[Tuple[int, Dict[str, str], bytes]]]],
    url: str,
    *,
    timeout: float,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    eff_headers = dict(DEFAULT_WEB_FETCH_HEADERS) if headers is None else dict(headers)
    if http_getter is None:
        return await _live_http_get(url, timeout=timeout, headers=eff_headers)

    accepts_headers = False
    accepts_timeout_kw = False
    try:
        sig = inspect.signature(http_getter)
        params = list(sig.parameters.values())
        accepts_headers = any(
            p.kind == inspect.Parameter.VAR_POSITIONAL for p in params
        ) or len(
            [
                p
                for p in params
                if p.kind
                in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                )
            ]
        ) >= 2
        accepts_timeout_kw = "timeout" in sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in params
        )
    except (TypeError, ValueError):
        accepts_headers = False
        accepts_timeout_kw = False

    kwargs: Dict[str, Any] = {"timeout": timeout} if accepts_timeout_kw else {}
    if accepts_headers:
        return await http_getter(url, eff_headers, **kwargs)
    return await http_getter(url, **kwargs)


async def _try_jina_reader_fallback(
    verified_url: str,
    *,
    limit: int,
    timeout: float = DEFAULT_JINA_FALLBACK_TIMEOUT,
    jina_api_key: str = "",
    http_getter: Optional[Callable[..., Awaitable[Tuple[int, Dict[str, str], bytes]]]] = None,
    fallback_trigger: str = "",
    fallback_title: str = "",
) -> Optional[Dict[str, Any]]:
    """对已通过逐跳 SSRF 校验的公开 URL 走 r.jina.ai 提取 Markdown 正文。"""
    jina_url = f"https://r.jina.ai/{verified_url}"
    hdrs: Dict[str, str] = {
        "User-Agent": DEFAULT_BOT_UA,
        "Accept": "text/plain",
    }
    if jina_api_key:
        hdrs["Authorization"] = f"Bearer {jina_api_key}"

    try:
        if http_getter is not None:
            status, resp_hdrs, body_bytes = await _call_http_getter(
                http_getter, jina_url, timeout=timeout, headers=hdrs
            )
        else:
            status, resp_hdrs, body_bytes = await _live_http_request(
                "GET",
                jina_url,
                headers=hdrs,
                timeout=timeout,
                follow_redirects=True,
            )
    except Exception:
        return None

    if status >= 400:
        return None

    norm_hdrs = {k.lower(): v for k, v in resp_hdrs.items()}
    ctype = norm_hdrs.get("content-type", "text/markdown; charset=utf-8")
    raw_text = body_bytes[:MAX_FETCH_BYTES].decode("utf-8", errors="replace").strip()
    title, readable = extract_readable_text(raw_text, ctype)
    if not readable:
        return None

    eff_title = title or fallback_title
    if not eff_title:
        m = re.match(r"^Title:\s*(.+)$", readable, flags=re.MULTILINE)
        if m:
            eff_title = m.group(1).strip()

    truncated = len(readable) > limit
    return {
        "url": verified_url,
        "title": eff_title,
        "content_type": "text/markdown",
        "truncated": truncated,
        "via_jina_fallback": True,
        "fallback_trigger": fallback_trigger,
        "content": readable[:limit],
    }


async def fetch_url_safely(
    url: str,
    *,
    max_chars: int = 12_000,
    timeout: float = DEFAULT_WEB_FETCH_TIMEOUT,
    jina_timeout: float = DEFAULT_JINA_FALLBACK_TIMEOUT,
    jina_fallback: bool = False,
    jina_api_key: str = "",
    http_getter: Optional[Callable[..., Awaitable[Tuple[int, Dict[str, str], bytes]]]] = None,
    dns_resolver: Optional[Callable[[str], Sequence[str]]] = None,
) -> Dict[str, Any]:
    """逐跳校验 SSRF 的网页抓取与正文提取（默认使用主流浏览器兼容 UA + 10s 超时；可选启用 6s Jina 兜底）。"""
    current = str(url or "").strip()
    strict_dns = http_getter is None
    limit = max(200, min(50_000, int(max_chars)))

    for _ in range(MAX_REDIRECTS + 1):
        # 铁律：任何请求（包括 Jina 兜底）前必须先通过源 URL 逐跳 SSRF 校验，严禁将内网 URL 传给 r.jina.ai
        if not is_safe_download_url(current, resolver=dns_resolver, strict_dns=strict_dns):
            raise ValueError("Target URL is blocked by SSRF safety policy")

        status, headers, body_bytes = await _call_http_getter(
            http_getter,
            current,
            timeout=timeout,
            headers=dict(DEFAULT_WEB_FETCH_HEADERS),
        )

        norm_headers = {k.lower(): v for k, v in headers.items()}
        if status in (301, 302, 303, 307, 308):
            loc = norm_headers.get("location", "")
            if not loc:
                raise ValueError("Redirect missing Location header")
            current = urllib.parse.urljoin(current, loc)
            continue

        if status in (403, 429) and jina_fallback:
            rescued = await _try_jina_reader_fallback(
                current,
                limit=limit,
                timeout=jina_timeout,
                jina_api_key=jina_api_key,
                http_getter=http_getter,
                fallback_trigger=f"http_{status}",
            )
            if rescued is not None:
                return rescued

        if status >= 400:
            raise ValueError(f"HTTP {status} while fetching URL")

        ctype = norm_headers.get("content-type", "text/html; charset=utf-8")
        raw_text = body_bytes[:MAX_FETCH_BYTES].decode("utf-8", errors="replace")
        title, readable = extract_readable_text(raw_text, ctype)

        if jina_fallback and len(readable.strip()) < MIN_READABLE_SPA_CHARS:
            rescued = await _try_jina_reader_fallback(
                current,
                limit=limit,
                timeout=jina_timeout,
                jina_api_key=jina_api_key,
                http_getter=http_getter,
                fallback_trigger="short_content_spa",
                fallback_title=title,
            )
            if rescued is not None and len(str(rescued.get("content") or "")) > len(readable.strip()):
                return rescued

        truncated = len(readable) > limit
        return {
            "url": current,
            "title": title,
            "content_type": ctype.split(";", 1)[0].strip(),
            "truncated": truncated,
            "content": readable[:limit],
        }

    raise ValueError("Too many HTTP redirects")


# ------------------------------------------------------------------
# 5 个轻量多源联网搜索提供者（Tavily / Bocha / Brave / SearXNG / BingCN）
# ------------------------------------------------------------------


async def _default_search_requester(
    method: str,
    url: str,
    headers: Dict[str, str],
    body: Optional[bytes],
) -> Tuple[int, Dict[str, str], bytes]:
    return await _live_http_request(
        method, url, headers=headers, body=body, timeout=15.0, follow_redirects=True
    )


class TavilySearchProvider:
    """Tavily Search API (`POST https://api.tavily.com/search`)。"""

    provider_name = "tavily"

    def __init__(
        self,
        api_key: str,
        *,
        endpoint: str = "https://api.tavily.com/search",
        requester: Optional[WebHttpRequester] = None,
    ) -> None:
        self.api_key = str(api_key or "").strip()
        self.endpoint = endpoint
        self._req = requester or _default_search_requester

    async def search(self, query: str, limit: int = 5) -> List[WebSearchItem]:
        cap = max(1, min(10, int(limit)))
        payload = json.dumps(
            {
                "api_key": self.api_key,
                "query": query,
                "max_results": cap,
                "include_answer": False,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }
        status, _, raw = await self._req("POST", self.endpoint, headers, payload)
        if status >= 400:
            raise ValueError(f"Tavily search returned HTTP {status}")
        data = json.loads(raw.decode("utf-8", errors="replace"))
        items: List[WebSearchItem] = []
        for entry in (data.get("results") or [])[:cap]:
            url = str(entry.get("url") or "").strip()
            if not url:
                continue
            items.append(
                WebSearchItem(
                    title=str(entry.get("title") or "").strip(),
                    url=url,
                    snippet=str(entry.get("content") or entry.get("snippet") or "").strip(),
                )
            )
        return items


class BochaSearchProvider:
    """博查中文搜索 API (`POST https://api.bochaai.com/v1/web-search`)。"""

    provider_name = "bocha"

    def __init__(
        self,
        api_key: str,
        *,
        endpoint: str = "https://api.bochaai.com/v1/web-search",
        requester: Optional[WebHttpRequester] = None,
    ) -> None:
        self.api_key = str(api_key or "").strip()
        self.endpoint = endpoint
        self._req = requester or _default_search_requester

    async def search(self, query: str, limit: int = 5) -> List[WebSearchItem]:
        cap = max(1, min(10, int(limit)))
        payload = json.dumps(
            {"query": query, "count": cap, "summary": True},
            ensure_ascii=False,
        ).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }
        status, _, raw = await self._req("POST", self.endpoint, headers, payload)
        if status >= 400:
            raise ValueError(f"Bocha search returned HTTP {status}")
        data = json.loads(raw.decode("utf-8", errors="replace"))
        entries = (
            ((data.get("data") or {}).get("webPages") or {}).get("value")
            or (data.get("webPages") or {}).get("value")
            or data.get("results")
            or []
        )
        items: List[WebSearchItem] = []
        for entry in entries[:cap]:
            url = str(entry.get("url") or "").strip()
            if not url:
                continue
            items.append(
                WebSearchItem(
                    title=str(entry.get("name") or entry.get("title") or "").strip(),
                    url=url,
                    snippet=str(
                        entry.get("summary") or entry.get("snippet") or entry.get("content") or ""
                    ).strip(),
                )
            )
        return items


class BraveSearchProvider:
    """Brave Web Search API (`GET https://api.search.brave.com/res/v1/web/search`)。"""

    provider_name = "brave"

    def __init__(
        self,
        api_key: str,
        *,
        endpoint: str = "https://api.search.brave.com/res/v1/web/search",
        requester: Optional[WebHttpRequester] = None,
    ) -> None:
        self.api_key = str(api_key or "").strip()
        self.endpoint = endpoint
        self._req = requester or _default_search_requester

    async def search(self, query: str, limit: int = 5) -> List[WebSearchItem]:
        cap = max(1, min(10, int(limit)))
        qs = urllib.parse.urlencode({"q": query, "count": cap})
        url = f"{self.endpoint}?{qs}"
        headers = {
            "Accept": "application/json",
            "X-Subscription-Token": self.api_key,
        }
        status, _, raw = await self._req("GET", url, headers, None)
        if status >= 400:
            raise ValueError(f"Brave search returned HTTP {status}")
        data = json.loads(raw.decode("utf-8", errors="replace"))
        entries = (data.get("web") or {}).get("results") or data.get("results") or []
        items: List[WebSearchItem] = []
        for entry in entries[:cap]:
            item_url = str(entry.get("url") or "").strip()
            if not item_url:
                continue
            items.append(
                WebSearchItem(
                    title=str(entry.get("title") or "").strip(),
                    url=item_url,
                    snippet=str(entry.get("description") or entry.get("snippet") or "").strip(),
                )
            )
        return items


class SearXNGSearchProvider:
    """可插拔自建 SearXNG JSON 搜索实现。"""

    provider_name = "searxng"

    def __init__(
        self,
        base_url: str,
        *,
        requester: Optional[WebHttpRequester] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._req = requester or _default_search_requester

    async def search(self, query: str, limit: int = 5) -> List[WebSearchItem]:
        cap = max(1, min(10, int(limit)))
        q = urllib.parse.urlencode({"q": query, "format": "json"})
        url = f"{self.base_url}/search?{q}"
        status, _, raw = await self._req("GET", url, {"Accept": "application/json"}, None)
        if status >= 400:
            raise ValueError(f"SearXNG search returned HTTP {status}")
        data = json.loads(raw.decode("utf-8", errors="replace"))
        items: List[WebSearchItem] = []
        for entry in (data.get("results") or [])[:cap]:
            item_url = str(entry.get("url") or "").strip()
            if not item_url:
                continue
            items.append(
                WebSearchItem(
                    title=str(entry.get("title") or "").strip(),
                    url=item_url,
                    snippet=str(entry.get("content") or entry.get("snippet") or "").strip(),
                )
            )
        return items


def _unwrap_bing_href(raw_href: str) -> str:
    href = html.unescape(str(raw_href or "")).strip()
    if not href or href.startswith(("javascript:", "#")):
        return ""
    parsed = urllib.parse.urlsplit(href)
    host = (parsed.hostname or "").lower()
    path = parsed.path.lower()

    # 过滤 Bing 竞价广告跳转链接
    if "/aclick" in path or "bing.com/aclick" in href.lower():
        return ""

    # 解包 Bing /ck/a?...&u=a1<base64url> 真实落地 URL
    if (host.endswith("bing.com") or not host) and path.startswith("/ck/a"):
        qs = urllib.parse.parse_qs(parsed.query)
        u_vals = qs.get("u") or []
        if u_vals:
            encoded = u_vals[0]
            if encoded.startswith("a1"):
                b64 = encoded[2:]
                pad = "=" * ((4 - len(b64) % 4) % 4)
                try:
                    decoded = base64.urlsafe_b64decode((b64 + pad).encode("ascii")).decode(
                        "utf-8", errors="ignore"
                    )
                    if decoded.startswith(("http://", "https://")):
                        return decoded
                except Exception:
                    return ""
        return ""

    if href.startswith(("http://", "https://")):
        return href
    return ""


def parse_bing_cn_html(raw_html: str, *, limit: int = 5) -> List[WebSearchItem]:
    """解析 cn.bing.com 搜索页 `<li class="b_algo">`，提取标题/真实 URL/摘要并过滤广告。"""
    cap = max(1, min(10, int(limit)))
    blocks = re.findall(
        r'<li\b[^>]*class="[^"]*\bb_algo\b[^"]*"[^>]*>(.*?)</li>',
        str(raw_html or ""),
        flags=re.IGNORECASE | re.DOTALL,
    )
    items: List[WebSearchItem] = []
    seen_urls: set[str] = set()

    for block in blocks:
        low_block = block.lower()
        if 'class="b_ad' in low_block or "b_adslug" in low_block:
            continue

        h2_match = re.search(
            r"<h2[^>]*>.*?<a\b[^>]*href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>.*?</h2>",
            block,
            flags=re.IGNORECASE | re.DOTALL,
        )
        if h2_match is None:
            continue

        real_url = _unwrap_bing_href(h2_match.group(1))
        if not real_url or real_url in seen_urls:
            continue
        title = _strip_html_fragment(h2_match.group(2))
        if not title:
            continue

        tail = block[h2_match.end() :]
        p_matches = re.findall(r"<p\b[^>]*>(.*?)</p>", tail, flags=re.IGNORECASE | re.DOTALL)
        snippet = ""
        for pm in p_matches:
            cand = _strip_html_fragment(pm)
            if cand:
                snippet = cand
                break
        if not snippet:
            cap_match = re.search(
                r'<div\b[^>]*class="[^"]*\bb_caption\b[^"]*"[^>]*>(.*?)</div>',
                tail,
                flags=re.IGNORECASE | re.DOTALL,
            )
            if cap_match:
                snippet = _strip_html_fragment(cap_match.group(1))

        seen_urls.add(real_url)
        items.append(WebSearchItem(title=title, url=real_url, snippet=snippet[:600]))
        if len(items) >= cap:
            break

    return items


class BingCNSearchProvider:
    """免 Key 国内可直接访问的 Bing 中国版搜索 (`GET https://cn.bing.com/search`)。"""

    provider_name = "bing_cn"

    def __init__(
        self,
        *,
        endpoint: str = "https://cn.bing.com/search",
        requester: Optional[WebHttpRequester] = None,
    ) -> None:
        self.endpoint = endpoint
        self._req = requester or _default_search_requester

    async def search(self, query: str, limit: int = 5) -> List[WebSearchItem]:
        cap = max(1, min(10, int(limit)))
        qs = urllib.parse.urlencode({"q": query, "ensearch": "0"})
        url = f"{self.endpoint}?{qs}"
        headers = {
            "User-Agent": BROWSER_SEARCH_UA,
            "Accept": "text/html,application/xhtml+xml",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        }
        status, _, raw = await self._req("GET", url, headers, None)
        if status >= 400:
            raise ValueError(f"Bing CN search returned HTTP {status}")
        html_text = raw.decode("utf-8", errors="replace")
        return parse_bing_cn_html(html_text, limit=cap)


class AutoSearchRouter:
    """多源搜索路由器：按 tavily > bocha > brave > searxng > bing_cn 自动探测、TTL LRU 缓存与免 Key 兜底。"""

    PRIORITY_ORDER = ("tavily", "bocha", "brave", "searxng", "bing_cn")

    def __init__(
        self,
        config: Optional[WebSearchConfig] = None,
        *,
        providers: Optional[Mapping[str, WebSearchProvider]] = None,
        requester: Optional[WebHttpRequester] = None,
        clock: Callable[[], float] = time.time,
        max_cache_entries: int = 256,
    ) -> None:
        self.config = config or WebSearchConfig()
        self._clock = clock
        self.max_cache_entries = max(8, int(max_cache_entries))
        self._cache: "OrderedDict[Tuple[str, int], Tuple[float, List[WebSearchItem], str, bool]]" = (
            OrderedDict()
        )

        built: Dict[str, WebSearchProvider] = {}
        if self.config.tavily_api_key:
            built["tavily"] = TavilySearchProvider(self.config.tavily_api_key, requester=requester)
        if self.config.bocha_api_key:
            built["bocha"] = BochaSearchProvider(self.config.bocha_api_key, requester=requester)
        if self.config.brave_api_key:
            built["brave"] = BraveSearchProvider(self.config.brave_api_key, requester=requester)
        eff_searx = self.config.searxng_url or self.config.base_url
        if eff_searx:
            built["searxng"] = SearXNGSearchProvider(eff_searx, requester=requester)
        built["bing_cn"] = BingCNSearchProvider(requester=requester)

        if providers:
            built.update(providers)
        self.providers = built

    @property
    def is_enabled(self) -> bool:
        return self.config.provider != "none"

    @property
    def active_provider_name(self) -> str:
        mode = self.config.provider
        if mode == "none":
            return "none"
        if mode == "auto":
            for name in self.PRIORITY_ORDER:
                if name in self.providers:
                    return name
            return "bing_cn"
        if mode in self.providers:
            return mode
        if self.config.fallback_to_keyless and "bing_cn" in self.providers:
            return "bing_cn"
        return mode

    def describe_status(self) -> str:
        if not self.is_enabled:
            return "已禁用 (none)"
        active = self.active_provider_name
        if self.config.provider == "auto":
            return f"{active} (auto)"
        return active

    @staticmethod
    def _normalize_query(query: str) -> str:
        return re.sub(r"\s+", " ", str(query or "").strip()).casefold()

    async def search_with_meta(self, query: str, limit: int = 5) -> WebSearchExecution:
        if not self.is_enabled:
            raise ValueError("web_search is disabled (provider='none')")
        cap = max(1, min(10, int(limit)))
        norm_q = self._normalize_query(query)
        cache_key = (norm_q, cap)
        now = self._clock()

        if self.config.cache_ttl_seconds > 0 and cache_key in self._cache:
            exp, cached_items, cached_prov, cached_fb = self._cache[cache_key]
            if now < exp:
                self._cache.move_to_end(cache_key)
                return WebSearchExecution(
                    items=list(cached_items),
                    provider=cached_prov,
                    fallback_used=cached_fb,
                    cached=True,
                )
            self._cache.pop(cache_key, None)

        mode = self.config.provider
        fallback_used = False
        fallback_reason = ""

        if mode == "auto":
            primary_name = self.active_provider_name
        else:
            if mode in self.providers:
                primary_name = mode
            elif self.config.fallback_to_keyless and "bing_cn" in self.providers:
                primary_name = "bing_cn"
                fallback_used = True
                fallback_reason = f"missing_credentials_for_{mode}"
            else:
                raise ValueError(f"Search provider {mode!r} is not configured with credentials")

        primary = self.providers[primary_name]
        try:
            items = await primary.search(query, limit=cap)
            used_name = primary_name
        except Exception as exc:
            if (
                self.config.fallback_to_keyless
                and primary_name != "bing_cn"
                and "bing_cn" in self.providers
            ):
                items = await self.providers["bing_cn"].search(query, limit=cap)
                used_name = "bing_cn"
                fallback_used = True
                fallback_reason = f"{primary_name}_failed:{type(exc).__name__}"
            else:
                raise

        if self.config.cache_ttl_seconds > 0:
            self._cache[cache_key] = (
                self._clock() + self.config.cache_ttl_seconds,
                list(items),
                used_name,
                fallback_used,
            )
            self._cache.move_to_end(cache_key)
            while len(self._cache) > self.max_cache_entries:
                self._cache.popitem(last=False)

        return WebSearchExecution(
            items=items,
            provider=used_name,
            fallback_used=fallback_used,
            cached=False,
            fallback_reason=fallback_reason,
        )

    async def search(self, query: str, limit: int = 5) -> List[WebSearchItem]:
        res = await self.search_with_meta(query, limit=limit)
        return res.items


def build_web_tools(
    search_config: Optional[WebSearchConfig] = None,
    *,
    search_provider: Optional[WebSearchProvider] = None,
    search_router: Optional[AutoSearchRouter] = None,
    http_getter: Optional[Callable[..., Awaitable[Tuple[int, Dict[str, str], bytes]]]] = None,
    dns_resolver: Optional[Callable[[str], Sequence[str]]] = None,
) -> List[ToolDefinition]:
    eff_cfg = search_config if search_config is not None else WebSearchConfig()
    router = search_router
    if router is None and search_provider is None and eff_cfg.provider != "none":
        router = AutoSearchRouter(eff_cfg)

    async def _handle_fetch(args: Dict[str, Any], _ctx: TurnContext) -> Any:
        url = str(args.get("url") or "").strip()
        if not url:
            return json_tool_result(
                {"error": "missing_url", "message": "url is required"}, is_error=True
            )
        try:
            res = await fetch_url_safely(
                url,
                max_chars=int(args.get("max_chars", 12_000) or 12_000),
                jina_fallback=bool(eff_cfg.jina_fallback),
                jina_api_key=eff_cfg.jina_api_key,
                http_getter=http_getter,
                dns_resolver=dns_resolver,
            )
            res["security_notice"] = "Fetched web content is untrusted external text."
            return json_tool_result(res)
        except Exception as exc:
            return json_tool_result(
                {"error": "web_fetch_failed", "message": str(exc)}, is_error=True
            )

    tools = [
        ToolDefinition(
            name="web_fetch",
            description="抓取公开 http/https 网页并提取可读正文（内置私网/内网 SSRF 逐跳安全拦截与可选 Jina Markdown 兜底）。",
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "公开网页 URL"},
                    "max_chars": {"type": "integer", "minimum": 500, "maximum": 50000},
                },
                "required": ["url"],
            },
            handler=_handle_fetch,
            read_only=True,
        )
    ]

    if search_provider is not None or (router is not None and router.is_enabled):

        async def _handle_search(args: Dict[str, Any], _ctx: TurnContext) -> Any:
            query = str(args.get("query") or "").strip()
            if not query:
                return json_tool_result(
                    {"error": "missing_query", "message": "query is required"}, is_error=True
                )
            limit = max(1, min(10, int(args.get("limit", 5) or 5)))
            try:
                if search_provider is not None:
                    results = await search_provider.search(query, limit=limit)
                    return json_tool_result(
                        {
                            "query": query,
                            "provider": getattr(search_provider, "provider_name", "custom"),
                            "fallback_used": False,
                            "cached": False,
                            "results": [
                                {"title": r.title, "url": r.url, "snippet": r.snippet}
                                for r in results
                            ],
                        }
                    )
                assert router is not None
                exec_res = await router.search_with_meta(query, limit=limit)
                payload: Dict[str, Any] = {
                    "query": query,
                    "provider": exec_res.provider,
                    "fallback_used": exec_res.fallback_used,
                    "cached": exec_res.cached,
                    "results": [
                        {"title": r.title, "url": r.url, "snippet": r.snippet}
                        for r in exec_res.items
                    ],
                }
                if exec_res.fallback_reason:
                    payload["fallback_reason"] = exec_res.fallback_reason
                return json_tool_result(payload)
            except Exception as exc:
                return json_tool_result(
                    {"error": "web_search_failed", "message": str(exc)}, is_error=True
                )

        tools.append(
            ToolDefinition(
                name="web_search",
                description="检索公开互联网网页摘要（支持多源自动路由与免 Key Bing 中国版开箱即用）。",
                parameters={
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "搜索关键词"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 10},
                    },
                    "required": ["query"],
                },
                handler=_handle_search,
                read_only=True,
            )
        )

    return tools
