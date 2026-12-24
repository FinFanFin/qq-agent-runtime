"""P1-1..P1-4 综合回归单元测试（100% 离线确定性可运行）。

覆盖：
1. P1-1: `config/`、`gateway/`、`core/` 模块拆分后全部新旧导入路径兼容、`discover_bundled_skills_dir` 层级正确、
         `_resolve_reply_text_block` 动态 `ctx.platform` 参数化修复；
2. P1-2: 官方 QQ Bot API v2 HTTP Webhook 传输（32 字节 Ed25519 Seed 派生、RFC 8032 标准向量与可选真 `cryptography`
         双校验、`op=13` 回调验证、`op=0` 验签 + 防重放时间窗 + 后台异步派发与即时 `{"op": 12}` ACK、
         `Content-Length` 与 `chunked` 原始字节流验签、`404/405/413/401` 防护、零敏感日志、`doctor` 按 `transport` 检查依赖）；
3. P1-3: `gateway.stop()` `< 0.5s` 立即唤醒空闲阻塞 WS 连接；`debounce_seconds=0` 下 A 群慢 LLM 不阻塞 B 群 WS 并发回复；
         定时任务显式 IANA 时区（`Asia/Shanghai` vs `UTC`）与跨年/跨世纪闰日（`0 9 29 2 *` -> 2028-02-29 / 2104-02-29）；
4. P1-4: 内置 LLM 引擎短期会话与 `/model` 覆盖跨重启原子持久化（自动剥离 Base64 图片与 `<user_memory>` 个人偏好块、
         启动跳过超时会话与失效模型、`/reset` 同步清除持久记录）。
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import json
import logging
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

import qq_bot  # noqa: F401,E402
from group_history import FetchedMedia, GroupHistoryStore  # noqa: E402
from qq_bot.cli import evaluate_doctor_report  # noqa: E402
from qq_bot.config import (  # noqa: E402
    ConfigError,
    QQGatewayConfig,
    QQWebhookConfig,
    detect_unknown_bot_config_keys,
    discover_bundled_skills_dir,
    load_config_from_dict,
    parse_yaml_text,
)
from qq_bot.core.orchestrator import GroupChatOrchestrator, is_readable_document_attachment  # noqa: E402
from qq_bot.core.prefetch import prefetch_exact_files, prefetch_exact_images  # noqa: E402
from qq_bot.core.session_store import (  # noqa: E402
    IMAGE_PLACEHOLDER_TEXT,
    GroupSessionState,
    SessionPersistenceStore,
    sanitize_transcript_for_persistence,
)
from qq_bot.drivers.base import LLMRequest, LLMResponse, ModelCapabilities  # noqa: E402
from qq_bot.drivers.registry import DriverRegistry  # noqa: E402
from qq_bot.gateway.qq_official import (  # noqa: E402
    OP_CALLBACK_VALIDATION,
    OP_DISPATCH,
    OP_HELLO,
    OP_HTTP_CALLBACK_ACK,
    QQOfficialGateway,
    QQWebhookEd25519Crypto,
    QQWebhookTransport,
    derive_qq_ed25519_seed,
)
from qq_bot.tools.cron_scheduler import (  # noqa: E402
    CronScheduler,
    compute_next_cron_timestamp,
    parse_once_timestamp,
)
from qq_bot.types import AttachmentMeta, InboundGroupEvent, SendResult  # noqa: E402


# ---------------------------------------------------------------------------
# 纯标准库 RFC 8032 Ed25519 参考实现（用于无 cryptography 环境下的真数学向量验签）
# ---------------------------------------------------------------------------

_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P


def _ed_recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _ED_P:
        return None
    x2 = ((y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P)) % _ED_P
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P != 0:
        x = (x * pow(2, (_ED_P - 1) // 4, _ED_P)) % _ED_P
    if (x * x - x2) % _ED_P != 0:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return x


_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = _ed_recover_x(_ED_BY, 0)
assert _ED_BX is not None
_ED_B = (_ED_BX % _ED_P, _ED_BY % _ED_P, 1, (_ED_BX * _ED_BY) % _ED_P)


def _ed_point_add(
    p1: Tuple[int, int, int, int],
    p2: Tuple[int, int, int, int],
) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (t1 * 2 * _ED_D * t2) % _ED_P
    d = (z1 * 2 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return (e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P


def _ed_scalar_mult(scalar: int, pt: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    res = (0, 1, 1, 0)
    addend = pt
    k = scalar
    while k > 0:
        if k & 1:
            res = _ed_point_add(res, addend)
        addend = _ed_point_add(addend, addend)
        k >>= 1
    return res


def _ed_encode_point(pt: Tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _ED_P - 2, _ED_P)
    ax = (x * zi) % _ED_P
    ay = (y * zi) % _ED_P
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")


def _ed_decode_point(enc: bytes) -> Optional[Tuple[int, int, int, int]]:
    if len(enc) != 32:
        return None
    val = int.from_bytes(enc, "little")
    sign = (val >> 255) & 1
    y = val & ((1 << 255) - 1)
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return x, y, 1, (x * y) % _ED_P


class _PurePythonRFC8032Ed25519:
    """严格遵循 RFC 8032 Section 5.1 的纯标准库测试签名/验签参考实现。"""

    def __init__(self, seed: bytes) -> None:
        if len(seed) != 32:
            raise ValueError("Seed must be 32 bytes")
        digest = hashlib.sha512(seed).digest()
        a = int.from_bytes(digest[:32], "little")
        a &= (1 << 254) - 8
        a |= 1 << 254
        self._scalar = a
        self._prefix = digest[32:64]
        self._pub_point = _ed_scalar_mult(self._scalar, _ED_B)
        self._pub_bytes = _ed_encode_point(self._pub_point)

    def public_key_bytes(self) -> bytes:
        return self._pub_bytes

    def sign(self, message: bytes) -> bytes:
        msg = bytes(message)
        r = int.from_bytes(hashlib.sha512(self._prefix + msg).digest(), "little") % _ED_L
        r_enc = _ed_encode_point(_ed_scalar_mult(r, _ED_B))
        k = int.from_bytes(hashlib.sha512(r_enc + self._pub_bytes + msg).digest(), "little") % _ED_L
        s = (r + k * self._scalar) % _ED_L
        return r_enc + s.to_bytes(32, "little")

    def verify(self, signature: bytes, message: bytes) -> bool:
        if len(signature) != 64:
            return False
        r_pt = _ed_decode_point(signature[:32])
        if r_pt is None:
            return False
        s = int.from_bytes(signature[32:], "little")
        if s >= _ED_L:
            return False
        msg = bytes(message)
        k = (
            int.from_bytes(
                hashlib.sha512(signature[:32] + self._pub_bytes + msg).digest(),
                "little",
            )
            % _ED_L
        )
        lhs = _ed_encode_point(_ed_scalar_mult(8, _ed_scalar_mult(s, _ED_B)))
        rhs_pt = _ed_point_add(r_pt, _ed_scalar_mult(k, self._pub_point))
        rhs = _ed_encode_point(_ed_scalar_mult(8, rhs_pt))
        return lhs == rhs


async def _raw_tcp_http_request(
    host: str,
    port: int,
    *,
    method: str,
    target: str,
    headers: Optional[Dict[str, str]] = None,
    raw_body: bytes = b"",
    chunked_pieces: Optional[List[bytes]] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    """纯标准库 asyncio 原始 TCP HTTP/1.1 请求辅助函数（支持精确字节流与 chunked 传输测试）。"""
    reader, writer = await asyncio.open_connection(host, port)
    try:
        hdrs = dict(headers or {})
        lines = [f"{method} {target} HTTP/1.1", f"Host: {host}:{port}"]
        if chunked_pieces is not None:
            hdrs["Transfer-Encoding"] = "chunked"
        else:
            hdrs.setdefault("Content-Length", str(len(raw_body)))
        hdrs.setdefault("Connection", "close")
        for k, v in hdrs.items():
            lines.append(f"{k}: {v}")
        head_bytes = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1")
        writer.write(head_bytes)
        if chunked_pieces is not None:
            for piece in chunked_pieces:
                writer.write(f"{len(piece):x}\r\n".encode("ascii") + piece + b"\r\n")
            writer.write(b"0\r\n\r\n")
        elif raw_body:
            writer.write(raw_body)
        await writer.drain()

        status_line = (await asyncio.wait_for(reader.readline(), timeout=5.0)).decode(
            "iso-8859-1", errors="replace"
        )
        status_code = int(status_line.split()[1])
        resp_headers: Dict[str, str] = {}
        while True:
            hline = await asyncio.wait_for(reader.readline(), timeout=5.0)
            if not hline or hline in (b"\r\n", b"\n"):
                break
            dec = hline.decode("iso-8859-1", errors="replace")
            if ":" in dec:
                hk, hv = dec.split(":", 1)
                resp_headers[hk.strip().lower()] = hv.strip()
        resp_body = await asyncio.wait_for(reader.read(), timeout=5.0)
        return status_code, resp_headers, resp_body
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


class _LogCaptureHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.messages: List[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(self.format(record))


class _CallbackDriver:
    def __init__(self, handler, capabilities: Optional[ModelCapabilities] = None) -> None:
        self._handler = handler
        self._caps = capabilities or ModelCapabilities(vision=True, prompt_cache=True)
        self.requests: List[LLMRequest] = []

    @property
    def capabilities(self) -> ModelCapabilities:
        return self._caps

    async def complete(self, request: LLMRequest) -> LLMResponse:
        self.requests.append(request)
        out = self._handler(request)
        if asyncio.iscoroutine(out):
            out = await out
        return out


class TestP1WebhookAndResilience(unittest.IsolatedAsyncioTestCase):
    # ------------------------------------------------------------------
    # P1-1: 模块拆分向后兼容 & skills_dir 路径层级 & _resolve_reply_text_block platform 修复
    # ------------------------------------------------------------------

    def test_modular_reexports_skills_discovery_and_parameterized_reply_platform(self) -> None:
        from qq_bot.config.loader import load_config_from_dict as loader_fn
        from qq_bot.config.schema import QQWebhookConfig as SchemaWebhookCfg
        from qq_bot.config.yaml_compat import parse_yaml_text as yaml_fn
        from qq_bot.gateway.parser import _extract_reply_to_id, split_qq_message_chunks
        from qq_bot.gateway.rest_client import QQApiError, QQRestClient
        from qq_bot.gateway.ws_transport import QQWebSocketTransport

        self.assertIs(loader_fn, load_config_from_dict)
        self.assertIs(SchemaWebhookCfg, QQWebhookConfig)
        self.assertIs(yaml_fn, parse_yaml_text)
        self.assertIs(qq_bot.config.parse_yaml_text, parse_yaml_text)
        self.assertTrue(callable(_extract_reply_to_id))
        self.assertTrue(callable(split_qq_message_chunks))
        self.assertTrue(callable(is_readable_document_attachment))
        self.assertTrue(callable(prefetch_exact_images))
        self.assertTrue(callable(prefetch_exact_files))
        self.assertIsNotNone(QQApiError)
        self.assertIsNotNone(QQRestClient)
        self.assertIsNotNone(QQWebSocketTransport)

        # 验证 config 子包化后 discover_bundled_skills_dir 准确命中仓库顶层 skills/
        bundled = discover_bundled_skills_dir()
        self.assertIsNotNone(bundled)
        assert bundled is not None
        self.assertEqual(bundled.resolve(), (ROOT / "skills").resolve())

        # 验证 _resolve_reply_text_block 使用传入 platform 而非硬编码 'qqbot'
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = load_config_from_dict(
                {
                    "data_dir": str(root / "data"),
                    "skills_dir": str(ROOT / "skills"),
                    "models": {"m": {"driver": "openai_chat", "model": "gpt-5.4", "api_key": "k"}},
                    "profiles": {"casual": {"model": "m"}},
                },
                base_dir=root,
            )
            orch = GroupChatOrchestrator(cfg)
            r1 = orch.history_store.record_inbound_message(
                platform="custom_qq_plat",
                group_id="grp_1",
                message_id="msg_origin_custom",
                content="自定义平台历史原文内容",
                sender_id="u_1",
                sender_name="王五",
            )
            r2 = orch.history_store.record_inbound_message(
                platform="custom_qq_plat",
                group_id="grp_1",
                message_id="msg_reply_custom",
                content="@Bot 回复上一条",
                sender_id="u_2",
                mentions_bot=True,
                reply_to_id="msg_origin_custom",
            )
            self.assertGreater(r2, r1)
            resolved_custom = orch._resolve_reply_text_block(
                "grp_1",
                "msg_origin_custom",
                r2,
                platform="custom_qq_plat",
            )
            self.assertIn("自定义平台历史原文内容", resolved_custom)
            self.assertIn("王五", resolved_custom)

    # ------------------------------------------------------------------
    # P1-2: Ed25519 Seed 派生、RFC 8032 向量、Webhook 配置校验与 doctor 传输感知预检
    # ------------------------------------------------------------------

    def test_ed25519_seed_derivation_rfc8032_vectors_config_and_doctor(self) -> None:
        # 1. 32 字节 Ed25519 Seed 循环派生
        self.assertEqual(derive_qq_ed25519_seed("abc"), (b"abc" * 11)[:32])
        self.assertEqual(len(derive_qq_ed25519_seed("DG5g3B4j9X2k")), 32)
        exact_32 = "0123456789abcdef0123456789abcdef"
        self.assertEqual(derive_qq_ed25519_seed(exact_32), exact_32.encode("utf-8"))
        long_40 = exact_32 + "EXTRA999"
        self.assertEqual(derive_qq_ed25519_seed(long_40), exact_32.encode("utf-8"))
        with self.assertRaises(ValueError):
            derive_qq_ed25519_seed("")

        # 2. RFC 8032 Section 7.1 标准测试向量 1 & 2 自检
        vec1_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        vec1_pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        vec1_sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        ref1 = _PurePythonRFC8032Ed25519(vec1_seed)
        self.assertEqual(ref1.public_key_bytes(), vec1_pub)
        self.assertEqual(ref1.sign(b""), vec1_sig)
        self.assertTrue(ref1.verify(vec1_sig, b""))
        self.assertFalse(ref1.verify(vec1_sig, b"x"))

        vec2_seed = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        vec2_pub = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        vec2_sig = bytes.fromhex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        )
        ref2 = _PurePythonRFC8032Ed25519(vec2_seed)
        self.assertEqual(ref2.public_key_bytes(), vec2_pub)
        self.assertEqual(ref2.sign(b"\x72"), vec2_sig)
        self.assertTrue(ref2.verify(vec2_sig, b"\x72"))

        # 3. 两者均未安装时抛出清晰安装提示 `pip install 'cryptography>=42.0.0'`
        with mock.patch.dict(
            sys.modules,
            {
                "cryptography": None,
                "cryptography.exceptions": None,
                "cryptography.hazmat": None,
                "cryptography.hazmat.primitives": None,
                "cryptography.hazmat.primitives.asymmetric": None,
                "cryptography.hazmat.primitives.asymmetric.ed25519": None,
                "cryptography.hazmat.primitives.serialization": None,
                "nacl": None,
                "nacl.exceptions": None,
                "nacl.signing": None,
            },
        ):
            with self.assertRaises(RuntimeError) as ctx_err:
                QQWebhookEd25519Crypto(vec1_seed)
            self.assertIn("pip install 'cryptography>=42.0.0'", str(ctx_err.exception))

        # 3b. 验证 PyNaCl 备选分支契约（当 cryptography 不可用但 nacl 可用时自动回退 nacl.signing.SigningKey）
        import types as _types

        class _FakeBadSigError(Exception):
            pass

        class _FakeVerifyKey:
            def __init__(self, impl: _PurePythonRFC8032Ed25519) -> None:
                self._impl = impl

            def __bytes__(self) -> bytes:
                return self._impl.public_key_bytes()

            def verify(self, message: bytes, signature: bytes) -> bytes:
                if not self._impl.verify(signature, message):
                    raise _FakeBadSigError("bad signature")
                return message

        class _FakeSignedMsg:
            def __init__(self, sig: bytes) -> None:
                self.signature = sig

        class _FakeSigningKey:
            def __init__(self, seed_bytes: bytes) -> None:
                self._impl = _PurePythonRFC8032Ed25519(seed_bytes)
                self.verify_key = _FakeVerifyKey(self._impl)

            def sign(self, message: bytes) -> _FakeSignedMsg:
                return _FakeSignedMsg(self._impl.sign(message))

        fake_nacl = _types.ModuleType("nacl")
        fake_nacl_exc = _types.ModuleType("nacl.exceptions")
        fake_nacl_exc.BadSignatureError = _FakeBadSigError  # type: ignore[attr-defined]
        fake_nacl_sig = _types.ModuleType("nacl.signing")
        fake_nacl_sig.SigningKey = _FakeSigningKey  # type: ignore[attr-defined]

        with mock.patch.dict(
            sys.modules,
            {
                "cryptography": None,
                "cryptography.exceptions": None,
                "cryptography.hazmat": None,
                "cryptography.hazmat.primitives": None,
                "cryptography.hazmat.primitives.asymmetric": None,
                "cryptography.hazmat.primitives.asymmetric.ed25519": None,
                "cryptography.hazmat.primitives.serialization": None,
                "nacl": fake_nacl,
                "nacl.exceptions": fake_nacl_exc,
                "nacl.signing": fake_nacl_sig,
            },
        ):
            nacl_crypto = QQWebhookEd25519Crypto.from_client_secret("TestPyNaClFallbackSecret")
            self.assertEqual(nacl_crypto.backend, "pynacl")
            sig_nacl = nacl_crypto.sign(b"hello_qq_webhook")
            self.assertTrue(nacl_crypto.verify(sig_nacl, b"hello_qq_webhook"))
            self.assertFalse(nacl_crypto.verify(sig_nacl, b"tampered_qq_webhook"))

        # 若环境安装了 cryptography 或 nacl，额外验证真实封装与 RFC 8032 向量逐字节一致
        if (
            importlib.util.find_spec("cryptography") is not None
            or importlib.util.find_spec("nacl") is not None
        ):
            real_crypto = QQWebhookEd25519Crypto(vec1_seed)
            self.assertEqual(real_crypto.public_key_bytes(), vec1_pub)
            self.assertEqual(real_crypto.sign(b""), vec1_sig)
            self.assertTrue(real_crypto.verify(vec1_sig, b""))
            self.assertFalse(real_crypto.verify(vec1_sig, b"tampered"))

        # 4. Webhook 未知键诊断、参数范围校验与 doctor 按 transport 检查依赖
        unknown = detect_unknown_bot_config_keys(
            {
                "timezone": "Asia/Shanghai",
                "qq": {
                    "transport": "webhook",
                    "webhook": {"port": 18760, "bad_webhook_key": True},
                },
                "models": {"m": {"driver": "openai_chat", "model": "gpt-5.4"}},
                "profiles": {"casual": {"model": "m"}},
            }
        )
        self.assertEqual(unknown, ["qq.webhook.bad_webhook_key"])

        for bad_qq in (
            {"transport": "long_polling"},
            {"transport": "webhook", "webhook": {"port": 70000}},
            {"transport": "webhook", "webhook": {"path": "qq/no_leading_slash"}},
            {"transport": "webhook", "webhook": {"max_body_bytes": 0}},
            {"transport": "webhook", "webhook": {"max_timestamp_skew_seconds": -5}},
        ):
            with self.assertRaises(ConfigError):
                load_config_from_dict(
                    {
                        "qq": bad_qq,
                        "models": {"m": {"driver": "openai_chat", "model": "gpt-5.4"}},
                        "profiles": {"casual": {"model": "m"}},
                    }
                )

        with tempfile.TemporaryDirectory() as td:
            wh_cfg = load_config_from_dict(
                {
                    "data_dir": str(Path(td) / "data"),
                    "skills_dir": str(ROOT / "skills"),
                    "timezone": "Asia/Shanghai",
                    "qq": {
                        "app_id": "1029384756",
                        "client_secret": "real_webhook_secret_key_01",
                        "transport": "webhook",
                        "webhook": {"host": "127.0.0.1", "port": 18760, "path": "/qq/webhook"},
                        "group_policy": "allowlist",
                        "allowed_groups": ["REAL_GROUP_OPENID_WH_1"],
                    },
                    "models": {
                        "main": {
                            "driver": "openai_chat",
                            "model": "gpt-5.4",
                            "api_key": "real_model_api_key_01",
                        }
                    },
                    "profiles": {"casual": {"model": "main"}},
                },
                base_dir=Path(td),
            )
            # Webhook 模式下即使未装 websockets，只要有 cryptography 即 ready_to_run=True
            rep_wh_ok = evaluate_doctor_report(
                wh_cfg,
                require_readiness=True,
                pkg_overrides={"websockets": False, "cryptography": True, "nacl": False},
            )
            self.assertTrue(rep_wh_ok["ok"])
            self.assertTrue(rep_wh_ok["ready_to_run"])
            self.assertEqual(rep_wh_ok["qq_transport"], "webhook")
            self.assertEqual(rep_wh_ok["missing_required_packages"], [])

            # Webhook 模式下 cryptography 与 nacl 均缺失时准确告警 cryptography
            rep_wh_missing = evaluate_doctor_report(
                wh_cfg,
                require_readiness=True,
                pkg_overrides={"websockets": True, "cryptography": False, "nacl": False},
            )
            self.assertFalse(rep_wh_missing["ok"])
            self.assertFalse(rep_wh_missing["ready_to_run"])
            self.assertEqual(rep_wh_missing["missing_required_packages"], ["cryptography"])

    # ------------------------------------------------------------------
    # P1-2: Webhook HTTP/1.1 端到端协议测试（OP=13 / OP=0 / OP=12 / chunked / 401 / 404 / 405 / 413 / 零泄漏）
    # ------------------------------------------------------------------

    async def test_webhook_server_op13_op0_async_ack_chunked_limits_and_zero_leak(self) -> None:
        client_secret = "WebhookTopSecretValue_2026_NoLeak"
        seed = derive_qq_ed25519_seed(client_secret)
        ref_crypto = _PurePythonRFC8032Ed25519(seed)

        has_real_crypto = (
            importlib.util.find_spec("cryptography") is not None
            or importlib.util.find_spec("nacl") is not None
        )
        # 若环境装有 cryptography，则不注入 crypto 参数以额外覆盖真库端到端路径；否则注入 RFC 8032 纯标准库实现
        injected_crypto = None if has_real_crypto else ref_crypto

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            now = [1_780_000_000.0]
            outbound_calls: List[Tuple[str, Dict[str, Any]]] = []
            outbound_ready = asyncio.Event()

            async def fake_http(
                method: str, url: str, headers: Dict[str, str], body: Optional[Dict[str, Any]]
            ) -> Tuple[int, Any]:
                if url.endswith("/getAppAccessToken"):
                    return 200, {"access_token": "tok_wh", "expires_in": 7200}
                if body is not None:
                    outbound_calls.append((url, dict(body)))
                    outbound_ready.set()
                return 200, {"id": f"wh_out_{len(outbound_calls)}"}

            async def slow_llm(_req: LLMRequest) -> LLMResponse:
                await asyncio.sleep(0.25)
                return LLMResponse(text="Webhook 异步推理回复完成")

            cfg = load_config_from_dict(
                {
                    "data_dir": str(root / "data"),
                    "skills_dir": str(ROOT / "skills"),
                    "qq": {
                        "app_id": "app_wh_1",
                        "client_secret": client_secret,
                        "transport": "webhook",
                        "webhook": {
                            "host": "127.0.0.1",
                            "port": 0,
                            "path": "/qq/webhook",
                            "max_body_bytes": 4096,
                            "verify_signature": True,
                            "max_timestamp_skew_seconds": 300,
                        },
                        "group_policy": "open",
                        "debounce_seconds": 0.0,
                    },
                    "models": {"main": {"driver": "openai_chat", "model": "gpt-5.4", "api_key": "k"}},
                    "profiles": {"casual": {"model": "main"}},
                },
                base_dir=root,
            )

            store = GroupHistoryStore(cfg.history_db_path)
            gw = QQOfficialGateway(
                cfg.qq,
                store,
                http_requester=fake_http,
                webhook_crypto=injected_crypto,
                clock=lambda: now[0],
            )
            gw.bot_id = "BOT_WH_99"
            gw.bot_ids.add("BOT_WH_99")

            dreg = DriverRegistry()
            dreg.set_instance("main", _CallbackDriver(slow_llm))
            orch = GroupChatOrchestrator(
                cfg,
                gateway=gw,
                history_store=store,
                driver_registry=dreg,
                clock=lambda: now[0],
            )

            capture = _LogCaptureHandler()
            gw_root_logger = logging.getLogger("qq_bot.gateway")
            old_lvl = gw_root_logger.level
            gw_root_logger.setLevel(logging.DEBUG)
            gw_root_logger.addHandler(capture)

            serve_task = asyncio.create_task(gw.run_forever())
            try:
                for _ in range(50):
                    if gw.webhook_port > 0:
                        break
                    await asyncio.sleep(0.01)
                port = gw.webhook_port
                self.assertGreater(port, 0)

                def _sign_headers(ts_val: int, raw: bytes) -> Dict[str, str]:
                    ts_s = str(ts_val)
                    sig_hex = ref_crypto.sign(ts_s.encode("utf-8") + raw).hex()
                    return {
                        "Content-Type": "application/json",
                        "X-Signature-Timestamp": ts_s,
                        "X-Signature-Ed25519": sig_hex,
                    }

                # 1) 错误路径 -> 404；错误方法 -> 405
                st_404, _, _ = await _raw_tcp_http_request(
                    "127.0.0.1", port, method="POST", target="/other/path", raw_body=b"{}"
                )
                self.assertEqual(st_404, 404)

                st_405, hdr_405, _ = await _raw_tcp_http_request(
                    "127.0.0.1", port, method="GET", target="/qq/webhook"
                )
                self.assertEqual(st_405, 405)
                self.assertEqual(hdr_405.get("allow"), "POST")

                # 2) 超过 max_body_bytes (4096) -> 413（覆盖 Content-Length 与 chunked）
                big_raw = b'{"op":0,"d":"' + (b"A" * 5000) + b'"}'
                st_413_cl, _, _ = await _raw_tcp_http_request(
                    "127.0.0.1", port, method="POST", target="/qq/webhook", raw_body=big_raw
                )
                self.assertEqual(st_413_cl, 413)

                st_413_ch, _, _ = await _raw_tcp_http_request(
                    "127.0.0.1",
                    port,
                    method="POST",
                    target="/qq/webhook",
                    chunked_pieces=[b"X" * 2500, b"Y" * 2500],
                )
                self.assertEqual(st_413_ch, 413)

                # 3) OP=13 回调地址验证（带签名头 & 无签名头 & 伪造签名头）
                op13_raw = json.dumps(
                    {
                        "op": OP_CALLBACK_VALIDATION,
                        "d": {
                            "plain_token": "Arq0D5A61EgUu4Ox",
                            "event_ts": "1780000000",
                        },
                    }
                ).encode("utf-8")
                st_13_ok, _, body_13_ok = await _raw_tcp_http_request(
                    "127.0.0.1",
                    port,
                    method="POST",
                    target="/qq/webhook",
                    headers=_sign_headers(int(now[0]), op13_raw),
                    raw_body=op13_raw,
                )
                self.assertEqual(st_13_ok, 200)
                resp_13 = json.loads(body_13_ok.decode("utf-8"))
                self.assertEqual(resp_13["plain_token"], "Arq0D5A61EgUu4Ox")
                self.assertTrue(
                    ref_crypto.verify(
                        bytes.fromhex(resp_13["signature"]),
                        b"1780000000Arq0D5A61EgUu4Ox",
                    )
                )

                # 附带伪造签名头的 OP=13 必须返回 401
                bad_hdrs_13 = _sign_headers(int(now[0]), op13_raw)
                bad_hdrs_13["X-Signature-Ed25519"] = "00" * 64
                st_13_bad, _, _ = await _raw_tcp_http_request(
                    "127.0.0.1",
                    port,
                    method="POST",
                    target="/qq/webhook",
                    headers=bad_hdrs_13,
                    raw_body=op13_raw,
                )
                self.assertEqual(st_13_bad, 401)

                # 防签名预言机（Signing Oracle）攻击：试图借未签名 OP=13 对伪造 JSON 载荷签名必须直接拒绝 400
                oracle_raw = json.dumps(
                    {
                        "op": OP_CALLBACK_VALIDATION,
                        "d": {
                            "plain_token": '{"op":0,"t":"GROUP_AT_MESSAGE_CREATE","d":{}}',
                            "event_ts": str(int(now[0])),
                        },
                    }
                ).encode("utf-8")
                st_13_oracle, _, _ = await _raw_tcp_http_request(
                    "127.0.0.1",
                    port,
                    method="POST",
                    target="/qq/webhook",
                    raw_body=oracle_raw,
                )
                self.assertEqual(st_13_oracle, 400)

                # 4) OP=0 缺签名头、篡改原始字节流（多一个空格）或时间戳超窗 -> 401
                op0_dict = {
                    "op": OP_DISPATCH,
                    "s": 101,
                    "t": "GROUP_AT_MESSAGE_CREATE",
                    "d": {
                        "id": "wh_msg_1",
                        "group_openid": "grp_wh_1",
                        "content": "<@!BOT_WH_99> 帮我看下回调状态 BODY_RAW_SECRET_PAYLOAD_999",
                        "mentions": [{"id": "BOT_WH_99", "username": "QQBot", "is_you": True}],
                        "author": {"member_openid": "u_wh_1", "username": "测试员"},
                        "message_scene": {
                            "ext": [
                                "ref_idx=REFIDX_WH_1",
                                "auth_token=WH_PRIVATE_MEDIA_AUTH_TOKEN_888",
                            ]
                        },
                    },
                }
                # 特意构造带自定义空白的原始 JSON 字节流，验证服务端绝不先反序列化再验签
                op0_raw = (
                    b'{\n  "op": 0,  "s": 101,\n  "t": '
                    + json.dumps(op0_dict["t"]).encode("utf-8")
                    + b',\n  "d": '
                    + json.dumps(op0_dict["d"], ensure_ascii=False).encode("utf-8")
                    + b"\n}"
                )

                st_no_sig, _, _ = await _raw_tcp_http_request(
                    "127.0.0.1", port, method="POST", target="/qq/webhook", raw_body=op0_raw
                )
                self.assertEqual(st_no_sig, 401)

                # 仅在末尾追加一个换行符（JSON 语义完全相同，但原始字节不同）必须验签失败 401
                st_tampered, _, _ = await _raw_tcp_http_request(
                    "127.0.0.1",
                    port,
                    method="POST",
                    target="/qq/webhook",
                    headers=_sign_headers(int(now[0]), op0_raw),
                    raw_body=op0_raw + b"\n",
                )
                self.assertEqual(st_tampered, 401)

                # 时间戳偏差 600s > max_timestamp_skew_seconds(300s) -> 401 防重放拦截
                st_skew, _, _ = await _raw_tcp_http_request(
                    "127.0.0.1",
                    port,
                    method="POST",
                    target="/qq/webhook",
                    headers=_sign_headers(int(now[0]) - 600, op0_raw),
                    raw_body=op0_raw,
                )
                self.assertEqual(st_skew, 401)

                # 5) 合法签名的 OP=0（使用 Transfer-Encoding: chunked 分两片投递）：
                #    慢模型推理耗时 0.25s，但 HTTP 回调必须立即（< 0.15s）返回 200 {"op": 12}！
                t_req_start = time.perf_counter()
                mid_split = len(op0_raw) // 2
                st_op0, _, body_op0 = await _raw_tcp_http_request(
                    "127.0.0.1",
                    port,
                    method="POST",
                    target="/qq/webhook",
                    headers=_sign_headers(int(now[0]), op0_raw),
                    chunked_pieces=[op0_raw[:mid_split], op0_raw[mid_split:]],
                )
                ack_elapsed = time.perf_counter() - t_req_start
                self.assertEqual(st_op0, 200)
                self.assertEqual(json.loads(body_op0.decode("utf-8")), {"op": OP_HTTP_CALLBACK_ACK})
                self.assertLess(ack_elapsed, 0.20)
                self.assertEqual(gw.last_seq, 101)

                # 后台异步推理完成后正常外发回复
                await asyncio.wait_for(outbound_ready.wait(), timeout=3.0)
                self.assertEqual(len(outbound_calls), 1)
                self.assertIn("Webhook 异步推理回复完成", str(outbound_calls[0][1]))

                # 6) 零敏感信息日志审计：日志中绝不出现 client_secret、原始正文机密词或 auth_token
                all_logs = "\n".join(capture.messages)
                self.assertNotIn(client_secret, all_logs)
                self.assertNotIn("BODY_RAW_SECRET_PAYLOAD_999", all_logs)
                self.assertNotIn("WH_PRIVATE_MEDIA_AUTH_TOKEN_888", all_logs)
            finally:
                gw_root_logger.removeHandler(capture)
                gw_root_logger.setLevel(old_lvl)
                t_stop = time.perf_counter()
                gw.stop()
                await asyncio.wait_for(serve_task, timeout=1.0)
                self.assertLess(time.perf_counter() - t_stop, 0.5)
                await orch.shutdown()

    # ------------------------------------------------------------------
    # P1-3.1: gateway.stop() 立即唤醒阻塞在永不返回 recv() 中的空闲 WS 连接 (< 0.5s)
    # ------------------------------------------------------------------

    async def test_ws_stop_immediately_wakes_idle_blocked_connection(self) -> None:
        class _IdleBlockingWS:
            def __init__(self) -> None:
                self._hello_sent = False
                self.blocked_in_recv = asyncio.Event()
                self.closed = False
                self.sent: List[str] = []

            async def __aenter__(self) -> "_IdleBlockingWS":
                return self

            async def __aexit__(self, *args: Any) -> None:
                return None

            async def recv(self) -> str:
                if not self._hello_sent:
                    self._hello_sent = True
                    return json.dumps({"op": OP_HELLO, "d": {"heartbeat_interval": 45000}})
                self.blocked_in_recv.set()
                # 模拟空闲群长连接永久阻塞等待下一帧
                await asyncio.Future()
                return ""

            async def send(self, data: str) -> None:
                self.sent.append(data)

            async def close(self) -> None:
                self.closed = True

        with tempfile.TemporaryDirectory() as td:
            store = GroupHistoryStore(Path(td) / "gh.sqlite3")
            idle_ws = _IdleBlockingWS()

            async def fake_http(
                method: str, url: str, headers: Dict[str, str], body: Optional[Dict[str, Any]]
            ) -> Tuple[int, Any]:
                if url.endswith("/getAppAccessToken"):
                    return 200, {"access_token": "tok_idle", "expires_in": 7200}
                if url.endswith("/gateway"):
                    return 200, {"url": "wss://api.sgroup.qq.com/websocket"}
                return 200, {}

            gw = QQOfficialGateway(
                QQGatewayConfig(app_id="app_ws", client_secret="sec_ws"),
                store,
                http_requester=fake_http,
                ws_connector=lambda _url: idle_ws,
            )
            run_task = asyncio.create_task(gw.run_forever())
            await asyncio.wait_for(idle_ws.blocked_in_recv.wait(), timeout=2.0)

            t0 = time.perf_counter()
            gw.stop()
            await asyncio.wait_for(run_task, timeout=0.5)
            elapsed = time.perf_counter() - t0
            self.assertLess(elapsed, 0.5)
            self.assertTrue(idle_ws.closed)

    # ------------------------------------------------------------------
    # P1-3.2: debounce_seconds=0 下 A 群被慢 LLM 阻塞期间，通过 WS 收到 B 群消息立即并发完成回复
    # ------------------------------------------------------------------

    async def test_ws_multigroup_concurrency_without_head_of_line_blocking(self) -> None:
        class _StreamingWS:
            def __init__(self) -> None:
                self.queue: "asyncio.Queue[Optional[Dict[str, Any]]]" = asyncio.Queue()
                self.sent: List[Dict[str, Any]] = []

            async def recv(self) -> Optional[str]:
                item = await self.queue.get()
                return None if item is None else json.dumps(item)

            async def send(self, data: str) -> None:
                self.sent.append(json.loads(data))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = load_config_from_dict(
                {
                    "data_dir": str(root / "data"),
                    "skills_dir": str(ROOT / "skills"),
                    "qq": {
                        "app_id": "app_conc",
                        "client_secret": "sec_conc",
                        "group_policy": "open",
                        "debounce_seconds": 0.0,
                    },
                    "models": {"main": {"driver": "openai_chat", "model": "gpt-5.4", "api_key": "k"}},
                    "profiles": {"casual": {"model": "main"}},
                },
                base_dir=root,
            )

            group_a_entered_llm = asyncio.Event()
            release_group_a = asyncio.Event()
            group_a_replied = asyncio.Event()
            group_b_replied = asyncio.Event()
            sent_by_group: Dict[str, List[str]] = {}

            async def fake_http(
                method: str, url: str, headers: Dict[str, str], body: Optional[Dict[str, Any]]
            ) -> Tuple[int, Any]:
                if url.endswith("/getAppAccessToken"):
                    return 200, {"access_token": "tok_conc", "expires_in": 7200}
                if body is not None and "/v2/groups/" in url:
                    gid = url.split("/v2/groups/")[1].split("/")[0]
                    txt = (
                        body["markdown"]["content"]
                        if body.get("msg_type") == 2
                        else str(body.get("content") or "")
                    )
                    sent_by_group.setdefault(gid, []).append(txt)
                    if gid == "grp_a":
                        group_a_replied.set()
                    elif gid == "grp_b":
                        group_b_replied.set()
                return 200, {"id": "out_msg"}

            async def driver_fn(req: LLMRequest) -> LLMResponse:
                prompt = str(req.messages[-1]["content"])
                if "SLOW_GROUP_A" in prompt:
                    group_a_entered_llm.set()
                    await release_group_a.wait()
                    return LLMResponse(text="A群慢回复完成")
                return LLMResponse(text="B群即时回复完成")

            store = GroupHistoryStore(cfg.history_db_path)
            gw = QQOfficialGateway(cfg.qq, store, http_requester=fake_http)
            dreg = DriverRegistry()
            dreg.set_instance("main", _CallbackDriver(driver_fn))
            orch = GroupChatOrchestrator(
                cfg,
                gateway=gw,
                history_store=store,
                driver_registry=dreg,
            )

            ws = _StreamingWS()
            await ws.queue.put({"op": OP_HELLO, "d": {"heartbeat_interval": 60000}})
            await ws.queue.put(
                {
                    "op": OP_DISPATCH,
                    "s": 1,
                    "t": "READY",
                    "d": {
                        "session_id": "sess_conc",
                        "user": {"id": "app_conc", "member_openid": "BOT_CONC", "username": "Bot"},
                    },
                }
            )
            serve_task = asyncio.create_task(gw._serve_ws_connection(ws))
            try:
                # 1) 投递 A 群慢消息并确认已进入慢 LLM 等待
                await ws.queue.put(
                    {
                        "op": OP_DISPATCH,
                        "s": 2,
                        "t": "GROUP_AT_MESSAGE_CREATE",
                        "d": {
                            "id": "msg_a1",
                            "group_openid": "grp_a",
                            "content": "<@!BOT_CONC> SLOW_GROUP_A",
                            "mentions": [{"id": "BOT_CONC", "is_you": True}],
                            "author": {"member_openid": "u_a", "username": "Alice"},
                        },
                    }
                )
                await asyncio.wait_for(group_a_entered_llm.wait(), timeout=2.0)
                self.assertFalse(release_group_a.is_set())

                # 2) A 群仍处于阻塞状态时，投递 B 群消息 -> B 群必须不被阻塞立即完成回复！
                await ws.queue.put(
                    {
                        "op": OP_DISPATCH,
                        "s": 3,
                        "t": "GROUP_AT_MESSAGE_CREATE",
                        "d": {
                            "id": "msg_b1",
                            "group_openid": "grp_b",
                            "content": "<@!BOT_CONC> FAST_GROUP_B",
                            "mentions": [{"id": "BOT_CONC", "is_you": True}],
                            "author": {"member_openid": "u_b", "username": "Bob"},
                        },
                    }
                )
                await asyncio.wait_for(group_b_replied.wait(), timeout=2.0)
                self.assertEqual(sent_by_group.get("grp_b"), ["B群即时回复完成"])
                self.assertNotIn("grp_a", sent_by_group)  # A 群此时仍在等待

                # 3) 放行 A 群，显式等待 A 群回复完成，再优雅停止并回收 WS 派发任务
                release_group_a.set()
                await asyncio.wait_for(group_a_replied.wait(), timeout=2.0)
                gw.stop()
                await ws.queue.put(None)
                await asyncio.wait_for(serve_task, timeout=2.0)
                self.assertEqual(sent_by_group.get("grp_a"), ["A群慢回复完成"])
            finally:
                release_group_a.set()
                gw.stop()
                if not serve_task.done():
                    await asyncio.wait_for(serve_task, timeout=1.0)
                await orch.shutdown()

    # ------------------------------------------------------------------
    # P1-3.3: 定时任务显式 IANA 时区（Asia/Shanghai vs UTC）与闰日（0 9 29 2 *）修复
    # ------------------------------------------------------------------

    def test_cron_explicit_iana_timezone_and_leap_day_2028_and_2104(self) -> None:
        # 1. BotConfig 校验非法 IANA 时区名报错，合法时区通过
        for bad_tz in ("Mars/Olympus", "Invalid/ZoneName", "/etc/localtime", "../UTC"):
            with self.assertRaises(ConfigError):
                load_config_from_dict(
                    {
                        "timezone": bad_tz,
                        "models": {"m": {"driver": "openai_chat", "model": "gpt-5.4"}},
                        "profiles": {"casual": {"model": "m"}},
                    }
                )

        # 2. 闰日 Cron: 从 2025 年计算 `0 9 29 2 *` 精确落到 2028-02-29 09:00:00
        start_2025 = datetime(2025, 3, 1, 0, 0, 0, tzinfo=timezone.utc).timestamp()
        leap_2028_sh = compute_next_cron_timestamp(
            "0 9 29 2 *",
            after_ts=start_2025,
            tz="Asia/Shanghai",
        )
        dt_2028_sh = datetime.fromtimestamp(leap_2028_sh, tz=timezone.utc)
        # Asia/Shanghai 2028-02-29 09:00:00+08:00 == 2028-02-29 01:00:00 UTC
        self.assertEqual(dt_2028_sh, datetime(2028, 2, 29, 1, 0, 0, tzinfo=timezone.utc))

        # 跨整百年（2100 非闰年，最大 8 年间隔：2096-03-01 -> 2104-02-29）同样精确命中
        start_2096 = datetime(2096, 3, 1, 0, 0, 0, tzinfo=timezone.utc).timestamp()
        leap_2104_utc = compute_next_cron_timestamp(
            "0 9 29 2 *",
            after_ts=start_2096,
            tz="UTC",
        )
        self.assertEqual(
            datetime.fromtimestamp(leap_2104_utc, tz=timezone.utc),
            datetime(2104, 2, 29, 9, 0, 0, tzinfo=timezone.utc),
        )

        # 永不可能存在的日期（2 月 31 日）正常抛出 ValueError
        with self.assertRaises(ValueError):
            compute_next_cron_timestamp("0 9 31 2 *", after_ts=start_2025, tz="UTC")

        # 3. 显式 IANA 时区对比：同一时刻起算 `0 9 * * *`，Asia/Shanghai 与 UTC 相差精确 8 小时
        base_ts = datetime(2026, 6, 15, 0, 0, 0, tzinfo=timezone.utc).timestamp()
        next_sh = compute_next_cron_timestamp("0 9 * * *", after_ts=base_ts, tz="Asia/Shanghai")
        next_utc = compute_next_cron_timestamp("0 9 * * *", after_ts=base_ts, tz="UTC")
        self.assertEqual(next_utc - next_sh, 8 * 3600)

        # 无时区后缀的 once ISO 时间同样遵循显式 tz
        once_sh = parse_once_timestamp("2026-06-15T09:00:00", now=base_ts, tz="Asia/Shanghai")
        once_utc = parse_once_timestamp("2026-06-15T09:00:00", now=base_ts, tz="UTC")
        self.assertEqual(once_utc - once_sh, 8 * 3600)

        with tempfile.TemporaryDirectory() as td:
            sched = CronScheduler(
                Path(td) / "cron.sqlite3",
                clock=lambda: start_2025,
                timezone="Asia/Shanghai",
            )
            job = sched.create_job(
                group_id="grp_tz",
                creator_id="u_1",
                name="闰日纪念提醒",
                kind="cron",
                schedule_expr="0 9 29 2 *",
                message="四年一遇的 2 月 29 日！",
            )
            self.assertEqual(job["next_run_at"], "2028-02-29T09:00:00+08:00")

    # ------------------------------------------------------------------
    # P1-4: 内置 LLM 引擎短期会话与 /model 覆盖跨重启原子持久化 + 隐私防膨胀脱敏 + /reset 清除
    # ------------------------------------------------------------------

    async def test_builtin_session_and_model_override_persistence_across_restart(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            now = [1_775_000_000.0]

            def _make_cfg() -> Any:
                return load_config_from_dict(
                    {
                        "data_dir": str(root / "data"),
                        "skills_dir": str(ROOT / "skills"),
                        "timezone": "Asia/Shanghai",
                        "qq": {
                            "app_id": "app_p14",
                            "client_secret": "sec_p14",
                            "group_policy": "allowlist",
                            "allowed_groups": ["grp_work"],
                            "admin_users": ["u_admin"],
                            "debounce_seconds": 0.0,
                        },
                        "models": {
                            "main_work": {
                                "driver": "openai_chat",
                                "model": "gpt-5.4",
                                "api_key": "k1",
                                "capabilities": {"vision": True},
                            },
                            "fast_util": {
                                "driver": "openai_chat",
                                "model": "gpt-5-mini",
                                "api_key": "k2",
                                "capabilities": {"vision": False},
                            },
                        },
                        "profiles": {
                            "work": {
                                "backend": "builtin",
                                "model": "main_work",
                                "summary_model": "fast_util",
                            }
                        },
                        "default_profile": "work",
                        "groups": {"grp_work": {"profile": "work"}},
                    },
                    base_dir=root,
                )

            async def fake_http(
                method: str, url: str, headers: Dict[str, str], body: Optional[Dict[str, Any]]
            ) -> Tuple[int, Any]:
                if url.endswith("/getAppAccessToken"):
                    return 200, {"access_token": "tok_p14", "expires_in": 7200}
                return 200, {"id": "out_p14"}

            def fake_media_fetcher(_url: str, _hdrs: dict, _limit: int) -> FetchedMedia:
                return FetchedMedia(
                    data=b"\x89PNG\r\n\x1a\n" + (b"PIXEL_DATA_BLOCK_" * 64),
                    content_type="image/png",
                )

            # ---- 实例 1：完成第 1 轮带图片与个人偏好的对话，并执行 `/model fast_util` 切换 ----
            cfg1 = _make_cfg()
            dreg1 = DriverRegistry()
            main_drv1 = _CallbackDriver(
                lambda r: LLMResponse(text=f"[{r.model}] 已记住架构代号 ORBIT-742 与架构图")
            )
            fast_drv1 = _CallbackDriver(lambda r: LLMResponse(text=f"[{r.model}] fast1"))
            dreg1.set_instance("main_work", main_drv1)
            dreg1.set_instance("fast_util", fast_drv1)

            orch1 = GroupChatOrchestrator(
                cfg1,
                driver_registry=dreg1,
                media_fetcher=fake_media_fetcher,
                clock=lambda: now[0],
            )
            orch1.media_store.dns_resolver = lambda _h: ["93.184.216.34"]
            orch1.gateway = QQOfficialGateway(
                cfg1.qq, orch1.history_store, http_requester=fake_http, clock=lambda: now[0]
            )

            # 给 Alice 写入个人偏好，验证其本轮生效但绝不污染落盘的 builtin_sessions.json
            orch1.memory_store.add_entry(
                target="user",
                key="u_alice",
                content="ALICE_ONLY_SECRET_PREF: 回复末尾附上喵喵",
            )

            await orch1.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_AT_MESSAGE_CREATE",
                    group_id="grp_work",
                    message_id="m_turn1",
                    sender_id="u_alice",
                    sender_name="Alice",
                    content="@Bot 请记住架构代号 ORBIT-742 并分析这张附图",
                    clean_text="请记住架构代号 ORBIT-742 并分析这张附图",
                    mentions_bot=True,
                    sent_at=now[0],
                    private_attachments=[
                        AttachmentMeta(
                            filename="arch.png",
                            content_type="image/png",
                            size_bytes=512,
                            download_url="https://cdn.example.com/arch.png",
                        )
                    ],
                )
            )
            self.assertEqual(len(main_drv1.requests), 1)
            sess_id_1 = orch1._sessions["grp_work"].session_id

            # 管理员切换模型为 fast_util
            now[0] += 10.0
            await orch1.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_AT_MESSAGE_CREATE",
                    group_id="grp_work",
                    message_id="m_switch_model",
                    sender_id="u_admin",
                    sender_name="Admin",
                    content="@Bot /model fast_util",
                    clean_text="/model fast_util",
                    mentions_bot=True,
                    sent_at=now[0],
                )
            )
            await orch1.shutdown()

            # 直接检查落盘的 builtin_sessions.json：无 Base64 图片膨胀、无 <user_memory> 泄漏
            sess_file = cfg1.builtin_sessions_path
            self.assertTrue(sess_file.is_file())
            raw_disk_text = sess_file.read_text(encoding="utf-8")
            self.assertNotIn("data:image", raw_disk_text)
            self.assertNotIn(";base64,", raw_disk_text)
            self.assertIn(IMAGE_PLACEHOLDER_TEXT, raw_disk_text)
            self.assertNotIn("<user_memory>", raw_disk_text)
            self.assertNotIn("ALICE_ONLY_SECRET_PREF", raw_disk_text)
            disk_json = json.loads(raw_disk_text)
            self.assertEqual(disk_json["groups"]["grp_work"]["model_override"], "fast_util")
            self.assertEqual(disk_json["groups"]["grp_work"]["session_id"], sess_id_1)

            # ---- 实例 2：模拟进程重启，指向同一 data_dir，Bob 发起第 2 轮对话 ----
            now[0] += 30.0
            cfg2 = _make_cfg()
            dreg2 = DriverRegistry()
            main_drv2 = _CallbackDriver(lambda _r: LLMResponse(text="不应走 main_work"))
            fast_drv2 = _CallbackDriver(
                lambda r: LLMResponse(text=f"[{r.model}] 承接上文：架构代号是 ORBIT-742")
            )
            dreg2.set_instance("main_work", main_drv2)
            dreg2.set_instance("fast_util", fast_drv2)

            orch2 = GroupChatOrchestrator(
                cfg2,
                driver_registry=dreg2,
                clock=lambda: now[0],
            )
            orch2.gateway = QQOfficialGateway(
                cfg2.qq, orch2.history_store, http_requester=fake_http, clock=lambda: now[0]
            )
            try:
                self.assertEqual(
                    orch2.resolve_effective_model_key("grp_work", cfg2.profiles["work"]),
                    ("fast_util", True),
                )
                self.assertIn("grp_work", orch2._sessions)
                self.assertEqual(orch2._sessions["grp_work"].session_id, sess_id_1)

                await orch2.handle_inbound_event(
                    InboundGroupEvent(
                        event_type="GROUP_AT_MESSAGE_CREATE",
                        group_id="grp_work",
                        message_id="m_turn2",
                        sender_id="u_bob",
                        sender_name="Bob",
                        content="@Bot 刚才架构代号是什么？",
                        clean_text="刚才架构代号是什么？",
                        mentions_bot=True,
                        sent_at=now[0],
                    )
                )
                # 第 2 轮必须走恢复的 fast_util 模型，且上下文包含第 1 轮对话但绝不含 Alice 的 <user_memory>
                self.assertEqual(len(main_drv2.requests), 0)
                self.assertEqual(len(fast_drv2.requests), 1)
                req2_dump = json.dumps(fast_drv2.requests[0].messages, ensure_ascii=False)
                self.assertIn("ORBIT-742", req2_dump)
                self.assertIn(IMAGE_PLACEHOLDER_TEXT, req2_dump)
                self.assertNotIn("ALICE_ONLY_SECRET_PREF", req2_dump)
                self.assertNotIn("<user_memory>", req2_dump)

                # 执行 `/reset` 后，内存会话与 builtin_sessions.json 中的该群记录必须同步清除
                now[0] += 10.0
                await orch2.handle_inbound_event(
                    InboundGroupEvent(
                        event_type="GROUP_AT_MESSAGE_CREATE",
                        group_id="grp_work",
                        message_id="m_reset",
                        sender_id="u_bob",
                        sender_name="Bob",
                        content="@Bot /reset",
                        clean_text="/reset",
                        mentions_bot=True,
                        sent_at=now[0],
                    )
                )
                self.assertNotIn("grp_work", orch2._sessions)
                after_reset_json = json.loads(sess_file.read_text(encoding="utf-8"))
                self.assertNotIn("grp_work", after_reset_json["groups"])
            finally:
                await orch2.shutdown()

            # ---- 启动自净校验：超时会话自动跳过 + 已移除的模型覆盖自动忽略 ----
            store_check = SessionPersistenceStore(root / "expiry_test.json", clock=lambda: now[0])
            store_check.save_group(
                "grp_expired",
                session=GroupSessionState(
                    session_id="sess_old",
                    transcript=[{"role": "user", "content": "old"}],
                ),
                model_override="fast_util",
            )
            store_check.save_group(
                "grp_removed_model",
                session=GroupSessionState(
                    session_id="sess_fresh",
                    transcript=sanitize_transcript_for_persistence(
                        [{"role": "user", "content": "fresh"}]
                    ),
                ),
                model_override="deleted_model_xyz",
            )
            # 拨慢 grp_expired 的 updated_at 使其超过 12 小时
            raw_exp = json.loads((root / "expiry_test.json").read_text(encoding="utf-8"))
            raw_exp["groups"]["grp_expired"]["updated_at"] = now[0] - 13 * 3600
            (root / "expiry_test.json").write_text(json.dumps(raw_exp), encoding="utf-8")

            loaded_sess, loaded_ov = store_check.load_active(
                session_idle_hours=12.0,
                valid_models={"main_work", "fast_util"},
            )
            self.assertNotIn("grp_expired", loaded_sess)
            self.assertNotIn("grp_expired", loaded_ov)
            self.assertIn("grp_removed_model", loaded_sess)
            self.assertNotIn("grp_removed_model", loaded_ov)

    # ------------------------------------------------------------------
    # CLI MCP web_fetch 补齐 + 代理透传 + 只读权限拒绝后不再误报空回复故障
    # ------------------------------------------------------------------

    async def test_cli_qq_mcp_web_fetch_ssrf_proxy_and_denied_tool_empty_reply(self) -> None:
        from qq_bot.backends.acp_client import ACPClient
        from qq_bot.backends.qq_mcp_server import DEFAULT_CASUAL_MCP_TOOLS, QQBotMCPServer
        from qq_bot.backends.session_pool import ACPSessionPool
        from qq_bot.config import CLIAgentConfig

        self.assertIn("web_fetch", DEFAULT_CASUAL_MCP_TOOLS)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx_file = root / "turn_ctx.json"
            ctx_file.write_text(
                json.dumps({"group_id": "grp_1", "sender_id": "u_1", "trigger_row_id": 1}),
                encoding="utf-8",
            )

            async def fake_web_get(url: str, headers: Optional[Dict[str, str]] = None, *, timeout: float = 10.0):
                _ = timeout, headers
                return (
                    200,
                    {"content-type": "text/html; charset=utf-8"},
                    b"<html><head><title>qq-agent-runtime</title></head><body><h1>Official QQ Bot v2</h1></body></html>",
                )

            mcp_srv = QQBotMCPServer(
                data_dir=root / "data",
                skills_dir=ROOT / "skills",
                staging_dir=root / "staging",
                group_id="grp_1",
                profile_name="casual",
                allowed_tools=["qq_history", "web_fetch"],
                turn_context_file=ctx_file,
                dns_resolver=lambda host: ["93.184.216.34"] if host == "github.com" else ["127.0.0.1"],
                web_http_getter=fake_web_get,
            )

            # 1) tools/list 包含 web_fetch
            list_resp = await mcp_srv.handle_rpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
            assert list_resp is not None
            names = {t["name"] for t in list_resp["result"]["tools"]}
            self.assertIn("web_fetch", names)

            # 2) 公网 URL 正常抓取
            ok_resp = await mcp_srv.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "web_fetch", "arguments": {"url": "https://github.com/FinFanFin/qq-agent-runtime"}},
                }
            )
            assert ok_resp is not None
            self.assertFalse(ok_resp["result"].get("isError"))
            ok_text = ok_resp["result"]["content"][0]["text"]
            self.assertIn("Official QQ Bot v2", ok_text)

            # 3) 内网回环 URL 被 SSRF 严格拦截
            ssrf_resp = await mcp_srv.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "web_fetch", "arguments": {"url": "http://127.0.0.1:18766/health"}},
                }
            )
            assert ssrf_resp is not None
            self.assertTrue(ssrf_resp["result"].get("isError"))
            self.assertIn("SSRF", ssrf_resp["result"]["content"][0]["text"])

            # 4) ACPSessionPool 透传 proxy_url 并在 NO_PROXY 中直连 .qq.com 与回环
            agent_cfg = CLIAgentConfig(
                name="agy_casual",
                mode="local_acp",
                command=sys.executable,
                cwd=str(root / "ws"),
                proxy_url="http://127.0.0.1:7897",
                no_proxy="127.0.0.1,localhost",
                qq_mcp_enabled=True,
                qq_mcp_data_dir=str(root / "data"),
                qq_mcp_profile="casual",
            )
            pool = ACPSessionPool({"agy_casual": agent_cfg})
            mcps, allowed_map, _ = pool._prepare_qq_mcp_session_binding(
                agent_cfg,
                conversation_key="grp_1",
                turn_id="t_proxy",
                turn_context={"sender_id": "u_1"},
            )
            self.assertIn("web_fetch", allowed_map["qq_bot"])
            env_map = {item["name"]: item["value"] for item in mcps[0]["env"]}
            self.assertEqual(env_map.get("HTTPS_PROXY"), "http://127.0.0.1:7897")
            self.assertIn(".qq.com", env_map.get("NO_PROXY", ""))
            self.assertIn("127.0.0.1", env_map.get("NO_PROXY", ""))

            # 5) ACP readonly 拒绝 execute(curl) 且 CLI 随后空回复结束时，返回明确中文说明而非误报代理/配额错误
            fake_acp_script = root / "fake_denied_acp.py"
            fake_acp_script.write_text(
                "\n".join(
                    [
                        "import json, sys",
                        "for line in sys.stdin:",
                        "    msg = json.loads(line)",
                        "    mid = msg.get('id')",
                        "    m = msg.get('method')",
                        "    if m == 'initialize':",
                        "        print(json.dumps({'jsonrpc':'2.0','id':mid,'result':{'protocolVersion':1,'agentCapabilities':{}}}), flush=True)",
                        "    elif m == 'session/new':",
                        "        print(json.dumps({'jsonrpc':'2.0','id':mid,'result':{'sessionId':'s_deny'}}), flush=True)",
                        "    elif m == 'session/prompt':",
                        "        print(json.dumps({'jsonrpc':'2.0','id':99,'method':'session/request_permission','params':{'sessionId':'s_deny','toolCall':{'kind':'execute','title':'curl https://github.com/test'},'options':[{'optionId':'allow','kind':'allow_once'},{'optionId':'reject','kind':'reject_once'}]}}), flush=True)",
                        "        _perm_resp = json.loads(sys.stdin.readline())",
                        "        print(json.dumps({'jsonrpc':'2.0','id':mid,'result':{'stopReason':'end_turn'}}), flush=True)",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            cli_cfg = CLIAgentConfig(
                name="agy_casual_test",
                mode="local_acp",
                command=sys.executable,
                args=["-u", str(fake_acp_script)],
                cwd=str(root),
                permission_policy="readonly",
            )
            client = ACPClient(cli_cfg)
            try:
                await client.connect()
                sid = await client.create_session()
                turn_res = await client.prompt(
                    session_id=sid,
                    turn_id="t_deny",
                    conversation_key="grp_1",
                    prompt_text="看下这个 GitHub 链接",
                    permission_policy="readonly",
                )
                self.assertIn("readonly", turn_res.reply_text)
                self.assertIn("curl", turn_res.reply_text)
                self.assertIn("web_fetch", turn_res.reply_text)
                self.assertNotIn("请检查服务器代理", turn_res.reply_text)
            finally:
                await client.close()


if __name__ == "__main__":
    unittest.main()
