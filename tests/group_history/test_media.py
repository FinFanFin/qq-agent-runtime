"""shared/libs/group_history/media.py 全面离线单元测试。

覆盖所有安全门禁：
1. SSRF 拦截（非 http/https、环回、内网私有网段、链路本地、混淆 IP、DNS 重绑定）；
2. list_recent / list_row 元数据严格脱敏（零 download_url / auth_token 泄漏）；
3. 跨群越权拒绝与未来并发消息（row_id > as_of_row_id）拒绝；
4. 72h 本地缓存命中复用与 cleanup_expired() 清理（状态转为 expired 并保留远程重拉能力）；
5. 20 MiB 大文件确认码审批（同 sender_id 绑定、跨群/他人盗用拦截、过期/重复使用拦截）；
6. 512 MiB 硬上限拦截（已知元数据尺寸与流式未知尺寸双重防护）；
7. 精确 reply_to_id 图片附件定位（不做模糊猜测）。
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

_PARENT_ROOT = Path(__file__).resolve().parents[2]
for _cand in (_PARENT_ROOT / "src", _PARENT_ROOT):
    if (_cand / "group_history" / "__init__.py").is_file() and str(_cand) not in sys.path:
        sys.path.insert(0, str(_cand))
        break

from group_history import (
    FetchedMedia,
    GroupHistoryStore,
    GroupMediaStore,
    MediaApprovalError,
    MediaError,
    MediaScope,
    cleanup_expired,
    fetch_attachment,
    is_safe_download_url,
    list_recent,
    list_row,
)


class TestMediaGuardrails(unittest.IsolatedAsyncioTestCase):
    def test_ssrf_url_validation(self) -> None:
        # 非法协议与凭据注入
        self.assertFalse(is_safe_download_url("file:///etc/passwd"))
        self.assertFalse(is_safe_download_url("ftp://93.184.216.34/a.bin"))
        self.assertFalse(is_safe_download_url("gopher://127.0.0.1:6379/_INFO"))
        self.assertFalse(is_safe_download_url("https://user:secret@example.com/a.png"))

        # 环回、内网私网、链路本地、云元数据与混淆 IP
        self.assertFalse(is_safe_download_url("http://localhost/secret"))
        self.assertFalse(is_safe_download_url("http://api.localhost/secret"))
        self.assertFalse(is_safe_download_url("http://intranet.local/secret"))
        self.assertFalse(is_safe_download_url("http://redis:6379/"))
        self.assertFalse(is_safe_download_url("http://127.0.0.1:8080/health"))
        self.assertFalse(is_safe_download_url("http://[::1]:8080/health"))
        self.assertFalse(is_safe_download_url("http://[::ffff:127.0.0.1]/health"))
        self.assertFalse(is_safe_download_url("http://10.0.0.5/internal.png"))
        self.assertFalse(is_safe_download_url("http://172.16.31.9/internal.png"))
        self.assertFalse(is_safe_download_url("http://192.168.1.100/internal.png"))
        self.assertFalse(is_safe_download_url("http://169.254.169.254/latest/meta-data/"))
        self.assertFalse(is_safe_download_url("http://100.64.1.2/cgnat"))
        self.assertFalse(is_safe_download_url("http://0.0.0.0/"))
        self.assertFalse(is_safe_download_url("http://0x7f000001/"))
        self.assertFalse(is_safe_download_url("http://2130706433/"))
        self.assertFalse(is_safe_download_url("http://127.1/"))

        # DNS 重绑定拦截（公网域名解析出私网/环回 IP）
        self.assertFalse(
            is_safe_download_url(
                "https://rebind.attacker.example/pic.png",
                resolver=lambda _h: ["93.184.216.34", "127.0.0.1"],
            )
        )
        self.assertFalse(
            is_safe_download_url(
                "https://rebind2.attacker.example/pic.png",
                resolver=lambda _h: ["169.254.169.254"],
            )
        )

        # 合法公网 IP 与公网域名放行
        self.assertTrue(is_safe_download_url("https://93.184.216.34/pic.png"))
        self.assertTrue(
            is_safe_download_url(
                "https://multimedia.nt.qq.com.cn/download?fileid=abc",
                resolver=lambda _h: ["183.3.226.35"],
            )
        )

    async def test_metadata_privacy_scope_isolation_cache_and_72h_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = root / "group_history.sqlite3"
            cache_dir = root / "media_cache"
            history = GroupHistoryStore(db_path)
            media = GroupMediaStore(
                db_path,
                cache_dir,
                cache_ttl_hours=72.0,
                dns_resolver=lambda _h: ["93.184.216.34"],
            )

            t0 = 1_700_000_000.0
            r1 = history.record_inbound_message(
                platform="qqbot",
                group_id="grp_a",
                message_id="msg_a1",
                content="报错截图如下",
                sender_id="user_alice",
                sender_name="Alice",
                sent_at=t0,
                attachment_summary="[图片: bug.png]",
                private_attachments=[
                    {
                        "filename": "bug.png",
                        "content_type": "image/png",
                        "size_bytes": 16,
                        "download_url": "https://cdn.qq-example.test/bug.png?sign=SECRET_SIGN_1",
                        "auth_token": "SECRET_AUTH_TOKEN_1",
                    }
                ],
            )
            r_other_group = history.record_inbound_message(
                platform="qqbot",
                group_id="grp_b",
                message_id="msg_b1",
                content="B群机密文档",
                sender_id="user_mallory",
                sender_name="Mallory",
                sent_at=t0 + 5,
                private_attachments=[
                    {
                        "filename": "secret.pdf",
                        "content_type": "application/pdf",
                        "size_bytes": 32,
                        "download_url": "https://cdn.qq-example.test/secret.pdf?sign=SECRET_B",
                        "auth_token": "SECRET_B_TOKEN",
                    }
                ],
            )
            r_trigger = history.record_inbound_message(
                platform="qqbot",
                group_id="grp_a",
                message_id="msg_a2",
                content="@Bot 看下上面这张截图",
                sender_id="user_bob",
                sender_name="Bob",
                sent_at=t0 + 10,
                mentions_bot=True,
                reply_to_id="msg_a1",
            )
            r_future = history.record_inbound_message(
                platform="qqbot",
                group_id="grp_a",
                message_id="msg_a_future",
                content="并发晚到的图片",
                sender_id="user_alice",
                sender_name="Alice",
                sent_at=t0 + 20,
                private_attachments=[
                    {
                        "filename": "future.png",
                        "content_type": "image/png",
                        "size_bytes": 16,
                        "download_url": "https://cdn.qq-example.test/future.png",
                    }
                ],
            )

            scope_a = MediaScope(platform="qqbot", group_id="grp_a", as_of_row_id=r_trigger)

            # 1. list_recent / list_row 仅包含当前群且 <= r_trigger 的附件，且绝不泄露 URL/Token
            recent = list_recent(db_path, scope_a, limit=10, media_cache_dir=cache_dir)
            self.assertEqual(len(recent), 1)
            self.assertEqual(recent[0]["row_id"], r1)
            self.assertEqual(recent[0]["filename"], "bug.png")
            self.assertFalse(recent[0]["cached"])
            dumped = json.dumps(recent, ensure_ascii=False)
            self.assertNotIn("SECRET_SIGN_1", dumped)
            self.assertNotIn("SECRET_AUTH_TOKEN_1", dumped)
            self.assertNotIn("download_url", dumped)

            row_items = list_row(db_path, scope_a, r1, media_cache_dir=cache_dir)
            self.assertEqual(len(row_items), 1)
            att_id = row_items[0]["attachment_id"]

            # 精确 reply_to_id 附件解析
            reply_imgs = media.list_reply_attachments(scope_a, "msg_a1", current_row_id=r_trigger, images_only=True)
            self.assertEqual([x["attachment_id"] for x in reply_imgs], [att_id])

            # 2. 跨群与未来行越权访问必须拒绝
            with self.assertRaises(MediaError):
                media.list_row(scope_a, r_other_group)
            with self.assertRaises(MediaError):
                media.list_row(scope_a, r_future)

            scope_b = MediaScope(platform="qqbot", group_id="grp_b", as_of_row_id=r_future)
            other_att_id = media.list_row(scope_b, r_other_group)[0]["attachment_id"]
            with self.assertRaises(MediaError):
                await media.fetch_attachment(
                    scope_a,
                    other_att_id,
                    sender_id="user_bob",
                    fetcher=lambda *_: b"should_not_run",
                )

            scope_a_with_future = MediaScope(platform="qqbot", group_id="grp_a", as_of_row_id=r_future)
            future_att_id = media.list_row(scope_a_with_future, r_future)[0]["attachment_id"]
            with self.assertRaises(MediaError):
                await media.fetch_attachment(
                    scope_a,
                    future_att_id,
                    sender_id="user_bob",
                    fetcher=lambda *_: b"should_not_run",
                )

            # 3. 首次拉取下载落盘，二次拉取直接命中本地缓存（不触发网络请求）
            calls = []

            def fake_fetcher(url: str, headers: dict, max_bytes: int) -> FetchedMedia:
                calls.append((url, dict(headers), max_bytes))
                return FetchedMedia(data=b"\x89PNG\r\n\x1a\nFAKE_PNG", content_type="image/png")

            fetched1 = await media.fetch_attachment(
                scope_a,
                att_id,
                sender_id="user_bob",
                fetcher=fake_fetcher,
                now=t0 + 30,
            )
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][1].get("Authorization"), "QQBot SECRET_AUTH_TOKEN_1")
            self.assertTrue(fetched1["cached"])
            self.assertTrue(fetched1["is_image"])
            self.assertNotIn("download_url", fetched1)
            self.assertNotIn("SECRET_SIGN_1", json.dumps(fetched1))
            cached_file = Path(fetched1["local_path"])
            self.assertTrue(cached_file.is_file())

            # 71 小时后（未满 72h）仍直接命中缓存
            fetched2 = await media.fetch_attachment(
                scope_a,
                att_id,
                sender_id="user_bob",
                fetcher=lambda *_: (_ for _ in ()).throw(AssertionError("should hit cache")),
                now=t0 + 30 + 71 * 3600,
            )
            self.assertTrue(fetched2["cached"])
            self.assertEqual(fetched2["local_path"], str(cached_file))

            # 4. 超过 72h 后执行 cleanup_expired()：物理删除缓存文件，数据库状态置为 expired，之后可重新按需拉取
            cleaned = cleanup_expired(
                db_path,
                media_cache_dir=cache_dir,
                now=t0 + 30 + 72 * 3600 + 1,
            )
            self.assertEqual(cleaned, 1)
            self.assertFalse(cached_file.exists())

            after_expire = media.list_row(scope_a, r1)
            self.assertEqual(after_expire[0]["status"], "expired")
            self.assertFalse(after_expire[0]["cached"])

            # 重新按需拉取应能成功恢复
            fetched3 = await fetch_attachment(
                db_path,
                scope_a,
                att_id,
                sender_id="user_bob",
                fetcher=fake_fetcher,
                media_cache_dir=cache_dir,
                dns_resolver=lambda _h: ["93.184.216.34"],
                now=t0 + 30 + 73 * 3600,
            )
            self.assertEqual(len(calls), 2)
            self.assertTrue(fetched3["cached"])
            self.assertTrue(Path(fetched3["local_path"]).is_file())

    async def test_20mb_same_sender_approval_512mb_cap_and_ssrf_block_on_fetch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = root / "group_history.sqlite3"
            cache_dir = root / "media_cache"
            history = GroupHistoryStore(db_path)
            # 使用缩小的字节阈值便于快速内存测试（逻辑与默认 20MiB / 512MiB 完全一致，同时检验默认常量值）
            self.assertEqual(GroupMediaStore(db_path, cache_dir).approval_bytes, 20 * 1024 * 1024)
            self.assertEqual(GroupMediaStore(db_path, cache_dir).absolute_max_bytes, 512 * 1024 * 1024)

            media = GroupMediaStore(
                db_path,
                cache_dir,
                approval_bytes=1024,         # 1 KiB 触发审批
                absolute_max_bytes=4096,     # 4 KiB 绝对上限
                approval_ttl_seconds=900,
                dns_resolver=lambda _h: ["93.184.216.34"],
            )

            t0 = 1_700_100_000.0
            r_large = history.record_inbound_message(
                platform="qqbot",
                group_id="grp_work",
                message_id="m_large",
                content="大日志包",
                sender_id="u_dev1",
                sender_name="Dev1",
                sent_at=t0,
                private_attachments=[
                    {
                        "filename": "bundle.zip",
                        "content_type": "application/zip",
                        "size_bytes": 2048,
                        "download_url": "https://cdn.qq-example.test/bundle.zip",
                    },
                    {
                        "filename": "huge.iso",
                        "content_type": "application/octet-stream",
                        "size_bytes": 8192,
                        "download_url": "https://cdn.qq-example.test/huge.iso",
                    },
                    {
                        "filename": "ssrf.txt",
                        "content_type": "text/plain",
                        "size_bytes": 64,
                        "download_url": "http://169.254.169.254/latest/meta-data/iam",
                    },
                ],
            )
            scope = MediaScope(platform="qqbot", group_id="grp_work", as_of_row_id=r_large)
            atts = media.list_row(scope, r_large)
            zip_id, huge_id, ssrf_id = [x["attachment_id"] for x in atts]

            # 1. 超过绝对上限 -> too_large，不生成确认码也不下载
            too_large_res = await media.fetch_attachment(
                scope,
                huge_id,
                sender_id="u_dev1",
                fetcher=lambda *_: (_ for _ in ()).throw(AssertionError("must not download > max")),
                now=t0 + 1,
            )
            self.assertEqual(too_large_res["status"], "too_large")

            # 2. 超过审批阈值但未带确认码 -> approval_required，不下载
            req_res = await media.fetch_attachment(
                scope,
                zip_id,
                sender_id="u_dev1",
                fetcher=lambda *_: (_ for _ in ()).throw(AssertionError("must wait for approval")),
                now=t0 + 2,
            )
            self.assertEqual(req_res["status"], "approval_required")
            code = req_res["approval_code"]
            self.assertTrue(code.startswith("QQM-"))

            # 3. 其他群成员尝试盗用确认码 -> 必须拒绝！
            with self.assertRaises(MediaApprovalError):
                await media.fetch_attachment(
                    scope,
                    zip_id,
                    sender_id="u_attacker",
                    confirmation_code=code,
                    fetcher=lambda *_: b"x" * 2048,
                    now=t0 + 10,
                )

            # 4. 确认码过期尝试 -> 必须拒绝
            with self.assertRaises(MediaApprovalError):
                await media.fetch_attachment(
                    scope,
                    zip_id,
                    sender_id="u_dev1",
                    confirmation_code=code,
                    fetcher=lambda *_: b"x" * 2048,
                    now=t0 + 2000,
                )

            # 5. 同一发起人在有效期内携带确认码 -> 放行下载并缓存
            ok_res = await media.fetch_attachment(
                scope,
                zip_id,
                sender_id="u_dev1",
                confirmation_code=code,
                fetcher=lambda *_: (b"Z" * 2048, "application/zip"),
                now=t0 + 20,
            )
            self.assertEqual(ok_res["status"], "cached")
            self.assertTrue(Path(ok_res["local_path"]).is_file())

            # 6. 同一确认码在缓存清理后不可重放使用（一次性消费）
            media.cleanup_expired(now=t0 + 20 + 80 * 3600)
            with self.assertRaises(MediaApprovalError):
                await media.fetch_attachment(
                    scope,
                    zip_id,
                    sender_id="u_dev1",
                    confirmation_code=code,
                    fetcher=lambda *_: b"Z" * 2048,
                    now=t0 + 30,
                )

            # 7. 数据库中的恶意内网 URL 在 fetch 时被 SSRF 防护拦截
            with self.assertRaises(MediaError):
                await media.fetch_attachment(
                    scope,
                    ssrf_id,
                    sender_id="u_dev1",
                    fetcher=lambda *_: b"secret",
                    now=t0 + 25,
                )

    async def test_relative_cache_path_cross_mount_and_legacy_absolute_compat(self) -> None:
        """验证容器/宿主机不同挂载前缀共享同一缓存目录：DB 存 POSIX 相对路径、防路径穿越、并兼容旧版绝对路径。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = root / "shared" / "group_history.sqlite3"
            db_path.parent.mkdir(parents=True, exist_ok=True)
            container_cache = root / "container_mount" / "opt_data" / "cache" / "qq-group-media"
            host_cache = root / "host_mount" / "srv_qqbot_data" / "cache" / "qq-group-media"

            history = GroupHistoryStore(db_path)
            t0 = time.time() - 60.0
            r_doc = history.record_inbound_message(
                platform="qqbot",
                group_id="grp_mount",
                message_id="m_mount_1",
                content="架构方案文档",
                sender_id="u_alice",
                sender_name="Alice",
                sent_at=t0,
                private_attachments=[
                    {
                        "filename": "design.pdf",
                        "content_type": "application/pdf",
                        "size_bytes": 32,
                        "download_url": "https://cdn.qq-example.test/design.pdf",
                    },
                    {
                        "filename": "legacy_pic.png",
                        "content_type": "image/png",
                        "size_bytes": 24,
                        "download_url": "https://cdn.qq-example.test/legacy_pic.png",
                    },
                ],
            )
            scope = MediaScope(platform="qqbot", group_id="grp_mount", as_of_row_id=r_doc)

            # 1. 容器侧写入缓存 -> 数据库 cache_path 必须为相对 POSIX 路径，不含容器根前缀
            container_store = GroupMediaStore(
                db_path,
                container_cache,
                dns_resolver=lambda _h: ["93.184.216.34"],
            )
            atts = container_store.list_row(scope, r_doc)
            doc_att_id, legacy_att_id = atts[0]["attachment_id"], atts[1]["attachment_id"]

            fetched_in_container = await container_store.fetch_attachment(
                scope,
                doc_att_id,
                sender_id="u_alice",
                fetcher=lambda *_: FetchedMedia(data=b"%PDF-1.4\nCROSS_MOUNT_OK", content_type="application/pdf"),
                now=t0 + 10,
            )
            self.assertTrue(fetched_in_container["cached"])
            self.assertTrue(Path(fetched_in_container["local_path"]).is_relative_to(container_cache.resolve()))

            conn = sqlite3.connect(str(db_path))
            stored_cache_path = conn.execute(
                "SELECT cache_path FROM group_attachments WHERE id = ?",
                (doc_att_id,),
            ).fetchone()[0]
            conn.close()
            self.assertIsInstance(stored_cache_path, str)
            self.assertFalse(stored_cache_path.startswith("/"))
            self.assertNotIn("\\", stored_cache_path)
            self.assertNotIn(":", stored_cache_path)
            self.assertTrue(stored_cache_path.startswith(f"att_{doc_att_id}_"))

            # 2. 模拟宿主机在不同根路径挂载同一缓存目录（把物理目录搬迁到 host_cache，旧容器路径不复存在）
            host_cache.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(container_cache), str(host_cache))
            self.assertFalse(container_cache.exists())

            host_store = GroupMediaStore(
                db_path,
                host_cache,
                dns_resolver=lambda _h: ["93.184.216.34"],
            )
            host_rows = host_store.list_row(scope, r_doc)
            self.assertTrue(host_rows[0]["cached"])
            self.assertEqual(host_rows[0]["status"], "cached")

            fetched_on_host = await host_store.fetch_attachment(
                scope,
                doc_att_id,
                sender_id="u_alice",
                fetcher=lambda *_: (_ for _ in ()).throw(AssertionError("should hit shared cache on host")),
                now=t0 + 20,
            )
            self.assertTrue(fetched_on_host["cached"])
            host_local_path = Path(fetched_on_host["local_path"]).resolve()
            self.assertTrue(host_local_path.is_relative_to(host_cache.resolve()))
            self.assertEqual(host_local_path.read_bytes(), b"%PDF-1.4\nCROSS_MOUNT_OK")

            # 3. 向后兼容历史旧库中的容器绝对路径：若同名文件存在于宿主机 root 下，自动安全回落到 root / basename
            legacy_basename = f"att_{legacy_att_id}_legacyhash123456.png"
            (host_cache / legacy_basename).write_bytes(b"\x89PNG\r\n\x1a\nLEGACY")
            conn = sqlite3.connect(str(db_path))
            conn.execute(
                """
                UPDATE group_attachments
                SET cache_path = ?, cache_expires_at = ?, status = 'cached'
                WHERE id = ?
                """,
                (f"/opt/data/cache/qq-group-media/{legacy_basename}", t0 + 3600, legacy_att_id),
            )
            conn.commit()
            conn.close()

            legacy_hit = await host_store.fetch_attachment(
                scope,
                legacy_att_id,
                sender_id="u_alice",
                fetcher=lambda *_: (_ for _ in ()).throw(AssertionError("should resolve legacy container path")),
                now=t0 + 30,
            )
            self.assertTrue(legacy_hit["cached"])
            self.assertEqual(
                Path(legacy_hit["local_path"]).resolve(),
                (host_cache / legacy_basename).resolve(),
            )

            # 4. 严格防路径穿越：恶意相对路径与指向外部真实文件的绝对路径均必须返回 None
            outside_file = root / "outside_secret.txt"
            outside_file.write_text("SECRET", encoding="utf-8")
            self.assertIsNone(host_store._safe_cache_path("../outside_secret.txt"))
            self.assertIsNone(host_store._safe_cache_path("sub/../../outside_secret.txt"))
            self.assertIsNone(host_store._safe_cache_path(str(outside_file)))


if __name__ == "__main__":
    unittest.main()
