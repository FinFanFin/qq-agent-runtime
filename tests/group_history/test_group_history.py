"""shared/libs/group_history 核心账本、检索与防坑函数单元测试。"""

from __future__ import annotations

import json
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
    GroupHistoryStore,
    HistoryQueryError,
    QuoteSelectionError,
    get_staged_quote_selection,
    is_broadcast_only_mention,
    mark_quote_selection_consumed,
    promote_tool_images_to_user_messages,
    run_history_action,
    sanitize_empty_or_diagnostic_reply,
    stage_quote_selection,
)


class TestGroupHistoryCore(unittest.TestCase):
    def test_ledger_privacy_isolation_and_12h_rotation_and_reset_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "group_history.sqlite3"
            store = GroupHistoryStore(
                db_path,
                retention_days=90,
                session_idle_hours=12.0,
                session_bootstrap_hours=12.0,
            )
            t0 = time.time() - 7200  # 2 小时前

            # 1. 入库普通未 @ 群消息 + 带私密下载 URL/Token 的图片消息
            r1 = store.record_inbound_message(
                platform="qq_official",
                group_id="grp_alpha",
                message_id="m1",
                content="大家看下部署报错日志",
                sender_id="u_alice",
                sender_name="爱丽丝",
                sent_at=t0,
                attachment_summary="[图片]",
                private_attachments=[
                    {
                        "filename": "err.png",
                        "content_type": "image/png",
                        "download_url": "https://secret-cdn.qq.com/err.png?token=TOP_SECRET_TOKEN",
                        "auth_token": "BEARER_SECRET_123",
                    }
                ],
            )
            # 另一群的敏感消息（用于验证跨群强隔离）
            r_other = store.record_inbound_message(
                platform="qq_official",
                group_id="grp_beta",
                message_id="m_beta_1",
                content="这是另一个群的机密部署报错日志",
                sender_id="u_other",
                sender_name="路人甲",
                sent_at=t0 + 10,
            )
            # 第一次 @ 唤醒
            r2 = store.record_inbound_message(
                platform="qq_official",
                group_id="grp_alpha",
                message_id="m2",
                content="@Bot 帮我分析一下报错",
                sender_id="u_bob",
                sender_name="鲍勃",
                sent_at=t0 + 60,
                mentions_bot=True,
                reply_to_id="m1",
                native_reference_id="REFIDX_M2",
            )

            # 首次触发应为 rotate=True 并带出 m1 作为冷启动背景
            plan1 = store.prepare_turn_context(
                platform="qq_official",
                group_id="grp_alpha",
                current_row_id=r2,
                current_sent_at=t0 + 60,
            )
            self.assertTrue(plan1.rotate_session)
            self.assertEqual([m["id"] for m in plan1.messages], [r1])
            self.assertNotIn("TOP_SECRET_TOKEN", plan1.formatted_context)
            self.assertNotIn("BEARER_SECRET_123", plan1.formatted_context)

            # 原子记录机器人外发回复
            store.begin_outbound_delivery(
                request_id="req1",
                platform="qq_official",
                group_id="grp_alpha",
                content="看起来是端口冲突，建议改 6186",
                reply_to_id="m2",
            )
            r_bot = store.complete_outbound_delivery(
                request_id="req1",
                platform="qq_official",
                group_id="grp_alpha",
                content="看起来是端口冲突，建议改 6186",
                reply_to_id="m2",
                sent_at=t0 + 70,
            )
            self.assertGreater(r_bot, r2)

            # 2. 1 小时后（<=12h）：群友发了 2 条未 @ 消息，再 @ 机器人
            r3 = store.record_inbound_message(
                platform="qq_official",
                group_id="grp_alpha",
                message_id="m3",
                content="我把端口改成 6186 了",
                sender_id="u_alice",
                sender_name="爱丽丝",
                sent_at=t0 + 3600,
            )
            r4 = store.record_inbound_message(
                platform="qq_official",
                group_id="grp_alpha",
                message_id="m4",
                content="@Bot 改完之后怎么验证",
                sender_id="u_alice",
                sender_name="爱丽丝",
                sent_at=t0 + 3660,
                mentions_bot=True,
            )
            plan2 = store.prepare_turn_context(
                platform="qq_official",
                group_id="grp_alpha",
                current_row_id=r4,
                current_sent_at=t0 + 3660,
            )
            self.assertFalse(plan2.rotate_session)
            self.assertEqual([m["id"] for m in plan2.messages], [r_bot, r3])

            # 3. 15 小时后（>12h）：自动触发会话轮换并只注入过去 12h 种子
            t_next_day = t0 + 3660 + 15 * 3600
            r5 = store.record_inbound_message(
                platform="qq_official",
                group_id="grp_alpha",
                message_id="m5",
                content="早安，昨天改完端口一直很稳",
                sender_id="u_bob",
                sender_name="鲍勃",
                sent_at=t_next_day - 600,
            )
            r6 = store.record_inbound_message(
                platform="qq_official",
                group_id="grp_alpha",
                message_id="m6",
                content="@Bot 总结下今天状态",
                sender_id="u_bob",
                sender_name="鲍勃",
                sent_at=t_next_day,
                mentions_bot=True,
            )
            plan3 = store.prepare_turn_context(
                platform="qq_official",
                group_id="grp_alpha",
                current_row_id=r6,
                current_sent_at=t_next_day,
            )
            self.assertTrue(plan3.rotate_session)
            self.assertEqual([m["id"] for m in plan3.messages], [r5])

            # 4. 逻辑重置 /gh_reset：推进边界后自动注入为空，但手动 search 仍可跨边界检索到昨天 r1
            boundary = store.set_context_boundary(platform="qq_official", group_id="grp_alpha")
            self.assertEqual(boundary, r6)
            r7 = store.record_inbound_message(
                platform="qq_official",
                group_id="grp_alpha",
                message_id="m7",
                content="@Bot 查一下昨天的报错日志",
                sender_id="u_bob",
                sender_name="鲍勃",
                sent_at=t_next_day + 60,
                mentions_bot=True,
            )
            plan4 = store.prepare_turn_context(
                platform="qq_official",
                group_id="grp_alpha",
                current_row_id=r7,
                current_sent_at=t_next_day + 60,
            )
            self.assertEqual(plan4.messages, [])

            # 未来并发消息（不应被 r7 这一轮查询看到！）
            store.record_inbound_message(
                platform="qq_official",
                group_id="grp_alpha",
                message_id="m_future",
                content="未来并发的部署报错日志",
                sender_id="u_alice",
                sender_name="爱丽丝",
                sent_at=t_next_day + 120,
            )

            # 5. 验证只读检索引擎 search / around / range 与安全隔离
            search_res = run_history_action(
                db_path,
                platform="qq_official",
                group_id="grp_alpha",
                current_message_id="m7",
                args={"action": "search", "query": "部署 报错"},
            )
            # 只能命中 grp_alpha 的 r1，绝不能命中 grp_beta 的 r_other，也绝不能命中未来 m_future
            self.assertEqual([x["row_id"] for x in search_res["results"]], [r1])
            serialized = json.dumps(search_res, ensure_ascii=False)
            self.assertNotIn("TOP_SECRET_TOKEN", serialized)
            self.assertNotIn("BEARER_SECRET_123", serialized)
            self.assertIn("security_notice", search_res)

            # 跨群 around 必须拒绝
            with self.assertRaises(HistoryQueryError):
                run_history_action(
                    db_path,
                    platform="qq_official",
                    group_id="grp_alpha",
                    current_message_id="m7",
                    args={"action": "around", "row_id": r_other},
                )

            # 同群 around 正确解析 reply_to_id (m2 引用了 m1)
            around_res = run_history_action(
                db_path,
                platform="qq_official",
                group_id="grp_alpha",
                current_message_id="m7",
                args={"action": "around", "row_id": r2, "before": 1, "after": 1},
            )
            m2_item = next(x for x in around_res["results"] if x["row_id"] == r2)
            self.assertTrue(m2_item["reply"]["found"])
            self.assertEqual(m2_item["reply"]["row_id"], r1)

            # 无下界 range 分页：先拿最新 2 条正序展示，再用 next_offset 翻上一页不跳行不重复
            p1 = run_history_action(
                db_path,
                platform="qq_official",
                group_id="grp_alpha",
                current_message_id="m7",
                args={"action": "range", "limit": 2, "offset": 0},
            )
            self.assertEqual([x["row_id"] for x in p1["results"]], [r5, r6])
            self.assertEqual(p1["next_offset"], 2)

            p2 = run_history_action(
                db_path,
                platform="qq_official",
                group_id="grp_alpha",
                current_message_id="m7",
                args={"action": "range", "limit": 2, "offset": p1["next_offset"]},
            )
            self.assertEqual([x["row_id"] for x in p2["results"]], [r3, r4])

            # 6. 原生引用暂存与跨群防御
            staged = stage_quote_selection(
                db_path,
                platform="qq_official",
                group_id="grp_alpha",
                current_message_id="m7",
                target_row_id=r2,
            )
            self.assertEqual(staged["target_reference_id"], "REFIDX_M2")
            self.assertIsNotNone(
                get_staged_quote_selection(
                    db_path, platform="qq_official", group_id="grp_alpha", current_message_id="m7"
                )
            )
            self.assertTrue(
                mark_quote_selection_consumed(
                    db_path,
                    platform="qq_official",
                    group_id="grp_alpha",
                    current_message_id="m7",
                    outbound_message_id="out_999",
                )
            )
            self.assertIsNone(
                get_staged_quote_selection(
                    db_path, platform="qq_official", group_id="grp_alpha", current_message_id="m7"
                )
            )
            with self.assertRaises(QuoteSelectionError):
                stage_quote_selection(
                    db_path,
                    platform="qq_official",
                    group_id="grp_alpha",
                    current_message_id="m7",
                    target_row_id=r_other,
                )

    def test_guards_broadcast_and_tool_image_promotion_and_diagnostics(self) -> None:
        # 1. @all 防误唤醒
        self.assertTrue(is_broadcast_only_mention("@全体成员 今晚 8 点开会", bot_ids=["bot_1"]))
        self.assertTrue(is_broadcast_only_mention("<@!all> 通知一下", bot_ids=["bot_1"], at_targets=["all"]))
        self.assertFalse(
            is_broadcast_only_mention(
                "<@!all> <@!bot_1> 帮忙记一下会议纪要",
                bot_ids=["bot_1"],
                at_targets=["all", "bot_1"],
            )
        )
        self.assertFalse(is_broadcast_only_mention("@Bot 你好", bot_ids=["bot_1"], at_targets=["bot_1"]))

        # 2. tool -> user 图片像素提升（确保全部 tool_calls 的回执紧跟 assistant，再跟 user 图片）
        msgs = [
            {"role": "assistant", "content": None, "tool_calls": [{"id": "c1"}, {"id": "c2"}]},
            {
                "role": "tool",
                "tool_call_id": "c1",
                "name": "qq_media",
                "content": [
                    {"type": "text", "text": "loaded"},
                    {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAA"}},
                ],
            },
            {"role": "tool", "tool_call_id": "c2", "name": "group_history", "content": '{"ok": true}'},
            {"role": "user", "content": "后续提问"},
        ]
        promoted = promote_tool_images_to_user_messages(msgs)
        self.assertEqual([m["role"] for m in promoted], ["assistant", "tool", "tool", "user", "user"])
        self.assertIsInstance(promoted[1]["content"], str)
        self.assertEqual(promoted[3]["content"][1]["type"], "image_url")

        # 3. 诊断空回复过滤
        self.assertIsNone(sanitize_empty_or_diagnostic_reply("⚠️ Empty response from model (retry 1/3)"))
        self.assertEqual(
            sanitize_empty_or_diagnostic_reply("⚠️ No reply: the model returned empty content after retries"),
            "⚠️ 这次未能生成回复，请稍后再试。",
        )
        self.assertEqual(sanitize_empty_or_diagnostic_reply("正常回复内容"), "正常回复内容")

    def test_chinese_fts5_trigram_short_cjk_fallback_legacy_rebuild_and_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "legacy_to_fts.sqlite3"

            # 1. 模拟无 FTS5 表的老库（已有历史中文数据）
            raw_conn = sqlite3.connect(str(db_path))
            raw_conn.executescript(
                """
                CREATE TABLE group_messages (
                    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                    platform            TEXT NOT NULL,
                    group_id            TEXT NOT NULL,
                    group_name          TEXT NOT NULL DEFAULT '',
                    message_id          TEXT NOT NULL,
                    native_reference_id TEXT,
                    direction           TEXT NOT NULL CHECK(direction IN ('inbound', 'bot')),
                    sender_id           TEXT,
                    sender_name         TEXT,
                    sender_role         TEXT,
                    content             TEXT NOT NULL DEFAULT '',
                    attachment_summary  TEXT NOT NULL DEFAULT '',
                    elements_json       TEXT NOT NULL DEFAULT '[]',
                    sent_at             REAL NOT NULL,
                    mentions_bot        INTEGER NOT NULL DEFAULT 0,
                    reply_to_id         TEXT,
                    agent_status        TEXT,
                    created_at          REAL NOT NULL,
                    UNIQUE(platform, group_id, message_id, direction)
                );
                """
            )
            t0 = time.time() - 3600
            raw_conn.execute(
                """
                INSERT INTO group_messages (
                    platform, group_id, message_id, direction, sender_id, sender_name,
                    content, attachment_summary, sent_at, created_at
                ) VALUES (?, ?, ?, 'inbound', ?, ?, ?, ?, ?, ?)
                """,
                (
                    "qqbot",
                    "grp_cn",
                    "legacy_1",
                    "u_1",
                    "陈架构",
                    "老库历史讨论：微服务网关鉴权模块重构完毕",
                    "[文档: 架构图.pdf]",
                    t0,
                    t0,
                ),
            )
            raw_conn.commit()
            raw_conn.close()

            # 2. GroupHistoryStore 初始化时应自动创建 FTS5 并一次性 rebuild 老库数据
            store = GroupHistoryStore(db_path)
            self.assertIn(store.fts_tokenizer, ("trigram", "unicode61"))

            r_fts_low = store.record_inbound_message(
                platform="qqbot",
                group_id="grp_cn",
                message_id="m_cn_1",
                content="顺便提一下上下文压缩器的进展",
                sender_id="u_2",
                sender_name="小赵",
                sent_at=t0 + 20,
            )
            r_fts_high = store.record_inbound_message(
                platform="qqbot",
                group_id="grp_cn",
                message_id="m_cn_2",
                content="上下文压缩器已完成单测，上下文压缩器支持两阶段裁剪，上下文压缩器很稳",
                sender_id="u_3",
                sender_name="小钱",
                sent_at=t0 + 10,  # 时间更早但词频更高，验证 bm25 相关性优先
            )
            r_short_1 = store.record_inbound_message(
                platform="qqbot",
                group_id="grp_cn",
                message_id="m_short_1",
                content="今晚有人下象棋吗",
                sender_id="u_2",
                sender_name="小赵",
                sent_at=t0 + 30,
            )
            r_short_2 = store.record_inbound_message(
                platform="qqbot",
                group_id="grp_cn",
                message_id="m_short_2",
                content="象棋比赛推迟到发版之后，先盯紧今晚发版",
                sender_id="u_3",
                sender_name="小钱",
                sent_at=t0 + 40,
            )
            # 另一群同关键词干扰项（验证跨群强隔离）
            store.record_inbound_message(
                platform="qqbot",
                group_id="grp_other",
                message_id="m_other_1",
                content="机密群：上下文压缩器与微服务网关鉴权及象棋发版",
                sender_id="u_x",
                sender_name="外人",
                sent_at=t0 + 45,
            )
            # 当前触发消息（验证 id < as_of_row_id 冻结边界）
            r_trigger = store.record_inbound_message(
                platform="qqbot",
                group_id="grp_cn",
                message_id="m_trigger",
                content="@Bot 搜索历史记录",
                sender_id="u_1",
                sender_name="陈架构",
                sent_at=t0 + 50,
                mentions_bot=True,
            )
            # 触发消息之后的并发新消息（绝不可泄漏进 m_trigger 的查询）
            store.record_inbound_message(
                platform="qqbot",
                group_id="grp_cn",
                message_id="m_future",
                content="未来消息：上下文压缩器与象棋发版",
                sender_id="u_2",
                sender_name="小赵",
                sent_at=t0 + 60,
            )

            # A. 验证老库 rebuild 后连续无空格中文长词通过 FTS5 命中
            res_legacy = run_history_action(
                db_path,
                platform="qqbot",
                group_id="grp_cn",
                current_message_id="m_trigger",
                args={"action": "search", "query": "网关鉴权模块"},
            )
            self.assertEqual(res_legacy["returned"], 1)
            self.assertIn("微服务网关鉴权模块", res_legacy["results"][0]["content"])
            if store.fts_tokenizer == "trigram":
                self.assertEqual(res_legacy["search_backend"], "fts5_trigram")

            # B. 验证 >=3 字中文 FTS5 bm25 相关度排序 + 跨群/未来边界硬隔离
            res_bm25 = run_history_action(
                db_path,
                platform="qqbot",
                group_id="grp_cn",
                current_message_id="m_trigger",
                args={"action": "search", "query": "上下文压缩器"},
            )
            self.assertEqual([x["row_id"] for x in res_bm25["results"]], [r_fts_high, r_fts_low])

            # C. 验证 1–2 字中文短词（如 "象棋"、"发版"、"棋"）无缝降级 LIKE + 相关性排序
            res_cjk2 = run_history_action(
                db_path,
                platform="qqbot",
                group_id="grp_cn",
                current_message_id="m_trigger",
                args={"action": "search", "query": "象棋"},
            )
            self.assertEqual(res_cjk2["search_backend"], "like")
            self.assertEqual(set(x["row_id"] for x in res_cjk2["results"]), {r_short_1, r_short_2})

            res_cjk1 = run_history_action(
                db_path,
                platform="qqbot",
                group_id="grp_cn",
                current_message_id="m_trigger",
                args={"action": "search", "query": "棋"},
            )
            self.assertEqual(set(x["row_id"] for x in res_cjk1["results"]), {r_short_1, r_short_2})

            # 多词短中文查询：同时命中 "象棋"+"发版" (2词) 优先，若无全命中则按命中词数降序
            res_multi_partial = run_history_action(
                db_path,
                platform="qqbot",
                group_id="grp_cn",
                current_message_id="m_trigger",
                args={"action": "search", "query": "象棋 发版 不存在词"},
            )
            self.assertEqual([x["row_id"] for x in res_multi_partial["results"]], [r_short_2, r_short_1])

            # D. 验证 UPDATE / DELETE 触发器保持 FTS5 同步
            with store._connection() as conn:
                conn.execute(
                    "UPDATE group_messages SET content = ? WHERE id = ?",
                    ("已修改为量子计算专题讨论", r_fts_low),
                )
            res_updated = run_history_action(
                db_path,
                platform="qqbot",
                group_id="grp_cn",
                as_of_row_id=r_trigger,
                args={"action": "search", "query": "量子计算专题"},
            )
            self.assertEqual([x["row_id"] for x in res_updated["results"]], [r_fts_low])

            with store._connection() as conn:
                conn.execute("DELETE FROM group_messages WHERE id = ?", (r_fts_low,))
            res_deleted = run_history_action(
                db_path,
                platform="qqbot",
                group_id="grp_cn",
                as_of_row_id=r_trigger,
                args={"action": "search", "query": "量子计算专题"},
            )
            self.assertEqual(res_deleted["returned"], 0)

            # E. 验证当宿主库为 unicode61 分词器时，连续中文长词自动安全回退 LIKE 不漏检
            u61_db = Path(td) / "unicode61_fallback.sqlite3"
            u61_store = GroupHistoryStore(u61_db)
            with u61_store._connection() as conn:
                conn.execute("DROP TABLE IF EXISTS group_messages_fts")
                conn.execute(
                    """
                    CREATE VIRTUAL TABLE group_messages_fts USING fts5(
                        content, sender_name, attachment_summary,
                        content='group_messages', content_rowid='id', tokenize='unicode61'
                    )
                    """
                )
            u61_r1 = u61_store.record_inbound_message(
                platform="qqbot",
                group_id="grp_u61",
                message_id="u1",
                content="无空格连续中文句子里的分布式锁死锁排查记录",
                sender_id="u_1",
                sender_name="张工",
                sent_at=t0,
            )
            u61_r2 = u61_store.record_inbound_message(
                platform="qqbot",
                group_id="grp_u61",
                message_id="u2",
                content="@Bot 查记录",
                sender_id="u_1",
                sent_at=t0 + 5,
                mentions_bot=True,
            )
            res_u61 = run_history_action(
                u61_db,
                platform="qqbot",
                group_id="grp_u61",
                as_of_row_id=u61_r2,
                args={"action": "search", "query": "分布式锁死锁"},
            )
            self.assertEqual([x["row_id"] for x in res_u61["results"]], [u61_r1])
            self.assertEqual(res_u61["search_backend"], "like")


if __name__ == "__main__":
    unittest.main()
