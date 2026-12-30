"""Unit tests for Telegram Business private-chat ad blocker & recycle bin."""
from __future__ import annotations

import base64
import email.message
import io
import json
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from typing import Any
from unittest.mock import patch

from db import LIMIT_BYOK_ONLY, Store
from detector import (
    LLMResponseParseError,
    OpenAIClassifier,
    Verdict,
    _detect_image_mime,
    _prepare_image_for_llm,
    apply_post_llm_guardrails,
    extract_signals,
    fast_rule_check,
    mask_api_key,
    normalize_reasoning_effort,
    validate_base_url,
)
from main import AdBlockService, bootstrap_bot
from relay import DEFAULT_RELAY_WELCOME, RELAY_CONNECTION_ID, RelayBotConfig, RelayBotService, RelayManager, load_relay_configs_from_env
from tg_api import TelegramAPIError


class FakeTG:
    def __init__(self) -> None:
        self.deleted_batches: list[tuple[str, list[int]]] = []
        self.unpinned_messages: list[tuple[str | None, int, int]] = []
        self.deleted_bot_messages: list[tuple[int, int]] = []
        self.read_calls: list[tuple[str, int, int]] = []
        self.sent_messages: list[dict[str, Any]] = []
        self.edited_messages: list[dict[str, Any]] = []
        self.callback_answers: list[tuple[str, str]] = []
        self.chat_bios: dict[int, dict[str, Any]] = {}
        self.connections: dict[str, dict[str, Any]] = {}
        self.command_calls: list[tuple[list[dict[str, str]], dict[str, Any] | None]] = []

    def get_me(self) -> dict[str, Any]:
        return {"id": 900000001, "username": "example_adblock_bot", "can_connect_to_business": True}

    def get_business_connection(self, cid: str) -> dict[str, Any]:
        return self.connections[cid]

    def get_chat(self, chat_id: int) -> dict[str, Any]:
        return self.chat_bios.get(chat_id, {"id": chat_id, "first_name": "Peer", "bio": ""})

    def read_business_message(self, cid: str, chat_id: int, message_id: int) -> bool:
        self.read_calls.append((cid, chat_id, message_id))
        return True

    def delete_business_messages(self, cid: str, message_ids: list[int]) -> bool:
        self.deleted_batches.append((cid, list(message_ids)))
        return True

    def unpin_chat_message(
        self,
        chat_id: int,
        message_id: int,
        *,
        business_connection_id: str | None = None,
    ) -> bool:
        self.unpinned_messages.append((business_connection_id, chat_id, message_id))
        return True

    def send_message(self, chat_id: int, text: str, **kwargs: Any) -> dict[str, Any]:
        rec = {"chat_id": chat_id, "text": text, **kwargs}
        self.sent_messages.append(rec)
        return {"message_id": len(self.sent_messages)}

    def edit_message_text(self, chat_id: int, message_id: int, text: str, **kwargs: Any) -> bool:
        self.edited_messages.append({"chat_id": chat_id, "message_id": message_id, "text": text, **kwargs})
        return True

    def answer_callback_query(self, cb_id: str, text: str = "", show_alert: bool = False) -> bool:
        self.callback_answers.append((cb_id, text))
        return True

    def delete_message(self, chat_id: int, message_id: int) -> bool:
        self.deleted_bot_messages.append((chat_id, message_id))
        return True

    def download_file_bytes(self, file_id: str, max_bytes: int = 1_200_000) -> bytes | None:
        return b"fake-jpeg"

    def set_my_commands(
        self,
        commands: list[dict[str, str]],
        scope: dict[str, Any] | None = None,
    ) -> bool:
        self.command_calls.append((list(commands), scope))
        return True


class FakeClassifier:
    def __init__(
        self,
        verdict: Verdict | None = None,
        *,
        base_url: str = "https://default.example/v1",
        api_key: str = "sk-default-master-0000",
        model: str = "gpt-6.2-sol",
        reasoning_effort: str = "",
        probe_result: tuple[bool, str] = (True, "连通正常（42 ms）"),
        models_result: tuple[bool, list[str], str] | None = None,
        raise_on_classify: Exception | None = None,
    ) -> None:
        self.verdict = verdict or Verdict("ham", 0.1, "normal", "正常消息", used_llm=True)
        self.base_url = base_url
        self.api_key = api_key
        self.model = model
        self.reasoning_effort = reasoning_effort
        self.probe_result = probe_result
        self.models_result = models_result or (True, [model], "共拉取 1 个可用模型")
        self.raise_on_classify = raise_on_classify
        self.calls = 0
        self.probe_calls = 0
        self.list_models_calls = 0
        self.last_context: list[str] = []

    def probe(self, timeout: float | None = None) -> tuple[bool, str]:
        self.probe_calls += 1
        return self.probe_result

    def list_models(self, timeout: float = 10.0) -> tuple[bool, list[str], str]:
        self.list_models_calls += 1
        return self.models_result

    def classify(self, signals: dict[str, Any], prior_context: list[str], image_bytes: bytes | None = None) -> Verdict:
        self.calls += 1
        self.last_context = list(prior_context)
        if self.raise_on_classify is not None:
            raise self.raise_on_classify
        return self.verdict


class AdBlockTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "test.sqlite")
        self.tg = FakeTG()
        self.clf = FakeClassifier()
        self.svc = AdBlockService(self.store, self.tg, self.clf)  # type: ignore[arg-type]
        self.svc.handle_business_connection(
            {
                "id": "bc_1",
                "user": {"id": 10001, "first_name": "Cat"},
                "user_chat_id": 10001,
                "is_enabled": True,
                "rights": {"can_read_messages": True, "can_delete_all_messages": True},
            }
        )
        self.tg.sent_messages.clear()

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_owner_reply_auto_whitelists_peer(self) -> None:
        # Owner sends 1 message to peer 20002
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_1",
                "message_id": 10,
                "chat": {"id": 20002, "type": "private"},
                "from": {"id": 10001, "first_name": "Cat"},
                "text": "收到，发我链接吧",
            }
        )
        # Peer replies with URL +敏感词 -> must NOT be deleted or sent to LLM!
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_1",
                "message_id": 11,
                "chat": {"id": 20002, "type": "private"},
                "from": {"id": 20002, "first_name": "Friend"},
                "text": "这是代开会员测试链接 https://example.com",
            }
        )
        self.assertEqual(self.tg.deleted_batches, [])
        self.assertEqual(self.clf.calls, 0)

    def test_two_step_bait_then_spam_deletes_both_messages(self) -> None:
        # Step 1: Stranger sends "你好" with clean bio -> 0 LLM calls, not deleted yet
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_1",
                "message_id": 501,
                "chat": {"id": 30003, "type": "private"},
                "from": {"id": 30003, "first_name": "Stranger"},
                "text": "你好",
            }
        )
        self.assertEqual(self.clf.calls, 0)
        self.assertEqual(self.tg.deleted_batches, [])

        # Step 2: Stranger sends homophone ad -> LLM flags spam -> BOTH 501 and 502 deleted!
        self.clf.verdict = Verdict("spam", 0.94, "scam_phishing", "兼职刷单诈骗广告", used_llm=True)
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_1",
                "message_id": 502,
                "chat": {"id": 30003, "type": "private"},
                "from": {"id": 30003, "first_name": "Stranger"},
                "text": "宝子做抖音点👍日结300米吗？加薇信 abc123",
            }
        )
        self.assertEqual(self.clf.calls, 1)
        self.assertEqual(self.tg.deleted_batches, [("bc_1", [501, 502])])
        self.assertEqual(len(self.tg.sent_messages), 1)
        self.assertIn("已秒删私聊广告", self.tg.sent_messages[0]["text"])
        self.assertIn("共 2 条", self.tg.sent_messages[0]["text"])

    def test_profile_bio_spam_with_greeting_triggers_llm(self) -> None:
        # Stranger only sends "哈喽", but bio has @channel promo -> NOT skipped as pure clean greeting!
        self.tg.chat_bios[40004] = {"id": 40004, "first_name": "甜心", "bio": "看片福利进群 @xxx_channel"}
        self.clf.verdict = Verdict("spam", 0.95, "profile_bio_spam", "空壳打招呼配合色情频道简介引流", used_llm=True)
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_1",
                "message_id": 601,
                "chat": {"id": 40004, "type": "private"},
                "from": {"id": 40004, "first_name": "甜心"},
                "text": "哈喽",
            }
        )
        self.assertEqual(self.clf.calls, 1)
        self.assertEqual(self.tg.deleted_batches, [("bc_1", [601])])

    def test_via_bot_inline_button_fast_rule_zero_llm(self) -> None:
        sig = extract_signals(
            {
                "text": "全网最低价",
                "via_bot": {"username": "PostBot"},
                "reply_markup": {"inline_keyboard": [[{"text": "点击进入", "url": "https://t.me/spam"}]]},
                "from": {"id": 50005, "first_name": "Ad"},
            }
        )
        v = fast_rule_check(sig, [])
        self.assertIsNotNone(v)
        assert v is not None
        self.assertEqual(v.verdict, "spam")
        self.assertFalse(v.used_llm)

    def test_recycle_allow_callback_whitelists_peer(self) -> None:
        self.clf.verdict = Verdict("spam", 0.90, "promo_ad", "疑似推广", used_llm=True)
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_1",
                "message_id": 701,
                "chat": {"id": 60006, "type": "private"},
                "from": {"id": 60006, "first_name": "RealPerson"},
                "text": "你好，我是隔壁公司的商务",
            }
        )
        entries = self.store.list_recent_recycle(10001)
        self.assertEqual(len(entries), 1)
        eid = entries[0]["id"]

        self.svc.handle_callback_query(
            {
                "id": "cb_99",
                "from": {"id": 10001},
                "data": f"allow:{eid}",
                "message": {"chat": {"id": 10001}, "message_id": 1},
            }
        )
        self.assertEqual(self.store.get_peer(10001, 60006)["status"], "trusted")

    def test_other_user_cannot_bind_or_consume_llm(self) -> None:
        # Another user 99999 tries to bind @example_adblock_bot in their Telegram Business settings
        self.svc.handle_business_connection(
            {
                "id": "bc_intruder",
                "user": {"id": 99999, "first_name": "Freeloader"},
                "user_chat_id": 99999,
                "is_enabled": True,
                "rights": {"can_read_messages": True, "can_delete_all_messages": True},
            }
        )
        self.assertIsNone(self.store.get_connection("bc_intruder"))
        self.assertEqual(self.tg.sent_messages, [])

        # Intruder's business_message arrives -> ignored, 0 LLM calls!
        self.tg.connections["bc_intruder"] = {
            "id": "bc_intruder",
            "user": {"id": 99999, "first_name": "Freeloader"},
            "user_chat_id": 99999,
            "is_enabled": True,
            "rights": {"can_read_messages": True, "can_delete_all_messages": True},
        }
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_intruder",
                "message_id": 888,
                "chat": {"id": 77777, "type": "private"},
                "from": {"id": 77777, "first_name": "Spammer"},
                "text": "加V看福利",
            }
        )
        self.assertEqual(self.clf.calls, 0)
        self.assertEqual(self.tg.deleted_batches, [])

    def test_clickable_whitelist_links_and_inline_unallow_undo(self) -> None:
        # Peer A: no username (tg://user?id= link)
        self.tg.chat_bios[200101] = {"id": 200101, "first_name": "Alice", "last_name": "Example"}
        self.store.set_peer_status(10001, 200101, "trusted", "manual_allow")
        # Peer B: has username + private forwards, initially uncached profile (owner_replied)
        self.tg.chat_bios[200102] = {
            "id": 200102,
            "first_name": "Bob Demo",
            "username": "bob_demo",
            "has_private_forwards": True,
        }
        self.store.set_peer_status(10001, 200102, "trusted", "owner_replied")

        self.svc.handle_bot_message(
            {
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001},
                "text": "/whitelist",
            }
        )
        self.assertEqual(len(self.tg.sent_messages), 1)
        sent = self.tg.sent_messages[-1]
        self.assertIn('<a href="tg://user?id=200101">Alice Example</a>', sent["text"])
        self.assertIn('<a href="https://t.me/bob_demo">Bob Demo</a> (@bob_demo)', sent["text"])
        self.assertIn("你主动回过消息", sent["text"])
        kb_flat = [b["callback_data"] for row in sent["reply_markup"]["inline_keyboard"] for b in row]
        self.assertIn("unallow_p:200101", kb_flat)
        self.assertIn("unallow_p:200102", kb_flat)

        # Tap inline remove button -> removes from whitelist and offers 1-tap undo
        self.svc.handle_callback_query(
            {
                "id": "cb_unallow_1",
                "from": {"id": 10001},
                "data": "unallow_p:200101",
                "message": {"chat": {"id": 10001}, "message_id": 10},
            }
        )
        self.assertEqual(self.store.get_peer(10001, 200101)["status"], "unknown")
        edited = self.tg.edited_messages[-1]
        edit_kb = [b["callback_data"] for row in edited["reply_markup"]["inline_keyboard"] for b in row]
        self.assertIn("reallow_p:200101", edit_kb)

        # Tap undo -> back to trusted!
        self.svc.handle_callback_query(
            {
                "id": "cb_reallow_1",
                "from": {"id": 10001},
                "data": "reallow_p:200101",
                "message": {"chat": {"id": 10001}, "message_id": 10},
            }
        )
        self.assertEqual(self.store.get_peer(10001, 200101)["status"], "trusted")

    def test_multi_user_auth_isolation_quota_and_admin_revoke(self) -> None:
        # 1. Unauthorized friend sends /start -> gets their own numeric ID, not /status
        self.tg.chat_bios[20088] = {"id": 20088, "first_name": "小明", "username": "xiaoming_tg"}
        self.svc.handle_bot_message(
            {
                "chat": {"id": 20088, "type": "private"},
                "from": {"id": 20088, "first_name": "小明", "username": "xiaoming_tg"},
                "text": "/start",
            }
        )
        self.assertEqual(len(self.tg.sent_messages), 1)
        self.assertEqual(self.tg.sent_messages[-1]["chat_id"], 20088)
        self.assertIn("<code>20088</code>", self.tg.sent_messages[-1]["text"])
        self.assertIn("仅对授权用户开放", self.tg.sent_messages[-1]["text"])

        # 2. Admin authorizes 20088 via /adduser -> friend receives welcome push
        self.tg.sent_messages.clear()
        self.svc.handle_bot_message(
            {
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001},
                "text": "/adduser 20088 群友小明",
            }
        )
        self.assertTrue(self.svc.is_owner(20088))
        self.assertFalse(self.svc.is_admin(20088))
        chats_notified = {m["chat_id"] for m in self.tg.sent_messages}
        self.assertEqual(chats_notified, {10001, 20088})

        # 3. Friend binds Telegram Business -> accepted; isolated recycle bin & alerts
        self.tg.sent_messages.clear()
        self.svc.handle_business_connection(
            {
                "id": "bc_friend",
                "user": {"id": 20088, "first_name": "小明", "username": "xiaoming_tg"},
                "user_chat_id": 20088,
                "is_enabled": True,
                "rights": {"can_read_messages": True, "can_delete_all_messages": True},
            }
        )
        self.assertIsNotNone(self.store.get_connection("bc_friend"))
        self.assertEqual(self.tg.sent_messages[-1]["chat_id"], 20088)

        # 4. Friend cannot access admin-only /users or nav:users
        self.tg.sent_messages.clear()
        self.svc.handle_bot_message(
            {"chat": {"id": 20088, "type": "private"}, "from": {"id": 20088}, "text": "/users"}
        )
        self.assertEqual(self.tg.sent_messages, [])
        self.svc.handle_callback_query(
            {
                "id": "cb_guest_users",
                "from": {"id": 20088},
                "data": "nav:users",
                "message": {"chat": {"id": 20088}, "message_id": 5},
            }
        )
        self.assertEqual(self.tg.callback_answers[-1], ("cb_guest_users", "仅管理员可操作"))

        # 5. Admin sets daily LLM quota to 1 for friend -> 1st spam calls LLM, 2nd skips LLM, fast-rule still deletes!
        self.svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/setlimit 20088 1"}
        )
        self.tg.sent_messages.clear()
        self.clf.verdict = Verdict("spam", 0.95, "promo_ad", "刷单推广", used_llm=True)
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_friend",
                "message_id": 901,
                "chat": {"id": 55001, "type": "private"},
                "from": {"id": 55001, "first_name": "SpamA"},
                "text": "日结兼职加微 abc",
            }
        )
        self.assertEqual(self.clf.calls, 1)
        self.assertEqual(self.tg.deleted_batches[-1], ("bc_friend", [901]))
        # Alert went ONLY to friend 20088, and admin's recycle bin stays isolated (empty)!
        self.assertEqual(self.tg.sent_messages[-1]["chat_id"], 20088)
        self.assertEqual(len(self.store.list_recent_recycle(20088)), 1)
        self.assertEqual(len(self.store.list_recent_recycle(10001)), 0)

        # 2nd LLM-needing message hits quota (1/1) -> LLM skipped!
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_friend",
                "message_id": 902,
                "chat": {"id": 55002, "type": "private"},
                "from": {"id": 55002, "first_name": "SpamB"},
                "text": "加V看福利哦",
            }
        )
        self.assertEqual(self.clf.calls, 1)

        # Free fast-rule (via_bot + inline URL button) STILL deletes even after LLM quota exhausted!
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_friend",
                "message_id": 903,
                "chat": {"id": 55003, "type": "private"},
                "from": {"id": 55003, "first_name": "SpamC"},
                "text": "低价卡密",
                "via_bot": {"username": "PostBot"},
                "reply_markup": {"inline_keyboard": [[{"text": "进群", "url": "https://t.me/ad"}]]},
            }
        )
        self.assertEqual(self.clf.calls, 1)
        self.assertEqual(self.tg.deleted_batches[-1], ("bc_friend", [903]))

        # 6. Admin removes 20088 via /users inline button -> immediate revocation + 1-tap undo restores note & limit
        self.svc.handle_callback_query(
            {
                "id": "cb_del_u",
                "from": {"id": 10001},
                "data": "deluser_p:20088",
                "message": {"chat": {"id": 10001}, "message_id": 20},
            }
        )
        self.assertFalse(self.svc.is_owner(20088))
        # Revoked user's business messages are immediately ignored (0 deletes, 0 LLM)
        before_del = len(self.tg.deleted_batches)
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_friend",
                "message_id": 904,
                "chat": {"id": 55004, "type": "private"},
                "from": {"id": 55004, "first_name": "SpamD"},
                "text": "低价卡密",
                "via_bot": {"username": "PostBot"},
                "reply_markup": {"inline_keyboard": [[{"text": "进群", "url": "https://t.me/ad"}]]},
            }
        )
        self.assertEqual(len(self.tg.deleted_batches), before_del)

        # Undo restore preserves note & custom daily_llm_limit=1
        self.svc.handle_callback_query(
            {
                "id": "cb_readd_u",
                "from": {"id": 10001},
                "data": "readduser_p:20088",
                "message": {"chat": {"id": 10001}, "message_id": 20},
            }
        )
        self.assertTrue(self.svc.is_owner(20088))
        restored = self.store.get_allowed_user(20088)
        assert restored is not None
        self.assertEqual(restored["note"], "群友小明")
        self.assertEqual(restored["daily_llm_limit"], 1)

    def test_contact_card_and_poll_signals_extracted_for_detection(self) -> None:
        # Real bypass case: stranger sends a Telegram contact card with promo name & phone, empty text
        msg = {
            "business_connection_id": "bc_1",
            "message_id": 950,
            "chat": {"id": 88001, "type": "private"},
            "from": {"id": 88001, "first_name": "Test", "last_name": "Sender", "is_premium": True},
            "contact": {
                "phone_number": "+1 555 010 0199",
                "first_name": "源头Ai产品/官Key 主页万人交流群",
                "user_id": 999888,
            },
        }
        sig = extract_signals(msg)
        self.assertEqual(sig["media_kind"], "contact")
        self.assertEqual(sig["contact_info"]["name"], "源头Ai产品/官Key 主页万人交流群")
        self.assertIn("源头Ai产品/官Key 主页万人交流群", sig["extra_text"])
        self.assertIn("+1 555 010 0199", sig["extra_text"])

        # Fast-rule does NOT falsely dismiss contact card as ham; hands off to LLM -> spam deleted!
        self.assertIsNone(fast_rule_check(sig, []))
        self.clf.verdict = Verdict("spam", 0.96, "promo_ad", "陌生人发送营销引流联系人名片", used_llm=True)
        self.svc.handle_business_message(msg)
        self.assertEqual(self.clf.calls, 1)
        self.assertEqual(self.tg.deleted_batches[-1], ("bc_1", [950]))
        entries = self.store.list_recent_recycle(10001)
        self.assertIn("源头Ai产品/官Key 主页万人交流群", entries[0]["content_summary"])

        # Hard-black term inside contact card triggers 0-LLM fast rule immediately!
        black_sig = extract_signals(
            {
                "from": {"id": 88002, "first_name": "Ad"},
                "contact": {"first_name": "同城约炮 看片群 主页有福利", "phone_number": "+1000"},
            }
        )
        bv = fast_rule_check(black_sig, [])
        self.assertIsNotNone(bv)
        assert bv is not None
        self.assertEqual(bv.verdict, "spam")
        self.assertFalse(bv.used_llm)

        # Poll / venue / document filename signals extracted too
        poll_sig = extract_signals(
            {
                "from": {"id": 88003, "first_name": "PollAd"},
                "poll": {"question": "免费领官Key进群吗", "options": [{"text": "进主页群"}, {"text": "联系客服"}]},
            }
        )
        self.assertEqual(poll_sig["media_kind"], "poll")
        self.assertIn("免费领官Key进群吗", poll_sig["extra_text"])

    def test_validate_base_url_and_mask_api_key(self) -> None:
        self.assertEqual(mask_api_key("sk-1234567890abcdef"), "sk-12***cdef")
        self.assertEqual(mask_api_key("short"), "*****")

        ok, norm = validate_base_url("https://api.openai.com/v1/chat/completions/", resolve_dns=False)
        self.assertTrue(ok)
        self.assertEqual(norm, "https://api.openai.com/v1")

        for bad in (
            "http://api.openai.com/v1",
            "https://localhost/v1",
            "https://127.0.0.1/v1",
            "https://10.0.0.5/v1",
            "https://169.254.169.254/latest",
            "https://[::1]/v1",
            "https://user:pass@api.openai.com/v1",
            "https://api.openai.com/v1?foo=bar",
        ):
            ok_bad, _reason = validate_base_url(bad, resolve_dns=False)
            self.assertFalse(ok_bad, f"Expected rejected URL: {bad}")

    def test_byok_full_lifecycle_isolation_and_fail_closed(self) -> None:
        created_byok: list[FakeClassifier] = []
        next_probe: list[tuple[bool, str]] = [(True, "连通正常（35 ms）")]
        next_classify_exc: list[Exception | None] = [None]

        def factory(base_url: str, api_key: str, model: str) -> FakeClassifier:
            inst = FakeClassifier(
                verdict=Verdict("spam", 0.96, "promo_ad", "自有Key识别广告", used_llm=True),
                base_url=base_url,
                api_key=api_key,
                model=model,
                probe_result=next_probe[0],
                raise_on_classify=next_classify_exc[0],
            )
            created_byok.append(inst)
            return inst

        svc = AdBlockService(
            self.store,
            self.tg,
            self.clf,  # type: ignore[arg-type]
            classifier_factory=factory,
            resolve_base_url_dns=False,
        )

        # Authorize friend 20088 with strict default quota = 1 and bind their business connection
        svc.handle_bot_message({"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/adduser 20088 朋友A"})
        svc.handle_bot_message({"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/setlimit 20088 1"})
        svc.handle_business_connection(
            {
                "id": "bc_byok",
                "user": {"id": 20088, "first_name": "朋友A"},
                "user_chat_id": 20088,
                "is_enabled": True,
                "rights": {"can_read_messages": True, "can_delete_all_messages": True},
            }
        )

        # Unauthorized stranger 99999 cannot set API key
        svc.handle_bot_message(
            {
                "chat": {"id": 99999, "type": "private"},
                "from": {"id": 99999},
                "message_id": 500,
                "text": "/setkey sk-stranger-1234567890",
            }
        )
        self.assertIsNone(self.store.get_user_api_config(99999))
        self.assertEqual(created_byok, [])

        # Friend uses up 1/1 default quota
        self.clf.verdict = Verdict("spam", 0.93, "promo_ad", "默认模型拦截", used_llm=True)
        svc.handle_business_message(
            {
                "business_connection_id": "bc_byok",
                "message_id": 1001,
                "chat": {"id": 70001, "type": "private"},
                "from": {"id": 70001, "first_name": "Spam1"},
                "text": "加V领福利",
            }
        )
        self.assertEqual(self.clf.calls, 1)
        # 2nd message hits 1/1 default limit -> skipped
        svc.handle_business_message(
            {
                "business_connection_id": "bc_byok",
                "message_id": 1002,
                "chat": {"id": 70002, "type": "private"},
                "from": {"id": 70002, "first_name": "Spam2"},
                "text": "低价出售官Key",
            }
        )
        self.assertEqual(self.clf.calls, 1)

        # Friend opens 3-step guided wizard via button: Step 1 Base URL -> Step 2 API Key -> Step 3 Model
        self.tg.sent_messages.clear()
        svc.handle_callback_query(
            {
                "id": "cb_prompt",
                "from": {"id": 20088},
                "data": "apikey:prompt",
                "message": {"chat": {"id": 20088}, "message_id": 33},
            }
        )
        self.assertIn("第 1/3 步：Base URL", self.tg.edited_messages[-1]["text"])
        # Step 1: send custom Base URL (with trailing /chat/completions to test normalization)
        svc.handle_bot_message(
            {
                "chat": {"id": 20088, "type": "private"},
                "from": {"id": 20088},
                "message_id": 776,
                "text": "https://api.friend.example/v1/chat/completions",
            }
        )
        self.assertIn("第 2/3 步：API Key", self.tg.sent_messages[-1]["text"])
        # Step 2: send API Key -> plaintext message MUST be deleted immediately
        secret_key = "sk-friend-secret-key-9988"
        svc.handle_bot_message(
            {
                "chat": {"id": 20088, "type": "private"},
                "from": {"id": 20088},
                "message_id": 777,
                "text": secret_key,
            }
        )
        self.assertIn((20088, 777), self.tg.deleted_bot_messages)
        self.assertIn("第 3/3 步：选择或输入模型", self.tg.sent_messages[-1]["text"])
        self.assertNotIn(secret_key, self.tg.sent_messages[-1]["text"])
        # Step 3: send model name -> probed, saved, never echoed key in full
        svc.handle_bot_message(
            {
                "chat": {"id": 20088, "type": "private"},
                "from": {"id": 20088},
                "message_id": 778,
                "text": "gpt-4o-mini",
            }
        )
        self.assertTrue(self.tg.sent_messages)
        reply_txt = self.tg.sent_messages[-1]["text"]
        self.assertNotIn(secret_key, reply_txt)
        self.assertIn("sk-fr***9988", reply_txt)
        self.assertIn("https://api.friend.example/v1", reply_txt)
        self.assertIn("gpt-4o-mini", reply_txt)

        saved_cfg = self.store.get_user_api_config(20088)
        assert saved_cfg is not None
        self.assertEqual(saved_cfg["base_url"], "https://api.friend.example/v1")
        self.assertEqual(saved_cfg["model"], "gpt-4o-mini")

        # Now friend receives 2 more spam messages -> BOTH bypass 1/1 default limit and use friend's own classifier!
        default_calls_before = self.clf.calls
        for mid, pid in ((1003, 70003), (1004, 70004)):
            svc.handle_business_message(
                {
                    "business_connection_id": "bc_byok",
                    "message_id": mid,
                    "chat": {"id": pid, "type": "private"},
                    "from": {"id": pid, "first_name": f"Spam{mid}"},
                    "text": "加主页交流群领API",
                }
            )
        self.assertEqual(self.clf.calls, default_calls_before)
        self.assertEqual(self.tg.deleted_batches[-2:], [("bc_byok", [1003]), ("bc_byok", [1004])])
        self.assertEqual(created_byok[-1].api_key, secret_key)
        self.assertEqual(created_byok[-1].model, "gpt-4o-mini")

        # Admin /users shows BYOK badge without leaking friend's key or URL
        self.tg.sent_messages.clear()
        svc.handle_bot_message({"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/users"})
        users_txt = self.tg.sent_messages[-1]["text"]
        self.assertIn("🔑自有Key", users_txt)
        self.assertNotIn(secret_key, users_txt)
        self.assertNotIn("api.friend.example", users_txt)

        # Failed /setkey probe does NOT overwrite existing working config
        next_probe[0] = (False, "API Key 无效或未授权 (HTTP 401)")
        svc.handle_bot_message(
            {
                "chat": {"id": 20088, "type": "private"},
                "from": {"id": 20088},
                "message_id": 778,
                "text": "/setkey sk-broken-key-000000",
            }
        )
        self.assertIn((20088, 778), self.tg.deleted_bot_messages)
        still_cfg = self.store.get_user_api_config(20088)
        assert still_cfg is not None
        self.assertEqual(still_cfg["api_key"], secret_key)

        # Runtime BYOK failure MUST NOT fall back to admin default key, and sends rate-limited notice once
        next_classify_exc[0] = RuntimeError("upstream down")
        self.tg.sent_messages.clear()
        for mid, pid in ((1005, 70005), (1006, 70006)):
            svc.handle_business_message(
                {
                    "business_connection_id": "bc_byok",
                    "message_id": mid,
                    "chat": {"id": pid, "type": "private"},
                    "from": {"id": pid, "first_name": f"Spam{mid}"},
                    "text": "测试自有key故障不回退",
                }
            )
        self.assertEqual(self.clf.calls, default_calls_before)
        err_notices = [m for m in self.tg.sent_messages if m["chat_id"] == 20088 and "自有 API Key 调用失败" in m["text"]]
        self.assertEqual(len(err_notices), 1)

        # Admin uses 2-token `/setkey key model` (defaults Base URL to OpenAI official)
        next_probe[0] = (True, "连通正常（28 ms）")
        next_classify_exc[0] = None
        svc.handle_bot_message(
            {
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001},
                "message_id": 800,
                "text": "/setkey sk-admin-custom-1234 gpt-4o-mini",
            }
        )
        self.assertIn((10001, 800), self.tg.deleted_bot_messages)
        admin_cfg = self.store.get_user_api_config(10001)
        assert admin_cfg is not None
        self.assertEqual(admin_cfg["base_url"], "https://api.openai.com/v1")
        self.assertEqual(admin_cfg["model"], "gpt-4o-mini")
        self.assertEqual(created_byok[-1].base_url, "https://api.openai.com/v1")

        # Friend clears custom key via button -> back to default channel
        svc.handle_callback_query(
            {
                "id": "cb_clear",
                "from": {"id": 20088},
                "data": "apikey:clear",
                "message": {"chat": {"id": 20088}, "message_id": 34},
            }
        )
        self.assertIsNone(self.store.get_user_api_config(20088))

    def test_global_default_byok_only_and_setlimit_override(self) -> None:
        # Newly added user defaults to LIMIT_BYOK_ONLY (-1)
        self.svc.handle_bot_message({"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/adduser 30088 新朋友"})
        rec = self.store.get_allowed_user(30088)
        assert rec is not None
        self.assertEqual(rec["daily_llm_limit"], LIMIT_BYOK_ONLY)
        welcome_msgs = [m for m in self.tg.sent_messages if m["chat_id"] == 30088]
        self.assertTrue(welcome_msgs)
        self.assertIn("配置我的 API Key", str(welcome_msgs[-1].get("reply_markup")))

        self.svc.handle_business_connection(
            {
                "id": "bc_newbie",
                "user": {"id": 30088, "first_name": "新朋友"},
                "user_chat_id": 30088,
                "is_enabled": True,
                "rights": {"can_read_messages": True, "can_delete_all_messages": True},
            }
        )

        # Admin /users shows 待填Key badge; user /status shows 待配置自有 API Key
        self.tg.sent_messages.clear()
        self.svc.handle_bot_message({"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/users"})
        self.assertIn("⏳待填Key", self.tg.sent_messages[-1]["text"])
        self.svc.handle_bot_message({"chat": {"id": 30088, "type": "private"}, "from": {"id": 30088}, "text": "/status"})
        self.assertIn("待配置自有 API Key", self.tg.sent_messages[-1]["text"])

        # Incoming LLM-requiring message does NOT consume admin default key and notifies once per hour
        self.tg.sent_messages.clear()
        for mid, pid in ((1101, 80001), (1102, 80002)):
            self.svc.handle_business_message(
                {
                    "business_connection_id": "bc_newbie",
                    "message_id": mid,
                    "chat": {"id": pid, "type": "private"},
                    "from": {"id": pid, "first_name": f"Ad{mid}"},
                    "text": "加V看福利哦",
                }
            )
        self.assertEqual(self.clf.calls, 0)
        req_notices = [m for m in self.tg.sent_messages if m["chat_id"] == 30088 and "尚未配置自有 API Key" in m["text"]]
        self.assertEqual(len(req_notices), 1)

        # Free fast-rule still deletes even without a key
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_newbie",
                "message_id": 1103,
                "chat": {"id": 80003, "type": "private"},
                "from": {"id": 80003, "first_name": "FastAd"},
                "text": "低价卡密",
                "via_bot": {"username": "PostBot"},
                "reply_markup": {"inline_keyboard": [[{"text": "进群", "url": "https://t.me/ad"}]]},
            }
        )
        self.assertEqual(self.clf.calls, 0)
        self.assertEqual(self.tg.deleted_batches[-1], ("bc_newbie", [1103]))

        # Admin can grant temporary default quota and toggle back via `/setlimit ID byok`
        self.svc.handle_bot_message({"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/setlimit 30088 5"})
        self.assertEqual(self.store.get_allowed_user(30088)["daily_llm_limit"], 5)  # type: ignore[index]
        self.svc.handle_bot_message({"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/setlimit 30088 byok"})
        self.assertEqual(self.store.get_allowed_user(30088)["daily_llm_limit"], LIMIT_BYOK_ONLY)  # type: ignore[index]

    def test_byok_model_picker_pagination_and_reasoning_effort_controls(self) -> None:
        self.assertEqual(normalize_reasoning_effort("默认"), "")
        self.assertEqual(normalize_reasoning_effort("LOW"), "low")
        self.assertEqual(normalize_reasoning_effort("极高"), "xhigh")
        self.assertIsNone(normalize_reasoning_effort("invalid_level"))

        sample_models = [
            "gpt-6.2-sol",
            "gpt-5.4-mini",
            "gpt-4o-mini",
            "o3-mini",
            "gemini-2.5-flash",
            "gemini-2.5-pro",
            "claude-sonnet-4",
            "deepseek-chat",
            "deepseek-reasoner",
            "qwen-max",
        ]
        created: list[FakeClassifier] = []

        def factory(base_url: str, api_key: str, model: str, reasoning_effort: str = "") -> FakeClassifier:
            # Simulate gpt-4o-mini rejecting any non-empty reasoning_effort with HTTP 400
            if model == "gpt-4o-mini" and reasoning_effort:
                probe_res = (False, "HTTP 400：reasoning_effort not supported for gpt-4o-mini")
            else:
                probe_res = (True, "连通正常（30 ms）")
            inst = FakeClassifier(
                verdict=Verdict("spam", 0.97, "promo_ad", "模型识别广告", used_llm=True),
                base_url=base_url,
                api_key=api_key,
                model=model,
                reasoning_effort=reasoning_effort,
                probe_result=probe_res,
                models_result=(True, sample_models, f"共拉取 {len(sample_models)} 个可用模型"),
            )
            created.append(inst)
            return inst

        svc = AdBlockService(
            self.store,
            self.tg,
            self.clf,  # type: ignore[arg-type]
            classifier_factory=factory,
            resolve_base_url_dns=False,
        )

        # User 10001 sets own API key
        svc.handle_bot_message(
            {
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001},
                "message_id": 2001,
                "text": "/setkey sk-custom-picker-key-1234 https://api.custom.example/v1 gpt-5.4-mini",
            }
        )

        # Open paginated model list (page 0 has 8 models + next page button)
        svc.handle_callback_query(
            {
                "id": "cb_m0",
                "from": {"id": 10001},
                "data": "apikey:models:0",
                "message": {"chat": {"id": 10001}, "message_id": 50},
            }
        )
        p0_kb = [b["callback_data"] for row in self.tg.edited_messages[-1]["reply_markup"]["inline_keyboard"] for b in row]
        self.assertIn("apikey:msel:0", p0_kb)
        self.assertIn("apikey:msel:7", p0_kb)
        self.assertIn("apikey:models:1", p0_kb)

        # Go to page 1 and pick index 8 (deepseek-reasoner)
        svc.handle_callback_query(
            {
                "id": "cb_m1",
                "from": {"id": 10001},
                "data": "apikey:models:1",
                "message": {"chat": {"id": 10001}, "message_id": 50},
            }
        )
        p1_kb = [b["callback_data"] for row in self.tg.edited_messages[-1]["reply_markup"]["inline_keyboard"] for b in row]
        self.assertIn("apikey:msel:8", p1_kb)
        self.assertIn("apikey:msel:9", p1_kb)

        svc.handle_callback_query(
            {
                "id": "cb_msel8",
                "from": {"id": 10001},
                "data": "apikey:msel:8",
                "message": {"chat": {"id": 10001}, "message_id": 50},
            }
        )
        self.assertEqual(self.store.get_user_api_config(10001)["model"], "deepseek-reasoner")  # type: ignore[index]

        # Switch reasoning effort to high via inline button
        svc.handle_callback_query(
            {
                "id": "cb_esel_high",
                "from": {"id": 10001},
                "data": "apikey:esel:high",
                "message": {"chat": {"id": 10001}, "message_id": 50},
            }
        )
        cfg = self.store.get_user_api_config(10001)
        assert cfg is not None
        self.assertEqual(cfg["reasoning_effort"], "high")

        # Runtime business message uses chosen model + reasoning_effort
        svc.handle_business_message(
            {
                "business_connection_id": "bc_1",
                "message_id": 1201,
                "chat": {"id": 91001, "type": "private"},
                "from": {"id": 91001, "first_name": "SpamR"},
                "text": "加主页交流群领API",
            }
        )
        self.assertEqual(created[-1].model, "deepseek-reasoner")
        self.assertEqual(created[-1].reasoning_effort, "high")

        # Switching to non-reasoning model gpt-4o-mini via manual prompt auto-resets unsupported effort to default!
        svc.handle_callback_query(
            {
                "id": "cb_mprompt",
                "from": {"id": 10001},
                "data": "apikey:mprompt",
                "message": {"chat": {"id": 10001}, "message_id": 50},
            }
        )
        self.tg.sent_messages.clear()
        svc.handle_bot_message(
            {
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001},
                "message_id": 2002,
                "text": "gpt-4o-mini",
            }
        )
        cfg2 = self.store.get_user_api_config(10001)
        assert cfg2 is not None
        self.assertEqual(cfg2["model"], "gpt-4o-mini")
        self.assertEqual(cfg2["reasoning_effort"], "")
        self.assertIn("已自动重置为「默认」", self.tg.sent_messages[-1]["text"])

        # Attempting to set effort=high on gpt-4o-mini is rejected cleanly without mutating DB
        self.tg.sent_messages.clear()
        svc.handle_bot_message(
            {
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001},
                "message_id": 2003,
                "text": "/seteffort high",
            }
        )
        self.assertEqual(self.store.get_user_api_config(10001)["reasoning_effort"], "")  # type: ignore[index]
        self.assertIn("不支持思考强度", self.tg.sent_messages[-1]["text"])

    def test_legacy_user_api_configs_schema_auto_migrates_reasoning_effort(self) -> None:
        import sqlite3

        legacy_path = Path(self.tmp.name) / "legacy.sqlite"
        conn = sqlite3.connect(str(legacy_path))
        conn.execute(
            """
            CREATE TABLE user_api_configs (
                owner_user_id INTEGER PRIMARY KEY,
                api_key TEXT NOT NULL,
                base_url TEXT NOT NULL DEFAULT '',
                model TEXT NOT NULL DEFAULT '',
                updated_at INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            "INSERT INTO user_api_configs VALUES (12345, 'sk-old-12345678', 'https://api.openai.com/v1', 'gpt-4o-mini', 100)"
        )
        conn.commit()
        conn.close()

        migrated_store = Store(legacy_path)
        try:
            row = migrated_store.get_user_api_config(12345)
            assert row is not None
            self.assertEqual(row["api_key"], "sk-old-12345678")
            self.assertEqual(row["reasoning_effort"], "")
            self.assertTrue(migrated_store.update_user_api_effort(12345, "low"))
            self.assertEqual(migrated_store.get_user_api_config(12345)["reasoning_effort"], "low")  # type: ignore[index]
        finally:
            migrated_store.close()

    def test_prompt_stays_active_on_failure_and_auto_discovers_model_for_custom_base(self) -> None:
        def factory(base_url: str, api_key: str, model: str, reasoning_effort: str = "") -> FakeClassifier:
            if api_key == "sk-bad-key-00000000":
                return FakeClassifier(
                    base_url=base_url,
                    api_key=api_key,
                    model=model,
                    reasoning_effort=reasoning_effort,
                    probe_result=(False, "API Key 无效或未授权 (HTTP 401)"),
                    models_result=(False, [], "API Key 无效或未授权 (HTTP 401)"),
                )
            if base_url == "https://api.deepseek.com":
                ok_m = model in ("deepseek-flash", "deepseek-v4-pro")
                return FakeClassifier(
                    base_url=base_url,
                    api_key=api_key,
                    model=model,
                    reasoning_effort=reasoning_effort,
                    probe_result=(True, "连通正常（50 ms）") if ok_m else (False, "HTTP 400：unsupported model"),
                    models_result=(True, ["deepseek-flash", "deepseek-v4-pro"], "共拉取 2 个可用模型"),
                )
            if base_url == "https://api.openai.com/v1":
                ok_m = model in ("gpt-5-mini", "gpt-4o-mini")
                return FakeClassifier(
                    base_url=base_url,
                    api_key=api_key,
                    model=model,
                    reasoning_effort=reasoning_effort,
                    probe_result=(True, "连通正常（40 ms）") if ok_m else (False, "HTTP 404：model not found"),
                    models_result=(True, ["gpt-5-mini", "gpt-4o-mini"], "共拉取 2 个可用模型"),
                )
            return FakeClassifier(base_url=base_url, api_key=api_key, model=model, reasoning_effort=reasoning_effort)

        svc = AdBlockService(
            self.store,
            self.tg,
            self.clf,  # type: ignore[arg-type]
            classifier_factory=factory,
            resolve_base_url_dns=False,
        )

        # Flow A: 3-step wizard with per-step failure retention + DeepSeek auto-detect model button
        svc.handle_callback_query(
            {
                "id": "cb_p1",
                "from": {"id": 10001},
                "data": "apikey:prompt",
                "message": {"chat": {"id": 10001}, "message_id": 60},
            }
        )
        # Step 1 failure (http:// rejected) -> stays in Step 1 so user directly retries!
        self.tg.sent_messages.clear()
        svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "message_id": 3000, "text": "http://api.deepseek.com"}
        )
        self.assertIn("当前仍处于第 1/3 步", self.tg.sent_messages[-1]["text"])
        # Step 1 retry directly with https://api.deepseek.com -> moves to Step 2
        svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "message_id": 3001, "text": "https://api.deepseek.com"}
        )
        self.assertIn("第 2/3 步：API Key", self.tg.sent_messages[-1]["text"])

        # Step 2 failure (401 bad key) -> plaintext deleted, stays in Step 2!
        svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "message_id": 3002, "text": "sk-bad-key-00000000"}
        )
        self.assertIn((10001, 3002), self.tg.deleted_bot_messages)
        self.assertIn("当前仍处于第 2/3 步", self.tg.sent_messages[-1]["text"])

        # Step 2 retry directly with good key -> deleted, prefetches /models, enters Step 3 with quick model buttons!
        svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "message_id": 3003, "text": "sk-good-deepseek-123456"}
        )
        self.assertIn((10001, 3003), self.tg.deleted_bot_messages)
        self.assertIn("第 3/3 步：选择或输入模型", self.tg.sent_messages[-1]["text"])
        step3_kb = [b["callback_data"] for row in self.tg.sent_messages[-1]["reply_markup"]["inline_keyboard"] for b in row]
        self.assertIn("apikey:wiz_model_auto", step3_kb)
        self.assertIn("apikey:wiz_msel:0", step3_kb)

        # Step 3 failure (bad model name) -> stays in Step 3 keeping Base URL & Key!
        svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "message_id": 3004, "text": "wrong-model"}
        )
        self.assertIn("当前仍处于第 3/3 步", self.tg.sent_messages[-1]["text"])
        self.assertIsNone(self.store.get_user_api_config(10001))

        # Step 3 click "自动检测模型" button -> auto-picks deepseek-flash & saves!
        svc.handle_callback_query(
            {
                "id": "cb_auto",
                "from": {"id": 10001},
                "data": "apikey:wiz_model_auto",
                "message": {"chat": {"id": 10001}, "message_id": 62},
            }
        )
        cfg = self.store.get_user_api_config(10001)
        assert cfg is not None
        self.assertEqual(cfg["base_url"], "https://api.deepseek.com")
        self.assertEqual(cfg["model"], "deepseek-flash")

        # Flow B: Click "默认 OpenAI 官方" button + send key + reply "跳过" -> OpenAI official + auto-detected gpt-5-mini!
        svc.handle_callback_query(
            {
                "id": "cb_p2",
                "from": {"id": 10001},
                "data": "apikey:prompt",
                "message": {"chat": {"id": 10001}, "message_id": 63},
            }
        )
        svc.handle_callback_query(
            {
                "id": "cb_def_oai",
                "from": {"id": 10001},
                "data": "apikey:wiz_base_default",
                "message": {"chat": {"id": 10001}, "message_id": 63},
            }
        )
        self.assertIn("https://api.openai.com/v1", self.tg.edited_messages[-1]["text"])
        svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "message_id": 3005, "text": "sk-good-openai-999999"}
        )
        svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "message_id": 3006, "text": "跳过"}
        )
        cfg_oai = self.store.get_user_api_config(10001)
        assert cfg_oai is not None
        self.assertEqual(cfg_oai["base_url"], "https://api.openai.com/v1")
        self.assertEqual(cfg_oai["model"], "gpt-5-mini")

        # Guided manual model prompt also stays active on invalid model so user can immediately retry
        svc.handle_callback_query(
            {
                "id": "cb_mp1",
                "from": {"id": 10001},
                "data": "apikey:mprompt",
                "message": {"chat": {"id": 10001}, "message_id": 64},
            }
        )
        self.tg.sent_messages.clear()
        svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "message_id": 3007, "text": "nonexistent-model"}
        )
        self.assertIn("当前仍处于模型输入状态", self.tg.sent_messages[-1]["text"])
        self.assertEqual(self.store.get_user_api_config(10001)["model"], "gpt-5-mini")  # type: ignore[index]

        svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "message_id": 3008, "text": "gpt-4o-mini"}
        )
        self.assertEqual(self.store.get_user_api_config(10001)["model"], "gpt-4o-mini")  # type: ignore[index]

    def test_admin_shared_api_config_live_sync_privacy_and_controls(self) -> None:
        created: list[FakeClassifier] = []

        def factory(base_url: str, api_key: str, model: str, reasoning_effort: str = "") -> FakeClassifier:
            inst = FakeClassifier(
                verdict=Verdict("spam", 0.96, "promo_ad", "共享模型识别广告", used_llm=True),
                base_url=base_url,
                api_key=api_key,
                model=model,
                reasoning_effort=reasoning_effort,
                probe_result=(True, "连通正常（30 ms）"),
                models_result=(True, ["deepseek-flash", "deepseek-v4-pro"], "共拉取 2 个可用模型"),
            )
            created.append(inst)
            return inst

        svc = AdBlockService(
            self.store,
            self.tg,
            self.clf,  # type: ignore[arg-type]
            classifier_factory=factory,
            resolve_base_url_dns=False,
        )

        # 1. Admin configures own DeepSeek key + model + effort=low
        admin_secret_1 = "sk-admin-deepseek-secret-1111"
        svc.handle_bot_message(
            {
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001},
                "message_id": 4001,
                "text": f"/setkey {admin_secret_1} https://api.deepseek.com deepseek-flash",
            }
        )
        svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "message_id": 4002, "text": "/seteffort low"}
        )

        # 2. Admin adds friend A with inline button toggle on adduser confirmation card
        self.tg.sent_messages.clear()
        svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/adduser 40001 好友A"}
        )
        admin_card = [m for m in self.tg.sent_messages if m["chat_id"] == 10001][-1]
        card_cbs = [b["callback_data"] for row in admin_card["reply_markup"]["inline_keyboard"] for b in row]
        self.assertIn("sharekey_c:40001", card_cbs)
        self.assertFalse(bool(self.store.get_allowed_user(40001)["share_admin_key"]))  # type: ignore[index]

        # Click "共享我的 API 配置给 TA" on confirmation card -> enabled + notifies friend A
        self.tg.sent_messages.clear()
        svc.handle_callback_query(
            {
                "id": "cb_share_c",
                "from": {"id": 10001},
                "data": "sharekey_c:40001",
                "message": {"chat": {"id": 10001}, "message_id": 70},
            }
        )
        self.assertTrue(bool(self.store.get_allowed_user(40001)["share_admin_key"]))  # type: ignore[index]
        friend_notice = [m for m in self.tg.sent_messages if m["chat_id"] == 40001][-1]["text"]
        self.assertIn("共享 AI 识别配置", friend_notice)
        self.assertIn("deepseek-flash", friend_notice)
        self.assertNotIn(admin_secret_1, friend_notice)
        self.assertNotIn("api.deepseek.com", friend_notice)

        # Friend A binds Telegram Business and checks /status & /apikey -> sees shared model, NEVER admin's key or base_url
        svc.handle_business_connection(
            {
                "id": "bc_shared_a",
                "user": {"id": 40001, "first_name": "好友A"},
                "user_chat_id": 40001,
                "is_enabled": True,
                "rights": {"can_read_messages": True, "can_delete_all_messages": True},
            }
        )
        self.tg.sent_messages.clear()
        svc.handle_bot_message({"chat": {"id": 40001, "type": "private"}, "from": {"id": 40001}, "text": "/status"})
        st_txt = self.tg.sent_messages[-1]["text"]
        self.assertIn("管理员共享配置", st_txt)
        self.assertIn("deepseek-flash", st_txt)
        self.assertNotIn(admin_secret_1, st_txt)
        self.assertNotIn("api.deepseek.com", st_txt)

        # 3. Incoming ad to Friend A uses admin's deepseek-flash + low + admin_secret_1!
        created.clear()
        svc.handle_business_message(
            {
                "business_connection_id": "bc_shared_a",
                "message_id": 5001,
                "chat": {"id": 95001, "type": "private"},
                "from": {"id": 95001, "first_name": "Ad1"},
                "text": "加主页交流群领API",
            }
        )
        self.assertEqual(len(created), 1)
        self.assertEqual(created[-1].api_key, admin_secret_1)
        self.assertEqual(created[-1].base_url, "https://api.deepseek.com")
        self.assertEqual(created[-1].model, "deepseek-flash")
        self.assertEqual(created[-1].reasoning_effort, "low")
        self.assertEqual(self.tg.deleted_batches[-1], ("bc_shared_a", [5001]))

        # 4. LIVE SYNC: Admin changes model -> deepseek-v4-pro, effort -> high, AND rotates key -> Friend A immediately follows!
        admin_secret_2 = "sk-admin-rotated-secret-2222"
        svc.handle_bot_message(
            {
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001},
                "message_id": 4003,
                "text": f"/setkey {admin_secret_2} https://api.deepseek.com deepseek-v4-pro",
            }
        )
        svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "message_id": 4004, "text": "/seteffort high"}
        )
        created.clear()
        svc.handle_business_message(
            {
                "business_connection_id": "bc_shared_a",
                "message_id": 5002,
                "chat": {"id": 95002, "type": "private"},
                "from": {"id": 95002, "first_name": "Ad2"},
                "text": "低价出售官Key加群",
            }
        )
        self.assertEqual(created[-1].api_key, admin_secret_2)
        self.assertEqual(created[-1].model, "deepseek-v4-pro")
        self.assertEqual(created[-1].reasoning_effort, "high")

        # Friend A /status also live-reflects deepseek-v4-pro + 高
        self.tg.sent_messages.clear()
        svc.handle_bot_message({"chat": {"id": 40001, "type": "private"}, "from": {"id": 40001}, "text": "/status"})
        self.assertIn("deepseek-v4-pro", self.tg.sent_messages[-1]["text"])
        self.assertIn("思考:高", self.tg.sent_messages[-1]["text"])
        self.assertNotIn(admin_secret_2, self.tg.sent_messages[-1]["text"])

        # 5. Admin adds friend B directly with `/adduser 40002 好友B 共享` -> shared from day 0!
        self.tg.sent_messages.clear()
        svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/adduser 40002 好友B 共享"}
        )
        rec_b = self.store.get_allowed_user(40002)
        assert rec_b is not None
        self.assertEqual(rec_b["note"], "好友B")
        self.assertEqual(rec_b["share_admin_key"], 1)

        # 6. Admin revokes sharing for Friend A via /users inline button -> immediately falls back to BYOK-only (0 LLM calls)
        svc.handle_callback_query(
            {
                "id": "cb_unshare_p",
                "from": {"id": 10001},
                "data": "unsharekey_p:40001",
                "message": {"chat": {"id": 10001}, "message_id": 71},
            }
        )
        self.assertEqual(self.store.get_allowed_user(40001)["share_admin_key"], 0)  # type: ignore[index]
        created.clear()
        default_before = self.clf.calls
        svc.handle_business_message(
            {
                "business_connection_id": "bc_shared_a",
                "message_id": 5003,
                "chat": {"id": 95003, "type": "private"},
                "from": {"id": 95003, "first_name": "Ad3"},
                "text": "加V看福利哦",
            }
        )
        self.assertEqual(created, [])
        self.assertEqual(self.clf.calls, default_before)

        # 7. Delete + undo restore preserves share_admin_key=1 for Friend B
        svc.handle_callback_query(
            {
                "id": "cb_del_b",
                "from": {"id": 10001},
                "data": "deluser_p:40002",
                "message": {"chat": {"id": 10001}, "message_id": 71},
            }
        )
        svc.handle_callback_query(
            {
                "id": "cb_readd_b",
                "from": {"id": 10001},
                "data": "readduser_p:40002",
                "message": {"chat": {"id": 10001}, "message_id": 71},
            }
        )
        self.assertEqual(self.store.get_allowed_user(40002)["share_admin_key"], 1)  # type: ignore[index]

    def test_bot_commands_include_users_only_for_admin_scope(self) -> None:
        self.tg.command_calls.clear()
        self.svc.sync_bot_commands()
        self.assertEqual(len(self.tg.command_calls), 2)
        default_cmds, default_scope = self.tg.command_calls[0]
        admin_cmds, admin_scope = self.tg.command_calls[1]
        self.assertIsNone(default_scope)
        self.assertNotIn("users", [c["command"] for c in default_cmds])
        self.assertEqual(admin_scope, {"type": "chat", "chat_id": 10001})
        admin_names = [c["command"] for c in admin_cmds]
        self.assertIn("users", admin_names)
        self.assertEqual(admin_names.index("users"), admin_names.index("blacklist") + 1)

        # Fresh instance without explicit owner: only default commands at startup,
        # then admin scope is registered upon first business_connection binding.
        tmp2 = tempfile.TemporaryDirectory()
        self.addCleanup(tmp2.cleanup)
        store2 = Store(Path(tmp2.name) / "fresh.db")
        self.addCleanup(store2.close)
        tg2 = FakeTG()
        svc2 = AdBlockService(store2, tg2, self.clf, explicit_owner_id=None)
        svc2.sync_bot_commands()
        self.assertEqual(len(tg2.command_calls), 1)
        self.assertIsNone(tg2.command_calls[0][1])

        svc2.handle_business_connection(
            {
                "id": "bc_first",
                "user": {"id": 88999, "first_name": "Admin"},
                "user_chat_id": 88999,
                "is_enabled": True,
                "rights": {"can_reply": True, "can_delete_all_messages": True},
            }
        )
        self.assertEqual(len(tg2.command_calls), 2)
        self.assertEqual(tg2.command_calls[1][1], {"type": "chat", "chat_id": 88999})
        self.assertIn("users", [c["command"] for c in tg2.command_calls[1][0]])

        # Explicit owner configured: authorized friend connecting first must NOT get admin menu.
        tmp3 = tempfile.TemporaryDirectory()
        self.addCleanup(tmp3.cleanup)
        store3 = Store(Path(tmp3.name) / "explicit.db")
        self.addCleanup(store3.close)
        store3.add_allowed_user(20088, note="Friend", daily_llm_limit=-1)
        tg3 = FakeTG()
        svc3 = AdBlockService(store3, tg3, self.clf, explicit_owner_id=10001)
        svc3.sync_bot_commands()
        self.assertEqual(len(tg3.command_calls), 2)
        self.assertEqual(tg3.command_calls[1][1], {"type": "chat", "chat_id": 10001})
        svc3.handle_business_connection(
            {
                "id": "bc_friend",
                "user": {"id": 20088, "first_name": "Friend"},
                "user_chat_id": 20088,
                "is_enabled": True,
                "rights": {"can_reply": True, "can_delete_all_messages": True},
            }
        )
        self.assertEqual(len(tg3.command_calls), 2)

    def test_admin_rename_user_via_button_command_and_clear(self) -> None:
        self.tg.chat_bios[50001] = {"id": 50001, "first_name": "Alice", "username": "alice_demo", "bio": ""}
        self.svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/adduser 50001 旧名字"}
        )
        rec = self.store.get_allowed_user(50001)
        assert rec is not None
        self.assertEqual(rec["note"], "旧名字")

        # 1. /users panel renders edit button with current note
        self.tg.sent_messages.clear()
        self.svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/users"}
        )
        kb = self.tg.sent_messages[-1]["reply_markup"]["inline_keyboard"]
        cb_map = {btn["callback_data"]: btn["text"] for row in kb for btn in row}
        self.assertIn("renameuser_p:50001", cb_map)
        self.assertIn("旧名字", cb_map["renameuser_p:50001"])

        # 2. Unauthorized friend cannot trigger rename callback or /renameuser
        self.tg.callback_answers.clear()
        self.svc.handle_callback_query(
            {
                "id": "cb_unauth_rn",
                "from": {"id": 50001},
                "data": "renameuser_p:50001",
                "message": {"chat": {"id": 50001}, "message_id": 10},
            }
        )
        self.assertIn("仅管理员", self.tg.callback_answers[-1][1])
        self.svc.handle_bot_message(
            {"chat": {"id": 50001, "type": "private"}, "from": {"id": 50001}, "text": "/renameuser 50001 越权改名"}
        )
        self.assertEqual(self.store.get_allowed_user(50001)["note"], "旧名字")  # type: ignore[index]

        # 3. Admin taps edit button -> prompt with clear-note button -> replies new name -> updates DB & /users view
        self.tg.edited_messages.clear()
        self.svc.handle_callback_query(
            {
                "id": "cb_rn_1",
                "from": {"id": 10001},
                "data": "renameuser_p:50001",
                "message": {"chat": {"id": 10001}, "message_id": 99},
            }
        )
        prompt_msg = self.tg.edited_messages[-1]
        self.assertIn("旧名字", prompt_msg["text"])
        prompt_cbs = [btn["callback_data"] for row in prompt_msg["reply_markup"]["inline_keyboard"] for btn in row]
        self.assertIn("clearnote_p:50001", prompt_cbs)
        self.assertIn("nav:users", prompt_cbs)

        self.tg.sent_messages.clear()
        self.svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "  小喵  新备注 "}
        )
        self.assertEqual(self.store.get_allowed_user(50001)["note"], "小喵 新备注")  # type: ignore[index]
        self.assertIn("小喵 新备注", self.tg.sent_messages[-1]["text"])
        # Wizard state is cleared so subsequent plain text does not rename again
        self.svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "无关闲聊"}
        )
        self.assertEqual(self.store.get_allowed_user(50001)["note"], "小喵 新备注")  # type: ignore[index]

        # 4. Admin clears note via clearnote_p button -> falls back to TG display name
        self.tg.edited_messages.clear()
        self.svc.handle_callback_query(
            {
                "id": "cb_clr_1",
                "from": {"id": 10001},
                "data": "clearnote_p:50001",
                "message": {"chat": {"id": 10001}, "message_id": 99},
            }
        )
        self.assertEqual(self.store.get_allowed_user(50001)["note"], "")  # type: ignore[index]
        kb_after_clr = self.tg.edited_messages[-1]["reply_markup"]["inline_keyboard"]
        cb_after_clr = {btn["callback_data"]: btn["text"] for row in kb_after_clr for btn in row}
        self.assertIn("Alice", cb_after_clr["renameuser_p:50001"])

        # 5. Admin renames and clears via /renameuser command
        self.svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/renameuser 50001 命令行改名"}
        )
        self.assertEqual(self.store.get_allowed_user(50001)["note"], "命令行改名")  # type: ignore[index]
        self.svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/renameuser 50001 -"}
        )
        self.assertEqual(self.store.get_allowed_user(50001)["note"], "")  # type: ignore[index]

    def test_ad_nickname_greeting_instant_kill_and_clean_names_preserved(self) -> None:
        # 1. Unmistakable ad display names saying "你好"/sticker -> 0-LLM instant delete + read + recycle entry
        ad_names = [
            "源头Ai产品/官Key 主页万人交流群",
            "低价代充ChatGPT/Claude",
            "TG群发拉人 | 24h客服",
            "代 开 会 员",
            "Ｃｈｅａｐ　ＵＳＤＴ　Ｓｈｏｐ",
            "出售飞机老号 自动发卡",
        ]
        for idx, ad_name in enumerate(ad_names, start=1):
            pid = 61000 + idx
            mid = 7100 + idx
            self.tg.chat_bios[pid] = {"id": pid, "first_name": ad_name, "bio": ""}
            self.svc.handle_business_message(
                {
                    "business_connection_id": "bc_1",
                    "message_id": mid,
                    "chat": {"id": pid, "type": "private"},
                    "from": {"id": pid, "first_name": ad_name},
                    "text": "你好",
                }
            )
            self.assertEqual(self.tg.deleted_batches[-1], ("bc_1", [mid]), msg=f"Failed to delete {ad_name}")
        self.assertEqual(self.clf.calls, 0)

        # 2. Spaced obfuscated / single-signal ad name greeting is NOT skipped as clean ham -> escalates to LLM
        self.tg.chat_bios[62001] = {"id": 62001, "first_name": "信 息 直 达", "bio": ""}
        self.clf.verdict = Verdict("spam", 0.92, "profile_bio_spam", "空格拆字营销昵称打招呼引流", used_llm=True)
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_1",
                "message_id": 7201,
                "chat": {"id": 62001, "type": "private"},
                "from": {"id": 62001, "first_name": "信 息 直 达"},
                "text": "你好",
            }
        )
        self.assertEqual(self.clf.calls, 1)
        self.assertEqual(self.tg.deleted_batches[-1], ("bc_1", [7201]))

        # 3. Normal human display names saying "你好" or sending sticker stay clean (0 LLM, 0 deletes)
        clean_names = [
            "发发",
            "白 泽",
            "𝙎𝙪𝙥𝙧𝙚𝙢𝙚",
            "Tony Zhang",
            "Peter Lee",
            "张三 | 运维",
        ]
        del_before = len(self.tg.deleted_batches)
        llm_before = self.clf.calls
        for idx, cname in enumerate(clean_names, start=1):
            pid = 63000 + idx
            mid = 7300 + idx
            self.tg.chat_bios[pid] = {"id": pid, "first_name": cname, "bio": ""}
            self.svc.handle_business_message(
                {
                    "business_connection_id": "bc_1",
                    "message_id": mid,
                    "chat": {"id": pid, "type": "private"},
                    "from": {"id": pid, "first_name": cname},
                    "text": "你好",
                }
            )
        self.assertEqual(len(self.tg.deleted_batches), del_before)
        self.assertEqual(self.clf.calls, llm_before)

    def test_auto_ban_spam_silent_repeat_delete_and_per_user_toggle(self) -> None:
        # 1. Default ON: high-confidence spam is deleted AND auto-blacklisted
        self.tg.chat_bios[64001] = {"id": 64001, "first_name": "SpamBot", "bio": ""}
        self.clf.verdict = Verdict("spam", 0.96, "promo_ad", "推广引流广告", used_llm=True)
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_1",
                "message_id": 8001,
                "chat": {"id": 64001, "type": "private"},
                "from": {"id": 64001, "first_name": "SpamBot"},
                "text": "低价卖号加群领取",
            }
        )
        self.assertEqual(self.clf.calls, 1)
        self.assertEqual(self.tg.deleted_batches[-1], ("bc_1", [8001]))
        peer = self.store.get_peer(10001, 64001)
        self.assertEqual(peer["status"], "blocked")
        self.assertEqual(peer["trust_reason"], "auto_spam_ban")
        card = self.tg.sent_messages[-1]
        self.assertIn("已秒删私聊广告并自动拉黑", card["text"])
        card_cbs = [btn["callback_data"] for row in card["reply_markup"]["inline_keyboard"] for btn in row]
        entry_id = self.store.list_recent_recycle(10001)[0]["id"]
        self.assertIn(f"allow:{entry_id}", card_cbs)
        self.assertIn(f"reset_e:{entry_id}", card_cbs)

        # 2. Repeat messages (even 8 messages > cold_start_max_messages=6) are silently deleted with 0 LLM & 0 new cards
        sent_before = len(self.tg.sent_messages)
        for m in range(8002, 8010):
            self.svc.handle_business_message(
                {
                    "business_connection_id": "bc_1",
                    "message_id": m,
                    "chat": {"id": 64001, "type": "private"},
                    "from": {"id": 64001, "first_name": "SpamBot"},
                    "text": f"继续骚扰 {m}",
                }
            )
            self.assertEqual(self.tg.deleted_batches[-1], ("bc_1", [m]))
        self.assertEqual(self.clf.calls, 1)
        self.assertEqual(len(self.tg.sent_messages), sent_before)

        # 3. /blacklist lists auto-blocked user with clear Chinese reason
        self.svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/blacklist"}
        )
        self.assertIn("秒删自动拉黑", self.tg.sent_messages[-1]["text"])

        # 4. Tapping undo (reset_e) unblocks back to unknown
        self.svc.handle_callback_query(
            {
                "id": "cb_undo_autoban",
                "from": {"id": 10001},
                "data": f"reset_e:{entry_id}",
                "message": {"chat": {"id": 10001}, "message_id": 50},
            }
        )
        self.assertEqual(self.store.get_peer(10001, 64001)["status"], "unknown")

        # 5. Per-user toggle in /status disables auto-ban for owner 10001 without affecting friend 20088
        self.store.add_allowed_user(20088, note="Friend", daily_llm_limit=10)
        self.svc.handle_callback_query(
            {
                "id": "cb_toggle_off",
                "from": {"id": 10001},
                "data": "toggle:autoban",
                "message": {"chat": {"id": 10001}, "message_id": 51},
            }
        )
        self.assertFalse(self.svc._is_auto_ban_enabled(10001))
        self.assertTrue(self.svc._is_auto_ban_enabled(20088))
        self.assertIn("自动拉黑：关", str(self.tg.edited_messages[-1]["reply_markup"]))

        self.tg.chat_bios[64002] = {"id": 64002, "first_name": "Spam2", "bio": ""}
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_1",
                "message_id": 8101,
                "chat": {"id": 64002, "type": "private"},
                "from": {"id": 64002, "first_name": "Spam2"},
                "text": "低价卖号加群领取",
            }
        )
        self.assertEqual(self.tg.deleted_batches[-1], ("bc_1", [8101]))
        self.assertEqual(self.store.get_peer(10001, 64002)["status"], "unknown")
        card2 = self.tg.sent_messages[-1]
        entry2_id = self.store.list_recent_recycle(10001)[0]["id"]
        card2_cbs = [btn["callback_data"] for row in card2["reply_markup"]["inline_keyboard"] for btn in row]
        self.assertIn(f"ban:{entry2_id}", card2_cbs)

    def test_streaming_whitelist_and_per_user_custom_keywords_and_buyer_protection(self) -> None:
        # 1. Built-in streaming media keywords pass at 0 LLM cost with 0 deletions (case-insensitive)
        del_before = len(self.tg.deleted_batches)
        llm_before = self.clf.calls
        streaming_inquiries = [
            "YTB 美区年付",
            "请问油管家庭组还有位置吗",
            "需要奈飞和 Spotify 拼车",
            "Netflix 还有车位吗",
            "Disney+ 年付怎么算",
        ]
        for idx, txt in enumerate(streaming_inquiries, start=1):
            pid = 65000 + idx
            self.tg.chat_bios[pid] = {"id": pid, "first_name": f"Buyer{idx}", "bio": ""}
            self.svc.handle_business_message(
                {
                    "business_connection_id": "bc_1",
                    "message_id": 8500 + idx,
                    "chat": {"id": pid, "type": "private"},
                    "from": {"id": pid, "first_name": f"Buyer{idx}"},
                    "text": txt,
                }
            )
        self.assertEqual(len(self.tg.deleted_batches), del_before)
        self.assertEqual(self.clf.calls, llm_before)

        # 2. Spammer mentioning YouTube WITH external link still goes to LLM and gets deleted!
        self.tg.chat_bios[65101] = {"id": 65101, "first_name": "PromoBot", "bio": ""}
        self.clf.verdict = Verdict("spam", 0.96, "promo_ad", "带外链推销流媒体发卡广告", used_llm=True)
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_1",
                "message_id": 8601,
                "chat": {"id": 65101, "type": "private"},
                "from": {"id": 65101, "first_name": "PromoBot"},
                "text": "低价出售YouTube/Netflix会员 https://t.me/spam_faka",
            }
        )
        self.assertEqual(self.clf.calls, llm_before + 1)
        self.assertEqual(self.tg.deleted_batches[-1], ("bc_1", [8601]))

        # 3. Industry-nickname user sending a substantive buyer inquiry is NOT 0-LLM killed (handed to LLM)
        self.tg.chat_bios[65102] = {"id": 65102, "first_name": "Ai订阅定制账户 小程", "bio": ""}
        self.clf.verdict = Verdict("ham", 0.9, "normal", "买家询货，非推销广告", used_llm=True)
        del_mid = len(self.tg.deleted_batches)
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_1",
                "message_id": 8602,
                "chat": {"id": 65102, "type": "private"},
                "from": {"id": 65102, "first_name": "Ai订阅定制账户 小程"},
                "text": "你有20xgemini的码",
            }
        )
        self.assertEqual(self.clf.calls, llm_before + 2)
        self.assertEqual(len(self.tg.deleted_batches), del_mid)

        # 4. Per-user custom keywords via /addkw, interactive kw:add, kw:del, and user isolation
        self.svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/addkw 香港节点 节点 家宽"}
        )
        self.assertEqual(self.svc._get_user_keywords(10001), ["香港节点", "节点", "家宽"])
        self.assertEqual(self.svc._get_user_keywords(20088), [])

        # Even with a personal forwarding bot in bio, clean inquiry matching custom keyword passes at 0 LLM cost!
        llm_now = self.clf.calls
        self.tg.chat_bios[65103] = {"id": 65103, "first_name": "Aqua", "bio": "快速联系我👉🏻 @aqua4ward_bot"}
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_1",
                "message_id": 8603,
                "chat": {"id": 65103, "type": "private"},
                "from": {"id": 65103, "first_name": "Aqua"},
                "text": "你好，需要一个香港节点",
            }
        )
        self.assertEqual(self.clf.calls, llm_now)
        self.assertEqual(len(self.tg.deleted_batches), del_mid)

        # Interactive add + delete + clear
        self.svc.handle_callback_query(
            {
                "id": "cb_kw_add",
                "from": {"id": 10001},
                "data": "kw:add",
                "message": {"chat": {"id": 10001}, "message_id": 88},
            }
        )
        self.svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "Gemini, Claude"}
        )
        self.assertIn("Gemini", self.svc._get_user_keywords(10001))
        self.assertIn("Claude", self.svc._get_user_keywords(10001))
        self.svc.handle_callback_query(
            {
                "id": "cb_kw_del",
                "from": {"id": 10001},
                "data": "kw:del:0",
                "message": {"chat": {"id": 10001}, "message_id": 88},
            }
        )
        self.assertNotIn("香港节点", self.svc._get_user_keywords(10001))
        self.svc.handle_callback_query(
            {
                "id": "cb_kw_clear",
                "from": {"id": 10001},
                "data": "kw:clear",
                "message": {"chat": {"id": 10001}, "message_id": 88},
            }
        )
        self.assertEqual(self.svc._get_user_keywords(10001), [])

    def test_checklist_custom_emoji_ad_and_edited_message_bypass(self) -> None:
        def _emoji_ents(n: int) -> list[dict[str, Any]]:
            return [
                {"type": "custom_emoji", "offset": i, "length": 1, "custom_emoji_id": f"ce_{i}"}
                for i in range(n)
            ]

        # 1. Forwarded checklist + 40 custom_emoji tile letters + @DemoSimShop_bot -> 0-LLM instant delete & auto-ban
        pid1 = 88101
        self.tg.chat_bios[pid1] = {"id": pid1, "first_name": "SenderX", "bio": ""}
        checklist_spam_msg = {
            "business_connection_id": "bc_1",
            "message_id": 9001,
            "chat": {"id": pid1, "type": "private"},
            "from": {"id": pid1, "first_name": "SenderX", "is_premium": True},
            "forward_origin": {
                "type": "user",
                "date": 1796818000,
                "sender_user": {"id": 999001, "first_name": "SenderX"},
            },
            "checklist": {
                "title": "你好，老板",
                "title_entities": _emoji_ents(4),
                "tasks": [
                    {"id": 1, "text": "🔥实卡SIM", "text_entities": _emoji_ents(8)},
                    {"id": 2, "text": "🔥批发零售", "text_entities": _emoji_ents(8)},
                    {"id": 3, "text": "🔥全球漫游", "text_entities": _emoji_ents(8)},
                    {"id": 4, "text": "🔥接打电话", "text_entities": _emoji_ents(8)},
                    {"id": 5, "text": "购 @DemoSimShop_bot", "text_entities": _emoji_ents(4)},
                ],
            },
        }
        sig1 = extract_signals(checklist_spam_msg, {"full_name": "SenderX", "username": None, "bio": ""})
        self.assertEqual(sig1["media_kind"], "checklist")
        self.assertEqual(sig1["custom_emoji_count"], 40)
        self.assertEqual(sig1["forward_info"], "user:SenderX")
        self.assertIsNotNone(sig1["checklist_info"])
        self.assertEqual(sig1["checklist_info"]["task_count"], 5)
        self.assertEqual(sig1["checklist_info"]["custom_emoji_count"], 40)
        self.assertIn("核对清单:", sig1["extra_text"])
        self.assertIn("@DemoSimShop_bot", sig1["extra_text"])

        self.svc.handle_business_message(checklist_spam_msg)
        self.assertEqual(self.clf.calls, 0)
        self.assertEqual(self.tg.deleted_batches[-1], ("bc_1", [9001]))
        self.assertEqual(self.store.get_peer(10001, pid1)["status"], "blocked")
        entries1 = self.store.list_recent_recycle(10001)
        self.assertIn("核对清单:", entries1[0]["content_summary"])

        # 2. Forwarded checklist + plain text @DemoShop_bot (0 custom_emoji) -> 0-LLM instant delete
        pid2 = 88102
        self.tg.chat_bios[pid2] = {"id": pid2, "first_name": "ForwardAd", "bio": ""}
        checklist_handle_msg = {
            "business_connection_id": "bc_1",
            "message_id": 9002,
            "chat": {"id": pid2, "type": "private"},
            "from": {"id": pid2, "first_name": "ForwardAd"},
            "forward_origin": {"type": "hidden_user", "date": 1796818100, "sender_user_name": "PromoChannel"},
            "checklist": {
                "title": "新品清单",
                "tasks": [{"id": 1, "text": "下单联系 @DemoShop_bot"}],
            },
        }
        sig2 = extract_signals(checklist_handle_msg)
        self.assertEqual(sig2["forward_info"], "hidden_user:PromoChannel")
        self.svc.handle_business_message(checklist_handle_msg)
        self.assertEqual(self.clf.calls, 0)
        self.assertEqual(self.tg.deleted_batches[-1], ("bc_1", [9002]))

        # 3. Clean non-forwarded checklist (even mentioning YouTube) is NOT bypassed by whitelist nor Layer-1 killed -> LLM reviews it
        pid3 = 88103
        self.tg.chat_bios[pid3] = {"id": pid3, "first_name": "Colleague", "bio": ""}
        work_checklist_msg = {
            "business_connection_id": "bc_1",
            "message_id": 9003,
            "chat": {"id": pid3, "type": "private"},
            "from": {"id": pid3, "first_name": "Colleague"},
            "checklist": {
                "title": "本周剪辑待办",
                "tasks": [
                    {"id": 1, "text": "整理 YouTube 字幕时间轴", "text_entities": _emoji_ents(2)},
                    {"id": 2, "text": "核对片尾片花"},
                ],
            },
        }
        sig3 = extract_signals(work_checklist_msg)
        self.assertIsNone(fast_rule_check(sig3, []))
        del_before3 = len(self.tg.deleted_batches)
        self.clf.verdict = Verdict("ham", 0.91, "normal", "正常协作核对清单", used_llm=True)
        self.svc.handle_business_message(work_checklist_msg)
        self.assertEqual(self.clf.calls, 1)
        self.assertEqual(len(self.tg.deleted_batches), del_before3)

        # Verify OpenAIClassifier includes structured "checklist" field in prompt JSON
        captured_bodies: list[dict[str, Any]] = []

        class InspectClassifier(OpenAIClassifier):
            def _post_chat_completions(self, body: dict[str, Any], timeout: float = 18.0) -> dict[str, Any]:
                captured_bodies.append(body)
                return {"choices": [{"message": {"content": '{"verdict":"ham","confidence":0.9,"category":"normal","reason_zh":"ok"}'}}]}

        ic = InspectClassifier("https://example.invalid/v1", "sk-test-0000", "gpt-6.2-sol")
        ic.classify(sig3, [])
        self.assertIn('"checklist": {', str(captured_bodies[0]["messages"][1]["content"]))

        # 4a. Forwarded regular message with 16 custom_emoji -> 0-LLM instant delete
        pid4a = 88104
        self.tg.chat_bios[pid4a] = {"id": pid4a, "first_name": "TileSpam", "bio": ""}
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_1",
                "message_id": 9004,
                "chat": {"id": pid4a, "type": "private"},
                "from": {"id": pid4a, "first_name": "TileSpam"},
                "forward_origin": {"type": "user", "date": 1796818200, "sender_user": {"id": 999002, "first_name": "Relay"}},
                "text": "🔥🔥🔥🔥🔥🔥🔥🔥🔥🔥🔥🔥🔥🔥🔥🔥",
                "entities": _emoji_ents(16),
            }
        )
        self.assertEqual(self.clf.calls, 1)
        self.assertEqual(self.tg.deleted_batches[-1], ("bc_1", [9004]))

        # 4b. Normal greeting "你好" with 2 custom_emoji -> clean pass (0 deletes, 0 LLM)
        pid4b = 88105
        self.tg.chat_bios[pid4b] = {"id": pid4b, "first_name": "NormalUser", "bio": ""}
        del_before4b = len(self.tg.deleted_batches)
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_1",
                "message_id": 9005,
                "chat": {"id": pid4b, "type": "private"},
                "from": {"id": pid4b, "first_name": "NormalUser"},
                "text": "你好",
                "entities": _emoji_ents(2),
            }
        )
        self.assertEqual(self.clf.calls, 1)
        self.assertEqual(len(self.tg.deleted_batches), del_before4b)

        # 5. Checklist title_entities and tasks[].text_entities text_link URLs extracted into hidden_urls
        sig5 = extract_signals(
            {
                "from": {"id": 88106, "first_name": "LinkChecklist"},
                "checklist": {
                    "title": "点这里",
                    "title_entities": [{"type": "text_link", "offset": 0, "length": 3, "url": "https://t.me/demo_title_link"}],
                    "tasks": [
                        {
                            "id": 1,
                            "text": "下单入口",
                            "text_entities": [{"type": "text_link", "offset": 0, "length": 4, "url": "https://t.me/demo_task_link"}],
                        }
                    ],
                },
            }
        )
        self.assertIn("https://t.me/demo_title_link", sig5["hidden_urls"])
        self.assertIn("https://t.me/demo_task_link", sig5["hidden_urls"])

        # 6. Unknown future Telegram message payload key -> media_kind="unknown:<key>", text extracted (never empty)
        sig6 = extract_signals(
            {
                "from": {"id": 88107, "first_name": "FutureBot"},
                "future_card": {
                    "title": "新品优惠卡",
                    "items": [{"text": "联系 @DemoFuture_bot"}],
                },
            }
        )
        self.assertEqual(sig6["media_kind"], "unknown:future_card")
        self.assertIn("未知载荷(future_card)", sig6["extra_text"])
        self.assertIn("新品优惠卡", sig6["extra_text"])
        self.assertIn("@DemoFuture_bot", sig6["extra_text"])

        # 7. edited_business_message: stranger sends "你好" first, then edits same msg_id into spam -> re-scanned & deleted, count not inflated
        pid7 = 88108
        self.tg.chat_bios[pid7] = {"id": pid7, "first_name": "EditSpammer", "bio": ""}
        del_before7 = len(self.tg.deleted_batches)
        self.svc.handle_update(
            {
                "business_message": {
                    "business_connection_id": "bc_1",
                    "message_id": 9007,
                    "chat": {"id": pid7, "type": "private"},
                    "from": {"id": pid7, "first_name": "EditSpammer"},
                    "text": "你好",
                }
            }
        )
        self.assertEqual(len(self.tg.deleted_batches), del_before7)
        self.assertEqual(self.store.get_peer(10001, pid7)["incoming_count"], 1)

        self.clf.verdict = Verdict("spam", 0.95, "promo_ad", "编辑后替换为推销广告", used_llm=True)
        self.svc.handle_update(
            {
                "edited_business_message": {
                    "business_connection_id": "bc_1",
                    "message_id": 9007,
                    "chat": {"id": pid7, "type": "private"},
                    "from": {"id": pid7, "first_name": "EditSpammer"},
                    "text": "低价出售官Key，加主页频道领取",
                }
            }
        )
        self.assertEqual(self.clf.calls, 2)
        self.assertEqual(self.tg.deleted_batches[-1], ("bc_1", [9007]))
        self.assertEqual(self.store.get_peer(10001, pid7)["incoming_count"], 1)
        self.assertEqual(self.store.get_peer(10001, pid7)["status"], "blocked")

    def test_llm_parse_error_retries_without_reasoning_and_distinguishes_alert(self) -> None:
        import email.message
        import io
        import urllib.error

        sig = extract_signals(
            {
                "from": {"id": 89101, "first_name": "Stranger"},
                "text": "哥，我是ns人找车的",
            }
        )

        # 1. HTTP 400 on json_schema + empty content on json_object+low -> drops reasoning_effort & enables temperature=0.0 -> succeeds
        bodies_1: list[dict[str, Any]] = []

        class FallbackOkClassifier(OpenAIClassifier):
            def _post_chat_completions(self, body: dict[str, Any], timeout: float = 18.0) -> dict[str, Any]:
                bodies_1.append(body)
                if len(bodies_1) == 1:
                    raise urllib.error.HTTPError(
                        "https://api.deepseek.com/chat/completions",
                        400,
                        "Bad Request",
                        email.message.Message(),
                        io.BytesIO(b'{"error":{"message":"json_schema unsupported"}}'),
                    )
                if len(bodies_1) == 2:
                    return {"choices": [{"message": {"content": ""}}]}
                return {
                    "choices": [
                        {
                            "message": {
                                "content": '{"verdict": "ham", "confidence": 0.1, "category": "normal", "reason_zh": "正常聊天"}'
                            }
                        }
                    ]
                }

        clf_ok = FallbackOkClassifier("https://api.deepseek.com", "sk-test-0000", "deepseek-flash", "low")
        verdict = clf_ok.classify(sig, ["哥，我是ns人找车的"])
        self.assertEqual(verdict.verdict, "ham")
        self.assertEqual(len(bodies_1), 3)
        self.assertEqual(bodies_1[1].get("reasoning_effort"), "low")
        self.assertEqual(bodies_1[1].get("max_tokens"), 1536)
        self.assertNotIn("reasoning_effort", bodies_1[2])
        self.assertEqual(bodies_1[2].get("temperature"), 0.0)

        # 2. Persistent empty/non-JSON output raises LLMResponseParseError after bounded retries
        bodies_2: list[dict[str, Any]] = []

        class AlwaysBadParseClassifier(OpenAIClassifier):
            def _post_chat_completions(self, body: dict[str, Any], timeout: float = 18.0) -> dict[str, Any]:
                bodies_2.append(body)
                if len(bodies_2) <= 2:
                    return {"choices": [{"message": {"content": ""}}]}
                return {"choices": [{"message": {"content": "not json at all"}}]}

        clf_bad = AlwaysBadParseClassifier("https://api.deepseek.com", "sk-test-0000", "deepseek-flash", "low")
        with self.assertRaises(LLMResponseParseError) as ctx:
            clf_bad.classify(sig, ["hello"])
        self.assertIn(ctx.exception.reason, ("empty_content", "invalid_json"))
        self.assertEqual(len(bodies_2), 3)

        # 3. Notification text distinguishes shared parse error from HTTP 401 auth failure
        next_err: list[Exception] = [LLMResponseParseError("empty_content", "empty response content")]

        def factory(base_url: str, api_key: str, model: str, reasoning_effort: str = "") -> FakeClassifier:
            return FakeClassifier(
                base_url=base_url,
                api_key=api_key,
                model=model,
                reasoning_effort=reasoning_effort,
                probe_result=(True, "连通正常（25 ms）"),
                raise_on_classify=next_err[0],
            )

        svc = AdBlockService(
            self.store,
            self.tg,
            self.clf,  # type: ignore[arg-type]
            classifier_factory=factory,
            resolve_base_url_dns=False,
        )
        svc.handle_bot_message(
            {
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001},
                "message_id": 9101,
                "text": "/setkey sk-admin-deepseek-test-1234 https://api.deepseek.com deepseek-flash",
            }
        )
        svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/adduser 40099 共享好友 共享"}
        )
        self.tg.chat_bios[40099] = {"id": 40099, "first_name": "SharedFriend", "username": "shared_f"}
        svc.handle_business_connection(
            {
                "id": "bc_shared_parse",
                "user": {"id": 40099, "first_name": "SharedFriend"},
                "user_chat_id": 40099,
                "is_enabled": True,
                "rights": {"can_read_messages": True, "can_delete_all_messages": True},
            }
        )

        # 3a. Shared LLMResponseParseError -> sends parse-error card (NOT "你的自有 API Key 调用失败")
        self.tg.sent_messages.clear()
        svc.handle_business_message(
            {
                "business_connection_id": "bc_shared_parse",
                "message_id": 9102,
                "chat": {"id": 89102, "type": "private"},
                "from": {"id": 89102, "first_name": "StrangerA"},
                "text": "低价出售官Key加群",
            }
        )
        admin_notices = [m for m in self.tg.sent_messages if m["chat_id"] == 10001]
        self.assertEqual(len(admin_notices), 1)
        self.assertIn("AI 模型返回解析异常（非密钥故障）", admin_notices[0]["text"])
        self.assertIn("共享通道响应解析异常(empty_content)", admin_notices[0]["text"])
        self.assertNotIn("你的自有 API Key 调用失败", admin_notices[0]["text"])

        # 3b. Reset cooldown via /seteffort -> HTTP 401 -> still sends "你的自有 API Key 调用失败"
        svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/seteffort low"}
        )
        next_err[0] = urllib.error.HTTPError(
            "https://api.deepseek.com/chat/completions",
            401,
            "Unauthorized",
            email.message.Message(),
            None,
        )
        self.tg.sent_messages.clear()
        svc.handle_business_message(
            {
                "business_connection_id": "bc_shared_parse",
                "message_id": 9103,
                "chat": {"id": 89103, "type": "private"},
                "from": {"id": 89103, "first_name": "StrangerB"},
                "text": "低价出售官Key加群",
            }
        )
        auth_notices = [m for m in self.tg.sent_messages if m["chat_id"] == 10001]
        self.assertEqual(len(auth_notices), 1)
        self.assertIn("你的自有 API Key 调用失败", auth_notices[0]["text"])
        self.assertIn("共享通道调用失败(HTTP 401)", auth_notices[0]["text"])

    def test_personal_contact_bot_bio_guardrail_downgrades_clean_inquiry_only(self) -> None:
        # Positive cases: clean substantive inquiry + personal contact bot bio + LLM profile_bio_spam -> downgrade to suspicious
        self.clf.verdict = Verdict("spam", 0.95, "profile_bio_spam", "简介挂联系bot引流", used_llm=True)
        for offset, (bio, text) in enumerate(
            [
                ("快速联系我👉🏻 @auqa4ward_bot", "你好，需要一个香港节点"),
                ("双向联系 @my_relay_bot", "请问现在还有位置吗"),
            ],
            start=1,
        ):
            pid = 66000 + offset
            self.tg.chat_bios[pid] = {"id": pid, "first_name": f"BuyerBotBio{offset}", "bio": bio}
            del_before = len(self.tg.deleted_batches)
            self.tg.sent_messages.clear()
            self.svc.handle_business_message(
                {
                    "business_connection_id": "bc_1",
                    "message_id": 9200 + offset,
                    "chat": {"id": pid, "type": "private"},
                    "from": {"id": pid, "first_name": f"BuyerBotBio{offset}"},
                    "text": text,
                }
            )
            self.assertEqual(len(self.tg.deleted_batches), del_before)
            self.assertNotEqual(self.store.get_peer(10001, pid)["status"], "blocked")
            recent = self.store.list_recent_recycle(10001, limit=1)
            self.assertEqual(len(recent), 1)
            self.assertEqual(recent[0]["peer_id"], pid)
            self.assertEqual(recent[0]["verdict"], "suspicious")
            self.assertEqual(recent[0]["deleted"], 0)
            self.assertEqual(len(self.tg.sent_messages), 1)
            self.assertIn("仅个人联系bot+纯文本，降级仅提醒", recent[0]["reason"])

        # Negative cases: MUST NOT downgrade (still deleted & auto-banned)
        negative_cases = [
            ("快速联系我👉🏻 @auqa4ward_bot", "Hi", "profile_bio_spam"),
            ("https://t.me/tomreview UPAY USDT @tom_bot", "你好，需要一个香港节点", "profile_bio_spam"),
            ("发卡 @my_bot", "你好，需要一个香港节点", "profile_bio_spam"),
            ("@ai_key_shop_bot", "你好，需要一个香港节点", "profile_bio_spam"),
            ("快速联系我👉🏻 @auqa4ward_bot", "需要节点 https://t.me/spam", "profile_bio_spam"),
            ("快速联系我👉🏻 @auqa4ward_bot", "你好，需要一个香港节点", "promo_ad"),
        ]
        for idx, (bio, text, cat) in enumerate(negative_cases, start=10):
            pid = 66000 + idx
            self.tg.chat_bios[pid] = {"id": pid, "first_name": f"SpamBio{idx}", "bio": bio}
            self.clf.verdict = Verdict("spam", 0.95, cat, "真广告命中", used_llm=True)
            del_before = len(self.tg.deleted_batches)
            self.svc.handle_business_message(
                {
                    "business_connection_id": "bc_1",
                    "message_id": 9200 + idx,
                    "chat": {"id": pid, "type": "private"},
                    "from": {"id": pid, "first_name": f"SpamBio{idx}"},
                    "text": text,
                }
            )
            self.assertEqual(len(self.tg.deleted_batches), del_before + 1, f"case {idx} should delete")
            self.assertEqual(self.store.get_peer(10001, pid)["status"], "blocked", f"case {idx} should ban")

    def test_owner_reply_during_llm_skips_stale_spam_verdict(self) -> None:
        svc_ref = self.svc

        class OwnerRepliesDuringClassify(FakeClassifier):
            def classify(
                self,
                signals: dict[str, Any],
                prior_context: list[str],
                image_bytes: bytes | None = None,
            ) -> Verdict:
                self.calls += 1
                svc_ref.handle_business_message(
                    {
                        "business_connection_id": "bc_1",
                        "message_id": 9302,
                        "chat": {"id": 66101, "type": "private"},
                        "from": {"id": 10001, "first_name": "Cat"},
                        "text": "我在，稍等发你",
                    }
                )
                return Verdict("spam", 0.95, "promo_ad", "并发过时误判", used_llm=True)

        clf = OwnerRepliesDuringClassify()
        svc = AdBlockService(self.store, self.tg, clf)  # type: ignore[arg-type]
        svc_ref = svc
        svc.handle_business_connection(
            {
                "id": "bc_1",
                "user": {"id": 10001, "first_name": "Cat"},
                "user_chat_id": 10001,
                "is_enabled": True,
                "rights": {"can_read_messages": True, "can_delete_all_messages": True},
            }
        )
        self.tg.chat_bios[66101] = {"id": 66101, "first_name": "RealBuyer", "bio": ""}
        del_before = len(self.tg.deleted_batches)
        rb_before = len(self.store.list_recent_recycle(10001, limit=50))
        svc.handle_business_message(
            {
                "business_connection_id": "bc_1",
                "message_id": 9301,
                "chat": {"id": 66101, "type": "private"},
                "from": {"id": 66101, "first_name": "RealBuyer"},
                "text": "哥，我是ns人找车的",
            }
        )
        self.assertEqual(clf.calls, 1)
        self.assertEqual(len(self.tg.deleted_batches), del_before)
        self.assertEqual(len(self.store.list_recent_recycle(10001, limit=50)), rb_before)
        self.assertEqual(self.store.get_peer(10001, 66101)["status"], "trusted")
        self.assertEqual(self.store.get_peer(10001, 66101)["trust_reason"], "owner_replied")

    def test_bootstrap_bot_retries_transient_dns_and_fails_fast_on_401(self) -> None:
        class BootstrapTG:
            def __init__(self, failures: list[Exception]) -> None:
                self._failures = list(failures)
                self.get_me_calls = 0
                self.delete_webhook_calls = 0
                self.command_calls: list[tuple[list[dict[str, str]], dict[str, Any] | None]] = []

            def get_me(self) -> dict[str, Any]:
                self.get_me_calls += 1
                if self._failures:
                    raise self._failures.pop(0)
                return {"id": 900000001, "username": "hsdsbot", "can_connect_to_business": True}

            def delete_webhook(self) -> bool:
                self.delete_webhook_calls += 1
                return True

            def set_my_commands(
                self,
                commands: list[dict[str, str]],
                scope: dict[str, Any] | None = None,
            ) -> bool:
                self.command_calls.append((list(commands), scope))
                return True

        # 1. Transient DNS failures -> retries with exponential backoff and succeeds on 3rd attempt
        dns_err = urllib.error.URLError(OSError(-3, "Temporary failure in name resolution"))
        btg = BootstrapTG([dns_err, dns_err])
        svc = AdBlockService(self.store, btg, self.clf)  # type: ignore[arg-type]
        delays: list[float] = []
        ok = bootstrap_bot(
            btg,
            svc,
            openai_model="gpt-6.2-sol",
            stop_check=lambda: False,
            sleep_fn=delays.append,
        )
        self.assertTrue(ok)
        self.assertEqual(btg.get_me_calls, 3)
        self.assertEqual(delays, [2.0, 4.0])
        self.assertEqual(svc.bot_info["username"], "hsdsbot")
        self.assertEqual(btg.delete_webhook_calls, 1)
        self.assertEqual(len(btg.command_calls), 2)

        # 2. HTTP 401 -> permanent auth error raises immediately with 0 retries
        btg_401 = BootstrapTG([TelegramAPIError("getMe", 401, "Unauthorized")])
        delays_401: list[float] = []
        with self.assertRaises(TelegramAPIError):
            bootstrap_bot(
                btg_401,
                svc,
                openai_model="gpt-6.2-sol",
                stop_check=lambda: False,
                sleep_fn=delays_401.append,
            )
        self.assertEqual(btg_401.get_me_calls, 1)
        self.assertEqual(delays_401, [])

        # 3. stop_check flips to True during retry -> returns False cleanly
        btg_stop = BootstrapTG([dns_err, dns_err])
        stop_flag = [False]
        delays_stop: list[float] = []

        def _sleep_and_stop(d: float) -> None:
            delays_stop.append(d)
            stop_flag[0] = True

        ok_stop = bootstrap_bot(
            btg_stop,
            svc,
            openai_model="gpt-6.2-sol",
            stop_check=lambda: stop_flag[0],
            sleep_fn=_sleep_and_stop,
        )
        self.assertFalse(ok_stop)
        self.assertEqual(btg_stop.get_me_calls, 1)
        self.assertEqual(delays_stop, [2.0])

    def test_visual_file_id_and_sticker_metadata_extraction(self) -> None:
        # 1. Static WebP sticker <= 500KB -> picks sticker file_id and records sticker_info + set_name
        sig_static = extract_signals(
            {
                "from": {"id": 96001, "first_name": "茂林"},
                "sticker": {
                    "file_id": "st_static_webp",
                    "file_size": 120_000,
                    "set_name": "LuckCasino66U",
                    "emoji": "🎰",
                    "is_animated": False,
                    "is_video": False,
                    "thumbnail": {"file_id": "st_static_thumb"},
                },
            }
        )
        self.assertEqual(sig_static["media_kind"], "sticker")
        self.assertEqual(sig_static["photo_file_id"], "st_static_webp")
        self.assertEqual(
            sig_static["sticker_info"],
            {"set_name": "LuckCasino66U", "emoji": "🎰", "is_animated": False, "is_video": False},
        )
        self.assertIn("贴纸包: LuckCasino66U", sig_static["extra_text"])

        # 2. Oversized static sticker (> 500KB) -> falls back to thumbnail
        sig_big = extract_signals(
            {
                "from": {"id": 96002, "first_name": "BigSticker"},
                "sticker": {
                    "file_id": "st_huge_webp",
                    "file_size": 700_000,
                    "is_animated": False,
                    "is_video": False,
                    "thumb": {"file_id": "st_big_legacy_thumb"},
                },
            }
        )
        self.assertEqual(sig_big["photo_file_id"], "st_big_legacy_thumb")

        # 3. Animated (.tgs) & video (.webm) stickers NEVER return raw file_id; only thumbnail
        sig_anim = extract_signals(
            {
                "from": {"id": 96003, "first_name": "AnimSticker"},
                "sticker": {
                    "file_id": "st_tgs_blob",
                    "file_size": 25_000,
                    "is_animated": True,
                    "is_video": False,
                    "thumbnail": {"file_id": "st_anim_thumb"},
                },
            }
        )
        self.assertEqual(sig_anim["photo_file_id"], "st_anim_thumb")

        sig_vid_no_thumb = extract_signals(
            {
                "from": {"id": 96004, "first_name": "VidSticker"},
                "sticker": {
                    "file_id": "st_webm_blob",
                    "file_size": 50_000,
                    "is_animated": False,
                    "is_video": True,
                },
            }
        )
        self.assertIsNone(sig_vid_no_thumb["photo_file_id"])

        # 4. animation / video / video_note extract thumbnail
        for kind, thumb_id in (("animation", "gif_t"), ("video", "vid_t"), ("video_note", "vnote_t")):
            sig_m = extract_signals(
                {
                    "from": {"id": 96005, "first_name": "MediaPeer"},
                    kind: {"file_id": f"{kind}_raw", "thumbnail": {"file_id": thumb_id}},
                }
            )
            self.assertEqual(sig_m["media_kind"], kind)
            self.assertEqual(sig_m["photo_file_id"], thumb_id)

        # 5. document: image <= 500KB picks file_id; oversized image or PDF picks thumbnail
        sig_doc_img = extract_signals(
            {
                "from": {"id": 96006, "first_name": "DocImg"},
                "document": {
                    "file_id": "doc_png_1",
                    "mime_type": "image/png",
                    "file_size": 80_000,
                    "thumbnail": {"file_id": "doc_png_thumb"},
                },
            }
        )
        self.assertEqual(sig_doc_img["photo_file_id"], "doc_png_1")

        sig_doc_big = extract_signals(
            {
                "from": {"id": 96007, "first_name": "DocBig"},
                "document": {
                    "file_id": "doc_png_huge",
                    "mime_type": "image/png",
                    "file_size": 900_000,
                    "thumbnail": {"file_id": "doc_big_thumb"},
                },
            }
        )
        self.assertEqual(sig_doc_big["photo_file_id"], "doc_big_thumb")

        sig_doc_pdf = extract_signals(
            {
                "from": {"id": 96008, "first_name": "DocPdf"},
                "document": {
                    "file_id": "doc_pdf_1",
                    "mime_type": "application/pdf",
                    "file_size": 60_000,
                    "thumbnail": {"file_id": "doc_pdf_thumb"},
                },
            }
        )
        self.assertEqual(sig_doc_pdf["photo_file_id"], "doc_pdf_thumb")

        # 6. paid_media extracts nested photo or video thumbnail
        sig_paid_photo = extract_signals(
            {
                "from": {"id": 96009, "first_name": "PaidPhoto"},
                "paid_media": {
                    "star_count": 10,
                    "paid_media": [
                        {
                            "type": "photo",
                            "photo": [{"file_id": "paid_p_sm", "width": 320, "file_size": 12_000}],
                        }
                    ],
                },
            }
        )
        self.assertEqual(sig_paid_photo["photo_file_id"], "paid_p_sm")

        sig_paid_vid = extract_signals(
            {
                "from": {"id": 96010, "first_name": "PaidVid"},
                "paid_media": {
                    "star_count": 20,
                    "paid_media": [
                        {
                            "type": "video",
                            "video": {"file_id": "paid_v", "thumbnail": {"file_id": "paid_v_thumb"}},
                        }
                    ],
                },
            }
        )
        self.assertEqual(sig_paid_vid["photo_file_id"], "paid_v_thumb")

    def test_fast_rule_sticker_escalates_clean_peer_and_kills_ad_name(self) -> None:
        # 1. Clean stranger sending ONLY a sticker -> must NOT be skipped as 0-LLM ham (returns None -> LLM vision)
        clean_sticker_sig = extract_signals(
            {
                "from": {"id": 96101, "first_name": "茂林"},
                "sticker": {"file_id": "st_clean_or_ad", "file_size": 10_000},
            }
        )
        self.assertIsNone(fast_rule_check(clean_sticker_sig, []))

        # 2. Clean stranger sending plain text "你好" -> still 0-LLM ham fast pass
        clean_text_sig = extract_signals({"from": {"id": 96102, "first_name": "Alice"}, "text": "你好"})
        v_text = fast_rule_check(clean_text_sig, [])
        self.assertIsNotNone(v_text)
        assert v_text is not None
        self.assertEqual(v_text.verdict, "ham")
        self.assertFalse(v_text.used_llm)

        # 3. Ad-named stranger sending ONLY a sticker -> Rule 3 still 0-LLM instant kill
        ad_sticker_sig = extract_signals(
            {
                "from": {"id": 96103, "first_name": "低价代充ChatGPT/Claude"},
                "sticker": {"file_id": "st_ad_name", "file_size": 10_000},
            }
        )
        v_ad = fast_rule_check(ad_sticker_sig, [])
        self.assertIsNotNone(v_ad)
        assert v_ad is not None
        self.assertEqual(v_ad.verdict, "spam")
        self.assertFalse(v_ad.used_llm)

    def test_gambling_invite_bait_fast_rule_and_false_positive_guards(self) -> None:
        spam_msgs = [
            {
                "from": {"id": 96201, "first_name": "Alex"},
                "text": "收到特邀了吗兄弟 联系专员 注册就送38-88u 卷死同行 不要白不要 无需任何条件",
            },
            {
                "from": {"id": 96202, "first_name": "Alex"},
                "photo": [{"file_id": "ph_bait_1", "width": 100, "height": 100}],
                "caption": "收到特邀了吗兄弟 联系专员 注册就送38-88u 卷死同行 不要白不要 无需任何条件",
            },
            {
                "from": {"id": 96203, "first_name": "Bob"},
                "text": "特 邀 兄 弟 注 册 就 送 58uu 卷 死 同 行",
            },
            {
                "from": {"id": 96204, "first_name": "Carl"},
                "text": "元旦特邀 | 马上领取68U | https://t.me/examplebot",
            },
            {
                "from": {"id": 96205, "first_name": "Dan"},
                "text": "特邀兄弟注册领福利，联系专员",
            },
        ]
        for msg in spam_msgs:
            with self.subTest(peer=msg["from"]["id"]):
                sig = extract_signals(msg)
                verdict = fast_rule_check(sig, [])
                self.assertIsNotNone(verdict)
                assert verdict is not None
                self.assertEqual(verdict.verdict, "spam")
                self.assertEqual(verdict.category, "porn_gambling")
                self.assertFalse(verdict.used_llm)

        benign_msgs = [
            {"from": {"id": 96206, "first_name": "PeerA"}, "text": "我也是同行，看到你的特邀帖子想问怎么注册"},
            {"from": {"id": 96207, "first_name": "PeerB"}, "text": "大佬，请问特邀注册还有名额吗？"},
            {"from": {"id": 96208, "first_name": "PeerC"}, "text": "刚看到别人说某平台注册就送一个月，你这里奈飞怎么买？"},
            {
                "from": {"id": 96209, "first_name": "Friend"},
                "text": "这种能拦截吗",
                "reply_to_message": {
                    "message_id": 1,
                    "from": {"id": 99999, "first_name": "Spam"},
                    "text": "特邀 注册就送38-88u 卷死同行",
                },
            },
        ]
        for msg in benign_msgs:
            with self.subTest(benign=msg["from"]["id"]):
                sig = extract_signals(msg)
                self.assertIsNone(fast_rule_check(sig, []))

    def test_image_mime_detection_webp_normalization_and_vision_fallback(self) -> None:
        from PIL import Image

        def _make_img_bytes(mode: str, size: tuple[int, int], fmt: str, **save_kw: Any) -> bytes:
            color = (220, 40, 40, 128) if "A" in mode else (220, 40, 40)
            img = Image.new(mode, size, color)
            buf = io.BytesIO()
            img.save(buf, format=fmt, **save_kw)
            return buf.getvalue()

        jpeg_raw = _make_img_bytes("RGB", (64, 64), "JPEG")
        png_raw = _make_img_bytes("RGBA", (64, 64), "PNG")
        webp_rgb_big = _make_img_bytes("RGB", (700, 700), "WEBP")
        webp_rgba = _make_img_bytes("RGBA", (200, 200), "WEBP")
        gif_raw = _make_img_bytes("RGB", (64, 64), "GIF")
        tgs_gzip = b"\x1f\x8b\x08\x00\x00\x00\x00\x00fake-tgs-lottie"

        self.assertEqual(_detect_image_mime(jpeg_raw), "image/jpeg")
        self.assertEqual(_detect_image_mime(png_raw), "image/png")
        self.assertEqual(_detect_image_mime(webp_rgb_big), "image/webp")
        self.assertEqual(_detect_image_mime(gif_raw), "image/gif")
        self.assertIsNone(_detect_image_mime(tgs_gzip))
        self.assertIsNone(_detect_image_mime(b"fake-jpeg"))

        prep_jpeg = _prepare_image_for_llm(jpeg_raw)
        prep_png = _prepare_image_for_llm(png_raw)
        prep_webp_rgb = _prepare_image_for_llm(webp_rgb_big)
        prep_webp_rgba = _prepare_image_for_llm(webp_rgba)
        assert prep_jpeg and prep_png and prep_webp_rgb and prep_webp_rgba
        self.assertEqual(prep_jpeg, (jpeg_raw, "image/jpeg"))
        self.assertEqual(prep_png, (png_raw, "image/png"))
        self.assertEqual(prep_webp_rgb[1], "image/jpeg")
        self.assertTrue(prep_webp_rgb[0].startswith(b"\xff\xd8\xff"))
        with Image.open(io.BytesIO(prep_webp_rgb[0])) as out_rgb:
            self.assertLessEqual(max(out_rgb.size), 512)
        self.assertEqual(prep_webp_rgba[1], "image/png")
        self.assertTrue(prep_webp_rgba[0].startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertIsNone(_prepare_image_for_llm(tgs_gzip))

        # OpenAIClassifier uses detected data:image/png MIME (not hardcoded jpeg) & includes sticker_info
        sig_st = extract_signals(
            {
                "from": {"id": 96201, "first_name": "茂林"},
                "sticker": {"file_id": "st_1", "set_name": "CasinoPack", "emoji": "🎰"},
            }
        )
        posted_bodies: list[dict[str, Any]] = []

        class _FakeHTTPResp:
            def __init__(self, payload: dict[str, Any]) -> None:
                self._raw = json.dumps(payload).encode("utf-8")

            def read(self) -> bytes:
                return self._raw

            def __enter__(self) -> "_FakeHTTPResp":
                return self

            def __exit__(self, *args: Any) -> None:
                return None

        def _fake_urlopen_png(req: Any, timeout: float = 18.0) -> _FakeHTTPResp:
            posted_bodies.append(json.loads(req.data.decode("utf-8")))
            return _FakeHTTPResp(
                {
                    "choices": [
                        {
                            "message": {
                                "content": '{"verdict":"spam","confidence":0.96,"category":"porn_gambling","reason_zh":"贴纸含博彩彩金推广"}'
                            }
                        }
                    ]
                }
            )

        clf = OpenAIClassifier("https://api.example.invalid/v1", "sk-test-0000", "deepseek-flash")
        with patch("urllib.request.urlopen", side_effect=_fake_urlopen_png):
            v_png = clf.classify(sig_st, [], png_raw)
        self.assertEqual(v_png.verdict, "spam")
        self.assertEqual(len(posted_bodies), 1)
        u_content = posted_bodies[0]["messages"][1]["content"]
        self.assertIsInstance(u_content, list)
        self.assertIn('"sticker_info": {', u_content[0]["text"])
        expected_b64 = base64.b64encode(png_raw).decode("ascii")
        self.assertEqual(u_content[1]["image_url"]["url"], f"data:image/png;base64,{expected_b64}")

        # Fallback to text-only if model endpoint rejects image_url with HTTP 400
        fallback_bodies: list[dict[str, Any]] = []

        def _fake_urlopen_reject_image(req: Any, timeout: float = 18.0) -> _FakeHTTPResp:
            body = json.loads(req.data.decode("utf-8"))
            fallback_bodies.append(body)
            content = body["messages"][1]["content"]
            if isinstance(content, list):
                raise urllib.error.HTTPError(
                    req.full_url,
                    400,
                    "Bad Request",
                    email.message.Message(),
                    io.BytesIO(b'{"error":{"message":"vision unsupported"}}'),
                )
            return _FakeHTTPResp(
                {
                    "choices": [
                        {
                            "message": {
                                "content": '{"verdict":"suspicious","confidence":0.62,"category":"pig_butchering_bait","reason_zh":"纯文本回退识别"}'
                            }
                        }
                    ]
                }
            )

        with patch("urllib.request.urlopen", side_effect=_fake_urlopen_reject_image):
            v_fallback = clf.classify(sig_st, [], png_raw)
        self.assertEqual(v_fallback.verdict, "suspicious")
        self.assertTrue(any(isinstance(b["messages"][1]["content"], list) for b in fallback_bodies))
        self.assertIsInstance(fallback_bodies[-1]["messages"][1]["content"], str)
        self.assertEqual(len(fallback_bodies), 4)



class FakeRelayTG(FakeTG):
    def __init__(self, *, username: str = "my_relay_bot", bot_id: int = 900000002) -> None:
        super().__init__()
        self._username = username
        self._bot_id = bot_id
        self.forwarded_messages: list[dict[str, Any]] = []
        self.copied_messages: list[dict[str, Any]] = []
        self.reactions: list[tuple[int, int, str]] = []
        self.download_calls: list[str] = []
        self.hidden_forward_peers: set[int] = set()
        self.next_msg_id = 1000

    def _alloc_mid(self) -> int:
        self.next_msg_id += 1
        return self.next_msg_id

    def get_me(self) -> dict[str, Any]:
        return {"id": self._bot_id, "username": self._username, "is_bot": True}

    def send_message(self, chat_id: int, text: str, **kwargs: Any) -> dict[str, Any]:
        mid = self._alloc_mid()
        rec = {"message_id": mid, "chat_id": chat_id, "text": text, **kwargs}
        self.sent_messages.append(rec)
        return {"message_id": mid}

    def forward_message(
        self,
        chat_id: int,
        from_chat_id: int,
        message_id: int,
        *,
        disable_notification: bool = False,
    ) -> dict[str, Any]:
        mid = self._alloc_mid()
        if from_chat_id in self.hidden_forward_peers:
            origin: dict[str, Any] = {"type": "hidden_user", "sender_user_name": "Hidden"}
        else:
            origin = {"type": "user", "sender_user": {"id": from_chat_id, "first_name": "Peer"}}
        res: dict[str, Any] = {
            "message_id": mid,
            "chat": {"id": chat_id, "type": "private"},
            "forward_origin": origin,
        }
        if from_chat_id not in self.hidden_forward_peers:
            res["forward_from"] = {"id": from_chat_id, "first_name": "Peer"}
        self.forwarded_messages.append(
            {
                "message_id": mid,
                "chat_id": chat_id,
                "from_chat_id": from_chat_id,
                "orig_message_id": message_id,
                "disable_notification": disable_notification,
            }
        )
        return res

    def copy_message(
        self,
        chat_id: int,
        from_chat_id: int,
        message_id: int,
        *,
        reply_markup: dict[str, Any] | None = None,
        disable_notification: bool = False,
    ) -> dict[str, Any]:
        mid = self._alloc_mid()
        self.copied_messages.append(
            {
                "message_id": mid,
                "chat_id": chat_id,
                "from_chat_id": from_chat_id,
                "orig_message_id": message_id,
                "reply_markup": reply_markup,
                "disable_notification": disable_notification,
            }
        )
        return {"message_id": mid}

    def set_message_reaction(self, chat_id: int, message_id: int, emoji: str = "👍") -> bool:
        self.reactions.append((chat_id, message_id, emoji))
        return True

    def download_file_bytes(self, file_id: str, max_bytes: int = 1_200_000) -> bytes | None:
        self.download_calls.append(file_id)
        return b"relay-fake-jpeg"


class RelayBotTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "test.sqlite")
        self.tg = FakeTG()
        self.relay_tg = FakeRelayTG()
        self.clf = FakeClassifier()
        self.svc = AdBlockService(
            self.store,
            self.tg,  # type: ignore[arg-type]
            self.clf,  # type: ignore[arg-type]
            explicit_owner_id=10001,
        )
        self.svc.handle_business_connection(
            {
                "id": "bc_1",
                "user": {"id": 10001, "first_name": "Cat"},
                "user_chat_id": 10001,
                "is_enabled": True,
                "rights": {"can_read_messages": True, "can_delete_all_messages": True},
            }
        )
        self.relay = RelayBotService(self.svc, self.relay_tg, owner_user_id=10001)
        self.relay.bot_info = self.relay_tg.get_me()
        self.tg.sent_messages.clear()

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_stranger_start_welcome_and_owner_setwelcome(self) -> None:
        # 1. Stranger /start sends default welcome and is NOT forwarded to owner
        self.relay.handle_message(
            {
                "message_id": 10,
                "chat": {"id": 20001, "type": "private"},
                "from": {"id": 20001, "first_name": "Visitor"},
                "text": "/start",
            }
        )
        self.assertEqual(self.relay_tg.forwarded_messages, [])
        self.assertEqual(self.clf.calls, 0)
        self.assertEqual(len(self.relay_tg.sent_messages), 1)
        self.assertEqual(self.relay_tg.sent_messages[0]["chat_id"], 20001)
        self.assertEqual(self.relay_tg.sent_messages[0]["text"], DEFAULT_RELAY_WELCOME)

        # 2. Owner sets custom welcome via /setwelcome, then stranger sees updated welcome
        self.relay.handle_message(
            {
                "message_id": 11,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001, "first_name": "Cat"},
                "text": "/setwelcome 欢迎留言，看到会回~",
            }
        )
        self.assertIn("欢迎留言，看到会回~", self.relay_tg.sent_messages[-1]["text"])
        self.relay.handle_message(
            {
                "message_id": 12,
                "chat": {"id": 20002, "type": "private"},
                "from": {"id": 20002, "first_name": "Visitor2"},
                "text": "/start",
            }
        )
        self.assertEqual(self.relay_tg.sent_messages[-1]["chat_id"], 20002)
        self.assertEqual(self.relay_tg.sent_messages[-1]["text"], "欢迎留言，看到会回~")

        # 3. Owner resets welcome with /setwelcome -
        self.relay.handle_message(
            {
                "message_id": 13,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001, "first_name": "Cat"},
                "text": "/setwelcome -",
            }
        )
        self.relay.handle_message(
            {
                "message_id": 14,
                "chat": {"id": 20003, "type": "private"},
                "from": {"id": 20003, "first_name": "Visitor3"},
                "text": "/start",
            }
        )
        self.assertEqual(self.relay_tg.sent_messages[-1]["text"], DEFAULT_RELAY_WELCOME)

    def test_pre_forward_spam_interception_and_shared_recycle_isolation(self) -> None:
        self.clf.verdict = Verdict("spam", 0.95, "promo_ad", "推销引流广告", used_llm=True)
        self.relay.handle_message(
            {
                "message_id": 301,
                "chat": {"id": 30001, "type": "private"},
                "from": {"id": 30001, "first_name": "Spammer"},
                "text": "低价接会员搭建节点，加我 @spam_channel",
            }
        )
        # Never forwarded to owner!
        self.assertEqual(self.relay_tg.forwarded_messages, [])
        # Shared DB auto-banned peer and logged recycle entry with connection_id="relay"
        peer = self.store.get_peer(10001, 30001)
        self.assertEqual(peer["status"], "blocked")
        # Business pending_msg_ids must NOT be polluted by Relay message IDs!
        self.assertEqual(peer["pending_msg_ids"], [])
        entries = self.store.list_recent_recycle(10001)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["connection_id"], RELAY_CONNECTION_ID)
        self.assertEqual(entries[0]["deleted"], 1)
        self.assertEqual(entries[0]["deleted_msg_ids"], [301])

        # Recycle card sent in Relay Bot with rly_allow button
        self.assertEqual(len(self.relay_tg.sent_messages), 1)
        card = self.relay_tg.sent_messages[0]
        self.assertEqual(card["chat_id"], 10001)
        self.assertIn("双向传话已拦截广告并自动拉黑", card["text"])
        cb_data = [b["callback_data"] for row in card["reply_markup"]["inline_keyboard"] for b in row]
        self.assertIn(f"rly_allow:{entries[0]['id']}", cb_data)

    def test_cross_bot_shared_blacklist_and_whitelist_on_reply(self) -> None:
        # Part A: Peer 40001 blacklisted in Business -> 0-Token dropped in Relay
        self.store.set_peer_status(10001, 40001, "blocked", "auto_spam_ban")
        self.relay.handle_message(
            {
                "message_id": 401,
                "chat": {"id": 40001, "type": "private"},
                "from": {"id": 40001, "first_name": "BannedUser"},
                "text": "为什么拉黑我，加 https://evil.example",
            }
        )
        self.assertEqual(self.clf.calls, 0)
        self.assertEqual(self.relay_tg.forwarded_messages, [])
        self.assertEqual(self.relay_tg.sent_messages, [])

        # Part B: Peer 40002 sends normal msg via Relay -> owner replies -> whitelisted in BOTH bots!
        self.clf.verdict = Verdict("ham", 0.10, "normal", "正常咨询", used_llm=True)
        self.relay.handle_message(
            {
                "message_id": 410,
                "chat": {"id": 40002, "type": "private"},
                "from": {"id": 40002, "first_name": "Friend"},
                "text": "你好，请问还有车位吗？",
            }
        )
        self.assertEqual(len(self.relay_tg.forwarded_messages), 1)
        fwd_mid = self.relay_tg.forwarded_messages[0]["message_id"]

        # Owner replies to forwarded message
        self.relay.handle_message(
            {
                "message_id": 411,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001, "first_name": "Cat"},
                "reply_to_message": {"message_id": fwd_mid},
                "text": "有的，直接私聊发我就好",
            }
        )
        self.assertEqual(len(self.relay_tg.copied_messages), 1)
        self.assertEqual(self.relay_tg.copied_messages[0]["chat_id"], 40002)
        self.assertEqual(self.relay_tg.copied_messages[0]["orig_message_id"], 411)
        self.assertEqual(self.relay_tg.reactions, [])
        self.assertEqual(self.store.get_peer(10001, 40002)["status"], "trusted")

        # Subsequent ad-looking messages from 40002 pass with 0 LLM calls in BOTH Relay & Business
        calls_before = self.clf.calls
        self.relay.handle_message(
            {
                "message_id": 412,
                "chat": {"id": 40002, "type": "private"},
                "from": {"id": 40002, "first_name": "Friend"},
                "text": "发个链接 https://example.com",
            }
        )
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_1",
                "message_id": 9001,
                "chat": {"id": 40002, "type": "private"},
                "from": {"id": 40002, "first_name": "Friend"},
                "text": "我来直接私聊你了 https://example.com",
            }
        )
        self.assertEqual(self.clf.calls, calls_before)
        self.assertEqual(len(self.relay_tg.forwarded_messages), 2)
        self.assertEqual(self.tg.deleted_batches, [])

    def test_false_positive_rly_allow_forwards_and_maps_for_reply(self) -> None:
        self.clf.verdict = Verdict("spam", 0.91, "promo_ad", "误判推广", used_llm=True)
        self.relay.handle_message(
            {
                "message_id": 501,
                "chat": {"id": 50001, "type": "private"},
                "from": {"id": 50001, "first_name": "Alice"},
                "text": "我想咨询一下合作事宜",
            }
        )
        self.assertEqual(self.relay_tg.forwarded_messages, [])
        eid = self.store.list_recent_recycle(10001)[0]["id"]
        card_mid = self.relay_tg.sent_messages[-1]["message_id"]

        self.relay.handle_callback_query(
            {
                "id": "cb_rly_allow",
                "from": {"id": 10001},
                "data": f"rly_allow:{eid}",
                "message": {"chat": {"id": 10001}, "message_id": card_mid},
            }
        )
        self.assertEqual(self.store.get_peer(10001, 50001)["status"], "trusted")
        self.assertEqual(len(self.relay_tg.forwarded_messages), 1)
        resent_mid = self.relay_tg.forwarded_messages[0]["message_id"]

        # Owner can immediately reply to the re-forwarded message!
        self.relay.handle_message(
            {
                "message_id": 502,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001, "first_name": "Cat"},
                "reply_to_message": {"message_id": resent_mid},
                "text": "不好意思刚刚误拦了，请讲",
            }
        )
        self.assertEqual(len(self.relay_tg.copied_messages), 1)
        self.assertEqual(self.relay_tg.copied_messages[0]["chat_id"], 50001)

    def test_suspicious_forward_ban_cmd_and_quick_button(self) -> None:
        self.clf.verdict = Verdict("suspicious", 0.68, "pig_butchering_bait", "可疑搭讪", used_llm=True)
        self.relay.handle_message(
            {
                "message_id": 601,
                "chat": {"id": 60001, "type": "private"},
                "from": {"id": 60001, "first_name": "Suspect"},
                "text": "在吗，交个朋友聊聊副业",
            }
        )
        # Suspicious message IS forwarded + warning card sent
        self.assertEqual(len(self.relay_tg.forwarded_messages), 1)
        fwd_mid = self.relay_tg.forwarded_messages[0]["message_id"]
        warn_card = self.relay_tg.sent_messages[-1]
        self.assertIn("疑似骚扰提醒", warn_card["text"])

        # Owner replies /ban to the forwarded message -> blocks in shared DB
        self.relay.handle_message(
            {
                "message_id": 602,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001, "first_name": "Cat"},
                "reply_to_message": {"message_id": fwd_mid},
                "text": "/ban",
            }
        )
        self.assertEqual(self.store.get_peer(10001, 60001)["status"], "blocked")

        # Another peer 60002 gets quick header card -> rly_banp button works
        self.clf.verdict = Verdict("ham", 0.1, "normal", "正常", used_llm=True)
        self.relay.handle_message(
            {
                "message_id": 610,
                "chat": {"id": 60002, "type": "private"},
                "from": {"id": 60002, "first_name": "Other"},
                "text": "咨询问题",
            }
        )
        header_card = self.relay_tg.sent_messages[-1]
        self.relay.handle_callback_query(
            {
                "id": "cb_banp",
                "from": {"id": 10001},
                "data": "rly_banp:60002",
                "message": {"chat": {"id": 10001}, "message_id": header_card["message_id"]},
            }
        )
        self.assertEqual(self.store.get_peer(10001, 60002)["status"], "blocked")

    def test_hidden_forward_sender_header_card_and_reply_routing(self) -> None:
        self.store.set_peer_status(10001, 70001, "trusted", "manual_allow")
        self.relay_tg.hidden_forward_peers.add(70001)

        # Send 2 consecutive messages from hidden-forward user -> header card sent EVERY time
        for mid in (701, 702):
            self.relay.handle_message(
                {
                    "message_id": mid,
                    "chat": {"id": 70001, "type": "private"},
                    "from": {"id": 70001, "first_name": "PrivateForward"},
                    "text": f"msg {mid}",
                }
            )
        self.assertEqual(len(self.relay_tg.forwarded_messages), 2)
        self.assertEqual(len(self.relay_tg.sent_messages), 2)
        header_mid = self.relay_tg.sent_messages[-1]["message_id"]
        fwd_mid = self.relay_tg.forwarded_messages[0]["message_id"]
        self.assertIn("开启了转发隐私", self.relay_tg.sent_messages[-1]["text"])

        # Replying to either forwarded msg or header card reaches 70001
        for owner_mid, target_reply in ((711, fwd_mid), (712, header_mid)):
            self.relay.handle_message(
                {
                    "message_id": owner_mid,
                    "chat": {"id": 10001, "type": "private"},
                    "from": {"id": 10001, "first_name": "Cat"},
                    "reply_to_message": {"message_id": target_reply},
                    "text": "收到",
                }
            )
        self.assertEqual([c["chat_id"] for c in self.relay_tg.copied_messages], [70001, 70001])

    def test_relay_photo_downloads_via_relay_tg_not_business_tg(self) -> None:
        biz_downloads: list[str] = []

        def _forbidden_biz_download(file_id: str, max_bytes: int = 1_200_000) -> bytes | None:
            biz_downloads.append(file_id)
            raise AssertionError("Business tg.download_file_bytes must not be called for relay photo")

        self.tg.download_file_bytes = _forbidden_biz_download  # type: ignore[method-assign]
        self.clf.verdict = Verdict("ham", 0.2, "normal", "正常截图", used_llm=True)
        self.relay.handle_message(
            {
                "message_id": 801,
                "chat": {"id": 80001, "type": "private"},
                "from": {"id": 80001, "first_name": "PhotoSender"},
                "photo": [
                    {"file_id": "relay_photo_small", "file_size": 1000},
                    {"file_id": "relay_photo_large", "file_size": 25000},
                ],
                "caption": "看看这个报错截图",
            }
        )
        self.assertEqual(biz_downloads, [])
        self.assertEqual(self.relay_tg.download_calls, ["relay_photo_large"])
        self.assertEqual(len(self.relay_tg.forwarded_messages), 1)

    def test_recent_view_and_callbacks_guard_relay_entries(self) -> None:
        eid = self.store.add_recycle_entry(
            owner_user_id=10001,
            connection_id=RELAY_CONNECTION_ID,
            peer_id=90001,
            peer_name="RelaySuspect",
            peer_username=None,
            peer_bio="",
            verdict="suspicious",
            category="promo_ad",
            confidence=0.65,
            reason="可疑引流",
            deleted=False,
            deleted_msg_ids=[901],
            content_summary="加我看看",
        )
        text, markup = self.svc._build_recent_view(10001)
        self.assertIn("🧐双向提醒", text)
        all_cbs = [b["callback_data"] for row in markup["inline_keyboard"] for b in row]
        self.assertNotIn(f"rdel:{eid}", all_cbs)

        # del / rdel / delban callbacks on relay entry must NOT call deleteBusinessMessages
        self.svc.handle_callback_query(
            {
                "id": "cb_rdel",
                "from": {"id": 10001},
                "data": f"rdel:{eid}",
                "message": {"chat": {"id": 10001}, "message_id": 10},
            }
        )
        self.svc.handle_callback_query(
            {
                "id": "cb_delban",
                "from": {"id": 10001},
                "data": f"delban:{eid}",
                "message": {"chat": {"id": 10001}, "message_id": 11},
            }
        )
        self.assertEqual(self.tg.deleted_batches, [])
        self.assertEqual(self.store.get_peer(10001, 90001)["status"], "blocked")

    def test_post_llm_blocked_race_drops_late_verdict(self) -> None:
        orig_classify = self.clf.classify

        def race_classify(signals: dict[str, Any], prior_context: list[str], image_bytes: bytes | None = None) -> Verdict:
            self.store.set_peer_status(10001, 91001, "blocked", "concurrent_ban")
            self.clf.verdict = Verdict("suspicious", 0.65, "normal", "并发晚返回的可疑误报", used_llm=True)
            return orig_classify(signals, prior_context, image_bytes)

        self.clf.classify = race_classify  # type: ignore[method-assign]
        self.relay.handle_message(
            {
                "message_id": 9101,
                "chat": {"id": 91001, "type": "private"},
                "from": {"id": 91001, "first_name": "Race"},
                "text": "总",
            }
        )
        self.assertEqual(self.clf.calls, 1)
        self.assertEqual(self.relay_tg.forwarded_messages, [])
        self.assertEqual(self.relay_tg.sent_messages, [])
        self.assertEqual(self.store.list_recent_recycle(10001), [])

    def test_burst_merge_spam_single_llm_call_and_multi_resend_on_rly_allow(self) -> None:
        captured_texts: list[str] = []
        orig_classify = self.clf.classify

        def capture_classify(signals: dict[str, Any], prior_context: list[str], image_bytes: bytes | None = None) -> Verdict:
            captured_texts.append(signals["text"])
            self.clf.verdict = Verdict("spam", 0.97, "black_market", "微信支付宝代收代付灰产引流", used_llm=True)
            return orig_classify(signals, prior_context, image_bytes)

        self.clf.classify = capture_classify  # type: ignore[method-assign]
        relay_burst = RelayBotService(self.svc, self.relay_tg, owner_user_id=10001, burst_window_sec=0.12)
        relay_burst.bot_info = self.relay_tg.get_me()
        self.addCleanup(relay_burst.cancel_pending_bursts)

        relay_burst.handle_message(
            {
                "message_id": 101,
                "chat": {"id": 92001, "type": "private"},
                "from": {"id": 92001, "first_name": "Han"},
                "text": "总",
            }
        )
        time.sleep(0.02)
        relay_burst.handle_message(
            {
                "message_id": 102,
                "chat": {"id": 92001, "type": "private"},
                "from": {"id": 92001, "first_name": "Han"},
                "text": "微信支付宝代收代付 24H在线",
            }
        )
        self.assertEqual(self.clf.calls, 0)

        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and not self.store.list_recent_recycle(10001):
            time.sleep(0.02)
        self.assertTrue(relay_burst.wait_idle(5.0))  # the card follows the record

        entries = self.store.list_recent_recycle(10001)
        self.assertEqual(len(entries), 1)
        self.assertEqual(self.clf.calls, 1)
        self.assertEqual(captured_texts[0], "总\n微信支付宝代收代付 24H在线")
        self.assertEqual(self.relay_tg.forwarded_messages, [])
        self.assertEqual(self.store.get_peer(10001, 92001)["status"], "blocked")
        self.assertEqual(entries[0]["deleted_msg_ids"], [101, 102])

        eid = entries[0]["id"]
        card_mid = self.relay_tg.sent_messages[-1]["message_id"]
        relay_burst.handle_callback_query(
            {
                "id": "cb_rly_allow_burst",
                "from": {"id": 10001},
                "data": f"rly_allow:{eid}",
                "message": {"chat": {"id": 10001}, "message_id": card_mid},
            }
        )
        self.assertEqual([f["orig_message_id"] for f in self.relay_tg.forwarded_messages], [101, 102])
        self.assertEqual(self.store.get_peer(10001, 92001)["status"], "trusted")

    def test_burst_merge_ham_dedup_header_peer_id(self) -> None:
        self.clf.verdict = Verdict("ham", 0.1, "normal", "正常咨询", used_llm=True)
        relay_burst = RelayBotService(self.svc, self.relay_tg, owner_user_id=10001, burst_window_sec=0.12)
        relay_burst.bot_info = self.relay_tg.get_me()
        self.addCleanup(relay_burst.cancel_pending_bursts)

        relay_burst.handle_message(
            {
                "message_id": 201,
                "chat": {"id": 92002, "type": "private"},
                "from": {"id": 92002, "first_name": "GoodGuest", "username": "good_guest"},
                "text": "你好",
            }
        )
        time.sleep(0.02)
        relay_burst.handle_message(
            {
                "message_id": 202,
                "chat": {"id": 92002, "type": "private"},
                "from": {"id": 92002, "first_name": "GoodGuest", "username": "good_guest"},
                "text": "请问还有车位吗",
            }
        )

        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and len(self.relay_tg.forwarded_messages) < 2:
            time.sleep(0.02)

        self.assertEqual(self.clf.calls, 1)
        self.assertEqual([f["orig_message_id"] for f in self.relay_tg.forwarded_messages], [201, 202])
        header_card = self.relay_tg.sent_messages[-1]["text"]
        self.assertEqual(header_card.count("[<code>92002</code>]"), 1)

        relay_burst.handle_message(
            {
                "message_id": 203,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001, "first_name": "Cat"},
                "text": "/ban 92002",
            }
        )
        ban_notice = self.relay_tg.sent_messages[-1]["text"]
        self.assertEqual(ban_notice.count("[<code>92002</code>]"), 1)

    def test_burst_mixed_whitelist_keyword_and_spam_not_short_circuited(self) -> None:
        self.svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/addkw 香港节点"}
        )
        self.clf.verdict = Verdict("spam", 0.95, "promo_ad", "后续含推广引导", used_llm=True)
        relay_burst = RelayBotService(self.svc, self.relay_tg, owner_user_id=10001, burst_window_sec=0.12)
        relay_burst.bot_info = self.relay_tg.get_me()
        self.addCleanup(relay_burst.cancel_pending_bursts)

        relay_burst.handle_message(
            {
                "message_id": 301,
                "chat": {"id": 92003, "type": "private"},
                "from": {"id": 92003, "first_name": "Mixed"},
                "text": "想买香港节点",
            }
        )
        time.sleep(0.02)
        relay_burst.handle_message(
            {
                "message_id": 302,
                "chat": {"id": 92003, "type": "private"},
                "from": {"id": 92003, "first_name": "Mixed"},
                "text": "加我私聊领内部免费福利频道",
            }
        )

        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and not self.store.list_recent_recycle(10001):
            time.sleep(0.02)
        self.assertTrue(relay_burst.wait_idle(5.0))  # the card follows the record

        self.assertEqual(self.clf.calls, 1)
        self.assertEqual(self.relay_tg.forwarded_messages, [])
        self.assertEqual(self.store.get_peer(10001, 92003)["status"], "blocked")

    def test_main_business_post_llm_blocked_race_drops_silently(self) -> None:
        orig_classify = self.clf.classify

        def race_classify(signals: dict[str, Any], prior_context: list[str], image_bytes: bytes | None = None) -> Verdict:
            self.store.set_peer_status(10001, 93001, "blocked", "concurrent_ban")
            self.clf.verdict = Verdict("spam", 0.95, "promo_ad", "并发晚返回的判定", used_llm=True)
            return orig_classify(signals, prior_context, image_bytes)

        self.clf.classify = race_classify  # type: ignore[method-assign]
        self.svc.handle_business_message(
            {
                "business_connection_id": "bc_1",
                "message_id": 931,
                "chat": {"id": 93001, "type": "private"},
                "from": {"id": 93001, "first_name": "BizRace"},
                "text": "我有渠道资源可以聊聊 @biz_race_test",
            }
        )
        self.assertEqual(self.tg.deleted_batches, [("bc_1", [931])])
        self.assertEqual(self.tg.sent_messages, [])
        self.assertEqual(self.store.list_recent_recycle(10001), [])

    def test_multi_relay_isolation_same_msg_ids_welcome_and_status(self) -> None:
        shared_byok_clf = FakeClassifier(
            Verdict("ham", 0.05, "normal", "正常留言", used_llm=True),
            base_url="https://api.deepseek.com",
            api_key="sk-admin-relay-key",
            model="deepseek-flash",
        )
        default_clf = FakeClassifier(Verdict("spam", 0.99, "promo_ad", "不应调用默认通道", used_llm=True))
        svc = AdBlockService(
            self.store,
            self.tg,  # type: ignore[arg-type]
            default_clf,  # type: ignore[arg-type]
            explicit_owner_id=10001,
            default_daily_llm_limit=LIMIT_BYOK_ONLY,
            classifier_factory=lambda base_url, api_key, model, reasoning_effort="": shared_byok_clf,
            resolve_base_url_dns=False,
        )
        self.store.set_user_api_config(10001, "sk-admin-relay-key", "https://api.deepseek.com", "deepseek-flash", "")
        self.store.add_allowed_user(20002, display_name="Alt", note="双向传话", daily_llm_limit=0, share_admin_key=True)

        bot1_tg = FakeRelayTG(username="relay_one_bot", bot_id=999000)
        bot2_tg = FakeRelayTG(username="relay_two_bot", bot_id=999001)
        relay1 = RelayBotService(svc, bot1_tg, owner_user_id=10001, legacy_kv_fallback=True)
        relay2 = RelayBotService(svc, bot2_tg, owner_user_id=20002, default_welcome="二号欢迎语")
        relay1.bot_info = bot1_tg.get_me()
        relay2.bot_info = bot2_tg.get_me()
        svc.register_relay_bot(10001, relay1.bot_info["username"])
        svc.register_relay_bot(20002, relay2.bot_info["username"])

        # Both bots forward first stranger message -> both allocate owner_msg_id=1001!
        relay1.handle_message(
            {
                "message_id": 11,
                "chat": {"id": 51001, "type": "private"},
                "from": {"id": 51001, "first_name": "Guest1"},
                "text": "找一号号主咨询",
            }
        )
        relay2.handle_message(
            {
                "message_id": 22,
                "chat": {"id": 52002, "type": "private"},
                "from": {"id": 52002, "first_name": "Guest2"},
                "text": "找二号号主咨询",
            }
        )
        self.assertEqual(default_clf.calls, 0)
        self.assertEqual(shared_byok_clf.calls, 2)
        fwd1_mid = bot1_tg.forwarded_messages[0]["message_id"]
        fwd2_mid = bot2_tg.forwarded_messages[0]["message_id"]
        self.assertEqual(fwd1_mid, 1001)
        self.assertEqual(fwd2_mid, 1001)

        # Owner 1 & Owner 2 reply to owner_msg_id=1001 on their respective bots -> routed independently!
        relay1.handle_message(
            {
                "message_id": 111,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001, "first_name": "Cat"},
                "reply_to_message": {"message_id": fwd1_mid},
                "text": "一号回复你",
            }
        )
        relay2.handle_message(
            {
                "message_id": 222,
                "chat": {"id": 20002, "type": "private"},
                "from": {"id": 20002, "first_name": "Alt"},
                "reply_to_message": {"message_id": fwd2_mid},
                "text": "二号回复你",
            }
        )
        self.assertEqual(bot1_tg.copied_messages[0]["chat_id"], 51001)
        self.assertEqual(bot2_tg.copied_messages[0]["chat_id"], 52002)

        # /setwelcome on relay1 does not overwrite relay2 welcome
        relay1.handle_message(
            {
                "message_id": 112,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001, "first_name": "Cat"},
                "text": "/setwelcome 一号专属欢迎语",
            }
        )
        relay1.handle_message(
            {"message_id": 113, "chat": {"id": 51002, "type": "private"}, "from": {"id": 51002}, "text": "/start"}
        )
        relay2.handle_message(
            {"message_id": 223, "chat": {"id": 52003, "type": "private"}, "from": {"id": 52003}, "text": "/start"}
        )
        self.assertEqual(bot1_tg.sent_messages[-1]["text"], "一号专属欢迎语")
        self.assertEqual(bot2_tg.sent_messages[-1]["text"], "二号欢迎语")

        # Spam intercepted on relay2 stays in 20002's peer_states & recycle_bin, not 10001's
        shared_byok_clf.verdict = Verdict("spam", 0.96, "promo_ad", "推销广告", used_llm=True)
        relay2.handle_message(
            {
                "message_id": 224,
                "chat": {"id": 52099, "type": "private"},
                "from": {"id": 52099, "first_name": "AdBot"},
                "text": "低价接粉代发广告 @bad_ad",
            }
        )
        self.assertEqual(self.store.get_peer(20002, 52099)["status"], "blocked")
        self.assertEqual(self.store.get_peer(10001, 52099)["status"], "unknown")
        self.assertEqual(len(self.store.list_recent_recycle(20002)), 1)
        self.assertEqual(len(self.store.list_recent_recycle(10001)), 0)

        # Status views are scoped per owner
        status1, _ = svc._build_status_view(10001)
        status2, _ = svc._build_status_view(20002)
        self.assertIn("@relay_one_bot", status1)
        self.assertNotIn("@relay_two_bot", status1)
        self.assertIn("@relay_two_bot", status2)
        self.assertIn("管理员共享配置", status2)
        self.assertNotIn("@relay_one_bot", status2)

    def test_load_relay_configs_from_env_multi_and_dedup(self) -> None:
        env = {
            "RELAY_BOT_TOKEN": "111:AAA",
            "RELAY_OWNER_USER_ID": "",
            "RELAY_BOT_TOKEN_10": "1010:JJJ",
            "RELAY_OWNER_USER_ID_10": "10010",
            "RELAY_BOT_TOKEN_2": "222:BBB",
            "RELAY_OWNER_USER_ID_2": "20002",
            "RELAY_WELCOME_TEXT_2": "你好二号",
            "RELAY_SHARE_ADMIN_KEY_2": "1",
            "RELAY_BOT_TOKEN_3": "333:CCC",
            "RELAY_BOT_TOKEN_4": "222:BBB",
            "RELAY_OWNER_USER_ID_4": "40004",
        }
        cfgs = load_relay_configs_from_env(env, fallback_owner_id=10001)
        self.assertEqual([(c.suffix, c.owner_user_id) for c in cfgs], [("", 10001), ("_2", 20002), ("_10", 10010)])
        self.assertTrue(cfgs[0].legacy_kv_fallback)
        self.assertFalse(cfgs[0].share_admin_key)
        self.assertEqual(cfgs[1].default_welcome, "你好二号")
        self.assertTrue(cfgs[1].share_admin_key)
        self.assertFalse(cfgs[1].legacy_kv_fallback)

    def test_legacy_relay_messages_schema_migration(self) -> None:
        import sqlite3

        legacy_path = Path(self.tmp.name) / "legacy_relay.sqlite"
        conn = sqlite3.connect(str(legacy_path))
        conn.execute(
            """
            CREATE TABLE relay_messages (
                owner_msg_id INTEGER PRIMARY KEY,
                peer_id INTEGER NOT NULL,
                peer_msg_id INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        conn.execute("INSERT INTO relay_messages VALUES (555, 88001, 42, 1700000000)")
        conn.commit()
        conn.close()

        migrated = Store(legacy_path)
        try:
            old_row = migrated.get_relay_mapping(555, owner_user_id=0, bot_id=0)
            assert old_row is not None
            self.assertEqual(old_row["peer_id"], 88001)
            self.assertEqual(old_row["peer_msg_id"], 42)

            migrated.save_relay_mapping(1001, 61001, 10, owner_user_id=10001, bot_id=999000)
            migrated.save_relay_mapping(1001, 62002, 20, owner_user_id=20002, bot_id=999001)
            m1 = migrated.get_relay_mapping(1001, owner_user_id=10001, bot_id=999000)
            m2 = migrated.get_relay_mapping(1001, owner_user_id=20002, bot_id=999001)
            assert m1 is not None and m2 is not None
            self.assertEqual(m1["peer_id"], 61001)
            self.assertEqual(m2["peer_id"], 62002)
        finally:
            migrated.close()

    @staticmethod
    def _fake_bot_token(bot_id: int, label: str) -> str:
        # Dynamically constructed dummy token (not a real secret; avoids literal ":AA..." scanner false positives)
        return f"{bot_id}:" + "TEST_DUMMY_" + label + "_" + "0" * 20

    def _make_polling_client_factory(self, specs: dict[str, dict[str, Any]]) -> tuple[Any, list[Any]]:
        created: list[Any] = []

        class _PollingFakeRelayTG(FakeRelayTG):
            def __init__(self, tok: str, spec: dict[str, Any]) -> None:
                super().__init__(
                    username=str(spec.get("username") or "user_relay_bot"),
                    bot_id=int(spec.get("id") or 7110000001),
                )
                self._tok = tok
                self._spec = spec
                self.deleted_webhook = False

            def get_me(self) -> dict[str, Any]:
                if self._spec.get("error"):
                    raise self._spec["error"]
                return {
                    "id": self._bot_id,
                    "username": self._username,
                    "is_bot": bool(self._spec.get("is_bot", True)),
                }

            def delete_webhook(self) -> bool:
                self.deleted_webhook = True
                return True

            def get_updates(
                self,
                offset: int | None = None,
                timeout: int = 25,
                allowed_updates: list[str] | None = None,
            ) -> list[dict[str, Any]]:
                time.sleep(0.01)
                return []

        def factory(tok: str) -> Any:
            spec = specs.get(tok, {"id": 7110000099, "username": "unknown_bot"})
            inst = _PollingFakeRelayTG(tok, spec)
            created.append(inst)
            return inst

        return factory, created

    def test_user_self_service_relay_bind_revoke_prompt_and_unbind(self) -> None:
        tok_1 = self._fake_bot_token(7110000001, "one")
        tok_1_revoked = self._fake_bot_token(7110000001, "one_new")
        tok_401 = self._fake_bot_token(7110000002, "bad401")
        tok_self = self._fake_bot_token(900000001, "self")
        specs = {
            tok_1: {"id": 7110000001, "username": "user_one_relay_bot"},
            tok_1_revoked: {"id": 7110000001, "username": "user_one_relay_bot"},
            tok_401: {
                "id": 7110000002,
                "username": "bad401_bot",
                "error": TelegramAPIError("getMe", 401, "Unauthorized"),
            },
            tok_self: {"id": 900000001, "username": "example_adblock_bot"},
        }
        factory, created_clients = self._make_polling_client_factory(specs)
        svc = AdBlockService(
            self.store,
            self.tg,  # type: ignore[arg-type]
            self.clf,  # type: ignore[arg-type]
            explicit_owner_id=10001,
            relay_client_factory=factory,
        )
        svc.bot_info = {"id": 900000001, "username": "example_adblock_bot", "can_connect_to_business": True}
        manager = RelayManager(svc, client_factory=factory, poll_timeout=1)
        svc.relay_manager = manager
        self.addCleanup(manager.stop_all, 2.0)

        self.store.add_allowed_user(20002, display_name="Guest2", note="访客2")

        # 1. Open /relay panel and click bind -> shows Revoke Token prompt
        svc.handle_bot_message({"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "message_id": 1, "text": "/relay"})
        self.assertIn("0/3", self.tg.sent_messages[-1]["text"])
        self.assertIn("Revoke current token", self.tg.sent_messages[-1]["text"])

        svc.handle_callback_query(
            {
                "id": "cb_radd",
                "from": {"id": 10001},
                "data": "relay:add",
                "message": {"chat": {"id": 10001}, "message_id": len(self.tg.sent_messages)},
            }
        )
        prompt_html = self.tg.edited_messages[-1]["text"]
        self.assertIn("Revoke", prompt_html)
        self.assertIn("@BotFather", prompt_html)

        # 2. Invalid token format -> deleted + prompt retained without echoing input
        bad_secret = "not-a-valid-bot-token-text"
        svc.handle_bot_message({"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "message_id": 2, "text": bad_secret})
        self.assertIn((10001, 2), self.tg.deleted_bot_messages)
        self.assertIn("格式无效", self.tg.sent_messages[-1]["text"])
        self.assertNotIn(bad_secret, self.tg.sent_messages[-1]["text"])

        # 3. 401 revoked/invalid token -> deleted + prompt retained + token never echoed
        svc.handle_bot_message({"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "message_id": 3, "text": tok_401})
        self.assertIn((10001, 3), self.tg.deleted_bot_messages)
        self.assertIn("HTTP 401", self.tg.sent_messages[-1]["text"])
        self.assertNotIn(tok_401, self.tg.sent_messages[-1]["text"])

        # 4. Self-bot token rejected
        svc.handle_bot_message({"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "message_id": 4, "text": tok_self})
        self.assertIn("主机器人本身", self.tg.sent_messages[-1]["text"])
        self.assertNotIn(tok_self, self.tg.sent_messages[-1]["text"])

        # 5. Valid token -> auto-deleted, webhook cleared, persisted, hot-started, visible in /status
        svc.handle_bot_message({"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "message_id": 5, "text": tok_1})
        self.assertIn((10001, 5), self.tg.deleted_bot_messages)
        self.assertIn("@user_one_relay_bot", self.tg.sent_messages[-1]["text"])
        self.assertIn("已绑定并立即上线", self.tg.sent_messages[-1]["text"])
        self.assertNotIn(tok_1, self.tg.sent_messages[-1]["text"])
        self.assertTrue(any(c.deleted_webhook for c in created_clients))
        rec = self.store.get_user_relay_bot(7110000001)
        assert rec is not None
        self.assertEqual(int(rec["owner_user_id"]), 10001)
        self.assertEqual(rec["bot_token"], tok_1)
        self.assertIn("user_one_relay_bot", svc.get_relay_bot_usernames(10001))
        status_txt, _ = svc._build_status_view(10001)
        self.assertIn("@user_one_relay_bot", status_txt)

        # 6. Another user cannot hijack the already-bound bot
        svc.handle_bot_message(
            {"chat": {"id": 20002, "type": "private"}, "from": {"id": 20002}, "message_id": 6, "text": f"/addrelay {tok_1}"}
        )
        self.assertIn((20002, 6), self.tg.deleted_bot_messages)
        self.assertIn("已绑定到其他账号", self.tg.sent_messages[-1]["text"])

        # 7. Same owner can replace with a newly revoked token in-place
        svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "message_id": 7, "text": f"/addrelay {tok_1_revoked}"}
        )
        self.assertIn((10001, 7), self.tg.deleted_bot_messages)
        self.assertIn("已更新 Token 并重启上线", self.tg.sent_messages[-1]["text"])
        self.assertNotIn(tok_1_revoked, self.tg.sent_messages[-1]["text"])
        self.assertEqual(len(self.store.list_user_relay_bots(10001)), 1)
        self.assertEqual(self.store.get_user_relay_bot(7110000001)["bot_token"], tok_1_revoked)  # type: ignore[index]

        # 8. Unbind via relay:del -> relay:delok stops and deletes
        svc.handle_callback_query(
            {
                "id": "cb_rdel",
                "from": {"id": 10001},
                "data": "relay:del:7110000001",
                "message": {"chat": {"id": 10001}, "message_id": 20},
            }
        )
        self.assertIn("确认解绑", self.tg.edited_messages[-1]["text"])
        svc.handle_callback_query(
            {
                "id": "cb_rdelok",
                "from": {"id": 10001},
                "data": "relay:delok:7110000001",
                "message": {"chat": {"id": 10001}, "message_id": 20},
            }
        )
        self.assertIsNone(self.store.get_user_relay_bot(7110000001))
        self.assertIsNone(manager.get_bot_entry(7110000001))
        self.assertEqual(svc.get_relay_bot_usernames(10001), [])

    def test_deluser_revokes_and_stops_user_relay_bots(self) -> None:
        tok_g2 = self._fake_bot_token(7220000002, "g2")
        tok_g3 = self._fake_bot_token(7330000003, "g3")
        specs = {
            tok_g2: {"id": 7220000002, "username": "guest2_relay_bot"},
            tok_g3: {"id": 7330000003, "username": "guest3_relay_bot"},
        }
        factory, _created = self._make_polling_client_factory(specs)
        svc = AdBlockService(
            self.store,
            self.tg,  # type: ignore[arg-type]
            self.clf,  # type: ignore[arg-type]
            explicit_owner_id=10001,
            relay_client_factory=factory,
        )
        manager = RelayManager(svc, client_factory=factory, poll_timeout=1)
        svc.relay_manager = manager
        self.addCleanup(manager.stop_all, 2.0)

        self.store.add_allowed_user(20002, display_name="Guest2", note="G2")
        self.store.add_allowed_user(30003, display_name="Guest3", note="G3")

        svc.handle_bot_message(
            {"chat": {"id": 20002, "type": "private"}, "from": {"id": 20002}, "message_id": 11, "text": f"/addrelay {tok_g2}"}
        )
        svc.handle_bot_message(
            {"chat": {"id": 30003, "type": "private"}, "from": {"id": 30003}, "message_id": 12, "text": f"/addrelay {tok_g3}"}
        )
        self.assertEqual(len(self.store.list_user_relay_bots(20002)), 1)
        self.assertEqual(len(self.store.list_user_relay_bots(30003)), 1)

        # Remove 20002 via /deluser -> revokes DB row and stops bot, leaving 30003 intact
        svc.handle_bot_message(
            {"chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "message_id": 13, "text": "/deluser 20002"}
        )
        self.assertEqual(self.store.list_user_relay_bots(20002), [])
        self.assertEqual(manager.list_owner_entries(20002), [])
        self.assertEqual(svc.get_relay_bot_usernames(20002), [])
        self.assertEqual(len(self.store.list_user_relay_bots(30003)), 1)
        self.assertIsNotNone(manager.get_bot_entry(7330000003))

        # Remove 30003 via inline button deluser_p -> also revokes DB row and stops bot
        svc.handle_callback_query(
            {
                "id": "cb_deluser3",
                "from": {"id": 10001},
                "data": "deluser_p:30003",
                "message": {"chat": {"id": 10001}, "message_id": 50},
            }
        )
        self.assertEqual(self.store.list_user_relay_bots(30003), [])
        self.assertEqual(manager.list_owner_entries(30003), [])
        self.assertEqual(svc.get_relay_bot_usernames(30003), [])

    def test_relay_manager_hot_start_replace_and_stop(self) -> None:
        tok_db = self._fake_bot_token(7440000004, "db")
        tok_env = self._fake_bot_token(7550000005, "env")
        specs = {
            tok_db: {"id": 7440000004, "username": "mgr_db_bot"},
            tok_env: {"id": 7550000005, "username": "mgr_env_bot"},
        }
        factory, _created = self._make_polling_client_factory(specs)
        manager = RelayManager(self.svc, client_factory=factory, poll_timeout=1)

        ok_db, _ = manager.start_bot(RelayBotConfig(token=tok_db, owner_user_id=10001), source="db")
        ok_env, _ = manager.start_bot(RelayBotConfig(token=tok_env, owner_user_id=10001), source="env")
        self.assertTrue(ok_db)
        self.assertTrue(ok_env)

        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if set(self.svc.get_relay_bot_usernames(10001)) >= {"mgr_db_bot", "mgr_env_bot"}:
                break
            time.sleep(0.02)
        self.assertEqual(set(self.svc.get_relay_bot_usernames(10001)), {"mgr_db_bot", "mgr_env_bot"})

        # DB start cannot override static env entry
        ok_dup, msg_dup = manager.start_bot(RelayBotConfig(token=tok_env, owner_user_id=10001), source="db")
        self.assertFalse(ok_dup)
        self.assertIn("静态托管", msg_dup)

        # Stopping env without allow_env is refused; stopping db unregisters immediately
        self.assertFalse(manager.stop_bot(7550000005))
        self.assertTrue(manager.stop_bot(7440000004))
        self.assertNotIn("mgr_db_bot", self.svc.get_relay_bot_usernames(10001))
        self.assertIn("mgr_env_bot", self.svc.get_relay_bot_usernames(10001))

        threads = [e.thread for e in manager._entries.values()]
        manager.stop_all(timeout=2.0)
        for t in threads:
            self.assertFalse(t.is_alive())

    def test_burst_gambling_sticker_with_bait_text_downloads_image_and_auto_bans(self) -> None:
        from PIL import Image

        webp_buf = io.BytesIO()
        Image.new("RGBA", (128, 128), (180, 20, 20, 255)).save(webp_buf, format="WEBP")
        sticker_webp_bytes = webp_buf.getvalue()

        captured_calls: list[tuple[dict[str, Any], list[str], bytes | None]] = []

        def inspect_classify(
            signals: dict[str, Any], prior_context: list[str], image_bytes: bytes | None = None
        ) -> Verdict:
            captured_calls.append((dict(signals), list(prior_context), image_bytes))
            return Verdict("spam", 0.96, "porn_gambling", "贴纸含鸿运娱乐场66U彩金博彩广告", used_llm=True)

        self.clf.classify = inspect_classify  # type: ignore[method-assign]
        self.relay_tg.download_file_bytes = lambda fid, max_bytes=1_200_000: (  # type: ignore[method-assign]
            self.relay_tg.download_calls.append(fid) or sticker_webp_bytes
        )
        relay_burst = RelayBotService(self.svc, self.relay_tg, owner_user_id=10001, burst_window_sec=0.12)
        relay_burst.bot_info = self.relay_tg.get_me()
        self.addCleanup(relay_burst.cancel_pending_bursts)

        # Simulate real attack: gambling sticker followed immediately by fake acquaintance text
        relay_burst.handle_message(
            {
                "message_id": 8101,
                "chat": {"id": 92081, "type": "private"},
                "from": {"id": 92081, "first_name": "茂林", "username": "AAA9956811aa"},
                "sticker": {
                    "file_id": "st_gamble",
                    "file_size": len(sticker_webp_bytes),
                    "set_name": "HongYun66U",
                    "emoji": "🎰",
                    "is_animated": False,
                    "is_video": False,
                },
            }
        )
        time.sleep(0.02)
        relay_burst.handle_message(
            {
                "message_id": 8102,
                "chat": {"id": 92081, "type": "private"},
                "from": {"id": 92081, "first_name": "茂林", "username": "AAA9956811aa"},
                "text": "董事长 怎么换了个号",
            }
        )

        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and not self.store.list_recent_recycle(10001):
            time.sleep(0.02)
        self.assertTrue(relay_burst.wait_idle(5.0))  # the card follows the record

        entries = self.store.list_recent_recycle(10001)
        self.assertEqual(len(entries), 1)
        self.assertEqual(len(captured_calls), 1)
        self.assertEqual(self.relay_tg.download_calls, ["st_gamble"])
        sig_seen, _ctx_seen, img_seen = captured_calls[0]
        self.assertEqual(sig_seen["media_kind"], "sticker")
        self.assertEqual(sig_seen["photo_file_id"], "st_gamble")
        self.assertEqual(sig_seen["text"], "董事长 怎么换了个号")
        self.assertEqual(sig_seen["sticker_info"]["set_name"], "HongYun66U")
        self.assertEqual(img_seen, sticker_webp_bytes)
        self.assertEqual(self.relay_tg.forwarded_messages, [])
        self.assertEqual(self.store.get_peer(10001, 92081)["status"], "blocked")
        self.assertEqual(entries[0]["deleted_msg_ids"], [8101, 8102])

    def test_standalone_clean_sticker_downloads_image_and_forwards_when_ham(self) -> None:
        from PIL import Image

        webp_buf = io.BytesIO()
        Image.new("RGB", (96, 96), (255, 210, 220)).save(webp_buf, format="WEBP")
        sticker_bytes = webp_buf.getvalue()

        captured: list[bytes | None] = []

        def ham_classify(signals: dict[str, Any], prior_context: list[str], image_bytes: bytes | None = None) -> Verdict:
            captured.append(image_bytes)
            return Verdict("ham", 0.08, "normal", "普通萌宠打招呼贴纸", used_llm=True)

        self.clf.classify = ham_classify  # type: ignore[method-assign]
        self.relay_tg.download_file_bytes = lambda fid, max_bytes=1_200_000: (  # type: ignore[method-assign]
            self.relay_tg.download_calls.append(fid) or sticker_bytes
        )

        self.relay.handle_message(
            {
                "message_id": 8201,
                "chat": {"id": 92082, "type": "private"},
                "from": {"id": 92082, "first_name": "CatFriend"},
                "sticker": {"file_id": "st_cute_cat", "file_size": len(sticker_bytes), "set_name": "CuteCatPack"},
            }
        )
        self.assertEqual(self.relay_tg.download_calls, ["st_cute_cat"])
        self.assertEqual(captured, [sticker_bytes])
        self.assertEqual([f["orig_message_id"] for f in self.relay_tg.forwarded_messages], [8201])

    def test_non_ad_sets_active_target_for_direct_text_and_sticker(self) -> None:
        self.clf.verdict = Verdict("ham", 0.05, "normal", "正常打招呼", used_llm=True)
        self.relay.handle_message(
            {
                "message_id": 8301,
                "chat": {"id": 92101, "type": "private"},
                "from": {"id": 92101, "first_name": "Object", "username": "obj_user"},
                "text": "你好在吗",
            }
        )
        self.assertEqual(len(self.relay_tg.forwarded_messages), 1)
        header = self.relay_tg.sent_messages[-1]
        self.assertIn("当前直发", header["text"])
        self.assertIn("92101", header["text"])

        # Owner sends plain text directly without reply_to_message -> routed to 92101 and auto-whitelisted
        self.relay.handle_message(
            {
                "message_id": 8302,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001, "first_name": "Cat"},
                "text": "我在，直接说就好",
            }
        )
        self.assertEqual(len(self.relay_tg.copied_messages), 1)
        self.assertEqual(self.relay_tg.copied_messages[0]["chat_id"], 92101)
        self.assertEqual(self.relay_tg.copied_messages[0]["orig_message_id"], 8302)
        self.assertEqual(self.relay_tg.reactions, [])
        self.assertEqual(self.store.get_peer(10001, 92101)["status"], "trusted")

        # Another trusted peer sends a sticker -> active target switches to 92102 -> direct sticker works
        self.store.set_peer_status(10001, 92102, "trusted", "manual_allow")
        self.relay.handle_message(
            {
                "message_id": 8303,
                "chat": {"id": 92102, "type": "private"},
                "from": {"id": 92102, "first_name": "TrustedFriend"},
                "sticker": {"file_id": "st_in", "file_size": 1200},
            }
        )
        self.assertIn("当前直发", self.relay_tg.sent_messages[-1]["text"])
        self.assertIn("92102", self.relay_tg.sent_messages[-1]["text"])

        self.relay.handle_message(
            {
                "message_id": 8304,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001, "first_name": "Cat"},
                "sticker": {"file_id": "st_out", "file_size": 1500},
            }
        )
        self.assertEqual(len(self.relay_tg.copied_messages), 2)
        self.assertEqual(self.relay_tg.copied_messages[-1]["chat_id"], 92102)
        self.assertEqual(self.relay_tg.copied_messages[-1]["orig_message_id"], 8304)
        self.assertEqual(self.relay_tg.reactions, [])

    def test_spam_and_suspicious_do_not_hijack_active_target(self) -> None:
        self.clf.verdict = Verdict("ham", 0.05, "normal", "正常咨询", used_llm=True)
        self.relay.handle_message(
            {
                "message_id": 8311,
                "chat": {"id": 92111, "type": "private"},
                "from": {"id": 92111, "first_name": "GoodOne"},
                "text": "想问个问题",
            }
        )
        self.assertEqual(self.relay._get_active_peer_id(), 92111)

        # Spam sender is blocked and must NOT overwrite active target
        self.clf.verdict = Verdict("spam", 0.96, "promo_ad", "推销引流", used_llm=True)
        self.relay.handle_message(
            {
                "message_id": 8312,
                "chat": {"id": 92112, "type": "private"},
                "from": {"id": 92112, "first_name": "SpamTwo"},
                "text": "接代发兼职日赚 @bad_spam",
            }
        )
        self.assertEqual(self.relay._get_active_peer_id(), 92111)
        self.relay.handle_message(
            {
                "message_id": 8313,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001, "first_name": "Cat"},
                "text": "回 GoodOne",
            }
        )
        self.assertEqual(self.relay_tg.copied_messages[-1]["chat_id"], 92111)

        # Suspicious sender is forwarded without switching active target
        self.clf.verdict = Verdict("suspicious", 0.68, "pig_butchering_bait", "可疑搭讪", used_llm=True)
        self.relay.handle_message(
            {
                "message_id": 8314,
                "chat": {"id": 92113, "type": "private"},
                "from": {"id": 92113, "first_name": "SuspectThree"},
                "text": "你好，认识一下吗",
            }
        )
        self.assertEqual(self.relay_tg.forwarded_messages[-1]["from_chat_id"], 92113)
        self.assertIn("未切换直发对象", self.relay_tg.sent_messages[-1]["text"])
        self.assertEqual(self.relay._get_active_peer_id(), 92111)

        self.relay.handle_message(
            {
                "message_id": 8315,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001, "first_name": "Cat"},
                "text": "继续发给 GoodOne",
            }
        )
        self.assertEqual(self.relay_tg.copied_messages[-1]["chat_id"], 92111)
        self.assertEqual(self.store.get_peer(10001, 92113)["status"], "unknown")

    def test_explicit_reply_switches_active_target_and_persists_across_restart(self) -> None:
        self.clf.verdict = Verdict("ham", 0.05, "normal", "正常消息", used_llm=True)
        self.relay.handle_message(
            {
                "message_id": 8321,
                "chat": {"id": 92121, "type": "private"},
                "from": {"id": 92121, "first_name": "Alice"},
                "text": "Alice 的消息",
            }
        )
        fwd_alice = self.relay_tg.forwarded_messages[-1]["message_id"]

        self.relay.handle_message(
            {
                "message_id": 8322,
                "chat": {"id": 92122, "type": "private"},
                "from": {"id": 92122, "first_name": "Bob"},
                "text": "Bob 的消息",
            }
        )
        self.assertEqual(self.relay._get_active_peer_id(), 92122)

        # Explicit reply to Alice switches active target back to Alice with silent notice
        sent_before = len(self.relay_tg.sent_messages)
        self.relay.handle_message(
            {
                "message_id": 8323,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001, "first_name": "Cat"},
                "reply_to_message": {"message_id": fwd_alice},
                "text": "回复 Alice",
            }
        )
        self.assertEqual(self.relay_tg.copied_messages[-1]["chat_id"], 92121)
        self.assertEqual(len(self.relay_tg.sent_messages), sent_before + 1)
        notice = self.relay_tg.sent_messages[-1]
        self.assertIn("默认直发对象已切换为", notice["text"])
        self.assertIn("92121", notice["text"])
        self.assertTrue(notice["disable_notification"])

        # Replying to Alice again does NOT emit duplicate switch notice
        self.relay.handle_message(
            {
                "message_id": 8324,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001, "first_name": "Cat"},
                "reply_to_message": {"message_id": fwd_alice},
                "text": "补充一句",
            }
        )
        self.assertEqual(len(self.relay_tg.sent_messages), sent_before + 1)

        # Direct send after switch goes to Alice, and survives RelayBotService restart
        restarted = RelayBotService(self.svc, self.relay_tg, owner_user_id=10001)
        restarted.bot_info = self.relay_tg.get_me()
        restarted.handle_message(
            {
                "message_id": 8325,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001, "first_name": "Cat"},
                "text": "重启后直发 Alice",
            }
        )
        self.assertEqual(self.relay_tg.copied_messages[-1]["chat_id"], 92121)
        self.assertEqual(self.relay_tg.copied_messages[-1]["orig_message_id"], 8325)

        # When Bob later sends a new message while active was Alice (even though _last_relayed_peer_id was Bob),
        # active_changed=True forces a fresh header card showing Bob as 当前直发.
        sent_before_bob = len(self.relay_tg.sent_messages)
        self.relay.handle_message(
            {
                "message_id": 8326,
                "chat": {"id": 92122, "type": "private"},
                "from": {"id": 92122, "first_name": "Bob"},
                "text": "Bob 第二条",
            }
        )
        self.assertEqual(self.relay._get_active_peer_id(), 92122)
        self.assertEqual(len(self.relay_tg.sent_messages), sent_before_bob + 1)
        self.assertIn("92122", self.relay_tg.sent_messages[-1]["text"])
        self.assertIn("当前直发", self.relay_tg.sent_messages[-1]["text"])

    def test_active_target_ban_unknown_slash_clear_status_and_rly_allow(self) -> None:
        # 1. No active peer -> prompt without copying
        self.relay.handle_message(
            {
                "message_id": 8331,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001, "first_name": "Cat"},
                "text": "没有对象时的消息",
            }
        )
        self.assertEqual(self.relay_tg.copied_messages, [])
        self.assertIn("当前没有默认直发对象", self.relay_tg.sent_messages[-1]["text"])

        # 2. Normal incoming message sets active peer -> unknown /cmd without reply is NOT forwarded
        self.clf.verdict = Verdict("ham", 0.05, "normal", "正常", used_llm=True)
        self.relay.handle_message(
            {
                "message_id": 8332,
                "chat": {"id": 92131, "type": "private"},
                "from": {"id": 92131, "first_name": "UserA"},
                "text": "你好",
            }
        )
        fwd_a = self.relay_tg.forwarded_messages[-1]["message_id"]
        self.relay.handle_message(
            {
                "message_id": 8333,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001, "first_name": "Cat"},
                "text": "/unknowncmd arg",
            }
        )
        self.assertEqual(self.relay_tg.copied_messages, [])
        self.assertIn("未识别的指令", self.relay_tg.sent_messages[-1]["text"])

        # Explicit reply with unknown /cmd IS forwarded to peer
        self.relay.handle_message(
            {
                "message_id": 8334,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001, "first_name": "Cat"},
                "reply_to_message": {"message_id": fwd_a},
                "text": "/customtext",
            }
        )
        self.assertEqual(len(self.relay_tg.copied_messages), 1)
        self.assertEqual(self.relay_tg.copied_messages[-1]["chat_id"], 92131)

        # 3. /status shows active target, /clear clears it
        self.relay.handle_message(
            {"message_id": 8335, "chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/status"}
        )
        self.assertIn("当前直发对象", self.relay_tg.sent_messages[-1]["text"])
        self.assertIn("92131", self.relay_tg.sent_messages[-1]["text"])

        self.relay.handle_message(
            {"message_id": 8336, "chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/clear"}
        )
        self.assertIn("已取消当前默认直发对象", self.relay_tg.sent_messages[-1]["text"])
        self.assertIsNone(self.relay._get_active_peer_id())

        self.relay.handle_message(
            {"message_id": 8337, "chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/status"}
        )
        self.assertIn("无（收到非广告消息或回复他人后自动指向）", self.relay_tg.sent_messages[-1]["text"])

        # 4. /ban clears active target; rly_banp clears active target; cross-bot ban blocks direct send
        self.relay.handle_message(
            {
                "message_id": 8338,
                "chat": {"id": 92132, "type": "private"},
                "from": {"id": 92132, "first_name": "BanViaCmd"},
                "text": "hi",
            }
        )
        self.assertEqual(self.relay._get_active_peer_id(), 92132)
        self.relay.handle_message(
            {
                "message_id": 8339,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001},
                "text": "/ban 92132",
            }
        )
        self.assertIsNone(self.relay._get_active_peer_id())

        self.relay.handle_message(
            {
                "message_id": 8340,
                "chat": {"id": 92133, "type": "private"},
                "from": {"id": 92133, "first_name": "BanViaBtn"},
                "text": "hi",
            }
        )
        card_mid = self.relay_tg.sent_messages[-1]["message_id"]
        self.relay.handle_callback_query(
            {
                "id": "cb_banp_active",
                "from": {"id": 10001},
                "data": "rly_banp:92133",
                "message": {"chat": {"id": 10001}, "message_id": card_mid},
            }
        )
        self.assertIsNone(self.relay._get_active_peer_id())

        self.relay.handle_message(
            {
                "message_id": 8341,
                "chat": {"id": 92134, "type": "private"},
                "from": {"id": 92134, "first_name": "CrossBotBan"},
                "text": "hi",
            }
        )
        self.assertEqual(self.relay._get_active_peer_id(), 92134)
        self.store.set_peer_status(10001, 92134, "blocked", "biz_ban")
        copied_before = len(self.relay_tg.copied_messages)
        self.relay.handle_message(
            {
                "message_id": 8342,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001},
                "text": "尝试发给已跨端拉黑对象",
            }
        )
        self.assertEqual(len(self.relay_tg.copied_messages), copied_before)
        self.assertIsNone(self.relay._get_active_peer_id())
        self.assertEqual(self.store.get_peer(10001, 92134)["status"], "blocked")
        self.assertIn("已被拉黑", self.relay_tg.sent_messages[-1]["text"])

        # 5. False-positive rly_allow points active target to unblocked peer
        self.clf.verdict = Verdict("spam", 0.94, "promo_ad", "误判", used_llm=True)
        self.relay.handle_message(
            {
                "message_id": 8343,
                "chat": {"id": 92135, "type": "private"},
                "from": {"id": 92135, "first_name": "FalsePos"},
                "text": "误拦消息",
            }
        )
        eid = self.store.list_recent_recycle(10001)[0]["id"]
        rcard_mid = self.relay_tg.sent_messages[-1]["message_id"]
        self.relay.handle_callback_query(
            {
                "id": "cb_allow_active",
                "from": {"id": 10001},
                "data": f"rly_allow:{eid}",
                "message": {"chat": {"id": 10001}, "message_id": rcard_mid},
            }
        )
        self.assertEqual(self.relay._get_active_peer_id(), 92135)
        self.relay.handle_message(
            {
                "message_id": 8344,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001},
                "text": "误拦恢复后直接发",
            }
        )
        self.assertEqual(self.relay_tg.copied_messages[-1]["chat_id"], 92135)

    def test_active_target_multi_bot_isolation(self) -> None:
        self.clf.verdict = Verdict("ham", 0.05, "normal", "正常", used_llm=True)
        bot1_tg = FakeRelayTG(username="r1_iso_bot", bot_id=999100)
        bot2_tg = FakeRelayTG(username="r2_iso_bot", bot_id=999101)
        relay1 = RelayBotService(self.svc, bot1_tg, owner_user_id=10001)
        relay2 = RelayBotService(self.svc, bot2_tg, owner_user_id=10001)
        relay1.bot_info = bot1_tg.get_me()
        relay2.bot_info = bot2_tg.get_me()

        relay1.handle_message(
            {
                "message_id": 8401,
                "chat": {"id": 93001, "type": "private"},
                "from": {"id": 93001, "first_name": "GuestOne"},
                "text": "找一号机器人",
            }
        )
        relay2.handle_message(
            {
                "message_id": 8402,
                "chat": {"id": 93002, "type": "private"},
                "from": {"id": 93002, "first_name": "GuestTwo"},
                "text": "找二号机器人",
            }
        )
        self.assertEqual(relay1._get_active_peer_id(), 93001)
        self.assertEqual(relay2._get_active_peer_id(), 93002)

        relay1.handle_message(
            {
                "message_id": 8411,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001},
                "text": "给一号对象的直发",
            }
        )
        relay2.handle_message(
            {
                "message_id": 8412,
                "chat": {"id": 10001, "type": "private"},
                "from": {"id": 10001},
                "text": "给二号对象的直发",
            }
        )
        self.assertEqual([c["chat_id"] for c in bot1_tg.copied_messages], [93001])
        self.assertEqual([c["chat_id"] for c in bot2_tg.copied_messages], [93002])

    def test_chats_command_lists_recent_peers_with_latest_message_and_switches_target(self) -> None:
        from relay import RELAY_OWNER_COMMANDS

        self.assertEqual(RELAY_OWNER_COMMANDS[0]["command"], "chats")

        # Empty state before any incoming non-ad message
        self.relay.handle_message(
            {"message_id": 8500, "chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/chats"}
        )
        empty_card = self.relay_tg.sent_messages[-1]
        self.assertIn("暂无近期非广告聊天记录", empty_card["text"])

        self.clf.verdict = Verdict("ham", 0.05, "normal", "正常对话", used_llm=True)
        # 1. Text message from Alice
        self.relay.handle_message(
            {
                "message_id": 8501,
                "chat": {"id": 94001, "type": "private"},
                "from": {"id": 94001, "first_name": "Alice"},
                "text": "窝喜欢你喵喵",
            }
        )
        # 2. Sticker with emoji from Bob
        self.relay.handle_message(
            {
                "message_id": 8502,
                "chat": {"id": 94002, "type": "private"},
                "from": {"id": 94002, "first_name": "Bob"},
                "sticker": {"file_id": "st_bob", "file_size": 1024, "emoji": "🐱"},
            }
        )
        # 3. Photo with caption from Carol (newest)
        self.relay.handle_message(
            {
                "message_id": 8503,
                "chat": {"id": 94003, "type": "private"},
                "from": {"id": 94003, "first_name": "Carol"},
                "photo": [{"file_id": "ph_carol", "file_size": 5000}],
                "caption": "发票截图请查收",
            }
        )

        # /chats lists newest-first with preview text in both body and button labels
        self.relay.handle_message(
            {"message_id": 8510, "chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/chats"}
        )
        chats_card = self.relay_tg.sent_messages[-1]
        card_text = chats_card["text"]
        self.assertIn("共 3 人", card_text)
        pos_carol = card_text.index("94003")
        pos_bob = card_text.index("94002")
        pos_alice = card_text.index("94001")
        self.assertLess(pos_carol, pos_bob)
        self.assertLess(pos_bob, pos_alice)
        self.assertIn("[图片] 发票截图请查收", card_text)
        self.assertIn("[贴纸 🐱]", card_text)
        self.assertIn("窝喜欢你喵喵", card_text)

        flat_btns = [b for row in chats_card["reply_markup"]["inline_keyboard"] for b in row]
        pick_btns = [b for b in flat_btns if b["callback_data"].startswith("rly_pick:")]
        self.assertEqual([b["callback_data"] for b in pick_btns], ["rly_pick:94003:0", "rly_pick:94002:0", "rly_pick:94001:0"])
        self.assertTrue(pick_btns[0]["text"].startswith("🎯 "))
        self.assertIn("发票截图", pick_btns[0]["text"])
        self.assertTrue(pick_btns[1]["text"].startswith("👤 "))
        self.assertIn("[贴纸 🐱]", pick_btns[1]["text"])
        self.assertIn("窝喜欢你喵喵", pick_btns[2]["text"])

        # /recent alias works as well
        self.relay.handle_message(
            {"message_id": 8511, "chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/recent"}
        )
        self.assertIn("最近聊天对象", self.relay_tg.sent_messages[-1]["text"])

        # Tap rly_pick for Alice (94001) -> edits card & switches direct reply target
        self.relay.handle_callback_query(
            {
                "id": "cb_pick_alice",
                "from": {"id": 10001},
                "data": "rly_pick:94001:0",
                "message": {"chat": {"id": 10001}, "message_id": chats_card["message_id"]},
            }
        )
        edited = self.relay_tg.edited_messages[-1]
        self.assertEqual(self.relay._get_active_peer_id(), 94001)
        edited_picks = [
            b for row in edited["reply_markup"]["inline_keyboard"] for b in row if b["callback_data"].startswith("rly_pick:")
        ]
        self.assertTrue(edited_picks[0]["text"].startswith("👤 "))
        self.assertTrue(edited_picks[2]["text"].startswith("🎯 "))
        self.assertIn("已切换直发对象", self.relay_tg.callback_answers[-1][1])

        # Subsequent direct owner message routes to Alice
        self.relay.handle_message(
            {"message_id": 8512, "chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "收到，马上看"}
        )
        self.assertEqual(self.relay_tg.copied_messages[-1]["chat_id"], 94001)

        # Tap rly_clear -> clears active target and removes clear button
        self.relay.handle_callback_query(
            {
                "id": "cb_rly_clear",
                "from": {"id": 10001},
                "data": "rly_clear:0",
                "message": {"chat": {"id": 10001}, "message_id": chats_card["message_id"]},
            }
        )
        self.assertIsNone(self.relay._get_active_peer_id())
        cleared_card = self.relay_tg.edited_messages[-1]
        self.assertIn("当前直发</b>：无", cleared_card["text"])
        cleared_cbs = [b["callback_data"] for row in cleared_card["reply_markup"]["inline_keyboard"] for b in row]
        self.assertNotIn("rly_clear:0", cleared_cbs)

    def test_chats_excludes_spam_suspicious_blocked_and_supports_pagination_and_backfill(self) -> None:
        # 1. Ham enters /chats; spam & suspicious do NOT enter /chats
        self.clf.verdict = Verdict("ham", 0.05, "normal", "正常", used_llm=True)
        self.relay.handle_message(
            {"message_id": 8601, "chat": {"id": 94101, "type": "private"}, "from": {"id": 94101, "first_name": "Clean"}, "text": "正常聊天A"}
        )
        self.clf.verdict = Verdict("spam", 0.96, "promo_ad", "推广", used_llm=True)
        self.relay.handle_message(
            {"message_id": 8602, "chat": {"id": 94102, "type": "private"}, "from": {"id": 94102, "first_name": "Spam"}, "text": "广告推广 @spam"}
        )
        self.clf.verdict = Verdict("suspicious", 0.68, "pig_butchering_bait", "可疑", used_llm=True)
        self.relay.handle_message(
            {"message_id": 8603, "chat": {"id": 94103, "type": "private"}, "from": {"id": 94103, "first_name": "Suspect"}, "text": "认识一下吗"}
        )

        self.relay.handle_message(
            {"message_id": 8604, "chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/chats"}
        )
        c1_text = self.relay_tg.sent_messages[-1]["text"]
        self.assertIn("94101", c1_text)
        self.assertNotIn("94102", c1_text)
        self.assertNotIn("94103", c1_text)

        # Banning 94101 removes it from /chats and blocks stale rly_pick
        self.store.set_peer_status(10001, 94101, "blocked", "manual_ban")
        self.relay.handle_callback_query(
            {
                "id": "cb_pick_blocked",
                "from": {"id": 10001},
                "data": "rly_pick:94101:0",
                "message": {"chat": {"id": 10001}, "message_id": self.relay_tg.sent_messages[-1]["message_id"]},
            }
        )
        self.assertIn("已被拉黑", self.relay_tg.callback_answers[-1][1])
        self.assertNotEqual(self.relay._get_active_peer_id(), 94101)
        self.assertNotIn("94101", self.relay_tg.edited_messages[-1]["text"])

        # 2. Pre-upgrade backfill from relay_messages + peer_states.recent_context
        bid = self.relay._bot_id()
        self.store.save_relay_mapping(7701, 94104, 8605, owner_user_id=10001, bot_id=bid)
        self.store.record_incoming_cold_message(10001, 94104, 8605, "历史遗留最后一句")
        self.relay.handle_message(
            {"message_id": 8606, "chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/chats"}
        )
        backfill_text = self.relay_tg.sent_messages[-1]["text"]
        self.assertIn("94104", backfill_text)
        self.assertIn("历史遗留最后一句", backfill_text)

        # 3. 10 more non-ad peers -> triggers pagination (11 total: page 0 has 8 items, page 1 has 3 items)
        self.clf.verdict = Verdict("ham", 0.05, "normal", "正常", used_llm=True)
        for i in range(10):
            pid = 94200 + i
            self.relay.handle_message(
                {
                    "message_id": 8700 + i,
                    "chat": {"id": pid, "type": "private"},
                    "from": {"id": pid, "first_name": f"P{i}"},
                    "text": f"测试消息-{i}",
                }
            )

        self.relay.handle_message(
            {"message_id": 8720, "chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/chats"}
        )
        page0_card = self.relay_tg.sent_messages[-1]
        self.assertIn("共 11 人，第 1/2 页", page0_card["text"])
        p0_cbs = [b["callback_data"] for row in page0_card["reply_markup"]["inline_keyboard"] for b in row]
        self.assertEqual(sum(1 for cb in p0_cbs if cb.startswith("rly_pick:")), 8)
        self.assertIn("rly_chats:1", p0_cbs)
        self.assertNotIn("rly_chats:0", [b["callback_data"] for row in page0_card["reply_markup"]["inline_keyboard"] for b in row if b["text"] == "⬅️ 上一页"])

        self.relay.handle_callback_query(
            {
                "id": "cb_page1",
                "from": {"id": 10001},
                "data": "rly_chats:1",
                "message": {"chat": {"id": 10001}, "message_id": page0_card["message_id"]},
            }
        )
        page1_card = self.relay_tg.edited_messages[-1]
        self.assertIn("第 2/2 页", page1_card["text"])
        p1_cbs = [b["callback_data"] for row in page1_card["reply_markup"]["inline_keyboard"] for b in row]
        self.assertEqual(sum(1 for cb in p1_cbs if cb.startswith("rly_pick:")), 3)
        self.assertIn("rly_chats:0", p1_cbs)

        # 4. Multi-bot isolation for /chats
        other_tg = FakeRelayTG(username="other_chats_bot", bot_id=999299)
        other_relay = RelayBotService(self.svc, other_tg, owner_user_id=10001)
        other_relay.bot_info = other_tg.get_me()
        other_relay.handle_message(
            {"message_id": 8801, "chat": {"id": 10001, "type": "private"}, "from": {"id": 10001}, "text": "/chats"}
        )
        self.assertIn("暂无近期非广告聊天记录", other_tg.sent_messages[-1]["text"])


if __name__ == "__main__":
    unittest.main()
