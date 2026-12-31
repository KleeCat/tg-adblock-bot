"""Regression tests for races, delivery, ordering, storage and detection fixes. Synthetic data only."""
from __future__ import annotations

import email.message
import io
import json
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import urllib.response
from pathlib import Path
from typing import Any
from unittest.mock import patch

import detector
import main
from db import Store
from detector import LLMResponseParseError, OpenAIClassifier, Verdict, extract_signals, fast_rule_check
from dispatch import KeyedLocks, KeyedSerialExecutor
from main import AdBlockService, UpdateDispatcher, bootstrap_bot, clip_middle, compose_archive, poll_once
from relay import RelayBotConfig, RelayBotService, RelayManager
from test_adblock import FakeClassifier, FakeRelayTG, FakeTG
from tg_api import TelegramAPIError, TelegramClient

OWNER = 10001
SPAM = Verdict("spam", 0.96, "promo_ad", "合成广告判定", used_llm=True)
HAM = Verdict("ham", 0.1, "normal", "合成正常判定", used_llm=True)


def wait_for(check: Any, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return True
        time.sleep(0.01)
    return bool(check())


def http_error(code: int, message: str = "", **extra: Any) -> urllib.error.HTTPError:
    body = json.dumps({"error": {"message": message}, **extra}).encode("utf-8")
    return urllib.error.HTTPError("https://api.example.invalid/x", code, "err", email.message.Message(), io.BytesIO(body))


class HookClassifier(FakeClassifier):
    """Runs a callback while the model call is 'in flight'."""

    def __init__(self, verdict: Verdict, during: Any = None) -> None:
        super().__init__(verdict)
        self.during = during

    def classify(self, signals: dict[str, Any], prior_context: list[str], image_bytes: bytes | None = None) -> Verdict:
        if self.during is not None:
            self.during()
        return super().classify(signals, prior_context, image_bytes)


def ban_entry(mid: int = 1) -> dict[str, Any]:
    """Arguments of Store.record_spam beyond the peer."""
    return {
        "connection_id": "bc_1", "peer_name": "P", "peer_username": None, "peer_bio": None,
        "category": "promo_ad", "confidence": 0.95, "reason": "合成", "deleted": False, "deleted_msg_ids": [mid],
        "content_summary": "内容",
    }


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "test.sqlite")
        self.tg = FakeTG()
        self.clf = HookClassifier(HAM)
        self.svc = AdBlockService(self.store, self.tg, self.clf, explicit_owner_id=OWNER)  # type: ignore[arg-type]
        self.svc.handle_business_connection(
            {
                "id": "bc_1",
                "user": {"id": OWNER, "first_name": "Cat"},
                "user_chat_id": OWNER,
                "is_enabled": True,
                "rights": {"can_read_messages": True, "can_delete_all_messages": True},
            }
        )
        self.tg.sent_messages.clear()

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def biz(self, peer: int, mid: int, text: str, *, sender: int | None = None, **extra: Any) -> dict[str, Any]:
        return {
            "business_connection_id": "bc_1",
            "message_id": mid,
            "chat": {"id": peer, "type": "private"},
            "from": {"id": sender or peer, "first_name": "Peer"},
            "text": text,
            **extra,
        }

    def status(self, peer: int) -> str:
        return self.store.get_peer(OWNER, peer)["status"]


class LateVerdictTests(Base):
    def test_whitelisting_during_delete_roundtrip_wins(self) -> None:
        self.clf.verdict = SPAM

        def allow_while_marking_read(cid: str, chat_id: int, message_id: int) -> bool:
            self.store.set_peer_status(OWNER, chat_id, "trusted", "manual_allow")
            return True

        self.tg.read_business_message = allow_while_marking_read  # type: ignore[method-assign]
        self.svc.handle_business_message(self.biz(501, 1, "这是一条需要判定的消息"))
        self.assertEqual(self.tg.deleted_batches, [])
        self.assertEqual(self.status(501), "trusted")
        self.assertEqual(self.tg.sent_messages, [])

    def test_whitelisting_during_delete_wins_with_auto_ban_off(self) -> None:
        self.clf.verdict = SPAM
        self.svc._set_auto_ban_enabled(OWNER, False)

        def allow_while_marking_read(cid: str, chat_id: int, message_id: int) -> bool:
            self.store.set_peer_status(OWNER, chat_id, "trusted", "owner_replied")
            return True

        self.tg.read_business_message = allow_while_marking_read  # type: ignore[method-assign]
        self.svc.handle_business_message(self.biz(502, 1, "这是一条需要判定的消息"))
        self.assertEqual(self.tg.deleted_batches, [])
        self.assertEqual(self.status(502), "trusted")

    def test_manual_reset_during_model_call_is_not_overridden(self) -> None:
        def allow_then_reset() -> None:
            self.store.set_peer_status(OWNER, 503, "trusted", "manual_allow")
            self.store.set_peer_status(OWNER, 503, "unknown", "btn_reset")

        self.clf.verdict = SPAM
        self.clf.during = allow_then_reset
        self.svc.handle_business_message(self.biz(503, 1, "这是一条需要判定的消息"))
        self.assertEqual(self.tg.deleted_batches, [])
        self.assertEqual(self.status(503), "unknown")

    def test_auto_block_is_atomic_against_any_manual_decision(self) -> None:
        self.store.record_incoming_cold_message(OWNER, 504, 1, "x")
        rev = self.store.get_peer(OWNER, 504)["status_rev"]
        self.store.set_peer_status(OWNER, 504, "trusted", "manual_allow")
        self.store.set_peer_status(OWNER, 504, "unknown", "btn_reset")
        self.assertIsNone(self.store.record_spam(OWNER, 504, rev, ban=True, **ban_entry()))
        self.assertEqual((self.status(504), self.store.list_recent_recycle(OWNER)), ("unknown", []))
        rev = self.store.get_peer(OWNER, 504)["status_rev"]
        entry_id = self.store.record_spam(OWNER, 504, rev, ban=True, **ban_entry())
        self.assertEqual(self.status(504), "blocked")
        self.assertEqual(self.store.list_recent_recycle(OWNER)[0]["id"], entry_id)

    def test_ban_is_never_visible_or_kept_without_its_record(self) -> None:
        self.clf.verdict = SPAM
        orig = self.store._insert_recycle_entry
        uncommitted: list[bool] = []

        def look(**kwargs: Any) -> int:
            uncommitted.append(self.store._conn.in_transaction)
            return orig(**kwargs)

        with patch.object(self.store, "_insert_recycle_entry", side_effect=look):
            self.svc.handle_business_message(self.biz(514, 1, "需要判定"))
        # The ban was written before the record and still uncommitted when the record followed.
        self.assertEqual((uncommitted, self.status(514)), ([True], "blocked"))
        with patch.object(self.store, "_insert_recycle_entry", side_effect=sqlite3.OperationalError("synthetic")):
            with self.assertRaises(sqlite3.OperationalError):
                self.svc.handle_business_message(self.biz(515, 1, "需要判定"))
        self.assertEqual((self.status(515), len(self.tg.deleted_batches)), ("unknown", 1))
        # The failure left nothing behind: the next message of the same sender is handled normally.
        self.svc.handle_business_message(self.biz(515, 2, "需要判定"))
        self.assertEqual((self.status(515), self.tg.deleted_batches[-1]), ("blocked", ("bc_1", [1, 2])))

    def test_relay_manual_reset_during_model_call_forwards_instead_of_banning(self) -> None:
        relay_tg = FakeRelayTG()
        relay = RelayBotService(self.svc, relay_tg, owner_user_id=OWNER)
        relay.bot_info = relay_tg.get_me()

        def allow_then_reset() -> None:
            self.store.set_peer_status(OWNER, 505, "trusted", "manual_allow")
            self.store.set_peer_status(OWNER, 505, "unknown", "btn_reset")

        self.clf.verdict = SPAM
        self.clf.during = allow_then_reset
        relay.handle_message({"message_id": 9, "chat": {"id": 505, "type": "private"}, "from": {"id": 505}, "text": "需要判定"})
        self.assertEqual(self.status(505), "unknown")
        self.assertEqual([f["orig_message_id"] for f in relay_tg.forwarded_messages], [9])

    def test_reset_forgets_old_messages_so_they_are_never_deleted_later(self) -> None:
        self.svc.handle_business_message(self.biz(506, 1, "第一条普通咨询"))
        self.store.set_peer_status(OWNER, 506, "blocked", "manual_ban")
        self.store.set_peer_status(OWNER, 506, "unknown", "btn_reset")
        self.clf.verdict = SPAM
        self.svc.handle_business_message(self.biz(506, 2, "第二条需要判定"))
        self.assertEqual(self.tg.deleted_batches, [("bc_1", [2])])
        self.assertEqual(self.clf.last_context, ["第二条需要判定"])


    def test_flood_wait_before_deletion_rechecks_the_owner(self) -> None:
        self.clf.verdict = SPAM
        attempts: list[list[int]] = []

        def flooded(cid: str, ids: list[int]) -> bool:
            attempts.append(ids)
            if len(attempts) == 1:
                raise TelegramAPIError("deleteBusinessMessages", 429, "flood", retry_after=1.0)
            return True

        self.tg.delete_business_messages = flooded  # type: ignore[method-assign]
        with patch("main.time.sleep", side_effect=lambda _s: self.store.set_peer_status(OWNER, 507, "trusted", "manual_allow")):
            self.svc.handle_business_message(self.biz(507, 1, "需要判定"))
        self.assertEqual((len(attempts), self.status(507)), (1, "trusted"))
        attempts.clear()
        with patch("main.time.sleep"):
            self.svc.handle_business_message(self.biz(508, 1, "需要判定"))
        self.assertEqual((len(attempts), self.store.list_recent_recycle(OWNER)[0]["deleted"]), (2, 1))

    def test_outreach_during_deletion_turns_it_into_an_alert(self) -> None:
        self.clf.verdict = SPAM

        def outreach(cid: str, chat_id: int, message_id: int) -> bool:
            self.store.mark_outreach(OWNER, chat_id)
            return True

        self.tg.read_business_message = outreach  # type: ignore[method-assign]
        with patch.object(self.svc, "_is_auto_ban_enabled", return_value=False):
            self.svc.handle_business_message(self.biz(511, 1, "需要判定"))
        self.assertEqual((self.status(511), self.tg.deleted_batches), ("unknown", []))
        self.assertEqual(len(self.tg.sent_messages), 1)

    def test_delete_and_ban_saves_the_decision_first(self) -> None:
        self.clf.verdict = SPAM
        with patch.object(self.svc, "_is_auto_ban_enabled", return_value=False):
            self.svc.handle_business_message(self.biz(516, 1, "需要判定"))
        entry_id = self.store.list_recent_recycle(OWNER)[0]["id"]
        seen: list[str] = []

        def delete(cid: str, ids: list[int]) -> bool:
            seen.append(self.status(516))
            return True

        self.tg.delete_business_messages = delete  # type: ignore[method-assign]
        self.svc.handle_callback_query(
            {"id": "c", "from": {"id": OWNER}, "data": f"delban:{entry_id}", "message": {"chat": {"id": OWNER}, "message_id": 1}}
        )
        self.assertEqual((seen, self.store.get_peer(OWNER, 516)["trust_reason"]), (["blocked"], "manual_ban"))

    def test_manual_ban_right_before_the_record_still_archives_and_deletes(self) -> None:
        self.clf.verdict = SPAM
        orig = self.store.record_spam

        def late(owner: int, peer: int, rev: int, **kwargs: Any) -> Any:
            self.store.set_peer_status(owner, peer, "blocked", "cmd_ban")
            return orig(owner, peer, rev, **kwargs)

        with patch.object(self.store, "record_spam", side_effect=late):
            self.svc.handle_business_message(self.biz(517, 1, "需要判定"))
        entry = self.store.list_recent_recycle(OWNER)[0]
        self.assertEqual((entry["deleted"], entry["deleted_msg_ids"], self.tg.deleted_batches), (1, [1], [("bc_1", [1])]))
        self.assertEqual(self.store.get_peer(OWNER, 517)["trust_reason"], "cmd_ban")

    def test_manual_ban_during_deletion_still_deletes(self) -> None:
        self.clf.verdict = SPAM

        def ban(cid: str, chat_id: int, message_id: int) -> bool:
            self.store.set_peer_status(OWNER, chat_id, "blocked", "cmd_ban")
            return True

        self.tg.read_business_message = ban  # type: ignore[method-assign]
        self.svc.handle_business_message(self.biz(509, 1, "需要判定"))
        self.assertEqual(self.tg.deleted_batches, [("bc_1", [1])])
        self.assertEqual(len(self.tg.sent_messages), 1)


class ConcurrentPeerTests(Base):
    def test_parallel_messages_of_one_peer_give_one_card_and_one_model_call(self) -> None:
        self.clf.verdict = SPAM
        self.clf.during = lambda: time.sleep(0.1)
        threads = [
            threading.Thread(target=self.svc.handle_business_message, args=(self.biz(601, mid, f"需要判定 {mid}"),))
            for mid in (1, 2, 3)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(self.clf.calls, 1)
        self.assertEqual(len(self.store.list_recent_recycle(OWNER)), 1)
        self.assertEqual(len(self.tg.sent_messages), 1)
        self.assertEqual(sorted(m for _c, ids in self.tg.deleted_batches for m in ids), [1, 2, 3])
        self.assertEqual(len(self.svc.review_locks), 0)

    def test_message_recorded_during_deletion_stays_pending(self) -> None:
        self.svc._set_auto_ban_enabled(OWNER, False)
        self.clf.verdict = SPAM
        orig = self.tg.delete_business_messages

        def record_more(cid: str, ids: list[int]) -> bool:
            self.store.record_incoming_cold_message(OWNER, 602, 99, "并发新消息")
            return orig(cid, ids)

        self.tg.delete_business_messages = record_more  # type: ignore[method-assign]
        self.svc.handle_business_message(self.biz(602, 1, "需要判定"))
        self.assertEqual(self.store.get_peer(OWNER, 602)["pending_msg_ids"], [99])

    def test_owner_reply_cannot_be_overwritten_by_an_earlier_queued_unban(self) -> None:
        peer = 609
        self.store.set_peer_status(OWNER, peer, "blocked", "cmd_ban")
        entered, release = threading.Event(), threading.Event()
        dispatcher = UpdateDispatcher(self.svc)
        real_set = self.store.set_peer_status

        def slow_set(uid: int, pid: int, status: str, reason: str) -> None:
            if pid == peer and status == "unknown":
                entered.set()
                release.wait(5)
            real_set(uid, pid, status, reason)

        with patch.object(self.store, "set_peer_status", side_effect=slow_set):
            try:
                dispatcher.dispatch({"message": {"message_id": 1, "from": {"id": OWNER},
                                                "chat": {"type": "private", "id": OWNER}, "text": "/unban 609"}})
                self.assertTrue(entered.wait(3))
                dispatcher.dispatch({"business_message": self.biz(peer, 2, "现在联系你", sender=OWNER)})
                dispatcher.dispatch({"business_message": self.biz(peer, 3, "你好")})
                dispatcher.dispatch({"business_message": self.biz(608, 4, "联系另一人", sender=OWNER)})
                self.assertTrue(wait_for(lambda: self.status(608) == "trusted"))
            finally:
                release.set()
                dispatcher.shutdown()
        self.assertEqual(self.status(peer), "trusted")
        self.assertEqual(self.tg.deleted_batches, [])
        self.assertEqual(self.clf.calls, 0)

    def test_owner_reply_is_not_queued_behind_busy_reviews(self) -> None:
        release = threading.Event()
        self.clf.verdict = SPAM
        self.clf.during = lambda: release.wait(5)
        dispatcher = UpdateDispatcher(self.svc, review_workers=2)
        try:
            for i in range(6):
                dispatcher.dispatch({"update_id": i, "business_message": self.biz(610 + i, 1, "需要判定")})
            self.assertTrue(wait_for(lambda: self.store.get_peer(OWNER, 610)["incoming_count"] == 1))
            dispatcher.dispatch({"update_id": 90, "business_message": self.biz(610, 2, "我来回复", sender=OWNER)})
            self.assertTrue(wait_for(lambda: self.status(610) == "trusted", 2.0))
        finally:
            release.set()
            dispatcher.shutdown()
        self.assertEqual(self.status(610), "trusted")
        self.assertEqual(self.status(611), "blocked")


    def test_decisions_and_owner_messages_overtake_slow_owner_actions(self) -> None:
        release = threading.Event()
        orig = self.svc.handle_callback_query

        def slow_probe(cb: dict[str, Any]) -> None:
            if cb["data"].startswith("apikey"):
                release.wait(5)
            else:
                orig(cb)

        self.svc.handle_callback_query = slow_probe  # type: ignore[method-assign]
        dispatcher = UpdateDispatcher(self.svc)
        try:
            for n in range(8):
                dispatcher.dispatch({"update_id": n, "callback_query": {"id": "c", "from": {"id": OWNER + n}, "data": "apikey:test"}})
            dispatcher.dispatch({"update_id": 20, "message": {"message_id": 1, "chat": {"id": OWNER, "type": "private"}, "from": {"id": OWNER}, "text": "/allow 620"}})
            self.assertTrue(wait_for(lambda: self.status(620) == "trusted", 2.0))
            dispatcher.dispatch({"update_id": 21, "business_message": self.biz(621, 1, "我先联系你", sender=OWNER)})
            self.assertEqual(self.status(621), "trusted")  # noted before anything is queued
            self.store.set_peer_status(OWNER, 621, "blocked", "cmd_ban")
        finally:
            release.set()
            dispatcher.shutdown()
        self.assertEqual(self.status(621), "blocked")

    def test_busy_slots_do_not_blame_the_key_or_cost_quota(self) -> None:
        self.store.upsert_connection("bc_1", OWNER, OWNER, True, {"can_delete_all_messages": True})
        with patch("main.LLM_SLOT_WAIT_SEC", 0.02), patch("main.MAX_PARALLEL_LLM_CALLS", 2):
            with self.svc.llm_slot(OWNER), self.svc.llm_slot(OWNER + 1):
                self.svc.handle_business_message(self.biz(622, 1, "需要判定"))
                self.svc.handle_business_message(self.biz(622, 2, "需要判定"))
        self.assertEqual((self.clf.calls, len(self.tg.sent_messages)), (0, 1))  # one notice per hour
        self.assertIn("不是 API Key 故障", str(self.tg.sent_messages[0]))
        self.assertEqual(self.store._conn.execute("SELECT COALESCE(SUM(calls),0) FROM llm_daily_usage").fetchone()[0], 0)
        self.assertEqual(self.svc._llm_running, {})

    def test_owner_above_its_share_yields_only_to_waiting_owners(self) -> None:
        order: list[int] = []

        def use(owner: int) -> None:
            with self.svc.llm_slot(owner):
                order.append(owner)

        with patch("main.MAX_PARALLEL_LLM_CALLS", 2), patch("main.MAX_PARALLEL_LLM_CALLS_PER_OWNER", 1):
            with self.svc.llm_slot(OWNER):
                with self.svc.llm_slot(OWNER):  # nobody else waits, so the share may be exceeded
                    threads = [threading.Thread(target=use, args=(OWNER,)), threading.Thread(target=use, args=(OWNER + 1,))]
                    threads[0].start()
                    self.assertTrue(wait_for(lambda: self.svc._llm_waiting == {OWNER: 1}))
                    threads[1].start()
                    self.assertTrue(wait_for(lambda: len(self.svc._llm_waiting) == 2))
                for thread in threads:
                    thread.join(5)
        self.assertEqual(order, [OWNER + 1, OWNER])
        self.assertEqual((self.svc._llm_running, self.svc._llm_waiting), ({}, {}))

    def test_decision_about_one_peer_does_not_wait_for_another(self) -> None:
        release = threading.Event()
        entered = threading.Event()
        orig = self.tg.edit_message_text

        def slow_edit(chat_id: int, message_id: int, text: str, **kwargs: Any) -> Any:
            if message_id == 1:
                entered.set()
                release.wait(5)
            return orig(chat_id, message_id, text, **kwargs)

        self.tg.edit_message_text = slow_edit  # type: ignore[method-assign]
        dispatcher = UpdateDispatcher(self.svc)
        try:
            for n, (action, peer) in enumerate((("reban_p", 631), ("reallow_p", 632), ("reallow_p", 631)), 1):
                cb = {"id": "c", "from": {"id": OWNER}, "data": f"{action}:{peer}", "message": {"chat": {"id": OWNER}, "message_id": n}}
                dispatcher.dispatch({"update_id": n, "callback_query": cb})
                if n == 1:
                    self.assertTrue(entered.wait(3))
            self.assertTrue(wait_for(lambda: self.status(632) == "trusted", 2.0))
            self.assertEqual(self.status(631), "blocked")
        finally:
            release.set()
            dispatcher.shutdown()
        self.assertEqual(self.status(631), "trusted")  # two taps on one peer keep their order

    def test_flood_limited_card_is_sent_later_without_blocking(self) -> None:
        orig = self.tg.send_message
        failures = [TelegramAPIError("sendMessage", 429, "flood", retry_after=0.05)]

        def flooded(*args: Any, **kwargs: Any) -> Any:
            if failures:
                raise failures.pop()
            return orig(*args, **kwargs)

        self.tg.send_message = flooded  # type: ignore[method-assign]
        self.assertTrue(self.svc._safe_send(OWNER, "卡片"))
        self.assertEqual(self.tg.sent_messages, [])
        self.assertTrue(wait_for(lambda: len(self.tg.sent_messages) == 1))


class AutomaticMessageTests(Base):
    """Greeting, away and scheduled messages and bots writing in the owner's name."""

    T0 = 1_760_000_000
    AUTO = {"is_from_offline": True}
    BOT = {"sender_business_bot": {"id": 5, "is_bot": True}}

    def peer_says(self, peer: int, mid: int, text: str, at: int = 0) -> None:
        self.svc.handle_business_message(self.biz(peer, mid, text, date=self.T0 + at))

    def owner_side(self, peer: int, mid: int, at: int, mark: dict[str, Any], **kwargs: Any) -> None:
        self.svc.handle_business_message(self.biz(peer, mid, "自动内容", sender=OWNER, date=self.T0 + at, **mark), **kwargs)

    def trust_reason(self, peer: int) -> Any:
        return self.store.get_peer(OWNER, peer)["trust_reason"]

    def test_ads_are_still_removed_when_a_greeting_answers_strangers(self) -> None:
        for peer, mark, delay in ((901, self.AUTO, 1), (902, self.AUTO, 60), (903, self.BOT, 2), (904, self.BOT, 7200)):
            with self.subTest(peer=peer):
                self.clf.verdict = Verdict("ham", 0.1, "normal", "合成", used_llm=True)
                self.peer_says(peer, 1, "你好")
                self.owner_side(peer, 2, delay, mark)
                self.assertEqual((self.status(peer), self.trust_reason(peer)), ("unknown", None))
                self.clf.verdict = SPAM
                self.peer_says(peer, 3, "需要判定", delay + 30)
                self.assertEqual(self.status(peer), "blocked")
                self.assertEqual(self.tg.deleted_batches[-1], ("bc_1", [1, 3]))

    def test_greeting_does_not_lift_the_ban_of_the_ad_it_answers(self) -> None:
        self.clf.verdict = SPAM
        ask = patch.object(self.svc, "_ask_about_auto_ban", side_effect=AssertionError("nothing to ask about"))
        ask.start()
        self.addCleanup(ask.stop)
        for peer, mark in ((905, self.AUTO), (906, self.BOT)):
            self.peer_says(peer, 1, "需要判定")
            cards = len(self.tg.sent_messages)
            self.owner_side(peer, 2, 1, mark)
            self.assertEqual((self.status(peer), self.trust_reason(peer)), ("blocked", "auto_spam_ban"))
            self.peer_says(peer, 3, "又一条广告", 5)
            self.assertEqual(self.tg.deleted_batches[-1], ("bc_1", [3]))
            self.owner_side(peer, 4, 6, mark)
            self.peer_says(peer, 5, "几小时后回来", 7200)
            self.owner_side(peer, 6, 7201, mark)
            self.assertEqual(len(self.tg.sent_messages), cards)

    def test_greeting_during_the_review_changes_nothing(self) -> None:
        self.clf.verdict = SPAM
        self.clf.during = lambda: self.owner_side(907, 2, 1, self.AUTO)
        self.peer_says(907, 1, "需要判定")
        self.assertEqual((self.status(907), self.tg.deleted_batches), ("blocked", [("bc_1", [1])]))

    def test_reply_to_a_scheduled_message_is_never_deleted(self) -> None:
        self.owner_side(908, 1, 0, self.AUTO)  # the contact has never written
        self.peer_says(909, 1, "你好")
        self.owner_side(909, 2, 3600, self.AUTO)  # nothing to answer for an hour
        self.owner_side(910, 1, 0, self.BOT)  # a bot opened the conversation
        self.clf.verdict = SPAM
        for peer in (908, 909, 910):
            with self.subTest(peer=peer):
                self.peer_says(peer, 5, "需要判定", 3700)
                self.owner_side(peer, 6, 3701, self.AUTO)  # an away message does not end the protection
                self.peer_says(peer, 7, "需要判定", 3710)
                self.assertEqual((self.status(peer), self.trust_reason(peer)), ("unknown", "owner_outreach"))
                self.assertEqual(self.store.list_recent_recycle(OWNER)[0]["verdict"], "suspicious")
        self.assertEqual(self.tg.deleted_batches, [])
        self.svc.handle_business_message(self.biz(908, 9, "真人回复", sender=OWNER))
        self.assertEqual(self.status(908), "trusted")

    def test_scheduled_message_asks_about_an_automatic_ban_but_never_lifts_it(self) -> None:
        self.clf.verdict = SPAM
        self.peer_says(911, 1, "需要判定")
        cards = len(self.tg.sent_messages)
        for n in range(3):
            self.owner_side(911, 2 + n, 7200 + n, self.AUTO)
        self.assertTrue(wait_for(lambda: not any(t.name.startswith("ask-ban-") for t in threading.enumerate())))
        self.assertEqual((self.status(911), len(self.tg.sent_messages)), ("blocked", cards + 1))
        button = self.tg.sent_messages[-1]["reply_markup"]["inline_keyboard"][0][0]
        self.svc.handle_callback_query(
            {"id": "c", "from": {"id": OWNER}, "data": button["callback_data"], "message": {"chat": {"id": OWNER}, "message_id": 9}}
        )
        self.assertEqual(self.status(911), "trusted")
        self.store.set_peer_status(OWNER, 912, "blocked", "manual_ban")
        with patch.object(self.svc, "_ask_about_auto_ban", side_effect=AssertionError("a manual ban stands")):
            self.owner_side(912, 1, 7200, self.AUTO)
        self.assertEqual(self.trust_reason(912), "manual_ban")

    def test_window_is_measured_from_the_latest_message(self) -> None:
        window = main.AUTOMATIC_ANSWER_WINDOW_SEC
        self.assertEqual(window, 120)
        for peer, gap, reason in ((920, window, None), (921, window + 1, "owner_outreach")):
            self.peer_says(peer, 1, "你好")
            self.owner_side(peer, 2, gap, self.AUTO)
            self.assertEqual(self.trust_reason(peer), reason)
        self.peer_says(922, 2, "第二句", 500)
        self.peer_says(922, 1, "第一句")  # reviewed late; must not turn the time back
        self.owner_side(922, 3, 501, self.AUTO)
        self.assertIsNone(self.trust_reason(922))

    def test_every_kind_of_incoming_message_explains_a_greeting(self) -> None:
        service = {k: v for k, v in self.biz(923, 1, "", date=self.T0).items() if k != "text"}
        self.svc.handle_business_message({**service, "boost_added": True})
        self.owner_side(923, 2, 1, self.AUTO)
        self.store.record_incoming_cold_message(OWNER, 924, 1, "你好")  # known from before the upgrade
        self.owner_side(924, 2, 1, self.BOT)
        self.store.set_peer_status(OWNER, 925, "trusted", "manual_allow")
        self.peer_says(925, 1, "你好")
        self.svc.handle_bot_message({"chat": {"id": OWNER, "type": "private"}, "from": {"id": OWNER}, "text": "/unallow 925"})
        self.owner_side(925, 2, 1, self.AUTO)
        self.owner_side(925, 3, 3600, self.BOT)
        self.assertEqual([self.trust_reason(p) for p in (923, 924, 925)], [None, None, "cmd_reset"])

    def test_greeting_is_recognised_when_the_message_before_it_could_not_be_stored(self) -> None:
        message = {"update_id": 1, "business_message": self.biz(926, 1, "你好", date=self.T0)}
        greeting = {"update_id": 2, "business_message": self.biz(926, 2, "欢迎", sender=OWNER, date=self.T0 + 1, **self.AUTO)}
        with patch.object(self.store, "note_incoming", side_effect=sqlite3.OperationalError("synthetic")):
            with self.assertRaises(sqlite3.OperationalError):
                self.svc.note_business_update(message)
        self.svc.note_business_update(greeting)
        self.assertIsNone(self.trust_reason(926))
        message["business_message"] = {**message["business_message"], "chat": {"id": 927, "type": "private"}, "from": {"id": 927}}
        greeting["business_message"] = {**greeting["business_message"], "chat": {"id": 927, "type": "private"}}
        with patch.object(self.store, "get_connection", return_value=None):  # looked up while the greeting comes in
            self.svc.note_business_update(message)
        self.svc.note_business_update(greeting)
        self.assertIsNone(self.trust_reason(927))

    def test_outreach_mark_neither_touches_bans_nor_hides_a_manual_reset(self) -> None:
        for peer, reason in ((928, "auto_spam_ban"), (929, "manual_ban")):
            self.store.set_peer_status(OWNER, peer, "blocked", reason)
            self.store.mark_outreach(OWNER, peer)
            self.assertEqual((self.status(peer), self.trust_reason(peer)), ("blocked", reason))
        self.store.set_peer_status(OWNER, 930, "unknown", "cmd_reset")
        self.owner_side(930, 2, 0, self.AUTO)
        self.svc.handle_business_message(self.biz(930, 1, "改错字", sender=OWNER), is_edited=True)
        self.assertEqual(self.status(930), "unknown")

    def test_outreach_right_before_the_record_alerts(self) -> None:
        self.clf.verdict = SPAM
        orig = self.store.record_spam

        def late(owner: int, peer: int, rev: int, **kwargs: Any) -> Any:
            self.store.mark_outreach(owner, peer)
            return orig(owner, peer, rev, **kwargs)

        relay_tg = FakeRelayTG()
        relay = RelayBotService(self.svc, relay_tg, owner_user_id=OWNER)  # type: ignore[arg-type]
        relay.bot_info = relay_tg.get_me()
        with patch.object(self.store, "record_spam", side_effect=late):
            for n, autoban in enumerate((True, False)):
                with patch.object(self.svc, "_is_auto_ban_enabled", return_value=autoban):
                    self.peer_says(931 + n, 1, "需要判定")
                    relay.handle_message(RelayTests.msg(933 + n, 9 + n, "需要判定"))
        self.assertEqual({self.status(p) for p in range(931, 935)}, {"unknown"})
        self.assertEqual((self.tg.deleted_batches, len(self.tg.sent_messages)), ([], 2))
        self.assertEqual([f["orig_message_id"] for f in relay_tg.forwarded_messages], [9, 10])
        self.assertEqual(len(relay_tg.sent_messages), 2)
        rows = self.store.list_recent_recycle(OWNER)
        self.assertCountEqual([row["peer_id"] for row in rows], [931, 932, 933, 934])
        for row in rows:
            self.assertEqual((row["verdict"], "仅提醒" in row["reason"]), ("suspicious", True))

    def test_question_about_a_ban_is_repeated_when_needed_and_never_blocks(self) -> None:
        self.store.set_peer_status(OWNER, 935, "blocked", "auto_spam_ban")
        scheduled = {"business_message": self.biz(935, 1, "定时", sender=OWNER, date=self.T0, **self.AUTO)}
        gate, orig = threading.Event(), self.tg.send_message

        def hanging(*_a: Any, **_kw: Any) -> Any:
            gate.wait(5)
            raise OSError("synthetic")

        self.tg.send_message = hanging  # type: ignore[method-assign]
        started = time.monotonic()
        self.svc.note_business_update(scheduled)
        self.assertLess(time.monotonic() - started, 2.0)
        gate.set()
        self.assertTrue(wait_for(lambda: self.svc._ban_questions.get((OWNER, 935)) is None))
        self.tg.send_message = orig  # type: ignore[method-assign]
        self.svc.note_business_update(scheduled)
        self.assertTrue(wait_for(lambda: len(self.tg.sent_messages) == 1))
        self.store.set_peer_status(OWNER, 935, "unknown", "btn_reset")
        self.store.set_peer_status(OWNER, 935, "blocked", "auto_spam_ban")
        self.svc.note_business_update(scheduled)  # a new ban, a new question
        self.assertTrue(wait_for(lambda: len(self.tg.sent_messages) == 2))

    def test_edited_automatic_message_changes_nothing(self) -> None:
        self.owner_side(913, 1, 0, self.AUTO, is_edited=True)
        self.assertIsNone(self.trust_reason(913))

    def test_order_holds_while_reviews_are_queued_and_across_a_restart(self) -> None:
        gate = threading.Event()
        self.clf.verdict = SPAM
        self.clf.during = lambda: gate.wait(5)
        dispatcher = UpdateDispatcher(self.svc, review_workers=1)
        try:
            for n, peer in enumerate((914, 915)):  # the second review has not even started when its greeting comes
                dispatcher.dispatch({"update_id": 2 * n, "business_message": self.biz(peer, 1, "需要判定", date=self.T0)})
                greeting = self.biz(peer, 2, "欢迎", sender=OWNER, date=self.T0 + 1, **self.AUTO)
                dispatcher.dispatch({"update_id": 2 * n + 1, "business_message": greeting})
            self.assertIsNone(self.trust_reason(915))
        finally:
            gate.set()
            dispatcher.shutdown()
        self.assertEqual((self.status(914), self.status(915)), ("blocked", "blocked"))
        self.assertEqual(self.store.get_peer(OWNER, 915)["last_incoming_at"], self.T0)

    def test_order_holds_on_a_connection_seen_for_the_first_time(self) -> None:
        self.tg.connections["bc_1"] = {
            "id": "bc_1", "user": {"id": OWNER}, "user_chat_id": OWNER, "is_enabled": True,
            "rights": {"can_read_messages": True, "can_delete_all_messages": True},
        }
        self.store._conn.execute("DELETE FROM business_connections")
        self.store._conn.commit()
        self.clf.verdict = SPAM
        dispatcher = UpdateDispatcher(self.svc)
        try:
            dispatcher.dispatch({"update_id": 1, "business_message": self.biz(916, 1, "需要判定", date=self.T0)})
            greeting = self.biz(916, 2, "欢迎", sender=OWNER, date=self.T0 + 1, **self.AUTO)
            dispatcher.dispatch({"update_id": 2, "business_message": greeting})
        finally:
            dispatcher.shutdown()
        self.assertEqual((self.status(916), self.trust_reason(916)), ("blocked", "auto_spam_ban"))


class ArchiveAndTrustTests(Base):
    def test_full_text_of_deleted_message_is_archived_and_visible(self) -> None:
        for mid in range(1, 5):
            self.svc.handle_business_message(self.biz(702, mid, "早先内容" * 75))
        self.clf.verdict = SPAM
        body = "开头" + "正文" * 700 + "结尾联系方式"
        self.svc.handle_business_message(self.biz(702, 5, body))
        entry = self.store.list_recent_recycle(OWNER)[0]
        self.assertIn(body, entry["content_summary"])
        self.assertIn("结尾联系方式", self.tg.sent_messages[-1]["text"])

    def test_content_is_archived_before_deletion(self) -> None:
        self.clf.verdict = SPAM
        seen: list[int] = []
        orig = self.tg.delete_business_messages

        def check_archive(cid: str, ids: list[int]) -> bool:
            seen.append(len(self.store.list_recent_recycle(OWNER)))
            return orig(cid, ids)

        self.tg.delete_business_messages = check_archive  # type: ignore[method-assign]
        self.svc.handle_business_message(self.biz(703, 1, "需要判定"))
        self.assertEqual(seen, [1])
        self.assertEqual(self.store.list_recent_recycle(OWNER)[0]["deleted"], 1)

    def test_archive_helpers_keep_the_judged_message(self) -> None:
        text = compose_archive(["旧" * 50, "新" * 50], "当前" * 20, limit=100)
        self.assertEqual(text, "新" * 50 + "\n" + "当前" * 20)
        self.assertTrue(clip_middle("a" * 500 + "END", 100).endswith("END"))
        self.assertEqual(clip_middle("short", 100), "short")


    def test_messages_deleted_after_an_automatic_ban_stay_on_record(self) -> None:
        self.clf.verdict = SPAM
        self.svc.handle_business_message(self.biz(704, 1, "需要判定"))
        cards = len(self.tg.sent_messages)
        self.svc.handle_business_message(self.biz(704, 2, "我的订单号是 TEST-333"))
        entry = self.store.list_recent_recycle(OWNER)
        self.assertEqual(len(entry), 1)
        self.assertIn("TEST-333", entry[0]["content_summary"])
        for mid in range(3, 60):
            self.svc.handle_business_message(self.biz(704, mid, "刷屏" * 150))
        self.assertLessEqual(len(self.store.list_recent_recycle(OWNER)[0]["content_summary"]), 6000)
        self.assertEqual((len(self.tg.sent_messages), self.clf.calls), (cards, 1))

    def press(self, data: str) -> None:
        self.svc.handle_callback_query(
            {"id": "cb", "from": {"id": OWNER}, "data": data, "message": {"chat": {"id": OWNER}, "message_id": 1}}
        )

    def test_delete_button_only_removes_what_its_card_shows(self) -> None:
        self.clf.verdict = Verdict("suspicious", 0.7, "promo_ad", "合成可疑", used_llm=True)
        self.svc.handle_business_message(self.biz(705, 1, "第一条可疑"))
        self.clf.verdict = HAM
        self.svc.handle_business_message(self.biz(705, 2, "正常的订单补充说明"))
        entry_id = self.store.list_recent_recycle(OWNER)[0]["id"]
        self.press(f"del:{entry_id}")
        self.assertEqual(self.tg.deleted_batches, [("bc_1", [1])])
        self.assertEqual(self.store.get_peer(OWNER, 705)["pending_msg_ids"], [2])
        self.press(f"delban:{entry_id}")
        self.assertEqual(self.tg.deleted_batches[-1], ("bc_1", [1, 2]))
        self.assertIn("正常的订单补充说明", self.store.get_recycle_entry(entry_id)["content_summary"])

    def test_editing_an_old_reply_does_not_lift_a_later_ban(self) -> None:
        self.store.set_peer_status(OWNER, 706, "blocked", "cmd_ban")
        self.svc.handle_business_message(self.biz(706, 1, "改错字", sender=OWNER), is_edited=True)
        self.assertEqual(self.status(706), "blocked")
        self.svc.handle_business_message(self.biz(707, 1, "改错字", sender=OWNER), is_edited=True)
        self.assertEqual(self.status(707), "trusted")
        self.store.set_peer_status(OWNER, 707, "blocked", "auto_spam_ban")
        self.svc.handle_business_message(self.biz(707, 1, "改错字", sender=OWNER), is_edited=True)
        self.assertEqual(self.status(707), "trusted")

    def test_edits_without_visible_change_cost_nothing(self) -> None:
        msg = self.biz(708, 1, "需要判定")
        self.svc.handle_business_message(msg)
        for n in range(5):
            self.svc.handle_business_message({**msg, "edit_date": n}, is_edited=True)
        self.assertEqual(self.clf.calls, 1)
        self.clf.verdict = SPAM
        self.svc.handle_business_message({**msg, "text": "改成了别的内容"}, is_edited=True)
        self.assertEqual(self.clf.calls, 2)
        self.assertEqual(self.tg.deleted_batches, [("bc_1", [1])])

    def test_message_skipped_without_review_is_reviewed_on_its_next_edit(self) -> None:
        msg = self.biz(713, 1, "需要判定")
        with patch.object(self.svc, "_try_consume_llm_quota", return_value=(False, 1, 1)):
            self.svc.handle_business_message(msg)
        self.assertEqual(self.clf.calls, 0)
        self.svc.handle_business_message({**msg, "edit_date": 1}, is_edited=True)
        self.assertEqual(self.clf.calls, 1)

    def test_keyword_message_is_never_deleted_by_the_model(self) -> None:
        self.clf.verdict = SPAM
        self.svc.handle_business_message(self.biz(714, 1, "我的奈飞订单 20261222001 登不上了"))
        self.assertEqual((self.status(714), self.tg.deleted_batches), ("unknown", []))
        self.assertEqual(self.store.list_recent_recycle(OWNER)[0]["verdict"], "suspicious")

    def test_verdict_is_dropped_when_automation_was_switched_off(self) -> None:
        def disconnect() -> None:
            self.store.upsert_connection("bc_1", OWNER, OWNER, False, {})

        self.clf.verdict = SPAM
        self.clf.during = disconnect
        self.svc.handle_business_message(self.biz(709, 1, "需要判定"))
        self.assertEqual((self.status(709), self.tg.deleted_batches), ("unknown", []))

    def test_service_events_are_not_reviewed(self) -> None:
        msg = self.biz(710, 1, "", pinned_message={"text": "代开会员 日结兼职"})
        del msg["text"]
        self.svc.handle_business_message(msg)
        self.assertEqual((self.clf.calls, self.tg.deleted_batches), (0, []))

    def test_blocked_peer_pinned_service_message_is_deleted_and_unpinned(self) -> None:
        self.clf.verdict = SPAM
        self.svc.handle_business_message(self.biz(720, 1, "需要判定"))
        self.assertEqual(self.status(720), "blocked")
        self.assertEqual(self.clf.calls, 1)
        self.assertEqual(self.tg.deleted_batches, [("bc_1", [1])])

        # (a) Pinning an already-deleted spam message (date=0): delete service msg without redundant unpin
        pin_deleted = self.biz(720, 2, "", pinned_message={"message_id": 1, "date": 0})
        del pin_deleted["text"]
        self.svc.handle_business_message(pin_deleted)
        self.assertEqual(self.tg.deleted_batches[-1], ("bc_1", [2]))
        self.assertEqual(self.tg.unpinned_messages, [])
        self.assertEqual(self.clf.calls, 1)

        # (b) Pinning a surviving message (e.g. owner auto-greeting, date>0): unpin AND delete service msg
        pin_live = self.biz(720, 3, "", pinned_message={"message_id": 99, "date": 1700000000})
        del pin_live["text"]
        self.svc.handle_business_message(pin_live)
        self.assertEqual(self.tg.unpinned_messages, [("bc_1", 720, 99)])
        self.assertEqual(self.tg.deleted_batches[-1], ("bc_1", [3]))
        self.assertEqual(self.clf.calls, 1)

    def test_cold_start_service_message_is_cleaned_up_only_when_burst_is_spam(self) -> None:
        # Peer 721: greeting + pin surviving message -> later spam triggers separate service cleanup + unpin
        self.svc.handle_business_message(self.biz(721, 1, "你好"))
        pin_721 = self.biz(721, 2, "", pinned_message={"message_id": 50, "date": 1700000000})
        del pin_721["text"]
        self.svc.handle_business_message(pin_721)
        self.assertEqual((self.clf.calls, self.tg.deleted_batches), (0, []))
        self.assertEqual(self.store.get_peer(OWNER, 721)["incoming_count"], 1)

        self.clf.verdict = SPAM
        self.svc.handle_business_message(self.biz(721, 3, "需要判定"))
        self.assertEqual(self.tg.deleted_batches, [("bc_1", [1, 3]), ("bc_1", [2])])
        self.assertEqual(self.tg.unpinned_messages, [("bc_1", 721, 50)])

        # Peer 722: greeting + pin -> owner replies (trusted) -> nothing deleted/unpinned, later pins untouched
        self.tg.deleted_batches.clear()
        self.tg.unpinned_messages.clear()
        self.svc.handle_business_message(self.biz(722, 1, "你好"))
        pin_722 = self.biz(722, 2, "", pinned_message={"message_id": 60, "date": 1700000000})
        del pin_722["text"]
        self.svc.handle_business_message(pin_722)
        self.svc.handle_business_message(self.biz(722, 3, "在的", sender=OWNER))
        self.assertEqual(self.status(722), "trusted")
        pin_722_after = self.biz(722, 4, "", pinned_message={"message_id": 61, "date": 1700000001})
        del pin_722_after["text"]
        self.svc.handle_business_message(pin_722_after)
        self.assertEqual((self.tg.deleted_batches, self.tg.unpinned_messages), ([], []))

    def test_auto_ban_off_still_deletes_pin_of_recently_deleted_spam(self) -> None:
        self.svc._set_auto_ban_enabled(OWNER, False)
        self.clf.verdict = SPAM
        self.svc.handle_business_message(self.biz(723, 1, "需要判定"))
        self.assertEqual(self.status(723), "unknown")
        self.assertEqual(self.tg.deleted_batches, [("bc_1", [1])])

        pin_deleted = self.biz(723, 2, "", pinned_message={"message_id": 1, "date": 0})
        del pin_deleted["text"]
        self.svc.handle_business_message(pin_deleted)
        self.assertEqual(self.tg.deleted_batches, [("bc_1", [1]), ("bc_1", [2])])
        self.assertEqual(self.tg.unpinned_messages, [])

    def test_service_cleanup_failure_does_not_affect_primary_spam_deletion(self) -> None:
        self.svc.handle_business_message(self.biz(724, 1, "你好"))
        pin_724 = self.biz(724, 2, "", pinned_message={"message_id": 70, "date": 1700000000})
        del pin_724["text"]
        self.svc.handle_business_message(pin_724)

        orig_del = self.tg.delete_business_messages

        def fail_service_only(cid: str, mids: list[int]) -> bool:
            if mids == [2]:
                raise TelegramAPIError("deleteBusinessMessages", 400, "MESSAGE_CANT_BE_DELETED")
            return orig_del(cid, mids)

        self.tg.delete_business_messages = fail_service_only  # type: ignore[method-assign]
        self.clf.verdict = SPAM
        self.svc.handle_business_message(self.biz(724, 3, "需要判定"))
        self.assertEqual(self.tg.deleted_batches, [("bc_1", [1, 3])])
        self.assertEqual(self.store.list_recent_recycle(OWNER)[0]["deleted"], 1)

    def test_key_alert_works_right_after_boot_and_after_a_failed_send(self) -> None:
        clock = [120.0]
        with patch("main.time.monotonic", side_effect=lambda: clock[0]):
            with patch.object(self.tg, "send_message", side_effect=OSError("synthetic")):
                self.svc._notify_byok_runtime_error(OWNER, OWNER, "HTTP 401")
            self.svc._notify_byok_runtime_error(OWNER, OWNER, "HTTP 401")
            self.assertEqual(self.tg.sent_messages, [])
            clock[0] += 61
            self.svc._notify_byok_runtime_error(OWNER, OWNER, "HTTP 401")
            self.svc._notify_byok_runtime_error(OWNER, OWNER, "HTTP 401")
        self.assertEqual(len(self.tg.sent_messages), 1)

    def test_failed_profile_lookup_is_not_cached_as_a_clean_profile(self) -> None:
        with patch.object(self.tg, "get_chat", side_effect=OSError("synthetic")):
            self.svc._resolve_peer_display(OWNER, 711)
        age = time.time() - self.store.get_peer(OWNER, 711)["profile_cached_at"]
        self.assertGreater(age, 21600 - 70)

    def test_parallel_keyword_edits_are_all_kept(self) -> None:
        threads = [threading.Thread(target=self.svc._add_user_keywords, args=(OWNER, f"词{n}")) for n in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(self.svc._get_user_keywords(OWNER)), 20)

    def test_allowing_a_relay_entry_here_says_the_original_was_not_resent(self) -> None:
        entry_id = self.store.add_recycle_entry(OWNER, "relay", 712, "P", None, None, "spam", "promo_ad", 0.9, "x", True, [1], "内容")
        with patch.object(self.tg, "answer_callback_query") as answer:
            self.press(f"rallow:{entry_id}")
        self.assertIn("未补发", answer.call_args.args[1])


class DetectorTests(unittest.TestCase):
    def check(self, text: str, *, name: str = "Buyer", keywords: list[str] | None = None, **extra: Any) -> Verdict | None:
        msg = {"from": {"id": 1, "first_name": name}, "text": text, **extra}
        return fast_rule_check(extract_signals(msg, {"bio": ""}), [], whitelist_keywords=keywords)

    def test_ads_mentioning_a_keyword_get_reviewed_instead_of_passed(self) -> None:
        ads: list[tuple[str, dict[str, Any]]] = [
            ("奈飞会员低价批发 加微信 abc123", {}),
            ("油管会员 秒发 有需要的联系", {}),
            ("Netflix 账号 QQ 12345678", {}),
            ("油管会员官网 cheap-tv.shop", {}),
            ("奈飞会员看这里", {"entities": [{"type": "url", "offset": 0, "length": 4}]}),
            ("奈飞 " + "\u200b".join(detector.HARD_BLACK_TERMS[13]), {}),
            ("奈飞 v\u2060x：abc", {}),
        ]
        for text, extra in ads:
            with self.subTest(text=text):
                self.assertIsNone(self.check(text, **extra))
        photo = extract_signals(
            {"from": {"id": 1, "first_name": "B"}, "caption": "油管会员", "photo": [{"file_id": "f", "width": 90}]}
        )
        self.assertIsNone(fast_rule_check(photo, []))
        self.assertIsNone(self.check("奈飞会员看看", name="自动发卡网"))

    def test_real_inquiries_with_a_keyword_still_pass_without_a_model(self) -> None:
        for text in (
            "奈飞会员多少钱",
            "请问油管家庭组可以微信支付吗",
            "奈飞还有车位吗 加我一个",
            "QQ音乐和 Spotify 有吗",
            "想买低价奈飞 现货有吗",
            "Netflix 4K 能开几个人",
        ):
            with self.subTest(text=text):
                verdict = self.check(text)
                self.assertIsNotNone(verdict)
                self.assertEqual(verdict.verdict, "ham")  # type: ignore[union-attr]
        # A keyword chosen by the owner is not itself a blocker.
        self.assertEqual(self.check("有代充吗 微信号怎么弄", keywords=["代充", "微信"]).verdict, "ham")  # type: ignore[union-attr]

    def test_name_rule_ignores_seam_and_overlap_collisions(self) -> None:
        for name in ("EU 商务", "Liu 商务", "8号商店 小王", "点头像小鸡啄米", "强拉人"):
            with self.subTest(name=name):
                verdict = self.check("你好", name=name)
                self.assertTrue(verdict is None or verdict.verdict != "spam")
        for name in ("U商 商务", "TG U商 客服", "出售 会员", "批发 代理"):
            with self.subTest(name=name):
                self.assertEqual(self.check("你好", name=name).verdict, "spam")  # type: ignore[union-attr]


    def test_quoted_content_is_reviewed_but_never_convicts_the_sender(self) -> None:
        quote = {"text": "代开会员 限时活动", "entities": [{"type": "custom_emoji"}] * 16 + [{"type": "text_link", "url": "https://a.example"}]}
        source = {"chat": {"title": "店主频道", "username": "owner_channel"}, "link_preview_options": {"url": "https://b.example"}}
        msg = {"from": {"id": 1, "first_name": "广告公司客服小王"}, "text": "这个还有货吗", "quote": quote, "external_reply": source}
        sig = extract_signals(msg, {})
        self.assertEqual((sig["custom_emoji_count"], sig["hidden_urls"], sig["extra_text"]), (0, [], ""))
        self.assertIn("代开会员", sig["reference_text"])
        self.assertIn("https://b.example", sig["reference_text"])
        self.assertIsNone(fast_rule_check(sig, []))
        # A clean greeting that carries somebody else's message is not a clean greeting.
        ext = {"origin": {"type": "user", "sender_user": {"first_name": "合成", "username": "demo_other"}}, "photo": [{"file_id": "p1", "width": 90}]}
        sig = extract_signals({"from": {"id": 1, "first_name": "B"}, "text": "你好", "external_reply": ext}, {})
        self.assertIn("@demo_other", sig["reference_text"])
        self.assertEqual(sig["photo_file_id"], "p1")
        self.assertIsNone(fast_rule_check(sig, []))

    def test_long_cards_reach_the_model_beyond_the_rule_limits(self) -> None:
        poll = {"question": "选哪个", "options": [{"text": f"选项{n}"} for n in range(9)] + [{"text": "联系 @demo_contact"}]}
        sig = extract_signals({"from": {"id": 1}, "poll": poll}, {})
        self.assertIn("@demo_contact", sig["reference_text"])
        self.assertNotIn("@demo_contact", sig["extra_text"])

    def test_zero_llm_rules_ignore_ordinary_customers(self) -> None:
        ad_like_name = "广告公司客服小王"
        for text in ("你们网页挂了，打不开", "我的邮箱是 wang@company.com，麻烦发下报价", "你主页有价格表吗", "我看简介说可以对公付款"):
            with self.subTest(text=text):
                self.assertIsNone(self.check(text, name=ad_like_name))
        self.assertEqual(self.check("看主页有福利", name=ad_like_name).verdict, "spam")  # type: ignore[union-attr]
        self.assertEqual(self.check("联系 @demo_seller", name=ad_like_name).verdict, "spam")  # type: ignore[union-attr]
        # A term in the message plus an unrelated handle in the sender's own bio.
        msg = {"from": {"id": 1, "first_name": "A"}, "text": "群里有人发代开会员，能处理吗"}
        self.assertIsNone(fast_rule_check(extract_signals(msg, {"bio": "摄影 @alice_photo"}), []))
        self.assertEqual(self.check("代开会员 联系 @demo_seller").verdict, "spam")  # type: ignore[union-attr]
        # Decorated checklist, and an inline game whose button leads nowhere.
        tasks = [{"text": f"第{n}天", "text_entities": [{"type": "custom_emoji"}]} for n in range(10)]
        self.assertIsNone(self.check("", checklist={"title": "旅行清单", "tasks": tasks}))
        game = {"inline_keyboard": [[{"text": "Play", "callback_data": "x"}]]}
        self.assertIsNone(self.check("来玩", via_bot={"username": "gamebot"}, reply_markup=game))

    def test_withheld_keyword_pass_never_turns_into_a_deletion(self) -> None:
        self.assertIsNone(self.check("在吗", name="低价代充ChatGPT", keywords=["在吗"]))

    def test_what_used_to_pass_at_once_is_never_deleted(self) -> None:
        ext = {"origin": {"type": "user", "sender_user": {"username": "demo_other"}}, "photo": [{"file_id": "p", "width": 9}]}
        for text, extra in (("请问全网飞机票哪里订便宜", {}), ("加油管道怎么修", {}), ("你好", {"external_reply": ext})):
            sig = extract_signals({"from": {"id": 1, "first_name": "Li"}, "text": text, **extra}, {})
            self.assertIsNone(detector.fast_rule_check(sig, []), text)
            verdict = Verdict("spam", 0.95, "promo_ad", "合成", used_llm=True)
            self.assertEqual(detector.apply_post_llm_guardrails(verdict, sig).verdict, "suspicious", text)

    def test_replying_to_someone_keeps_the_personal_bot_guardrail(self) -> None:
        ext = {"origin": {"type": "user", "sender_user": {"username": "demo_other"}}, "photo": [{"file_id": "p", "width": 9}]}
        msg = {"from": {"id": 1, "first_name": "Li"}, "text": "请问这个还有货吗", "external_reply": ext, "quote": {"text": "x" * 300 + "@demo_handle"}}
        sig = extract_signals(msg, {"bio": "联系 @li_contact_bot"})
        verdict = Verdict("spam", 0.95, "profile_bio_spam", "合成", used_llm=True)
        self.assertEqual(detector.apply_post_llm_guardrails(verdict, sig).verdict, "suspicious")

    def test_rules_stay_fast_on_hostile_input(self) -> None:
        for text in ("\u2177" * 4096, "a" * 4096, "a." * 2048, "1" * 4096, "@" * 4096, "a@" * 2048, "油管" + "a-" * 2047):
            started = time.perf_counter()
            self.check(text, keywords=["a"])
            self.assertLess(time.perf_counter() - started, 0.5, text[:4])

    def test_streaming_terms_inside_other_words_do_not_pass_ads(self) -> None:
        for text in ("全网飞机老号出手了", "加油管理员在吗朋友", "石油管道配件"):
            with self.subTest(text=text):
                self.assertIsNone(self.check(text))

    def test_personal_bot_names_are_not_commercial_by_accident(self) -> None:
        for bio, personal in (("@monkey_wang_bot", True), ("@alphabet_li_bot", True), ("@ai_key_shop_bot", False), ("@cheap_key_bot", False), ("@netflixvipbot", False), ("@monkeybot", True)):
            with self.subTest(bio=bio):
                self.assertIs(detector._is_personal_contact_bot_bio(bio), personal)

    def test_malformed_host_is_rejected_not_raised(self) -> None:
        ok, message = detector.validate_base_url("https://" + "a" * 70 + ".example.com/v1")
        self.assertFalse(ok)
        self.assertIn("无法解析", message)


class ClassifierTests(unittest.TestCase):
    def setUp(self) -> None:
        detector._request_profiles.clear()
        self.sig = extract_signals({"from": {"id": 1, "first_name": "S"}, "text": "合成消息"})

    def run_with(self, replies: list[Any], *, model: str = "m", effort: str = "") -> tuple[Any, list[dict[str, Any]]]:
        bodies: list[dict[str, Any]] = []

        class Clf(OpenAIClassifier):
            def _post_chat_completions(self, body: dict[str, Any], timeout: float = 18.0) -> dict[str, Any]:
                bodies.append(body)
                reply = replies[min(len(bodies), len(replies)) - 1]
                reply = reply(body) if callable(reply) else reply
                if isinstance(reply, Exception):
                    raise reply
                return reply if isinstance(reply, dict) else {"choices": [{"message": {"content": reply}}]}

        with patch("detector.time.sleep"):
            try:
                return Clf("https://api.example.invalid/v1", "sk-fixture", model, effort).classify(self.sig, []), bodies
            except Exception as exc:
                return exc, bodies

    @staticmethod
    def answer(confidence: str, verdict: str = "spam") -> str:
        return f'{{"verdict":"{verdict}","confidence":{confidence},"category":"promo_ad","reason_zh":"x"}}'

    def test_image_sources_follow_only_the_pictures_sent_to_the_model(self) -> None:
        self.sig.update(photo_from_reference=True, reference_text="引用内容: 求证",
                        extra_images=[b"bad", b"photo"], image_from_reference=[True, True, False])
        with patch("detector._prepare_image_for_llm",
                   side_effect=lambda img: (img, "image/jpeg") if img == b"photo" else None):
            _, requests = self.run_with([self.answer("0.01", "ham")])
        content = requests[0]["messages"][1]["content"]
        context = json.loads(content[0]["text"].split("\n", 1)[1])
        self.assertEqual(context["image_sources"], ["message"])
        self.assertEqual(context["quoted_or_overflow_text"], "引用内容: 求证")
        self.assertEqual(len(content), 2)

    def test_ambiguous_confidence_never_becomes_certainty(self) -> None:
        for raw in ("NaN", "Infinity", "true", '"high"', "null", "950"):
            with self.subTest(raw=raw):
                result, _ = self.run_with([self.answer(raw)])
                self.assertIsInstance(result, LLMResponseParseError)
        self.assertAlmostEqual(self.run_with([self.answer('"1%"')])[0].confidence, 0.01)
        self.assertAlmostEqual(self.run_with([self.answer("5")])[0].confidence, 0.05)
        self.assertAlmostEqual(self.run_with([self.answer("95")])[0].confidence, 0.95)
        self.assertAlmostEqual(self.run_with([self.answer('"0.9"')])[0].confidence, 0.9)

    def test_verdict_case_is_normalised_and_unknown_values_are_errors(self) -> None:
        self.assertEqual(self.run_with([self.answer("0.9", " SPAM ")])[0].verdict, "spam")
        self.assertIsInstance(self.run_with([self.answer("0.9", "maybe")])[0], LLMResponseParseError)

    def test_token_parameter_and_temperature_fallback_then_remembered(self) -> None:
        def endpoint(body: dict[str, Any]) -> Any:
            if "max_tokens" in body:
                return http_error(400, "Unsupported parameter: 'max_tokens'. Use 'max_completion_tokens' instead.")
            if "temperature" in body:
                return http_error(400, "Unsupported value: 'temperature'")
            return self.answer("0.1", "ham")

        first, bodies = self.run_with([endpoint], model="new-model")
        self.assertEqual(first.verdict, "ham")
        self.assertEqual(len(bodies), 3)
        second, bodies = self.run_with([endpoint], model="new-model")
        self.assertEqual(second.verdict, "ham")
        self.assertEqual(len(bodies), 1)

    def test_gateway_error_is_retried_once_but_auth_and_quota_are_not(self) -> None:
        ok = self.answer("0.1", "ham")
        self.assertEqual(self.run_with([http_error(503), ok])[0].verdict, "ham")
        self.assertEqual(self.run_with([urllib.error.URLError(ConnectionResetError()), ok])[0].verdict, "ham")
        for code in (401, 402, 429):
            result, bodies = self.run_with([http_error(code), ok])
            self.assertIsInstance(result, urllib.error.HTTPError)
            self.assertEqual(len(bodies), 1)
        result, bodies = self.run_with([lambda _b: http_error(503)])
        self.assertIsInstance(result, urllib.error.HTTPError)
        self.assertEqual(len(bodies), 2)

    def test_fallbacks_share_one_time_budget(self) -> None:
        clock = [1000.0]

        def slow(_body: dict[str, Any]) -> Any:
            clock[0] += 17.0
            return "not json"

        with patch("detector.time.monotonic", side_effect=lambda: clock[0]):
            result, bodies = self.run_with([slow])
        self.assertIsInstance(result, LLMResponseParseError)
        self.assertLessEqual(len(bodies), 2)

    def test_draft_before_the_answer_is_ignored(self) -> None:
        reply = "<think>{" + '"verdict":"spam","confidence":0.99}</think>' + self.answer("0.1", "ham")
        self.assertEqual(self.run_with([reply])[0].verdict, "ham")

    def test_contradictory_verdicts_never_resolve_to_spam(self) -> None:
        reply = self.answer("0.1", "ham") + " 若附带链接则为 " + self.answer("0.95")
        self.assertIsInstance(self.run_with([reply])[0], LLMResponseParseError)

    def test_token_key_is_swapped_only_when_blamed_and_can_be_swapped_back(self) -> None:
        def lists_supported(body: dict[str, Any]) -> Any:
            if "response_format" in body or "max_completion_tokens" in body:
                return http_error(400, "Bad request. Supported parameters: model, messages, max_tokens, temperature")
            return self.answer("0.1", "ham")

        self.assertEqual(self.run_with([lists_supported], model="gw")[0].verdict, "ham")

        def old_key_only(body: dict[str, Any]) -> Any:
            return http_error(400) if "max_completion_tokens" in body else self.answer("0.1", "ham")

        key = ("https://api.example.invalid/v1", "back", "", False)
        detector._save_request_profile(key, detector._RequestProfile(0, True, False))
        self.assertEqual(self.run_with([old_key_only], model="back")[0].verdict, "ham")

    def test_refused_larger_budget_falls_back_to_the_normal_one(self) -> None:
        for text in ("max_tokens is too large", "Invalid max_tokens value"):
            seen: list[int] = []

            def small_endpoint(body: dict[str, Any]) -> Any:
                seen.append(body["max_tokens"])
                if body["max_tokens"] > 2048:
                    return http_error(400, text)
                if len(seen) == 1:
                    return {"choices": [{"finish_reason": "length", "message": {"content": '{"verdict": "sp'}}]}
                return self.answer("0.1", "ham")

            self.assertEqual(self.run_with([small_endpoint], model=f"small-{len(text)}")[0].verdict, "ham")
            self.assertLessEqual(len(seen), 4)
            self.assertIn(4096, seen)

    def test_other_format_refusals_also_fall_back(self) -> None:
        def no_schema(body: dict[str, Any]) -> Any:
            return http_error(422, "response_format") if "response_format" in body else self.answer("0.1", "ham")

        self.assertEqual(self.run_with([no_schema])[0].verdict, "ham")

        def silent_400(body: dict[str, Any]) -> Any:
            return http_error(400) if "max_tokens" in body else self.answer("0.1", "ham")

        self.assertEqual(self.run_with([silent_400], model="alias")[0].verdict, "ham")

    def test_truncated_reasoning_gets_a_larger_budget(self) -> None:
        budgets: list[int] = []

        class Clf(OpenAIClassifier):
            def _post_chat_completions(self, body: dict[str, Any], timeout: float = 18.0) -> dict[str, Any]:
                budgets.append(body["max_completion_tokens"])
                done = body["max_completion_tokens"] >= 3000
                content = ClassifierTests.answer("0.1", "ham") if done else ""
                return {"choices": [{"finish_reason": "stop" if done else "length", "message": {"content": content}}]}

        self.assertEqual(Clf("https://api.example.invalid/v1", "sk-fixture", "gpt-5-x").classify(self.sig, []).verdict, "ham")
        self.assertEqual(budgets, [2048, 4096])

    def test_default_token_budgets_leave_headroom_for_reasoning_endpoints(self) -> None:
        for model_id in ("gemma-4-26b-a4b-it", "deepseek-v4.1-flash-1017"):
            clf = OpenAIClassifier("https://api.example.invalid/v1", "sk-fixture", model_id, "")
            self.assertEqual(clf._probe_max_tokens(), 128)
            self.assertEqual(clf._classify_max_tokens(), 1536)
        self.assertEqual(
            OpenAIClassifier("https://api.example.invalid/v1", "sk-fixture", "gemma-4-26b-a4b-it", "low")._classify_max_tokens(),
            1536,
        )
        self.assertEqual(
            OpenAIClassifier("https://api.example.invalid/v1", "sk-fixture", "gemma-4-26b-a4b-it", "medium")._classify_max_tokens(),
            2048,
        )
        self.assertEqual(
            OpenAIClassifier("https://api.example.invalid/v1", "sk-fixture", "gemma-4-26b-a4b-it", "high")._classify_max_tokens(),
            4096,
        )

    def test_format_errors_do_not_discard_the_second_picture(self) -> None:
        png = b"\x89PNG\r\n\x1a\n" + b"0" * 20
        self.sig.update(extra_images=[png, png], image_from_reference=[False, True, False])
        for code in (400, 422):
            result, bodies = self.run_with(
                [http_error(code, "response_format not supported"), self.answer("0.1", "ham")],
                model=f"format-{code}",
            )
            self.assertEqual(result.verdict, "ham")
            content = bodies[-1]["messages"][1]["content"]
            self.assertEqual(len(content), 3)
            self.assertEqual(json.loads(content[0]["text"].split("\n", 1)[1])["image_sources"], ["reference", "message"])

    def test_cached_last_vision_format_keeps_image_on_truncation_and_parse_retry(self) -> None:
        self.sig["extra_images"] = [b"\x89PNG\r\n\x1a\n" + b"0" * 20]
        for truncated in (True, False):
            name = f"last-vision-{truncated}"
            key = ("https://api.example.invalid/v1", name, "", True)
            detector._save_request_profile(key, detector._RequestProfile(2, False, False))
            replies: list[Any] = ["{"]
            if truncated:
                replies = [{"choices": [{"finish_reason": "length", "message": {"content": ""}}]},
                           http_error(400, "requested max_tokens too large")]
            result, bodies = self.run_with(replies + [self.answer("0.1", "ham")], model=name)
            self.assertEqual(result.verdict, "ham")
            for body in bodies:
                self.assertIsInstance(body["messages"][1]["content"], list)

    def test_all_pictures_are_sent_and_dropped_only_when_refused(self) -> None:
        png = b"\x89PNG\r\n\x1a\n" + b"0" * 20
        self.sig["extra_images"] = [png, png]
        counts: list[int] = []

        def one_picture_only(body: dict[str, Any]) -> Any:
            content = body["messages"][1]["content"]
            counts.append(sum(p["type"] == "image_url" for p in content))
            origins = json.loads(content[0]["text"].split("\n", 1)[1])["image_sources"]
            self.assertEqual(len(origins), counts[-1])
            return http_error(400, "too many images") if counts[-1] > 1 else self.answer("0.1", "ham")

        class Clf(OpenAIClassifier):
            def _post_chat_completions(self, body: dict[str, Any], timeout: float = 18.0) -> dict[str, Any]:
                reply = one_picture_only(body)
                if isinstance(reply, Exception):
                    raise reply
                return {"choices": [{"message": {"content": reply}}]}

        self.assertEqual(Clf("https://api.example.invalid/v1", "sk-fixture", "m").classify(self.sig, [], png).verdict, "ham")
        self.assertEqual(counts, [3, 1])

    def test_redirects_are_reported_instead_of_followed(self) -> None:
        visited: list[str] = []

        class Redirecting(urllib.request.HTTPSHandler, urllib.request.HTTPHandler):
            def https_open(self, req: Any) -> Any:
                visited.append(req.full_url)
                headers = email.message.Message()
                headers["Location"] = "http://169.254.169.254/latest"
                resp = urllib.response.addinfourl(io.BytesIO(b""), headers, req.full_url, 302)
                resp.msg = "Found"  # type: ignore[attr-defined]
                return resp

            def http_open(self, req: Any) -> Any:
                visited.append(req.full_url)
                raise AssertionError("redirect was followed")

        opener = urllib.request.build_opener(Redirecting())
        with patch("urllib.request.urlopen", side_effect=lambda req, timeout=0: opener.open(req, timeout=timeout)):
            ok, _models, message = OpenAIClassifier("https://api.example.invalid/v1", "sk-fixture", "m").list_models()
        self.assertFalse(ok)
        self.assertIn("302", message)
        self.assertEqual(visited, ["https://api.example.invalid/v1/models"])

    def test_api_key_is_not_copied_to_redirect_targets(self) -> None:
        sent: list[urllib.request.Request] = []

        class Resp(io.BytesIO):
            pass

        def capture(req: urllib.request.Request, timeout: float = 0) -> Resp:
            sent.append(req)
            return Resp(b'{"data": []}')

        with patch("urllib.request.urlopen", side_effect=capture):
            OpenAIClassifier("https://api.example.invalid/v1", "sk-fixture", "m").list_models()
        self.assertEqual(sent[0].get_header("Authorization"), "Bearer sk-fixture")
        redirected = urllib.request.HTTPRedirectHandler().redirect_request(
            sent[0], None, 302, "Found", email.message.Message(), "https://other.example.invalid/"  # type: ignore[arg-type]
        )
        assert redirected is not None
        self.assertIsNone(redirected.get_header("Authorization"))


class TelegramClientTests(unittest.TestCase):
    def call(self, replies: list[Any], action: Any) -> tuple[Any, int, list[float]]:
        sleeps: list[float] = []
        calls = [0]

        class Resp(io.BytesIO):
            pass

        def urlopen(req: Any, timeout: float = 0) -> Resp:
            reply = replies[min(calls[0], len(replies) - 1)]
            calls[0] += 1
            if isinstance(reply, Exception):
                raise reply
            return Resp(json.dumps(reply).encode("utf-8"))

        with patch("urllib.request.urlopen", side_effect=urlopen), patch("tg_api.time.sleep", side_effect=sleeps.append):
            try:
                return action(TelegramClient("1:synthetic")), calls[0], sleeps
            except Exception as exc:
                return exc, calls[0], sleeps

    @staticmethod
    def flood(seconds: int) -> urllib.error.HTTPError:
        body = json.dumps({"ok": False, "error_code": 429, "description": "Too Many Requests", "parameters": {"retry_after": seconds}})
        return urllib.error.HTTPError("https://x.invalid", 429, "e", email.message.Message(), io.BytesIO(body.encode()))

    def test_flood_limit_is_waited_out_within_budget(self) -> None:
        ok = {"ok": True, "result": {"message_id": 7}}
        result, calls, sleeps = self.call([self.flood(3), ok], lambda c: c.forward_message(1, 2, 3))
        self.assertEqual((result, calls), ({"message_id": 7}, 2))
        self.assertGreaterEqual(sleeps[0], 3.0)
        result, calls, sleeps = self.call([self.flood(600), ok], lambda c: c.forward_message(1, 2, 3))
        self.assertIsInstance(result, TelegramAPIError)
        self.assertEqual((result.retry_after, calls, sleeps), (600.0, 1, []))

    def test_ambiguous_timeout_is_never_repeated(self) -> None:
        result, calls, _ = self.call([TimeoutError(), {"ok": True, "result": {}}], lambda c: c.send_message(1, "x"))
        self.assertIsInstance(result, TimeoutError)
        self.assertEqual(calls, 1)

    def test_cosmetic_calls_swallow_network_errors(self) -> None:
        err = urllib.error.URLError(TimeoutError())
        self.assertIs(self.call([err], lambda c: c.answer_callback_query("q", "t"))[0], False)
        self.assertIs(self.call([err], lambda c: c.delete_message(1, 2))[0], False)


class PollingTests(Base):
    def test_failing_offset_write_does_not_drop_updates(self) -> None:
        class TG:
            def get_updates(self, offset: int | None, **_kw: Any) -> list[dict[str, Any]]:
                return [{"update_id": n} for n in (5, 6, 7) if offset is None or n >= offset]

        class BadStore:
            def set_kv(self, key: str, value: str) -> None:
                raise sqlite3.OperationalError("disk full")

        got: list[int] = []
        offset = poll_once(TG(), BadStore(), "k", None, lambda u: got.append(u["update_id"]))  # type: ignore[arg-type]
        self.assertEqual((got, offset), ([5, 6, 7], 8))
        stopped = [False]

        def stop_after_first(upd: dict[str, Any]) -> None:
            got.append(upd["update_id"])
            stopped[0] = True

        got.clear()
        offset = poll_once(TG(), self.store, "k", None, stop_after_first, stop_check=lambda: stopped[0])
        self.assertEqual((got, offset, self.store.get_kv("k")), ([5], 6, "6"))

    def test_bootstrap_retries_non_oserror_failures(self) -> None:
        tg = FakeTG()
        failures: list[Exception] = [json.JSONDecodeError("x", "", 0)]
        orig = tg.get_me
        tg.get_me = lambda: (_ for _ in ()).throw(failures.pop()) if failures else orig()  # type: ignore[method-assign]
        tg.delete_webhook = lambda: True  # type: ignore[attr-defined]
        self.assertTrue(
            bootstrap_bot(tg, self.svc, openai_model="m", stop_check=lambda: False, sleep_fn=lambda _s: None)
        )


class DispatchTests(unittest.TestCase):
    def test_same_key_keeps_order_and_other_keys_run_in_parallel(self) -> None:
        pool = KeyedSerialExecutor(4)
        order: list[int] = []
        gate = threading.Event()
        other = threading.Event()

        def task(n: int) -> None:
            if n == 0:
                gate.wait(5)
            if n == 3:
                raise RuntimeError("synthetic failure must not stop the queue")
            order.append(n)

        for n in range(50):
            pool.submit("a", task, n)
        pool.submit("b", other.set)
        self.assertTrue(other.wait(2))
        self.assertEqual(order, [])
        gate.set()
        self.assertTrue(pool.shutdown(5))
        self.assertEqual(order, [n for n in range(50) if n != 3])
        with self.assertRaises(RuntimeError):
            pool.submit("a", task, 1)

    def test_locks_exclude_per_key_and_leave_nothing_behind(self) -> None:
        locks = KeyedLocks()
        inside = [0]
        worst = [0]

        def work() -> None:
            for _ in range(50):
                with locks.hold("k"):
                    inside[0] += 1
                    worst[0] = max(worst[0], inside[0])
                    time.sleep(0)
                    inside[0] -= 1

        threads = [threading.Thread(target=work) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual((worst[0], len(locks)), (1, 0))


class RelayTests(Base):
    def setUp(self) -> None:
        super().setUp()
        self.relay_tg = FakeRelayTG()

    def make(self, window: float = 0.0) -> RelayBotService:
        relay = RelayBotService(self.svc, self.relay_tg, owner_user_id=OWNER, burst_window_sec=window)
        relay.bot_info = self.relay_tg.get_me()
        self.addCleanup(relay.cancel_pending_bursts)
        return relay

    @staticmethod
    def msg(peer: int, mid: int, text: str) -> dict[str, Any]:
        return {"message_id": mid, "chat": {"id": peer, "type": "private"}, "from": {"id": peer, "first_name": "P"}, "text": text}

    def forwarded(self) -> list[int]:
        return [f["orig_message_id"] for f in self.relay_tg.forwarded_messages]

    def test_held_messages_are_delivered_on_stop(self) -> None:
        relay = self.make(5.0)
        relay.handle_message(self.msg(801, 1, "停机前的咨询"))
        relay.handle_message(self.msg(801, 2, "第二句"))
        self.assertEqual(self.forwarded(), [])
        relay.flush_pending_bursts()
        self.assertEqual(self.forwarded(), [1, 2])
        self.assertEqual(self.clf.calls, 0)
        relay.handle_message(self.msg(802, 3, "停机过程中到达"))
        self.assertEqual(self.forwarded(), [1, 2, 3])

    def test_fast_rules_still_hold_back_ads_on_stop(self) -> None:
        relay = self.make(5.0)
        relay.handle_message(self.msg(803, 1, "代开会员 https://example.com"))
        relay.flush_pending_bursts()
        self.assertEqual(self.forwarded(), [])
        self.assertEqual(self.status(803), "blocked")

    def test_manager_stop_delivers_held_messages_while_loop_is_long_polling(self) -> None:
        polling = threading.Event()
        release = threading.Event()
        relay_tg = self.relay_tg
        relay_tg.delete_webhook = lambda: True  # type: ignore[attr-defined]
        batches = [[{"update_id": 1, "message": self.msg(804, 1, "停机前的咨询")}]]

        def get_updates(offset: int | None = None, timeout: int = 1, allowed_updates: Any = None) -> list[dict[str, Any]]:
            if batches:
                return batches.pop()
            polling.set()
            release.wait(5)
            return []

        relay_tg.get_updates = get_updates  # type: ignore[attr-defined]
        manager = RelayManager(self.svc, client_factory=lambda _tok: relay_tg, poll_timeout=1, burst_window_sec=5.0)
        manager.start_bot(RelayBotConfig(token="900000002:synthetic", owner_user_id=OWNER))
        self.assertTrue(polling.wait(5))
        service = manager._entries[900000002].service
        self.assertTrue(wait_for(lambda: bool(service._pending_bursts)))
        manager.stop_all(timeout=0.2)
        self.assertEqual(self.forwarded(), [1])
        threads = [e.thread for e in manager._entries.values()]
        release.set()
        for t in threads:
            t.join(5)

    def test_whitelisting_during_hold_keeps_message_order(self) -> None:
        relay = self.make(0.3)
        relay.handle_message(self.msg(805, 1, "第一句"))
        self.store.set_peer_status(OWNER, 805, "trusted", "manual_allow")
        relay.handle_message(self.msg(805, 2, "第二句"))
        self.assertTrue(wait_for(lambda: len(self.forwarded()) == 2))
        self.assertEqual(self.forwarded(), [1, 2])

    def test_edit_of_held_message_is_judged_once_with_final_text(self) -> None:
        relay = self.make(0.3)
        relay.handle_message(self.msg(806, 1, "你好"))
        relay.handle_message(self.msg(806, 1, "代开会员 https://example.com"), is_edited=True)
        self.assertTrue(wait_for(lambda: self.status(806) == "blocked"))
        # Ban and record are one transaction, so no further waiting is needed between these checks.
        self.assertEqual(len(self.store.list_recent_recycle(OWNER)), 1)
        self.assertTrue(relay.wait_idle(5.0))
        self.assertEqual((self.forwarded(), len(self.store.list_recent_recycle(OWNER))), ([], 1))

    def test_refused_forward_is_shown_and_can_be_answered(self) -> None:
        relay = self.make()

        def refuse(*_a: Any, **_kw: Any) -> dict[str, Any]:
            raise TelegramAPIError("forwardMessage", 400, "message can't be forwarded")

        self.relay_tg.forward_message = refuse  # type: ignore[method-assign]
        relay.handle_message(self.msg(807, 1, "重要 <咨询>"))
        card = self.relay_tg.sent_messages[-1]
        self.assertIn("转发失败", card["text"])
        self.assertIn("重要 &lt;咨询&gt;", card["text"])
        relay.handle_message(
            {
                "message_id": 50,
                "chat": {"id": OWNER, "type": "private"},
                "from": {"id": OWNER},
                "text": "收到",
                "reply_to_message": {"message_id": card["message_id"]},
            }
        )
        self.assertEqual(self.relay_tg.copied_messages[-1]["chat_id"], 807)

    def test_multiline_setwelcome_and_blocked_start(self) -> None:
        relay = self.make()
        relay.handle_message(self.msg(OWNER, 1, "/setwelcome\n第一行\n第二行"))
        self.assertEqual(relay._get_welcome_text(), "第一行\n第二行")
        self.store.set_peer_status(OWNER, 808, "blocked", "manual_ban")
        self.relay_tg.sent_messages.clear()
        relay.handle_message(self.msg(808, 2, "/start"))
        self.assertEqual(self.relay_tg.sent_messages, [])

    def test_allowing_twice_resends_once(self) -> None:
        relay = self.make()
        self.clf.verdict = SPAM
        relay.handle_message(self.msg(809, 1, "需要判定"))
        entry_id = self.store.list_recent_recycle(OWNER)[0]["id"]
        for n in range(2):
            relay.handle_callback_query(
                {
                    "id": f"cb{n}",
                    "from": {"id": OWNER},
                    "data": f"rly_allow:{entry_id}",
                    "message": {"chat": {"id": OWNER}, "message_id": 1},
                }
            )
        self.assertEqual(self.forwarded(), [1])
        self.assertEqual(self.status(809), "trusted")


    def test_message_behind_a_running_review_waits_for_the_verdict(self) -> None:
        relay = self.make()
        started, release = threading.Event(), threading.Event()

        def hold() -> None:
            started.set()
            release.wait(5)

        self.store.record_incoming_cold_message(OWNER, 810, 1, "a", track_msg_id=False)
        for mid in range(2, 6):
            self.store.record_incoming_cold_message(OWNER, 810, mid, "a", track_msg_id=False)
        self.clf.verdict = SPAM
        self.clf.during = hold
        first = threading.Thread(target=relay.handle_message, args=(self.msg(810, 6, "需要判定"),))
        first.start()
        self.assertTrue(started.wait(5))
        second = threading.Thread(target=relay.handle_message, args=(self.msg(810, 7, "后续广告"),))
        second.start()
        second.join(5)
        self.assertFalse(second.is_alive())  # the worker is free for other people
        self.assertEqual(self.forwarded(), [])
        release.set()
        first.join(5)
        self.assertTrue(wait_for(lambda: self.store.list_recent_recycle(OWNER)[0]["deleted_msg_ids"] == [6, 7]))
        self.assertEqual((self.forwarded(), self.status(810)), ([], "blocked"))
        entry = self.store.list_recent_recycle(OWNER)[0]
        self.assertIn("后续广告", entry["content_summary"])
        relay.handle_callback_query(
            {"id": "cb", "from": {"id": OWNER}, "data": f"rly_allow:{entry['id']}", "message": {"chat": {"id": OWNER}, "message_id": 1}}
        )
        self.assertEqual(self.forwarded(), [6, 7])

    def test_stop_delivers_a_message_waiting_behind_a_review_exactly_once(self) -> None:
        relay = self.make()
        with self.svc.review_locks.hold((OWNER, 820)):
            worker = threading.Thread(target=relay.handle_message, args=(self.msg(820, 1, "在排队"),))
            worker.start()
            self.assertTrue(wait_for(lambda: bool(relay._waiting_batches)))
            self.assertTrue(relay.flush_pending_bursts(3.0))
            self.assertEqual(self.forwarded(), [1])
        worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual((self.forwarded(), relay._waiting_batches), ([1], {}))

    def test_edit_during_a_review_does_not_hold_a_worker(self) -> None:
        relay = self.make()
        relay.handle_message(self.msg(824, 1, "想咨询一下"))
        with self.svc.review_locks.hold((OWNER, 824)):
            worker = threading.Thread(target=relay.handle_message, args=(self.msg(824, 1, "想咨询一下价格"),), kwargs={"is_edited": True})
            worker.start()
            worker.join(2)
            self.assertFalse(worker.is_alive())
        self.assertTrue(wait_for(lambda: self.forwarded() == [1, 1]))

    def test_old_message_edited_during_a_review_is_not_judged(self) -> None:
        relay = self.make()
        self.clf.verdict = SPAM
        for n in range(6):
            self.store.record_incoming_cold_message(OWNER, 821, n + 1, "旧消息", max_window=8)
        with self.svc.review_locks.hold((OWNER, 821)):
            relay.handle_message(self.msg(821, 3, "改过的旧消息"), is_edited=True)
        self.assertTrue(wait_for(lambda: self.forwarded() == [3]))
        self.assertEqual((self.clf.calls, self.status(821)), (0, "unknown"))

    def test_message_waiting_behind_a_ban_made_elsewhere_is_shown(self) -> None:
        relay = self.make()
        self.clf.verdict = SPAM
        relay.handle_message(self.msg(822, 1, "需要判定"))
        self.store.set_peer_status(OWNER, 822, "unknown", "btn_reset")
        with self.svc.review_locks.hold((OWNER, 822)):
            worker = threading.Thread(target=relay.handle_message, args=(self.msg(822, 2, "需要判定"),))
            worker.start()
            self.assertTrue(wait_for(lambda: bool(relay._waiting_batches)))
            rev = int(self.store.get_peer(OWNER, 822)["status_rev"])
            self.assertIsNotNone(self.store.record_spam(OWNER, 822, rev, ban=True, **ban_entry(500)))
        worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(self.forwarded(), [2])
        self.assertEqual([e["deleted_msg_ids"] for e in self.store.list_recent_recycle(OWNER)], [[500], [1]])

    def test_nothing_is_attached_to_a_record_once_the_ban_is_lifted(self) -> None:
        relay = self.make()
        self.clf.verdict = SPAM
        relay.handle_message(self.msg(823, 1, "需要判定"))
        entry = self.store.list_recent_recycle(OWNER)[0]
        self.assertTrue(self.store.add_recycle_message(entry["id"], 2, "补充"))
        self.store.set_peer_status(OWNER, 823, "trusted", "manual_allow")
        self.assertFalse(self.store.add_recycle_message(entry["id"], 3, "太晚"))

    def test_stop_does_not_wait_for_a_running_review(self) -> None:
        relay = self.make(5.0)
        with self.svc.review_locks.hold((OWNER, 816)):
            relay.handle_message(self.msg(816, 1, "第一位"))
            relay.handle_message(self.msg(817, 1, "第二位"))
            started = time.monotonic()
            self.assertTrue(relay.flush_pending_bursts(3.0))
            self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(len(self.forwarded()), 2)

    def test_failed_ban_or_archive_write_still_shows_the_message(self) -> None:
        relay = self.make()
        self.clf.verdict = SPAM
        for peer, method in ((818, "record_spam"), (819, "_insert_recycle_entry")):
            with patch.object(self.store, method, side_effect=sqlite3.OperationalError("synthetic")):
                relay.handle_message(self.msg(peer, peer, "需要判定"))
            self.assertEqual(self.status(peer), "unknown")  # no ban without a record
        self.assertEqual(self.forwarded(), [818, 819])

    def test_failure_after_the_ban_keeps_record_and_card(self) -> None:
        relay = self.make()
        self.clf.verdict = SPAM
        with patch.object(relay, "_clear_active_peer_if_matches", side_effect=sqlite3.OperationalError("synthetic")):
            relay.handle_message(self.msg(827, 1, "需要判定"))
        self.assertEqual((self.forwarded(), self.status(827), len(self.relay_tg.sent_messages)), ([], "blocked", 1))

    def test_manual_allow_right_before_the_record_wins_without_auto_ban(self) -> None:
        relay = self.make()
        self.clf.verdict = SPAM
        orig = self.store.record_spam

        def late(owner: int, peer: int, rev: int, **kwargs: Any) -> Any:
            self.store.set_peer_status(owner, peer, "trusted", "manual_allow")
            return orig(owner, peer, rev, **kwargs)

        with patch.object(self.svc, "_is_auto_ban_enabled", return_value=False), patch.object(
            self.store, "record_spam", side_effect=late
        ):
            relay.handle_message(self.msg(828, 1, "需要判定"))
        self.assertEqual((self.forwarded(), self.store.list_recent_recycle(OWNER)), ([1], []))

    def test_message_is_forwarded_when_the_sender_cannot_be_looked_up(self) -> None:
        relay = self.make()
        with patch.object(self.store, "get_peer", side_effect=sqlite3.OperationalError("synthetic")):
            relay.handle_message(self.msg(829, 1, "咨询"))
        self.assertEqual(self.forwarded(), [1])

    def test_message_is_attached_with_its_text_or_not_at_all(self) -> None:
        rev = self.store.record_incoming_cold_message(OWNER, 830, 1, "x")["status_rev"]
        entry_id = self.store.record_spam(OWNER, 830, rev, ban=True, **ban_entry(1))
        assert entry_id is not None
        with patch.object(self.store, "_append_content", side_effect=sqlite3.OperationalError("synthetic")):
            with self.assertRaises(sqlite3.OperationalError):
                self.store.add_recycle_message(entry_id, 2, "补充")
        entry = self.store.get_recycle_entry(entry_id)
        assert entry is not None
        self.assertEqual(entry["deleted_msg_ids"], [1])

    def test_contact_the_owner_wrote_to_first_is_forwarded_with_an_alert(self) -> None:
        relay = self.make()
        self.clf.verdict = SPAM
        self.store.mark_outreach(OWNER, 825)
        relay.handle_message(self.msg(825, 1, "需要判定"))
        self.clf.during = lambda: self.store.mark_outreach(OWNER, 826)
        relay.handle_message(self.msg(826, 2, "需要判定"))
        self.assertEqual(self.forwarded(), [1, 2])
        self.assertEqual((self.status(825), self.status(826)), ("unknown", "unknown"))
        self.assertEqual(len(self.relay_tg.sent_messages), 2)
        self.assertCountEqual(
            [(e["peer_id"], e["verdict"]) for e in self.store.list_recent_recycle(OWNER)],
            [(825, "suspicious"), (826, "suspicious")],
        )

    def test_internal_error_still_delivers_every_message(self) -> None:
        relay = self.make()
        with patch.object(self.store, "record_incoming_cold_message", side_effect=sqlite3.OperationalError("synthetic")):
            relay.handle_message(self.msg(811, 1, "咨询"))
        self.assertEqual(self.forwarded(), [1])
        with patch.object(self.store, "save_relay_mapping", side_effect=sqlite3.OperationalError("synthetic")):
            relay.handle_message(self.msg(811, 2, "第二条"))
        self.assertEqual(self.forwarded(), [1, 2])

    def test_ban_during_an_outgoing_reply_wins_but_reply_beats_automatic_ban(self) -> None:
        relay = self.make()
        orig = self.relay_tg.copy_message
        reason = ["manual_ban"]

        def ban_meanwhile(*args: Any, **kwargs: Any) -> Any:
            self.store.set_peer_status(OWNER, 812, "blocked", reason[0])
            return orig(*args, **kwargs)

        self.relay_tg.copy_message = ban_meanwhile  # type: ignore[method-assign]
        relay._send_owner_message_to_peer(5, 812, switch_active=True)
        self.assertEqual(self.status(812), "blocked")
        self.assertIsNone(relay._get_active_peer_id())
        self.store.set_peer_status(OWNER, 812, "unknown", "btn_reset")
        reason[0] = "auto_spam_ban"
        relay._send_owner_message_to_peer(6, 812, switch_active=True)
        self.assertEqual(self.status(812), "trusted")

    def test_edits_are_forwarded_again_only_when_changed(self) -> None:
        relay = self.make()
        self.store.set_peer_status(OWNER, 813, "trusted", "manual_allow")
        msg = {**self.msg(813, 1, ""), "location": {"latitude": 1.0}}
        relay.handle_message(msg)
        for n in range(4):
            relay.handle_message({**msg, "location": {"latitude": 1.0 + n}}, is_edited=True)
        self.assertEqual(self.forwarded(), [1])
        relay.handle_message(self.msg(813, 1, "补充"), is_edited=True)
        self.assertEqual(self.forwarded(), [1, 1])

    def test_question_after_start_is_not_lost(self) -> None:
        relay = self.make()
        relay.handle_message(self.msg(814, 1, "/start promo_2024"))
        self.assertEqual(self.forwarded(), [])
        relay.handle_message(self.msg(814, 2, "/start 你好，想咨询订单"))
        self.assertEqual(self.forwarded(), [2])

    def test_every_picture_of_a_burst_is_reviewed(self) -> None:
        relay = self.make(0.5)
        self.relay_tg.download_file_bytes = lambda fid: fid.encode()  # type: ignore[attr-defined, method-assign]
        seen: list[Any] = []
        orig = self.clf.classify

        def capture(signals: dict[str, Any], prior: list[str], image: bytes | None = None) -> Verdict:
            seen.append((image, signals.get("extra_images")))
            return orig(signals, prior, image)

        self.clf.classify = capture  # type: ignore[method-assign]
        for mid in (1, 2, 3, 4):
            msg = self.msg(815, mid, "")
            del msg["text"]
            relay.handle_message({**msg, "photo": [{"file_id": f"p{mid}", "width": 90}]})
        self.assertTrue(wait_for(lambda: len(self.forwarded()) == 4))
        self.assertEqual(seen, [(b"p1", [b"p2", b"p3"])])


class StorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "s.sqlite"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_existing_database_gains_the_incoming_time(self) -> None:
        store = Store(self.path)
        store.set_peer_status(1, 2, "blocked", "manual_ban")
        store.close()
        conn = sqlite3.connect(self.path)
        conn.execute("ALTER TABLE peer_states DROP COLUMN last_incoming_at")
        conn.commit()
        conn.close()
        store = Store(self.path)
        store.note_incoming(1, 2, 77)
        peer = store.get_peer(1, 2)
        store.close()
        self.assertEqual((peer["last_incoming_at"], peer["status"]), (77, "blocked"))

    def test_busy_relay_bot_does_not_evict_mappings_of_another(self) -> None:
        store = Store(self.path)
        store.save_relay_mapping(1, 11, 1, owner_user_id=1, bot_id=1, max_rows=5)
        for n in range(1, 40):
            store.save_relay_mapping(n, 22, n, owner_user_id=2, bot_id=2, max_rows=5)
        self.assertIsNotNone(store.get_relay_mapping(1, owner_user_id=1, bot_id=1))
        self.assertIsNone(store.get_relay_mapping(1, owner_user_id=2, bot_id=2))
        self.assertIsNotNone(store.get_relay_mapping(39, owner_user_id=2, bot_id=2))
        store.close()

    def test_interrupted_relay_migration_can_be_repeated(self) -> None:
        conn = sqlite3.connect(str(self.path))
        conn.executescript(
            """
            CREATE TABLE relay_messages (owner_msg_id INTEGER PRIMARY KEY, peer_id INTEGER NOT NULL,
                peer_msg_id INTEGER NOT NULL, created_at INTEGER NOT NULL);
            INSERT INTO relay_messages VALUES (5, 6, 7, 8);
            CREATE TABLE relay_messages_v2 (leftover INTEGER);
            """
        )
        conn.close()
        store = Store(self.path)
        self.assertEqual(store.get_relay_mapping(5)["peer_id"], 6)  # type: ignore[index]
        store.close()

    def test_old_peer_table_gains_revision_without_losing_state(self) -> None:
        store = Store(self.path)
        store.set_peer_status(1, 2, "trusted", "manual_allow")
        store.close()
        conn = sqlite3.connect(str(self.path))
        conn.execute("ALTER TABLE peer_states DROP COLUMN status_rev")
        conn.commit()
        conn.close()
        store = Store(self.path)
        peer = store.get_peer(1, 2)
        self.assertEqual((peer["status"], peer["status_rev"]), ("trusted", 0))
        store.close()

    def test_per_message_queries_use_indexes(self) -> None:
        store = Store(self.path)
        for sql in (
            "SELECT COUNT(*) FROM peer_states WHERE owner_user_id=1 AND status='trusted'",
            "SELECT COUNT(*) FROM recycle_bin WHERE owner_user_id=1 AND deleted=1",
            "SELECT 1 FROM recycle_bin WHERE owner_user_id=1 AND peer_id=2",
        ):
            plan = " ".join(str(r["detail"]) for r in store._conn.execute("EXPLAIN QUERY PLAN " + sql))
            self.assertIn("USING", plan)
            self.assertNotIn("SCAN", plan)
        store.close()


if __name__ == "__main__":
    unittest.main()
