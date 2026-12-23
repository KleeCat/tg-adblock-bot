"""Synthetic Serverless reviews. No live network or production databases."""
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import test_regressions as fixtures
from cloud_review import CloudReview
from detector import Verdict
from relay import RelayBotService

OWNER, PEER = fixtures.OWNER, 22222


def payload(seq, text="请问如何定制物联网开发板的外壳？", *, peer=PEER, mid=None, edited=False, **fields):
    message = dict(message_id=mid or seq, chat={"type": "private", "id": peer},
                   text=text, **fields)
    message["from"] = {"id": peer, "first_name": "访客"}
    return dict(peerId=peer, updateId=seq, message=message, edited=edited)


class CloudTests(fixtures.Base):
    def setUp(self):
        super().setUp()
        self.bot = fixtures.FakeRelayTG()
        self.service = RelayBotService(self.svc, self.bot, owner_user_id=OWNER, burst_window_sec=0.07)
        self.service.bot_info = self.bot.get_me()
        self.path = Path(self.tmp.name) / "review.sqlite"
        self.review = CloudReview(self.service, self.path)

    def tearDown(self):
        self.review.close()
        self.assertFalse(self.bot.forwarded_messages or self.bot.copied_messages or self.bot.sent_messages)
        self.assertFalse(self.tg.sent_messages)
        super().tearDown()

    def result(self, seq, peer=PEER):
        req = dict(peerId=peer, updateId=seq)
        self.assertTrue(fixtures.wait_for(lambda: not self.review.result(req).get("pending")))
        return self.review.result(req)

    def test_dedup_and_restart(self):
        text = "Please explain the available options for renewing my monthly subscription"
        p = payload(1, text)
        with ThreadPoolExecutor(max_workers=10) as pool:
            list(pool.map(self.review.submit, [p] * 20))
        result = self.result(1)
        self.assertEqual(result["action"], "allow")
        self.review.close()
        self.assertNotIn(text.encode(), self.path.read_bytes())
        self.review = CloudReview(self.service, self.path)
        self.assertEqual(self.review.submit(p), result)
        self.assertEqual(self.clf.calls, 1)
        with self.assertRaises(ValueError):
            self.review.submit(payload(1, "different"))
        self.assertEqual(self.review.result(dict(peerId=PEER+1, updateId=1)), {"pending": True})

    def test_message_boundaries(self):
        p = payload(1)
        for bad in [payload(1, peer=OWNER), payload(1, peer=self.bot.get_me()["id"]), payload(1, peer=True),
                    dict(p, peerId=PEER+1), dict(p, message=dict(p["message"], chat={"id":PEER,"type":"group"})),
                    dict(p, edited=1), dict(p, message={"from":{"id":PEER},"message_id":1})]:
            with self.assertRaises(ValueError):
                self.review.submit(bad)
        self.assertEqual(self.clf.calls, 0)

    def test_merge_and_recycle(self):
        self.clf.verdict = fixtures.SPAM
        for i in range(1, 4):
            self.review.submit(payload(i))
        res = [self.result(i) for i in range(1, 4)]
        self.assertEqual([x["action"] for x in res], ["block"]*3)
        self.assertEqual([x["leader"] for x in res], [False,False,True])
        self.assertEqual(res[-1]["reason"], fixtures.SPAM.reason_zh[:350])
        self.assertEqual(len({x["entryId"] for x in res}), 1)
        row = self.store.get_recycle_entry(res[-1]["entryId"])
        self.assertEqual(row["deleted_msg_ids"], [1,2,3])
        self.assertEqual(row["connection_id"], "relay")
        self.assertEqual(self.clf.calls, 1)
        self.assertEqual(self.status(PEER), "blocked")
        self.assertEqual(self.review.submit(payload(4))["action"], "ignore")

    def test_rules_and_cold_context(self):
        self.svc.cold_start_max_messages = 1
        self.review.submit(payload(1))
        self.assertEqual(self.result(1)["action"], "allow")
        self.assertTrue(self.clf.last_context)
        self.review.submit(payload(2))
        self.assertEqual(self.result(2)["action"], "allow")
        self.assertEqual(self.clf.calls, 1)
        self.store.set_peer_status(OWNER, PEER, "blocked", "manual_ban")
        self.assertEqual(self.result(2)["action"], "ignore")
        self.store.set_peer_status(OWNER, PEER, "trusted", "manual_allow")
        self.assertEqual(self.review.submit(payload(3))["action"], "allow")

    def test_manual_ban_during_review(self):
        start = threading.Event()
        done = threading.Event()
        self.clf.during = lambda: (start.set(), done.wait(3))
        self.assertTrue(self.review.submit(payload(10))["pending"])
        try:
            self.assertTrue(start.wait(2))
            self.assertTrue(self.review.result(dict(peerId=PEER, updateId=10))["pending"])
            self.store.set_peer_status(OWNER, PEER, "blocked", "manual_ban")
        finally:
            done.set()
        self.assertEqual(self.result(10)["action"], "ignore")

    def test_edit_only_reviews_latest(self):
        self.review.submit(payload(1, "原消息这是第一条待审核内容"))
        self.review.submit(payload(2, "修改后的内容需要进行新审核", mid=1, edited=True))
        self.assertEqual(self.result(1)["action"], "ignore")
        self.assertEqual(self.result(2)["action"], "allow")
        self.assertEqual(self.clf.calls, 1)
        self.assertNotIn("原消息", str(self.clf.last_context))
        self.assertEqual(self.store.get_peer(OWNER, PEER)["incoming_count"], 1)
        self.assertEqual(self.review.submit(payload(3, "修改后的内容需要进行新审核", mid=1, edited=True))["action"], "ignore")

    def test_edit_during_model_cannot_reuse_approval_for_prior_content(self):
        start, done = threading.Event(), threading.Event()
        self.clf.during = lambda: (start.set(), done.wait(3))
        self.review.submit(payload(1))
        try:
            self.assertTrue(start.wait(2))
            self.review.submit(payload(2, "你这款外壳支持金属材料吗？", mid=1, edited=True))
        finally:
            done.set()
        self.assertEqual(self.result(1)["action"], "ignore")
        self.assertEqual(self.result(2)["action"], "allow")
        self.assertEqual(self.store.get_peer(OWNER, PEER)["incoming_count"], 1)

    def test_ad_recycle_card_survives_edit_while_classifying(self):
        start, done = threading.Event(), threading.Event()
        self.clf.verdict = fixtures.SPAM
        self.clf.during = lambda: (start.set(), done.wait(3))
        self.review.submit(payload(1))
        try:
            self.assertTrue(start.wait(2))
            self.review.submit(payload(2, "你这款外壳支持金属材料吗？", mid=1, edited=True))
        finally:
            done.set()
        result = self.result(1)
        self.assertEqual(result["action"], "block")
        self.assertTrue(result["leader"])
        self.assertEqual(self.result(2)["action"], "ignore")

    def test_edit_during_suspicious_review_moves_card_to_surviving_message(self):
        start, done = threading.Event(), threading.Event()
        self.clf.verdict = Verdict("suspicious", .8, "synthetic", "提醒" * 250, True)
        self.clf.during = lambda: (start.set(), done.wait(3))
        self.review.submit(payload(10))
        self.review.submit(payload(11))
        try:
            self.assertTrue(start.wait(2))
            self.review.submit(payload(12, "这款外壳可以使用不同颜色吗？", mid=11, edited=True))
        finally:
            done.set()
        self.assertEqual(self.result(11)["action"], "ignore")
        first, edited = self.result(10), self.result(12)
        self.assertTrue(first["leader"] and edited["leader"])
        self.assertEqual(first["reason"], "提醒" * 175)
        self.assertNotEqual(first["entryId"], edited["entryId"])

    def test_edit_after_suspicious_review_retires_old_alert_and_moves_card(self):
        self.clf.verdict = Verdict("suspicious", .8, "synthetic", "可疑", True)
        self.review.submit(payload(10))
        self.review.submit(payload(11))
        old = self.result(11)
        self.assertTrue(old["leader"])
        self.assertFalse(self.result(10)["leader"])
        self.review.submit(payload(12, "这款外壳支持金属材料吗？", mid=11, edited=True))
        self.assertEqual(self.result(11)["action"], "ignore")
        remaining = self.result(10)
        self.assertEqual(remaining["entryId"], old["entryId"])
        self.assertTrue(remaining["leader"])
        self.assertEqual(self.result(12)["action"], "alert")

    def test_alert_and_multiple_images(self):
        self.clf.verdict = Verdict("suspicious", .8, "synthetic", "可疑", True)
        for i in (1,2):
            self.review.submit(payload(i, photo=[{"file_id":str(i), "file_size":500}]))
        self.assertEqual(self.result(1)["action"], "alert")
        res = self.result(2)
        self.assertTrue(res["leader"])
        self.assertEqual(self.bot.download_calls, ["1","2"])
        self.assertEqual(self.status(PEER), "unknown")
        self.assertFalse(self.store.get_recycle_entry(res["entryId"])["deleted"])

    def test_no_auto_ban_still_blocks_message(self):
        self.svc._set_auto_ban_enabled(OWNER, False)
        self.clf.verdict = fixtures.SPAM
        self.review.submit(payload(1))
        self.assertEqual(self.result(1)["action"], "block")
        self.assertEqual(self.status(PEER), "unknown")

    def test_quota_failure_holds_without_ban(self):
        self.clf.raise_on_classify = TimeoutError("synthetic")
        self.review.submit(payload(1))
        res = self.result(1)
        self.assertEqual(res["action"], "hold")
        row = self.store.get_recycle_entry(res["entryId"])
        self.assertTrue(row["deleted"])
        self.assertEqual(row["deleted_msg_ids"], [1])
        self.assertEqual(self.status(PEER), "unknown")

    def test_shutdown_drains_and_recovery_does_not_rebill(self):
        self.review.submit(payload(1))
        self.review.close()
        self.assertEqual(self.clf.calls, 1)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE receipts SET decision=NULL")
        self.review = CloudReview(self.service, self.path)
        decision = self.review.submit(payload(1))
        self.assertEqual(decision["action"], "hold")
        self.assertEqual(self.store.get_recycle_entry(decision["entryId"])["deleted_msg_ids"], [1])
        self.assertEqual(self.clf.calls, 1)

    def test_reject_foreign_database(self):
        with self.assertRaises(ValueError):
            CloudReview(self.service, self.store.db_path)
        other = Path(self.tmp.name) / "not-mine.sqlite"
        with closing(sqlite3.connect(other)) as db:
            db.execute("CREATE TABLE unrelated(a)")
        before = other.read_bytes()
        with self.assertRaises(ValueError):
            CloudReview(self.service, other)
        self.assertEqual(before, other.read_bytes())
