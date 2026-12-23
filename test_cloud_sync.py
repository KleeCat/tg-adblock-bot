"""Exercise production Store paths with disposable databases and no Telegram transport."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from cloud_sync import CloudSync
from db import Store
from main import AdBlockService
from relay import RelayBotService


OWNER, BOT, PEER = 101, 201, 301


class CloudSyncTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ledger = Path(tmp.name) / "sync.sqlite"
        self.store = Store(Path(tmp.name) / "shared.sqlite")
        self.addCleanup(self.store.close)
        self.app = AdBlockService(self.store, None, None, explicit_owner_id=OWNER)
        self.relay = RelayBotService(self.app, None, owner_user_id=OWNER, default_welcome="welcome",
                                     legacy_kv_fallback=True)
        self.relay.bot_info = {"id": BOT}
        self.open()

    def open(self):
        self.sync = CloudSync(self.relay, self.ledger)
        self.addCleanup(self.sync.close)
        self.run_op = self.sync.handle

    def state(self):
        return self.run_op("lookup", {"peerId": PEER})

    def decide(self, decision, seq, **extra):
        return self.run_op("decide", dict(peerId=PEER, decision=decision, updateId=seq, **extra))

    def save(self, owner_mid, mid, **extra):
        return self.run_op("save", dict(peerId=PEER, at=1000,
                                        mappings=[dict(ownerMessageId=owner_mid, peerMsgId=mid)],
                                        preview="msg " + str(mid)) | extra)

    def entry(self, owner=OWNER, connection="relay", deleted=True):
        return self.store.add_recycle_entry(
            owner_user_id=owner, connection_id=connection, peer_id=PEER, peer_name="sender",
            peer_username="username", peer_bio="private", verdict="spam", category="promo",
            confidence=0.9, reason="ad", deleted=deleted, deleted_msg_ids=[20, 21, 20],
            content_summary="private summary",
        )

    def test_status_reads_real_shared_data_without_profile_or_credentials(self):
        self.store.set_peer_status(OWNER, PEER, "blocked", "manual_ban")
        self.store.set_peer_status(OWNER, 302, "trusted", "manual_allow")
        self.store.set_peer_status(102, 304, "blocked", "manual_ban")
        self.app._set_auto_ban_enabled(OWNER, False)
        self.store.set_kv("whitelist_keywords:101", '["private", "private"]')
        self.entry()
        self.entry(deleted=False)
        result = self.run_op("status", {})
        self.assertEqual(result, dict(ok=True, ai=True, autoBan=False, keywords=1, coldLimit=6,
                                     trusted=1, blocked=1, deleted=1, flagged=1, welcome="welcome"))
        self.assertEqual(self.state()["action"], "block")

    def test_decision_and_duplicate_across_restart(self):
        first = self.decide("reply", 0, expectedRevision=0)
        self.assertEqual(first, dict(ok=True, status="trusted", action="allow", revision=1))
        self.sync.close()
        self.open()
        self.assertEqual(self.decide("reply", 0, expectedRevision=0), first)
        self.assertFalse(self.decide("ban", 0)["ok"])
        self.assertFalse(self.decide("reset", 10, expectedRevision=0)["ok"])
        self.assertTrue(self.decide("ban", 2)["ok"])
        self.assertFalse(self.decide("allow", 1)["ok"])
        self.assertFalse(self.decide("reply", 0, expectedRevision=0)["ok"])
        self.assertEqual(self.state()["revision"], 2)
        self.assertTrue(self.decide("reset", 3)["ok"])
        self.assertEqual(self.state()["status"], "unknown")

    def test_manual_race_block_cannot_be_overwritten_by_late_reply(self):
        prior = self.state()
        self.store.set_peer_status(OWNER, PEER, "blocked", "manual_ban")
        self.assertFalse(self.decide("reply", 2, expectedRevision=prior["revision"])["ok"])
        self.assertFalse(self.decide("reply", 3, expectedRevision=1)["ok"])
        self.assertEqual(self.state()["status"], "blocked")
        self.assertTrue(self.decide("allow", 4, expectedRevision=1)["ok"])
        self.store.set_peer_status(OWNER, PEER, "unknown", "manual_reset")
        self.assertFalse(self.decide("allow", 4, expectedRevision=1)["ok"])

    def test_interrupted_commit_is_not_replayed(self):
        with patch.object(self.sync, "_confirm", side_effect=sqlite3.OperationalError("busy")):
            with self.assertRaises(sqlite3.OperationalError):
                self.decide("ban", 4)
        self.sync.close()
        self.open()
        self.assertFalse(self.decide("ban", 4)["ok"])
        self.assertFalse(self.decide("reset", 3)["ok"])
        self.assertEqual(self.state()["revision"], 1)
        self.assertTrue(self.decide("reset", 5)["ok"])

    def test_concurrent_duplicate_and_distinct_payload(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda i: self.decide("allow", 41), range(20)))
        self.assertTrue(all(r["ok"] and r["revision"] == 1 for r in results))
        self.assertFalse(self.run_op("decide", dict(peerId=302, decision="ban", updateId=41))["ok"])
        self.assertFalse(self.run_op("welcome", dict(text="other", updateId=41))["ok"])
        self.assertEqual(self.relay._get_welcome_text(), "welcome")

    def test_welcome_legacy_reset_limit_and_stale_update(self):
        self.store.set_kv("relay_welcome", "old")
        self.assertEqual(self.run_op("welcome", {}), {"ok": True, "text": "old"})
        value = "private" * 200
        self.assertEqual(self.run_op("welcome", dict(text=value, updateId=1))["text"], value[:1000])
        self.assertNotIn(value.encode(), self.ledger.read_bytes())
        self.assertTrue(self.run_op("welcome", dict(text="", updateId=3))["ok"])
        self.assertEqual(self.store.get_kv("relay_welcome"), "")
        self.assertFalse(self.run_op("welcome", dict(text="late", updateId=2))["ok"])
        self.assertEqual(self.run_op("welcome", {})["text"], "welcome")

    def test_update_id_can_restart_following_an_inactive_week(self):
        with patch("cloud_sync.time.time", return_value=900000):
            self.assertTrue(self.decide("ban", 99)["ok"])
        with patch("cloud_sync.time.time", return_value=1600000):
            self.assertTrue(self.decide("allow", 99)["ok"])
        self.assertEqual(self.state()["status"], "trusted")

    def test_old_mapping_scope_and_immutable_batch(self):
        for bot, owner in [(BOT, 102), (202, OWNER), (0, 0)]:
            self.store.save_relay_mapping(10, 302, 7, owner_user_id=owner, bot_id=bot)
        self.assertEqual(self.run_op("mapping", {"ownerMessageId": 10}), {})
        self.assertTrue(self.save(10, 20)["ok"])
        self.assertTrue(self.save(10, 20)["ok"])
        self.assertFalse(self.save(10, 20, peerId=302)["ok"])
        pairs = [dict(ownerMessageId=11, peerMsgId=21), dict(ownerMessageId=10, peerMsgId=22)]
        self.assertFalse(self.save(11, 20, mappings=pairs)["ok"])
        self.assertEqual(self.run_op("mapping", {"ownerMessageId": 11}), {})
        self.assertEqual(self.run_op("mapping", {"ownerMessageId": 10}), dict(peerId=PEER, peerMsgId=20))

    def test_recent_is_paged_excludes_blocked_and_does_not_regress(self):
        self.save(40, 50, name="John", username="@john")
        self.save(41, 51, at=999)
        self.save(42, 48)
        self.store.cache_peer_profile(OWNER, PEER, dict(full_name="John", username="john", bio="private"))
        for i in range(9):
            self.save(60 + i, 90 + i, peerId=401 + i, at=990 - i)
        self.store.set_peer_status(OWNER, 402, "blocked", "manual_ban")
        result = self.run_op("chats", {"page": 0})
        self.assertTrue(result["more"])
        self.assertEqual(len(result["items"]), 8)
        self.assertNotIn("private", json.dumps(result))
        self.assertNotIn(402, [r["peerId"] for r in result["items"]])
        self.assertEqual(result["items"][0], dict(peerId=PEER, status="unknown", name="John", username="john",
                                                 preview="msg 50", at=1000))
        last = self.run_op("chats", {"page": 1})
        self.assertFalse(last["more"])
        self.assertEqual(len(last["items"]), 1)

    def test_entry_scope_old_restores_and_no_raw_archive(self):
        for entry in [self.entry(102), self.entry(connection="business"), 123456]:
            self.assertEqual(self.run_op("entry", dict(entryId=entry)), {"ok": False})
        entry = self.entry()
        self.save(10, 20, recent=False)
        self.store.save_relay_mapping(11, PEER, 21, owner_user_id=OWNER, bot_id=202)
        self.assertEqual(self.run_op("entry", dict(entryId=entry)),
                         dict(ok=True, peerId=PEER, deleted=True, messageIds=[21], name="sender",
                              reason="ad", revision=0))
        self.assertEqual(self.run_op("entry", dict(entryId=self.entry(deleted=False)))["messageIds"], [])

    def test_no_actor_overrides_invalid_ids_or_unknown_ops(self):
        for peer in (True, OWNER, BOT, 0, -1, 12.5, 2**52, "301", None):
            with self.assertRaises(ValueError):
                self.run_op("lookup", {"peerId": peer})
        for op, data in [
            ("status", {"ownerId": 102}), ("save", {}), ("decide", dict(peerId=PEER, decision="reply", updateId=1)),
            ("entry", dict(entryId=1, actorId=102)), ("chats", dict(page=-1)), ("welcome", {"updateId": False}),
            ("other", {}), ("status", None),
        ]:
            with self.assertRaises(ValueError):
                self.run_op(op, data)
        self.relay.bot_info["id"] += 1
        with self.assertRaises(ValueError):
            self.run_op("status", {})

    def test_ledger_isolation(self):
        with self.assertRaises(ValueError):
            CloudSync(self.relay, self.store.db_path)
        self.sync.close()
        self.relay.bot_info["id"] += 1
        with self.assertRaises(ValueError):
            CloudSync(self.relay, self.ledger)
