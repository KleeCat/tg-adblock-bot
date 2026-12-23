"""Verify the polling boundary and cloud ownership with no Telegram requests."""
import os
import threading
from unittest.mock import Mock, patch

import cloud_backend
from relay import RelayBotConfig, RelayManager
from test_regressions import Base, OWNER, FakeRelayTG

BOT, GUEST = 12345678, 29711


class BackendTests(Base):
    def setUp(self):
        super().setUp()
        self.sync, self.review = Mock(), Mock()
        self.sync.handle.return_value = {"ok": True}
        self.review.result.return_value = {"pending": True}

    def call(self, actor, op, data, bot=BOT):
        return cloud_backend.dispatch(dict(actorId=actor, botId=bot, op=op, payload=data),
                                      BOT, OWNER, self.review, self.sync)

    def test_private_identity_and_visitor_scope(self):
        data = {"peerId": GUEST}
        for actor in (BOT, True, None, -1, GUEST + 1):
            with self.assertRaises(PermissionError):
                self.call(actor, "review", data)
        for op in ("status", "fence", "mapping", "save", "chats", "entry", "decide", "welcome"):
            with self.assertRaises(PermissionError):
                self.call(GUEST, op, data)
        with self.assertRaises(PermissionError):
            self.call(OWNER, "status", {}, BOT+1)
        self.sync.handle.assert_not_called()
        self.review.submit.assert_not_called()

    def test_visitor_can_only_read_own_review_and_welcome(self):
        self.assertEqual(self.call(GUEST, "result", {"peerId": GUEST}), {"pending": True})
        self.assertTrue(self.call(GUEST, "welcome", {})["ok"])
        self.assertTrue(self.call(GUEST, "lookup", {"peerId": GUEST})["ok"])
        with self.assertRaises(PermissionError):
            self.call(GUEST, "lookup", {"peerId": GUEST + 1})
        with self.assertRaises(PermissionError):
            self.call(OWNER, "review", {"peerId": GUEST})

    def test_owner_offset_fence(self):
        self.sync.service._offset_kv_key.return_value = "private-offset"
        self.sync.service.adblock.store.get_kv.return_value = "912"
        self.assertEqual(self.call(OWNER, "fence", {}), {"ok": True, "nextUpdate": 912})
        self.sync.service.adblock.store.get_kv.assert_called_once_with("private-offset")

    def test_mixed_cloud_and_polling_bindings(self):
        manager = RelayManager(self.svc, client_factory=lambda _: FakeRelayTG())
        started = threading.Event()
        other = threading.Event()
        stop = threading.Event()
        config = RelayBotConfig(token="synthetic", owner_user_id=OWNER)

        def cloud(service, bot, stopping):
            if bot == BOT:
                started.set()
            stop.wait(3)

        def polling(*args, **kwargs):
            other.set()
            stop.wait(3)

        with patch.dict(os.environ, RELAY_SERVERLESS_BOT_ID=str(BOT)), \
                patch.object(cloud_backend, "run_backend", side_effect=cloud) as server, \
                patch("relay.run_relay_loop", side_effect=polling) as old:
            try:
                self.assertFalse(manager.start_bot(config, source="db", bot_id=BOT)[0])
                self.assertTrue(manager.start_bot(config, source="env", bot_id=BOT)[0])
                self.assertTrue(started.wait(2))
                old.assert_not_called()
                self.assertEqual(manager.get_bot_entry(BOT)["source"], "env")
                self.assertTrue(manager.start_bot(config, source="env", bot_id=BOT + 1)[0])
                self.assertTrue(other.wait(2))
                server.assert_called_once()
                old.assert_called_once()
            finally:
                stop.set()
                manager.stop_all()
