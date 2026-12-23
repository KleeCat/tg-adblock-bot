"""Synthetic relay interleavings for burst, edit, manual-ban and shutdown paths."""
from __future__ import annotations

import threading
from unittest.mock import patch

import test_regressions as fixtures
from relay import RelayBotService, _BurstItem


class RelayHandoverTests(fixtures.Base):
    msg = staticmethod(fixtures.RelayTests.msg)

    def setUp(self) -> None:
        super().setUp()
        self.bot = fixtures.FakeRelayTG()
        self.relay = RelayBotService(self.svc, self.bot, owner_user_id=fixtures.OWNER)
        self.relay.bot_info = self.bot.get_me()

    def tearDown(self) -> None:
        self.relay.cancel_pending_bursts()
        self.assertTrue(self.relay.wait_idle(5))
        super().tearDown()

    def forwarded(self) -> list[int]:
        return [m["orig_message_id"] for m in self.bot.forwarded_messages]

    def test_late_cleanup_cannot_cancel_the_replacement_batch(self) -> None:
        msg = self.msg(1001, 1, "请问价格")
        original = [_BurstItem(msg, msg["from"], 1, False)]
        self.relay._waiting_batches[id(original)] = (1001, original)
        process = self.relay._process_stranger_batch

        def finish_previous_worker(*args, **kwargs):
            # Old worker missed its claim. Its finally runs just as the flush worker registers.
            self.relay._claim_batch(original)
            return process(*args, **kwargs)

        with patch.object(self.relay, "_process_stranger_batch", side_effect=finish_previous_worker):
            self.assertTrue(self.relay.flush_pending_bursts())
        self.assertEqual(self.forwarded(), [1])
        self.assertEqual(self.relay._waiting_batches, {})

    def test_manual_ban_during_review_suppresses_message_and_active_peer(self) -> None:
        self.clf.during = lambda: self.store.set_peer_status(fixtures.OWNER, 1002, "blocked", "manual_ban")
        self.relay.handle_message(self.msg(1002, 1, "请问价格"))
        self.assertEqual(self.status(1002), "blocked")
        self.assertEqual(self.forwarded(), [])
        self.assertIsNone(self.relay._get_active_peer_id())

    def test_edit_of_second_reviewed_message_after_window_is_still_reviewed(self) -> None:
        self.relay.burst_window_sec = 5.0
        self.svc.cold_start_max_messages = 2
        for mid in (1, 2):
            self.relay.handle_message(self.msg(1003, mid, f"请问价格{mid}"))
        burst = self.relay._pending_bursts[1003]
        assert burst.timer is not None
        burst.timer.cancel()
        self.relay._on_burst_timer(1003, burst.generation)
        self.assertEqual(self.forwarded(), [1, 2])
        self.clf.verdict = fixtures.SPAM
        self.relay.handle_message(self.msg(1003, 2, "修改后的营销内容"), is_edited=True)
        self.assertEqual(self.status(1003), "blocked")
        self.assertEqual(self.forwarded(), [1, 2])
        self.assertEqual(self.store.get_peer(fixtures.OWNER, 1003)["incoming_count"], 2)

    def test_stop_takes_over_edit_even_if_its_worker_has_not_started(self) -> None:
        self.relay.handle_message(self.msg(1004, 1, "请问价格"))
        delayed = []
        start = threading.Thread.start

        def delay_edit(thread):
            if thread.name.startswith("rly-edit-"):
                delayed.append(thread)
            else:
                start(thread)

        with self.svc.review_locks.hold((fixtures.OWNER, 1004)):
            with patch.object(threading.Thread, "start", delay_edit):
                self.relay.handle_message(self.msg(1004, 1, "补充说明"), is_edited=True)
                self.assertTrue(self.relay.flush_pending_bursts())
                at_stop = self.forwarded()
        for thread in delayed:
            thread.run()
        self.assertEqual(at_stop, [1, 1])
        self.assertEqual(self.forwarded(), [1, 1])

    def test_stop_cannot_be_overtaken_by_queued_messages_of_the_same_peer(self) -> None:
        self.relay.burst_window_sec = 5.0
        self.relay.handle_message(self.msg(1005, 1, "第一条"))
        self.store.set_peer_status(fixtures.OWNER, 1005, "trusted", "manual_allow")
        paused, release, second_arrived = threading.Event(), threading.Event(), threading.Event()
        process = self.relay._safe_process_batch
        lookup = self.store.get_peer

        def delay_first(*args, **kwargs):
            paused.set()
            release.wait(5)
            return process(*args, **kwargs)

        def read_peer(*args, **kwargs):
            result = lookup(*args, **kwargs)
            second_arrived.set()
            return result

        with patch.object(self.relay, "_safe_process_batch", side_effect=delay_first):
            flush = threading.Thread(target=self.relay.flush_pending_bursts)
            flush.start()
            try:
                self.assertTrue(paused.wait(3))
                with patch.object(self.store, "get_peer", side_effect=read_peer):
                    second = threading.Thread(target=self.relay.handle_message, args=(self.msg(1005, 2, "第二条"),))
                    second.start()
                    self.assertTrue(second_arrived.wait(3))
                    second.join(0.2)
            finally:
                release.set()
                flush.join(5)
            second.join(5)
            self.assertFalse(flush.is_alive() or second.is_alive())
        self.assertEqual(self.forwarded(), [1, 2])
