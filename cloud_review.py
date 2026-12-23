"""Production review adapter. Telegram Serverless alone owns delivery and management."""
from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path
import sqlite3
import threading
import time

from detector import build_snippet, content_fingerprint, extract_signals, is_service_message
from dispatch import KeyedSerialExecutor
from relay import RelayBotService, _BurstItem, _MAX_BURST_MESSAGES, _MAX_BURST_WAIT_MULT

_LOG = logging.getLogger("tg-adblock")
_WEEK = 7 * 86400
_APP_ID = 0x43525631
_MAX_PENDING = 128


def _number(v, minimum=1):
    if type(v) is not int or not minimum <= v < 2**52:
        raise ValueError("invalid Telegram id")
    return v


def _state(peer, action):
    return dict(action=action, status=peer["status"], revision=int(peer["status_rev"]))


class _ReviewOnly:
    """Share the original quota, rules, peer lock and Store, never send from the local bot."""

    def __init__(self, adblock):
        self._adblock = adblock

    def __getattr__(self, name):
        if name in ("_notify_byok_required", "_notify_byok_runtime_error", "notify_reviews_skipped"):
            return lambda *args, **kwargs: None
        if name == "tg":
            raise AttributeError(name)
        return getattr(self._adblock, name)


class _Media:
    def __init__(self, tg):
        self._tg = tg

    def get_chat(self, peer_id):
        return self._tg.get_chat(peer_id)

    def download_file_bytes(self, file_id):
        return self._tg.download_file_bytes(file_id)


class _Detector(RelayBotService):
    """Reuse the polling bot's complete batch classifier, substituting verdicts for its I/O."""

    def __init__(self, service):
        super().__init__(_ReviewOnly(service.adblock), _Media(service.relay_tg),
                         owner_user_id=service.owner_user_id, burst_window_sec=service.burst_window_sec)
        self.bot_info = dict(service.bot_info)
        self._current = threading.local()

    def _verdict(self, peer_id, action, entry_id=None, reason=""):
        peer = self.adblock.store.get_peer(self.owner_user_id, peer_id)
        if action != "block" and peer["status"] == "blocked":
            self._current.verdict = _state(peer, "ignore")
            return
        verdict = _state(peer, action)
        if entry_id is not None:
            verdict["entryId"] = entry_id
            verdict["reason"] = str(reason or "")[:350]
        self._current.verdict = verdict

    def _forward_batch_to_owner(self, peer_id, items, **kwargs):
        self._verdict(peer_id, "allow")

    def _notify_recycle_card(self, entry_id, verdict, signals, content, peer_id, **kwargs):
        self._verdict(peer_id, "block", entry_id, verdict.reason_zh)

    def _notify_suspicious_card(self, entry_id, verdict, signals, content, peer_id, msg_id):
        self._verdict(peer_id, "alert", entry_id, verdict.reason_zh)

    def _clear_active_peer_if_matches(self, peer_id):
        # Cloud handles the active conversation when it processes the verdict.
        return False

    def _classify_with_fallback(self, peer_id, signals, recent_context):
        verdict = super()._classify_with_fallback(peer_id, signals, recent_context)
        if verdict is None:
            raise _ReviewUnavailable
        return verdict

    def review(self, peer_id, items):
        self._current.verdict = None
        with self._burst_lock:
            self._waiting_batches[id(items)] = (peer_id, items)
        try:
            self._process_stranger_batch(peer_id, items)
            if self._current.verdict is not None:
                return self._current.verdict
            # The peer was blocked during review or the pending batch was appended
            # to the previous automatic spam decision.
            peer = self.adblock.store.get_peer(self.owner_user_id, peer_id)
            return _state(peer, "ignore" if peer["status"] == "blocked" else "hold")
        finally:
            self._claim_batch(items)
            del self._current.verdict


class _ReviewUnavailable(Exception):
    pass


class CloudReview:
    """Durable receipts, bounded in-memory bursts. An interrupted review is held, never rebilled."""

    def __init__(self, service, path):
        self.owner = _number(service.owner_user_id)
        self.bot = _number(service.bot_info.get("id"))
        self._service = _Detector(service)
        self._store = service.adblock.store
        self._cv = threading.Condition()
        self._pending = {}
        self._outstanding = 0
        self._closing = False
        self._lanes = KeyedSerialExecutor(6, "cloud-review")
        path = Path(path)
        if path.is_symlink():
            raise ValueError("unsafe receipt database")
        if not path.exists():
            os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        if not path.is_file() or path.stat().st_nlink != 1 or path.resolve() == Path(self._store.db_path).resolve():
            raise ValueError("expected a private receipt database")
        self._db = sqlite3.connect(str(path), check_same_thread=False, timeout=1.0)
        self._db.row_factory = sqlite3.Row
        try:
            with self._db as db:
                db.execute("BEGIN EXCLUSIVE")
                app = db.execute("PRAGMA application_id").fetchone()[0]
                if app == 0 and not db.execute("SELECT 1 FROM sqlite_master").fetchone():
                    db.execute(f"PRAGMA application_id={_APP_ID}")
                    db.execute("CREATE TABLE target(bot INTEGER,owner INTEGER)")
                    db.execute("INSERT INTO target VALUES(?,?)", (self.bot, self.owner))
                    db.execute("""CREATE TABLE receipts(
                        seq INTEGER PRIMARY KEY,peer INTEGER,mid INTEGER,digest BLOB,
                        visible TEXT,created INTEGER,decision TEXT)""")
                    db.execute("CREATE INDEX recent ON receipts(peer,mid,seq DESC)")
                    db.execute("CREATE INDEX age ON receipts(created)")
                elif app != _APP_ID or not db.execute(
                    "SELECT 1 FROM target WHERE bot=? AND owner=?", (self.bot, self.owner)
                ).fetchone():
                    raise ValueError("receipt identity mismatch")
                # Unknown after restart: do not bill or auto-deliver a second time.
                for row in db.execute("SELECT peer,mid,seq FROM receipts WHERE decision IS NULL").fetchall():
                    held = self._hold(row["peer"], [row["mid"]])
                    db.execute("UPDATE receipts SET decision=? WHERE seq=?", (json.dumps(held), row["seq"]))
            self._scheduler = threading.Thread(target=self._schedule, name="cloud-bursts", daemon=True)
            self._scheduler.start()
        except BaseException:
            self._db.close()
            raise

    def _ids(self, payload):
        if type(payload) is not dict:
            raise ValueError("expected object")
        peer, seq = _number(payload.get("peerId")), _number(payload.get("updateId"), 0)
        if peer in (self.owner, self.bot):
            raise ValueError("expected visitor")
        return peer, seq

    def _peer(self, peer):
        return self._store.get_peer(self.owner, peer)

    def _hold(self, peer, mids, summary=""):
        state = self._peer(peer)
        if state["status"] == "blocked":
            return _state(state, "ignore")
        profile = state["profile"] or {}
        reason = "审核结果未确认，请人工复核"
        entry = self._store.add_recycle_entry(
            owner_user_id=self.owner, connection_id="relay", peer_id=peer,
            peer_name=profile.get("full_name") or str(peer), peer_username=profile.get("username"),
            peer_bio=profile.get("bio"), verdict="suspicious", category="review_unavailable",
            confidence=0.0, reason=reason, deleted=True, deleted_msg_ids=mids,
            content_summary=summary or "待核对消息编号 " + ", ".join(map(str, mids)),
        )
        return dict(_state(state, "hold"), entryId=entry, leader=True, reason=reason)

    def submit(self, payload):
        peer, seq = self._ids(payload)
        msg = payload.get("message")
        edited = payload.get("edited", False)
        if type(msg) is not dict or type(edited) is not bool:
            raise ValueError("expected message")
        mid = _number(msg.get("message_id"))
        sender, chat = msg.get("from"), msg.get("chat")
        if (not isinstance(sender, dict) or not isinstance(chat, dict)
                or _number(sender.get("id")) != peer or sender.get("is_bot")
                or _number(chat.get("id")) != peer or chat.get("type") != "private"):
            raise ValueError("wrong chat")
        raw = json.dumps([edited, msg], sort_keys=True, allow_nan=False, ensure_ascii=False).encode()
        if len(raw) > 256 * 1024:
            raise ValueError("oversize update")
        digest, visible = hashlib.sha256(raw).digest(), content_fingerprint(msg)
        with self._cv, self._db as db:
            if self._closing:
                raise RuntimeError("review is closing")
            now = int(time.time())
            db.execute("DELETE FROM receipts WHERE created<=?", (now - _WEEK,))
            prev = db.execute("SELECT * FROM receipts WHERE seq=?", (seq,)).fetchone()
            if prev:
                if prev["peer"] != peer or prev["digest"] != digest:
                    raise ValueError("update id reused")
                return self._read(prev)
            state = self._peer(peer)
            prior = db.execute(
                "SELECT * FROM receipts WHERE peer=? AND mid=? ORDER BY seq DESC LIMIT 1", (peer, mid)
            ).fetchone()
            immediate = None
            if (is_service_message(msg) or state["status"] == "blocked"
                    or prior and (prior["seq"] > seq or prior["visible"] == visible)):
                immediate = "ignore"
            elif state["status"] == "trusted":
                immediate = "allow"
            elif self._outstanding >= _MAX_PENDING:
                immediate = "hold"
            decision = _state(state, immediate) if immediate else None
            if immediate == "hold":
                decision = self._hold(peer, [mid])
            db.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?,?)",
                       (seq, peer, mid, digest, visible, now, json.dumps(decision) if decision else None))
            if decision:
                if immediate in ("allow", "hold"):
                    self._supersede(peer, mid, seq)
                return decision

            self._supersede(peer, mid, seq)
            started = time.monotonic()
            window = self._service.burst_window_sec
            if peer not in self._pending:
                self._pending[peer] = (started, started, {})
            first, _, batch = self._pending[peer]
            replaced = batch.get(mid)
            if replaced:
                # Only the newest edit gets a delivery receipt. Preserve the
                # original's cold-start increment when it was never reviewed.
                edited = replaced[1].is_edited
            else:
                self._outstanding += 1
            batch[mid] = (seq, _BurstItem(msg, sender, mid, edited))
            deadline = min(started + window, first + window * _MAX_BURST_WAIT_MULT)
            if len(batch) >= _MAX_BURST_MESSAGES or len(batch) == 1 and (
                    edited or state["incoming_count"] >= self._service.adblock.cold_start_max_messages):
                deadline = started
            self._pending[peer] = (first, deadline, batch)
            if deadline <= started:
                self._dispatch(peer)
            self._cv.notify()
            return {"pending": True}

    def _supersede(self, peer, mid, seq):
        # A running review may still create a ban and a recycle entry. Its card
        # must remain recoverable even if the visitor edits the message meanwhile.
        pending = self._pending.get(peer)
        replaced = pending[2].get(mid) if pending else None
        # Both allow and alert cause Telegram to forward the message by ID.
        # If an edited message owned the warning, let another member show it.
        leader = self._db.execute("""
            SELECT json_extract(decision,'$.entryId') FROM receipts
            WHERE peer=? AND mid=? AND seq<? AND json_extract(decision,'$.action')='alert'
            AND json_extract(decision,'$.leader')=1 ORDER BY seq DESC LIMIT 1
        """, (peer, mid, seq)).fetchone()
        self._db.execute("""UPDATE receipts SET decision='{"action":"ignore"}'
                         WHERE peer=? AND mid=? AND seq<? AND (
                           (decision IS NULL AND seq=?) OR json_extract(decision,'$.action') IN ('allow','alert'))""",
                         (peer, mid, seq, replaced[0] if replaced else None))
        if leader:
            self._db.execute("""
                UPDATE receipts SET decision=json_set(decision,'$.leader',json('true'))
                WHERE seq=(SELECT max(seq) FROM receipts WHERE peer=?
                           AND json_extract(decision,'$.action')='alert'
                           AND json_extract(decision,'$.entryId')=?)
            """, (peer, leader[0]))

    def result(self, payload):
        peer, seq = self._ids(payload)
        with self._cv, self._db:
            row = self._db.execute("SELECT * FROM receipts WHERE seq=? AND peer=?", (seq, peer)).fetchone()
            return self._read(row) if row else {"pending": True}

    def _read(self, row):
        if row["decision"] is None:
            return {"pending": True}
        result = json.loads(row["decision"])
        current = self._peer(row["peer"])
        if result.get("action") == "ignore":
            return _state(current, "ignore")
        if not result or time.time() - row["created"] >= _WEEK:
            return _state(current, "ignore")
        if result["revision"] != current["status_rev"] or result["status"] != current["status"]:
            if current["status"] == "blocked":
                return _state(current, "ignore")
            if current["status"] == "trusted" and result["action"] in ("allow", "alert"):
                return _state(current, "allow")
            if result.get("entryId") and result["action"] in ("block", "hold"):
                return dict(result, **_state(current, "hold"))
            held = self._hold(row["peer"], [row["mid"]])
            self._db.execute("UPDATE receipts SET decision=? WHERE seq=?", (json.dumps(held), row["seq"]))
            return held
        return result

    def _dispatch(self, peer):
        _, _, batch = self._pending.pop(peer)
        self._lanes.submit(peer, self._review, peer, list(batch.values()))

    def _schedule(self):
        with self._cv:
            while self._pending or not self._closing:
                if not self._pending:
                    self._cv.wait()
                    continue
                peer = min(self._pending, key=lambda p: self._pending[p][1])
                wait = self._pending[peer][1] - time.monotonic()
                if wait > 0 and not self._closing:
                    self._cv.wait(wait)
                    continue
                self._dispatch(peer)

    def _review(self, peer, batch):
        result = {}
        try:
            # Only start a chargeable review after the receipt transaction commits.
            with self._cv:
                batch_to_review = [(seq, it) for seq, it in batch if self._db.execute(
                    "SELECT 1 FROM receipts WHERE seq=? AND decision IS NULL", (seq,)
                ).fetchone()]
            if not batch_to_review:
                return
            result = self._service.review(peer, [item for _, item in batch_to_review])
        except _ReviewUnavailable:
            pass
        except Exception as exc:
            _LOG.error("Cloud batch failed (%s)", type(exc).__name__)
        finally:
            with self._cv, self._db as db:
                self._outstanding -= len(batch)
                batch = [(seq, it) for seq, it in batch if db.execute(
                    "SELECT 1 FROM receipts WHERE seq=? AND decision IS NULL", (seq,)
                ).fetchone()]
                if batch and result.get("action", "hold") == "hold":
                    try:
                        summary = "\n".join(build_snippet(extract_signals(it.msg, {}))[:1000] for _, it in batch)
                    except Exception:
                        summary = ""
                    result = self._hold(peer, [it.msg_id for _, it in batch], summary)
                # Pick the last surviving member, after discarding stale edits.
                leader_assigned = False
                for seq, _ in reversed(batch):
                    out = dict(result)
                    if out.get("action") in ("allow", "alert") and db.execute(
                        """SELECT 1 FROM receipts AS old JOIN receipts AS new
                           ON new.peer=old.peer AND new.mid=old.mid AND new.seq>old.seq
                           WHERE old.seq=? AND new.visible!=old.visible""", (seq,)
                    ).fetchone():
                        out = {"action": "ignore"}
                    if "entryId" in out:
                        out["leader"] = not leader_assigned
                        leader_assigned = True
                    db.execute("UPDATE receipts SET decision=? WHERE seq=? AND decision IS NULL",
                               (json.dumps(out), seq))

    def close(self):
        with self._cv:
            if self._closing:
                return
            self._closing = True
            self._cv.notify_all()
        self._scheduler.join()
        self._lanes.shutdown()
        self._db.close()
