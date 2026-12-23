"""Authenticated cloud relay's policy/data adapter. Never makes Telegram API calls.

Use the existing process's Store: the production SQLite database runs in
EXCLUSIVE mode. Only a separate, bot-bound operation ledger is opened here.
The transport verifies bot and owner identity before calling this adapter.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import threading
import time

from relay import RELAY_CONNECTION_ID, RelayBotService

_APP_ID = 0x4D4D5359
_WEEK = 7 * 86400
_PAGE = 8


def _id(value, minimum=1):
    if type(value) is not int or not minimum <= value < 2**52:
        raise ValueError("invalid identifier")
    return value


def _fields(data, required=(), optional=()):
    if type(data) is not dict or not data.keys() >= set(required) or data.keys() - set(required) - set(optional):
        raise ValueError("invalid fields")


def _label(value, limit):
    return " ".join(str(value or "").split())[:limit]


class CloudSync:
    def __init__(self, service: RelayBotService, path: Path | str):
        self.service = service
        self.store = service.adblock.store
        self.owner = _id(service.owner_user_id)
        self.bot = _id(service._bot_id())
        self.scope = dict(owner_user_id=self.owner, bot_id=self.bot)
        self._lock = threading.Lock()
        path = Path(path)
        if path.is_symlink() or path.resolve() == Path(self.store.db_path).resolve():
            raise ValueError("unsafe ledger path")
        if not path.exists():
            os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        if not path.is_file() or path.stat().st_nlink != 1:
            raise ValueError("invalid ledger file")
        self.db = db = sqlite3.connect(path, timeout=2, check_same_thread=False)
        try:
            with db:
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("BEGIN IMMEDIATE")
                app = db.execute("PRAGMA application_id").fetchone()[0]
                if app == 0 and not db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone():
                    db.execute(f"PRAGMA application_id={_APP_ID}")
                    db.execute("CREATE TABLE binding(bot INTEGER,owner INTEGER)")
                    db.execute("INSERT INTO binding VALUES(?,?)", (self.bot, self.owner))
                    db.execute("""CREATE TABLE receipts(
                        seq INTEGER PRIMARY KEY, peer INTEGER NOT NULL, digest BLOB NOT NULL,
                        created INTEGER NOT NULL, revision INTEGER)""")
                    db.execute("CREATE INDEX by_peer ON receipts(peer,seq)")
                    db.execute("CREATE INDEX expiry ON receipts(created)")
                elif app != _APP_ID:
                    raise ValueError("not a cloud sync ledger")
                if db.execute("SELECT bot,owner FROM binding").fetchall() != [(self.bot, self.owner)]:
                    raise ValueError("wrong ledger binding")
        except BaseException:
            db.close()
            raise

    def close(self):
        with self._lock:
            self.db.close()

    def _peer(self, peer):
        if _id(peer) in (self.owner, self.bot):
            raise ValueError("expected private visitor")
        return peer

    def _state(self, peer):
        row = self.store.get_peer(self.owner, peer)
        status = row["status"]
        if status not in ("trusted", "blocked", "unknown"):
            raise ValueError("unknown peer status")
        return dict(status=status, revision=row["status_rev"], action="block" if status == "blocked" else "allow")

    def _reserve(self, peer, seq, payload, *, eligible=True):
        """Return new/duplicate/conflict. An interrupted operation is never reapplied.

        The intent is durable before the Store commit. A crash in either DB's
        commit leaves an uncertain receipt. Require a fresh owner action then.
        """
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).digest()
        now = int(time.time())
        with self.db as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM receipts WHERE created<=?", (now - _WEEK,))
            if db.execute("SELECT 1 FROM receipts WHERE peer=? AND seq>? LIMIT 1", (peer, seq)).fetchone():
                return "conflict"
            row = db.execute("SELECT peer,digest,revision FROM receipts WHERE seq=?", (seq,)).fetchone()
            if row is not None:
                if row[0] != peer or row[1] != digest or row[2] is None:
                    return "conflict"
                if peer and row[2] != self._state(peer)["revision"]:
                    return "conflict"
                return "duplicate"
            if not eligible:
                return "conflict"
            db.execute("INSERT INTO receipts VALUES(?,?,?,?,NULL)", (seq, peer, digest, now))
            return "new"

    def _confirm(self, seq, revision):
        with self.db:
            self.db.execute("UPDATE receipts SET revision=? WHERE seq=?", (revision, seq))

    def _decide(self, payload):
        _fields(payload, ("peerId", "decision", "updateId"), ("expectedRevision",))
        peer = self._peer(payload["peerId"])
        seq = _id(payload["updateId"], 0)
        action = payload["decision"]
        manual = {"ban": ("blocked", "manual_ban"), "allow": ("trusted", "manual_allow"),
                  "reset": ("unknown", "btn_reset")}
        if action not in (*manual, "reply"):
            raise ValueError("invalid decision")
        expected = None
        if "expectedRevision" in payload or action == "reply":
            expected = _id(payload.get("expectedRevision"), 0)
        # Store's RLock spans the revision check and write. Never wait for the
        # classifier here: a manual decision should supersede an in-flight one.
        state = self._state(peer)
        eligible = (expected is None or expected == state["revision"]) and not (
            action == "reply" and state["status"] == "blocked")
        attempt = self._reserve(peer, seq, payload, eligible=eligible)
        if attempt == "new":
            if action == "reply":
                if not self.store.trust_after_reply(self.owner, peer, expected):
                    return dict(self._state(peer), ok=False)
            else:
                self.store.set_peer_status(self.owner, peer, *manual[action])
            state = self._state(peer)
            self._confirm(seq, state["revision"])
        return dict(state, ok=attempt != "conflict")

    def _welcome(self, payload):
        ok = True
        if payload:
            _fields(payload, ("text", "updateId"))
            seq = _id(payload["updateId"], 0)
            text = payload["text"]
            if type(text) is not str or len(text) > 4096:
                raise ValueError("invalid welcome")
            value = text.strip()[:1000]
            if value == "-":
                value = ""
            attempt = self._reserve(0, seq, payload)
            if attempt == "new":
                self.store.set_kv(self.service._welcome_kv_key(), value)
                if not value and self.service.legacy_kv_fallback:
                    self.store.set_kv("relay_welcome", "")
                self._confirm(seq, 0)
            ok = attempt != "conflict" and self.service._get_welcome_text() == (value or self.service.default_welcome)
        return dict(ok=ok, text=self.service._get_welcome_text())

    def _save(self, p):
        _fields(p, ("peerId", "mappings", "at", "preview"), ("recent", "name", "username"))
        peer, ts = self._peer(p["peerId"]), _id(p["at"], 0)
        if ts > int(time.time()) + 300 or type(p["preview"]) is not str or type(p.get("recent", True)) is not bool:
            raise ValueError("invalid contact data")
        if not isinstance(p["mappings"], list) or not 1 <= len(p["mappings"]) <= 100:
            raise ValueError("invalid mapping count")
        # Reject collisions across the entire batch before writing any rows.
        new = {}
        last = 0
        for pair in p["mappings"]:
            _fields(pair, ("ownerMessageId", "peerMsgId"))
            owner_mid, mid = _id(pair["ownerMessageId"]), _id(pair["peerMsgId"])
            prior = self.store.get_relay_mapping(owner_mid, **self.scope)
            if prior and (prior["peer_id"], prior["peer_msg_id"]) != (peer, mid):
                return {"ok": False}
            if not prior and new.setdefault(owner_mid, mid) != mid:
                return {"ok": False}
            last = max(last, mid)
        for owner_mid, mid in new.items():
            self.store.save_relay_mapping(owner_mid, peer, mid, **self.scope)
        if p.get("recent", True):
            previous = self.store._conn.execute(
                "SELECT last_msg_at,last_msg_id FROM relay_recent_peers WHERE bot_id=? AND owner_user_id=? AND peer_id=?",
                (self.bot, self.owner, peer),
            ).fetchone()
            if not previous or (ts, last) > tuple(previous):
                self.store.upsert_relay_recent_peer(peer, **self.scope, last_msg_id=last,
                                                    last_msg_at=ts, last_preview=p["preview"])
            if p.get("name") and not self.store.get_peer(self.owner, peer)["profile"]:
                profile = {"full_name": _label(p["name"], 160), "username": _label(p.get("username"), 64), "bio": ""}
                # Display-only fallback. A real profile must still be fetched on the next review.
                self.store.cache_peer_profile(self.owner, peer, profile, age_sec=21601)
        return {"ok": True}

    def _entry(self, entry_id):
        row = self.store.get_recycle_entry(_id(entry_id))
        if not row or row["owner_user_id"] != self.owner or row["connection_id"] != RELAY_CONNECTION_ID:
            return {"ok": False}
        peer = self._peer(row["peer_id"])
        ids = []
        if row["deleted"]:
            # Legacy re-send tracking lived in memory, but a successful restore
            # also saved an owner-message mapping. Never send known copies again.
            sent = {r[0] for r in self.store._conn.execute(
                "SELECT peer_msg_id FROM relay_messages WHERE bot_id=? AND owner_user_id=? AND peer_id=?",
                (self.bot, self.owner, peer))}
            ids = [mid for mid in dict.fromkeys(row["deleted_msg_ids"]) if _id(mid) not in sent]
        return dict(ok=True, peerId=peer, deleted=bool(row["deleted"]), messageIds=ids,
                    name=_label(row["peer_name"], 160), reason=_label(row["reason"], 400),
                    revision=self._state(peer)["revision"])

    def handle(self, op, payload):
        if type(payload) is not dict:
            raise ValueError("expected payload object")
        with self._lock, self.store._lock:
            if (self.service.owner_user_id, self.service._bot_id()) != (self.owner, self.bot):
                raise ValueError("binding changed")
            if op == "status":
                _fields(payload)
                app = self.service.adblock
                ai = bool(self.store.get_user_api_config(self.owner) or app._shares_admin_key(self.owner)
                          or not app._is_byok_only(self.owner))
                return dict(ok=True, ai=ai, autoBan=app._is_auto_ban_enabled(self.owner),
                            keywords=len(app._get_user_keywords(self.owner)), coldLimit=app.cold_start_max_messages,
                            welcome=self.service._get_welcome_text(), **self.store.stats(self.owner))
            if op == "lookup":
                _fields(payload, ("peerId",))
                return dict(ok=True, **self._state(self._peer(payload["peerId"])))
            if op == "decide":
                return self._decide(payload)
            if op == "welcome":
                return self._welcome(payload)
            if op == "mapping":
                _fields(payload, ("ownerMessageId",))
                row = self.store.get_relay_mapping(_id(payload["ownerMessageId"]), **self.scope)
                return {"peerId": self._peer(row["peer_id"]), "peerMsgId": _id(row["peer_msg_id"])} if row else {}
            if op == "save":
                return self._save(payload)
            if op == "entry":
                _fields(payload, ("entryId",))
                return self._entry(payload["entryId"])
            if op == "chats":
                _fields(payload, ("page",))
                offset = _id(payload["page"], 0) * _PAGE
                rows, total = self.store.list_relay_recent_peers(**self.scope, offset=offset, limit=_PAGE)
                items = []
                for row in rows:
                    profile = row["profile"] or {}
                    peer = self._peer(row["peer_id"])
                    items.append(dict(peerId=peer, status=row["status"],
                                      name=_label(profile.get("full_name"), 160) or str(peer),
                                      username=_label(profile.get("username"), 64).lstrip("@"),
                                      preview=_label(row["last_preview"], 240), at=row["last_msg_at"]))
                return dict(items=items, more=offset + len(rows) < total)
            raise ValueError("unsupported operation")
