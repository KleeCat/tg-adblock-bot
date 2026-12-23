"""SQLite storage for Telegram Business connections, trust state, cold-start window, and recycle bin."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

LIMIT_BYOK_ONLY = -1
MAX_CONTENT_SUMMARY_CHARS = 6000


class Store:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._relay_saves_since_prune: dict[tuple[int, int], int] = {}
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            # Prefer TRUNCATE + EXCLUSIVE so single-daemon SQLite works reliably
            # on both native filesystems and proot/overlayfs containers (where WAL -shm mmap raises EIO).
            self._conn.execute("PRAGMA locking_mode=EXCLUSIVE")
            self._conn.execute("PRAGMA journal_mode=TRUNCATE")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS kv (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS business_connections (
                    connection_id TEXT PRIMARY KEY,
                    owner_user_id INTEGER NOT NULL,
                    owner_chat_id INTEGER NOT NULL,
                    is_enabled INTEGER NOT NULL DEFAULT 1,
                    can_read INTEGER NOT NULL DEFAULT 0,
                    can_delete_all INTEGER NOT NULL DEFAULT 0,
                    rights_json TEXT NOT NULL DEFAULT '{}',
                    updated_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS peer_states (
                    owner_user_id INTEGER NOT NULL,
                    peer_id INTEGER NOT NULL,
                    status TEXT NOT NULL DEFAULT 'unknown', -- 'trusted' | 'blocked' | 'unknown'
                    trust_reason TEXT,
                    incoming_count INTEGER NOT NULL DEFAULT 0,
                    pending_msg_ids_json TEXT NOT NULL DEFAULT '[]',
                    recent_context_json TEXT NOT NULL DEFAULT '[]',
                    profile_json TEXT,
                    profile_cached_at INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL,
                    status_rev INTEGER NOT NULL DEFAULT 0, -- bumped by every status decision
                    last_incoming_at INTEGER NOT NULL DEFAULT 0, -- Telegram time of the peer's latest business message
                    PRIMARY KEY (owner_user_id, peer_id)
                );
                CREATE INDEX IF NOT EXISTS idx_peer_states_status
                    ON peer_states(owner_user_id, status, updated_at DESC);

                CREATE TABLE IF NOT EXISTS recycle_bin (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_user_id INTEGER NOT NULL,
                    connection_id TEXT NOT NULL,
                    peer_id INTEGER NOT NULL,
                    peer_name TEXT NOT NULL,
                    peer_username TEXT,
                    peer_bio TEXT,
                    verdict TEXT NOT NULL, -- 'spam' | 'suspicious'
                    category TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    reason TEXT NOT NULL,
                    deleted INTEGER NOT NULL DEFAULT 0,
                    deleted_msg_ids_json TEXT NOT NULL DEFAULT '[]',
                    content_summary TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_recycle_bin_owner_deleted
                    ON recycle_bin(owner_user_id, deleted);
                CREATE INDEX IF NOT EXISTS idx_recycle_bin_owner_peer
                    ON recycle_bin(owner_user_id, peer_id);

                CREATE TABLE IF NOT EXISTS allowed_users (
                    user_id INTEGER PRIMARY KEY,
                    display_name TEXT NOT NULL DEFAULT '',
                    username TEXT,
                    note TEXT NOT NULL DEFAULT '',
                    daily_llm_limit INTEGER NOT NULL DEFAULT 80,
                    share_admin_key INTEGER NOT NULL DEFAULT 0,
                    added_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS llm_daily_usage (
                    owner_user_id INTEGER NOT NULL,
                    day_key TEXT NOT NULL,
                    calls INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (owner_user_id, day_key)
                );

                CREATE TABLE IF NOT EXISTS byok_daily_usage (
                    owner_user_id INTEGER NOT NULL,
                    day_key TEXT NOT NULL,
                    calls INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (owner_user_id, day_key)
                );

                CREATE TABLE IF NOT EXISTS user_api_configs (
                    owner_user_id INTEGER PRIMARY KEY,
                    api_key TEXT NOT NULL,
                    base_url TEXT NOT NULL DEFAULT '',
                    model TEXT NOT NULL DEFAULT '',
                    reasoning_effort TEXT NOT NULL DEFAULT '',
                    updated_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS relay_messages (
                    bot_id INTEGER NOT NULL DEFAULT 0,
                    owner_user_id INTEGER NOT NULL DEFAULT 0,
                    owner_msg_id INTEGER NOT NULL,
                    peer_id INTEGER NOT NULL,
                    peer_msg_id INTEGER NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (bot_id, owner_user_id, owner_msg_id)
                );
                CREATE INDEX IF NOT EXISTS idx_relay_messages_created_at
                    ON relay_messages(created_at);

                CREATE TABLE IF NOT EXISTS relay_recent_peers (
                    bot_id INTEGER NOT NULL DEFAULT 0,
                    owner_user_id INTEGER NOT NULL DEFAULT 0,
                    peer_id INTEGER NOT NULL,
                    last_msg_id INTEGER NOT NULL DEFAULT 0,
                    last_preview TEXT NOT NULL DEFAULT '',
                    last_msg_at INTEGER NOT NULL,
                    PRIMARY KEY (bot_id, owner_user_id, peer_id)
                );
                CREATE INDEX IF NOT EXISTS idx_relay_recent_peers_order
                    ON relay_recent_peers(bot_id, owner_user_id, last_msg_at DESC);

                CREATE TABLE IF NOT EXISTS user_relay_bots (
                    bot_id INTEGER PRIMARY KEY,
                    owner_user_id INTEGER NOT NULL,
                    bot_token TEXT NOT NULL UNIQUE,
                    bot_username TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_user_relay_bots_owner
                    ON user_relay_bots(owner_user_id);
                """
            )
            cols = {
                str(r["name"])
                for r in self._conn.execute("PRAGMA table_info(user_api_configs)").fetchall()
            }
            if "reasoning_effort" not in cols:
                self._conn.execute(
                    "ALTER TABLE user_api_configs ADD COLUMN reasoning_effort TEXT NOT NULL DEFAULT ''"
                )
            ps_cols = {
                str(r["name"])
                for r in self._conn.execute("PRAGMA table_info(peer_states)").fetchall()
            }
            if "status_rev" not in ps_cols:
                self._conn.execute("ALTER TABLE peer_states ADD COLUMN status_rev INTEGER NOT NULL DEFAULT 0")
            if "last_incoming_at" not in ps_cols:
                self._conn.execute("ALTER TABLE peer_states ADD COLUMN last_incoming_at INTEGER NOT NULL DEFAULT 0")
            au_cols = {
                str(r["name"])
                for r in self._conn.execute("PRAGMA table_info(allowed_users)").fetchall()
            }
            if "share_admin_key" not in au_cols:
                self._conn.execute(
                    "ALTER TABLE allowed_users ADD COLUMN share_admin_key INTEGER NOT NULL DEFAULT 0"
                )
            rm_cols = {
                str(r["name"])
                for r in self._conn.execute("PRAGMA table_info(relay_messages)").fetchall()
            }
            if "bot_id" not in rm_cols or "owner_user_id" not in rm_cols:
                # One explicit transaction: a crash midway must leave the old table intact and retryable.
                self._conn.executescript(
                    """
                    BEGIN IMMEDIATE;
                    DROP TABLE IF EXISTS relay_messages_v2;
                    CREATE TABLE relay_messages_v2 (
                        bot_id INTEGER NOT NULL DEFAULT 0,
                        owner_user_id INTEGER NOT NULL DEFAULT 0,
                        owner_msg_id INTEGER NOT NULL,
                        peer_id INTEGER NOT NULL,
                        peer_msg_id INTEGER NOT NULL,
                        created_at INTEGER NOT NULL,
                        PRIMARY KEY (bot_id, owner_user_id, owner_msg_id)
                    );
                    INSERT INTO relay_messages_v2 (
                        bot_id, owner_user_id, owner_msg_id, peer_id, peer_msg_id, created_at
                    )
                    SELECT 0, 0, owner_msg_id, peer_id, peer_msg_id, created_at
                    FROM relay_messages;
                    DROP TABLE relay_messages;
                    ALTER TABLE relay_messages_v2 RENAME TO relay_messages;
                    CREATE INDEX IF NOT EXISTS idx_relay_messages_created_at
                        ON relay_messages(created_at);
                    COMMIT;
                    """
                )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def get_kv(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            row = self._conn.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
            return row["value"] if row else default

    def set_kv(self, key: str, value: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO kv(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )

    def upsert_connection(
        self,
        connection_id: str,
        owner_user_id: int,
        owner_chat_id: int,
        is_enabled: bool,
        rights: dict[str, Any] | None,
    ) -> None:
        rights = rights or {}
        can_read = 1 if rights.get("can_read_messages") else 0
        can_delete_all = 1 if rights.get("can_delete_all_messages") else 0
        now = int(time.time())
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO business_connections(
                    connection_id, owner_user_id, owner_chat_id, is_enabled,
                    can_read, can_delete_all, rights_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(connection_id) DO UPDATE SET
                    owner_user_id=excluded.owner_user_id,
                    owner_chat_id=excluded.owner_chat_id,
                    is_enabled=excluded.is_enabled,
                    can_read=excluded.can_read,
                    can_delete_all=excluded.can_delete_all,
                    rights_json=excluded.rights_json,
                    updated_at=excluded.updated_at
                """,
                (
                    connection_id,
                    owner_user_id,
                    owner_chat_id,
                    1 if is_enabled else 0,
                    can_read,
                    can_delete_all,
                    json.dumps(rights, ensure_ascii=False),
                    now,
                ),
            )

    def get_connection(self, connection_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM business_connections WHERE connection_id=?",
                (connection_id,),
            ).fetchone()
            return dict(row) if row else None

    def get_active_connections(self, owner_user_id: int | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if owner_user_id is not None:
                rows = self._conn.execute(
                    "SELECT * FROM business_connections WHERE owner_user_id=? ORDER BY updated_at DESC",
                    (owner_user_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM business_connections ORDER BY updated_at DESC"
                ).fetchall()
            return [dict(r) for r in rows]

    def get_known_owner_ids(self) -> set[int]:
        with self._lock:
            rows = self._conn.execute("SELECT DISTINCT owner_user_id FROM business_connections").fetchall()
            return {int(r["owner_user_id"]) for r in rows}

    def get_peer(self, owner_user_id: int, peer_id: int) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM peer_states WHERE owner_user_id=? AND peer_id=?",
                (owner_user_id, peer_id),
            ).fetchone()
            if not row:
                return {
                    "owner_user_id": owner_user_id,
                    "peer_id": peer_id,
                    "status": "unknown",
                    "status_rev": 0,
                    "last_incoming_at": 0,
                    "trust_reason": None,
                    "incoming_count": 0,
                    "pending_msg_ids": [],
                    "recent_context": [],
                    "profile": None,
                    "profile_cached_at": 0,
                }
            d = dict(row)
            d["pending_msg_ids"] = json.loads(d.pop("pending_msg_ids_json") or "[]")
            d["recent_context"] = json.loads(d.pop("recent_context_json") or "[]")
            d["profile"] = json.loads(d["profile_json"]) if d.get("profile_json") else None
            return d

    def set_peer_status(self, owner_user_id: int, peer_id: int, status: str, reason: str) -> None:
        """Record a status decision. Trusting or resetting a peer also forgets what was held against them."""
        now = int(time.time())
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO peer_states(
                    owner_user_id, peer_id, status, trust_reason, pending_msg_ids_json, updated_at, status_rev
                )
                VALUES (?, ?, ?, ?, '[]', ?, 1)
                ON CONFLICT(owner_user_id, peer_id) DO UPDATE SET
                    status=excluded.status,
                    trust_reason=excluded.trust_reason,
                    pending_msg_ids_json=CASE WHEN excluded.status='blocked' THEN peer_states.pending_msg_ids_json ELSE '[]' END,
                    recent_context_json=CASE WHEN excluded.status='unknown' THEN '[]' ELSE peer_states.recent_context_json END,
                    updated_at=excluded.updated_at,
                    status_rev=peer_states.status_rev + 1
                """,
                (owner_user_id, peer_id, status, reason, now),
            )

    def record_spam(
        self, owner_user_id: int, peer_id: int, expected_rev: int, *, ban: bool, **entry: Any
    ) -> int | None:
        """Archive a spam verdict and, with ban, block the peer, in one transaction: never a ban without its record.

        entry holds the remaining arguments of add_recycle_entry. Returns the entry id, or None (nothing written) if
        any status decision was made since expected_rev was read or the owner contacted this peer first."""
        now = int(time.time())
        with self._lock, self._conn:
            # Without a ban the row is only touched, which checks the same conditions.
            cur = self._conn.execute(
                """
                UPDATE peer_states
                SET status=CASE WHEN :ban THEN 'blocked' ELSE status END,
                    trust_reason=CASE WHEN :ban THEN 'auto_spam_ban' ELSE trust_reason END,
                    status_rev=status_rev + :ban,
                    updated_at=:now
                WHERE owner_user_id=:owner AND peer_id=:peer AND status='unknown' AND status_rev=:rev
                    AND COALESCE(trust_reason, '') <> 'owner_outreach'
                """,
                {"ban": int(ban), "now": now, "owner": owner_user_id, "peer": peer_id, "rev": int(expected_rev)},
            )
            if cur.rowcount <= 0:
                return None
            return self._insert_recycle_entry(owner_user_id=owner_user_id, peer_id=peer_id, verdict="spam", **entry)

    def note_incoming(self, owner_user_id: int, peer_id: int, sent_at: int) -> None:
        """Remember when a peer last wrote, to tell automatic answers from messages sent first.

        For trusted peers a time that is up to a minute old is good enough and saves most of the writes."""
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO peer_states(owner_user_id, peer_id, last_incoming_at, updated_at) VALUES (?, ?, ?, ?)
                ON CONFLICT(owner_user_id, peer_id) DO UPDATE SET last_incoming_at=excluded.last_incoming_at
                WHERE peer_states.last_incoming_at
                    < excluded.last_incoming_at - CASE WHEN peer_states.status='trusted' THEN 60 ELSE 0 END
                """,
                (owner_user_id, peer_id, int(sent_at), int(time.time())),
            )

    def mark_outreach(self, owner_user_id: int, peer_id: int) -> None:
        """The owner's side contacted this undecided peer first. Not a decision: still reviewed, but alerts only."""
        now = int(time.time())
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO peer_states(owner_user_id, peer_id, status, trust_reason, updated_at)
                VALUES (?, ?, 'unknown', 'owner_outreach', ?)
                ON CONFLICT(owner_user_id, peer_id) DO UPDATE SET
                    trust_reason='owner_outreach', updated_at=excluded.updated_at
                WHERE peer_states.status='unknown'
                """,
                (owner_user_id, peer_id, now),
            )

    def trust_after_reply(self, owner_user_id: int, peer_id: int, expected_rev: int) -> bool:
        """Whitelist a peer the owner answered, unless the owner decided otherwise while the reply was being sent."""
        with self._lock:
            peer = self.get_peer(owner_user_id, peer_id)
            if peer["status"] == "trusted":
                return True
            if int(peer["status_rev"]) != int(expected_rev) and peer["trust_reason"] != "auto_spam_ban":
                return False
            self.set_peer_status(owner_user_id, peer_id, "trusted", "owner_replied")
            return True

    def record_incoming_cold_message(
        self,
        owner_user_id: int,
        peer_id: int,
        message_id: int,
        snippet: str,
        max_window: int = 8,
        *,
        increment_count: bool = True,
        track_msg_id: bool = True,
    ) -> dict[str, Any]:
        now = int(time.time())
        with self._lock, self._conn:
            peer = self.get_peer(owner_user_id, peer_id)
            cnt = int(peer["incoming_count"]) + (1 if increment_count else 0)
            msg_ids: list[int] = list(peer["pending_msg_ids"])
            if track_msg_id and message_id not in msg_ids:
                msg_ids.append(message_id)
            msg_ids = msg_ids[-max_window:]
            ctx: list[str] = list(peer["recent_context"])
            if snippet:
                ctx.append(snippet[:300])
            ctx = ctx[-max_window:]
            self._conn.execute(
                """
                INSERT INTO peer_states(
                    owner_user_id, peer_id, status, incoming_count,
                    pending_msg_ids_json, recent_context_json, updated_at
                ) VALUES (?, ?, 'unknown', ?, ?, ?, ?)
                ON CONFLICT(owner_user_id, peer_id) DO UPDATE SET
                    incoming_count=excluded.incoming_count,
                    pending_msg_ids_json=excluded.pending_msg_ids_json,
                    recent_context_json=excluded.recent_context_json,
                    updated_at=excluded.updated_at
                """,
                (
                    owner_user_id,
                    peer_id,
                    cnt,
                    json.dumps(msg_ids),
                    json.dumps(ctx, ensure_ascii=False),
                    now,
                ),
            )
            return self.get_peer(owner_user_id, peer_id)

    def remove_pending_msg_ids(self, owner_user_id: int, peer_id: int, msg_ids: list[int]) -> None:
        """Drop only the handled IDs, keeping any message recorded in the meantime."""
        handled = {int(m) for m in msg_ids}
        now = int(time.time())
        with self._lock, self._conn:
            current = self.get_peer(owner_user_id, peer_id)["pending_msg_ids"]
            kept = [m for m in current if m not in handled]
            if len(kept) != len(current):
                self._conn.execute(
                    "UPDATE peer_states SET pending_msg_ids_json=?, updated_at=? WHERE owner_user_id=? AND peer_id=?",
                    (json.dumps(kept), now, owner_user_id, peer_id),
                )

    def cache_peer_profile(
        self, owner_user_id: int, peer_id: int, profile: dict[str, Any], *, age_sec: int = 0
    ) -> None:
        """Store a profile. age_sec back-dates it, so an incomplete one is looked up again sooner."""
        now = int(time.time())
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO peer_states(owner_user_id, peer_id, profile_json, profile_cached_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(owner_user_id, peer_id) DO UPDATE SET
                    profile_json=excluded.profile_json,
                    profile_cached_at=excluded.profile_cached_at,
                    updated_at=excluded.updated_at
                """,
                (owner_user_id, peer_id, json.dumps(profile, ensure_ascii=False), now - age_sec, now),
            )

    def add_recycle_entry(
        self,
        owner_user_id: int,
        connection_id: str,
        peer_id: int,
        peer_name: str,
        peer_username: str | None,
        peer_bio: str | None,
        verdict: str,
        category: str,
        confidence: float,
        reason: str,
        deleted: bool,
        deleted_msg_ids: list[int],
        content_summary: str,
    ) -> int:
        with self._lock, self._conn:
            return self._insert_recycle_entry(
                owner_user_id=owner_user_id,
                connection_id=connection_id,
                peer_id=peer_id,
                peer_name=peer_name,
                peer_username=peer_username,
                peer_bio=peer_bio,
                verdict=verdict,
                category=category,
                confidence=confidence,
                reason=reason,
                deleted=deleted,
                deleted_msg_ids=deleted_msg_ids,
                content_summary=content_summary,
            )

    def _insert_recycle_entry(self, *, deleted: bool, deleted_msg_ids: list[int], content_summary: str, **cols: Any) -> int:
        """Insert within the caller's transaction."""
        cur = self._conn.execute(
            """
            INSERT INTO recycle_bin(
                owner_user_id, connection_id, peer_id, peer_name, peer_username,
                peer_bio, verdict, category, confidence, reason, deleted,
                deleted_msg_ids_json, content_summary, created_at
            ) VALUES (
                :owner_user_id, :connection_id, :peer_id, :peer_name, :peer_username,
                :peer_bio, :verdict, :category, :confidence, :reason, :deleted,
                :deleted_msg_ids_json, :content_summary, :created_at
            )
            """,
            {
                **cols,
                "deleted": 1 if deleted else 0,
                "deleted_msg_ids_json": json.dumps(deleted_msg_ids),
                "content_summary": content_summary[:MAX_CONTENT_SUMMARY_CHARS],
                "created_at": int(time.time()),
            },
        )
        return int(cur.lastrowid or 0)

    def get_recycle_entry(self, entry_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM recycle_bin WHERE id=?", (entry_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["deleted_msg_ids"] = json.loads(d.pop("deleted_msg_ids_json") or "[]")
            return d

    def mark_recycle_deleted(self, entry_id: int, deleted_msg_ids: list[int]) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE recycle_bin SET deleted=1, deleted_msg_ids_json=? WHERE id=?",
                (json.dumps(deleted_msg_ids), entry_id),
            )

    def append_recycle_content(self, entry_id: int, text: str) -> bool:
        """Add text to an archive entry. Returns False once the entry is full, so one sender cannot grow it forever."""
        with self._lock, self._conn:
            return self._append_content(entry_id, text)

    def _append_content(self, entry_id: int, text: str) -> bool:
        row = self._conn.execute("SELECT content_summary FROM recycle_bin WHERE id=?", (entry_id,)).fetchone()
        if not row or not text:
            return False
        merged = f"{row['content_summary'] or ''}\n{text}".strip()
        if len(merged) > MAX_CONTENT_SUMMARY_CHARS:
            return False
        self._conn.execute("UPDATE recycle_bin SET content_summary=? WHERE id=?", (merged, entry_id))
        return True

    def add_recycle_message(self, entry_id: int, message_id: int, text: str) -> bool:
        """Attach one more withheld message to an entry, so that restoring the entry restores it too.

        Returns False once the automatic ban is over: whoever lifted it did not see this message in the entry."""
        with self._lock, self._conn:
            row = self._conn.execute(
                """
                SELECT r.deleted_msg_ids_json FROM recycle_bin r
                JOIN peer_states p ON p.owner_user_id=r.owner_user_id AND p.peer_id=r.peer_id
                WHERE r.id=? AND p.status='blocked' AND p.trust_reason='auto_spam_ban'
                """,
                (entry_id,),
            ).fetchone()
            if not row:
                return False
            ids = json.loads(row["deleted_msg_ids_json"] or "[]")
            if message_id not in ids:
                ids.append(message_id)
            self._conn.execute(
                "UPDATE recycle_bin SET deleted_msg_ids_json=? WHERE id=?", (json.dumps(ids), entry_id)
            )
            self._append_content(entry_id, text)
            return True

    def latest_recycle_id(self, owner_user_id: int, peer_id: int) -> int | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT MAX(id) AS id FROM recycle_bin WHERE owner_user_id=? AND peer_id=?", (owner_user_id, peer_id)
            ).fetchone()
            return int(row["id"]) if row and row["id"] is not None else None

    def list_recent_recycle(self, owner_user_id: int, limit: int = 10) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM recycle_bin WHERE owner_user_id=? ORDER BY id DESC LIMIT ?",
                (owner_user_id, limit),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["deleted_msg_ids"] = json.loads(d.pop("deleted_msg_ids_json") or "[]")
                out.append(d)
            return out

    def list_peers_by_status(self, owner_user_id: int, status: str, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT peer_id, trust_reason, profile_json, updated_at FROM peer_states WHERE owner_user_id=? AND status=? ORDER BY updated_at DESC LIMIT ?",
                (owner_user_id, status, limit),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["profile"] = json.loads(d.pop("profile_json")) if d.get("profile_json") else None
                out.append(d)
            return out

    def stats(self, owner_user_id: int) -> dict[str, int]:
        with self._lock:
            trusted = self._conn.execute(
                "SELECT COUNT(*) FROM peer_states WHERE owner_user_id=? AND status='trusted'",
                (owner_user_id,),
            ).fetchone()[0]
            blocked = self._conn.execute(
                "SELECT COUNT(*) FROM peer_states WHERE owner_user_id=? AND status='blocked'",
                (owner_user_id,),
            ).fetchone()[0]
            deleted = self._conn.execute(
                "SELECT COUNT(*) FROM recycle_bin WHERE owner_user_id=? AND deleted=1",
                (owner_user_id,),
            ).fetchone()[0]
            flagged = self._conn.execute(
                "SELECT COUNT(*) FROM recycle_bin WHERE owner_user_id=? AND deleted=0",
                (owner_user_id,),
            ).fetchone()[0]
            return {
                "trusted": int(trusted),
                "blocked": int(blocked),
                "deleted": int(deleted),
                "flagged": int(flagged),
            }

    def add_allowed_user(
        self,
        user_id: int,
        *,
        display_name: str = "",
        username: str | None = None,
        note: str = "",
        daily_llm_limit: int = LIMIT_BYOK_ONLY,
        share_admin_key: bool | None = None,
    ) -> None:
        now = int(time.time())
        clean_un = username.lstrip("@").strip() if username else None
        norm_limit = max(LIMIT_BYOK_ONLY, int(daily_llm_limit))
        insert_share = 1 if share_admin_key else 0
        with self._lock, self._conn:
            if share_admin_key is None:
                self._conn.execute(
                    """
                    INSERT INTO allowed_users(user_id, display_name, username, note, daily_llm_limit, share_admin_key, added_at)
                    VALUES (?, ?, ?, ?, ?, 0, ?)
                    ON CONFLICT(user_id) DO UPDATE SET
                        display_name=CASE WHEN excluded.display_name != '' THEN excluded.display_name ELSE allowed_users.display_name END,
                        username=CASE WHEN excluded.username IS NOT NULL AND excluded.username != '' THEN excluded.username ELSE allowed_users.username END,
                        note=CASE WHEN excluded.note != '' THEN excluded.note ELSE allowed_users.note END,
                        daily_llm_limit=excluded.daily_llm_limit
                    """,
                    (user_id, display_name.strip(), clean_un or None, note.strip(), norm_limit, now),
                )
            else:
                self._conn.execute(
                    """
                    INSERT INTO allowed_users(user_id, display_name, username, note, daily_llm_limit, share_admin_key, added_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(user_id) DO UPDATE SET
                        display_name=CASE WHEN excluded.display_name != '' THEN excluded.display_name ELSE allowed_users.display_name END,
                        username=CASE WHEN excluded.username IS NOT NULL AND excluded.username != '' THEN excluded.username ELSE allowed_users.username END,
                        note=CASE WHEN excluded.note != '' THEN excluded.note ELSE allowed_users.note END,
                        daily_llm_limit=excluded.daily_llm_limit,
                        share_admin_key=excluded.share_admin_key
                    """,
                    (user_id, display_name.strip(), clean_un or None, note.strip(), norm_limit, insert_share, now),
                )

    def update_allowed_user_profile(self, user_id: int, display_name: str, username: str | None) -> None:
        clean_un = username.lstrip("@").strip() if username else None
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE allowed_users
                SET display_name=CASE WHEN ? != '' THEN ? ELSE display_name END,
                    username=CASE WHEN ? IS NOT NULL AND ? != '' THEN ? ELSE username END
                WHERE user_id=?
                """,
                (display_name.strip(), display_name.strip(), clean_un, clean_un or "", clean_un, user_id),
            )

    def set_allowed_user_limit(self, user_id: int, daily_llm_limit: int) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE allowed_users SET daily_llm_limit=? WHERE user_id=?",
                (max(LIMIT_BYOK_ONLY, int(daily_llm_limit)), user_id),
            )
            return cur.rowcount > 0

    def set_allowed_user_share_key(self, user_id: int, share: bool) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE allowed_users SET share_admin_key=? WHERE user_id=?",
                (1 if share else 0, user_id),
            )
            return cur.rowcount > 0

    def set_allowed_user_note(self, user_id: int, note: str) -> bool:
        clean_note = " ".join(note.split()).strip()[:40]
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE allowed_users SET note=? WHERE user_id=?",
                (clean_note, user_id),
            )
            return cur.rowcount > 0

    def remove_allowed_user(self, user_id: int) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute("DELETE FROM allowed_users WHERE user_id=?", (user_id,))
            return cur.rowcount > 0

    def get_allowed_user(self, user_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM allowed_users WHERE user_id=?", (user_id,)).fetchone()
            return dict(row) if row else None

    def list_allowed_users(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM allowed_users ORDER BY added_at DESC").fetchall()
            return [dict(r) for r in rows]

    def get_daily_llm_usage(self, owner_user_id: int, day_key: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT calls FROM llm_daily_usage WHERE owner_user_id=? AND day_key=?",
                (owner_user_id, day_key),
            ).fetchone()
            return int(row["calls"]) if row else 0

    def try_consume_llm_quota(self, owner_user_id: int, day_key: str, limit: int) -> tuple[bool, int]:
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT calls FROM llm_daily_usage WHERE owner_user_id=? AND day_key=?",
                (owner_user_id, day_key),
            ).fetchone()
            current = int(row["calls"]) if row else 0
            if limit < 0:
                return False, current
            if limit > 0 and current >= limit:
                return False, current
            new_calls = current + 1
            self._conn.execute(
                """
                INSERT INTO llm_daily_usage(owner_user_id, day_key, calls)
                VALUES (?, ?, 1)
                ON CONFLICT(owner_user_id, day_key) DO UPDATE SET calls = llm_daily_usage.calls + 1
                """,
                (owner_user_id, day_key),
            )
            return True, new_calls

    def refund_llm_quota(self, owner_user_id: int, day_key: str) -> None:
        """Give back a call that was counted but never made."""
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE llm_daily_usage SET calls=calls-1 WHERE owner_user_id=? AND day_key=? AND calls>0",
                (owner_user_id, day_key),
            )

    def set_user_api_config(
        self,
        owner_user_id: int,
        api_key: str,
        base_url: str = "",
        model: str = "",
        reasoning_effort: str = "",
    ) -> None:
        now = int(time.time())
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO user_api_configs(owner_user_id, api_key, base_url, model, reasoning_effort, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(owner_user_id) DO UPDATE SET
                    api_key=excluded.api_key,
                    base_url=excluded.base_url,
                    model=excluded.model,
                    reasoning_effort=excluded.reasoning_effort,
                    updated_at=excluded.updated_at
                """,
                (
                    owner_user_id,
                    api_key.strip(),
                    base_url.strip(),
                    model.strip(),
                    reasoning_effort.strip().lower(),
                    now,
                ),
            )

    def update_user_api_model(self, owner_user_id: int, model: str) -> bool:
        now = int(time.time())
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE user_api_configs SET model=?, updated_at=? WHERE owner_user_id=?",
                (model.strip(), now, owner_user_id),
            )
            return cur.rowcount > 0

    def update_user_api_effort(self, owner_user_id: int, reasoning_effort: str) -> bool:
        now = int(time.time())
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE user_api_configs SET reasoning_effort=?, updated_at=? WHERE owner_user_id=?",
                (reasoning_effort.strip().lower(), now, owner_user_id),
            )
            return cur.rowcount > 0

    def get_user_api_config(self, owner_user_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM user_api_configs WHERE owner_user_id=?",
                (owner_user_id,),
            ).fetchone()
            return dict(row) if row else None

    def delete_user_api_config(self, owner_user_id: int) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "DELETE FROM user_api_configs WHERE owner_user_id=?",
                (owner_user_id,),
            )
            return cur.rowcount > 0

    def list_user_api_config_ids(self) -> set[int]:
        with self._lock:
            rows = self._conn.execute("SELECT owner_user_id FROM user_api_configs").fetchall()
            return {int(r["owner_user_id"]) for r in rows}

    def get_daily_byok_usage(self, owner_user_id: int, day_key: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT calls FROM byok_daily_usage WHERE owner_user_id=? AND day_key=?",
                (owner_user_id, day_key),
            ).fetchone()
            return int(row["calls"]) if row else 0

    def increment_daily_byok_usage(self, owner_user_id: int, day_key: str) -> int:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO byok_daily_usage(owner_user_id, day_key, calls)
                VALUES (?, ?, 1)
                ON CONFLICT(owner_user_id, day_key) DO UPDATE SET calls = byok_daily_usage.calls + 1
                """,
                (owner_user_id, day_key),
            )
            row = self._conn.execute(
                "SELECT calls FROM byok_daily_usage WHERE owner_user_id=? AND day_key=?",
                (owner_user_id, day_key),
            ).fetchone()
            return int(row["calls"]) if row else 1

    def save_relay_mapping(
        self,
        owner_msg_id: int,
        peer_id: int,
        peer_msg_id: int,
        *,
        owner_user_id: int = 0,
        bot_id: int = 0,
        max_rows: int = 20000,
    ) -> None:
        now = int(time.time())
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO relay_messages(bot_id, owner_user_id, owner_msg_id, peer_id, peer_msg_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(bot_id, owner_user_id, owner_msg_id) DO UPDATE SET
                    peer_id=excluded.peer_id,
                    peer_msg_id=excluded.peer_msg_id,
                    created_at=excluded.created_at
                """,
                (int(bot_id), int(owner_user_id), int(owner_msg_id), int(peer_id), int(peer_msg_id), now),
            )
            self._prune_relay_messages(int(bot_id), int(owner_user_id), int(max_rows))

    def _prune_relay_messages(self, bot_id: int, owner_user_id: int, max_rows: int) -> None:
        """Cap reply mappings per bot, so a busy bot never evicts another bot's. Counting is amortised."""
        key = (bot_id, owner_user_id)
        due = self._relay_saves_since_prune.get(key, max_rows) + 1
        if due < min(200, max(1, max_rows // 100)):
            self._relay_saves_since_prune[key] = due
            return
        self._relay_saves_since_prune[key] = 0
        self._conn.execute(
            """
            DELETE FROM relay_messages
            WHERE rowid IN (
                SELECT rowid FROM relay_messages
                WHERE bot_id=? AND owner_user_id=?
                ORDER BY created_at DESC, owner_msg_id DESC
                LIMIT -1 OFFSET ?
            )
            """,
            (bot_id, owner_user_id, max_rows),
        )

    def get_relay_mapping(
        self,
        owner_msg_id: int,
        *,
        owner_user_id: int = 0,
        bot_id: int = 0,
    ) -> dict[str, int] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT bot_id, owner_user_id, owner_msg_id, peer_id, peer_msg_id, created_at
                FROM relay_messages
                WHERE bot_id=? AND owner_user_id=? AND owner_msg_id=?
                """,
                (int(bot_id), int(owner_user_id), int(owner_msg_id)),
            ).fetchone()
            if not row:
                return None
            return {
                "bot_id": int(row["bot_id"]),
                "owner_user_id": int(row["owner_user_id"]),
                "owner_msg_id": int(row["owner_msg_id"]),
                "peer_id": int(row["peer_id"]),
                "peer_msg_id": int(row["peer_msg_id"]),
                "created_at": int(row["created_at"]),
            }

    def upsert_relay_recent_peer(
        self,
        peer_id: int,
        *,
        owner_user_id: int,
        bot_id: int = 0,
        last_msg_id: int = 0,
        last_preview: str = "",
        last_msg_at: int | None = None,
        max_rows_per_bot: int = 200,
    ) -> None:
        ts = int(time.time()) if last_msg_at is None else int(last_msg_at)
        clean_preview = " ".join(str(last_preview or "").split()).strip()[:240]
        bid = int(bot_id)
        oid = int(owner_user_id)
        pid = int(peer_id)
        mid = int(last_msg_id or 0)
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO relay_recent_peers(
                    bot_id, owner_user_id, peer_id, last_msg_id, last_preview, last_msg_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(bot_id, owner_user_id, peer_id) DO UPDATE SET
                    last_msg_id=CASE
                        WHEN excluded.last_msg_id > 0 THEN excluded.last_msg_id
                        ELSE relay_recent_peers.last_msg_id
                    END,
                    last_preview=CASE
                        WHEN excluded.last_preview != '' THEN excluded.last_preview
                        ELSE relay_recent_peers.last_preview
                    END,
                    last_msg_at=MAX(relay_recent_peers.last_msg_at, excluded.last_msg_at)
                """,
                (bid, oid, pid, mid, clean_preview, ts),
            )
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM relay_recent_peers WHERE bot_id=? AND owner_user_id=?",
                (bid, oid),
            ).fetchone()
            if row and int(row["cnt"]) > max_rows_per_bot:
                self._conn.execute(
                    """
                    DELETE FROM relay_recent_peers
                    WHERE bot_id=? AND owner_user_id=?
                      AND peer_id NOT IN (
                        SELECT peer_id FROM relay_recent_peers
                        WHERE bot_id=? AND owner_user_id=?
                        ORDER BY last_msg_at DESC, last_msg_id DESC, peer_id DESC
                        LIMIT ?
                    )
                    """,
                    (bid, oid, bid, oid, max_rows_per_bot),
                )

    def list_relay_recent_peers(
        self,
        *,
        owner_user_id: int,
        bot_id: int = 0,
        limit: int = 10,
        offset: int = 0,
        include_blocked: bool = False,
    ) -> tuple[list[dict[str, Any]], int]:
        bid = int(bot_id)
        oid = int(owner_user_id)
        lim = max(1, int(limit))
        off = max(0, int(offset))
        status_filter_and = "" if include_blocked else "AND COALESCE(ps.status, 'unknown') != 'blocked'"
        cte = f"""
            WITH combined AS (
                SELECT peer_id, last_msg_id, last_preview, last_msg_at, 0 AS from_backfill
                FROM relay_recent_peers
                WHERE bot_id=? AND owner_user_id=?
                UNION ALL
                SELECT
                    rm.peer_id,
                    MAX(rm.peer_msg_id) AS last_msg_id,
                    '' AS last_preview,
                    MAX(rm.created_at) AS last_msg_at,
                    1 AS from_backfill
                FROM relay_messages rm
                WHERE rm.bot_id=? AND rm.owner_user_id=?
                  AND rm.peer_id NOT IN (
                      SELECT peer_id FROM relay_recent_peers WHERE bot_id=? AND owner_user_id=?
                  )
                GROUP BY rm.peer_id
            ),
            filtered AS (
                SELECT
                    c.peer_id,
                    c.last_msg_id,
                    c.last_preview,
                    c.last_msg_at,
                    COALESCE(ps.status, 'unknown') AS status,
                    ps.profile_json,
                    ps.recent_context_json
                FROM combined c
                LEFT JOIN peer_states ps
                    ON ps.owner_user_id=? AND ps.peer_id=c.peer_id
                WHERE (
                    c.from_backfill = 0
                    OR COALESCE(ps.status, 'unknown') = 'trusted'
                    OR NOT EXISTS (
                        SELECT 1 FROM recycle_bin rb WHERE rb.owner_user_id=? AND rb.peer_id=c.peer_id
                    )
                )
                {status_filter_and}
            )
        """
        params_cte = (bid, oid, bid, oid, bid, oid, oid, oid)
        with self._lock:
            total = int(
                self._conn.execute(cte + " SELECT COUNT(*) FROM filtered", params_cte).fetchone()[0]
            )
            rows = self._conn.execute(
                cte + " SELECT * FROM filtered ORDER BY last_msg_at DESC, last_msg_id DESC, peer_id DESC LIMIT ? OFFSET ?",
                params_cte + (lim, off),
            ).fetchall()
            items: list[dict[str, Any]] = []
            for r in rows:
                preview = str(r["last_preview"] or "").strip()
                if not preview and r["recent_context_json"]:
                    try:
                        ctx = json.loads(r["recent_context_json"] or "[]")
                        for entry in reversed(ctx):
                            s = " ".join(str(entry or "").split()).strip()
                            if s:
                                preview = s[:240]
                                break
                    except Exception:
                        pass
                prof = None
                if r["profile_json"]:
                    try:
                        prof = json.loads(r["profile_json"])
                    except Exception:
                        prof = None
                items.append(
                    {
                        "peer_id": int(r["peer_id"]),
                        "last_msg_id": int(r["last_msg_id"] or 0),
                        "last_preview": preview,
                        "last_msg_at": int(r["last_msg_at"] or 0),
                        "status": str(r["status"] or "unknown"),
                        "profile": prof,
                    }
                )
            return items, total

    def upsert_user_relay_bot(
        self,
        owner_user_id: int,
        bot_id: int,
        bot_token: str,
        bot_username: str = "",
    ) -> None:
        now = int(time.time())
        clean_un = str(bot_username or "").lstrip("@").strip()
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO user_relay_bots(bot_id, owner_user_id, bot_token, bot_username, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(bot_id) DO UPDATE SET
                    owner_user_id=excluded.owner_user_id,
                    bot_token=excluded.bot_token,
                    bot_username=excluded.bot_username,
                    updated_at=excluded.updated_at
                """,
                (int(bot_id), int(owner_user_id), str(bot_token).strip(), clean_un, now, now),
            )

    def get_user_relay_bot(self, bot_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM user_relay_bots WHERE bot_id=?",
                (int(bot_id),),
            ).fetchone()
            return dict(row) if row else None

    def list_user_relay_bots(self, owner_user_id: int | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if owner_user_id is None:
                rows = self._conn.execute(
                    "SELECT * FROM user_relay_bots ORDER BY created_at ASC, bot_id ASC"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM user_relay_bots WHERE owner_user_id=? ORDER BY created_at ASC, bot_id ASC",
                    (int(owner_user_id),),
                ).fetchall()
            return [dict(r) for r in rows]

    def delete_user_relay_bot(self, owner_user_id: int, bot_id: int) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "DELETE FROM user_relay_bots WHERE owner_user_id=? AND bot_id=?",
                (int(owner_user_id), int(bot_id)),
            )
            return cur.rowcount > 0

    def delete_all_user_relay_bots(self, owner_user_id: int) -> list[int]:
        with self._lock, self._conn:
            rows = self._conn.execute(
                "SELECT bot_id FROM user_relay_bots WHERE owner_user_id=?",
                (int(owner_user_id),),
            ).fetchall()
            bot_ids = [int(r["bot_id"]) for r in rows]
            if bot_ids:
                self._conn.execute(
                    "DELETE FROM user_relay_bots WHERE owner_user_id=?",
                    (int(owner_user_id),),
                )
            return bot_ids
