"""Integrated two-way private-chat relay bot sharing adblock pipeline & lists."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import html
import logging
import os
import re
import threading
import time
from typing import TYPE_CHECKING, Any
import urllib.error

from detector import (
    MAX_IMAGES_PER_REVIEW,
    LLMResponseParseError,
    Verdict,
    alert_only,
    apply_post_llm_guardrails,
    build_snippet,
    content_fingerprint,
    extract_signals,
    fast_rule_check,
    is_service_message,
    mask_api_key,
)
from dispatch import KeyedSerialExecutor, RecentValues
from tg_api import TelegramAPIError

if TYPE_CHECKING:
    from main import AdBlockService

LOG = logging.getLogger("tg-adblock")

DEFAULT_RELAY_WELCOME = "你好！请直接发送你想说的话，我会帮你转达。"
RELAY_CONNECTION_ID = "relay"
DEFAULT_RELAY_BURST_WINDOW_SEC = 1.5
_BURST_HEADER_INTERVAL_SEC = 600.0
_MAX_BURST_MESSAGES = 6
_MAX_BURST_WAIT_MULT = 2.5
_MAX_TRACKED_COLD_PEERS = 500
_MAX_SEEN_IDS_PER_PEER = 20
_CHATS_PAGE_SIZE = 8
_TZ_UTC8 = timezone(timedelta(hours=8))

RELAY_OWNER_COMMANDS: list[dict[str, str]] = [
    {"command": "chats", "description": "选择最近聊天的人并查看最新消息"},
    {"command": "status", "description": "查看双向传话与广告拦截状态"},
    {"command": "clear", "description": "取消当前默认直发对象"},
    {"command": "setwelcome", "description": "查看或修改陌生人 /start 欢迎语"},
    {"command": "ban", "description": "拉黑当前回复对象或指定用户 ID"},
    {"command": "allow", "description": "将当前回复对象或指定用户 ID 加入白名单"},
]

_TG_USER_LINK_RE = re.compile(r'<a href="tg://user\?id=-?\d+">(.*?)</a>')
_RELAY_TOKEN_INDEXED_RE = re.compile(r"^RELAY_BOT_TOKEN_([1-9]\d*)$")
RELAY_BOT_TOKEN_RE = re.compile(r"^(\d{6,15}):([A-Za-z0-9_-]{25,100})$")


def parse_bot_token(raw: str) -> tuple[int, str] | None:
    token = str(raw or "").strip()
    m = RELAY_BOT_TOKEN_RE.match(token)
    if not m:
        return None
    return int(m.group(1)), token


@dataclass(frozen=True)
class RelayBotConfig:
    token: str
    owner_user_id: int
    default_welcome: str = DEFAULT_RELAY_WELCOME
    share_admin_key: bool = False
    suffix: str = ""
    legacy_kv_fallback: bool = False


def _parse_env_bool(raw: str) -> bool:
    return raw.strip().lower() in ("1", "true", "yes", "on")


def load_relay_configs_from_env(
    env: Mapping[str, str],
    *,
    fallback_owner_id: int | None = None,
) -> list[RelayBotConfig]:
    suffixes: list[tuple[str, bool]] = []
    if str(env.get("RELAY_BOT_TOKEN") or "").strip():
        suffixes.append(("", True))

    indexed: list[tuple[int, str]] = []
    for key, val in env.items():
        m = _RELAY_TOKEN_INDEXED_RE.match(str(key))
        if m and str(val or "").strip():
            indexed.append((int(m.group(1)), f"_{m.group(1)}"))
    indexed.sort(key=lambda item: item[0])
    for _idx, suffix in indexed:
        suffixes.append((suffix, False))

    configs: list[RelayBotConfig] = []
    seen_tokens: set[str] = set()
    for suffix, legacy_fallback in suffixes:
        token = str(env.get(f"RELAY_BOT_TOKEN{suffix}") or "").strip()
        if not token:
            continue
        if token in seen_tokens:
            LOG.warning("RELAY_BOT_TOKEN%s duplicates an earlier token; skipping", suffix)
            continue

        owner_raw = str(env.get(f"RELAY_OWNER_USER_ID{suffix}") or "").strip()
        if owner_raw.lstrip("-").isdigit():
            owner_id: int | None = int(owner_raw)
        elif suffix == "" and fallback_owner_id is not None:
            owner_id = int(fallback_owner_id)
        else:
            owner_id = None

        if owner_id is None:
            LOG.warning("RELAY_BOT_TOKEN%s is set, but no valid owner user ID found; skipping", suffix)
            continue

        welcome = str(env.get(f"RELAY_WELCOME_TEXT{suffix}") or "").strip() or DEFAULT_RELAY_WELCOME
        share_key = _parse_env_bool(str(env.get(f"RELAY_SHARE_ADMIN_KEY{suffix}") or ""))
        seen_tokens.add(token)
        configs.append(
            RelayBotConfig(
                token=token,
                owner_user_id=owner_id,
                default_welcome=welcome,
                share_admin_key=share_key,
                suffix=suffix,
                legacy_kv_fallback=legacy_fallback,
            )
        )
    return configs


def _strip_tg_links(text: str) -> str:
    return _TG_USER_LINK_RE.sub(r"\1", text)


def _truncate_text(text: str, max_chars: int) -> str:
    collapsed = " ".join(str(text or "").split()).strip()
    if len(collapsed) <= max_chars:
        return collapsed
    return collapsed[: max(1, max_chars - 1)] + "…"


def _build_relay_preview(msg: dict[str, Any]) -> str:
    text = str(msg.get("text") or "").strip()
    if text:
        return _truncate_text(text, 200)
    caption = str(msg.get("caption") or "").strip()
    sticker = msg.get("sticker")
    if isinstance(sticker, dict):
        emoji = str(sticker.get("emoji") or "").strip()
        return f"[贴纸 {emoji}]" if emoji else "[贴纸]"
    for field, label in (
        ("photo", "图片"),
        ("video", "视频"),
        ("animation", "动图"),
        ("paid_media", "付费媒体"),
    ):
        if msg.get(field):
            return _truncate_text(f"[{label}] {caption}" if caption else f"[{label}]", 200)
    if msg.get("voice"):
        return "[语音]"
    if msg.get("video_note"):
        return "[视频消息]"
    audio = msg.get("audio")
    if isinstance(audio, dict):
        title = str(audio.get("title") or caption).strip()
        return _truncate_text(f"[音频] {title}" if title else "[音频]", 200)
    document = msg.get("document")
    if isinstance(document, dict):
        fname = str(document.get("file_name") or caption).strip()
        return _truncate_text(f"[文件] {fname}" if fname else "[文件]", 200)
    if msg.get("contact"):
        return "[联系人名片]"
    if msg.get("location") or msg.get("venue"):
        return "[位置]"
    poll = msg.get("poll")
    if isinstance(poll, dict):
        q = str(poll.get("question") or "").strip()
        return _truncate_text(f"[投票] {q}" if q else "[投票]", 200)
    dice = msg.get("dice")
    if isinstance(dice, dict):
        emoji = str(dice.get("emoji") or "").strip()
        return f"[表情 {emoji}]" if emoji else "[表情]"
    if caption:
        return _truncate_text(caption, 200)
    return "[消息]"


def _format_relative_time(ts: int, now: int | None = None) -> str:
    if ts <= 0:
        return "历史"
    cur = int(time.time()) if now is None else int(now)
    diff = max(0, cur - int(ts))
    if diff < 60:
        return "刚刚"
    if diff < 3600:
        return f"{diff // 60}分钟前"
    if diff < 86400:
        return f"{diff // 3600}小时前"
    if diff < 30 * 86400:
        return f"{diff // 86400}天前"
    return datetime.fromtimestamp(int(ts), _TZ_UTC8).strftime("%m-%d")


# "/start <payload>" from a deep link carries only these characters.
_START_PAYLOAD_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")


@dataclass
class _BurstItem:
    msg: dict[str, Any]
    sender: dict[str, Any]
    msg_id: int
    is_edited: bool
    settled: bool = False  # forwarded, or withheld by a spam verdict


@dataclass
class _PendingBurst:
    first_at: float
    generation: int
    items: list[_BurstItem]
    timer: threading.Timer | None = None


def _merge_burst_signals(signals_list: list[dict[str, Any]]) -> dict[str, Any]:
    if not signals_list:
        raise ValueError("signals_list must not be empty")
    if len(signals_list) == 1:
        return dict(signals_list[0])

    def _join_unique_or_lines(key: str) -> str:
        return "\n".join(str(s.get(key) or "") for s in signals_list if str(s.get(key) or "").strip())

    def _last_nonempty(key: str, default: Any = "") -> Any:
        for s in reversed(signals_list):
            val = s.get(key)
            if isinstance(val, str):
                if val.strip():
                    return val
            elif val:
                return val
        return default

    def _first_nonempty(key: str, default: Any = "") -> Any:
        for s in signals_list:
            val = s.get(key)
            if isinstance(val, str):
                if val.strip():
                    return val
            elif val:
                return val
        return default

    non_text_media = ""
    for s in signals_list:
        mk = str(s.get("media_kind") or "text")
        if mk != "text":
            non_text_media = mk
            break

    merged: dict[str, Any] = {
        "text": _join_unique_or_lines("text"),
        "extra_text": _join_unique_or_lines("extra_text"),
        "reference_text": _join_unique_or_lines("reference_text"),
        "sticker_info": _first_nonempty("sticker_info", None),
        "contact_info": _join_unique_or_lines("contact_info"),
        "checklist_info": _join_unique_or_lines("checklist_info"),
        "hidden_urls": list(dict.fromkeys(u for s in signals_list for u in (s.get("hidden_urls") or [])))[:8],
        "entity_types": sorted({et for s in signals_list for et in (s.get("entity_types") or [])}),
        "custom_emoji_count": sum(int(s.get("custom_emoji_count") or 0) for s in signals_list),
        "forward_info": "; ".join(dict.fromkeys(str(s.get("forward_info") or "") for s in signals_list if s.get("forward_info"))),
        "via_bot": _first_nonempty("via_bot", ""),
        "inline_buttons": list(dict.fromkeys(b for s in signals_list for b in (s.get("inline_buttons") or [])))[:8],
        "has_url_button": any(bool(s.get("has_url_button")) for s in signals_list),
        "media_kind": non_text_media or "text",
        "photo_file_id": _first_nonempty("photo_file_id", ""),
        "photo_from_reference": all(
            bool(s.get("photo_from_reference")) for s in signals_list if s.get("photo_file_id")
        ),
        "sender_name": _last_nonempty("sender_name", "Unknown"),
        "sender_username": _last_nonempty("sender_username", None),
        "sender_bio": _last_nonempty("sender_bio", ""),
        "is_premium": any(bool(s.get("is_premium")) for s in signals_list),
    }
    # An ad poster behind a harmless first picture must be seen as well.
    photo_ids = list(dict.fromkeys(s["photo_file_id"] for s in signals_list if s.get("photo_file_id")))
    merged["extra_photo_file_ids"] = photo_ids[1:MAX_IMAGES_PER_REVIEW]
    # Keep image provenance separate from the guardrail for the entire batch.
    merged["reference_photo_ids"] = [
        s["photo_file_id"] for s in signals_list if s.get("photo_file_id") and s.get("photo_from_reference")
    ]
    for s in reversed(signals_list):
        if "owner_whitelist_keywords" in s:
            merged["owner_whitelist_keywords"] = s["owner_whitelist_keywords"]
            break
    return merged


class RelayBotService:
    """Private-chat two-way relay bot backed by shared AdBlockService & Store."""

    def __init__(
        self,
        adblock: AdBlockService,
        relay_tg: Any,
        *,
        owner_user_id: int,
        default_welcome: str = DEFAULT_RELAY_WELCOME,
        legacy_kv_fallback: bool = False,
        burst_window_sec: float = 0.0,
    ) -> None:
        self.adblock = adblock
        self.relay_tg = relay_tg
        self.owner_user_id = int(owner_user_id)
        self.default_welcome = (default_welcome or DEFAULT_RELAY_WELCOME).strip() or DEFAULT_RELAY_WELCOME
        self.legacy_kv_fallback = bool(legacy_kv_fallback)
        self.burst_window_sec = max(0.0, min(5.0, float(burst_window_sec)))
        self.bot_info: dict[str, Any] = {}
        self._lock = threading.Lock()
        self._last_relayed_peer_id: int | None = None
        self._last_relayed_at: float = 0.0
        self._seen_cold_msg_ids: dict[int, list[int]] = {}
        self._burst_lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self._burst_stopped = False
        self._pending_bursts: dict[int, _PendingBurst] = {}
        self._active_batches = 0
        self._batches_done = threading.Condition()
        self._resent_entries: dict[int, set[int]] = {}
        self._handled_content = RecentValues(5000)
        self._spam_entries = RecentValues(_MAX_TRACKED_COLD_PEERS)  # peer -> (spam entry of this bot, status_rev of its ban)
        self._waiting_batches: dict[int, tuple[int, list[_BurstItem]]] = {}  # taken off hold, no peer lock yet

    def _bot_id(self) -> int:
        return int(self.bot_info.get("id") or 0)

    def _welcome_kv_key(self) -> str:
        bid = self._bot_id()
        return f"relay_welcome:{bid}" if bid else f"relay_welcome:owner_{self.owner_user_id}"

    def _offset_kv_key(self) -> str:
        bid = self._bot_id()
        return f"relay_update_offset:{bid}" if bid else f"relay_update_offset:owner_{self.owner_user_id}"

    def _active_peer_kv_key(self) -> str:
        bid = self._bot_id()
        return f"relay_active_peer:{bid}" if bid else f"relay_active_peer:owner_{self.owner_user_id}"

    def _get_active_peer_id_unlocked(self) -> int | None:
        raw = str(self.adblock.store.get_kv(self._active_peer_kv_key()) or "").strip()
        if raw and raw.lstrip("-").isdigit():
            return int(raw)
        return None

    def _get_active_peer_id(self) -> int | None:
        with self._lock:
            return self._get_active_peer_id_unlocked()

    def _set_active_peer_id_unlocked(self, peer_id: int | None) -> int | None:
        prev = self._get_active_peer_id_unlocked()
        val = str(int(peer_id)) if peer_id is not None else ""
        self.adblock.store.set_kv(self._active_peer_kv_key(), val)
        return prev

    def _set_active_peer_id(self, peer_id: int | None) -> int | None:
        with self._lock:
            return self._set_active_peer_id_unlocked(peer_id)

    def _clear_active_peer_if_matches(self, peer_id: int) -> bool:
        with self._lock:
            if self._get_active_peer_id_unlocked() == int(peer_id):
                self._set_active_peer_id_unlocked(None)
                return True
            return False

    def _get_welcome_text(self) -> str:
        store = self.adblock.store
        saved = store.get_kv(self._welcome_kv_key())
        if saved is None and self.legacy_kv_fallback:
            saved = store.get_kv("relay_welcome")
        if saved is not None and saved.strip():
            return saved.strip()
        return self.default_welcome

    def _get_peer_profile(
        self,
        peer_id: int,
        msg_sender: dict[str, Any],
        *,
        cache_fallback: bool = False,
    ) -> dict[str, Any]:
        store = self.adblock.store
        peer = store.get_peer(self.owner_user_id, peer_id)
        now = int(time.time())
        if peer["profile"] and (now - int(peer["profile_cached_at"]) < 21600):
            return peer["profile"]

        first = str(msg_sender.get("first_name") or "")
        last = str(msg_sender.get("last_name") or "")
        fallback = {
            "full_name": f"{first} {last}".strip() or str(peer_id),
            "username": msg_sender.get("username"),
            "bio": "",
        }
        try:
            chat_info = self.relay_tg.get_chat(peer_id)
            cf = str(chat_info.get("first_name") or first)
            cl = str(chat_info.get("last_name") or last)
            profile = {
                "full_name": f"{cf} {cl}".strip() or str(peer_id),
                "username": chat_info.get("username") or msg_sender.get("username"),
                "bio": str(chat_info.get("bio") or "").strip(),
            }
            store.cache_peer_profile(self.owner_user_id, peer_id, profile)
            return profile
        except Exception as exc:
            LOG.debug("Relay getChat(%s) failed: %s", peer_id, exc)
            if cache_fallback:
                if peer["profile"]:
                    return peer["profile"]
                store.cache_peer_profile(self.owner_user_id, peer_id, fallback, age_sec=21600 - 60)
            return fallback

    def _resolve_peer_display(
        self,
        peer_id: int,
        profile: dict[str, Any] | None = None,
    ) -> tuple[str, str | None]:
        prof = profile
        if not prof or not str(prof.get("full_name") or "").strip():
            prof = self._get_peer_profile(peer_id, {}, cache_fallback=True)
        name = str(prof.get("full_name") or "").strip() or str(peer_id)
        username = prof.get("username")
        clean_un = str(username).lstrip("@").strip() if username else None
        return name, (clean_un or None)

    def _safe_send(
        self,
        chat_id: int,
        text: str,
        *,
        reply_markup: dict[str, Any] | None = None,
        disable_notification: bool = True,
    ) -> dict[str, Any] | None:
        try:
            return self.relay_tg.send_message(
                chat_id,
                text,
                reply_markup=reply_markup,
                disable_notification=disable_notification,
            )
        except TelegramAPIError as exc:
            if exc.code == 400 and "tg://user?id=" in text:
                try:
                    return self.relay_tg.send_message(
                        chat_id,
                        _strip_tg_links(text),
                        reply_markup=reply_markup,
                        disable_notification=disable_notification,
                    )
                except Exception as retry_exc:
                    LOG.error("Relay retry send_message failed to %s: %s", chat_id, retry_exc)
                    return None
            LOG.error("Relay failed to send message to %s: %s", chat_id, exc)
            return None
        except Exception as exc:
            LOG.error("Relay failed to send message to %s: %s", chat_id, exc)
            return None

    def _safe_edit(
        self,
        chat_id: int,
        message_id: int,
        text: str,
        *,
        reply_markup: dict[str, Any] | None = None,
    ) -> bool:
        if not chat_id or not message_id:
            return False
        try:
            self.relay_tg.edit_message_text(chat_id, message_id, text, reply_markup=reply_markup)
            return True
        except TelegramAPIError as exc:
            if "message is not modified" in exc.description.lower():
                return False
            if exc.code == 400 and "tg://user?id=" in text:
                try:
                    self.relay_tg.edit_message_text(
                        chat_id,
                        message_id,
                        _strip_tg_links(text),
                        reply_markup=reply_markup,
                    )
                    return True
                except Exception as retry_exc:
                    LOG.debug("Relay retry editMessageText failed: %s", retry_exc)
                    return False
            LOG.debug("Relay editMessageText failed: %s", exc)
            return False
        except Exception as exc:
            LOG.debug("Relay editMessageText failed: %s", exc)
            return False

    def sync_bot_commands(self) -> None:
        if not hasattr(self.relay_tg, "set_my_commands"):
            return
        try:
            self.relay_tg.set_my_commands([])
        except Exception as exc:
            LOG.warning("Relay setMyCommands (default) skipped: %s", exc)
        try:
            self.relay_tg.set_my_commands(
                RELAY_OWNER_COMMANDS,
                scope={"type": "chat", "chat_id": self.owner_user_id},
            )
        except Exception as exc:
            LOG.warning("Relay setMyCommands (owner) skipped: %s", exc)

    def handle_update(self, upd: dict[str, Any]) -> None:
        if "message" in upd:
            self.handle_message(upd["message"])
        elif "edited_message" in upd:
            self.handle_message(upd["edited_message"], is_edited=True)
        elif "callback_query" in upd:
            self.handle_callback_query(upd["callback_query"])

    def handle_message(self, msg: dict[str, Any], *, is_edited: bool = False) -> None:
        chat = msg.get("chat") or {}
        if chat.get("type") != "private":
            return
        sender = msg.get("from") or {}
        if sender.get("is_bot"):
            return
        sender_id = int(sender.get("id") or 0)
        peer_id = int(chat.get("id") or 0)
        msg_id = int(msg.get("message_id") or 0)
        if not sender_id or not peer_id:
            return

        if sender_id == self.owner_user_id and peer_id == self.owner_user_id:
            if is_edited:
                return
            self._handle_owner_message(msg)
            return

        if sender_id != peer_id:
            return
        self._handle_stranger_message(msg, peer_id, sender, msg_id, is_edited=is_edited)

    def _track_cold_msg(self, peer_id: int, msg_id: int) -> bool:
        with self._lock:
            seen_list = self._seen_cold_msg_ids.get(peer_id)
            already_seen = bool(seen_list and msg_id in seen_list)
            if not already_seen and msg_id:
                if seen_list is None:
                    if len(self._seen_cold_msg_ids) >= _MAX_TRACKED_COLD_PEERS:
                        oldest_key = next(iter(self._seen_cold_msg_ids))
                        self._seen_cold_msg_ids.pop(oldest_key, None)
                    seen_list = []
                    self._seen_cold_msg_ids[peer_id] = seen_list
                seen_list.append(msg_id)
                if len(seen_list) > _MAX_SEEN_IDS_PER_PEER:
                    del seen_list[:-_MAX_SEEN_IDS_PER_PEER]
            return already_seen

    def _get_peer_lock(self, peer_id: int) -> AbstractContextManager[None]:
        # Shared with the business flow and other relay bots: they all write the same peer record.
        return self.adblock.review_locks.hold((self.owner_user_id, int(peer_id)))

    def _take_pending_bursts(self) -> list[tuple[int, _PendingBurst]]:
        with self._burst_lock:
            self._burst_stopped = True
            pending = list(self._pending_bursts.items())
            self._pending_bursts.clear()
        for _peer_id, burst in pending:
            if burst.timer is not None:
                burst.timer.cancel()
        return pending

    def cancel_pending_bursts(self) -> None:
        """Discard held messages. For shutdown use flush_pending_bursts, which delivers them."""
        self._take_pending_bursts()

    def flush_pending_bursts(self, timeout: float = 20.0) -> bool:
        """Stop holding messages and settle the held ones by the fast rules only, so stopping never loses any."""
        # The manager can drain while the poll loop is still dispatching its last accepted updates.
        with self._flush_lock:
            return self._flush_held(timeout)

    def _flush_held(self, timeout: float) -> bool:
        pending = [(peer_id, burst.items) for peer_id, burst in self._take_pending_bursts()]
        with self._burst_lock:
            # Batches still waiting for a running review are taken over; their threads then find nothing to do.
            pending = list(self._waiting_batches.values()) + pending
            self._waiting_batches.clear()
        if not pending:
            return True
        pool = KeyedSerialExecutor(8, f"rly-flush-{self.owner_user_id}")
        for peer_id, items in pending:
            if self.adblock.review_locks.is_busy((self.owner_user_id, peer_id)):
                # A review of this peer is still waiting for the model. There is no time for that: deliver as is.
                pool.submit(peer_id, self._deliver_unsettled, peer_id, items)
            else:
                # A worker that missed its claim still pops id(items) in finally. Use a fresh claim.
                pool.submit(peer_id, self._safe_process_batch, peer_id, list(items))
        return pool.shutdown(max(0.0, timeout))

    def wait_idle(self, timeout: float) -> bool:
        """Wait until batches already being reviewed have been delivered or archived."""
        with self._batches_done:
            return self._batches_done.wait_for(lambda: self._active_batches == 0, max(0.0, timeout))

    def _enqueue_cold_burst(self, peer_id: int, item: _BurstItem) -> bool:
        """Hold a message for merging. Returns False once stopping: the caller must process it right away."""
        flush_items: list[_BurstItem] | None = None
        with self._burst_lock:
            if self._burst_stopped:
                return False
            now = time.monotonic()
            burst = self._pending_bursts.get(peer_id)
            if burst is None:
                burst = _PendingBurst(first_at=now, generation=1, items=[item], timer=None)
                self._pending_bursts[peer_id] = burst
                delay = self.burst_window_sec
            else:
                if burst.timer is not None:
                    burst.timer.cancel()
                    burst.timer = None
                burst.items.append(item)
                burst.generation += 1
                deadline = burst.first_at + self.burst_window_sec * _MAX_BURST_WAIT_MULT
                remaining_cap = max(0.0, deadline - now)
                delay = 0.0 if len(burst.items) >= _MAX_BURST_MESSAGES else min(self.burst_window_sec, remaining_cap)

            if delay <= 0.005:
                popped = self._pending_bursts.pop(peer_id, None)
                flush_items = list(popped.items) if popped else list(burst.items)
                self._waiting_batches[id(flush_items)] = (peer_id, flush_items)
            else:
                gen = burst.generation
                timer = threading.Timer(delay, self._on_burst_timer, args=(peer_id, gen))
                timer.daemon = True
                burst.timer = timer
                timer.start()

        if flush_items is not None:
            threading.Thread(
                target=self._safe_process_batch,
                args=(peer_id, flush_items),
                kwargs={"registered": True},
                daemon=True,
                name=f"rly-burst-{self.owner_user_id}-{peer_id}",
            ).start()
        return True

    def _on_burst_timer(self, peer_id: int, expected_gen: int) -> None:
        with self._burst_lock:
            burst = self._pending_bursts.get(peer_id)
            if burst is None or burst.generation != expected_gen:
                return
            self._pending_bursts.pop(peer_id, None)
            self._waiting_batches[id(burst.items)] = (peer_id, burst.items)
        self._safe_process_batch(peer_id, burst.items, registered=True)

    def _safe_process_batch(
        self,
        peer_id: int,
        items: list[_BurstItem],
        *,
        already_seen_first: bool | None = None,
        registered: bool = False,
    ) -> None:
        with self._batches_done:
            self._active_batches += 1
        if not registered:
            with self._burst_lock:
                self._waiting_batches[id(items)] = (peer_id, items)
        try:
            self._process_stranger_batch(peer_id, items, _already_seen_first=already_seen_first)
        except Exception:
            LOG.exception("Unhandled error processing relay burst for peer %s", peer_id)
            try:
                self._deliver_unsettled(peer_id, items)
            except Exception:
                LOG.exception("Could not deliver messages of peer %s after an error", peer_id)
        finally:
            self._claim_batch(items)
            with self._batches_done:
                self._active_batches -= 1
                self._batches_done.notify_all()

    def _claim_batch(self, items: list[_BurstItem]) -> bool:
        """True for the one thread that may process a waiting batch."""
        with self._burst_lock:
            return self._waiting_batches.pop(id(items), None) is not None

    def _withhold_with_entry(self, peer_id: int, items: list[_BurstItem], status_rev: int) -> None:
        """These arrived before the automatic ban. Attach them to its record, so "误拦加白" brings them back as well.

        If this bot did not make the current ban, there is no such record and the owner gets to see them."""
        entry_id, ban_rev = self._spam_entries.get(peer_id) or (None, -1)
        if ban_rev != status_rev:
            entry_id = None
        for it in items:
            snippet = build_snippet(extract_signals(it.msg, {}))[:300]
            if entry_id is None or not self.adblock.store.add_recycle_message(entry_id, it.msg_id, snippet):
                self._forward_batch_to_owner(peer_id, [it], set_active_peer=False)
            it.settled = True

    def _deliver_unsettled(self, peer_id: int, items: list[_BurstItem]) -> None:
        """After an internal error, pass on what was neither forwarded nor withheld as spam."""
        rest = [it for it in items if not it.settled]
        if not rest:
            return
        peer = self.adblock.store.get_peer(self.owner_user_id, peer_id)
        if peer["status"] != "blocked":
            self._forward_batch_to_owner(peer_id, rest)
        elif peer["trust_reason"] == "auto_spam_ban":
            # Not part of any record, so the owner must at least see it.
            self._forward_batch_to_owner(peer_id, rest, set_active_peer=False)

    def _forward_batch_to_owner(
        self,
        peer_id: int,
        items: list[_BurstItem],
        *,
        profile: dict[str, Any] | None = None,
        suppress_header: bool = False,
        set_active_peer: bool = True,
    ) -> None:
        for it in items:
            it.settled = True
            self._forward_to_owner(
                peer_id,
                it.msg_id,
                msg_sender=it.sender,
                profile=profile,
                suppress_header=suppress_header,
                set_active_peer=set_active_peer,
                preview=_build_relay_preview(it.msg),
            )

    def _handle_stranger_message(
        self,
        msg: dict[str, Any],
        peer_id: int,
        sender: dict[str, Any],
        msg_id: int,
        *,
        is_edited: bool,
    ) -> None:
        if is_service_message(msg):
            return
        fingerprint = content_fingerprint(msg)
        if is_edited and self._handled_content.matches((peer_id, msg_id), fingerprint):
            return  # nothing visible changed; forwarding it again would only repeat the message
        self._handled_content.remember((peer_id, msg_id), fingerprint)
        store = self.adblock.store
        try:
            peer = store.get_peer(self.owner_user_id, peer_id)
        except Exception:
            LOG.exception("Could not look up peer %s; forwarding message %s unreviewed", peer_id, msg_id)
            self._forward_to_owner(
                peer_id, msg_id, msg_sender=sender, set_active_peer=False, preview=_build_relay_preview(msg)
            )
            return
        text = str(msg.get("text") or "").strip()
        cmd = text.split(None, 1)[0].split("@", 1)[0].lower() if text.startswith("/") else ""
        if not is_edited and cmd == "/start" and peer["status"] != "blocked":
            self._safe_send(
                peer_id,
                html.escape(self._get_welcome_text()),
                disable_notification=False,
            )
            rest = text.split(None, 1)[1] if len(text.split(None, 1)) > 1 else ""
            if not rest or _START_PAYLOAD_RE.fullmatch(rest):
                return  # otherwise a question follows the command: treat it like any message

        if peer["status"] == "blocked":
            LOG.info("Relay ignored message %s from blacklisted peer %s", msg_id, peer_id)
            return
        item = _BurstItem(msg=msg, sender=sender, msg_id=msg_id, is_edited=is_edited)
        # Either join the earlier batch or let shutdown finish delivering it before sending this one.
        with self._flush_lock:
            if is_edited and self._replace_held_message(peer_id, item):
                return  # the original has not been reviewed yet; only its final wording matters
            if not is_edited and self._join_pending_burst(peer_id, item):
                return  # earlier messages are still held; joining them keeps the order
        if peer["status"] == "trusted":
            self._forward_to_owner(
                peer_id,
                msg_id,
                msg_sender=sender,
                profile=peer["profile"],
                preview=_build_relay_preview(msg),
            )
            return

        already_seen = self._track_cold_msg(peer_id, msg_id)
        if not (is_edited and already_seen) and int(peer["incoming_count"]) >= self.adblock.cold_start_max_messages:
            # Past the review window. If the earlier messages are still under review, queue up behind them on the
            # burst thread; this worker is needed for other people's messages.
            # Not as an edit: that would have the model judge a message which is past the window.
            queued = _BurstItem(msg=msg, sender=sender, msg_id=msg_id, is_edited=False)
            if self.adblock.review_locks.is_busy((self.owner_user_id, peer_id)) and self._enqueue_cold_burst(
                peer_id, queued
            ):
                return
            self._forward_batch_to_owner(peer_id, [item], profile=peer["profile"])
            return

        if self.burst_window_sec > 0.0 and not is_edited and self._enqueue_cold_burst(peer_id, item):
            return
        if is_edited and self.adblock.review_locks.is_busy((self.owner_user_id, peer_id)):
            # Hand off before spawning so shutdown sees the edit even if the thread hasn't run yet.
            edit_items = [item]
            with self._burst_lock:
                stopped = self._burst_stopped
                if not stopped:
                    self._waiting_batches[id(edit_items)] = (peer_id, edit_items)
            if stopped:
                self._deliver_unsettled(peer_id, edit_items)
                return
            threading.Thread(
                target=self._safe_process_batch,
                args=(peer_id, edit_items),
                kwargs={"already_seen_first": already_seen, "registered": True},
                daemon=True,
                name=f"rly-edit-{self.owner_user_id}-{peer_id}",
            ).start()
            return
        self._safe_process_batch(peer_id, [item], already_seen_first=already_seen)

    def _replace_held_message(self, peer_id: int, item: _BurstItem) -> bool:
        with self._burst_lock:
            burst = self._pending_bursts.get(peer_id)
            for held in burst.items if burst else ():
                if held.msg_id == item.msg_id:
                    held.msg = item.msg
                    return True
        return False

    def _join_pending_burst(self, peer_id: int, item: _BurstItem) -> bool:
        with self._burst_lock:
            held = peer_id in self._pending_bursts
        return held and self._enqueue_cold_burst(peer_id, item)

    def _process_stranger_batch(
        self,
        peer_id: int,
        items: list[_BurstItem],
        *,
        _already_seen_first: bool | None = None,
    ) -> None:
        if not items:
            return
        from main import _OUTREACH_NOTE, compose_archive

        store = self.adblock.store
        with self._get_peer_lock(peer_id):
            if not self._claim_batch(items):
                return  # delivered by flush_pending_bursts while this thread was waiting
            peer = store.get_peer(self.owner_user_id, peer_id)
            if peer["status"] == "blocked":
                if peer["trust_reason"] == "auto_spam_ban":
                    self._withhold_with_entry(peer_id, items, int(peer["status_rev"]))
                LOG.info("Relay withheld %d message(s) from blacklisted peer %s", len(items), peer_id)
                return
            if peer["status"] == "trusted":
                self._forward_batch_to_owner(peer_id, items, profile=peer["profile"])
                return
            if not any(it.is_edited for it in items) and int(peer["incoming_count"]) >= self.adblock.cold_start_max_messages:
                self._forward_batch_to_owner(peer_id, items, profile=peer["profile"])
                return

            status_rev = int(peer["status_rev"])
            profile = self._get_peer_profile(peer_id, items[-1].sender)
            base_context = list(peer["recent_context"])
            owner_keywords = self.adblock._get_user_keywords(self.owner_user_id)

            extracted: list[tuple[_BurstItem, dict[str, Any], str]] = []
            for idx, it in enumerate(items):
                if idx == 0 and _already_seen_first is not None:
                    already_seen = _already_seen_first
                else:
                    already_seen = self._track_cold_msg(peer_id, it.msg_id)
                sig = extract_signals(it.msg, profile)
                if owner_keywords:
                    sig["owner_whitelist_keywords"] = owner_keywords
                snippet = build_snippet(sig)
                peer = store.record_incoming_cold_message(
                    self.owner_user_id,
                    peer_id,
                    it.msg_id,
                    snippet,
                    max_window=self.adblock.cold_start_max_messages + 2,
                    increment_count=not (it.is_edited and already_seen),
                    track_msg_id=False,
                )
                extracted.append((it, sig, snippet))

            item_verdicts: list[Verdict | None] = []
            for idx, (_it, sig, _snippet) in enumerate(extracted):
                prior_ctx = (base_context + [s for _, _, s in extracted[:idx]])[
                    -(self.adblock.cold_start_max_messages + 2) :
                ]
                item_verdicts.append(fast_rule_check(sig, prior_ctx, whitelist_keywords=owner_keywords))

            signals_list = [sig for _it, sig, _snippet in extracted]
            merged_signals = _merge_burst_signals(signals_list)
            # Same promise as for a single message: if every part would have passed, nothing is withheld.
            merged_signals["instant_pass_withheld"] = any(s.get("instant_pass_withheld") for s in signals_list) and all(
                s.get("instant_pass_withheld") or (v is not None and v.verdict == "ham")
                for s, v in zip(signals_list, item_verdicts)
            )

            spam_fast = next(
                (v for v in item_verdicts if v is not None and v.verdict == "spam" and v.confidence >= self.adblock.spam_confidence),
                None,
            )
            if spam_fast is not None:
                verdict: Verdict | None = spam_fast
            elif all(v is not None and v.verdict == "ham" for v in item_verdicts):
                verdict = item_verdicts[-1]
            elif self._burst_stopped:
                verdict = None  # shutting down: deliver now instead of risking the message on a model call
            else:
                verdict = self._classify_with_fallback(peer_id, merged_signals, peer["recent_context"])

            latest_peer = store.get_peer(self.owner_user_id, peer_id)
            if latest_peer["status"] == "blocked":
                LOG.info("Relay dropping %d message(s) for peer %s (blacklisted while LLM was running)", len(items), peer_id)
                return
            if latest_peer["status"] == "trusted":
                LOG.info("Relay skipping verdict for peer %s (owner replied while LLM was running)", peer_id)
                self._forward_batch_to_owner(peer_id, items, profile=profile)
                return
            if verdict is None or int(latest_peer["status_rev"]) != status_rev:
                # No verdict, or the owner reset this peer while it was being made.
                self._forward_batch_to_owner(peer_id, items, profile=profile)
                return

            deleted_ids = [it.msg_id for it in items if it.msg_id]
            content_log = compose_archive(base_context, "\n".join(snippet for _it, _sig, snippet in extracted))

            entry = {
                "connection_id": RELAY_CONNECTION_ID,
                "peer_name": merged_signals["sender_name"],
                "peer_username": merged_signals["sender_username"],
                "peer_bio": merged_signals["sender_bio"],
                "category": verdict.category,
                "confidence": verdict.confidence,
                "reason": verdict.reason_zh,
                "deleted_msg_ids": deleted_ids,
                "content_summary": content_log,
            }
            auto_banned = False
            entry_id: int | None = None
            if verdict.verdict == "spam" and verdict.confidence >= self.adblock.spam_confidence:
                auto_banned = self.adblock._is_auto_ban_enabled(self.owner_user_id)
                # Atomic: loses against any manual decision made since this review started.
                entry_id = store.record_spam(
                    self.owner_user_id, peer_id, status_rev, ban=auto_banned, deleted=True, **entry
                )
                if entry_id is not None:
                    LOG.info("Relay withheld spam of peer %s for owner %s (ban=%s)", peer_id, self.owner_user_id, auto_banned)
                elif self.adblock._is_outreach(self.owner_user_id, peer_id):
                    verdict = alert_only(verdict, _OUTREACH_NOTE)
                else:
                    LOG.info("Relay skipping late spam verdict for peer %s (status changed meanwhile)", peer_id)
                    if store.get_peer(self.owner_user_id, peer_id)["status"] != "blocked":
                        self._forward_batch_to_owner(peer_id, items, profile=profile)
                    return
            if entry_id is not None:
                for it in items:
                    it.settled = True
                if auto_banned:
                    self._spam_entries.remember(peer_id, (entry_id, status_rev + 1))
                try:
                    self._clear_active_peer_if_matches(peer_id)
                except Exception:
                    LOG.exception("Could not clear the active peer %s", peer_id)  # the record stands, so go on
                self._notify_recycle_card(entry_id, verdict, merged_signals, content_log, peer_id, auto_banned=auto_banned)
                return

            if verdict.verdict in ("spam", "suspicious") and verdict.confidence >= self.adblock.suspicious_confidence:
                entry["reason"] = verdict.reason_zh
                entry_id = store.add_recycle_entry(
                    self.owner_user_id, peer_id=peer_id, verdict="suspicious", deleted=False, **entry
                )
                self._forward_batch_to_owner(
                    peer_id,
                    items,
                    profile=profile,
                    suppress_header=True,
                    set_active_peer=False,
                )
                self._notify_suspicious_card(entry_id, verdict, merged_signals, content_log, peer_id, items[-1].msg_id)
                return

            self._forward_batch_to_owner(peer_id, items, profile=profile)

    def _classify_with_fallback(
        self,
        peer_id: int,
        signals: dict[str, Any],
        recent_context: list[str],
    ) -> Verdict | None:
        from main import NoFreeLLMSlot, _today_key

        owner_id = self.owner_user_id
        store = self.adblock.store
        clf, engine_kind = self.adblock._resolve_runtime_classifier(owner_id)
        if engine_kind == "shared":
            raw_lim = self.adblock._daily_llm_limit_for(owner_id)
            eff_lim = raw_lim if raw_lim > 0 else 0
            ok_quota, used_calls = store.try_consume_llm_quota(owner_id, _today_key(), eff_lim)
            if not ok_quota:
                LOG.warning(
                    "Relay daily shared LLM quota exceeded for user %s (%s/%s); forwarding peer %s",
                    owner_id,
                    used_calls,
                    eff_lim,
                    peer_id,
                )
                return None
        elif engine_kind == "default":
            if self.adblock._is_byok_only(owner_id):
                LOG.info("Relay skipping LLM for BYOK-only user %s peer=%s; forwarding", owner_id, peer_id)
                self.adblock._notify_byok_required(owner_id, owner_id)
                return None
            ok_quota, used_calls, limit_calls = self.adblock._try_consume_llm_quota(owner_id)
            if not ok_quota:
                LOG.warning(
                    "Relay daily LLM quota exceeded for user %s (%s/%s); forwarding peer %s",
                    owner_id,
                    used_calls,
                    limit_calls,
                    peer_id,
                )
                return None

        image_bytes = None
        if signals["photo_file_id"]:
            try:
                image_bytes = self.relay_tg.download_file_bytes(signals["photo_file_id"])
            except Exception as exc:
                LOG.warning("Relay photo download failed for %s: %s", peer_id, exc)
        references = signals.get("reference_photo_ids", ())
        source_flags = [signals["photo_file_id"] in references or bool(signals.get("photo_from_reference"))]
        extra_images: list[bytes] = []
        for file_id in signals.get("extra_photo_file_ids") or []:
            try:
                extra_images.append(self.relay_tg.download_file_bytes(file_id))
                source_flags.append(file_id in references)
            except Exception as exc:
                LOG.warning("Relay photo download failed for %s: %s", peer_id, exc)
        signals = {**signals, "extra_images": extra_images, "image_from_reference": source_flags}

        try:
            with self.adblock.llm_slot(owner_id):
                verdict = clf.classify(signals, recent_context, image_bytes)
            if engine_kind == "byok":
                store.increment_daily_byok_usage(owner_id, _today_key())
            guarded = apply_post_llm_guardrails(
                verdict,
                signals,
                suspicious_confidence=self.adblock.suspicious_confidence,
            )
            if guarded is not verdict:
                LOG.info(
                    "Relay post-LLM guardrail downgraded owner=%s peer=%s from %s(%.2f) -> %s(%.2f)",
                    owner_id,
                    peer_id,
                    verdict.verdict,
                    verdict.confidence,
                    guarded.verdict,
                    guarded.confidence,
                )
                verdict = guarded
            LOG.info(
                "Relay LLM verdict owner=%s engine=%s model=%s peer=%s media=%s -> %s (%.2f, %s): %s",
                owner_id,
                engine_kind,
                getattr(clf, "model", ""),
                peer_id,
                signals["media_kind"],
                verdict.verdict,
                verdict.confidence,
                verdict.category,
                verdict.reason_zh,
            )
            return verdict
        except NoFreeLLMSlot:
            LOG.warning("Relay: no free LLM slot for owner=%s; forwarding peer %s unreviewed", owner_id, peer_id)
            if engine_kind != "byok":
                store.refund_llm_quota(owner_id, _today_key())
            self.adblock.notify_reviews_skipped(owner_id, owner_id)
            return None
        except Exception as exc:
            is_parse_err = isinstance(exc, (LLMResponseParseError, ValueError)) and not isinstance(
                exc, urllib.error.HTTPError
            )
            if isinstance(exc, urllib.error.HTTPError):
                err_tag = f"HTTP {exc.code}"
            elif isinstance(exc, LLMResponseParseError):
                err_tag = f"响应解析异常({exc.reason})"
            else:
                err_tag = type(exc).__name__
            LOG.error(
                "Relay LLM classification failed owner=%s engine=%s peer=%s: %s",
                owner_id,
                engine_kind,
                peer_id,
                err_tag,
            )
            if engine_kind == "byok":
                self.adblock._notify_byok_runtime_error(owner_id, owner_id, err_tag, is_parse_error=is_parse_err)
            elif engine_kind == "shared":
                admin_id = self.adblock.allowed_owner_id()
                if admin_id is not None and store.get_user_api_config(admin_id):
                    shared_detail = f"共享通道{err_tag}" if is_parse_err else f"共享通道调用失败({err_tag})"
                    self.adblock._notify_byok_runtime_error(admin_id, admin_id, shared_detail, is_parse_error=is_parse_err)
            return None

    def _forward_to_owner(
        self,
        peer_id: int,
        msg_id: int,
        *,
        msg_sender: dict[str, Any] | None = None,
        profile: dict[str, Any] | None = None,
        suppress_header: bool = False,
        set_active_peer: bool = True,
        preview: str = "",
    ) -> dict[str, Any] | None:
        if not msg_id:
            return None
        try:
            fwd = self.relay_tg.forward_message(
                self.owner_user_id,
                peer_id,
                msg_id,
                disable_notification=False,
            )
        except Exception as exc:
            LOG.error("Relay forwardMessage failed for peer %s msg %s: %s", peer_id, msg_id, exc)
            self._send_undelivered_notice(peer_id, msg_id, msg_sender=msg_sender, profile=profile, preview=preview)
            return None

        try:
            self._after_forward(
                fwd or {},
                peer_id,
                msg_id,
                msg_sender=msg_sender,
                profile=profile,
                suppress_header=suppress_header,
                set_active_peer=set_active_peer,
                preview=preview,
            )
        except Exception:
            # The message itself has arrived; a failed write must not stop the ones behind it.
            LOG.exception("Relay bookkeeping failed for peer %s msg %s", peer_id, msg_id)
        return fwd

    def _after_forward(
        self,
        fwd: dict[str, Any],
        peer_id: int,
        msg_id: int,
        *,
        msg_sender: dict[str, Any] | None,
        profile: dict[str, Any] | None,
        suppress_header: bool,
        set_active_peer: bool,
        preview: str,
    ) -> None:
        fwd_msg_id = int(fwd.get("message_id") or 0)
        if fwd_msg_id:
            self.adblock.store.save_relay_mapping(
                fwd_msg_id,
                peer_id,
                msg_id,
                owner_user_id=self.owner_user_id,
                bot_id=self._bot_id(),
            )

        origin = fwd.get("forward_origin")
        if isinstance(origin, dict):
            is_hidden_forward = origin.get("type") != "user"
        else:
            is_hidden_forward = "forward_from" not in fwd

        now_mono = time.monotonic()
        with self._lock:
            active_changed = False
            if set_active_peer:
                prev_active = self._get_active_peer_id_unlocked()
                if prev_active != peer_id:
                    self._set_active_peer_id_unlocked(peer_id)
                    active_changed = True
            need_header = (
                is_hidden_forward
                or active_changed
                or (self._last_relayed_peer_id != peer_id)
                or (now_mono - self._last_relayed_at > _BURST_HEADER_INTERVAL_SEC)
            )
            self._last_relayed_peer_id = peer_id
            self._last_relayed_at = now_mono

        if set_active_peer:
            self.adblock.store.upsert_relay_recent_peer(
                peer_id,
                owner_user_id=self.owner_user_id,
                bot_id=self._bot_id(),
                last_msg_id=msg_id,
                last_preview=preview,
            )

        if need_header and not suppress_header:
            self._send_sender_header_card(
                peer_id,
                msg_id,
                msg_sender=msg_sender,
                profile=profile,
                is_hidden_forward=is_hidden_forward,
                is_active_target=set_active_peer,
            )

    def _send_undelivered_notice(
        self,
        peer_id: int,
        peer_msg_id: int,
        *,
        msg_sender: dict[str, Any] | None,
        profile: dict[str, Any] | None,
        preview: str,
    ) -> None:
        """Telegram refused the forward: show the text instead, and keep the card answerable by reply."""
        prof = profile or self._get_peer_profile(peer_id, msg_sender or {})
        name, username = self._resolve_peer_display(peer_id, prof)
        sent = self._safe_send(
            self.owner_user_id,
            f"⚠️ <b>有一条消息转发失败</b>，来自 {self.adblock._format_peer_link(peer_id, name, username)}\n"
            f"<blockquote>{html.escape(preview or '[消息]')}</blockquote>\n"
            "可直接<b>回复</b>此卡片回信。",
            disable_notification=False,
        )
        card_mid = int((sent or {}).get("message_id") or 0)
        if card_mid:
            self.adblock.store.save_relay_mapping(
                card_mid,
                peer_id,
                peer_msg_id,
                owner_user_id=self.owner_user_id,
                bot_id=self._bot_id(),
            )

    def _send_sender_header_card(
        self,
        peer_id: int,
        peer_msg_id: int,
        *,
        msg_sender: dict[str, Any] | None = None,
        profile: dict[str, Any] | None = None,
        is_hidden_forward: bool = False,
        is_active_target: bool = False,
    ) -> None:
        prof = profile or self._get_peer_profile(peer_id, msg_sender or {}, cache_fallback=True)
        name, username = self._resolve_peer_display(peer_id, prof)
        peer = self.adblock.store.get_peer(self.owner_user_id, peer_id)
        status = peer["status"]
        peer_link = self.adblock._format_peer_link(peer_id, name, username)
        status_note = " | ✅ 白名单" if status == "trusted" else ""
        target_note = " | 🎯 当前直发" if is_active_target else ""
        hidden_note = (
            "\n🔒 对方开启了转发隐私，请<b>直接发消息</b>或<b>回复此消息/上方转发</b>回信。"
            if is_hidden_forward
            else ""
        )
        bio = str(prof.get("bio") or "").strip()
        bio_line = f"\n🪪 <b>简介</b>：{html.escape(bio[:120])}" if bio else ""
        text = f"💬 <b>来自</b> {peer_link}{status_note}{target_note}{bio_line}{hidden_note}"
        markup = {"inline_keyboard": [self._header_action_buttons(peer_id, status)]}
        sent = self._safe_send(self.owner_user_id, text, reply_markup=markup, disable_notification=True)
        card_mid = int((sent or {}).get("message_id") or 0)
        if card_mid:
            self.adblock.store.save_relay_mapping(
                card_mid,
                peer_id,
                peer_msg_id,
                owner_user_id=self.owner_user_id,
                bot_id=self._bot_id(),
            )

    @staticmethod
    def _header_action_buttons(peer_id: int, status: str) -> list[dict[str, str]]:
        if status == "trusted":
            return [
                {"text": "🚫 拉黑", "callback_data": f"rly_banp:{peer_id}"},
                {"text": "↩️ 移出白名单", "callback_data": f"rly_resetp:{peer_id}"},
            ]
        if status == "blocked":
            return [
                {"text": "✅ 误拦加白", "callback_data": f"rly_allowp:{peer_id}"},
                {"text": "↩️ 取消拉黑", "callback_data": f"rly_resetp:{peer_id}"},
            ]
        return [
            {"text": "✅ 加白", "callback_data": f"rly_allowp:{peer_id}"},
            {"text": "🚫 拉黑", "callback_data": f"rly_banp:{peer_id}"},
        ]

    def _notify_recycle_card(
        self,
        entry_id: int,
        verdict: Verdict,
        signals: dict[str, Any],
        content_log: str,
        peer_id: int,
        *,
        auto_banned: bool,
    ) -> None:
        from main import CATEGORY_LABELS, clip_middle

        title = (
            "🛡️ <b>双向传话已拦截广告并自动拉黑</b>"
            if auto_banned
            else "🛡️ <b>双向传话已拦截广告（未转发给你）</b>"
        )
        auto_ban_line = (
            "🚫 <b>自动屏蔽</b>：已同步加入共享黑名单，后续该账号私聊/传话都将 0 Token 静默丢弃。\n"
            if auto_banned
            else ""
        )
        second_btn = (
            {"text": "↩️ 取消拉黑", "callback_data": f"rly_reset:{entry_id}"}
            if auto_banned
            else {"text": "🚫 永久拉黑", "callback_data": f"rly_ban:{entry_id}"}
        )
        engine = "AI 精判" if verdict.used_llm else "特征快筛"
        cat_label = CATEGORY_LABELS.get(verdict.category, verdict.category)
        text = (
            f"{title}\n"
            f"{self.adblock._format_peer_header(signals['sender_name'], signals['sender_username'], peer_id, signals['sender_bio'])}\n"
            f"🏷️ <b>类型</b>：{html.escape(cat_label)}（{engine} {int(verdict.confidence * 100)}%）\n"
            f"💡 <b>原因</b>：{html.escape(verdict.reason_zh)}\n"
            f"{auto_ban_line}"
            f"📦 <b>回收站存档 #{entry_id}</b>：\n"
            f"<blockquote expandable>{html.escape(clip_middle(content_log, 1500))}</blockquote>"
        )
        markup = {
            "inline_keyboard": [
                [
                    {"text": "✅ 误拦加白并补发", "callback_data": f"rly_allow:{entry_id}"},
                    second_btn,
                ]
            ]
        }
        self._safe_send(self.owner_user_id, text, reply_markup=markup, disable_notification=True)

    def _notify_suspicious_card(
        self,
        entry_id: int,
        verdict: Verdict,
        signals: dict[str, Any],
        content_log: str,
        peer_id: int,
        peer_msg_id: int,
    ) -> None:
        from main import CATEGORY_LABELS, clip_middle

        cat_label = CATEGORY_LABELS.get(verdict.category, verdict.category)
        text = (
            f"🧐 <b>双向传话疑似骚扰提醒（已转发，未切换直发对象，如需回信请直接回复）</b>\n"
            f"{self.adblock._format_peer_header(signals['sender_name'], signals['sender_username'], peer_id, signals['sender_bio'])}\n"
            f"🏷️ <b>类型</b>：{html.escape(cat_label)}（置信度 {int(verdict.confidence * 100)}%）\n"
            f"💡 <b>原因</b>：{html.escape(verdict.reason_zh)}\n"
            f"<blockquote expandable>{html.escape(clip_middle(content_log, 1200))}</blockquote>"
        )
        markup = {
            "inline_keyboard": [
                [
                    {"text": "🚫 拉黑", "callback_data": f"rly_ban:{entry_id}"},
                    {"text": "✅ 正常加白", "callback_data": f"rly_allow:{entry_id}"},
                ]
            ]
        }
        sent = self._safe_send(self.owner_user_id, text, reply_markup=markup, disable_notification=True)
        card_mid = int((sent or {}).get("message_id") or 0)
        if card_mid:
            self.adblock.store.save_relay_mapping(
                card_mid,
                peer_id,
                peer_msg_id,
                owner_user_id=self.owner_user_id,
                bot_id=self._bot_id(),
            )

    def _handle_owner_message(self, msg: dict[str, Any]) -> None:
        msg_id = int(msg.get("message_id") or 0)
        text = str(msg.get("text") or "").strip()
        reply_to = msg.get("reply_to_message")

        if text.startswith("/"):
            head = text.split(None, 1)  # also splits "/setwelcome" from text starting on the next line
            rest = head[1] if len(head) > 1 else ""
            cmd = head[0].split("@", 1)[0].lower()
            if cmd in ("/start", "/status"):
                self._send_status_card()
                return
            if cmd in ("/chats", "/recent"):
                self._send_recent_chats_card(page=0)
                return
            if cmd == "/setwelcome":
                self._handle_setwelcome(rest.strip())
                return
            if cmd in ("/ban", "/allow"):
                self._handle_owner_status_cmd(cmd, rest.strip(), reply_to)
                return
            if cmd == "/clear":
                self._set_active_peer_id(None)
                self._safe_send(
                    self.owner_user_id,
                    "✅ 已取消当前默认直发对象。收到新的非广告消息或手动回复某条消息后会自动重新指向。",
                    disable_notification=False,
                )
                return
            if not (isinstance(reply_to, dict) and reply_to.get("message_id")):
                self._safe_send(
                    self.owner_user_id,
                    "❓ 未识别的指令。可用指令：/chats、/status、/clear、/setwelcome、/ban、/allow。如确实要给对方发送以 / 开头的文本，请直接回复对方的消息。",
                    disable_notification=False,
                )
                return

        if isinstance(reply_to, dict) and reply_to.get("message_id"):
            self._handle_owner_reply(msg_id, int(reply_to["message_id"]))
            return

        active_peer_id = self._get_active_peer_id()
        if active_peer_id is None:
            self._safe_send(
                self.owner_user_id,
                "💡 当前没有默认直发对象。收到非广告消息后会自动指向对方，可发送 /chats 选择最近聊天的人，直接<b>回复</b>某条转发消息，或发送 /status 查看状态。",
                disable_notification=False,
            )
            return

        peer = self.adblock.store.get_peer(self.owner_user_id, active_peer_id)
        if peer["status"] == "blocked":
            self._clear_active_peer_if_matches(active_peer_id)
            self._safe_send(
                self.owner_user_id,
                "⚠️ 原默认直发对象已被拉黑，已自动取消指向。可发送 /chats 选择最近聊天的人，或直接<b>回复</b>某条转发消息来回信。",
                disable_notification=False,
            )
            return

        self._send_owner_message_to_peer(msg_id, active_peer_id, switch_active=False)

    def _build_recent_chats_view(self, page: int = 0) -> tuple[str, dict[str, Any]]:
        store = self.adblock.store
        uid = self.owner_user_id
        active_peer_id = self._get_active_peer_id()
        if active_peer_id is not None and store.get_peer(uid, active_peer_id)["status"] == "blocked":
            self._clear_active_peer_if_matches(active_peer_id)
            active_peer_id = None
        if active_peer_id is not None:
            a_name, a_un = self._resolve_peer_display(active_peer_id)
            active_desc = self.adblock._format_peer_link(active_peer_id, a_name, a_un)
        else:
            active_desc = "无"

        safe_page = max(0, int(page))
        rows, total = store.list_relay_recent_peers(
            owner_user_id=uid,
            bot_id=self._bot_id(),
            limit=_CHATS_PAGE_SIZE,
            offset=safe_page * _CHATS_PAGE_SIZE,
            include_blocked=False,
        )
        max_page = max(0, (total - 1) // _CHATS_PAGE_SIZE) if total > 0 else 0
        if total > 0 and safe_page > max_page:
            safe_page = max_page
            rows, total = store.list_relay_recent_peers(
                owner_user_id=uid,
                bot_id=self._bot_id(),
                limit=_CHATS_PAGE_SIZE,
                offset=safe_page * _CHATS_PAGE_SIZE,
                include_blocked=False,
            )

        buttons: list[list[dict[str, str]]] = []
        if not rows:
            text = (
                "💬 <b>最近聊天对象</b>\n"
                f"🎯 <b>当前直发</b>：{active_desc}\n\n"
                "暂无近期非广告聊天记录。收到新消息后会自动记录在这里。"
            )
        else:
            lines = [
                f"💬 <b>最近聊天对象</b>（共 {total} 人，第 {safe_page + 1}/{max_page + 1} 页）",
                f"🎯 <b>当前直发</b>：{active_desc}",
                "",
            ]
            for idx, row in enumerate(rows, start=safe_page * _CHATS_PAGE_SIZE + 1):
                pid = int(row["peer_id"])
                name, username = self._resolve_peer_display(pid, row.get("profile"))
                peer_link = self.adblock._format_peer_link(pid, name, username)
                preview = str(row.get("last_preview") or "").strip() or "历史消息"
                rel_time = _format_relative_time(int(row.get("last_msg_at") or 0))
                marker = "🎯 " if pid == active_peer_id else ""
                trust_badge = " ✅" if row.get("status") == "trusted" else ""
                lines.append(
                    f"{idx}. {marker}{peer_link}{trust_badge} · {rel_time}\n"
                    f"   └ <code>{html.escape(_truncate_text(preview, 80))}</code>"
                )
                btn_prefix = "🎯 " if pid == active_peer_id else "👤 "
                buttons.append(
                    [
                        {
                            "text": f"{btn_prefix}{_truncate_text(name, 10)}：{_truncate_text(preview, 18)}",
                            "callback_data": f"rly_pick:{pid}:{safe_page}",
                        }
                    ]
                )
            lines.append("\n<i>点击下方按钮即可切换默认直发对象，随后直接发文字/表情/文件回信。</i>")
            text = "\n".join(lines)

        if total > _CHATS_PAGE_SIZE:
            nav_row: list[dict[str, str]] = []
            if safe_page > 0:
                nav_row.append({"text": "⬅️ 上一页", "callback_data": f"rly_chats:{safe_page - 1}"})
            if safe_page < max_page:
                nav_row.append({"text": "下一页 ➡️", "callback_data": f"rly_chats:{safe_page + 1}"})
            if nav_row:
                buttons.append(nav_row)

        footer_row = [{"text": "🔄 刷新", "callback_data": f"rly_chats:{safe_page}"}]
        if active_peer_id is not None:
            footer_row.append({"text": "🧹 取消直发", "callback_data": f"rly_clear:{safe_page}"})
        buttons.append(footer_row)
        return text, {"inline_keyboard": buttons}

    def _send_recent_chats_card(self, page: int = 0) -> None:
        text, markup = self._build_recent_chats_view(page)
        self._safe_send(
            self.owner_user_id,
            text,
            reply_markup=markup,
            disable_notification=False,
        )

    def _send_status_card(self) -> None:
        store = self.adblock.store
        uid = self.owner_user_id
        st = store.stats(uid)
        user_kws = self.adblock._get_user_keywords(uid)
        custom_cfg = store.get_user_api_config(uid)
        if custom_cfg:
            eff_model = str(custom_cfg.get("model") or "").strip() or self.adblock._default_model()
            ai_desc = f"🔑 共享自有 Key（<code>{html.escape(mask_api_key(str(custom_cfg['api_key'])))}</code> | <code>{html.escape(eff_model)}</code>）"
        elif self.adblock._shares_admin_key(uid):
            s_model, _eff, _is_byok = self.adblock._admin_effective_summary()
            ai_desc = f"🤝 共享管理员配置（<code>{html.escape(s_model)}</code>）"
        elif self.adblock._is_byok_only(uid):
            ai_desc = "⚠️ 未配置自有 Key（仅快筛生效，请在主控制台 /apikey 配置）"
        else:
            ai_desc = f"系统默认（<code>{html.escape(self.adblock._default_model())}</code>）"

        active_peer_id = self._get_active_peer_id()
        if active_peer_id is not None and store.get_peer(uid, active_peer_id)["status"] == "blocked":
            self._clear_active_peer_if_matches(active_peer_id)
            active_peer_id = None
        if active_peer_id is not None:
            a_name, a_un = self._resolve_peer_display(active_peer_id)
            active_desc = self.adblock._format_peer_link(active_peer_id, a_name, a_un)
        else:
            active_desc = "无（收到非广告消息或回复他人后自动指向）"

        un = str(self.bot_info.get("username") or "").strip()
        bot_label = f"@{html.escape(un)}" if un else "当前双向机器人"
        welcome = self._get_welcome_text()
        text = (
            f"📮 <b>双向传话与广告拦截状态</b>（{bot_label}）\n\n"
            f"• AI 通道：{ai_desc}\n"
            f"• 当前直发对象：{active_desc}\n"
            f"• 共享白名单：<b>{st['trusted']}</b> | 共享黑名单：<b>{st['blocked']}</b>\n"
            f"• 共享放行词：内置流媒体 + <b>{len(user_kws)}</b> 个自定义词\n"
            f"• 累计拦截：<b>{st['deleted']}</b> 次 | 可疑提醒：<b>{st['flagged']}</b> 次\n"
            f"• 当前欢迎语：<code>{html.escape(welcome[:200])}</code>\n\n"
            "<b>用法说明</b>：\n"
            "• 收到非广告消息会自动把默认直发对象指向对方，直接发文字/表情/文件等即可回信（可发 <code>/clear</code> 取消指向）\n"
            "• 发送 <code>/chats</code> 查看最近聊天对象及最新一条消息，点击即可切换直发目标\n"
            "• 如需回复指定对象，直接<b>回复</b>对方的转发消息或发件人卡片，即可回信并自动切换默认直发对象（同时加白）\n"
            "• 回复消息发送 <code>/ban</code> 或 <code>/allow</code>（也可后跟数字 ID）快速拉黑/加白\n"
            "• 发送 <code>/setwelcome 文案</code> 修改陌生人 /start 欢迎语（<code>/setwelcome -</code> 恢复默认）"
        )
        self._safe_send(self.owner_user_id, text, disable_notification=False)

    def _handle_setwelcome(self, arg: str) -> None:
        store = self.adblock.store
        welcome_key = self._welcome_kv_key()
        if not arg:
            cur = self._get_welcome_text()
            self._safe_send(
                self.owner_user_id,
                f"📝 <b>当前陌生人 /start 欢迎语</b>：\n<code>{html.escape(cur)}</code>\n\n"
                "发送 <code>/setwelcome 新欢迎语</code> 修改，或发送 <code>/setwelcome -</code> 恢复默认。",
                disable_notification=False,
            )
            return
        if arg == "-":
            store.set_kv(welcome_key, "")
            if self.legacy_kv_fallback:
                store.set_kv("relay_welcome", "")
            self._safe_send(
                self.owner_user_id,
                f"↩️ 已恢复默认欢迎语：\n<code>{html.escape(self.default_welcome)}</code>",
                disable_notification=False,
            )
            return
        trimmed = arg[:1000]
        store.set_kv(welcome_key, trimmed)
        self._safe_send(
            self.owner_user_id,
            f"✅ 欢迎语已更新为：\n<code>{html.escape(trimmed)}</code>",
            disable_notification=False,
        )

    def _handle_owner_status_cmd(self, cmd: str, arg: str, reply_to: Any) -> None:
        store = self.adblock.store
        target_id: int | None = None
        if arg and arg.lstrip("-").isdigit():
            target_id = int(arg)
        elif isinstance(reply_to, dict) and reply_to.get("message_id"):
            mapping = store.get_relay_mapping(
                int(reply_to["message_id"]),
                owner_user_id=self.owner_user_id,
                bot_id=self._bot_id(),
            )
            if mapping:
                target_id = int(mapping["peer_id"])

        if target_id is None:
            self._safe_send(
                self.owner_user_id,
                f"用法：请<b>回复</b>对方的转发消息发送 <code>{cmd}</code>，或指定数字 ID：<code>{cmd} 123456789</code>",
                disable_notification=False,
            )
            return

        # Save the decision first: looking up the name can take a network round trip.
        if cmd == "/ban":
            store.set_peer_status(self.owner_user_id, target_id, "blocked", "cmd_ban")
        else:
            store.set_peer_status(self.owner_user_id, target_id, "trusted", "cmd_allow")
        name, username = self._resolve_peer_display(target_id)
        link = self.adblock._format_peer_link(target_id, name, username)
        if cmd == "/ban":
            self._clear_active_peer_if_matches(target_id)
            self._safe_send(
                self.owner_user_id,
                f"🚫 已将 {link} 加入共享黑名单，后续消息将静默拦截。",
                disable_notification=False,
            )
        else:
            self._safe_send(
                self.owner_user_id,
                f"✅ 已将 {link} 加入共享白名单。",
                disable_notification=False,
            )

    def _handle_owner_reply(self, msg_id: int, reply_msg_id: int) -> None:
        store = self.adblock.store
        mapping = store.get_relay_mapping(
            reply_msg_id,
            owner_user_id=self.owner_user_id,
            bot_id=self._bot_id(),
        )
        if not mapping:
            self._safe_send(
                self.owner_user_id,
                "⚠️ 找不到该消息对应的联系人记录（可能是旧平台或系统提示消息）。",
                disable_notification=False,
            )
            return

        peer_id = int(mapping["peer_id"])
        self._send_owner_message_to_peer(msg_id, peer_id, switch_active=True)

    def _send_owner_message_to_peer(
        self,
        msg_id: int,
        peer_id: int,
        *,
        switch_active: bool = False,
    ) -> None:
        store = self.adblock.store
        status_rev = int(store.get_peer(self.owner_user_id, peer_id)["status_rev"])
        try:
            self.relay_tg.copy_message(peer_id, self.owner_user_id, msg_id)
        except TelegramAPIError as exc:
            self._safe_send(
                self.owner_user_id,
                f"⚠️ 回复发送失败（对方可能已停用或屏蔽机器人）：<code>{html.escape(exc.description)}</code>",
                disable_notification=False,
            )
            return
        except Exception as exc:
            # The answer got lost, not necessarily the message. Choosing to reply is a decision either way.
            store.trust_after_reply(self.owner_user_id, peer_id, status_rev)
            self._safe_send(
                self.owner_user_id,
                f"⚠️ 回复发送异常，未能确认是否送达，重发前请先核对：{html.escape(str(exc))}",
                disable_notification=False,
            )
            return

        if not store.trust_after_reply(self.owner_user_id, peer_id, status_rev):
            LOG.info("Relay kept the owner's newer decision for peer %s", peer_id)
            return
        peer = store.get_peer(self.owner_user_id, peer_id)
        prof = peer["profile"]
        if not prof:
            prof = self._get_peer_profile(peer_id, {}, cache_fallback=True)

        if switch_active:
            prev_active = self._set_active_peer_id(peer_id)
            if prev_active is not None and prev_active != peer_id:
                name, username = self._resolve_peer_display(peer_id, prof)
                peer_link = self.adblock._format_peer_link(peer_id, name, username)
                self._safe_send(
                    self.owner_user_id,
                    f"🎯 默认直发对象已切换为 {peer_link}（后续直接发消息将转发给 TA）",
                    disable_notification=True,
                )

    def handle_callback_query(self, cb: dict[str, Any]) -> None:
        cb_id = str(cb["id"])
        uid = int((cb.get("from") or {}).get("id") or 0)
        if uid != self.owner_user_id:
            self.relay_tg.answer_callback_query(cb_id, "无权限操作", show_alert=True)
            return

        data = str(cb.get("data") or "")
        if ":" not in data:
            self.relay_tg.answer_callback_query(cb_id)
            return
        action, raw_id = data.split(":", 1)
        msg_obj = cb.get("message") or {}
        chat_id = int((msg_obj.get("chat") or {}).get("id") or 0)
        message_id = int(msg_obj.get("message_id") or 0)
        store = self.adblock.store

        if action in ("rly_pick", "rly_chats", "rly_clear"):
            if action == "rly_pick":
                parts = raw_id.split(":", 1)
                if not parts[0].lstrip("-").isdigit():
                    self.relay_tg.answer_callback_query(cb_id, "用户 ID 无效")
                    return
                peer_id = int(parts[0])
                page = int(parts[1]) if len(parts) > 1 and parts[1].lstrip("-").isdigit() else 0
                peer = store.get_peer(self.owner_user_id, peer_id)
                if peer["status"] == "blocked":
                    text, markup = self._build_recent_chats_view(page)
                    self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                    self.relay_tg.answer_callback_query(cb_id, "该联系人已被拉黑，无法切换")
                    return
                self._set_active_peer_id(peer_id)
                name, _username = self._resolve_peer_display(peer_id, peer.get("profile"))
                text, markup = self._build_recent_chats_view(page)
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.relay_tg.answer_callback_query(cb_id, f"已切换直发对象：{_truncate_text(name, 16)}")
                return

            page = int(raw_id) if raw_id.lstrip("-").isdigit() else 0
            if action == "rly_clear":
                self._set_active_peer_id(None)
                toast = "已取消默认直发对象"
            else:
                toast = "已刷新"
            text, markup = self._build_recent_chats_view(page)
            self._safe_edit(chat_id, message_id, text, reply_markup=markup)
            self.relay_tg.answer_callback_query(cb_id, toast)
            return

        if action in ("rly_allowp", "rly_banp", "rly_resetp"):
            if not raw_id.lstrip("-").isdigit():
                self.relay_tg.answer_callback_query(cb_id, "用户 ID 无效")
                return
            peer_id = int(raw_id)
            decision = {
                "rly_allowp": ("trusted", "manual_allow"),
                "rly_banp": ("blocked", "manual_ban"),
            }.get(action, ("unknown", "btn_reset"))
            store.set_peer_status(self.owner_user_id, peer_id, *decision)
            name, username = self._resolve_peer_display(peer_id)
            peer_link = self.adblock._format_peer_link(peer_id, name, username)
            if action == "rly_allowp":
                new_status = "trusted"
                status_label = "✅ 已加入共享白名单"
                toast = "已加入白名单"
            elif action == "rly_banp":
                self._clear_active_peer_if_matches(peer_id)
                new_status = "blocked"
                status_label = "🚫 已加入共享黑名单"
                toast = "已加入黑名单"
            else:
                new_status = "unknown"
                status_label = "↩️ 已恢复默认审查"
                toast = "已恢复默认"

            card_text = f"💬 <b>来自</b> {peer_link} | {status_label}"
            markup = {"inline_keyboard": [self._header_action_buttons(peer_id, new_status)]}
            self._safe_edit(chat_id, message_id, card_text, reply_markup=markup)
            self.relay_tg.answer_callback_query(cb_id, toast)
            return

        if action not in ("rly_allow", "rly_ban", "rly_reset"):
            self.relay_tg.answer_callback_query(cb_id)
            return

        try:
            entry_id = int(raw_id)
        except ValueError:
            self.relay_tg.answer_callback_query(cb_id, "记录无效")
            return

        entry = store.get_recycle_entry(entry_id)
        if not entry or int(entry["owner_user_id"]) != self.owner_user_id:
            self.relay_tg.answer_callback_query(cb_id, "找不到该记录")
            return

        peer_id = int(entry["peer_id"])
        peer_link = self.adblock._format_peer_link(peer_id, entry.get("peer_name"), entry.get("peer_username"))

        if action == "rly_allow":
            store.set_peer_status(self.owner_user_id, peer_id, "trusted", "manual_allow")
            entry = store.get_recycle_entry(entry_id) or entry  # messages may have been attached until just now
            prev_active = self._set_active_peer_id(peer_id)
            summary_lines = [ln.strip() for ln in str(entry.get("content_summary") or "").splitlines() if ln.strip()]
            allow_preview = _truncate_text(summary_lines[-1], 200) if summary_lines else ""
            raw_mids = entry.get("deleted_msg_ids") or []
            allow_mid = int(raw_mids[-1]) if raw_mids else 0
            store.upsert_relay_recent_peer(
                peer_id,
                owner_user_id=self.owner_user_id,
                bot_id=self._bot_id(),
                last_msg_id=allow_mid,
                last_preview=allow_preview,
            )
            resend_note = ""
            resent = self._resent_entries.get(entry_id, set())
            missing = [int(m) for m in entry["deleted_msg_ids"] or [] if int(m) not in resent]
            if entry["deleted"] and entry["deleted_msg_ids"] and not missing:
                resend_note = "（原消息此前已补发），"
            elif entry["deleted"] and missing:
                forwarded = 0
                for target_mid in missing:
                    try:
                        fwd = self.relay_tg.forward_message(
                            self.owner_user_id,
                            peer_id,
                            target_mid,
                            disable_notification=False,
                        )
                        fwd_mid = int((fwd or {}).get("message_id") or 0)
                        if fwd_mid:
                            store.save_relay_mapping(
                                fwd_mid,
                                peer_id,
                                target_mid,
                                owner_user_id=self.owner_user_id,
                                bot_id=self._bot_id(),
                            )
                        forwarded += 1
                        resent = resent | {target_mid}
                    except Exception as exc:
                        LOG.warning("Relay resend after allow failed for peer %s msg %s: %s", peer_id, target_mid, exc)
                if forwarded:
                    if len(self._resent_entries) >= _MAX_TRACKED_COLD_PEERS:
                        self._resent_entries.pop(next(iter(self._resent_entries)))
                    self._resent_entries[entry_id] = resent
                if forwarded == len(missing):
                    resend_note = "并已补发原消息给你，"
                elif forwarded:
                    resend_note = f"并已补发 {forwarded}/{len(missing)} 条原消息（再点一次可补发其余），"
                else:
                    resend_note = "（原消息补发失败，但"
            if resend_note.endswith("但"):
                note = f"✅ 已将 {peer_link} 加入共享白名单{resend_note}后续消息将正常转发）。"
            else:
                note = f"✅ 已将 {peer_link} 加入共享白名单{resend_note}后续消息不再拦截。"
            if prev_active is not None and prev_active != peer_id:
                note += "\n🎯 默认直发对象已切换为 TA。"
            follow_markup = {
                "inline_keyboard": [[{"text": "↩️ 撤销加白", "callback_data": f"rly_reset:{entry_id}"}]]
            }
            if len(resent) < len(entry["deleted_msg_ids"] or []) and entry["deleted"]:
                follow_markup["inline_keyboard"][0].insert(
                    0, {"text": "🔁 重试补发", "callback_data": f"rly_allow:{entry_id}"}
                )
            toast = "已加白"
        elif action == "rly_ban":
            store.set_peer_status(self.owner_user_id, peer_id, "blocked", "manual_ban")
            self._clear_active_peer_if_matches(peer_id)
            note = f"🚫 已将 {peer_link} 加入共享黑名单，后续发信将静默拦截。"
            follow_markup = {
                "inline_keyboard": [[{"text": "↩️ 撤销拉黑", "callback_data": f"rly_reset:{entry_id}"}]]
            }
            toast = "已拉黑"
        else:
            store.set_peer_status(self.owner_user_id, peer_id, "unknown", "btn_reset")
            note = f"↩️ 已将 {peer_link} 恢复为默认审查状态。"
            follow_markup = {
                "inline_keyboard": [
                    [
                        {"text": "✅ 加白", "callback_data": f"rly_allow:{entry_id}"},
                        {"text": "🚫 拉黑", "callback_data": f"rly_ban:{entry_id}"},
                    ]
                ]
            }
            toast = "已恢复默认"

        from main import clip_middle

        old_html = (
            f"📦 <b>双向记录 #{entry_id}</b> | {peer_link}\n"
            f"🏷️ 原因：{html.escape(entry['reason'])}\n"
            f"<blockquote expandable>{html.escape(clip_middle(entry['content_summary'], 1400))}</blockquote>\n\n"
            f"{note}"
        )
        self._safe_edit(chat_id, message_id, old_html, reply_markup=follow_markup)
        self.relay_tg.answer_callback_query(cb_id, toast)


def _sleep_interruptibly(
    delay: float,
    stop_check: Callable[[], bool],
    sleep_fn: Callable[[float], None],
) -> None:
    if sleep_fn is time.sleep:
        remaining = delay
        while remaining > 0 and not stop_check():
            step = min(0.5, remaining)
            sleep_fn(step)
            remaining -= step
    else:
        sleep_fn(delay)


def _bootstrap_relay_bot(
    relay_tg: Any,
    relay_service: RelayBotService,
    *,
    stop_check: Callable[[], bool],
    sleep_fn: Callable[[float], None] = time.sleep,
) -> bool:
    attempt = 0
    delay = 2.0
    while not stop_check():
        attempt += 1
        try:
            me = relay_tg.get_me()
            relay_service.bot_info = me
            relay_service.adblock.register_relay_bot(relay_service.owner_user_id, me.get("username"))
            relay_tg.delete_webhook()
            relay_service.sync_bot_commands()
            LOG.info(
                "Started relay bot @%s (id=%s, owner=%s)",
                me.get("username"),
                me.get("id"),
                relay_service.owner_user_id,
            )
            return True
        except TelegramAPIError as exc:
            if exc.code in (401, 404):
                LOG.error("Relay bot token invalid/rejected (%s); relay loop disabled", exc)
                return False
            LOG.warning("Relay bootstrap failed (attempt %d, retrying in %.0fs): %s", attempt, delay, exc)
        except Exception as exc:
            # Anything else (dropped connection, non-JSON proxy answer) is worth retrying, not a dead bot.
            LOG.warning("Relay bootstrap failed (attempt %d, retrying in %.0fs): %s", attempt, delay, exc)
        _sleep_interruptibly(delay, stop_check, sleep_fn)
        delay = min(30.0, delay * 2.0)
    return False


def _safe_relay_dispatch(relay_service: RelayBotService, upd: dict[str, Any]) -> None:
    try:
        relay_service.handle_update(upd)
    except Exception:
        LOG.exception("Unhandled error processing relay update %s", upd.get("update_id"))


def run_relay_loop(
    relay_tg: Any,
    relay_service: RelayBotService,
    *,
    stop_check: Callable[[], bool],
    poll_timeout: int = 10,
) -> None:
    if not _bootstrap_relay_bot(relay_tg, relay_service, stop_check=stop_check):
        return

    store = relay_service.adblock.store
    offset_key = relay_service._offset_kv_key()
    saved_offset = store.get_kv(offset_key)
    if saved_offset is None and relay_service.legacy_kv_fallback:
        saved_offset = store.get_kv("relay_update_offset")
    offset: int | None = int(saved_offset) if saved_offset else None

    from main import poll_once

    owner_id = relay_service.owner_user_id
    # The owner's messages and buttons run in order on their own lane, never behind a stranger's review.
    owner_lane = KeyedSerialExecutor(1, f"rly-own-{owner_id}")
    peer_lane = KeyedSerialExecutor(4, f"rly-{owner_id}")

    def _dispatch(upd: dict[str, Any]) -> None:
        obj = upd.get("message") or upd.get("edited_message") or upd.get("callback_query") or {}
        sender_id = (obj.get("from") or {}).get("id")
        if sender_id == owner_id or "callback_query" in upd:
            owner_lane.submit("owner", _safe_relay_dispatch, relay_service, upd)
        else:
            peer_lane.submit(sender_id, _safe_relay_dispatch, relay_service, upd)

    try:
        while not stop_check():
            try:
                offset = poll_once(
                    relay_tg,
                    store,
                    offset_key,
                    offset,
                    _dispatch,
                    stop_check=stop_check,
                    timeout=poll_timeout,
                    allowed_updates=["message", "edited_message", "callback_query"],
                )
            except TelegramAPIError as exc:
                if exc.code in (401, 404):
                    LOG.error("Relay bot token rejected during polling (%s); stopping relay loop", exc)
                    break
                if exc.code == 409:
                    LOG.warning("409 Conflict on relay getUpdates (old webhook/instance active?); backing off 5s")
                    _sleep_interruptibly(5.0, stop_check, time.sleep)
                else:
                    LOG.warning("Relay Telegram API error: %s", exc)
                    _sleep_interruptibly(max(3.0, min(60.0, exc.retry_after or 0.0)), stop_check, time.sleep)
            except Exception as exc:
                LOG.warning("Relay polling error: %s", exc)
                _sleep_interruptibly(3.0, stop_check, time.sleep)
    finally:
        peer_lane.shutdown()
        relay_service.flush_pending_bursts()
        owner_lane.shutdown()

    LOG.info("Relay loop stopped cleanly.")


@dataclass
class _ManagedRelay:
    bot_id: int
    owner_user_id: int
    username: str
    token: str
    source: str
    stop_event: threading.Event
    thread: threading.Thread
    service: RelayBotService


class RelayManager:
    """Lifecycle manager for static (.env) and dynamic (DB) two-way relay bots."""

    def __init__(
        self,
        adblock: AdBlockService,
        *,
        client_factory: Callable[[str], Any] | None = None,
        poll_timeout: int = 10,
        burst_window_sec: float = DEFAULT_RELAY_BURST_WINDOW_SEC,
    ) -> None:
        if client_factory is None:
            from tg_api import TelegramClient

            client_factory = TelegramClient
        self.adblock = adblock
        self.client_factory = client_factory
        self.poll_timeout = max(1, int(poll_timeout))
        self.burst_window_sec = max(0.0, min(5.0, float(burst_window_sec)))
        self._global_stop = threading.Event()
        self._lock = threading.Lock()
        self._entries: dict[int, _ManagedRelay] = {}

    @staticmethod
    def _entry_username(entry: _ManagedRelay) -> str:
        runtime_un = str(entry.service.bot_info.get("username") or "").lstrip("@").strip()
        return runtime_un or entry.username

    @classmethod
    def _entry_summary(cls, entry: _ManagedRelay) -> dict[str, Any]:
        return {
            "bot_id": entry.bot_id,
            "owner_user_id": entry.owner_user_id,
            "username": cls._entry_username(entry),
            "source": entry.source,
            "running": entry.thread.is_alive() and not entry.stop_event.is_set(),
        }

    def _is_username_held_locked(self, owner_user_id: int, username: str) -> bool:
        if not username:
            return False
        for entry in self._entries.values():
            if entry.owner_user_id != owner_user_id:
                continue
            runtime_un = str(entry.service.bot_info.get("username") or "").lstrip("@").strip()
            if username in (entry.username, runtime_un):
                return True
        return False

    def get_bot_entry(self, bot_id: int) -> dict[str, Any] | None:
        with self._lock:
            entry = self._entries.get(int(bot_id))
            return self._entry_summary(entry) if entry else None

    def list_owner_entries(self, owner_user_id: int) -> list[dict[str, Any]]:
        uid = int(owner_user_id)
        with self._lock:
            matched = [self._entry_summary(e) for e in self._entries.values() if e.owner_user_id == uid]
        matched.sort(key=lambda item: (0 if item["source"] == "env" else 1, item["bot_id"]))
        return matched

    def start_bot(
        self,
        cfg: RelayBotConfig,
        *,
        source: str = "db",
        bot_id: int | None = None,
        preverified_me: dict[str, Any] | None = None,
    ) -> tuple[bool, str]:
        if self._global_stop.is_set():
            return False, "服务正在停止。"

        if preverified_me and str(preverified_me.get("id") or "").lstrip("-").isdigit():
            resolved_bot_id = int(preverified_me["id"])
        elif bot_id:
            resolved_bot_id = int(bot_id)
        else:
            parsed = parse_bot_token(cfg.token)
            if parsed is not None:
                resolved_bot_id = parsed[0]
            else:
                prefix = cfg.token.split(":", 1)[0].strip()
                resolved_bot_id = int(prefix) if prefix.isdigit() else 0

        main_bid = int(self.adblock.bot_info.get("id") or 0)
        if resolved_bot_id and main_bid and resolved_bot_id == main_bid:
            return False, "不能绑定当前广告拦截主机器人本身作为双向机器人。"
        # A cloud relay remains registered with the anti-spam service, but it
        # must never bootstrap polling, which would delete its cloud webhook.
        cloud = str(resolved_bot_id) == os.environ.get("RELAY_SERVERLESS_BOT_ID", "")
        if cloud and source != "env":
            return False, "该机器人由云端接收消息，不能在面板重复绑定。"

        init_un = ""
        if preverified_me:
            init_un = str(preverified_me.get("username") or "").lstrip("@").strip()

        with self._lock:
            existing = self._entries.get(resolved_bot_id) if resolved_bot_id else None
            if existing is not None:
                if existing.owner_user_id != cfg.owner_user_id:
                    return False, "该机器人已绑定到其他账号。"
                if existing.source == "env" and source != "env":
                    return False, "该机器人已由服务器环境变量静态托管。"
                if existing.token == cfg.token and existing.thread.is_alive() and not existing.stop_event.is_set():
                    return True, "already_running"
                existing.stop_event.set()

            stop_event = threading.Event()
            relay_tg = self.client_factory(cfg.token)
            relay_service = RelayBotService(
                self.adblock,
                relay_tg,
                owner_user_id=cfg.owner_user_id,
                default_welcome=cfg.default_welcome,
                legacy_kv_fallback=cfg.legacy_kv_fallback,
                burst_window_sec=self.burst_window_sec,
            )
            if preverified_me:
                relay_service.bot_info = dict(preverified_me)
                if init_un:
                    self.adblock.register_relay_bot(cfg.owner_user_id, init_un)

            def _run_entry(ent: _ManagedRelay, tg_client: Any) -> None:
                try:
                    def stopping() -> bool:
                        return self._global_stop.is_set() or ent.stop_event.is_set()
                    if cloud:
                        from cloud_backend import run_backend
                        run_backend(ent.service, ent.bot_id, stopping)
                    else:
                        run_relay_loop(tg_client, ent.service, stop_check=stopping, poll_timeout=self.poll_timeout)
                finally:
                    runtime_un = str(ent.service.bot_info.get("username") or "").lstrip("@").strip()
                    to_unreg: list[str] = []
                    with self._lock:
                        if self._entries.get(ent.bot_id) is ent:
                            self._entries.pop(ent.bot_id, None)
                        for candidate in (ent.username, runtime_un):
                            if candidate and candidate not in to_unreg and not self._is_username_held_locked(
                                ent.owner_user_id, candidate
                            ):
                                to_unreg.append(candidate)
                    for un in to_unreg:
                        self.adblock.unregister_relay_bot(ent.owner_user_id, un)

            entry = _ManagedRelay(
                bot_id=resolved_bot_id,
                owner_user_id=cfg.owner_user_id,
                username=init_un,
                token=cfg.token,
                source=source,
                stop_event=stop_event,
                thread=threading.Thread(),
                service=relay_service,
            )
            thread = threading.Thread(
                target=_run_entry,
                args=(entry, relay_tg),
                daemon=True,
                name=f"relay-bot-{cfg.owner_user_id}-{resolved_bot_id}",
            )
            entry.thread = thread
            self._entries[resolved_bot_id] = entry
            thread.start()
            return True, "started"

    def stop_bot(self, bot_id: int, *, allow_env: bool = False) -> bool:
        bid = int(bot_id)
        to_unreg: list[str] = []
        owner_id = 0
        with self._lock:
            entry = self._entries.get(bid)
            if entry is None:
                return False
            if entry.source == "env" and not allow_env:
                return False
            self._entries.pop(bid, None)
            entry.stop_event.set()
            owner_id = entry.owner_user_id
            runtime_un = str(entry.service.bot_info.get("username") or "").lstrip("@").strip()
            for candidate in (entry.username, runtime_un):
                if candidate and candidate not in to_unreg and not self._is_username_held_locked(owner_id, candidate):
                    to_unreg.append(candidate)
        for un in to_unreg:
            self.adblock.unregister_relay_bot(owner_id, un)
        return True

    def stop_owner_bots(self, owner_user_id: int) -> int:
        uid = int(owner_user_id)
        with self._lock:
            target_ids = [
                bid
                for bid, entry in self._entries.items()
                if entry.owner_user_id == uid and entry.source == "db"
            ]
        stopped = 0
        for bid in target_ids:
            if self.stop_bot(bid, allow_env=False):
                stopped += 1
        return stopped

    def stop_all(self, timeout: float = 3.0) -> None:
        self._global_stop.set()
        with self._lock:
            entries = list(self._entries.values())
            for entry in entries:
                entry.stop_event.set()
        deadline = time.monotonic() + max(0.0, float(timeout))
        # Deliver held messages first: the loops themselves may sit in a long poll for several seconds.
        flushes = [
            threading.Thread(
                target=entry.service.flush_pending_bursts,
                args=(max(1.0, float(timeout)),),
                daemon=True,
                name=f"rly-stop-{entry.bot_id}",
            )
            for entry in entries
        ]
        for flush in flushes:
            flush.start()
        for flush in flushes:
            flush.join(timeout=max(1.0, deadline - time.monotonic()))
        for entry in entries:
            entry.thread.join(timeout=max(0.0, deadline - time.monotonic()))
            if not entry.service.wait_idle(deadline - time.monotonic()):
                LOG.warning("Relay bot %s still has reviews running at shutdown", entry.bot_id)
