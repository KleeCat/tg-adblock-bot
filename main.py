"""Telegram Business direct-connected private-chat ad blocker & recycle bin."""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import html
import json
import logging
import os
from pathlib import Path
import re
import signal
import sys
import threading
import time
import urllib.error
from typing import Any

from db import LIMIT_BYOK_ONLY, MAX_CONTENT_SUMMARY_CHARS, Store
from detector import (
    DEFAULT_STREAMING_DISPLAY_LABELS,
    LLMResponseParseError,
    OpenAIClassifier,
    Verdict,
    alert_only,
    apply_post_llm_guardrails,
    build_snippet,
    content_fingerprint,
    extract_signals,
    fast_rule_check,
    is_service_message,
    mask_api_key,
    normalize_reasoning_effort,
    validate_base_url,
)
from dispatch import KeyedLocks, KeyedSerialExecutor, RecentValues
from tg_api import TelegramAPIError, TelegramClient

LOG = logging.getLogger("tg-adblock")

DEFAULT_BOT_COMMANDS: list[dict[str, str]] = [
    {"command": "status", "description": "打开拦截控制台与运行状态"},
    {"command": "apikey", "description": "配置或测试自有 API Key"},
    {"command": "relay", "description": "绑定或管理我的双向传话机器人"},
    {"command": "recent", "description": "查看最近 10 条回收站拦截记录"},
    {"command": "whitelist", "description": "查看或管理白名单"},
    {"command": "blacklist", "description": "查看或管理黑名单"},
    {"command": "keywords", "description": "查看或管理流媒体与自定义放行词"},
    {"command": "id", "description": "查看自己的 Telegram 数字 ID"},
]

ADMIN_BOT_COMMANDS: list[dict[str, str]] = [
    {"command": "status", "description": "打开拦截控制台与运行状态"},
    {"command": "apikey", "description": "配置或测试自有 API Key"},
    {"command": "relay", "description": "绑定或管理我的双向传话机器人"},
    {"command": "recent", "description": "查看最近 10 条回收站拦截记录"},
    {"command": "whitelist", "description": "查看或管理白名单"},
    {"command": "blacklist", "description": "查看或管理黑名单"},
    {"command": "users", "description": "管理授权用户与共享配置"},
    {"command": "keywords", "description": "查看或管理流媒体与自定义放行词"},
    {"command": "id", "description": "查看自己的 Telegram 数字 ID"},
]

CATEGORY_LABELS = {
    "black_market": "灰产/黑产引流",
    "porn_gambling": "色情/博彩引流",
    "scam_phishing": "诈骗/钓鱼",
    "promo_ad": "营销推广广告",
    "profile_bio_spam": "个人简介引流",
    "pig_butchering_bait": "疑似杀猪盘搭讪",
    "normal": "正常沟通",
}

TRUST_REASON_LABELS = {
    "owner_replied": "你主动回过消息",
    "manual_allow": "按钮加白",
    "cmd_allow": "指令加白",
    "manual_ban": "按钮拉黑",
    "cmd_ban": "指令拉黑",
    "auto_spam_ban": "秒删自动拉黑",
    "cmd_reset": "已恢复默认",
    "btn_reset": "已恢复默认",
}

REASONING_EFFORT_LABELS = {
    "": "默认（不传参数）",
    "none": "关闭 (none)",
    "minimal": "极低 (minimal)",
    "low": "低 (low)",
    "medium": "中 (medium)",
    "high": "高 (high)",
    "xhigh": "极高 (xhigh)",
}

REASONING_EFFORT_SHORT = {
    "": "默认",
    "none": "关闭",
    "minimal": "极低",
    "low": "低",
    "medium": "中",
    "high": "高",
    "xhigh": "极高",
}

MODELS_PAGE_SIZE = 8
DEFAULT_BYOK_BASE_URL = "https://api.openai.com/v1"
SKIP_TOKENS = {"跳过", "默认", "自动", "skip", "default", "auto", "-", ".", "。", "回车"}
AUTO_DETECT_FALLBACK_MODELS = ("gpt-4o-mini", "gpt-5-mini", "gpt-4.1-mini", "deepseek-chat", "deepseek-flash")

_TG_USER_LINK_RE = re.compile(r'<a href="tg://user\?id=-?\d+">(.*?)</a>')
_CN_TZ = timezone(timedelta(hours=8))
MAX_USER_RELAY_BOTS = 3
MAX_PARALLEL_LLM_CALLS = 12
MAX_PARALLEL_LLM_CALLS_PER_OWNER = 4
_OUTREACH_NOTE = "你名下曾先发消息给 TA，仅提醒"
# Greeting and away messages, and answers by chat bots, follow the stranger's message within seconds.
AUTOMATIC_ANSWER_WINDOW_SEC = 120
LLM_SLOT_WAIT_SEC = 60.0  # longer than one classification may take
DELETE_RETRY_WAIT_SEC = 5.0  # flood wait accepted before a deletion is reported as failed
MAX_DEFERRED_SENDS = 50
MAX_DEFERRED_WAIT_SEC = 120.0
RELAY_STOP_TIMEOUT_SEC = 25.0  # must outlast one relay long poll (10s) plus flushing held messages


def _today_key() -> str:
    return datetime.now(_CN_TZ).strftime("%Y-%m-%d")


def _short_label(text: str, max_len: int = 9) -> str:
    clean = " ".join(text.split())
    if len(clean) <= max_len:
        return clean
    return clean[: max_len - 1] + "…"


def compose_archive(prior_context: list[str], current: str, limit: int = MAX_CONTENT_SUMMARY_CHARS) -> str:
    """Join messages for the recycle bin. The judged message comes first in priority; oldest context goes first."""
    kept = [current[:limit]]
    used = len(kept[0])
    for older in reversed(prior_context):
        used += len(older) + 1
        if used > limit:
            break
        kept.append(older)
    return "\n".join(reversed(kept))


def clip_middle(text: str, limit: int) -> str:
    """Shorten for display while keeping both ends, because the judged message sits at the end."""
    if len(text) <= limit:
        return text
    head = limit // 3
    return f"{text[:head]}\n…（中间省略）…\n{text[-(limit - head):]}"


def load_dotenv(dotenv_path: Path) -> None:
    if not dotenv_path.is_file():
        return
    for raw_line in dotenv_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip()
        val = v.strip().strip("'").strip('"')
        if key and key not in os.environ:
            os.environ[key] = val


def _is_automatic(msg: dict[str, Any]) -> bool:
    """Greeting, away or scheduled message, or one sent by a bot on the owner's behalf."""
    return bool(msg.get("is_from_offline") or msg.get("sender_business_bot"))


def _sent_at(msg: dict[str, Any]) -> int:
    return int(msg.get("date") or time.time())


class NoFreeLLMSlot(Exception):
    """The model was never asked: too many reviews at once. Says nothing about anybody's API key."""


class AdBlockService:
    def __init__(
        self,
        store: Store,
        tg: TelegramClient,
        classifier: OpenAIClassifier,
        *,
        explicit_owner_id: int | None = None,
        extra_allowed_ids: set[int] | None = None,
        default_daily_llm_limit: int = LIMIT_BYOK_ONLY,
        spam_confidence: float = 0.82,
        suspicious_confidence: float = 0.55,
        cold_start_max_messages: int = 6,
        classifier_factory: Callable[..., Any] | None = None,
        resolve_base_url_dns: bool = True,
        relay_manager: Any = None,
        relay_client_factory: Callable[[str], Any] | None = None,
    ) -> None:
        self.store = store
        self.tg = tg
        self.classifier = classifier
        self.explicit_owner_id = explicit_owner_id
        self.extra_allowed_ids: set[int] = set(extra_allowed_ids or set())
        self.default_daily_llm_limit = max(LIMIT_BYOK_ONLY, int(default_daily_llm_limit))
        self.spam_confidence = spam_confidence
        self.suspicious_confidence = suspicious_confidence
        self.cold_start_max_messages = cold_start_max_messages
        self._classifier_factory: Callable[..., Any] = classifier_factory or OpenAIClassifier
        self._resolve_base_url_dns = resolve_base_url_dns
        self.relay_manager = relay_manager
        self._relay_client_factory: Callable[[str], Any] = relay_client_factory or TelegramClient
        self.bot_info: dict[str, Any] = {}
        self.relay_bot_username: str | None = None
        self.relay_bot_usernames: dict[int, list[str]] = {}
        self._state_lock = threading.Lock()
        self._last_removed_users: dict[int, dict[str, Any]] = {}
        self._wiz_state: dict[int, dict[str, Any]] = {}
        self._model_list_cache: dict[int, tuple[float, list[str]]] = {}
        self._last_key_err_notified: dict[int, float] = {}
        self._last_byok_req_notified: dict[int, float] = {}
        self.review_locks = KeyedLocks()
        self._keywords_lock = threading.RLock()
        self._reviewed_content = RecentValues(5000)
        self._llm_cond = threading.Condition()
        self._llm_running: dict[int, int] = {}  # owner -> model calls in progress
        self._llm_waiting: dict[int, int] = {}  # owner -> reviews waiting for a slot
        self._last_busy_notified: dict[int, float] = {}
        self._unrecorded_incoming = RecentValues(2000)  # (connection, chat) -> date of a message not in the database
        self._ban_questions = RecentValues(2000)  # (owner, peer) -> status_rev of the ban last asked about
        self._pending_service_msgs = RecentValues(2000)  # (owner, peer) -> (status_rev, [(msg_id, pinned_mid), ...])
        self._recently_deleted_spam_ids = RecentValues(2000)  # (owner, peer) -> (status_rev, tuple[int, ...])
        self._service_track_lock = threading.Lock()
        self._deferred_sends = 0

    @contextmanager
    def llm_slot(self, owner_id: int) -> Iterator[None]:
        """Bound parallel model calls. An owner above the per-owner share yields to owners below it."""
        running, waiting = self._llm_running, self._llm_waiting

        def _change(counts: dict[int, int], by: int) -> None:
            counts[owner_id] = counts.get(owner_id, 0) + by
            if counts[owner_id] <= 0:
                del counts[owner_id]

        def _free() -> bool:
            if sum(running.values()) >= MAX_PARALLEL_LLM_CALLS:
                return False
            return running.get(owner_id, 0) < MAX_PARALLEL_LLM_CALLS_PER_OWNER or not any(
                other != owner_id and running.get(other, 0) < MAX_PARALLEL_LLM_CALLS_PER_OWNER for other in waiting
            )

        with self._llm_cond:
            _change(waiting, 1)
            try:
                if not self._llm_cond.wait_for(_free, LLM_SLOT_WAIT_SEC):
                    raise NoFreeLLMSlot("no free LLM slot")
                _change(running, 1)
            finally:
                _change(waiting, -1)
                self._llm_cond.notify_all()
        try:
            yield
        finally:
            with self._llm_cond:
                _change(running, -1)
                self._llm_cond.notify_all()

    def register_relay_bot(self, owner_user_id: int, username: str | None) -> None:
        clean_un = str(username or "").lstrip("@").strip()
        if not clean_un:
            return
        uid = int(owner_user_id)
        with self._state_lock:
            existing = self.relay_bot_usernames.setdefault(uid, [])
            if clean_un not in existing:
                existing.append(clean_un)
            if not self.relay_bot_username:
                self.relay_bot_username = clean_un

    def unregister_relay_bot(self, owner_user_id: int, username: str | None) -> None:
        clean_un = str(username or "").lstrip("@").strip()
        if not clean_un:
            return
        uid = int(owner_user_id)
        with self._state_lock:
            existing = self.relay_bot_usernames.get(uid)
            if existing and clean_un in existing:
                existing.remove(clean_un)
                if not existing:
                    self.relay_bot_usernames.pop(uid, None)
            if self.relay_bot_username == clean_un:
                all_remaining = [u for uns in self.relay_bot_usernames.values() for u in uns]
                self.relay_bot_username = all_remaining[0] if all_remaining else None

    def get_relay_bot_usernames(self, owner_user_id: int) -> list[str]:
        with self._state_lock:
            return list(self.relay_bot_usernames.get(int(owner_user_id), []))

    def allowed_owner_id(self) -> int | None:
        if self.explicit_owner_id:
            return self.explicit_owner_id
        saved_primary = self.store.get_kv("primary_owner_id")
        if saved_primary and saved_primary.isdigit():
            return int(saved_primary)
        return None

    def is_admin(self, user_id: int) -> bool:
        admin_id = self.allowed_owner_id()
        return admin_id is not None and user_id == admin_id

    def is_owner(self, user_id: int) -> bool:
        if self.is_admin(user_id):
            return True
        if user_id in self.extra_allowed_ids:
            return True
        return self.store.get_allowed_user(user_id) is not None

    def has_any_owner(self) -> bool:
        return self.allowed_owner_id() is not None

    def _sync_admin_commands(self, admin_id: int | None) -> None:
        if not admin_id or not hasattr(self.tg, "set_my_commands"):
            return
        try:
            self.tg.set_my_commands(
                ADMIN_BOT_COMMANDS,
                scope={"type": "chat", "chat_id": int(admin_id)},
            )
        except Exception as exc:
            LOG.warning("setMyCommands (admin chat=%s) skipped: %s", admin_id, exc)

    def sync_bot_commands(self) -> None:
        if not hasattr(self.tg, "set_my_commands"):
            return
        try:
            self.tg.set_my_commands(DEFAULT_BOT_COMMANDS)
        except Exception as exc:
            LOG.warning("setMyCommands (default) skipped: %s", exc)
        self._sync_admin_commands(self.allowed_owner_id())

    def _daily_llm_limit_for(self, user_id: int) -> int:
        if self.is_admin(user_id):
            return 0
        rec = self.store.get_allowed_user(user_id)
        if rec is not None:
            return max(LIMIT_BYOK_ONLY, int(rec["daily_llm_limit"]))
        return self.default_daily_llm_limit

    def _is_byok_only(self, user_id: int) -> bool:
        return not self.is_admin(user_id) and self._daily_llm_limit_for(user_id) < 0

    def _is_auto_ban_enabled(self, owner_id: int) -> bool:
        return self.store.get_kv(f"auto_ban_spam:{owner_id}") != "0"

    def _set_auto_ban_enabled(self, owner_id: int, enabled: bool) -> None:
        self.store.set_kv(f"auto_ban_spam:{owner_id}", "1" if enabled else "0")

    def _get_user_keywords(self, owner_id: int) -> list[str]:
        raw = self.store.get_kv(f"whitelist_keywords:{owner_id}")
        if not raw:
            return []
        try:
            arr = json.loads(raw)
        except Exception:
            return []
        if not isinstance(arr, list):
            return []
        out: list[str] = []
        seen: set[str] = set()
        for item in arr:
            s = str(item or "").strip()[:32]
            if s and s.lower() not in seen:
                seen.add(s.lower())
                out.append(s)
        return out[:50]

    def _set_user_keywords(self, owner_id: int, keywords: list[str]) -> list[str]:
        clean: list[str] = []
        seen: set[str] = set()
        for item in keywords:
            s = str(item or "").strip()[:32]
            if s and s.lower() not in seen:
                seen.add(s.lower())
                clean.append(s)
                if len(clean) >= 50:
                    break
        self.store.set_kv(f"whitelist_keywords:{owner_id}", json.dumps(clean, ensure_ascii=False))
        return clean

    def _add_user_keywords(self, owner_id: int, raw_text: str) -> tuple[list[str], list[str]]:
        with self._keywords_lock:
            return self._add_user_keywords_locked(owner_id, raw_text)

    def _add_user_keywords_locked(self, owner_id: int, raw_text: str) -> tuple[list[str], list[str]]:
        existing = self._get_user_keywords(owner_id)
        seen = {k.lower() for k in existing}
        tokens = [t.strip()[:32] for t in re.split(r"[\s,，、;；\n]+", raw_text or "") if t.strip()]
        added: list[str] = []
        for tok in tokens:
            if tok.lower() in seen:
                continue
            if len(existing) + len(added) >= 50:
                break
            seen.add(tok.lower())
            added.append(tok)
        updated = self._set_user_keywords(owner_id, existing + added) if added else existing
        return added, updated

    def _remove_user_keywords(self, owner_id: int, raw_text: str) -> tuple[list[str], list[str]]:
        targets = {t.strip().lower() for t in re.split(r"[\s,，、;；\n]+", raw_text or "") if t.strip()}
        with self._keywords_lock:
            existing = self._get_user_keywords(owner_id)
            removed = [k for k in existing if k.lower() in targets]
            kept = [k for k in existing if k.lower() not in targets]
            updated = self._set_user_keywords(owner_id, kept) if removed else existing
        return removed, updated

    def _shares_admin_key(self, user_id: int) -> bool:
        if self.is_admin(user_id):
            return False
        rec = self.store.get_allowed_user(user_id)
        return bool(rec and int(rec.get("share_admin_key") or 0))

    def _admin_effective_summary(self) -> tuple[str, str, bool]:
        admin_id = self.allowed_owner_id()
        if admin_id is not None:
            acfg = self.store.get_user_api_config(admin_id)
            if acfg:
                eff_model = str(acfg.get("model") or "").strip() or self._default_model()
                eff_effort = str(acfg.get("reasoning_effort") or "").strip().lower()
                return eff_model, eff_effort, True
        return self._default_model(), "", False

    def _try_consume_llm_quota(self, user_id: int) -> tuple[bool, int, int]:
        limit = self._daily_llm_limit_for(user_id)
        ok, used = self.store.try_consume_llm_quota(user_id, _today_key(), limit)
        return ok, used, limit

    def _default_base_url(self) -> str:
        return str(getattr(self.classifier, "base_url", "https://api.openai.com/v1")).rstrip("/")

    def _default_model(self) -> str:
        return str(getattr(self.classifier, "model", "gpt-6.2-sol")).strip() or "gpt-6.2-sol"

    def _make_classifier(
        self,
        base_url: str,
        api_key: str,
        model: str,
        reasoning_effort: str = "",
    ) -> Any:
        try:
            return self._classifier_factory(base_url, api_key, model, reasoning_effort=reasoning_effort)
        except TypeError:
            inst = self._classifier_factory(base_url, api_key, model)
            if hasattr(inst, "reasoning_effort"):
                inst.reasoning_effort = reasoning_effort
            return inst

    def _resolve_classifier_for(self, owner_id: int) -> tuple[Any, bool, dict[str, Any] | None]:
        cfg = self.store.get_user_api_config(owner_id)
        if not cfg:
            return self.classifier, False, None
        eff_base = (str(cfg.get("base_url") or "").strip() or self._default_base_url()).rstrip("/")
        eff_model = str(cfg.get("model") or "").strip() or self._default_model()
        eff_reasoning = str(cfg.get("reasoning_effort") or "").strip().lower()
        clf = self._make_classifier(eff_base, str(cfg["api_key"]), eff_model, eff_reasoning)
        return clf, True, cfg

    def _resolve_runtime_classifier(self, owner_id: int) -> tuple[Any, str]:
        clf, is_byok, _cfg = self._resolve_classifier_for(owner_id)
        if is_byok:
            return clf, "byok"
        if self._shares_admin_key(owner_id):
            admin_id = self.allowed_owner_id()
            if admin_id is not None:
                aclf, _a_byok, _acfg = self._resolve_classifier_for(admin_id)
                return aclf, "shared"
            return self.classifier, "shared"
        return self.classifier, "default"

    def _set_wiz_state(self, uid: int, state: dict[str, Any], ttl_sec: float = 300.0) -> None:
        copied = dict(state)
        copied["expires_at"] = time.monotonic() + ttl_sec
        with self._state_lock:
            self._wiz_state[uid] = copied

    def _get_wiz_state(self, uid: int) -> dict[str, Any] | None:
        now = time.monotonic()
        with self._state_lock:
            st = self._wiz_state.get(uid)
            if not st:
                return None
            if now > float(st.get("expires_at") or 0.0):
                self._wiz_state.pop(uid, None)
                return None
            return dict(st)

    def _clear_wiz_state(self, uid: int) -> str | None:
        with self._state_lock:
            st = self._wiz_state.pop(uid, None)
            return str(st.get("step")) if st else None

    def _start_apikey_wizard(self, uid: int) -> tuple[str, dict[str, Any]]:
        self._set_wiz_state(uid, {"step": "base", "base_url": "", "api_key": "", "models": []})
        return self._build_wiz_base_view()

    def _get_cached_models(self, uid: int, max_age: float = 300.0) -> list[str] | None:
        now = time.monotonic()
        with self._state_lock:
            cached = self._model_list_cache.get(uid)
            if cached and (now - cached[0]) <= max_age:
                return list(cached[1])
            return None

    def _set_cached_models(self, uid: int, models: list[str]) -> None:
        with self._state_lock:
            self._model_list_cache[uid] = (time.monotonic(), list(models))

    def _clear_cached_models(self, uid: int) -> None:
        with self._state_lock:
            self._model_list_cache.pop(uid, None)

    def _reserve_notice(self, sent_at: dict[int, float], owner_id: int) -> bool:
        """At most one notice per hour and owner."""
        now = time.monotonic()
        with self._state_lock:
            last = sent_at.get(owner_id)  # monotonic time starts at boot, so 0.0 would mean "just sent"
            if last is not None and now - last < 3600.0:
                return False
            sent_at[owner_id] = now
            return True

    def _release_notice(self, sent_at: dict[int, float], owner_id: int) -> None:
        """The notice did not get through: allow another attempt in a minute."""
        with self._state_lock:
            if owner_id in sent_at:
                sent_at[owner_id] = time.monotonic() - 3540.0

    def _notify_byok_required(self, owner_id: int, owner_chat_id: int) -> None:
        if not self._reserve_notice(self._last_byok_req_notified, owner_id):
            return
        sent = self._safe_send(
            owner_chat_id,
            "🔑 <b>尚未配置自有 API Key，AI 精判未启动</b>\n\n"
            "• 你的账号当前为「仅限自有 Key」模式，刚收到一条需要 AI 精判的陌生人消息已跳过处理（免费特征快筛仍正常生效）。\n"
            "• 点击下方按钮绑定你的 OpenAI 兼容 API Key 后即可解锁不限量 AI 拦截，并可自选模型与思考强度（每小时最多提醒一次）。",
            reply_markup={"inline_keyboard": [[{"text": "🔑 立即配置 API Key", "callback_data": "nav:apikey"}]]},
            disable_notification=False,
        )
        if not sent:
            self._release_notice(self._last_byok_req_notified, owner_id)

    def notify_reviews_skipped(self, owner_id: int, owner_chat_id: int) -> None:
        if not self._reserve_notice(self._last_busy_notified, owner_id):
            return
        sent = self._safe_send(
            owner_chat_id,
            "⏳ <b>同时等待 AI 精判的消息过多</b>\n\n"
            "• 有陌生人消息排队超时，未经 AI 审核即保留或转发，请自行留意。\n"
            "• 这不是 API Key 故障；若经常出现，可换用响应更快的模型或调低思考强度（每小时最多提醒一次）。",
            disable_notification=False,
        )
        if not sent:
            self._release_notice(self._last_busy_notified, owner_id)

    def _notify_byok_runtime_error(
        self,
        owner_id: int,
        owner_chat_id: int,
        detail: str,
        *,
        is_parse_error: bool = False,
    ) -> None:
        if not self._reserve_notice(self._last_key_err_notified, owner_id):
            return
        if is_parse_error:
            body_text = (
                "⚠️ <b>AI 模型返回解析异常（非密钥故障）</b>\n\n"
                f"• 异常摘要：{html.escape(detail)}\n"
                "• 接口已正常连通，但模型经降级重试后仍返回空内容或非标准 JSON，本次陌生人消息已跳过 AI 精判（你的 API Key 与余额通常正常）。\n"
                "• 若频繁出现，可点下方按钮调低思考强度或切换更稳定的模型（每小时最多提醒一次）。"
            )
        else:
            clear_hint = (
                "更换密钥/模型或检查余额"
                if self._is_byok_only(owner_id)
                else "测试、更换密钥，或清除以切回默认通道"
            )
            body_text = (
                "⚠️ <b>你的自有 API Key 调用失败</b>\n\n"
                f"• 故障摘要：{html.escape(detail)}\n"
                "• 为保护额度隔离，系统不会自动切换至默认通道，本次陌生人消息未能执行 AI 精判。\n"
                f"• 请点下方按钮{clear_hint}（每小时最多提醒一次）。"
            )
        sent = self._safe_send(
            owner_chat_id,
            body_text,
            reply_markup={"inline_keyboard": [[{"text": "🔑 打开 API 配置", "callback_data": "nav:apikey"}]]},
            disable_notification=False,
        )
        if not sent:
            self._release_notice(self._last_key_err_notified, owner_id)

    @staticmethod
    def _parse_apikey_input(raw_text: str) -> tuple[str, str, str] | None:
        tokens = [t.strip() for t in raw_text.split() if t.strip()]
        if not tokens or len(tokens) > 3:
            return None
        if len(tokens) == 1:
            return tokens[0], "", ""
        if len(tokens) == 2:
            if tokens[0].lower().startswith(("http://", "https://")):
                return tokens[1], tokens[0], ""
            if tokens[1].lower().startswith(("http://", "https://")):
                return tokens[0], tokens[1], ""
            return tokens[0], "", tokens[1]
        url_indices = [i for i, tok in enumerate(tokens) if tok.lower().startswith(("http://", "https://"))]
        if len(url_indices) == 1:
            uidx = url_indices[0]
            rest = [tok for i, tok in enumerate(tokens) if i != uidx]
            return rest[0], tokens[uidx], rest[1]
        return tokens[0], tokens[1], tokens[2]

    def _fetch_user_identity(self, user_id: int) -> tuple[str, str | None]:
        try:
            chat_info = self.tg.get_chat(user_id)
            first = str(chat_info.get("first_name") or "")
            last = str(chat_info.get("last_name") or "")
            name = f"{first} {last}".strip() or str(user_id)
            un = chat_info.get("username")
            return name, (str(un).lstrip("@").strip() if un else None)
        except Exception:
            return str(user_id), None

    def ensure_connection(self, connection_id: str) -> dict[str, Any] | None:
        cached = self.store.get_connection(connection_id)
        if cached:
            return cached
        try:
            conn_obj = self.tg.get_business_connection(connection_id)
        except Exception as exc:
            LOG.warning("Failed to fetch business_connection %s: %s", connection_id, exc)
            return None
        uid = int((conn_obj.get("user") or {}).get("id") or 0)
        if self.has_any_owner() and not self.is_owner(uid):
            LOG.warning("Rejected unauthorized business_connection %s from user %s", connection_id, uid)
            return None
        self._save_connection_object(conn_obj)
        return self.store.get_connection(connection_id)

    def _save_connection_object(self, conn_obj: dict[str, Any]) -> dict[str, Any]:
        cid = str(conn_obj["id"])
        user = conn_obj.get("user") or {}
        owner_id = int(user["id"])
        owner_chat_id = int(conn_obj.get("user_chat_id") or owner_id)
        is_enabled = bool(conn_obj.get("is_enabled", True))
        rights = conn_obj.get("rights") or {}
        self.store.upsert_connection(cid, owner_id, owner_chat_id, is_enabled, rights)
        if not self.store.get_kv("primary_owner_id"):
            if self.explicit_owner_id is None:
                self.store.set_kv("primary_owner_id", str(owner_id))
                self._sync_admin_commands(owner_id)
            elif owner_id == self.explicit_owner_id:
                self.store.set_kv("primary_owner_id", str(owner_id))
        return self.store.get_connection(cid) or {}

    def _get_peer_profile(
        self,
        owner_id: int,
        peer_id: int,
        msg_sender: dict[str, Any],
        *,
        cache_fallback: bool = False,
    ) -> dict[str, Any]:
        peer = self.store.get_peer(owner_id, peer_id)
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
            chat_info = self.tg.get_chat(peer_id)
            cf = str(chat_info.get("first_name") or first)
            cl = str(chat_info.get("last_name") or last)
            profile = {
                "full_name": f"{cf} {cl}".strip() or str(peer_id),
                "username": chat_info.get("username") or msg_sender.get("username"),
                "bio": str(chat_info.get("bio") or "").strip(),
            }
            self.store.cache_peer_profile(owner_id, peer_id, profile)
            return profile
        except Exception as exc:
            LOG.debug("getChat(%s) failed: %s", peer_id, exc)
            if cache_fallback:
                if peer["profile"]:
                    return peer["profile"]  # for display an old profile beats a bare ID
                # Without a bio this must not pass for a real profile: reviews should look it up again soon.
                self.store.cache_peer_profile(owner_id, peer_id, fallback, age_sec=21600 - 60)
            return fallback

    def _resolve_peer_display(
        self,
        owner_id: int,
        peer_id: int,
        profile: dict[str, Any] | None = None,
    ) -> tuple[str, str | None]:
        prof = profile
        if not prof or not str(prof.get("full_name") or "").strip():
            prof = self._get_peer_profile(owner_id, peer_id, {}, cache_fallback=True)
        name = str(prof.get("full_name") or "").strip() or str(peer_id)
        username = prof.get("username")
        clean_un = str(username).lstrip("@").strip() if username else None
        return name, (clean_un or None)

    def _format_peer_link(self, peer_id: int, name: str | None, username: str | None) -> str:
        clean_name = (name or "").strip() or str(peer_id)
        esc_name = html.escape(clean_name)
        if username:
            clean_un = str(username).lstrip("@").strip()
            if clean_un:
                esc_un = html.escape(clean_un)
                return f'<a href="https://t.me/{esc_un}">{esc_name}</a> (@{esc_un}) [<code>{peer_id}</code>]'
        return f'<a href="tg://user?id={peer_id}">{esc_name}</a> [<code>{peer_id}</code>]'

    def handle_update(self, upd: dict[str, Any]) -> None:
        if "business_connection" in upd:
            self.handle_business_connection(upd["business_connection"])
        elif "business_message" in upd:
            self.handle_business_message(upd["business_message"])
        elif "edited_business_message" in upd:
            self.handle_business_message(upd["edited_business_message"], is_edited=True)
        elif "callback_query" in upd:
            self.handle_callback_query(upd["callback_query"])
        elif "message" in upd:
            self.handle_bot_message(upd["message"])

    def handle_business_connection(self, conn_obj: dict[str, Any]) -> None:
        user = conn_obj.get("user") or {}
        owner_id = int(user.get("id") or 0)
        if self.has_any_owner() and not self.is_owner(owner_id):
            LOG.warning("Ignoring business_connection from unauthorized user %s (admin=%s)", owner_id, self.allowed_owner_id())
            return
        first = str(user.get("first_name") or "")
        last = str(user.get("last_name") or "")
        full_name = f"{first} {last}".strip()
        if full_name or user.get("username"):
            self.store.update_allowed_user_profile(owner_id, full_name, user.get("username"))
        saved = self._save_connection_object(conn_obj)
        chat_id = int(saved.get("owner_chat_id") or owner_id)
        if not saved.get("is_enabled"):
            self._safe_send(chat_id, "ℹ️ <b>聊天自动化已断开</b>\n当前已停止私聊广告拦截。")
            return

        if not saved.get("can_delete_all"):
            self._safe_send(
                chat_id,
                "⚠️ <b>聊天自动化已连接，但缺少秒删权限</b>\n\n"
                "请前往 <b>Telegram 设置 → Telegram Business → 聊天自动化</b>，"
                "展开 <b>管理消息</b> 并打开 <b>删除收到的消息（5/5 全开）</b>，否则机器人只能提醒、无法自动替你秒删广告。",
            )
        else:
            self._safe_send(
                chat_id,
                "✅ <b>聊天自动化私聊广告拦截已启用</b>\n\n"
                "• 你亲自发过消息的联系人会自动加入白名单（欢迎语、离开、定时和机器人代发的消息不算）\n"
                "• 陌生人冷启动广告将自动秒删并静默归档到此处回收站\n"
                "• 发送 /status 查看状态，发送 /recent 查看最近拦截记录",
                reply_markup={"inline_keyboard": [[{"text": "🎛️ 打开拦截控制台", "callback_data": "nav:status"}]]},
            )

    def handle_business_message(self, msg: dict[str, Any], *, is_edited: bool = False) -> None:
        chat = msg.get("chat") or {}
        if chat.get("type") != "private":
            return
        cid = str(msg.get("business_connection_id") or "")
        if not cid:
            return
        conn = self.ensure_connection(cid)
        if not conn or not conn.get("is_enabled"):
            return

        owner_id = int(conn["owner_user_id"])
        if self.has_any_owner() and not self.is_owner(owner_id):
            return
        owner_chat_id = int(conn["owner_chat_id"])
        peer_id = int(chat["id"])
        sender = msg.get("from") or {}
        sender_id = int(sender.get("id") or 0)
        msg_id = int(msg.get("message_id") or 0)

        # Layer 0: If owner spoke in this private chat, permanently whitelist this peer!
        if sender_id == owner_id:
            if self._note_owner_message(owner_id, owner_chat_id, peer_id, msg, is_edited=is_edited):
                self.ensure_contact_profile(owner_id, peer_id, chat)
            return

        if sender_id != peer_id:
            return
        if not is_edited:
            self.store.note_incoming(owner_id, peer_id, _sent_at(msg))
        if is_service_message(msg):
            if is_edited:
                return
            with self.review_locks.hold((owner_id, peer_id)):
                self._handle_stranger_service_message(msg, cid, owner_id, peer_id, msg_id)
            return
        # One verdict at a time per peer, shared with the relay bots.
        with self.review_locks.hold((owner_id, peer_id)):
            self._review_stranger_message(
                msg, cid, owner_id, owner_chat_id, peer_id, sender, msg_id, is_edited=is_edited
            )

    def _note_owner_message(
        self, owner_id: int, owner_chat_id: int, peer_id: int, msg: dict[str, Any], *, is_edited: bool
    ) -> bool:
        """Whitelist the peer the owner wrote to. Returns False if this message is no sign of trust."""
        if _is_automatic(msg):
            if not is_edited:
                self._note_automatic_message(owner_id, owner_chat_id, peer_id, msg)
            return False
        peer = self.store.get_peer(owner_id, peer_id)
        if (
            is_edited
            and peer["trust_reason"] != "auto_spam_ban"
            and (peer["status"] == "blocked" or peer["trust_reason"] in ("btn_reset", "cmd_reset", "owner_outreach"))
        ):
            return False  # correcting an old message does not take back a later manual decision
        if peer["status"] != "trusted":
            self.store.set_peer_status(owner_id, peer_id, "trusted", "owner_replied")
            self._clear_service_tracking(owner_id, peer_id)
            LOG.info("Auto-whitelisted peer %s (owner replied)", peer_id)
        return True

    def _note_automatic_message(self, owner_id: int, owner_chat_id: int, peer_id: int, msg: dict[str, Any]) -> None:
        """Something was sent in the owner's name without the owner typing it. It never trusts or unblocks anybody.

        Telegram marks greeting, away and scheduled messages alike. The first two only ever answer a message, so a
        stranger can cause them: they change nothing, or every ad would be protected by the greeting it triggers.
        Without a message to answer it was scheduled by the owner, and the contact's reply must not be deleted.
        A bot may also follow up on strangers much later, so it only counts if the stranger has never written."""
        peer = self.store.get_peer(owner_id, peer_id)
        unrecorded = self._unrecorded_incoming.get((str(msg.get("business_connection_id") or ""), peer_id))
        last_incoming = max(int(peer["last_incoming_at"]), unrecorded or 0)
        if msg.get("sender_business_bot"):
            is_answer = bool(last_incoming or peer["incoming_count"])
        else:
            is_answer = bool(last_incoming) and _sent_at(msg) - last_incoming <= AUTOMATIC_ANSWER_WINDOW_SEC
        if is_answer:
            return
        if peer["status"] == "unknown":
            self.store.mark_outreach(owner_id, peer_id)
        elif peer["trust_reason"] == "auto_spam_ban":
            self._ask_about_auto_ban(owner_id, owner_chat_id, peer_id, peer)

    def _ask_about_auto_ban(self, owner_id: int, owner_chat_id: int, peer_id: int, peer: dict[str, Any]) -> None:
        """The owner has written to somebody who was banned automatically: only the owner can say which is right."""
        key = (owner_id, peer_id)
        if self._ban_questions.matches(key, peer["status_rev"]):
            return
        self._ban_questions.remember(key, peer["status_rev"])
        entry_id = self.store.latest_recycle_id(owner_id, peer_id)
        profile = peer["profile"] or {}
        link = self._format_peer_link(peer_id, profile.get("full_name"), profile.get("username"))
        allow = f"allow:{entry_id}" if entry_id is not None else f"reallow_p:{peer_id}"
        text = (
            f"📤 <b>你有定时消息发给了已被自动拉黑的</b> {link}\n\n"
            "• 拉黑仍然有效：TA 的回复会被直接删除，仅文字存档到回收站。\n"
            "• 如果当时是误拦，请点下方按钮加白。"
        )
        markup = {"inline_keyboard": [[{"text": "✅ 误拦加白", "callback_data": allow}]]}

        def _ask() -> None:
            if not self._safe_send(owner_chat_id, text, reply_markup=markup, disable_notification=False):
                self._ban_questions.forget(key)  # ask again with the next message

        # On its own thread: this may run in the polling loop.
        threading.Thread(target=_ask, daemon=True, name=f"ask-ban-{owner_id}-{peer_id}").start()

    def note_business_update(self, upd: dict[str, Any]) -> tuple[int, int, dict[str, Any]] | None:
        """Take note of who wrote to whom before anything is queued, so no later review can overtake it.

        Returns (owner_id, peer_id, chat) for an owner's message; it must then not be handled again, because a second,
        later whitelisting could undo a ban made in between. Returns None for every other update."""
        is_edited = "business_message" not in upd
        msg = upd.get("business_message") or upd.get("edited_business_message")
        if not isinstance(msg, dict) or (msg.get("chat") or {}).get("type") != "private":
            return None
        peer_id = int(msg["chat"]["id"])
        sender_id = int((msg.get("from") or {}).get("id") or 0)
        cid = str(msg.get("business_connection_id") or "")
        if sender_id == peer_id and not is_edited:
            # Kept until it is in the database: that may take a connection lookup, or fail.
            self._unrecorded_incoming.remember((cid, peer_id), _sent_at(msg))
        conn = self.store.get_connection(cid)
        if not conn or not conn.get("is_enabled"):
            return None
        owner_id = int(conn["owner_user_id"])
        if self.has_any_owner() and not self.is_owner(owner_id):
            return None
        if sender_id == peer_id and sender_id != owner_id and not is_edited:
            self.store.note_incoming(owner_id, peer_id, _sent_at(msg))
            self._unrecorded_incoming.forget((cid, peer_id))
        if sender_id != owner_id:
            return None
        self._note_owner_message(owner_id, int(conn["owner_chat_id"]), peer_id, msg, is_edited=is_edited)
        return owner_id, peer_id, msg["chat"]

    def ensure_contact_profile(self, owner_id: int, peer_id: int, chat: dict[str, Any]) -> None:
        peer = self.store.get_peer(owner_id, peer_id)
        if peer["status"] == "trusted" and not peer["profile"]:
            self._get_peer_profile(owner_id, peer_id, chat, cache_fallback=True)

    def _review_stranger_message(
        self,
        msg: dict[str, Any],
        cid: str,
        owner_id: int,
        owner_chat_id: int,
        peer_id: int,
        sender: dict[str, Any],
        msg_id: int,
        *,
        is_edited: bool,
    ) -> None:
        peer = self.store.get_peer(owner_id, peer_id)
        if peer["status"] == "trusted":
            return
        status_rev = int(peer["status_rev"])

        # Instant zero-cost delete for blacklisted repeat spammers
        if peer["status"] == "blocked":
            if peer["trust_reason"] == "auto_spam_ban":
                self._archive_silent_delete(owner_id, peer_id, msg)
            if self._try_read_and_delete(
                cid, peer_id, [msg_id], still_valid=lambda: self._is_blocked(owner_id, peer_id)
            ):
                LOG.info("Deleted message %s from blacklisted peer %s", msg_id, peer_id)
            else:
                LOG.warning("Could not delete message %s from blacklisted peer %s", msg_id, peer_id)
            return

        content_key = (owner_id, peer_id, msg_id)
        fingerprint = content_fingerprint(msg)
        if is_edited and self._reviewed_content.matches(content_key, fingerprint):
            return  # nothing visible changed, so the earlier review still stands

        already_pending = msg_id in peer["pending_msg_ids"]
        if not (is_edited and already_pending) and int(peer["incoming_count"]) >= self.cold_start_max_messages:
            return

        profile = self._get_peer_profile(owner_id, peer_id, sender)
        signals = extract_signals(msg, profile)
        snippet = build_snippet(signals)
        peer = self.store.record_incoming_cold_message(
            owner_id,
            peer_id,
            msg_id,
            snippet,
            max_window=self.cold_start_max_messages + 2,
            increment_count=not (is_edited and already_pending),
        )

        owner_keywords = self._get_user_keywords(owner_id)
        if owner_keywords:
            signals["owner_whitelist_keywords"] = owner_keywords
        verdict = fast_rule_check(signals, peer["recent_context"][:-1], whitelist_keywords=owner_keywords)
        if verdict is None:
            clf, engine_kind = self._resolve_runtime_classifier(owner_id)
            if engine_kind == "shared":
                raw_lim = self._daily_llm_limit_for(owner_id)
                eff_lim = raw_lim if raw_lim > 0 else 0
                ok_quota, used_calls = self.store.try_consume_llm_quota(owner_id, _today_key(), eff_lim)
                if not ok_quota:
                    LOG.warning(
                        "Daily shared LLM quota exceeded for user %s (%s/%s); skipping LLM for peer %s",
                        owner_id,
                        used_calls,
                        eff_lim,
                        peer_id,
                    )
                    return
            elif engine_kind == "default":
                if self._is_byok_only(owner_id):
                    LOG.info(
                        "Skipping LLM for BYOK-only user %s (no custom API key configured) peer=%s",
                        owner_id,
                        peer_id,
                    )
                    self._notify_byok_required(owner_id, owner_chat_id)
                    return
                ok_quota, used_calls, limit_calls = self._try_consume_llm_quota(owner_id)
                if not ok_quota:
                    LOG.warning(
                        "Daily LLM quota exceeded for user %s (%s/%s); skipping LLM for peer %s",
                        owner_id,
                        used_calls,
                        limit_calls,
                        peer_id,
                    )
                    return
            image_bytes = None
            if signals["photo_file_id"]:
                try:
                    image_bytes = self.tg.download_file_bytes(signals["photo_file_id"])
                except Exception as exc:
                    LOG.warning("Photo download failed for %s: %s", peer_id, exc)
            try:
                with self.llm_slot(owner_id):
                    verdict = clf.classify(signals, peer["recent_context"], image_bytes)
                if engine_kind == "byok":
                    self.store.increment_daily_byok_usage(owner_id, _today_key())
                guarded = apply_post_llm_guardrails(
                    verdict,
                    signals,
                    suspicious_confidence=self.suspicious_confidence,
                )
                if guarded is not verdict:
                    LOG.info(
                        "Post-LLM guardrail downgraded owner=%s peer=%s from %s(%.2f) -> %s(%.2f)",
                        owner_id,
                        peer_id,
                        verdict.verdict,
                        verdict.confidence,
                        guarded.verdict,
                        guarded.confidence,
                    )
                    verdict = guarded
                LOG.info(
                    "LLM verdict owner=%s engine=%s model=%s peer=%s media=%s -> %s (%.2f, %s): %s",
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
            except NoFreeLLMSlot:
                LOG.warning("No free LLM slot for owner=%s; skipping review of peer=%s", owner_id, peer_id)
                if engine_kind != "byok":
                    self.store.refund_llm_quota(owner_id, _today_key())
                self.notify_reviews_skipped(owner_id, owner_chat_id)
                return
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
                    "LLM classification failed owner=%s engine=%s peer=%s: %s",
                    owner_id,
                    engine_kind,
                    peer_id,
                    err_tag,
                )
                if engine_kind == "byok":
                    self._notify_byok_runtime_error(owner_id, owner_chat_id, err_tag, is_parse_error=is_parse_err)
                elif engine_kind == "shared":
                    admin_id = self.allowed_owner_id()
                    if admin_id is not None and self.store.get_user_api_config(admin_id):
                        shared_detail = f"共享通道{err_tag}" if is_parse_err else f"共享通道调用失败({err_tag})"
                        self._notify_byok_runtime_error(admin_id, admin_id, shared_detail, is_parse_error=is_parse_err)
                return

        conn = self.store.get_connection(cid)
        if not conn or not conn.get("is_enabled") or (self.has_any_owner() and not self.is_owner(owner_id)):
            LOG.info("Skipping verdict for peer %s (automation was switched off meanwhile)", peer_id)
            return
        latest_peer = self.store.get_peer(owner_id, peer_id)
        if latest_peer["status"] == "trusted":
            LOG.info("Skipping verdict for peer %s (owner replied while LLM was running)", peer_id)
            return
        if latest_peer["status"] == "blocked":
            LOG.info("Skipping verdict for peer %s (blacklisted while LLM was running)", peer_id)
            self._try_read_and_delete(cid, peer_id, [msg_id], still_valid=lambda: self._is_blocked(owner_id, peer_id))
            return

        if int(latest_peer["status_rev"]) != status_rev:
            LOG.info("Skipping verdict for peer %s (owner changed their status while it was running)", peer_id)
            return

        self._reviewed_content.remember(content_key, fingerprint)
        # The stored context keeps 300 characters per message; archive the judged message in full.
        content_log = compose_archive(peer["recent_context"][:-1], snippet)
        entry = {
            "connection_id": cid,
            "peer_name": signals["sender_name"],
            "peer_username": signals["sender_username"],
            "peer_bio": signals["sender_bio"],
            "category": verdict.category,
            "confidence": verdict.confidence,
            "reason": verdict.reason_zh,
            "deleted": False,
            "deleted_msg_ids": list(peer["pending_msg_ids"]) or [msg_id],
            "content_summary": content_log,
        }
        delete_it = verdict.verdict == "spam" and verdict.confidence >= self.spam_confidence
        auto_banned = False
        entry_id: int | None = None
        orig_rev = status_rev
        if delete_it:
            auto_banned = self._is_auto_ban_enabled(owner_id)
            # Atomic: loses against any manual decision made since this review started. Archived before deleting,
            # so a crash in between can never lose the content.
            entry_id = self.store.record_spam(owner_id, peer_id, status_rev, ban=auto_banned, **entry)
            if entry_id is not None:
                if auto_banned:
                    status_rev += 1
                    LOG.info("Auto-blacklisted spam peer %s for owner %s", peer_id, owner_id)
            elif self._is_outreach(owner_id, peer_id):
                verdict = alert_only(verdict, _OUTREACH_NOTE)
                delete_it = False
            elif not self._is_blocked(owner_id, peer_id):
                LOG.info("Skipping late spam verdict for peer %s (status changed meanwhile)", peer_id)
                return
        if delete_it:
            ids_to_delete = entry["deleted_msg_ids"]

            def _still_valid() -> bool:
                now_peer = self.store.get_peer(owner_id, peer_id)
                return now_peer["status"] == "blocked" or (
                    int(now_peer["status_rev"]) == status_rev and now_peer["trust_reason"] != "owner_outreach"
                )

            if entry_id is None:  # the owner blocked the peer meanwhile
                auto_banned = False
                entry_id = self.store.add_recycle_entry(owner_id, peer_id=peer_id, verdict="spam", **entry)
            deleted_ok = self._try_read_and_delete(
                cid,
                peer_id,
                ids_to_delete,
                still_valid=_still_valid,
            )
            if deleted_ok:
                self.store.mark_recycle_deleted(entry_id, ids_to_delete)
                self.store.remove_pending_msg_ids(owner_id, peer_id, ids_to_delete)
                cur_peer = self.store.get_peer(owner_id, peer_id)
                cur_rev = int(cur_peer["status_rev"])
                self._remember_deleted_spam_ids(owner_id, peer_id, cur_rev, ids_to_delete)
                self._cleanup_pending_service_messages(
                    cid,
                    owner_id,
                    peer_id,
                    orig_rev,
                    cur_rev,
                    ids_to_delete,
                    still_valid=_still_valid,
                )
            elif self._is_outreach(owner_id, peer_id):
                # A scheduled message went out during the deletion: nobody decided, so tell the owner.
                self._notify_suspicious_card(
                    owner_chat_id, entry_id, alert_only(verdict, _OUTREACH_NOTE), signals, content_log
                )
                return
            elif not _still_valid():
                LOG.info("Kept messages of peer %s (owner decided during deletion)", peer_id)
                return
            self._notify_recycle_card(
                owner_chat_id,
                entry_id,
                verdict,
                signals,
                content_log,
                deleted_ok,
                len(ids_to_delete),
                auto_banned=auto_banned,
            )
        elif verdict.verdict in ("spam", "suspicious") and verdict.confidence >= self.suspicious_confidence:
            entry["reason"] = verdict.reason_zh
            entry_id = self.store.add_recycle_entry(owner_id, peer_id=peer_id, verdict="suspicious", **entry)
            self._notify_suspicious_card(owner_chat_id, entry_id, verdict, signals, content_log)

    @staticmethod
    def _extract_pinned_target(msg: dict[str, Any]) -> tuple[int, bool]:
        pinned = msg.get("pinned_message")
        if not isinstance(pinned, dict):
            return 0, False
        return int(pinned.get("message_id") or 0), int(pinned.get("date") or 0) > 0

    def _clear_service_tracking(self, owner_id: int, peer_id: int) -> None:
        key = (owner_id, peer_id)
        with self._service_track_lock:
            self._pending_service_msgs.forget(key)
            self._recently_deleted_spam_ids.forget(key)

    def _record_pending_service_msg(
        self, owner_id: int, peer_id: int, status_rev: int, msg_id: int, pinned_mid: int
    ) -> None:
        if not msg_id:
            return
        key = (owner_id, peer_id)
        with self._service_track_lock:
            rec = self._pending_service_msgs.get(key)
            items: list[tuple[int, int]] = list(rec[1]) if rec and rec[0] == status_rev else []
            items = [(mid, pmid) for mid, pmid in items if mid != msg_id]
            items.append((int(msg_id), int(pinned_mid)))
            self._pending_service_msgs.remember(key, (int(status_rev), items[-10:]))

    def _remember_deleted_spam_ids(
        self, owner_id: int, peer_id: int, status_rev: int, msg_ids: list[int]
    ) -> None:
        clean = [int(mid) for mid in msg_ids if mid]
        if not clean:
            return
        key = (owner_id, peer_id)
        with self._service_track_lock:
            rec = self._recently_deleted_spam_ids.get(key)
            existing: list[int] = list(rec[1]) if rec and rec[0] == status_rev else []
            for mid in clean:
                if mid not in existing:
                    existing.append(mid)
            self._recently_deleted_spam_ids.remember(key, (int(status_rev), tuple(existing[-20:])))

    def _is_recently_deleted_spam(
        self, owner_id: int, peer_id: int, status_rev: int, pinned_mid: int
    ) -> bool:
        if not pinned_mid:
            return False
        with self._service_track_lock:
            rec = self._recently_deleted_spam_ids.get((owner_id, peer_id))
        return bool(rec and rec[0] == status_rev and int(pinned_mid) in rec[1])

    def _try_unpin_business_message(self, connection_id: str, peer_id: int, message_id: int) -> bool:
        unpin_fn = getattr(self.tg, "unpin_chat_message", None)
        if not callable(unpin_fn) or message_id <= 0:
            return False
        try:
            return bool(unpin_fn(peer_id, message_id, business_connection_id=connection_id))
        except Exception as exc:
            LOG.debug("unpinChatMessage failed for peer %s msg %s: %s", peer_id, message_id, exc)
            return False

    def _handle_stranger_service_message(
        self,
        msg: dict[str, Any],
        cid: str,
        owner_id: int,
        peer_id: int,
        msg_id: int,
    ) -> None:
        peer = self.store.get_peer(owner_id, peer_id)
        if peer["status"] == "trusted":
            return
        status_rev = int(peer["status_rev"])
        pinned_mid, pinned_accessible = self._extract_pinned_target(msg)
        if peer["status"] == "blocked":
            if (
                pinned_mid
                and pinned_accessible
                and not self._is_recently_deleted_spam(owner_id, peer_id, status_rev, pinned_mid)
            ):
                self._try_unpin_business_message(cid, peer_id, pinned_mid)
            if msg_id:
                if self._try_read_and_delete(
                    cid, peer_id, [msg_id], still_valid=lambda: self._is_blocked(owner_id, peer_id)
                ):
                    LOG.info("Deleted service message %s from blacklisted peer %s", msg_id, peer_id)
                else:
                    LOG.warning("Could not delete service message %s from blacklisted peer %s", msg_id, peer_id)
            return

        # Unknown peer: never review or touch incoming_count/recent_context/pending_msg_ids.
        if (
            msg_id
            and pinned_mid
            and peer["trust_reason"] != "owner_outreach"
            and self._is_recently_deleted_spam(owner_id, peer_id, status_rev, pinned_mid)
        ):
            def _still_same_unknown() -> bool:
                now_peer = self.store.get_peer(owner_id, peer_id)
                return (
                    now_peer["status"] == "unknown"
                    and int(now_peer["status_rev"]) == status_rev
                    and now_peer["trust_reason"] != "owner_outreach"
                )

            if self._try_read_and_delete(cid, peer_id, [msg_id], still_valid=_still_same_unknown):
                LOG.info("Deleted pinned service message %s for recently deleted spam of peer %s", msg_id, peer_id)
            return
        if msg_id:
            self._record_pending_service_msg(
                owner_id, peer_id, status_rev, msg_id, pinned_mid if pinned_accessible else 0
            )

    def _cleanup_pending_service_messages(
        self,
        cid: str,
        owner_id: int,
        peer_id: int,
        orig_rev: int,
        new_rev: int,
        deleted_spam_ids: list[int],
        *,
        still_valid: Callable[[], bool],
    ) -> None:
        key = (owner_id, peer_id)
        with self._service_track_lock:
            rec = self._pending_service_msgs.get(key)
            if rec is not None:
                self._pending_service_msgs.forget(key)
        if not rec:
            return
        rec_rev, items = rec
        if rec_rev not in (orig_rev, new_rev) or not still_valid():
            return
        deleted_set = {int(mid) for mid in deleted_spam_ids if mid}
        for _svc_mid, pinned_mid in items:
            if pinned_mid > 0 and pinned_mid not in deleted_set and still_valid():
                self._try_unpin_business_message(cid, peer_id, pinned_mid)
        svc_ids = sorted({int(svc_mid) for svc_mid, _ in items if svc_mid and int(svc_mid) not in deleted_set})
        if not svc_ids:
            return
        try:
            self._try_read_and_delete(cid, peer_id, svc_ids, still_valid=still_valid)
        except Exception as exc:
            LOG.warning("Best-effort service message cleanup failed for peer %s: %s", peer_id, exc)

    def _archive_silent_delete(self, owner_id: int, peer_id: int, msg: dict[str, Any]) -> None:
        """The automatic ban may be a mistake, so keep what is deleted because of it. Never blocks the deletion."""
        try:
            entry_id = self.store.latest_recycle_id(owner_id, peer_id)
            if entry_id is not None:
                snippet = build_snippet(extract_signals(msg, {}))[:300]
                self.store.append_recycle_content(entry_id, f"[拉黑后静默删除] {snippet}")
        except Exception:
            LOG.exception("Could not archive a silently deleted message of peer %s", peer_id)

    def _try_read_and_delete(
        self,
        connection_id: str,
        peer_id: int,
        msg_ids: list[int],
        *,
        still_valid: Callable[[], bool] | None = None,
    ) -> bool:
        if msg_ids:
            try:
                self.tg.read_business_message(connection_id, peer_id, msg_ids[-1])
            except Exception:
                pass
        waited = 0.0
        while True:
            # Marking as read and waiting both take time; the owner may have decided meanwhile.
            if still_valid is not None and not still_valid():
                return False
            try:
                return self.tg.delete_business_messages(connection_id, msg_ids)
            except Exception as exc:
                delay = float(getattr(exc, "retry_after", None) or 0.0) + 0.2
                if getattr(exc, "code", 0) != 429 or delay <= 0.2 or waited + delay > DELETE_RETRY_WAIT_SEC:
                    LOG.warning("deleteBusinessMessages failed for peer %s: %s", peer_id, exc)
                    return False
            time.sleep(delay)
            waited += delay

    def _is_outreach(self, owner_id: int, peer_id: int) -> bool:
        peer = self.store.get_peer(owner_id, peer_id)
        return bool(peer["status"] == "unknown" and peer["trust_reason"] == "owner_outreach")

    def _is_blocked(self, owner_id: int, peer_id: int) -> bool:
        return bool(self.store.get_peer(owner_id, peer_id)["status"] == "blocked")

    def _format_peer_header(self, name: str, username: str | None, peer_id: int, bio: str | None) -> str:
        lines = [f"👤 <b>发送者</b>：{self._format_peer_link(peer_id, name, username)}"]
        if bio:
            lines.append(f"🪪 <b>简介</b>：{html.escape(bio[:120])}")
        return "\n".join(lines)

    def _notify_recycle_card(
        self,
        owner_chat_id: int,
        entry_id: int,
        verdict: Verdict,
        signals: dict[str, Any],
        content_log: str,
        deleted_ok: bool,
        msg_count: int,
        *,
        auto_banned: bool = False,
    ) -> None:
        if auto_banned:
            title = (
                f"🗑️ <b>已秒删私聊广告并自动拉黑</b>（共 {msg_count} 条）"
                if deleted_ok
                else "⚠️ <b>识别到私聊广告并已拉黑（删除未生效，请检查 5/5 权限）</b>"
            )
            auto_ban_line = "🚫 <b>自动屏蔽</b>：已加入黑名单，后续该账号消息将 0 Token 静默秒删。\n"
            second_btn = {"text": "↩️ 取消拉黑", "callback_data": f"reset_e:{entry_id}"}
        else:
            title = (
                f"🗑️ <b>已秒删私聊广告</b>（共 {msg_count} 条）"
                if deleted_ok
                else "⚠️ <b>识别到私聊广告（删除未生效，请检查 5/5 权限）</b>"
            )
            auto_ban_line = ""
            second_btn = {"text": "🚫 永久拉黑此ID", "callback_data": f"ban:{entry_id}"}
        engine = "AI 精判" if verdict.used_llm else "特征快筛"
        cat_label = CATEGORY_LABELS.get(verdict.category, verdict.category)
        text = (
            f"{title}\n"
            f"{self._format_peer_header(signals['sender_name'], signals['sender_username'], int(self.store.get_recycle_entry(entry_id)['peer_id']), signals['sender_bio'])}\n"
            f"🏷️ <b>类型</b>：{html.escape(cat_label)}（{engine} {int(verdict.confidence * 100)}%）\n"
            f"💡 <b>原因</b>：{html.escape(verdict.reason_zh)}\n"
            f"{auto_ban_line}"
            f"📦 <b>回收站存档 #{entry_id}</b>：\n"
            f"<blockquote expandable>{html.escape(clip_middle(content_log, 1500))}</blockquote>"
        )
        markup = {
            "inline_keyboard": [
                [
                    {"text": "✅ 误拦加白", "callback_data": f"allow:{entry_id}"},
                    second_btn,
                ]
            ]
        }
        self._safe_send(owner_chat_id, text, reply_markup=markup)

    def _notify_suspicious_card(
        self,
        owner_chat_id: int,
        entry_id: int,
        verdict: Verdict,
        signals: dict[str, Any],
        content_log: str,
    ) -> None:
        peer_id = int(self.store.get_recycle_entry(entry_id)["peer_id"])
        cat_label = CATEGORY_LABELS.get(verdict.category, verdict.category)
        text = (
            f"🧐 <b>疑似骚扰/搭讪提醒（未自动删除）</b>\n"
            f"{self._format_peer_header(signals['sender_name'], signals['sender_username'], peer_id, signals['sender_bio'])}\n"
            f"🏷️ <b>类型</b>：{html.escape(cat_label)}（置信度 {int(verdict.confidence * 100)}%）\n"
            f"💡 <b>原因</b>：{html.escape(verdict.reason_zh)}\n"
            f"<blockquote expandable>{html.escape(clip_middle(content_log, 1200))}</blockquote>"
        )
        markup = {
            "inline_keyboard": [
                [
                    {"text": "🗑️ 删掉消息", "callback_data": f"del:{entry_id}"},
                    {"text": "🚫 删并拉黑", "callback_data": f"delban:{entry_id}"},
                    {"text": "✅ 正常加白", "callback_data": f"allow:{entry_id}"},
                ]
            ]
        }
        self._safe_send(owner_chat_id, text, reply_markup=markup)

    def _build_status_view(self, uid: int) -> tuple[str, dict[str, Any]]:
        try:
            me = self.tg.get_me()
        except Exception as exc:
            LOG.warning("getMe failed while rendering status: %s", exc)
            me = self.bot_info
        conns = self.store.get_active_connections(uid)
        active = [c for c in conns if c.get("is_enabled")]
        biz_ok = bool(me.get("can_connect_to_business")) or bool(conns)
        st = self.store.stats(uid)
        today = _today_key()
        custom_cfg = self.store.get_user_api_config(uid)
        if custom_cfg:
            used_byok = self.store.get_daily_byok_usage(uid, today)
            eff_model = str(custom_cfg.get("model") or "").strip() or self._default_model()
            eff_effort = str(custom_cfg.get("reasoning_effort") or "").strip().lower()
            effort_part = f" | 思考:{REASONING_EFFORT_SHORT.get(eff_effort, eff_effort)}" if eff_effort else ""
            masked_k = mask_api_key(str(custom_cfg["api_key"]))
            engine_desc = f"🔑 自有 API Key（<code>{html.escape(masked_k)}</code> | <code>{html.escape(eff_model)}</code>{effort_part}）"
            quota_desc = f"{used_byok} 次（自有 Key 不限额）"
        elif self._shares_admin_key(uid):
            used_today = self.store.get_daily_llm_usage(uid, today)
            limit_today = self._daily_llm_limit_for(uid)
            s_model, s_effort, _ = self._admin_effective_summary()
            effort_part = f" | 思考:{REASONING_EFFORT_SHORT.get(s_effort, s_effort)}" if s_effort else ""
            engine_desc = f"🤝 <b>管理员共享配置</b>（<code>{html.escape(s_model)}</code>{effort_part}）"
            quota_desc = f"{used_today} / {limit_today} 次（共享配置）" if limit_today > 0 else f"{used_today} 次（共享配置不限额）"
        elif self._is_byok_only(uid):
            engine_desc = "⚠️ <b>待配置自有 API Key</b>（当前仅特征快筛生效）"
            quota_desc = "未启用（请先点下方「🔑 API 配置」绑定 Key）"
        else:
            used_today = self.store.get_daily_llm_usage(uid, today)
            limit_today = self._daily_llm_limit_for(uid)
            engine_desc = f"系统默认（<code>{html.escape(self._default_model())}</code>）"
            quota_desc = f"{used_today} 次（无上限）" if limit_today == 0 else f"{used_today} / {limit_today} 次"
        conn_desc = "未连接"
        if active:
            c0 = active[0]
            conn_desc = (
                "✅ 已连接（秒删权限正常）"
                if c0.get("can_delete_all")
                else "⚠️ 已连接（缺少删除收到的消息权限！）"
            )
        auto_ban = self._is_auto_ban_enabled(uid)
        auto_ban_desc = "🚫 已开启（秒删后自动拉黑）" if auto_ban else "⚪ 已关闭（仅秒删，需手动拉黑）"
        user_kws = self._get_user_keywords(uid)
        kw_desc = f"内置流媒体 + <b>{len(user_kws)}</b> 个自定义词"
        admin_lines = ""
        if self.is_admin(uid):
            admin_lines = "\n• /users — 管理授权用户（<code>/adduser</code> ID 备注、<code>/deluser</code> ID）"
        relay_uns = self.get_relay_bot_usernames(uid)
        relay_line = (
            f"• 双向传话筒：✅ 已启用（{', '.join(f'@{html.escape(u)}' for u in relay_uns)}，共享黑白名单与 AI 配置）\n"
            if relay_uns
            else ""
        )
        text = (
            "🛡️ <b>私聊广告拦截控制台</b>\n\n"
            f"• Secretary 模式：{'✅ 已开启' if biz_ok else '❌ 未开启'}\n"
            f"• 聊天自动化状态：{conn_desc}\n"
            f"{relay_line}"
            f"• AI 识别通道：{engine_desc}\n"
            f"• 今日 AI 精判：<b>{quota_desc}</b>\n"
            f"• 广告自动屏蔽：{auto_ban_desc}\n"
            f"• 白名单放行词：{kw_desc}\n"
            f"• 已秒删广告：<b>{st['deleted']}</b> 次 | 可疑提醒：<b>{st['flagged']}</b> 次\n"
            f"• 白名单人数：<b>{st['trusted']}</b> | 黑名单人数：<b>{st['blocked']}</b>\n\n"
            "<b>管理指令</b>：\n"
            "• /apikey — 配置/测试/清除自有 API Key（不占默认额度）\n"
            "• /relay — 绑定或管理我的双向传话机器人（共享黑白名单与 AI）\n"
            "• /keywords — 管理流媒体与自定义白名单放行词\n"
            "• /recent — 查看最近 10 条回收站拦截记录\n"
            "• /whitelist — 查看或移出白名单（<code>/allow</code> ID 手动添加）\n"
            "• /blacklist — 查看或移出黑名单（<code>/ban</code> ID 手动添加）"
            f"{admin_lines}"
        )
        relay_btn_label = f"📮 双向传话 ({len(relay_uns)})" if relay_uns else "📮 双向传话"
        row2 = [
            {"text": relay_btn_label, "callback_data": "nav:relay"},
            {"text": f"🏷️ 放行词 ({len(user_kws)})", "callback_data": "nav:keywords"},
            {
                "text": "🚫 自动拉黑：开" if auto_ban else "⚪ 自动拉黑：关",
                "callback_data": "toggle:autoban",
            },
        ]
        row3 = [
            {"text": "🔑 API 配置", "callback_data": "nav:apikey"},
            {"text": "🔄 刷新状态", "callback_data": "nav:status"},
        ]
        if self.is_admin(uid):
            guest_count = len(self.store.list_allowed_users())
            row3.append({"text": f"👥 授权用户 ({guest_count})", "callback_data": "nav:users"})
        markup = {
            "inline_keyboard": [
                [
                    {"text": "📦 最近拦截", "callback_data": "nav:recent"},
                    {"text": f"✅ 白名单 ({st['trusted']})", "callback_data": "nav:whitelist"},
                    {"text": f"🚫 黑名单 ({st['blocked']})", "callback_data": "nav:blacklist"},
                ],
                row2,
                row3,
            ]
        }
        return text, markup

    def _build_apikey_view(self, uid: int, *, notice: str = "") -> tuple[str, dict[str, Any]]:
        cfg = self.store.get_user_api_config(uid)
        byok_only = self._is_byok_only(uid)
        shared = self._shares_admin_key(uid)
        notice_block = f"{notice}\n\n" if notice else ""
        if cfg:
            masked_k = mask_api_key(str(cfg["api_key"]))
            custom_base = str(cfg.get("base_url") or "").strip()
            custom_model = str(cfg.get("model") or "").strip()
            eff_effort = str(cfg.get("reasoning_effort") or "").strip().lower()
            base_desc = f"<code>{html.escape(custom_base)}</code>" if custom_base else "跟随系统默认"
            model_desc = (
                f"<code>{html.escape(custom_model)}</code>"
                if custom_model
                else f"跟随系统默认（<code>{html.escape(self._default_model())}</code>）"
            )
            effort_desc = REASONING_EFFORT_LABELS.get(eff_effort, eff_effort)
            if shared:
                clear_label = "🗑️ 清除 Key（切回管理员共享）"
            elif byok_only:
                clear_label = "🗑️ 清除 Key（暂停 AI 精判）"
            else:
                clear_label = "🗑️ 清除 Key（切回默认）"
            text = (
                "🔑 <b>自有 API Key 配置</b>\n\n"
                f"{notice_block}"
                "• 当前状态：✅ <b>已启用自有 Key</b>（不占管理员额度、不限每日次数）\n"
                f"• API Key：<code>{html.escape(masked_k)}</code>\n"
                f"• Base URL：{base_desc}\n"
                f"• 识别模型：{model_desc}\n"
                f"• 思考强度：<b>{html.escape(effort_desc)}</b>\n\n"
                "<i>点下方按钮可切换该 Key 支持的模型或调整思考强度；也可发 <code>/setmodel</code> 模型名、<code>/seteffort</code> 档位。</i>"
            )
            kb = [
                [
                    {"text": "🤖 切换模型", "callback_data": "apikey:models:0"},
                    {"text": f"🧠 思考强度 ({REASONING_EFFORT_SHORT.get(eff_effort, eff_effort)})", "callback_data": "apikey:effort"},
                ],
                [
                    {"text": "✏️ 更换 Key/地址", "callback_data": "apikey:prompt"},
                    {"text": "🧪 测试连通性", "callback_data": "apikey:test"},
                ],
                [{"text": clear_label, "callback_data": "apikey:clear"}],
                [{"text": "⬅️ 返回控制台", "callback_data": "nav:status"}],
            ]
        else:
            if shared:
                s_model, s_effort, _ = self._admin_effective_summary()
                effort_desc = REASONING_EFFORT_LABELS.get(s_effort, s_effort)
                status_line = (
                    "• 当前状态：🤝 <b>正在使用管理员共享配置</b>\n"
                    f"• 共享模型：<code>{html.escape(s_model)}</code> | 思考强度：<b>{html.escape(effort_desc)}</b>\n"
                    "• 你无需配置即可正常使用；如需使用自己的模型或接口，也可点下方按钮绑定自有 Key 覆盖。"
                )
            elif byok_only:
                status_line = "• 当前状态：⚠️ <b>仅限自有 Key 模式（未配置）</b>\n• 请先绑定你自己的 OpenAI 兼容 API Key 以开启 AI 精判（绑定前仅免费特征快筛生效）。"
            else:
                limit_today = self._daily_llm_limit_for(uid)
                lim_hint = "管理员无上限" if limit_today == 0 else f"当前默认每日限额 {limit_today} 次"
                status_line = (
                    f"• 当前状态：系统默认通道（{lim_hint}）\n"
                    f"• 默认模型：<code>{html.escape(self._default_model())}</code>\n"
                    "• 绑定自己的 OpenAI 兼容 API Key 后，可自选模型与思考强度，<b>不占默认额度且不限每日次数</b>。"
                )
            text = (
                "🔑 <b>自有 API Key 配置</b>\n\n"
                f"{notice_block}"
                f"{status_line}\n\n"
                "<b>配置方式</b>：\n"
                "• 推荐点击下方「🔑 配置我的 API Key」，按 <b>Base URL → API Key → 模型</b> 依次填写（可一键默认 OpenAI、自动检测模型）；\n"
                "• 也支持一行快捷命令：<code>/setkey</code> sk-你的密钥 [https://接口地址/v1] [模型名]（自动撤回明文消息）。"
            )
            kb = [
                [{"text": "🔑 配置我的 API Key", "callback_data": "apikey:prompt"}],
                [{"text": "⬅️ 返回控制台", "callback_data": "nav:status"}],
            ]
        return text, {"inline_keyboard": kb}

    def _build_models_view(
        self,
        uid: int,
        *,
        page: int = 0,
        force_refresh: bool = False,
        notice: str = "",
    ) -> tuple[str, dict[str, Any]]:
        clf, is_byok, cfg = self._resolve_classifier_for(uid)
        if not is_byok or not cfg:
            return self._build_apikey_view(uid, notice="ℹ️ 请先配置自有 API Key 后再选择模型。")

        eff_model = str(cfg.get("model") or "").strip() or self._default_model()
        models = None if force_refresh else self._get_cached_models(uid)
        fetch_info = ""
        if models is None:
            ok_list, fetched, msg = clf.list_models()
            if ok_list:
                models = fetched
                self._set_cached_models(uid, models)
                fetch_info = msg
            else:
                models = []
                fetch_info = f"⚠️ 自动拉取失败：{msg}"

        notice_block = f"{notice}\n\n" if notice else ""
        kb: list[list[dict[str, str]]] = []
        if models:
            total_pages = max(1, (len(models) + MODELS_PAGE_SIZE - 1) // MODELS_PAGE_SIZE)
            page = max(0, min(page, total_pages - 1))
            start = page * MODELS_PAGE_SIZE
            slice_models = models[start : start + MODELS_PAGE_SIZE]
            row: list[dict[str, str]] = []
            for offset, mid in enumerate(slice_models):
                abs_idx = start + offset
                prefix = "✅ " if mid == eff_model else ""
                btn_label = prefix + _short_label(mid, 24)
                row.append({"text": btn_label, "callback_data": f"apikey:msel:{abs_idx}"})
                if len(row) == 2:
                    kb.append(row)
                    row = []
            if row:
                kb.append(row)
            if total_pages > 1:
                nav_row: list[dict[str, str]] = []
                if page > 0:
                    nav_row.append({"text": "⬅️ 上一页", "callback_data": f"apikey:models:{page - 1}"})
                nav_row.append({"text": f"{page + 1} / {total_pages}", "callback_data": f"apikey:models:{page}"})
                if page + 1 < total_pages:
                    nav_row.append({"text": "➡️ 下一页", "callback_data": f"apikey:models:{page + 1}"})
                kb.append(nav_row)
            hint_line = f"• 接口模型列表：共 <b>{len(models)}</b> 个（第 {page + 1}/{total_pages} 页），点击即可测活并切换。"
        else:
            hint_line = f"• {html.escape(fetch_info)}\n• 你可以点下方「⌨️ 手动输入模型」或直接发 <code>/setmodel</code> 模型名。"

        text = (
            "🤖 <b>选择自有 Key 识别模型</b>\n\n"
            f"{notice_block}"
            f"• 当前模型：<code>{html.escape(eff_model)}</code>\n"
            f"{hint_line}"
        )
        kb.append(
            [
                {"text": "⌨️ 手动输入模型", "callback_data": "apikey:mprompt"},
                {"text": "🔄 刷新列表", "callback_data": "apikey:mrefresh"},
            ]
        )
        kb.append([{"text": "⬅️ 返回 API 配置", "callback_data": "nav:apikey"}])
        return text, {"inline_keyboard": kb}

    def _build_model_prompt_view(self, uid: int) -> tuple[str, dict[str, Any]]:
        cfg = self.store.get_user_api_config(uid)
        cur = (str(cfg.get("model") or "").strip() if cfg else "") or self._default_model()
        text = (
            "⌨️ <b>请输入要切换的模型名称</b>（5 分钟内有效）\n\n"
            f"• 当前模型：<code>{html.escape(cur)}</code>\n"
            "• 直接回复完整模型 ID（例如 <code>gpt-4o-mini</code>、<code>deepseek-chat</code>、<code>gemini-2.5-flash</code>），"
            "机器人会自动测活通过后再保存；发送 /cancel 可取消。"
        )
        return text, {"inline_keyboard": [[{"text": "❌ 取消", "callback_data": "apikey:cancel"}]]}

    def _build_effort_view(self, uid: int, *, notice: str = "") -> tuple[str, dict[str, Any]]:
        cfg = self.store.get_user_api_config(uid)
        if not cfg:
            return self._build_apikey_view(uid, notice="ℹ️ 请先配置自有 API Key 后再调整思考强度。")
        eff_model = str(cfg.get("model") or "").strip() or self._default_model()
        cur_effort = str(cfg.get("reasoning_effort") or "").strip().lower()
        notice_block = f"{notice}\n\n" if notice else ""

        def _ebtn(code: str, label: str) -> dict[str, str]:
            key = code if code else "default"
            mark = "✅ " if cur_effort == code else ""
            return {"text": f"{mark}{label}", "callback_data": f"apikey:esel:{key}"}

        text = (
            "🧠 <b>选择思考强度（reasoning_effort）</b>\n\n"
            f"{notice_block}"
            f"• 当前模型：<code>{html.escape(eff_model)}</code>\n"
            f"• 当前强度：<b>{html.escape(REASONING_EFFORT_LABELS.get(cur_effort, cur_effort))}</b>\n\n"
            "<i>说明：非推理模型建议保持「默认」；推理模型日常反垃圾推荐「低」或「默认」（快且省 Token），疑难场景可调至「中 / 高」。切换前会实测当前模型是否支持该档位。</i>"
        )
        kb = [
            [_ebtn("", "默认"), _ebtn("none", "关闭"), _ebtn("minimal", "极低")],
            [_ebtn("low", "低"), _ebtn("medium", "中"), _ebtn("high", "高"), _ebtn("xhigh", "极高")],
            [{"text": "⬅️ 返回 API 配置", "callback_data": "nav:apikey"}],
        ]
        return text, {"inline_keyboard": kb}

    def _apply_model_change(self, uid: int, new_model: str) -> tuple[bool, str]:
        cfg = self.store.get_user_api_config(uid)
        if not cfg:
            return False, "你尚未配置自有 API Key，请先用 /apikey 配置。"
        clean_model = new_model.strip()
        if not clean_model or len(clean_model) > 120 or any(ch.isspace() for ch in clean_model):
            return False, "模型名称无效（不能含空格，长度 1–120 字符）。"
        eff_base = (str(cfg.get("base_url") or "").strip() or self._default_base_url()).rstrip("/")
        cur_effort = str(cfg.get("reasoning_effort") or "").strip().lower()
        api_key = str(cfg["api_key"])

        test_clf = self._make_classifier(eff_base, api_key, clean_model, cur_effort)
        ok_probe, probe_msg = test_clf.probe()
        effort_reset_note = ""
        final_effort = cur_effort
        if not ok_probe and cur_effort:
            # Retry without reasoning_effort in case the new model doesn't support it
            fallback_clf = self._make_classifier(eff_base, api_key, clean_model, "")
            ok_fb, fb_msg = fallback_clf.probe()
            if ok_fb:
                ok_probe = True
                probe_msg = fb_msg
                final_effort = ""
                effort_reset_note = "；该模型不支持原思考强度，已自动重置为「默认」"

        if not ok_probe:
            return False, f"模型 <code>{html.escape(clean_model)}</code> 校验失败：{html.escape(probe_msg)}"

        self.store.update_user_api_model(uid, clean_model)
        if final_effort != cur_effort:
            self.store.update_user_api_effort(uid, final_effort)
        with self._state_lock:
            self._last_key_err_notified.pop(uid, None)
        LOG.info("User %s switched BYOK model -> %s (effort=%s)", uid, clean_model, final_effort or "default")
        return True, f"✅ 已切换模型为 <code>{html.escape(clean_model)}</code>（{html.escape(probe_msg)}{effort_reset_note}）"

    def _apply_effort_change(self, uid: int, raw_effort: str) -> tuple[bool, str]:
        cfg = self.store.get_user_api_config(uid)
        if not cfg:
            return False, "你尚未配置自有 API Key，请先用 /apikey 配置。"
        norm = normalize_reasoning_effort(raw_effort)
        if norm is None:
            return False, "无效的思考强度，可选：<code>default / none / minimal / low / medium / high / xhigh</code>"
        eff_base = (str(cfg.get("base_url") or "").strip() or self._default_base_url()).rstrip("/")
        eff_model = str(cfg.get("model") or "").strip() or self._default_model()
        api_key = str(cfg["api_key"])

        test_clf = self._make_classifier(eff_base, api_key, eff_model, norm)
        ok_probe, probe_msg = test_clf.probe()
        if not ok_probe:
            label = REASONING_EFFORT_LABELS.get(norm, norm)
            return (
                False,
                f"当前模型 <code>{html.escape(eff_model)}</code> 不支持思考强度 <b>{html.escape(label)}</b>：{html.escape(probe_msg)}",
            )
        self.store.update_user_api_effort(uid, norm)
        with self._state_lock:
            self._last_key_err_notified.pop(uid, None)
        label = REASONING_EFFORT_LABELS.get(norm, norm)
        LOG.info("User %s switched BYOK reasoning_effort -> %s", uid, norm or "default")
        return True, f"✅ 已将思考强度设为 <b>{html.escape(label)}</b>（{html.escape(probe_msg)}）"

    def _build_wiz_base_view(self, *, notice: str = "") -> tuple[str, dict[str, Any]]:
        notice_block = f"{notice}\n\n" if notice else ""
        text = (
            "🔧 <b>配置自有 API Key（第 1/3 步：Base URL）</b>\n\n"
            f"{notice_block}"
            "请发送你的 OpenAI 兼容接口 <b>Base URL</b>（例如 <code>https://api.deepseek.com</code> 或 <code>https://你的中转站/v1</code>）。\n\n"
            f"👉 如果使用 <b>OpenAI 官方</b>（<code>{DEFAULT_BYOK_BASE_URL}</code>），"
            "直接点击下方「⏭️ 默认 OpenAI」按钮，或回复 <code>跳过</code> / <code>-</code> 即可（Telegram 无法发送纯空回车）。\n"
            "<i>当前配置状态 5 分钟内有效，发送 /cancel 可随时取消。</i>"
        )
        markup = {
            "inline_keyboard": [
                [{"text": "⏭️ 默认 OpenAI 官方", "callback_data": "apikey:wiz_base_default"}],
                [{"text": "❌ 取消", "callback_data": "apikey:cancel"}],
            ]
        }
        return text, markup

    def _build_wiz_key_view(self, base_url: str, *, notice: str = "") -> tuple[str, dict[str, Any]]:
        notice_block = f"{notice}\n\n" if notice else ""
        text = (
            "🔑 <b>配置自有 API Key（第 2/3 步：API Key）</b>\n\n"
            f"{notice_block}"
            f"• Base URL：<code>{html.escape(base_url)}</code>\n\n"
            "请直接回复你的 <b>API Key</b>（例如 <code>sk-...</code>）。\n"
            "🛡️ 收到后机器人会<b>立刻自动删除你发出的明文消息</b>；发送 /cancel 可取消。"
        )
        markup = {
            "inline_keyboard": [
                [
                    {"text": "⬅️ 上一步：改 Base URL", "callback_data": "apikey:wiz_back_base"},
                    {"text": "❌ 取消", "callback_data": "apikey:cancel"},
                ]
            ]
        }
        return text, markup

    def _build_wiz_model_view(
        self,
        base_url: str,
        api_key: str,
        models: list[str],
        *,
        notice: str = "",
    ) -> tuple[str, dict[str, Any]]:
        notice_block = f"{notice}\n\n" if notice else ""
        model_hint = (
            f"• 已从接口拉取 <b>{len(models)}</b> 个模型，可直接点击下方快捷按钮选用，或回复任意模型名。\n"
            if models
            else "• 可直接回复模型名（例如 <code>gpt-4o-mini</code>、<code>deepseek-flash</code>）。\n"
        )
        text = (
            "🤖 <b>配置自有 API Key（第 3/3 步：选择或输入模型）</b>\n\n"
            f"{notice_block}"
            f"• Base URL：<code>{html.escape(base_url)}</code>\n"
            f"• API Key：<code>{html.escape(mask_api_key(api_key))}</code>\n"
            f"{model_hint}"
            "👉 若留空自动检测，点下方「✨ 自动检测模型」按钮，或回复 <code>跳过</code> / <code>-</code> 即可。"
        )
        kb: list[list[dict[str, str]]] = [
            [{"text": "✨ 自动检测模型（留空默认）", "callback_data": "apikey:wiz_model_auto"}]
        ]
        row: list[dict[str, str]] = []
        for idx, mid in enumerate(models[:6]):
            row.append({"text": _short_label(mid, 24), "callback_data": f"apikey:wiz_msel:{idx}"})
            if len(row) == 2:
                kb.append(row)
                row = []
        if row:
            kb.append(row)
        kb.append(
            [
                {"text": "⬅️ 上一步：改 Key", "callback_data": "apikey:wiz_back_key"},
                {"text": "❌ 取消", "callback_data": "apikey:cancel"},
            ]
        )
        return text, {"inline_keyboard": kb}

    def _complete_wizard_with_model(
        self,
        uid: int,
        st: dict[str, Any],
        explicit_model: str,
    ) -> tuple[bool, str, dict[str, Any]]:
        base_url = str(st.get("base_url") or DEFAULT_BYOK_BASE_URL).rstrip("/")
        api_key = str(st.get("api_key") or "").strip()
        cached_models = list(st.get("models") or [])

        existing_cfg = self.store.get_user_api_config(uid)
        keep_effort = str(existing_cfg.get("reasoning_effort") or "").strip().lower() if existing_cfg else ""

        auto_mode = not explicit_model.strip()
        discovered_models: list[str] = list(cached_models)
        if auto_mode:
            if not discovered_models:
                disc_clf = self._make_classifier(base_url, api_key, self._default_model(), "")
                ok_l, fetched, _msg_l = disc_clf.list_models(timeout=8.0)
                if ok_l and fetched:
                    discovered_models = fetched
            candidates = discovered_models[:3] if discovered_models else list(AUTO_DETECT_FALLBACK_MODELS)
        else:
            clean_m = explicit_model.strip()
            if len(clean_m) > 120 or any(ch.isspace() for ch in clean_m):
                self._set_wiz_state(uid, {**st, "step": "model", "models": discovered_models})
                t, mk = self._build_wiz_model_view(
                    base_url,
                    api_key,
                    discovered_models,
                    notice="❌ 模型名称格式无效（不能包含空格）。当前仍处于第 3/3 步，请重新输入模型名或点「✨ 自动检测模型」。",
                )
                return False, t, mk
            candidates = [clean_m]

        ok_probe = False
        probe_msg = ""
        chosen_model = candidates[0]
        for cand in candidates:
            test_clf = self._make_classifier(base_url, api_key, cand, keep_effort)
            ok_probe, probe_msg = test_clf.probe()
            if not ok_probe and keep_effort:
                fb_clf = self._make_classifier(base_url, api_key, cand, "")
                ok_fb, fb_msg = fb_clf.probe()
                if ok_fb:
                    ok_probe = True
                    probe_msg = fb_msg
                    keep_effort = ""
            if ok_probe:
                chosen_model = cand
                break

        if not ok_probe:
            self._set_wiz_state(uid, {**st, "step": "model", "models": discovered_models})
            tried_desc = (
                f"自动检测尝试了 <code>{html.escape(', '.join(candidates[:3]))}</code> 均失败"
                if auto_mode
                else f"模型 <code>{html.escape(candidates[0])}</code> 校验失败"
            )
            t, mk = self._build_wiz_model_view(
                base_url,
                api_key,
                discovered_models,
                notice=(
                    f"❌ <b>连通性校验失败，未保存配置</b>\n"
                    f"• {tried_desc}：{html.escape(probe_msg)}\n"
                    "• 🔁 当前仍处于第 3/3 步（Base URL 和 Key 已保留），请直接重新输入可用模型名，或点「⬅️ 上一步」修改 Key。"
                ),
            )
            return False, t, mk

        self.store.set_user_api_config(uid, api_key, base_url, chosen_model, keep_effort)
        self._clear_wiz_state(uid)
        if discovered_models:
            self._set_cached_models(uid, discovered_models)
        else:
            self._clear_cached_models(uid)
        with self._state_lock:
            self._last_key_err_notified.pop(uid, None)
            self._last_byok_req_notified.pop(uid, None)
        LOG.info(
            "User %s completed BYOK wizard (key=%s, base=%s, model=%s, auto=%s, effort=%s)",
            uid,
            mask_api_key(api_key),
            base_url,
            chosen_model,
            auto_mode,
            keep_effort or "default",
        )
        auto_note = (
            f"\n🤖 已自动检测并选用模型 <code>{html.escape(chosen_model)}</code>（可随时点「🤖 切换模型」更改）。"
            if auto_mode
            else ""
        )
        t, mk = self._build_apikey_view(
            uid,
            notice=f"✅ <b>配置已校验并生效</b>（{html.escape(probe_msg)}）{auto_note}",
        )
        return True, t, mk

    def _handle_wiz_base_input(self, uid: int, chat_id: int, raw_text: str) -> None:
        cleaned = raw_text.strip()
        if cleaned.lower() in SKIP_TOKENS:
            norm_base = DEFAULT_BYOK_BASE_URL
        else:
            ok_url, url_res = validate_base_url(cleaned, resolve_dns=self._resolve_base_url_dns)
            if not ok_url:
                self._set_wiz_state(uid, {"step": "base", "base_url": "", "api_key": "", "models": []})
                t, mk = self._build_wiz_base_view(
                    notice=f"❌ Base URL 校验未通过：{html.escape(url_res)}\n🔁 当前仍处于第 1/3 步，请直接重新发送地址，或点「⏭️ 默认 OpenAI」。"
                )
                self._safe_send(chat_id, t, reply_markup=mk, disable_notification=False)
                return
            norm_base = url_res
        self._set_wiz_state(uid, {"step": "key", "base_url": norm_base, "api_key": "", "models": []})
        t, mk = self._build_wiz_key_view(norm_base)
        self._safe_send(chat_id, t, reply_markup=mk, disable_notification=False)

    def _handle_wiz_key_input(self, uid: int, chat_id: int, raw_text: str, st: dict[str, Any], *, deleted_msg: bool) -> None:
        base_url = str(st.get("base_url") or DEFAULT_BYOK_BASE_URL).rstrip("/")
        del_note = "🛡️ 已自动删除你刚发出的明文密钥消息。" if deleted_msg else "⚠️ 未能自动撤回你的明文消息，建议手动删除该气泡。"
        api_key = raw_text.strip()
        if (
            len(api_key) < 8
            or len(api_key) > 512
            or api_key.lower().startswith(("http://", "https://"))
            or any(ord(ch) < 33 or ord(ch) > 126 for ch in api_key)
        ):
            self._set_wiz_state(uid, {"step": "key", "base_url": base_url, "api_key": "", "models": []})
            t, mk = self._build_wiz_key_view(
                base_url,
                notice=(
                    f"❌ API Key 格式无效（应为 8–512 位不含空格的可见 ASCII 字符）。\n"
                    f"• {del_note}\n"
                    "• 🔁 当前仍处于第 2/3 步，请直接重新发送 API Key。"
                ),
            )
            self._safe_send(chat_id, t, reply_markup=mk, disable_notification=False)
            return

        # Pre-fetch /models to offer 1-tap model buttons & catch obvious 401 bad keys early
        disc_clf = self._make_classifier(base_url, api_key, self._default_model(), "")
        ok_l, fetched_models, list_msg = disc_clf.list_models(timeout=8.0)
        if not ok_l and "HTTP 401" in list_msg:
            self._set_wiz_state(uid, {"step": "key", "base_url": base_url, "api_key": "", "models": []})
            t, mk = self._build_wiz_key_view(
                base_url,
                notice=(
                    f"❌ 密钥鉴权失败：{html.escape(list_msg)}\n"
                    f"• {del_note}\n"
                    "• 🔁 当前仍处于第 2/3 步，请直接重新发送正确的 API Key。"
                ),
            )
            self._safe_send(chat_id, t, reply_markup=mk, disable_notification=False)
            return

        models = fetched_models if ok_l else []
        self._set_wiz_state(uid, {"step": "model", "base_url": base_url, "api_key": api_key, "models": models})
        t, mk = self._build_wiz_model_view(base_url, api_key, models, notice=del_note)
        self._safe_send(chat_id, t, reply_markup=mk, disable_notification=False)

    def _process_setkey_payload(
        self,
        uid: int,
        chat_id: int,
        raw_payload: str,
        *,
        deleted_msg: bool,
    ) -> None:
        del_note = "🛡️ 已自动删除你刚发出的明文密钥消息。" if deleted_msg else "⚠️ 未能自动撤回你的明文消息，建议手动删除该气泡。"

        def _send_cmd_error(err_html: str) -> None:
            self._safe_send(
                chat_id,
                err_html,
                reply_markup={
                    "inline_keyboard": [
                        [
                            {"text": "🔧 改用分步引导配置", "callback_data": "apikey:prompt"},
                            {"text": "⬅️ 返回 API 面板", "callback_data": "nav:apikey"},
                        ]
                    ]
                },
                disable_notification=False,
            )

        parsed = self._parse_apikey_input(raw_payload)
        if not parsed:
            _send_cmd_error(
                f"❌ 参数格式不正确。\n• {del_note}\n\n"
                "快捷用法（1 至 3 项，空格或换行分隔）：\n"
                "• <code>/setkey</code> sk-你的密钥（默认 OpenAI + 自动检测模型）\n"
                "• <code>/setkey</code> sk-你的密钥 https://api.example.com/v1 [模型名]"
            )
            return

        api_key, raw_base_url, model = parsed
        if (
            len(api_key) < 8
            or len(api_key) > 512
            or api_key.lower().startswith(("http://", "https://"))
            or any(ord(ch) < 33 or ord(ch) > 126 for ch in api_key)
        ):
            _send_cmd_error(f"❌ API Key 格式无效（应为 8–512 位可见 ASCII 字符，且不能把网址填在 Key 位置）。\n• {del_note}")
            return

        if raw_base_url:
            ok_url, url_res = validate_base_url(raw_base_url, resolve_dns=self._resolve_base_url_dns)
            if not ok_url:
                _send_cmd_error(f"❌ Base URL 校验未通过：{html.escape(url_res)}\n• {del_note}")
                return
            eff_base = url_res
        else:
            eff_base = DEFAULT_BYOK_BASE_URL

        draft = {"step": "model", "base_url": eff_base, "api_key": api_key, "models": []}
        ok_done, res_text, res_markup = self._complete_wizard_with_model(uid, draft, model)
        if not ok_done:
            self._clear_wiz_state(uid)
            self._safe_send(
                chat_id,
                f"{res_text}\n\n• {del_note}",
                reply_markup={
                    "inline_keyboard": [
                        [
                            {"text": "🔧 改用分步引导配置", "callback_data": "apikey:prompt"},
                            {"text": "⬅️ 返回 API 面板", "callback_data": "nav:apikey"},
                        ]
                    ]
                },
                disable_notification=False,
            )
            return
        self._safe_send(
            chat_id,
            f"{res_text}\n\n{del_note}",
            reply_markup=res_markup,
            disable_notification=False,
        )

    def _build_users_view(
        self,
        admin_uid: int,
        *,
        undo_user: tuple[int, str] | None = None,
        notice: str = "",
    ) -> tuple[str, dict[str, Any]]:
        today = _today_key()
        byok_ids = self.store.list_user_api_config_ids()
        admin_used = (
            self.store.get_daily_byok_usage(admin_uid, today)
            if admin_uid in byok_ids
            else self.store.get_daily_llm_usage(admin_uid, today)
        )
        admin_st = self.store.stats(admin_uid)
        admin_lim_tag = "🔑自有Key" if admin_uid in byok_ids else "不限"
        guests = self.store.list_allowed_users()
        env_only = sorted(u for u in self.extra_allowed_ids if u != admin_uid and all(int(g["user_id"]) != u for g in guests))

        lines = [
            f"👥 <b>授权用户管理</b>（管理员 + {len(guests) + len(env_only)} 位授权用户）：",
        ]
        if notice:
            lines.append(f"{notice}\n")
        lines.append(
            f"• 👑 管理员 [<code>{admin_uid}</code>] | 今日AI {admin_used}/{admin_lim_tag} | 已删 {admin_st['deleted']}"
        )
        kb: list[list[dict[str, str]]] = []
        if undo_user is not None:
            uu_id, uu_name = undo_user
            kb.append([{"text": f"⏪ 撤销移除：{_short_label(uu_name, 12)}", "callback_data": f"readduser_p:{uu_id}"}])

        for idx, g in enumerate(guests):
            gid = int(g["user_id"])
            gname = str(g.get("display_name") or "").strip()
            gun = g.get("username")
            if not gname:
                gname, fetched_un = self._fetch_user_identity(gid)
                gun = gun or fetched_un
                if gname != str(gid) or gun:
                    self.store.update_allowed_user_profile(gid, gname, gun)
            conns = [c for c in self.store.get_active_connections(gid) if c.get("is_enabled")]
            if not conns:
                cbadge = "⏳未绑定"
            elif conns[0].get("can_delete_all"):
                cbadge = "✅已连"
            else:
                cbadge = "⚠️缺删权"
            used = (
                self.store.get_daily_byok_usage(gid, today)
                if gid in byok_ids
                else self.store.get_daily_llm_usage(gid, today)
            )
            lim = int(g.get("daily_llm_limit") if g.get("daily_llm_limit") is not None else LIMIT_BYOK_ONLY)
            is_shared = bool(int(g.get("share_admin_key") or 0))
            if gid in byok_ids:
                quota_part = f"今日AI {used}/🔑自有Key" + ("（已共享备用）" if is_shared else "")
            elif is_shared:
                quota_part = f"今日AI {used}/{lim}🤝" if lim > 0 else f"今日AI {used}/🤝共享"
            elif lim < 0:
                quota_part = "⏳待填Key"
            else:
                lim_str = "不限" if lim == 0 else str(lim)
                quota_part = f"今日AI {used}/{lim_str}"
            gst = self.store.stats(gid)
            note_part = f"（{html.escape(str(g['note']))}）" if g.get("note") else ""
            lines.append(
                f"• {self._format_peer_link(gid, gname, gun)}{note_part} | {cbadge} | {quota_part} | 已删 {gst['deleted']}"
            )
            if idx < 10:
                label = str(g.get("note") or "").strip() or gname
                short_lb = _short_label(label, 8)
                share_btn = (
                    {"text": "🔒 取消共享", "callback_data": f"unsharekey_p:{gid}"}
                    if is_shared
                    else {"text": "🤝 共享配置", "callback_data": f"sharekey_p:{gid}"}
                )
                kb.append(
                    [
                        {"text": f"✏️ {short_lb}", "callback_data": f"renameuser_p:{gid}"},
                        share_btn,
                        {"text": "✖ 移除", "callback_data": f"deluser_p:{gid}"},
                    ]
                )

        for eid in env_only:
            used = (
                self.store.get_daily_byok_usage(eid, today)
                if eid in byok_ids
                else self.store.get_daily_llm_usage(eid, today)
            )
            if eid in byok_ids:
                quota_part = f"今日AI {used}/🔑自有Key"
            elif self.default_daily_llm_limit < 0:
                quota_part = "⏳待填Key"
            else:
                lim_str = "不限" if self.default_daily_llm_limit == 0 else str(self.default_daily_llm_limit)
                quota_part = f"今日AI {used}/{lim_str}"
            lines.append(f"• [<code>{eid}</code>]（环境变量静态授权）| {quota_part}")

        if not guests and not env_only:
            lines.append("\n目前还没有添加其他授权用户。")

        lines.append(
            "\n点 ✏️ 改名 | <code>/adduser</code> 数字ID 备注 [共享] | "
            "<code>/renameuser</code> 数字ID 新名字 | <code>/setlimit</code> 数字ID 次数|byok"
        )
        kb.append(
            [
                {"text": "🔄 刷新", "callback_data": "nav:users"},
                {"text": "⬅️ 返回控制台", "callback_data": "nav:status"},
            ]
        )
        return "\n".join(lines), {"inline_keyboard": kb}

    def _build_rename_user_prompt(self, target_id: int, rec: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        gname = str(rec.get("display_name") or "").strip() or str(target_id)
        gun = rec.get("username")
        cur_note = str(rec.get("note") or "").strip()
        link = self._format_peer_link(target_id, gname, gun)
        cur_note_line = f"<b>{html.escape(cur_note)}</b>" if cur_note else "<i>（未设置，默认显示 TG 昵称）</i>"
        text = (
            "✏️ <b>编辑授权用户名字 / 备注</b>\n\n"
            f"• 用户：{link}\n"
            f"• 当前备注：{cur_note_line}\n\n"
            "请直接回复新的备注名字（最多 40 字，5 分钟内有效）；\n"
            "发送 /cancel 或点下方按钮可取消。"
        )
        kb: list[list[dict[str, str]]] = []
        if cur_note:
            kb.append([{"text": "🗑️ 清空备注（恢复 TG 昵称）", "callback_data": f"clearnote_p:{target_id}"}])
        kb.append([{"text": "❌ 取消并返回", "callback_data": "nav:users"}])
        return text, {"inline_keyboard": kb}

    def _build_whitelist_view(
        self,
        uid: int,
        *,
        undo_peer: tuple[int, str] | None = None,
    ) -> tuple[str, dict[str, Any]]:
        rows = self.store.list_peers_by_status(uid, "trusted", limit=25)
        kb: list[list[dict[str, str]]] = []
        if undo_peer is not None:
            up_id, up_name = undo_peer
            kb.append([{"text": f"⏪ 撤销移出：{_short_label(up_name, 12)}", "callback_data": f"reallow_p:{up_id}"}])

        if not rows:
            text = (
                "✅ <b>白名单用户</b>\n\n"
                "当前白名单为空。\n"
                "<i>提示：你亲自回过消息的联系人会自动加白（自动或定时消息不算），也可发 <code>/allow</code> 数字ID 手动添加。</i>"
            )
        else:
            lines = [f"✅ <b>白名单用户（最近 {len(rows)} 个）</b>："]
            btn_row: list[dict[str, str]] = []
            for idx, r in enumerate(rows):
                pid = int(r["peer_id"])
                name, username = self._resolve_peer_display(uid, pid, r.get("profile"))
                raw_reason = str(r.get("trust_reason") or "")
                reason_zh = TRUST_REASON_LABELS.get(raw_reason, raw_reason or "已加白")
                lines.append(f"• {self._format_peer_link(pid, name, username)} — {html.escape(reason_zh)}")
                if idx < 12:
                    btn_row.append({"text": f"✖ 移出：{_short_label(name)}", "callback_data": f"unallow_p:{pid}"})
                    if len(btn_row) == 2:
                        kb.append(btn_row)
                        btn_row = []
            if btn_row:
                kb.append(btn_row)
            text = "\n".join(lines)

        kb.append(
            [
                {"text": "🔄 刷新", "callback_data": "nav:whitelist"},
                {"text": "⬅️ 返回控制台", "callback_data": "nav:status"},
            ]
        )
        return text, {"inline_keyboard": kb}

    def _build_blacklist_view(
        self,
        uid: int,
        *,
        undo_peer: tuple[int, str] | None = None,
    ) -> tuple[str, dict[str, Any]]:
        rows = self.store.list_peers_by_status(uid, "blocked", limit=25)
        kb: list[list[dict[str, str]]] = []
        if undo_peer is not None:
            up_id, up_name = undo_peer
            kb.append([{"text": f"⏪ 撤销解封：{_short_label(up_name, 12)}", "callback_data": f"reban_p:{up_id}"}])

        if not rows:
            text = (
                "🚫 <b>黑名单用户</b>\n\n"
                "当前黑名单为空。\n"
                "<i>提示：可在拦截卡片上点「永久拉黑」，或发 <code>/ban</code> 数字ID 添加。</i>"
            )
        else:
            lines = [f"🚫 <b>黑名单用户（最近 {len(rows)} 个）</b>："]
            btn_row: list[dict[str, str]] = []
            for idx, r in enumerate(rows):
                pid = int(r["peer_id"])
                name, username = self._resolve_peer_display(uid, pid, r.get("profile"))
                raw_reason = str(r.get("trust_reason") or "")
                reason_zh = TRUST_REASON_LABELS.get(raw_reason, raw_reason or "已拉黑")
                lines.append(f"• {self._format_peer_link(pid, name, username)} — {html.escape(reason_zh)}")
                if idx < 12:
                    btn_row.append({"text": f"✖ 解封：{_short_label(name)}", "callback_data": f"unban_p:{pid}"})
                    if len(btn_row) == 2:
                        kb.append(btn_row)
                        btn_row = []
            if btn_row:
                kb.append(btn_row)
            text = "\n".join(lines)

        kb.append(
            [
                {"text": "🔄 刷新", "callback_data": "nav:blacklist"},
                {"text": "⬅️ 返回控制台", "callback_data": "nav:status"},
            ]
        )
        return text, {"inline_keyboard": kb}

    def _build_recent_view(self, uid: int) -> tuple[str, dict[str, Any]]:
        rows = self.store.list_recent_recycle(uid, limit=10)
        kb: list[list[dict[str, str]]] = []
        if not rows:
            text = "📭 <b>最近拦截归档</b>\n\n回收站目前还没有拦截记录。"
        else:
            lines = ["📦 <b>最近拦截归档（最多 10 条）</b>："]
            for idx, r in enumerate(rows):
                eid = int(r["id"])
                pid = int(r["peer_id"])
                peer_state = self.store.get_peer(uid, pid)["status"]
                state_tag = ""
                if peer_state == "trusted":
                    state_tag = " | ✅白名单"
                elif peer_state == "blocked":
                    state_tag = " | 🚫黑名单"
                is_relay = str(r.get("connection_id") or "") == "relay"
                mark = ("🛡️双向已拦" if r["deleted"] else "🧐双向提醒") if is_relay else ("🗑️已删" if r["deleted"] else "🧐提醒")
                snippet = r["content_summary"].replace("\n", " ")[:70]
                link = self._format_peer_link(pid, r.get("peer_name"), r.get("peer_username"))
                lines.append(
                    f"\n<b>#{eid}</b> [{mark}{state_tag}] {link}\n"
                    f"原因：{html.escape(r['reason'])}\n"
                    f"摘要：<code>{html.escape(snippet)}</code>"
                )
                if idx < 5:
                    row_btns: list[dict[str, str]] = []
                    if not r["deleted"] and not is_relay:
                        row_btns.append({"text": f"#{eid} 🗑️补删", "callback_data": f"rdel:{eid}"})
                    if peer_state != "trusted":
                        row_btns.append({"text": f"#{eid} ✅加白", "callback_data": f"rallow:{eid}"})
                    if peer_state != "blocked":
                        row_btns.append({"text": f"#{eid} 🚫拉黑", "callback_data": f"rban:{eid}"})
                    if row_btns:
                        kb.append(row_btns)
            text = "\n".join(lines)

        kb.append(
            [
                {"text": "🔄 刷新", "callback_data": "nav:recent"},
                {"text": "⬅️ 返回控制台", "callback_data": "nav:status"},
            ]
        )
        return text, {"inline_keyboard": kb}

    def _build_keywords_view(self, uid: int, *, notice: str = "") -> tuple[str, dict[str, Any]]:
        kws = self._get_user_keywords(uid)
        builtin_str = " / ".join(DEFAULT_STREAMING_DISPLAY_LABELS)
        lines = ["🏷️ <b>白名单放行关键词</b>"]
        if notice:
            lines.append(f"{notice}")
        lines.append(
            f"\n• <b>内置流媒体放行（默认生效）</b>：\n{html.escape(builtin_str)}"
        )
        if kws:
            custom_str = " / ".join(f"<code>{html.escape(k)}</code>" for k in kws)
            lines.append(f"\n• <b>你的自定义放行词（{len(kws)}/50）</b>：\n{custom_str}")
        else:
            lines.append("\n• <b>你的自定义放行词（0/50）</b>：<i>暂未添加</i>")
        lines.append(
            "\n<i>命中以上关键词且不含外链/卡片/灰产特征的陌生人询价消息将 0 Token 直接放行；"
            "可用 <code>/addkw 词1 词2</code> 批量添加，或点下方按钮操作。</i>"
        )
        kb: list[list[dict[str, str]]] = [
            [{"text": "➕ 添加放行词", "callback_data": "kw:add"}]
        ]
        if kws:
            btn_row: list[dict[str, str]] = []
            for idx, kw in enumerate(kws[:16]):
                btn_row.append({"text": f"✖ {_short_label(kw, 10)}", "callback_data": f"kw:del:{idx}"})
                if len(btn_row) == 2:
                    kb.append(btn_row)
                    btn_row = []
            if btn_row:
                kb.append(btn_row)
            kb.append([{"text": "🗑️ 清空自定义词", "callback_data": "kw:clear"}])
        kb.append(
            [
                {"text": "🔄 刷新", "callback_data": "nav:keywords"},
                {"text": "⬅️ 返回控制台", "callback_data": "nav:status"},
            ]
        )
        return "\n".join(lines), {"inline_keyboard": kb}

    def _build_add_keywords_prompt(self) -> tuple[str, dict[str, Any]]:
        text = (
            "➕ <b>添加自定义白名单放行词</b>\n\n"
            "请直接回复要放行的关键词，支持一次添加多个（用空格、逗号或换行分隔），例如：\n"
            "<code>香港节点 节点 家宽 Gemini Claude</code>\n\n"
            "<i>内置已默认放行油管 / YouTube / YTB / 奈飞 / Netflix / Spotify / Disney+ 等流媒体词。</i>\n"
            "5 分钟内有效；发送 /cancel 或点下方按钮可取消。"
        )
        markup = {"inline_keyboard": [[{"text": "❌ 取消并返回", "callback_data": "nav:keywords"}]]}
        return text, markup

    def _build_relay_view(self, uid: int, *, notice: str = "") -> tuple[str, dict[str, Any]]:
        env_entries = (
            [e for e in self.relay_manager.list_owner_entries(uid) if e["source"] == "env"]
            if self.relay_manager is not None
            else []
        )
        db_bots = self.store.list_user_relay_bots(uid)
        lines = [f"📮 <b>我的双向传话机器人</b>（自助额度：{len(db_bots)}/{MAX_USER_RELAY_BOTS}）"]
        if notice:
            lines.append(f"\n{notice}")

        if env_entries or db_bots:
            lines.append("\n<b>当前已接入：</b>")
            for ent in env_entries:
                bid = int(ent["bot_id"])
                un = str(ent.get("username") or "").lstrip("@").strip()
                label = f"@{html.escape(un)} [<code>{bid}</code>]" if un else f"Bot <code>{bid}</code>"
                state = "🟢 运行中" if ent.get("running") else "🟡 启动中"
                lines.append(f"• {label} | ⚙️ 系统托管 | {state}")
            for row in db_bots:
                bid = int(row["bot_id"])
                live = self.relay_manager.get_bot_entry(bid) if self.relay_manager is not None else None
                un = str((live or {}).get("username") or row.get("bot_username") or "").lstrip("@").strip()
                label = f"@{html.escape(un)} [<code>{bid}</code>]" if un else f"Bot <code>{bid}</code>"
                if self.relay_manager is None:
                    state = "🟢 已绑定"
                elif live and live.get("running"):
                    state = "🟢 运行中"
                else:
                    state = "🔴 已停止（Token 可能已失效，请重新绑定或解绑）"
                lines.append(f"• {label} | {state}")
        else:
            lines.append("\n<i>你还没有接入任何双向传话机器人。</i>")

        lines.append(
            "\n<b>共享能力说明：</b>\n"
            "• 陌生人给双向机器人发消息，先过相同三层拦截（快筛 + 你的放行词 + 你的 AI 通道）；\n"
            "• 黑白名单与本账号完全打通，你在双向中回复消息或点按钮会同步加白/拉黑；\n"
            "• 绑好后在双向机器人内发 <code>/setwelcome 文案</code> 可单独定制开场欢迎语。\n\n"
            "⚠️ <b>加入前必读</b>：如果这个机器人以前用过其他双向平台，<b>务必先去 @BotFather → /mybots → API Token → Revoke current token</b> 重置 Token，再点下方按钮绑定。"
        )
        kb: list[list[dict[str, str]]] = []
        if len(db_bots) < MAX_USER_RELAY_BOTS:
            kb.append([{"text": "➕ 绑定双向机器人 Token", "callback_data": "relay:add"}])
        for row in db_bots:
            bid = int(row["bot_id"])
            un = str(row.get("bot_username") or "").lstrip("@").strip()
            btn_name = f"@{_short_label(un, 24)}" if un else str(bid)
            kb.append([{"text": f"🗑️ 解绑 {btn_name}", "callback_data": f"relay:del:{bid}"}])
        kb.append(
            [
                {"text": "🔄 刷新", "callback_data": "nav:relay"},
                {"text": "⬅️ 返回控制台", "callback_data": "nav:status"},
            ]
        )
        return "\n".join(lines), {"inline_keyboard": kb}

    def _build_relay_add_prompt(self, *, notice: str = "") -> tuple[str, dict[str, Any]]:
        notice_block = f"{notice}\n\n" if notice else ""
        text = (
            "➕ <b>绑定双向传话机器人 Token</b>\n\n"
            f"{notice_block}"
            "⚠️ <b>重要提醒：加入前请先 Revoke Token！</b>\n"
            "如果这个 Bot 曾绑定过 Livegram / 开源双向等其他平台，不重置会导致旧平台继续抢收消息或 409 冲突。\n\n"
            "<b>操作步骤：</b>\n"
            "1. 打开 @BotFather 发送 <code>/mybots</code>，选中你的双向机器人\n"
            "2. 点 <b>API Token</b> → <b>Revoke current token</b>（新机器人可跳过重置）\n"
            "3. 直接把新生成的完整 Bot Token 发送到这里（形如 <code>123456789:AAxxxxxx...</code>）\n\n"
            "🛡️ 收到后系统会<b>立即自动删除</b>你发出的明文 Token 消息并热启动上线；5 分钟内有效，点下方按钮或发送 /cancel 取消。"
        )
        markup = {"inline_keyboard": [[{"text": "❌ 取消并返回", "callback_data": "relay:cancel"}]]}
        return text, markup

    def _build_relay_del_confirm_view(self, uid: int, bot_id: int) -> tuple[str, dict[str, Any]]:
        rec = self.store.get_user_relay_bot(bot_id)
        if not rec or int(rec["owner_user_id"]) != uid:
            return self._build_relay_view(uid, notice="ℹ️ 找不到该双向机器人记录，或已被解绑。")
        un = str(rec.get("bot_username") or "").lstrip("@").strip()
        label = f"@{html.escape(un)} [<code>{bot_id}</code>]" if un else f"Bot <code>{bot_id}</code>"
        text = (
            "⚠️ <b>确认解绑双向机器人</b>\n\n"
            f"确定要停用并移除 {label} 吗？\n"
            "• 停用后该机器人会立即停止转发陌生人消息（你的黑白名单与历史拦截记录不受影响）；\n"
            "• 如需彻底作废旧密钥，也可顺便去 @BotFather 执行 Revoke current token。"
        )
        markup = {
            "inline_keyboard": [
                [
                    {"text": "✅ 确认解绑", "callback_data": f"relay:delok:{bot_id}"},
                    {"text": "❌ 取消", "callback_data": "nav:relay"},
                ]
            ]
        }
        return text, markup

    def _process_add_relay_token(
        self,
        uid: int,
        chat_id: int,
        raw_token: str,
        *,
        deleted_msg: bool,
    ) -> None:
        from relay import RelayBotConfig, parse_bot_token

        del_note = "🛡️ 已自动删除你刚发出的明文 Token 消息。" if deleted_msg else "⚠️ 未能自动撤回你的明文消息，建议手动删除该气泡。"

        def _retry_prompt(err_html: str) -> None:
            self._set_wiz_state(uid, {"step": "add_relay_token"})
            t, mk = self._build_relay_add_prompt(notice=f"{err_html}\n• {del_note}")
            self._safe_send(chat_id, t, reply_markup=mk, disable_notification=False)

        parsed = parse_bot_token(raw_token)
        if parsed is None:
            _retry_prompt("❌ Bot Token 格式无效（应为 <code>数字ID:密钥串</code>，请确认没有多余文字或空格）。")
            return

        token_bot_id, token = parsed
        main_bid = int((self.bot_info or {}).get("id") or 0)
        if main_bid and token_bot_id == main_bid:
            _retry_prompt("❌ 不能把当前广告拦截主机器人本身当成双向传话机器人绑定，请使用另一个 Bot Token。")
            return

        if str(token_bot_id) == os.environ.get("RELAY_SERVERLESS_BOT_ID", ""):
            _retry_prompt("该机器人由云端接收消息，不能在面板重复绑定。")
            return
        if self.relay_manager is not None:
            live_entry = self.relay_manager.get_bot_entry(token_bot_id)
            if live_entry is not None:
                if live_entry.get("source") == "env":
                    _retry_prompt("⚠️ 该机器人已由服务器静态托管运行，无需也不能在面板重复绑定。")
                    return
                if int(live_entry.get("owner_user_id") or 0) != uid:
                    _retry_prompt("❌ 该机器人已绑定到其他账号，无法重复绑定。")
                    return

        existing_db = self.store.get_user_relay_bot(token_bot_id)
        if existing_db and int(existing_db["owner_user_id"]) != uid:
            _retry_prompt("❌ 该机器人已绑定到其他账号，无法重复绑定。")
            return
        if not existing_db and len(self.store.list_user_relay_bots(uid)) >= MAX_USER_RELAY_BOTS:
            self._clear_wiz_state(uid)
            t, mk = self._build_relay_view(
                uid,
                notice=f"❌ 每位用户最多可自助绑定 {MAX_USER_RELAY_BOTS} 个双向机器人，请先解绑不需要的旧机器人。\n• {del_note}",
            )
            self._safe_send(chat_id, t, reply_markup=mk, disable_notification=False)
            return

        probe_tg = self._relay_client_factory(token)
        try:
            me = probe_tg.get_me()
        except TelegramAPIError as exc:
            if exc.code in (401, 404):
                _retry_prompt(
                    f"❌ Bot Token 无效或已被撤销（HTTP {exc.code}）。请去 @BotFather 执行 <b>Revoke current token</b> 后复制完整新 Token。"
                )
            else:
                _retry_prompt(f"❌ 验证 Bot Token 失败（Telegram API HTTP {exc.code}：<code>{html.escape(exc.description)}</code>）。")
            return
        except Exception as exc:
            _retry_prompt(f"❌ 连接 Telegram API 验证失败（<code>{html.escape(type(exc).__name__)}</code>），请稍后重试。")
            return

        if not bool(me.get("is_bot")) or int(me.get("id") or 0) != token_bot_id:
            _retry_prompt("❌ 返回的机器人信息与 Token 不匹配，请确认复制了完整的 Bot Token。")
            return

        try:
            probe_tg.delete_webhook()
        except Exception as exc:
            LOG.warning("Relay add token deleteWebhook skipped for bot %s: %s", token_bot_id, exc)

        bot_username = str(me.get("username") or "").lstrip("@").strip()
        self.store.upsert_user_relay_bot(uid, token_bot_id, token, bot_username)

        if self.relay_manager is not None:
            ok_start, start_err = self.relay_manager.start_bot(
                RelayBotConfig(token=token, owner_user_id=uid, legacy_kv_fallback=False),
                source="db",
                bot_id=token_bot_id,
                preverified_me=me,
            )
            if not ok_start:
                if not existing_db:
                    self.store.delete_user_relay_bot(uid, token_bot_id)
                _retry_prompt(f"❌ 启动双向机器人失败：{html.escape(start_err)}")
                return
        elif bot_username:
            self.register_relay_bot(uid, bot_username)

        self._clear_wiz_state(uid)
        bot_mention = f"@{html.escape(bot_username)}" if bot_username else f"Bot <code>{token_bot_id}</code>"
        action_word = "已更新 Token 并重启上线" if existing_db else "已绑定并立即上线"
        notice = (
            f"✅ <b>双向传话机器人{action_word}</b>：{bot_mention} [<code>{token_bot_id}</code>]\n"
            f"• {del_note}\n"
            f"• 👉 现在直接去 {bot_mention} 发送 <code>/start</code> 或 <code>/status</code> 即可测试（黑白名单、放行词与 AI 配置已与当前账号打通）。"
        )
        view_text, view_markup = self._build_relay_view(uid, notice=notice)
        self._safe_send(chat_id, view_text, reply_markup=view_markup, disable_notification=False)

    def _revoke_user_relay_bots(self, target_id: int) -> int:
        bot_ids = self.store.delete_all_user_relay_bots(target_id)
        if self.relay_manager is not None:
            self.relay_manager.stop_owner_bots(target_id)
        return len(bot_ids)

    def handle_callback_query(self, cb: dict[str, Any]) -> None:
        cb_id = str(cb["id"])
        user = cb.get("from") or {}
        uid = int(user.get("id") or 0)
        if not self.is_owner(uid):
            self.tg.answer_callback_query(cb_id, "无权限操作", show_alert=True)
            return

        data = str(cb.get("data") or "")
        if ":" not in data:
            self.tg.answer_callback_query(cb_id)
            return
        action, raw_id = data.split(":", 1)
        msg_obj = cb.get("message") or {}
        chat_id = int((msg_obj.get("chat") or {}).get("id") or 0)
        message_id = int(msg_obj.get("message_id") or 0)

        if action == "toggle" and raw_id == "autoban":
            new_val = not self._is_auto_ban_enabled(uid)
            self._set_auto_ban_enabled(uid, new_val)
            text, markup = self._build_status_view(uid)
            self._safe_edit(chat_id, message_id, text, reply_markup=markup)
            self.tg.answer_callback_query(
                cb_id,
                "已开启：秒删广告后自动拉黑屏蔽" if new_val else "已关闭：秒删后不再自动拉黑",
            )
            return

        if action == "nav":
            if raw_id == "status":
                text, markup = self._build_status_view(uid)
            elif raw_id == "whitelist":
                text, markup = self._build_whitelist_view(uid)
            elif raw_id == "blacklist":
                text, markup = self._build_blacklist_view(uid)
            elif raw_id == "recent":
                text, markup = self._build_recent_view(uid)
            elif raw_id == "keywords":
                self._clear_wiz_state(uid)
                text, markup = self._build_keywords_view(uid)
            elif raw_id == "relay":
                self._clear_wiz_state(uid)
                text, markup = self._build_relay_view(uid)
            elif raw_id == "users":
                if not self.is_admin(uid):
                    self.tg.answer_callback_query(cb_id, "仅管理员可操作", show_alert=True)
                    return
                self._clear_wiz_state(uid)
                text, markup = self._build_users_view(uid)
            elif raw_id == "apikey":
                self._clear_wiz_state(uid)
                text, markup = self._build_apikey_view(uid)
            else:
                self.tg.answer_callback_query(cb_id)
                return
            changed = self._safe_edit(chat_id, message_id, text, reply_markup=markup)
            self.tg.answer_callback_query(cb_id, "" if changed else "已是最新状态")
            return

        if action == "kw":
            if raw_id == "add":
                self._set_wiz_state(uid, {"step": "add_keywords"})
                text, markup = self._build_add_keywords_prompt()
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, "请直接发送要添加的放行词")
                return
            if raw_id == "clear":
                self._clear_wiz_state(uid)
                self._set_user_keywords(uid, [])
                text, markup = self._build_keywords_view(uid, notice="🗑️ 已清空全部自定义放行词（内置流媒体放行仍生效）。")
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, "已清空自定义放行词")
                return
            if raw_id.startswith("del:"):
                idx_s = raw_id.split(":", 1)[1]
                kws = self._get_user_keywords(uid)
                if not idx_s.isdigit() or int(idx_s) >= len(kws):
                    text, markup = self._build_keywords_view(uid)
                    self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                    self.tg.answer_callback_query(cb_id, "列表已刷新")
                    return
                removed_kw = kws[int(idx_s)]
                self._remove_user_keywords(uid, removed_kw)
                text, markup = self._build_keywords_view(
                    uid,
                    notice=f"✖ 已移除自定义放行词：<code>{html.escape(removed_kw)}</code>",
                )
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, f"已移除：{removed_kw[:16]}")
                return
            self.tg.answer_callback_query(cb_id)
            return

        if action == "relay":
            if raw_id == "add":
                if len(self.store.list_user_relay_bots(uid)) >= MAX_USER_RELAY_BOTS:
                    text, markup = self._build_relay_view(
                        uid,
                        notice=f"ℹ️ 每位用户最多自助绑定 {MAX_USER_RELAY_BOTS} 个双向机器人，请先解绑旧的后再添加。",
                    )
                    self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                    self.tg.answer_callback_query(cb_id, f"已达上限 {MAX_USER_RELAY_BOTS} 个", show_alert=True)
                    return
                self._set_wiz_state(uid, {"step": "add_relay_token"})
                text, markup = self._build_relay_add_prompt()
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, "请先 Revoke 后再发送新 Token")
                return
            if raw_id == "cancel":
                self._clear_wiz_state(uid)
                text, markup = self._build_relay_view(uid, notice="↩️ 已取消本次输入。")
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, "已取消")
                return
            if raw_id.startswith("del:"):
                bid_str = raw_id.split(":", 1)[1]
                if not bid_str.isdigit():
                    self.tg.answer_callback_query(cb_id, "机器人 ID 无效")
                    return
                text, markup = self._build_relay_del_confirm_view(uid, int(bid_str))
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, "请确认是否解绑")
                return
            if raw_id.startswith("delok:"):
                bid_str = raw_id.split(":", 1)[1]
                if not bid_str.isdigit():
                    self.tg.answer_callback_query(cb_id, "机器人 ID 无效")
                    return
                bid = int(bid_str)
                rec = self.store.get_user_relay_bot(bid)
                if not rec or int(rec["owner_user_id"]) != uid:
                    text, markup = self._build_relay_view(uid, notice="ℹ️ 找不到该双向机器人记录，或已被解绑。")
                    self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                    self.tg.answer_callback_query(cb_id, "记录不存在")
                    return
                old_un = str(rec.get("bot_username") or "").lstrip("@").strip()
                self.store.delete_user_relay_bot(uid, bid)
                if self.relay_manager is not None:
                    self.relay_manager.stop_bot(bid)
                elif old_un:
                    self.unregister_relay_bot(uid, old_un)
                label = f"@{html.escape(old_un)} [<code>{bid}</code>]" if old_un else f"Bot <code>{bid}</code>"
                text, markup = self._build_relay_view(uid, notice=f"🗑️ 已解绑并停用 {label}。")
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, "已解绑并停用")
                return
            self.tg.answer_callback_query(cb_id)
            return

        if action == "apikey":
            if raw_id == "prompt":
                text, markup = self._start_apikey_wizard(uid)
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, "第 1/3 步：请输入 Base URL")
                return
            if raw_id == "wiz_base_default":
                self._set_wiz_state(uid, {"step": "key", "base_url": DEFAULT_BYOK_BASE_URL, "api_key": "", "models": []})
                text, markup = self._build_wiz_key_view(DEFAULT_BYOK_BASE_URL)
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, "已选默认 OpenAI 官方")
                return
            if raw_id == "wiz_back_base":
                text, markup = self._start_apikey_wizard(uid)
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, "返回第 1/3 步")
                return
            if raw_id == "wiz_back_key":
                st = self._get_wiz_state(uid)
                base_url = str(st.get("base_url") or DEFAULT_BYOK_BASE_URL) if st else DEFAULT_BYOK_BASE_URL
                self._set_wiz_state(uid, {"step": "key", "base_url": base_url, "api_key": "", "models": []})
                text, markup = self._build_wiz_key_view(base_url)
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, "返回第 2/3 步")
                return
            if raw_id == "wiz_model_auto":
                st = self._get_wiz_state(uid)
                if not st or not st.get("api_key"):
                    text, markup = self._start_apikey_wizard(uid)
                    self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                    self.tg.answer_callback_query(cb_id, "向导已过期，请重新开始", show_alert=True)
                    return
                ok_done, res_text, res_markup = self._complete_wizard_with_model(uid, st, "")
                self._safe_edit(chat_id, message_id, res_text, reply_markup=res_markup)
                self.tg.answer_callback_query(cb_id, "配置已生效" if ok_done else "自动检测失败")
                return
            if raw_id.startswith("wiz_msel:"):
                st = self._get_wiz_state(uid)
                idx_str = raw_id.split(":", 1)[1]
                wiz_models = list(st.get("models") or []) if st else []
                if not st or not st.get("api_key") or not idx_str.isdigit() or int(idx_str) >= len(wiz_models):
                    text, markup = self._start_apikey_wizard(uid)
                    self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                    self.tg.answer_callback_query(cb_id, "向导已过期，请重新开始", show_alert=True)
                    return
                chosen_m = wiz_models[int(idx_str)]
                ok_done, res_text, res_markup = self._complete_wizard_with_model(uid, st, chosen_m)
                self._safe_edit(chat_id, message_id, res_text, reply_markup=res_markup)
                self.tg.answer_callback_query(cb_id, "配置已生效" if ok_done else "模型校验失败")
                return
            if raw_id == "mprompt":
                if not self.store.get_user_api_config(uid):
                    self.tg.answer_callback_query(cb_id, "请先配置自有 API Key", show_alert=True)
                    return
                self._set_wiz_state(uid, {"step": "change_model"})
                text, markup = self._build_model_prompt_view(uid)
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, "请回复模型名称")
                return
            if raw_id == "cancel":
                self._clear_wiz_state(uid)
                text, markup = self._build_apikey_view(uid, notice="↩️ 已取消本次输入。")
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, "已取消")
                return
            if raw_id == "clear":
                self._clear_wiz_state(uid)
                self._clear_cached_models(uid)
                removed = self.store.delete_user_api_config(uid)
                with self._state_lock:
                    self._last_key_err_notified.pop(uid, None)
                    self._last_byok_req_notified.pop(uid, None)
                if removed:
                    if self._shares_admin_key(uid):
                        notice = "🗑️ 已清除自有 API Key，现已切回管理员共享配置。"
                    elif self._is_byok_only(uid):
                        notice = "🗑️ 已清除自有 API Key（当前账号为仅限自有 Key 模式，AI 精判已暂停，重新绑定后恢复）。"
                    else:
                        notice = "🗑️ 已清除自有 API Key，现已切回系统默认通道。"
                    toast = "已清除自有 Key"
                else:
                    notice = "ℹ️ 当前未配置自有 API Key。"
                    toast = "当前未配置"
                text, markup = self._build_apikey_view(uid, notice=notice)
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, toast)
                return
            if raw_id == "test":
                clf, is_byok, _cfg = self._resolve_classifier_for(uid)
                if not is_byok:
                    self.tg.answer_callback_query(cb_id, "你尚未配置自有 API Key", show_alert=True)
                    return
                ok_probe, probe_msg = clf.probe()
                notice = (
                    f"✅ <b>测试通过</b>：{html.escape(probe_msg)}"
                    if ok_probe
                    else f"❌ <b>测试失败</b>：{html.escape(probe_msg)}"
                )
                text, markup = self._build_apikey_view(uid, notice=notice)
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, "测试通过" if ok_probe else "测试失败")
                return
            if raw_id == "mrefresh":
                self._clear_wiz_state(uid)
                text, markup = self._build_models_view(uid, page=0, force_refresh=True)
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, "已刷新模型列表")
                return
            if raw_id.startswith("models:"):
                self._clear_wiz_state(uid)
                page_str = raw_id.split(":", 1)[1]
                page = int(page_str) if page_str.isdigit() else 0
                text, markup = self._build_models_view(uid, page=page)
                changed = self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, "" if changed else "当前页")
                return
            if raw_id.startswith("msel:"):
                idx_str = raw_id.split(":", 1)[1]
                models = self._get_cached_models(uid)
                if not idx_str.isdigit() or not models or int(idx_str) >= len(models):
                    text, markup = self._build_models_view(uid, page=0, force_refresh=True, notice="ℹ️ 列表已过期，已重新拉取。")
                    self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                    self.tg.answer_callback_query(cb_id, "列表已刷新，请重新选择")
                    return
                chosen_idx = int(idx_str)
                chosen_model = models[chosen_idx]
                ok_sw, sw_msg = self._apply_model_change(uid, chosen_model)
                if ok_sw:
                    text, markup = self._build_apikey_view(uid, notice=sw_msg)
                    self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                    self.tg.answer_callback_query(cb_id, "模型已切换")
                else:
                    page = chosen_idx // MODELS_PAGE_SIZE
                    text, markup = self._build_models_view(uid, page=page, notice=f"❌ {sw_msg}")
                    self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                    self.tg.answer_callback_query(cb_id, "模型测试失败")
                return
            if raw_id == "effort":
                self._clear_wiz_state(uid)
                text, markup = self._build_effort_view(uid)
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id)
                return
            if raw_id.startswith("esel:"):
                val = raw_id.split(":", 1)[1]
                ok_ef, ef_msg = self._apply_effort_change(uid, val)
                if ok_ef:
                    text, markup = self._build_apikey_view(uid, notice=ef_msg)
                    self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                    self.tg.answer_callback_query(cb_id, "思考强度已更新")
                else:
                    text, markup = self._build_effort_view(uid, notice=f"❌ {ef_msg}")
                    self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                    self.tg.answer_callback_query(cb_id, "该档位不可用")
                return
            self.tg.answer_callback_query(cb_id)
            return

        if action in (
            "deluser_p",
            "readduser_p",
            "sharekey_p",
            "unsharekey_p",
            "sharekey_c",
            "unsharekey_c",
            "renameuser_p",
            "clearnote_p",
        ):
            if not self.is_admin(uid):
                self.tg.answer_callback_query(cb_id, "仅管理员可操作", show_alert=True)
                return
            if not raw_id.isdigit():
                self.tg.answer_callback_query(cb_id, "用户ID无效")
                return
            target_id = int(raw_id)
            if action == "renameuser_p":
                if self.is_admin(target_id):
                    self.tg.answer_callback_query(cb_id, "不能修改管理员备注", show_alert=True)
                    return
                rec = self.store.get_allowed_user(target_id)
                if not rec:
                    self.tg.answer_callback_query(cb_id, "该用户已不在授权列表中", show_alert=True)
                    return
                self._set_wiz_state(uid, {"step": "rename_user", "target_id": target_id})
                text, markup = self._build_rename_user_prompt(target_id, rec)
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, "请直接发送新的备注名字")
                return
            if action == "clearnote_p":
                self._clear_wiz_state(uid)
                if self.is_admin(target_id):
                    self.tg.answer_callback_query(cb_id, "不能修改管理员备注", show_alert=True)
                    return
                if not self.store.set_allowed_user_note(target_id, ""):
                    self.tg.answer_callback_query(cb_id, "该用户已不在授权列表中", show_alert=True)
                    return
                text, markup = self._build_users_view(
                    uid,
                    notice=f"🗑️ 已清空用户 <code>{target_id}</code> 的备注名字（恢复显示 TG 昵称）。",
                )
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, "已清空备注")
                return
            if action == "deluser_p":
                if self.is_admin(target_id):
                    self.tg.answer_callback_query(cb_id, "不能移除管理员", show_alert=True)
                    return
                prev = self.store.get_allowed_user(target_id)
                if prev:
                    self._last_removed_users[target_id] = prev
                label = (prev.get("note") or prev.get("display_name") or str(target_id)) if prev else str(target_id)
                self.store.remove_allowed_user(target_id)
                stopped_relays = self._revoke_user_relay_bots(target_id)
                extra_notice = (
                    f"↩️ 已移除 <code>{target_id}</code> 的授权，并同步停用其 {stopped_relays} 个双向机器人。"
                    if stopped_relays
                    else ""
                )
                text, markup = self._build_users_view(uid, undo_user=(target_id, label), notice=extra_notice)
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, f"已移除授权：{label[:18]}")
            elif action == "readduser_p":
                prev = self._last_removed_users.pop(target_id, None) or {}
                self.store.add_allowed_user(
                    target_id,
                    display_name=str(prev.get("display_name") or ""),
                    username=prev.get("username"),
                    note=str(prev.get("note") or ""),
                    daily_llm_limit=int(prev.get("daily_llm_limit", self.default_daily_llm_limit)),
                    share_admin_key=bool(int(prev.get("share_admin_key") or 0)),
                )
                label = str(prev.get("note") or prev.get("display_name") or target_id)
                text, markup = self._build_users_view(uid)
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, f"已恢复授权：{label[:18]}")
            else:
                enable_share = action in ("sharekey_p", "sharekey_c")
                if self.is_admin(target_id):
                    self.tg.answer_callback_query(cb_id, "管理员本人无需共享", show_alert=True)
                    return
                rec = self.store.get_allowed_user(target_id)
                if not rec:
                    self.tg.answer_callback_query(cb_id, "该用户已不在授权列表中", show_alert=True)
                    return
                self.store.set_allowed_user_share_key(target_id, enable_share)
                if enable_share:
                    self._push_share_enabled_notice(target_id)
                if action in ("sharekey_p", "unsharekey_p"):
                    text, markup = self._build_users_view(uid)
                    self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                else:
                    text, markup = self._build_adduser_result_card(
                        target_id,
                        str(rec.get("display_name") or str(target_id)),
                        rec.get("username"),
                        str(rec.get("note") or ""),
                        share_enabled=enable_share,
                    )
                    self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(
                    cb_id,
                    "已向该用户共享你的 API 配置" if enable_share else "已取消共享 API 配置",
                )
            return

        if action in ("unallow_p", "reallow_p", "unban_p", "reban_p", "reset_p"):
            if not raw_id.lstrip("-").isdigit():
                self.tg.answer_callback_query(cb_id, "用户ID无效")
                return
            target_id = int(raw_id)
            # Save the decision first: looking up the name can take a network round trip.
            new_status, status_reason = {
                "reallow_p": ("trusted", "manual_allow"),
                "reban_p": ("blocked", "manual_ban"),
            }.get(action, ("unknown", "btn_reset"))
            self.store.set_peer_status(uid, target_id, new_status, status_reason)
            name, username = self._resolve_peer_display(uid, target_id)
            if action == "unallow_p":
                text, markup = self._build_whitelist_view(uid, undo_peer=(target_id, name))
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, f"已移出白名单：{name[:18]}")
            elif action == "reallow_p":
                text, markup = self._build_whitelist_view(uid)
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, f"已恢复白名单：{name[:18]}")
            elif action == "unban_p":
                text, markup = self._build_blacklist_view(uid, undo_peer=(target_id, name))
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, f"已解封：{name[:18]}")
            elif action == "reban_p":
                text, markup = self._build_blacklist_view(uid)
                self._safe_edit(chat_id, message_id, text, reply_markup=markup)
                self.tg.answer_callback_query(cb_id, f"已重新拉黑：{name[:18]}")
            elif action == "reset_p":
                self._safe_edit(
                    chat_id,
                    message_id,
                    f"↩️ 已将 {self._format_peer_link(target_id, name, username)} 恢复为默认审查状态。",
                    reply_markup={"inline_keyboard": []},
                )
                self.tg.answer_callback_query(cb_id, "已撤销")
            return

        try:
            entry_id = int(raw_id)
        except ValueError:
            self.tg.answer_callback_query(cb_id, "记录无效")
            return

        entry = self.store.get_recycle_entry(entry_id)
        if not entry or int(entry["owner_user_id"]) != uid:
            self.tg.answer_callback_query(cb_id, "找不到该记录")
            return

        owner_id = int(entry["owner_user_id"])
        peer_id = int(entry["peer_id"])
        cid = str(entry["connection_id"])
        peer_link = self._format_peer_link(peer_id, entry.get("peer_name"), entry.get("peer_username"))

        if action in ("rallow", "rban", "rdel"):
            if action == "rallow":
                self.store.set_peer_status(owner_id, peer_id, "trusted", "manual_allow")
                toast = "已加入白名单"
                if cid == "relay" and entry["deleted"]:
                    toast = "已加白。原消息未补发：请到双向机器人的拦截卡片点「误拦加白」"
            elif action == "rban":
                self.store.set_peer_status(owner_id, peer_id, "blocked", "manual_ban")
                toast = "已加入黑名单"
            else:
                if cid == "relay":
                    toast = "双向消息无需补删"
                else:
                    # Only what this record shows; later messages were neither listed nor archived here.
                    ids_to_del = sorted(set(entry["deleted_msg_ids"]))
                    ok = self._try_read_and_delete(cid, peer_id, ids_to_del)
                    if ok:
                        self.store.mark_recycle_deleted(entry_id, ids_to_del)
                        self.store.remove_pending_msg_ids(owner_id, peer_id, ids_to_del)
                    toast = "已补删消息" if ok else "删除未生效"
            text, markup = self._build_recent_view(uid)
            self._safe_edit(chat_id, message_id, text, reply_markup=markup)
            self.tg.answer_callback_query(cb_id, toast)
            return

        note = ""
        follow_markup: dict[str, Any] = {"inline_keyboard": []}
        if action == "allow":
            self.store.set_peer_status(owner_id, peer_id, "trusted", "manual_allow")
            note = f"✅ 已将 {peer_link} 加入白名单，后续私聊不再拦截。"
            if cid == "relay" and entry["deleted"]:
                note += "\n📮 原消息未补发：请到双向机器人的拦截卡片点「误拦加白」补发。"
            follow_markup = {
                "inline_keyboard": [
                    [
                        {"text": "↩️ 撤销加白", "callback_data": f"reset_e:{entry_id}"},
                        {"text": "📋 查看白名单", "callback_data": "nav:whitelist"},
                    ]
                ]
            }
            self.tg.answer_callback_query(cb_id, "已加入白名单")
        elif action == "ban":
            self.store.set_peer_status(owner_id, peer_id, "blocked", "manual_ban")
            note = f"🚫 已将 {peer_link} 加入黑名单，后续发信将直接秒删。"
            follow_markup = {
                "inline_keyboard": [
                    [
                        {"text": "↩️ 撤销拉黑", "callback_data": f"reset_e:{entry_id}"},
                        {"text": "📋 查看黑名单", "callback_data": "nav:blacklist"},
                    ]
                ]
            }
            self.tg.answer_callback_query(cb_id, "已永久拉黑")
        elif action in ("del", "delban"):
            if cid == "relay":
                if action == "delban":
                    self.store.set_peer_status(owner_id, peer_id, "blocked", "manual_ban")
                    note = f"🚫 已永久拉黑 {peer_link}（双向传话无需删原消息）。"
                    follow_markup = {
                        "inline_keyboard": [
                            [
                                {"text": "↩️ 撤销拉黑", "callback_data": f"reset_e:{entry_id}"},
                                {"text": "📋 查看黑名单", "callback_data": "nav:blacklist"},
                            ]
                        ]
                    }
                    self.tg.answer_callback_query(cb_id, "已拉黑")
                else:
                    note = "ℹ️ 双向传话消息无需执行删除操作。"
                    follow_markup = {
                        "inline_keyboard": [
                            [
                                {"text": "✅ 误拦加白", "callback_data": f"allow:{entry_id}"},
                                {"text": "🚫 永久拉黑此ID", "callback_data": f"ban:{entry_id}"},
                            ]
                        ]
                    }
                    self.tg.answer_callback_query(cb_id, "双向消息无需删除")
            else:
                ids_to_del = sorted(set(entry["deleted_msg_ids"]))
                if action == "delban":
                    # The ban also removes what came after the card, so put that text on record first.
                    peer = self.store.get_peer(owner_id, peer_id)
                    extra_ids = set(peer["pending_msg_ids"]) - set(ids_to_del)
                    if extra_ids:
                        for line in peer["recent_context"]:
                            if line not in str(entry["content_summary"] or ""):
                                self.store.append_recycle_content(entry_id, line)
                        entry = self.store.get_recycle_entry(entry_id) or entry
                        ids_to_del = sorted(extra_ids | set(ids_to_del))
                    self.store.set_peer_status(owner_id, peer_id, "blocked", "manual_ban")
                ok = self._try_read_and_delete(cid, peer_id, ids_to_del)
                if ok:
                    self.store.mark_recycle_deleted(entry_id, ids_to_del)
                    self.store.remove_pending_msg_ids(owner_id, peer_id, ids_to_del)
                if action == "delban":
                    note = f"🚫 已删除消息（{'成功' if ok else '未生效'}）并永久拉黑 {peer_link}。"
                    follow_markup = {
                        "inline_keyboard": [
                            [
                                {"text": "↩️ 撤销拉黑", "callback_data": f"reset_e:{entry_id}"},
                                {"text": "📋 查看黑名单", "callback_data": "nav:blacklist"},
                            ]
                        ]
                    }
                    self.tg.answer_callback_query(cb_id, "已删除并拉黑")
                else:
                    note = f"🗑️ 已执行删除（{'成功' if ok else '未生效'}）。"
                    follow_markup = {
                        "inline_keyboard": [
                            [
                                {"text": "✅ 误拦加白", "callback_data": f"allow:{entry_id}"},
                                {"text": "🚫 永久拉黑此ID", "callback_data": f"ban:{entry_id}"},
                            ]
                        ]
                    }
                    self.tg.answer_callback_query(cb_id, "已删除消息")
        elif action == "reset_e":
            self.store.set_peer_status(owner_id, peer_id, "unknown", "btn_reset")
            note = f"↩️ 已将 {peer_link} 恢复为默认审查状态。"
            follow_markup = {
                "inline_keyboard": [
                    [
                        {"text": "✅ 误拦加白", "callback_data": f"allow:{entry_id}"},
                        {"text": "🚫 永久拉黑此ID", "callback_data": f"ban:{entry_id}"},
                    ]
                ]
            }
            self.tg.answer_callback_query(cb_id, "已撤销")
        else:
            self.tg.answer_callback_query(cb_id)
            return

        old_html = (
            f"📦 <b>记录 #{entry_id}</b> | {peer_link}\n"
            f"🏷️ 原因：{html.escape(entry['reason'])}\n"
            f"<blockquote expandable>{html.escape(clip_middle(entry['content_summary'], 1400))}</blockquote>\n\n"
            f"{note}"
        )
        self._safe_edit(chat_id, message_id, old_html, reply_markup=follow_markup)

    def handle_bot_message(self, msg: dict[str, Any]) -> None:
        chat = msg.get("chat") or {}
        if chat.get("type") != "private":
            return
        sender = msg.get("from") or {}
        uid = int(sender.get("id") or 0)
        chat_id = int(chat.get("id") or uid)
        msg_id = int(msg.get("message_id") or 0)
        text = str(msg.get("text") or "").strip()
        if not text:
            return

        if not text.startswith("/"):
            if self.has_any_owner() and self.is_owner(uid):
                st = self._get_wiz_state(uid)
                if not st:
                    return
                step = str(st.get("step") or "")
                if step == "base":
                    self._handle_wiz_base_input(uid, chat_id, text)
                elif step == "key":
                    deleted_msg = self.tg.delete_message(chat_id, msg_id)
                    self._handle_wiz_key_input(uid, chat_id, text, st, deleted_msg=deleted_msg)
                elif step == "model":
                    explicit_m = "" if text.strip().lower() in SKIP_TOKENS else text.strip()
                    _ok, res_text, res_markup = self._complete_wizard_with_model(uid, st, explicit_m)
                    self._safe_send(chat_id, res_text, reply_markup=res_markup, disable_notification=False)
                elif step == "add_keywords":
                    self._clear_wiz_state(uid)
                    added, _updated = self._add_user_keywords(uid, text)
                    if added:
                        added_str = " / ".join(f"<code>{html.escape(k)}</code>" for k in added)
                        notice = f"✅ 已新增 {len(added)} 个放行词：{added_str}"
                    else:
                        notice = "ℹ️ 这些词已在列表中（或已达 50 个上限），未重复添加。"
                    view_text, markup = self._build_keywords_view(uid, notice=notice)
                    self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
                elif step == "add_relay_token":
                    deleted_msg = self.tg.delete_message(chat_id, msg_id)
                    self._process_add_relay_token(uid, chat_id, text, deleted_msg=deleted_msg)
                elif step == "rename_user":
                    if not self.is_admin(uid):
                        self._clear_wiz_state(uid)
                        return
                    target_id = int(st.get("target_id") or 0)
                    new_note = " ".join(text.split()).strip()[:40]
                    self._clear_wiz_state(uid)
                    if not target_id or not self.store.set_allowed_user_note(target_id, new_note):
                        view_text, markup = self._build_users_view(
                            uid,
                            notice=f"⚠️ 用户 <code>{target_id}</code> 已不在授权列表中，未修改。",
                        )
                    else:
                        view_text, markup = self._build_users_view(
                            uid,
                            notice=f"✅ 已将用户 <code>{target_id}</code> 的备注更新为：<b>{html.escape(new_note)}</b>",
                        )
                    self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
                elif step == "change_model":
                    ok_sw, sw_msg = self._apply_model_change(uid, text)
                    if ok_sw:
                        self._clear_wiz_state(uid)
                        view_text, markup = self._build_apikey_view(uid, notice=sw_msg)
                        self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
                    else:
                        self._set_wiz_state(uid, {"step": "change_model"})
                        self._safe_send(
                            chat_id,
                            f"❌ {sw_msg}\n\n🔁 当前仍处于模型输入状态（5 分钟内有效），可直接重新发送模型名；或点「❌ 取消」退出。",
                            reply_markup={
                                "inline_keyboard": [
                                    [
                                        {"text": "❌ 取消", "callback_data": "apikey:cancel"},
                                        {"text": "🤖 返回模型列表", "callback_data": "apikey:models:0"},
                                    ]
                                ]
                            },
                            disable_notification=False,
                        )
            return

        parts = text.split()
        cmd = parts[0].split("@")[0].lower()

        if not self.has_any_owner():
            if cmd in ("/start", "/status"):
                me = self.tg.get_me()
                biz_ok = bool(me.get("can_connect_to_business"))
                biz_line = (
                    "✅ BotFather Secretary Mode：<b>已开启</b>"
                    if biz_ok
                    else "⚠️ BotFather Secretary Mode：<b>未开启</b>（请去 @BotFather → /mybots → 选本机器人 → Bot Settings → Secretary Mode → Turn on）"
                )
                self._safe_send(
                    chat_id,
                    "🐳 <b>私聊广告拦截机器人已在线</b>\n\n"
                    f"{biz_line}\n\n"
                    "开启后请前往 <b>Telegram 设置 → Telegram Business → 聊天自动化</b>，"
                    f"绑定 @{html.escape(str(me.get('username') or ''))} 并勾选全部 <b>管理消息 (5/5)</b> 权限即可自动激活。",
                    disable_notification=False,
                )
            return

        if not self.is_owner(uid):
            if cmd in ("/start", "/id"):
                me = self.bot_info or self.tg.get_me()
                bot_un = str(me.get("username") or "")
                bot_mention = f" @{html.escape(bot_un)}" if bot_un else ""
                self._safe_send(
                    chat_id,
                    "🔒 <b>本机器人目前仅对授权用户开放</b>\n\n"
                    f"你的 Telegram 数字 ID：<code>{uid}</code>（轻点复制）\n"
                    "请把这串 ID 发给管理员开通权限；开通后前往 <b>Telegram 设置 → Telegram Business → 聊天自动化</b>，"
                    f"绑定{bot_mention} 并开启 <b>管理消息（5/5）</b> 即可使用（需 Telegram Premium）。",
                    disable_notification=False,
                )
            return

        # Passively refresh display profile for authorized guest users
        if not self.is_admin(uid):
            s_first = str(sender.get("first_name") or "")
            s_last = str(sender.get("last_name") or "")
            s_name = f"{s_first} {s_last}".strip()
            if s_name or sender.get("username"):
                self.store.update_allowed_user_profile(uid, s_name, sender.get("username"))

        if cmd == "/cancel":
            was_step = self._clear_wiz_state(uid)
            self._safe_send(
                chat_id,
                "↩️ 已取消当前输入。" if was_step else "当前没有进行中的输入操作。",
                disable_notification=False,
            )
            return

        self._clear_wiz_state(uid)

        if cmd in ("/start", "/status", "/help"):
            view_text, markup = self._build_status_view(uid)
            self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
        elif cmd == "/apikey":
            view_text, markup = self._build_apikey_view(uid)
            self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
        elif cmd == "/relay":
            view_text, markup = self._build_relay_view(uid)
            self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
        elif cmd == "/addrelay":
            sp = text.split(maxsplit=1)
            payload = sp[1].strip() if len(sp) >= 2 else ""
            if not payload:
                self._set_wiz_state(uid, {"step": "add_relay_token"})
                view_text, markup = self._build_relay_add_prompt()
                self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
                return
            deleted_msg = self.tg.delete_message(chat_id, msg_id)
            self._process_add_relay_token(uid, chat_id, payload, deleted_msg=deleted_msg)
        elif cmd == "/setkey":
            sp = text.split(maxsplit=1)
            payload = sp[1].strip() if len(sp) >= 2 else ""
            if not payload:
                view_text, markup = self._start_apikey_wizard(uid)
                self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
                return
            deleted_msg = self.tg.delete_message(chat_id, msg_id)
            self._process_setkey_payload(uid, chat_id, payload, deleted_msg=deleted_msg)
        elif cmd == "/setmodel":
            if not self.store.get_user_api_config(uid):
                view_text, markup = self._build_apikey_view(uid, notice="ℹ️ 请先配置自有 API Key 后再切换模型。")
                self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
                return
            sp = text.split(maxsplit=1)
            new_model = sp[1].strip() if len(sp) >= 2 else ""
            if not new_model:
                view_text, markup = self._build_models_view(uid, page=0)
                self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
                return
            ok_sw, sw_msg = self._apply_model_change(uid, new_model)
            if ok_sw:
                view_text, markup = self._build_apikey_view(uid, notice=sw_msg)
            else:
                view_text, markup = self._build_models_view(uid, page=0, notice=f"❌ {sw_msg}")
            self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
        elif cmd == "/seteffort":
            if not self.store.get_user_api_config(uid):
                view_text, markup = self._build_apikey_view(uid, notice="ℹ️ 请先配置自有 API Key 后再调整思考强度。")
                self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
                return
            sp = text.split(maxsplit=1)
            raw_eff = sp[1].strip() if len(sp) >= 2 else ""
            if not raw_eff:
                view_text, markup = self._build_effort_view(uid)
                self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
                return
            ok_ef, ef_msg = self._apply_effort_change(uid, raw_eff)
            if ok_ef:
                view_text, markup = self._build_apikey_view(uid, notice=ef_msg)
            else:
                view_text, markup = self._build_effort_view(uid, notice=f"❌ {ef_msg}")
            self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
        elif cmd in ("/clearkey", "/delkey"):
            self._clear_cached_models(uid)
            removed = self.store.delete_user_api_config(uid)
            with self._state_lock:
                self._last_key_err_notified.pop(uid, None)
                self._last_byok_req_notified.pop(uid, None)
            if removed:
                if self._shares_admin_key(uid):
                    notice = "🗑️ 已清除自有 API Key，现已切回管理员共享配置。"
                elif self._is_byok_only(uid):
                    notice = "🗑️ 已清除自有 API Key（当前账号为仅限自有 Key 模式，AI 精判已暂停）。"
                else:
                    notice = "🗑️ 已清除自有 API Key，现已切回系统默认通道。"
            else:
                notice = "ℹ️ 你当前未配置自有 API Key。"
            view_text, markup = self._build_apikey_view(uid, notice=notice)
            self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
        elif cmd == "/testkey":
            clf, is_byok, _cfg = self._resolve_classifier_for(uid)
            if not is_byok:
                view_text, markup = self._build_apikey_view(uid, notice="ℹ️ 你尚未配置自有 API Key，无需单独测试。")
                self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
                return
            ok_probe, probe_msg = clf.probe()
            notice = (
                f"✅ <b>测试通过</b>：{html.escape(probe_msg)}"
                if ok_probe
                else f"❌ <b>测试失败</b>：{html.escape(probe_msg)}"
            )
            view_text, markup = self._build_apikey_view(uid, notice=notice)
            self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
        elif cmd == "/id":
            self._safe_send(chat_id, f"你的 Telegram 数字 ID：<code>{uid}</code>", disable_notification=False)
        elif cmd == "/users":
            if not self.is_admin(uid):
                return
            view_text, markup = self._build_users_view(uid)
            self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
        elif cmd == "/adduser":
            if not self.is_admin(uid):
                return
            sp = text.split(maxsplit=2)
            if len(sp) < 2 or not sp[1].isdigit():
                self._safe_send(
                    chat_id,
                    "用法：<code>/adduser</code> 朋友数字ID [备注] [共享]\n"
                    "• 末尾加 <code>共享</code> 或 <code>share</code> 可直接共享你当前的 API Key 与模型配置；\n"
                    "• 添加后也可直接在确认卡片上点按钮一键开关共享。",
                    disable_notification=False,
                )
                return
            target_id = int(sp[1])
            raw_tail = sp[2].strip() if len(sp) >= 3 else ""
            share_enabled = False
            if raw_tail:
                tail_tokens = raw_tail.split()
                if tail_tokens and tail_tokens[-1].lower() in ("share", "共享", "--share", "+share"):
                    share_enabled = True
                    tail_tokens = tail_tokens[:-1]
                note = " ".join(tail_tokens).strip()[:40]
            else:
                note = ""
            if self.is_admin(target_id):
                self._safe_send(chat_id, "你本身就是管理员，无需重复添加。", disable_notification=False)
                return
            name, username = self._fetch_user_identity(target_id)
            self.store.add_allowed_user(
                target_id,
                display_name="" if name == str(target_id) else name,
                username=username,
                note=note,
                daily_llm_limit=self.default_daily_llm_limit,
                share_admin_key=share_enabled,
            )
            card_text, card_markup = self._build_adduser_result_card(
                target_id,
                name,
                username,
                note,
                share_enabled=share_enabled,
            )
            self._safe_send(
                chat_id,
                card_text,
                reply_markup=card_markup,
                disable_notification=False,
            )
            # Best-effort welcome push to the newly authorized friend (works if they already sent /start)
            try:
                me = self.bot_info or self.tg.get_me()
                bot_un = str(me.get("username") or "")
                bot_mention = f" @{html.escape(bot_un)}" if bot_un else ""
                if share_enabled:
                    s_model, s_effort, _ = self._admin_effective_summary()
                    effort_part = f"（思考：{REASONING_EFFORT_SHORT.get(s_effort, s_effort)}）" if s_effort else ""
                    welcome_text = (
                        "✅ <b>管理员已为你开通私聊广告拦截权限，并共享了 AI 识别配置</b>\n\n"
                        f"• 当前共享模型：<code>{html.escape(s_model)}</code>{effort_part}，无需手动填写 API Key；\n"
                        "• 请前往 <b>Telegram 设置 → Telegram Business → 聊天自动化</b>，"
                        f"绑定{bot_mention} 并勾选全部 <b>管理消息（5/5）</b> 权限即可生效。"
                    )
                    welcome_kb = [[{"text": "🎛️ 打开拦截控制台", "callback_data": "nav:status"}]]
                elif self.default_daily_llm_limit < 0:
                    welcome_text = (
                        "✅ <b>管理员已为你开通私聊广告拦截权限</b>\n\n"
                        "1️⃣ 请先点下方「🔑 配置我的 API Key」绑定你自己的 OpenAI 兼容 API Key（支持自选模型与思考强度）；\n"
                        "2️⃣ 前往 <b>Telegram 设置 → Telegram Business → 聊天自动化</b>，"
                        f"绑定{bot_mention} 并勾选全部 <b>管理消息（5/5）</b> 权限即可生效。"
                    )
                    welcome_kb = [
                        [{"text": "🔑 配置我的 API Key", "callback_data": "nav:apikey"}],
                        [{"text": "🎛️ 打开拦截控制台", "callback_data": "nav:status"}],
                    ]
                else:
                    welcome_text = (
                        "✅ <b>管理员已为你开通私聊广告拦截权限</b>\n\n"
                        "请前往 <b>Telegram 设置 → Telegram Business → 聊天自动化</b>，"
                        f"绑定{bot_mention} 并勾选全部 <b>管理消息（5/5）</b> 权限即可生效。\n"
                        "绑定后发送 /status 可查看状态，或发 /apikey 绑定自有 Key。"
                    )
                    welcome_kb = [[{"text": "🎛️ 打开拦截控制台", "callback_data": "nav:status"}]]
                self.tg.send_message(
                    target_id,
                    welcome_text,
                    reply_markup={"inline_keyboard": welcome_kb},
                    disable_notification=False,
                )
            except Exception as exc:
                LOG.debug("Welcome push to newly authorized user %s skipped: %s", target_id, exc)
        elif cmd in ("/renameuser", "/setname"):
            if not self.is_admin(uid):
                return
            sp = text.split(maxsplit=2)
            if len(sp) < 3 or not sp[1].isdigit():
                self._safe_send(
                    chat_id,
                    "用法：<code>/renameuser</code> 朋友数字ID 新名字\n"
                    "• 末尾填 <code>-</code> 或 <code>清空</code> 可清空备注，恢复显示 TG 昵称；\n"
                    "• 也可在 /users 面板直接点对应用户的 ✏️ 按钮修改。",
                    disable_notification=False,
                )
                return
            target_id = int(sp[1])
            if self.is_admin(target_id):
                self._safe_send(chat_id, "管理员本人无需设置备注。", disable_notification=False)
                return
            raw_note = " ".join(sp[2].split()).strip()
            clear_req = raw_note.lower() in ("-", "clear", "none", "清空")
            new_note = "" if clear_req else raw_note[:40]
            if not self.store.set_allowed_user_note(target_id, new_note):
                self._safe_send(
                    chat_id,
                    f"未找到授权用户 <code>{target_id}</code>，请先 <code>/adduser {target_id}</code>。",
                    disable_notification=False,
                )
                return
            notice = (
                f"🗑️ 已清空用户 <code>{target_id}</code> 的备注名字（恢复显示 TG 昵称）。"
                if not new_note
                else f"✅ 已将用户 <code>{target_id}</code> 的备注更新为：<b>{html.escape(new_note)}</b>"
            )
            view_text, markup = self._build_users_view(uid, notice=notice)
            self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
        elif cmd == "/sharekey":
            if not self.is_admin(uid):
                return
            if len(parts) < 2 or not parts[1].isdigit():
                self._safe_send(
                    chat_id,
                    "用法：<code>/sharekey</code> 朋友数字ID [on|off]\n"
                    "开启后该用户可直接复用你当前的 API Key 与模型配置（不向对方暴露密钥），随时可关闭。",
                    disable_notification=False,
                )
                return
            target_id = int(parts[1])
            if self.is_admin(target_id):
                self._safe_send(chat_id, "你本身就是管理员，无需共享给自己。", disable_notification=False)
                return
            mode = parts[2].strip().lower() if len(parts) >= 3 else "on"
            if mode in ("on", "1", "true", "yes", "开", "开启", "共享"):
                enable_share = True
            elif mode in ("off", "0", "false", "no", "关", "关闭", "取消"):
                enable_share = False
            else:
                self._safe_send(chat_id, "开关参数无效：请填 <code>on</code> 或 <code>off</code>。", disable_notification=False)
                return
            if not self.store.set_allowed_user_share_key(target_id, enable_share):
                self._safe_send(chat_id, f"未找到授权用户 <code>{target_id}</code>，请先 <code>/adduser {target_id}</code>。", disable_notification=False)
                return
            if enable_share:
                self._push_share_enabled_notice(target_id)
                s_model, s_effort, _ = self._admin_effective_summary()
                effort_part = f" | 思考:{REASONING_EFFORT_SHORT.get(s_effort, s_effort)}" if s_effort else ""
                self._safe_send(
                    chat_id,
                    f"🤝 已向 <code>{target_id}</code> 共享你当前的 API 配置（<code>{html.escape(s_model)}</code>{effort_part}）。\n"
                    "对方无需填 Key，且看不到你的密钥与接口地址；你修改自己模型时对方会自动同步。",
                    reply_markup={"inline_keyboard": [[{"text": "👥 查看授权列表", "callback_data": "nav:users"}]]},
                    disable_notification=False,
                )
            else:
                self._safe_send(
                    chat_id,
                    f"🔒 已取消向 <code>{target_id}</code> 共享你的 API 配置。",
                    reply_markup={"inline_keyboard": [[{"text": "👥 查看授权列表", "callback_data": "nav:users"}]]},
                    disable_notification=False,
                )
        elif cmd == "/deluser":
            if not self.is_admin(uid):
                return
            if len(parts) < 2 or not parts[1].isdigit():
                self._safe_send(chat_id, "用法：<code>/deluser</code> 朋友数字ID", disable_notification=False)
                return
            target_id = int(parts[1])
            if self.is_admin(target_id):
                self._safe_send(chat_id, "不能移除管理员自己。", disable_notification=False)
                return
            removed = self.store.remove_allowed_user(target_id)
            stopped_relays = self._revoke_user_relay_bots(target_id)
            if removed:
                relay_suffix = f"（已同步停用并移除其 {stopped_relays} 个双向机器人）" if stopped_relays else ""
                self._safe_send(
                    chat_id,
                    f"↩️ 已取消 <code>{target_id}</code> 的使用授权，其后续私聊消息将不再被处理{relay_suffix}。",
                    reply_markup={"inline_keyboard": [[{"text": "👥 查看授权列表", "callback_data": "nav:users"}]]},
                    disable_notification=False,
                )
            else:
                self._safe_send(chat_id, f"用户 <code>{target_id}</code> 不在动态授权列表中。", disable_notification=False)
        elif cmd == "/setlimit":
            if not self.is_admin(uid):
                return
            if len(parts) < 3 or not parts[1].isdigit():
                self._safe_send(
                    chat_id,
                    "用法：<code>/setlimit</code> 朋友数字ID 次数|byok\n"
                    "• 填 <code>byok</code> 或 <code>-1</code>：仅限自有 Key（不占用默认额度）\n"
                    "• 填正整数（如 <code>80</code>）：每日允许使用默认通道次数\n"
                    "• 填 <code>0</code>：默认通道无上限",
                    disable_notification=False,
                )
                return
            target_id = int(parts[1])
            raw_lim = parts[2].strip().lower()
            if raw_lim in ("byok", "-1", "own"):
                new_limit = LIMIT_BYOK_ONLY
            elif raw_lim.isdigit():
                new_limit = int(raw_lim)
            else:
                self._safe_send(
                    chat_id,
                    "额度参数无效：请填 <code>byok</code>、<code>-1</code>、<code>0</code> 或正整数。",
                    disable_notification=False,
                )
                return
            if self.store.set_allowed_user_limit(target_id, new_limit):
                if new_limit < 0:
                    lim_str = "仅限自有 Key（不占用默认通道）"
                elif new_limit == 0:
                    lim_str = "默认通道无上限"
                else:
                    lim_str = f"每日 {new_limit} 次默认通道"
                self._safe_send(chat_id, f"✅ 已将 <code>{target_id}</code> 的 AI 精判策略调整为：<b>{lim_str}</b>。", disable_notification=False)
            else:
                self._safe_send(chat_id, f"未找到授权用户 <code>{target_id}</code>，请先 <code>/adduser {target_id}</code>。", disable_notification=False)
        elif cmd == "/recent":
            view_text, markup = self._build_recent_view(uid)
            self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
        elif cmd == "/keywords":
            view_text, markup = self._build_keywords_view(uid)
            self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
        elif cmd == "/addkw":
            sp = text.split(maxsplit=1)
            if len(sp) < 2 or not sp[1].strip():
                self._safe_send(
                    chat_id,
                    "用法：<code>/addkw 词1 词2 ...</code>（空格或逗号分隔）\n"
                    "例如：<code>/addkw 香港节点 节点 家宽 Gemini</code>",
                    disable_notification=False,
                )
                return
            added, _updated = self._add_user_keywords(uid, sp[1])
            notice = (
                f"✅ 已新增 {len(added)} 个放行词：" + " / ".join(f"<code>{html.escape(k)}</code>" for k in added)
                if added
                else "ℹ️ 这些词已在列表中（或已达 50 个上限）。"
            )
            view_text, markup = self._build_keywords_view(uid, notice=notice)
            self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
        elif cmd == "/delkw":
            sp = text.split(maxsplit=1)
            if len(sp) < 2 or not sp[1].strip():
                self._safe_send(chat_id, "用法：<code>/delkw 词1 词2 ...</code>", disable_notification=False)
                return
            removed, _updated = self._remove_user_keywords(uid, sp[1])
            notice = (
                f"✖ 已移除 {len(removed)} 个放行词：" + " / ".join(f"<code>{html.escape(k)}</code>" for k in removed)
                if removed
                else "ℹ️ 未在你的自定义放行词中找到对应项。"
            )
            view_text, markup = self._build_keywords_view(uid, notice=notice)
            self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
        elif cmd == "/whitelist":
            view_text, markup = self._build_whitelist_view(uid)
            self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
        elif cmd == "/blacklist":
            view_text, markup = self._build_blacklist_view(uid)
            self._safe_send(chat_id, view_text, reply_markup=markup, disable_notification=False)
        elif cmd in ("/allow", "/unallow", "/ban", "/unban"):
            if len(parts) < 2 or not parts[1].lstrip("-").isdigit():
                self._safe_send(chat_id, f"用法：<code>{cmd} 对方数字ID</code>", disable_notification=False)
                return
            target_id = int(parts[1])
            decision = {"/allow": ("trusted", "cmd_allow"), "/ban": ("blocked", "cmd_ban")}.get(
                cmd, ("unknown", "cmd_reset")
            )
            self.store.set_peer_status(uid, target_id, *decision)
            name, username = self._resolve_peer_display(uid, target_id)
            link = self._format_peer_link(target_id, name, username)
            if cmd == "/allow":
                self._safe_send(
                    chat_id,
                    f"✅ 已将 {link} 加入白名单。",
                    reply_markup={
                        "inline_keyboard": [
                            [
                                {"text": "↩️ 撤销", "callback_data": f"reset_p:{target_id}"},
                                {"text": "📋 查看白名单", "callback_data": "nav:whitelist"},
                            ]
                        ]
                    },
                    disable_notification=False,
                )
            elif cmd == "/ban":
                self._safe_send(
                    chat_id,
                    f"🚫 已将 {link} 加入黑名单。",
                    reply_markup={
                        "inline_keyboard": [
                            [
                                {"text": "↩️ 撤销", "callback_data": f"reset_p:{target_id}"},
                                {"text": "📋 查看黑名单", "callback_data": "nav:blacklist"},
                            ]
                        ]
                    },
                    disable_notification=False,
                )
            else:
                self._safe_send(chat_id, f"↩️ 已将 {link} 恢复为默认审查状态。", disable_notification=False)

    def _build_adduser_result_card(
        self,
        target_id: int,
        name: str,
        username: str | None,
        note: str,
        *,
        share_enabled: bool,
    ) -> tuple[str, dict[str, Any]]:
        note_str = f"（备注：{html.escape(note)}）" if note else ""
        link = self._format_peer_link(target_id, name, username)
        s_model, s_effort, _ = self._admin_effective_summary()
        effort_part = f" | 思考:{REASONING_EFFORT_SHORT.get(s_effort, s_effort)}" if s_effort else ""
        if share_enabled:
            mode_line = f"🤝 <b>已共享你当前的 API 配置</b>（<code>{html.escape(s_model)}</code>{effort_part}，不向对方暴露密钥，随你配置同步更新）。"
            toggle_btn = {"text": "🔒 取消共享我的配置", "callback_data": f"unsharekey_c:{target_id}"}
        else:
            if self.default_daily_llm_limit < 0:
                mode_line = "🔑 当前策略：<b>仅限自有 Key</b>（不占你的额度；如需共享你自己的 API Key 与模型，点下方按钮即可一键共享）。"
            elif self.default_daily_llm_limit == 0:
                mode_line = "⚡ 当前策略：默认通道无上限。"
            else:
                mode_line = f"⚡ 当前策略：每日 {self.default_daily_llm_limit} 次默认通道。"
            toggle_btn = {"text": "🤝 共享我的 API 配置给 TA", "callback_data": f"sharekey_c:{target_id}"}
        text = (
            f"✅ 已授权 {link}{note_str}\n"
            f"{mode_line}\n"
            "对方现在可以在 Telegram 设置 → Telegram Business → 聊天自动化 中绑定本机器人了。"
        )
        markup = {
            "inline_keyboard": [
                [toggle_btn],
                [
                    {"text": "✏️ 修改备注", "callback_data": f"renameuser_p:{target_id}"},
                    {"text": "👥 查看授权列表", "callback_data": "nav:users"},
                ],
            ]
        }
        return text, markup

    def _push_share_enabled_notice(self, target_id: int) -> None:
        try:
            s_model, s_effort, _ = self._admin_effective_summary()
            effort_part = f"（思考：{REASONING_EFFORT_SHORT.get(s_effort, s_effort)}）" if s_effort else ""
            self.tg.send_message(
                target_id,
                "🤝 <b>管理员已与你共享 AI 识别配置</b>\n\n"
                f"• 当前共享模型：<code>{html.escape(s_model)}</code>{effort_part}\n"
                "• 你无需手动配置 API Key，直接绑定 Telegram Business（管理消息 5/5）即可生效。",
                reply_markup={"inline_keyboard": [[{"text": "🎛️ 打开拦截控制台", "callback_data": "nav:status"}]]},
                disable_notification=False,
            )
        except Exception as exc:
            LOG.debug("Share enabled notice to %s skipped: %s", target_id, exc)

    def _send_later(self, chat_id: int, text: str, delay: float, attempts: int, **options: Any) -> bool:
        """Repeat a card after a flood limit on its own thread: reviews and deletions must not wait for it."""
        if attempts <= 0 or delay > MAX_DEFERRED_WAIT_SEC:
            return False
        with self._state_lock:
            if self._deferred_sends >= MAX_DEFERRED_SENDS:
                return False
            self._deferred_sends += 1

        def _run() -> None:
            try:
                self.tg.send_message(chat_id, text, **options)
            except TelegramAPIError as exc:
                if exc.code == 429 and exc.retry_after:
                    self._send_later(chat_id, text, exc.retry_after + 0.5, attempts - 1, **options)
                else:
                    LOG.error("Deferred message to %s failed: %s", chat_id, exc)
            except Exception as exc:
                LOG.error("Deferred message to %s failed: %s", chat_id, exc)
            finally:
                with self._state_lock:
                    self._deferred_sends -= 1

        timer = threading.Timer(delay, _run)
        timer.daemon = True
        timer.start()
        return True

    def _safe_send(
        self,
        chat_id: int,
        text: str,
        *,
        reply_markup: dict[str, Any] | None = None,
        disable_notification: bool = True,
    ) -> bool:
        try:
            self.tg.send_message(
                chat_id,
                text,
                reply_markup=reply_markup,
                disable_notification=disable_notification,
            )
            return True
        except TelegramAPIError as exc:
            if exc.code == 429 and exc.retry_after and self._send_later(
                chat_id,
                text,
                exc.retry_after + 0.5,
                3,
                reply_markup=reply_markup,
                disable_notification=disable_notification,
            ):
                LOG.warning("Message to %s delayed by a flood limit of %.0fs", chat_id, exc.retry_after)
                return True
            if exc.code == 400 and "tg://user?id=" in text:
                fallback_text = _TG_USER_LINK_RE.sub(r"\1", text)
                try:
                    self.tg.send_message(
                        chat_id,
                        fallback_text,
                        reply_markup=reply_markup,
                        disable_notification=disable_notification,
                    )
                    return True
                except Exception as retry_exc:
                    LOG.error("Retry send_message failed to %s: %s", chat_id, retry_exc)
                    return False
            LOG.error("Failed to send message to %s: %s", chat_id, exc)
        except Exception as exc:
            LOG.error("Failed to send message to %s: %s", chat_id, exc)
        return False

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
            self.tg.edit_message_text(chat_id, message_id, text, reply_markup=reply_markup)
            return True
        except TelegramAPIError as exc:
            if "message is not modified" in exc.description.lower():
                return False
            if exc.code == 400 and "tg://user?id=" in text:
                fallback_text = _TG_USER_LINK_RE.sub(r"\1", text)
                try:
                    self.tg.edit_message_text(chat_id, message_id, fallback_text, reply_markup=reply_markup)
                    return True
                except Exception as retry_exc:
                    LOG.debug("Retry editMessageText failed: %s", retry_exc)
                    return False
            LOG.debug("editMessageText failed: %s", exc)
            return False
        except Exception as exc:
            LOG.debug("editMessageText failed: %s", exc)
            return False


def bootstrap_bot(
    tg: Any,
    service: AdBlockService,
    *,
    openai_model: str,
    stop_check: Callable[[], bool],
    sleep_fn: Callable[[float], None] = time.sleep,
    initial_delay: float = 2.0,
    max_delay: float = 30.0,
) -> bool:
    """Retry transient network/DNS errors during bot startup with exponential backoff."""
    attempt = 0
    delay = max(0.1, float(initial_delay))
    while not stop_check():
        attempt += 1
        try:
            me = tg.get_me()
            service.bot_info = me
            tg.delete_webhook()
            service.sync_bot_commands()
            LOG.info(
                "Started @%s (id=%s, can_connect_to_business=%s, model=%s)",
                me.get("username"),
                me.get("id"),
                me.get("can_connect_to_business"),
                openai_model,
            )
            return True
        except Exception as exc:
            # Also covers truncated or non-JSON answers from a proxy, which are not OSError.
            if isinstance(exc, TelegramAPIError) and exc.code in (401, 404):
                raise
            LOG.warning(
                "Startup bootstrap failed (attempt %d, retrying in %.0fs): %s",
                attempt,
                delay,
                exc,
            )
            if sleep_fn is time.sleep:
                remaining = delay
                while remaining > 0 and not stop_check():
                    step = min(0.5, remaining)
                    sleep_fn(step)
                    remaining -= step
            else:
                sleep_fn(delay)
            delay = min(max_delay, delay * 2.0)
    return False


def run_forever() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    base_dir = Path(__file__).resolve().parent
    load_dotenv(base_dir / ".env")

    bot_token = os.environ.get("TG_BOT_TOKEN", "").strip()
    openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
    openai_base = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1").strip()
    openai_model = os.environ.get("OPENAI_MODEL", "gpt-6.2-sol").strip()
    owner_raw = os.environ.get("OWNER_USER_ID", "").strip()
    explicit_owner = int(owner_raw) if owner_raw.isdigit() else None
    extra_raw = os.environ.get("ALLOWED_USER_IDS", "").strip()
    extra_allowed = {int(tok.strip()) for tok in extra_raw.split(",") if tok.strip().isdigit()}
    raw_daily_limit = os.environ.get("DAILY_LLM_LIMIT", "-1").strip().lower()
    if raw_daily_limit in ("byok", "-1", "own"):
        daily_limit = LIMIT_BYOK_ONLY
    else:
        daily_limit = int(raw_daily_limit)
    spam_conf = float(os.environ.get("SPAM_DELETE_CONFIDENCE", "0.82"))
    susp_conf = float(os.environ.get("SUSPICIOUS_ALERT_CONFIDENCE", "0.55"))
    cold_max = int(os.environ.get("COLD_START_MAX_MESSAGES", "6"))
    data_dir = Path(os.environ.get("DATA_DIR", str(base_dir / "runtime-data")))

    if not bot_token or not openai_key:
        raise SystemExit("Missing TG_BOT_TOKEN or OPENAI_API_KEY in environment / .env")

    store = Store(data_dir / "adblock.sqlite")
    tg = TelegramClient(bot_token)
    classifier = OpenAIClassifier(openai_base, openai_key, openai_model)
    service = AdBlockService(
        store,
        tg,
        classifier,
        explicit_owner_id=explicit_owner,
        extra_allowed_ids=extra_allowed,
        default_daily_llm_limit=daily_limit,
        spam_confidence=spam_conf,
        suspicious_confidence=susp_conf,
        cold_start_max_messages=cold_max,
    )

    stop = False

    def _sig_handler(_signum: int, _frame: Any) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    if not bootstrap_bot(tg, service, openai_model=openai_model, stop_check=lambda: stop):
        store.close()
        LOG.info("Stopped cleanly.")
        return

    from relay import DEFAULT_RELAY_BURST_WINDOW_SEC, RelayBotConfig, RelayManager, load_relay_configs_from_env

    raw_burst = str(os.environ.get("RELAY_BURST_WINDOW_SEC") or "").strip()
    try:
        burst_window = float(raw_burst) if raw_burst else DEFAULT_RELAY_BURST_WINDOW_SEC
    except ValueError:
        burst_window = DEFAULT_RELAY_BURST_WINDOW_SEC
    relay_manager = RelayManager(service, client_factory=TelegramClient, burst_window_sec=burst_window)
    service.relay_manager = relay_manager

    primary_raw = store.get_kv("primary_owner_id") or ""
    fallback_owner = explicit_owner or (int(primary_raw) if primary_raw.lstrip("-").isdigit() else None)
    relay_configs = load_relay_configs_from_env(os.environ, fallback_owner_id=fallback_owner)
    for cfg in relay_configs:
        if cfg.share_admin_key and not service.is_admin(cfg.owner_user_id):
            existing = store.get_allowed_user(cfg.owner_user_id)
            if existing is None:
                store.add_allowed_user(
                    cfg.owner_user_id,
                    note="双向传话",
                    daily_llm_limit=0,
                    share_admin_key=True,
                )
                LOG.info("Authorized relay owner %s with shared admin AI key", cfg.owner_user_id)
            else:
                if not int(existing.get("share_admin_key") or 0):
                    store.set_allowed_user_share_key(cfg.owner_user_id, True)
                    LOG.info("Enabled shared admin AI key for relay owner %s", cfg.owner_user_id)
                if int(existing.get("daily_llm_limit") or 0) < 0:
                    store.set_allowed_user_limit(cfg.owner_user_id, 0)

        ok_start, start_err = relay_manager.start_bot(cfg, source="env")
        if not ok_start:
            LOG.warning("Failed to start env relay bot for owner %s: %s", cfg.owner_user_id, start_err)

    for row in store.list_user_relay_bots():
        uid_r = int(row["owner_user_id"])
        bid_r = int(row["bot_id"])
        if not service.is_owner(uid_r):
            continue
        if relay_manager.get_bot_entry(bid_r) is not None:
            continue
        ok_start, start_err = relay_manager.start_bot(
            RelayBotConfig(token=str(row["bot_token"]), owner_user_id=uid_r, legacy_kv_fallback=False),
            source="db",
            bot_id=bid_r,
        )
        if not ok_start:
            LOG.warning("Failed to start user relay bot %s for owner %s: %s", bid_r, uid_r, start_err)

    saved_offset = store.get_kv("update_offset")
    offset: int | None = int(saved_offset) if saved_offset else None
    dispatcher = UpdateDispatcher(service)

    def _pause(seconds: float) -> None:
        deadline = time.monotonic() + seconds
        while not stop and time.monotonic() < deadline:
            time.sleep(0.2)

    while not stop:
        try:
            offset = poll_once(
                tg, store, "update_offset", offset, dispatcher.dispatch, stop_check=lambda: stop, timeout=25
            )
        except TelegramAPIError as exc:
            if exc.code == 409:
                LOG.warning("409 Conflict on getUpdates (another instance polling?); backing off 5s")
                _pause(5.0)
            else:
                LOG.warning("Telegram API error: %s", exc)
                _pause(max(3.0, min(60.0, exc.retry_after or 0.0)))
        except Exception as exc:
            LOG.warning("Polling error: %s", exc)
            _pause(3.0)

    relay_manager.stop_all(timeout=RELAY_STOP_TIMEOUT_SEC)
    dispatcher.shutdown()
    store.close()
    LOG.info("Stopped cleanly.")


def poll_once(
    tg: Any,
    store: Store,
    offset_key: str,
    offset: int | None,
    dispatch: Callable[[dict[str, Any]], None],
    *,
    stop_check: Callable[[], bool] | None = None,
    **poll_args: Any,
) -> int | None:
    """Fetch one batch, hand every update over, then save the offset once.

    Handing over first means a failing offset write can no longer drop an update. Once stop_check() is true the
    rest of the batch is left with Telegram and arrives again after the restart.
    """
    updates = tg.get_updates(offset=offset, **poll_args)
    start = offset
    for upd in updates:
        if stop_check is not None and stop_check():
            break
        try:
            dispatch(upd)
        except Exception as exc:
            LOG.error("Could not queue update %s, will fetch it again: %s", upd.get("update_id"), exc)
            if offset == start:
                raise
            break
        offset = int(upd["update_id"]) + 1
    if offset != start:
        try:
            store.set_kv(offset_key, str(offset))
        except Exception as exc:
            LOG.error("Could not save %s: %s", offset_key, exc)
    return offset


_DECISION_ACTIONS = frozenset(
    "allow ban del delban reset_e rallow rban rdel unallow_p reallow_p unban_p reban_p reset_p toggle".split()
)
_DECISION_COMMANDS = frozenset({"/allow", "/unallow", "/ban", "/unban"})


class UpdateDispatcher:
    """Three lanes: decisions about a peer, other owner actions (which may test an API key for many seconds), and
    stranger reviews (which wait for the model). A slow one never delays a faster one."""

    def __init__(
        self,
        service: AdBlockService,
        *,
        decision_workers: int = 8,
        control_workers: int = 4,
        review_workers: int = 6,
    ) -> None:
        self._service = service
        self._lanes = {
            "review": KeyedSerialExecutor(review_workers, "rev"),
            "control": KeyedSerialExecutor(control_workers, "ctl"),
            "decision": KeyedSerialExecutor(decision_workers, "dec"),
        }

    def _decision_key(self, user_id: Any, action: str, target: str) -> tuple[Any, ...]:
        """Decisions about one peer keep their order; those about different peers must not wait for each other."""
        try:
            target_id = int(target)
            if action.startswith("/") or action.endswith("_p"):
                return ("peer", user_id, target_id)
            entry = self._service.store.get_recycle_entry(target_id)
            if entry:
                return ("peer", user_id, int(entry["peer_id"]))
        except Exception:
            pass  # not a number, or the lookup failed: the handler deals with it
        return ("user", user_id)

    def route(self, upd: dict[str, Any]) -> tuple[str, tuple[Any, ...]]:
        """Return (lane, ordering key). Updates with the same lane and key run one after another."""
        msg = upd.get("business_message") or upd.get("edited_business_message")
        if isinstance(msg, dict):
            chat_id = (msg.get("chat") or {}).get("id")
            sender_id = (msg.get("from") or {}).get("id")
            lane = "review" if sender_id == chat_id else "decision"
            return lane, ("chat", msg.get("business_connection_id"), chat_id)
        for field in ("callback_query", "message"):
            obj = upd.get(field)
            if isinstance(obj, dict):
                user_id = (obj.get("from") or {}).get("id")
                if field == "callback_query":
                    action, _, target = str(obj.get("data") or "").partition(":")
                    is_decision = action in _DECISION_ACTIONS
                else:
                    words = str(obj.get("text") or "").split()[:2]
                    action = words[0].split("@")[0].lower() if words else ""
                    target = words[1] if len(words) > 1 else ""
                    is_decision = action in _DECISION_COMMANDS
                if is_decision:
                    return "decision", self._decision_key(user_id, action, target)
                return "control", ("user", user_id)
        return "decision", ("other",)

    def dispatch(self, upd: dict[str, Any]) -> None:
        lane, key = self.route(upd)
        decisions = self._lanes["decision"]
        if key[0] == "chat" and decisions.pending():
            # Keep the immediate path for replies during slow model calls. Only an already
            # queued decision for this contact may delay a later reply or incoming review.
            try:
                conn = self._service.store.get_connection(str(key[1] or ""))
            except Exception:
                conn = None  # the ordinary handler can retry the connection lookup
            if conn:
                peer_key = ("peer", int(conn["owner_user_id"]), key[2])
                if decisions.has_pending(peer_key):
                    decisions.submit(peer_key, self._dispatch_update, upd, lane, key, True)
                    return
        self._dispatch_update(upd, lane, key, False)

    def _dispatch_update(
        self, upd: dict[str, Any], lane: str, key: tuple[Any, ...], in_decision_lane: bool
    ) -> None:
        try:
            noted = self._service.note_business_update(upd)
        except Exception:
            LOG.exception("Could not take note of update %s", upd.get("update_id"))
            noted = None
        if noted is not None:
            self._lanes["control"].submit(key, self._service.ensure_contact_profile, *noted)
        elif in_decision_lane and lane == "decision":
            _safe_dispatch(self._service, upd)
        else:
            self._lanes[lane].submit(key, _safe_dispatch, self._service, upd)

    def shutdown(self) -> None:
        # Deferred business updates may submit profile refreshes and reviews.
        for name in ("decision", "review", "control"):
            self._lanes[name].shutdown()


def _safe_dispatch(service: AdBlockService, upd: dict[str, Any]) -> None:
    try:
        service.handle_update(upd)
    except Exception:
        LOG.exception("Unhandled error processing update %s", upd.get("update_id"))


if __name__ == "__main__":
    run_forever()
