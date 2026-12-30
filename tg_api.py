"""Minimal zero-dependency Telegram Bot API client (Python 3 stdlib)."""
from __future__ import annotations

import json
import logging
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

LOG = logging.getLogger("tg-adblock")

# Longest total time one call may wait before repeating a request Telegram did not execute.
DEFAULT_RETRY_WAIT_SEC = 10.0
DELIVERY_RETRY_WAIT_SEC = 30.0
CARD_RETRY_WAIT_SEC = 3.0  # cards are sent while reviews wait; longer flood limits are handled by the caller


class TelegramAPIError(RuntimeError):
    def __init__(self, method: str, code: int, description: str, retry_after: float | None = None) -> None:
        super().__init__(f"Telegram API {method} failed ({code}): {description}")
        self.method = method
        self.code = code
        self.description = description
        self.retry_after = retry_after


def _error_from_body(method: str, code: int, body: str) -> TelegramAPIError:
    try:
        parsed = json.loads(body)
    except ValueError:
        parsed = None
    if not isinstance(parsed, dict):
        return TelegramAPIError(method, code, body[:300])
    retry_after: float | None = None
    params = parsed.get("parameters")
    if isinstance(params, dict) and isinstance(params.get("retry_after"), (int, float)):
        retry_after = max(0.0, float(params["retry_after"]))
    return TelegramAPIError(
        method,
        int(parsed.get("error_code") or code),
        str(parsed.get("description") or body[:300]),
        retry_after,
    )


def _never_reached_server(exc: BaseException) -> bool:
    """True only for failures before a connection existed, so repeating cannot execute anything twice."""
    reason = getattr(exc, "reason", None)
    return isinstance(reason, (socket.gaierror, ConnectionRefusedError))


class TelegramClient:
    def __init__(self, token: str) -> None:
        self.token = token.strip()
        self.base_url = f"https://api.telegram.org/bot{self.token}"
        self.file_base_url = f"https://api.telegram.org/file/bot{self.token}"

    def call(
        self,
        method: str,
        payload: dict[str, Any] | None = None,
        timeout: float = 15.0,
        *,
        retry_wait: float = DEFAULT_RETRY_WAIT_SEC,
    ) -> Any:
        """Call the Bot API. Flood limits (429) and failed connects are repeated within retry_wait seconds."""
        waited = 0.0
        connect_delay = 1.0
        while True:
            try:
                return self._call_once(method, payload, timeout)
            except TelegramAPIError as exc:
                if exc.code != 429 or exc.retry_after is None:
                    raise
                delay = exc.retry_after + 0.2
                if waited + delay > retry_wait:
                    raise
            except urllib.error.URLError as exc:
                delay = connect_delay
                if not _never_reached_server(exc) or waited + delay > retry_wait:
                    raise
                connect_delay *= 2.0
            LOG.warning("Telegram API %s not executed; repeating in %.1fs", method, delay)
            time.sleep(delay)
            waited += delay

    def _call_once(self, method: str, payload: dict[str, Any] | None, timeout: float) -> Any:
        url = f"{self.base_url}/{method}"
        body = json.dumps(payload or {}, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise _error_from_body(method, exc.code, err_body) from exc

        data = json.loads(raw)
        if not isinstance(data, dict) or not data.get("ok"):
            raise _error_from_body(method, 0, raw)
        return data["result"]

    def get_me(self) -> dict[str, Any]:
        return self.call("getMe", timeout=10.0, retry_wait=0.0)

    def delete_webhook(self) -> bool:
        return bool(self.call("deleteWebhook", {"drop_pending_updates": False}, timeout=10.0))

    def set_my_commands(
        self,
        commands: list[dict[str, str]],
        scope: dict[str, Any] | None = None,
    ) -> bool:
        payload: dict[str, Any] = {"commands": commands}
        if scope is not None:
            payload["scope"] = scope
        return bool(self.call("setMyCommands", payload, timeout=10.0))

    def delete_message(self, chat_id: int, message_id: int) -> bool:
        if not chat_id or not message_id:
            return False
        try:
            return bool(
                self.call(
                    "deleteMessage",
                    {"chat_id": chat_id, "message_id": message_id},
                    timeout=10.0,
                )
            )
        except Exception as exc:
            LOG.warning("deleteMessage failed: %s", exc)
            return False

    def get_updates(
        self,
        offset: int | None,
        timeout: int = 25,
        *,
        allowed_updates: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        payload: dict[str, Any] = {
            "timeout": timeout,
            "allowed_updates": (
                list(allowed_updates)
                if allowed_updates is not None
                else [
                    "message",
                    "callback_query",
                    "business_connection",
                    "business_message",
                    "edited_business_message",
                ]
            ),
        }
        if offset is not None:
            payload["offset"] = offset
        return self.call("getUpdates", payload, timeout=timeout + 12.0, retry_wait=0.0)

    def get_business_connection(self, connection_id: str) -> dict[str, Any]:
        return self.call("getBusinessConnection", {"business_connection_id": connection_id}, timeout=10.0)

    def get_chat(self, chat_id: int) -> dict[str, Any]:
        return self.call("getChat", {"chat_id": chat_id}, timeout=10.0, retry_wait=3.0)

    def read_business_message(self, connection_id: str, chat_id: int, message_id: int) -> bool:
        return bool(
            self.call(
                "readBusinessMessage",
                {
                    "business_connection_id": connection_id,
                    "chat_id": chat_id,
                    "message_id": message_id,
                },
                timeout=10.0,
                retry_wait=0.0,
            )
        )

    def delete_business_messages(self, connection_id: str, message_ids: list[int]) -> bool:
        """Never repeats by itself: the caller has to check first that the owner has not decided otherwise."""
        clean_ids = sorted({int(mid) for mid in message_ids if mid})[:100]
        if not clean_ids:
            return False
        return bool(
            self.call(
                "deleteBusinessMessages",
                {
                    "business_connection_id": connection_id,
                    "message_ids": clean_ids,
                },
                timeout=10.0,
                retry_wait=0.0,
            )
        )

    def unpin_chat_message(
        self,
        chat_id: int,
        message_id: int,
        *,
        business_connection_id: str | None = None,
    ) -> bool:
        if not chat_id or not message_id:
            return False
        payload: dict[str, Any] = {
            "chat_id": int(chat_id),
            "message_id": int(message_id),
        }
        if business_connection_id:
            payload["business_connection_id"] = str(business_connection_id)
        return bool(self.call("unpinChatMessage", payload, timeout=10.0, retry_wait=0.0))

    def send_message(
        self,
        chat_id: int,
        text: str,
        *,
        parse_mode: str = "HTML",
        reply_markup: dict[str, Any] | None = None,
        disable_notification: bool = True,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "chat_id": chat_id,
            "text": text,
            "parse_mode": parse_mode,
            "disable_notification": disable_notification,
            "link_preview_options": {"is_disabled": True},
        }
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        return self.call("sendMessage", payload, timeout=12.0, retry_wait=CARD_RETRY_WAIT_SEC)

    def forward_message(
        self,
        chat_id: int,
        from_chat_id: int,
        message_id: int,
        *,
        disable_notification: bool = False,
    ) -> dict[str, Any]:
        return self.call(
            "forwardMessage",
            {
                "chat_id": chat_id,
                "from_chat_id": from_chat_id,
                "message_id": message_id,
                "disable_notification": disable_notification,
            },
            timeout=12.0,
            retry_wait=DELIVERY_RETRY_WAIT_SEC,
        )

    def copy_message(
        self,
        chat_id: int,
        from_chat_id: int,
        message_id: int,
        *,
        reply_markup: dict[str, Any] | None = None,
        disable_notification: bool = False,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "chat_id": chat_id,
            "from_chat_id": from_chat_id,
            "message_id": message_id,
            "disable_notification": disable_notification,
        }
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        return self.call("copyMessage", payload, timeout=12.0, retry_wait=DELIVERY_RETRY_WAIT_SEC)

    def set_message_reaction(self, chat_id: int, message_id: int, emoji: str = "👍") -> bool:
        try:
            return bool(
                self.call(
                    "setMessageReaction",
                    {
                        "chat_id": chat_id,
                        "message_id": message_id,
                        "reaction": [{"type": "emoji", "emoji": emoji}],
                    },
                    timeout=10.0,
                    retry_wait=0.0,
                )
            )
        except Exception:
            return False

    def edit_message_text(
        self,
        chat_id: int,
        message_id: int,
        text: str,
        *,
        parse_mode: str = "HTML",
        reply_markup: dict[str, Any] | None = None,
    ) -> Any:
        payload: dict[str, Any] = {
            "chat_id": chat_id,
            "message_id": message_id,
            "text": text,
            "parse_mode": parse_mode,
            "link_preview_options": {"is_disabled": True},
        }
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        return self.call("editMessageText", payload, timeout=12.0, retry_wait=CARD_RETRY_WAIT_SEC)

    def answer_callback_query(self, callback_query_id: str, text: str = "", show_alert: bool = False) -> bool:
        # Only dismisses the button spinner. It must never abort the action the button already performed.
        try:
            return bool(
                self.call(
                    "answerCallbackQuery",
                    {
                        "callback_query_id": callback_query_id,
                        "text": text[:190],
                        "show_alert": show_alert,
                    },
                    timeout=10.0,
                    retry_wait=0.0,
                )
            )
        except Exception as exc:
            LOG.debug("answerCallbackQuery failed: %s", exc)
            return False

    def download_file_bytes(self, file_id: str, max_bytes: int = 1_200_000) -> bytes | None:
        info = self.call("getFile", {"file_id": file_id}, timeout=10.0)
        file_size = int(info.get("file_size") or 0)
        if file_size and file_size > max_bytes:
            return None
        file_path = info.get("file_path")
        if not file_path:
            return None
        quoted_path = urllib.parse.quote(str(file_path), safe="/")
        url = f"{self.file_base_url}/{quoted_path}"
        with urllib.request.urlopen(url, timeout=12.0) as resp:
            data = resp.read(max_bytes + 1)
            if len(data) > max_bytes:
                return None
            return data
