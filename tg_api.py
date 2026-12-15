"""Minimal zero-dependency Telegram Bot API client (Python 3 stdlib)."""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class TelegramAPIError(RuntimeError):
    def __init__(self, method: str, code: int, description: str) -> None:
        super().__init__(f"Telegram API {method} failed ({code}): {description}")
        self.method = method
        self.code = code
        self.description = description


class TelegramClient:
    def __init__(self, token: str) -> None:
        self.token = token.strip()
        self.base_url = f"https://api.telegram.org/bot{self.token}"
        self.file_base_url = f"https://api.telegram.org/file/bot{self.token}"

    def call(self, method: str, payload: dict[str, Any] | None = None, timeout: float = 15.0) -> Any:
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
            try:
                parsed = json.loads(err_body)
                raise TelegramAPIError(
                    method,
                    int(parsed.get("error_code", exc.code)),
                    str(parsed.get("description", err_body)),
                ) from exc
            except json.JSONDecodeError:
                raise TelegramAPIError(method, exc.code, err_body[:300]) from exc

        data = json.loads(raw)
        if not data.get("ok"):
            raise TelegramAPIError(
                method,
                int(data.get("error_code", 0)),
                str(data.get("description", "unknown error")),
            )
        return data["result"]

    def get_me(self) -> dict[str, Any]:
        return self.call("getMe", timeout=10.0)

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
        except TelegramAPIError:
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
        return self.call("getUpdates", payload, timeout=timeout + 12.0)

    def get_business_connection(self, connection_id: str) -> dict[str, Any]:
        return self.call("getBusinessConnection", {"business_connection_id": connection_id}, timeout=10.0)

    def get_chat(self, chat_id: int) -> dict[str, Any]:
        return self.call("getChat", {"chat_id": chat_id}, timeout=10.0)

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
            )
        )

    def delete_business_messages(self, connection_id: str, message_ids: list[int]) -> bool:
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
            )
        )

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
        return self.call("sendMessage", payload, timeout=12.0)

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
        return self.call("copyMessage", payload, timeout=12.0)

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
                )
            )
        except TelegramAPIError:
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
        return self.call("editMessageText", payload, timeout=12.0)

    def answer_callback_query(self, callback_query_id: str, text: str = "", show_alert: bool = False) -> bool:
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
                )
            )
        except TelegramAPIError as exc:
            if "query is too old" in exc.description.lower() or "query id is invalid" in exc.description.lower():
                return False
            raise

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
