"""Outbound Telegram long polling for Hub alerts and operator queries."""

from __future__ import annotations

from functools import partial
import json
import logging
import re
import threading
import time
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, build_opener

from hub import i18n
from hub.auth import sha256_hex
from hub.config import HubConfig, parse_telegram_user_ids
from hub.db import Database
from hub.notifier import (
    NoRedirectHandler,
    Notifier,
    TELEGRAM_MESSAGE_LIMIT,
    build_event_inline_keyboard,
    format_event_text,
    whitelist_source_ip,
)
from hub.rules import HUB_ONLY_RULES


LOG = logging.getLogger(__name__)
MAX_RESPONSE_BYTES = 256 * 1024
POLL_TIMEOUT = 25.0
CURSOR_IDLE_SECONDS = 5 * 86400
CONFIRMATION_TTL = 300.0
WRITE_ACTIONS = {"resolve", "ignore", "wl_ask", "wl_ok", "wl_cancel", "resolve_all", "ignore_all"}
BACKOFF_SECONDS = (2.0, 5.0, 15.0, 30.0)
CALLBACK = re.compile(r"ev:(?:(resolve|ignore|cmd|wl_ask|wl_ok|wl_cancel):([1-9][0-9]{0,11})"
                      r"|(resolve_all|ignore_all):([1-9][0-9]{0,11}):([1-9][0-9]{0,11}))")
EMPTY_KEYBOARD = {"inline_keyboard": []}
HELP_TEXT = i18n.HELP_TEXT


class TelegramAPIError(RuntimeError):
    """A Telegram request failed with a message safe to log."""

    def __init__(self, message, *, code=None):
        super().__init__(message)
        self.code = code


def default_tg_api_call(token, method, payload=None, timeout=10.0) -> dict:
    """Return a successful Bot API response without exposing URLs or error bodies."""
    try:
        request = Request(
            f"https://api.telegram.org/bot{quote(token, safe=':')}/{quote(method, safe='')}",
            data=json.dumps(payload if payload is not None else {}, ensure_ascii=False).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with build_opener(NoRedirectHandler()).open(request, timeout=timeout) as response:
            body = response.read(MAX_RESPONSE_BYTES + 1)
    except HTTPError as exc:
        with exc:
            if exc.code == 400 and method.startswith("editMessage"):
                try:
                    if b"message is not modified" in exc.read(4096).lower():
                        return {"ok": True, "result": True}
                except OSError:
                    pass
        raise TelegramAPIError(f"Telegram HTTP {exc.code}", code=exc.code) from None
    except Exception:
        raise TelegramAPIError("Telegram request failed") from None

    if len(body) > MAX_RESPONSE_BYTES:
        raise TelegramAPIError("Telegram response exceeded 256 KiB")
    try:
        result = json.loads(body)
    except (ValueError, RecursionError):
        raise TelegramAPIError("Telegram returned an invalid JSON response") from None
    if not isinstance(result, dict) or result.get("ok") is not True:
        raise TelegramAPIError("Telegram API rejected the request")
    return result


class TelegramBotWorker:
    """Poll one configured chat and apply only Hub-local event actions."""

    def __init__(self, db: Database, config: HubConfig, notifier: Notifier, sse, api_caller=None, *, stop_event=None):
        self.db = db
        self.config = config
        self.notifier = notifier
        self.sse = sse
        self.api_caller = api_caller if api_caller is not None else default_tg_api_call
        self._stop = stop_event or threading.Event()
        self._wake = threading.Event()
        self._thread = None
        self._thread_lock = threading.Lock()
        self._confirmations: dict[tuple[str, int, int], tuple[int, tuple[str, str, str], float]] = {}
        self._username = ""
        self._health_lock = threading.Lock()
        self._health = {"status": "idle", "checked_at": None}

    def start(self) -> None:
        with self._thread_lock:
            if self._stop.is_set() or self._thread is not None:
                return
            self._thread = threading.Thread(target=self._run, name="telegram-bot", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        with self._thread_lock:
            self._stop.set()
            self.wake()
            thread = self._thread
        if thread is not None:
            # An in-flight urllib request finishes on its own. The stop flag discards its updates.
            thread.join(timeout=0.3)

    def wake(self) -> None:
        self._set_health("idle", checked=False)
        self._wake.set()

    def _set_health(self, status, *, checked=True) -> None:
        with self._health_lock:
            self._health = {"status": status, "checked_at": int(time.time()) if checked else None}

    def get_health(self) -> dict:
        with self._health_lock:
            return dict(self._health)

    def _call(self, token, method, payload, *, timeout=10.0):
        if self._stop.is_set():
            raise TelegramAPIError("Telegram worker is stopping")
        reply = self.api_caller(token, method, payload, timeout=timeout)
        if not isinstance(reply, dict) or reply.get("ok") is not True:
            raise TelegramAPIError("Telegram API rejected the request")
        return reply.get("result")

    def _settings(self) -> tuple[str, str, bool, bool, tuple[int, ...]]:
        cfg = self.notifier.get_effective_settings()
        return (
            cfg["telegram_bot_token"].strip(), cfg["telegram_chat_id"], cfg["telegram_interactive"],
            cfg["telegram_group_actions"], parse_telegram_user_ids(cfg["telegram_allowed_user_ids"]),
        )

    @staticmethod
    def _poll_offset(cursor, now: int) -> int:
        # Telegram may restart its sequence after a week without updates. Resume
        # polling without an offset ahead of that, allowing for its 24h backlog.
        return cursor[0] + 1 if cursor and 0 <= now - cursor[1] < CURSOR_IDLE_SECONDS else 0

    def _run(self) -> None:
        settings = None
        username_token = None
        failures = 0
        while not self._stop.is_set():
            self._wake.clear()
            try:
                current = self._settings()
                if current != settings:
                    self._confirmations.clear()
                    failures = 0
                    settings = current
                token, chat_id, enabled, _, _ = settings
                if not (enabled and token and chat_id):
                    self._set_health("disabled", checked=False)
                    self._wake.wait(5.0)
                    continue
                if username_token != token:
                    me = self._call(token, "getMe", {})
                    self._username = str(me.get("username") or "").lower() if isinstance(me, dict) else ""
                    username_token = token

                bot_key = sha256_hex(token)
                with self.db.active(self._stop) as active:
                    if not active:
                        return
                    cursor = self.db.get_telegram_cursor(bot_key)
                offset = self._poll_offset(cursor, int(time.time()))
                updates = self._call(token, "getUpdates", {
                    "offset": offset,
                    "timeout": 20,
                    "limit": 20,
                    "allowed_updates": ["message", "callback_query"],
                }, timeout=POLL_TIMEOUT)
                if self._stop.is_set() or self._settings() != settings:
                    continue
                if not isinstance(updates, list):
                    raise TelegramAPIError("Telegram returned invalid updates")
                self._set_health("ok")
                for update in updates:
                    if self._stop.is_set() or self._settings() != settings:
                        break
                    if isinstance(update, dict) and type(update.get("update_id")) is int:
                        self._handle_update(update, token, chat_id, expected_settings=settings)
                failures = 0
            except Exception as exc:
                if self._stop.is_set():
                    break
                if isinstance(exc, TelegramAPIError) and exc.code == 409:
                    self._set_health("conflict")
                    LOG.warning("Telegram polling conflict (HTTP 409)")
                else:
                    self._set_health("error")
                    LOG.warning("Telegram polling or update handling failed; retrying")
                self._wake.wait(BACKOFF_SECONDS[failures])
                failures = min(failures + 1, len(BACKOFF_SECONDS) - 1)

    @staticmethod
    def _is_authorized(message, chat_id: str) -> bool:
        chat = message.get("chat") if isinstance(message, dict) else None
        actual = chat.get("id") if isinstance(chat, dict) else None
        return actual is not None and bool(chat_id) and str(actual).strip() == chat_id

    @staticmethod
    def _user_id(sender):
        actor = sender.get("from")
        value = actor.get("id") if isinstance(actor, dict) else None
        return value if type(value) is int and value > 0 else None

    def _handle_update(self, update, token: str, chat_id: str, *, expected_settings=None) -> None:
        chat_id = str(chat_id).strip()
        bot_key = sha256_hex(token)
        now = int(time.time())
        update_id = update.get("update_id")
        if update_id is not None and (type(update_id) is not int or not 0 < update_id < 2**63 - 1):
            return
        for key, (_, _, expires) in list(self._confirmations.items()):
            if expires <= time.monotonic():
                self._confirmations.pop(key)
        with self.db.active(self._stop) as active:
            if not active:
                return
            with self.db.tx(immediate=True):
                current = self._settings()
                if current[:3] != (token, chat_id, True) or (expected_settings and current != expected_settings):
                    return
                if update_id is not None and update_id < self._poll_offset(self.db.get_telegram_cursor(bot_key), now):
                    return
                callback = update.get("callback_query")
                if isinstance(callback, dict):
                    post_commit = self._prepare_callback(callback, token, chat_id, current, bot_key, now)
                else:
                    post_commit = self._prepare_message(update, token, chat_id, current[4])
                if update_id is not None:
                    self.db.record_telegram_update(bot_key, update_id, now)

        if post_commit and not self._stop.is_set():
            try:
                if isinstance(callback, dict) or self._settings() == current:
                    post_commit()
            except (TelegramAPIError, RuntimeError):
                if not self._stop.is_set():
                    LOG.warning("Telegram reply or message edit failed")

    def _prepare_message(self, update, token, chat_id, allowed_users):
        message = update.get("message")
        if not self._is_authorized(message, chat_id):
            return None
        if allowed_users and self._user_id(message) not in allowed_users:
            return None
        text = message.get("text")
        if not isinstance(text, str) or not text.strip():
            return None
        command, separator, username = text.split(maxsplit=1)[0].lower().partition("@")
        if separator and (not username or username != self._username):
            return None
        if command in {"/start", "/help"}:
            return partial(self._send_message, token, chat_id, i18n.tr(self.notifier.language(), HELP_TEXT))
        if command == "/status":
            return partial(self._send_message, token, chat_id, self._format_status())
        if command == "/pending":
            events, total = self.db.query_events(status="open", severity="critical,high", limit=5)
            return partial(self._send_pending, token, chat_id, events, total)
        return None

    def _send_message(self, token, chat_id, text, **extra):
        return self._call(token, "sendMessage", {
            "chat_id": chat_id,
            "text": text[:TELEGRAM_MESSAGE_LIMIT],
            "link_preview_options": {"is_disabled": True},
            **extra,
        })

    def _edit_markup(self, token, message_ref, markup) -> None:
        self._call(token, "editMessageReplyMarkup", {**message_ref, "reply_markup": markup})

    def _answer_callback(self, token, query_id, settings, text=None, effect=None) -> None:
        if self._stop.is_set() or self._settings() != settings:
            return
        try:
            payload = {"callback_query_id": query_id}
            if text:
                payload["text"] = i18n.tr(self.notifier.language(), text)
            self._call(token, "answerCallbackQuery", payload)
        except TelegramAPIError:
            if not self._stop.is_set():
                LOG.warning("Telegram callback acknowledgement failed")
        if effect and not self._stop.is_set() and self._settings() == settings:
            effect()

    def _prepare_callback(self, callback, token, chat_id, settings, bot_key, now):
        query_id = callback.get("id")
        if not isinstance(query_id, str) or not 0 < len(query_id) <= 128:
            return None
        answer = partial(self._answer_callback, token, query_id, settings)
        message = callback.get("message")
        actor = self._user_id(callback)
        group_actions, allowed_users = settings[3:]
        if (not self._is_authorized(message, chat_id) or actor is None
                or (allowed_users and actor not in allowed_users)):
            return partial(answer, "你没有权限执行此操作")
        data = callback.get("data")
        match = CALLBACK.fullmatch(data) if isinstance(data, str) else None
        message_id = message.get("message_id")
        if match is None or type(message_id) is not int or message_id <= 0:
            return partial(answer, "此按钮已失效")
        action, raw_id, bulk_action, bulk_id, raw_max = match.groups()
        action, raw_id = action or bulk_action, raw_id or bulk_id
        if action in WRITE_ACTIONS and message["chat"].get("type") != "private" and not group_actions:
            return partial(answer, "群聊写操作未开启")
        if not self.db.record_telegram_callback(bot_key, query_id, now):
            return partial(answer, "此操作已处理")

        event_id = int(raw_id)
        event = self.db.get_event(event_id)
        message_ref = {"chat_id": chat_id, "message_id": message_id}
        key = (chat_id, message_id, actor)
        if event is None:
            return partial(answer, "此事件已失效", partial(self._edit_markup, token, message_ref, EMPTY_KEYBOARD))
        destination = self.notifier.telegram_destination()
        # Messages sent before this table existed become syncable once a button is used.
        self.db.record_telegram_message(destination, message_id, event_id)
        if bulk_action:
            status = "resolved" if action == "resolve_all" else "ignored"
            if event["status"] != status:
                return partial(answer, "此按钮已失效", partial(self._edit_markup, token, message_ref, EMPTY_KEYBOARD))
            ids = [item["id"] for item in self._related_events(event, int(raw_max))]
            updated = self.db.batch_update_event_status(ids, status, expected_status="open")
            return partial(self._publish_and_edit, answer, token, message_ref, event, status,
                           updated=updated, destination=destination)
        if action in WRITE_ACTIONS and event["status"] != "open":
            return partial(answer, "此事件已处理", partial(self._edit_markup, token, message_ref, EMPTY_KEYBOARD))

        if action in {"resolve", "ignore"}:
            status = "resolved" if action == "resolve" else "ignored"
            if self.db.update_event_status_if_open(event_id, status):
                self.db.set_telegram_shown(destination, message_id, status)
                return partial(self._publish_and_edit, answer, token, message_ref, event, status,
                               related=self._related_events(event), destination=destination)
            return partial(answer, "此事件已处理")
        if action == "cmd":
            return partial(answer, None, partial(self._send_commands, token, chat_id, event))

        scope = self._whitelist_scope(event)
        if not scope:
            return partial(answer, "此事件不支持来源 IP 加白", partial(self._restore_markup, token, message_ref, event))
        if action == "wl_ask":
            return partial(answer, None, partial(self._ask_whitelist, key, event_id, scope, token, message_ref))
        confirmation = self._confirmations.get(key)
        if not confirmation or confirmation[:2] != (event_id, scope):
            effect = None
            if not any(other[:2] == key[:2] for other in self._confirmations):
                effect = partial(self._restore_markup, token, message_ref, event)
            return partial(answer, "确认已失效或属于其他操作者", effect)
        if action == "wl_cancel":
            return partial(answer, None, partial(self._cancel_whitelist, key, token, message_ref, event))

        node_id, ip, rule_id = scope
        outcome, _, _ = self.db.whitelist_event_source(event_id, note=i18n.tr(self.notifier.language(), "通过 Telegram 告警加白"))
        if outcome == "already_handled":
            return partial(answer, "此事件已处理", partial(self._edit_markup, token, message_ref, EMPTY_KEYBOARD))
        if outcome == "not_found":
            return partial(answer, "此事件已失效", partial(self._edit_markup, token, message_ref, EMPTY_KEYBOARD))
        if outcome != "ok":
            return partial(answer, "此事件不支持来源 IP 加白", partial(self._restore_markup, token, message_ref, event))
        self.db.set_telegram_shown(destination, message_id, "ignored")
        return partial(self._publish_and_edit, answer, token, message_ref, event, "ignored",
                       allowlisted=(ip, rule_id),
                       related=self._related_events(event), destination=destination)

    def _send_commands(self, token, chat_id, event):
        lang = self.notifier.language()
        commands = i18n.commands(event, lang, include_mutations=False)
        details = "\n\n".join(f"{item['label']}\n{item['command']}" for item in commands)
        text = (i18n.tr(lang, "📋 只读排查命令") + "\n\n" + details if details
                else i18n.tr(lang, "此事件没有预设的只读排查命令。"))
        self._send_message(token, chat_id, text)

    def _related_events(self, event, max_id=None) -> list[dict]:
        """Open alerts that share this alert's cooldown, so they may have had no message."""
        key = self.notifier.cooldown_key(event)
        if max_id is None:
            max_id = self.db.get_max_event_id()
        return [item for item in self.db.open_high_events(event["node_id"], event["rule_id"], max_id)
                if item["id"] != event["id"] and self.notifier.cooldown_key(item) == key]

    def _ask_whitelist(self, key, event_id, scope, token, message_ref) -> None:
        _, ip, rule_id = scope
        lang = self.notifier.language()
        self._edit_markup(token, message_ref, {"inline_keyboard": [[
            {"text": i18n.tr(lang, "⚠️ 确认仅加白 {ip} ({rule})", ip=ip, rule=rule_id), "callback_data": f"ev:wl_ok:{event_id}"},
            {"text": i18n.tr(lang, "↩️ 取消"), "callback_data": f"ev:wl_cancel:{event_id}"},
        ]]})
        self._clear_confirmations(key[:2])
        self._confirmations[key] = (event_id, scope, time.monotonic() + CONFIRMATION_TTL)
        if len(self._confirmations) > 256:
            del self._confirmations[next(iter(self._confirmations))]

    def _clear_confirmations(self, message_key):
        for key in list(self._confirmations):
            if key[:2] == message_key:
                self._confirmations.pop(key)

    def _cancel_whitelist(self, key, token, message_ref, event):
        self._confirmations.pop(key, None)
        self._restore_markup(token, message_ref, event)

    def _restore_markup(self, token, message_ref, event) -> None:
        markup = build_event_inline_keyboard(event, self.notifier.language()) if event and event["status"] == "open" else None
        self._edit_markup(token, message_ref, markup or EMPTY_KEYBOARD)

    @staticmethod
    def _whitelist_scope(event) -> tuple[str, str, str] | None:
        if event is None or event["status"] != "open":
            return None
        ip = whitelist_source_ip(event.get("src_ip"))
        node_id = (event.get("node_id") or "").strip()
        rule_id = (event.get("rule_id") or "").strip()
        if ip is None or not node_id or not rule_id or rule_id in HUB_ONLY_RULES:
            return None
        return node_id, str(ip), rule_id

    def _publish_and_edit(self, answer, token, message_ref, event, status,
                          *, related=(), updated=None, allowlisted=None, destination="") -> None:
        event_id = event["id"]
        self._clear_confirmations((message_ref["chat_id"], message_ref["message_id"]))
        change = {"id": event_id, "status": status} if updated is None else {"updated": updated}
        self.sse.publish("event_update", {**change, "source": "telegram"})
        self.notifier.request_sync()
        answer(None, partial(self._edit_review, token, message_ref, event, status,
                             related, updated, allowlisted, destination))

    def _edit_review(self, token, message_ref, event, status, related, updated, allowlisted, destination):
        # The language can change while Telegram acknowledges a callback.
        event_id = event["id"]
        with self.db.active(self._stop) as active:
            if not active:
                return
            lang = self.db.ui_language() or "zh"
        suffix, button = i18n.review_result(lang, status, updated=updated, allowlisted=allowlisted, related=len(related))
        markup = EMPTY_KEYBOARD
        if related:
            action = "resolve_all" if status == "resolved" else "ignore_all"
            # Bind the button to alerts that exist now, never to later ones.
            newest = max(item["id"] for item in related)
            markup = {"inline_keyboard": [[{
                "text": button, "callback_data": f"ev:{action}:{event_id}:{newest}",
            }]]}
        original = format_event_text(event, lang)
        try:
            self._call(token, "editMessageText", {
                **message_ref,
                "text": original[:TELEGRAM_MESSAGE_LIMIT - len(suffix)] + suffix,
                "reply_markup": markup,
                "link_preview_options": {"is_disabled": True},
            })
        except TelegramAPIError:
            # Let the dispatcher retry with the current event status.
            with self.db.active(self._stop) as active:
                if active:
                    self.db.set_telegram_shown(destination, message_ref["message_id"], "")
            self.notifier.request_sync()
            raise

    def _format_status(self) -> str:
        summary = self.db.get_dashboard_summary(mask_node_ip=self.config.mask_node_ip)
        kpi = summary["kpi"]
        lang = self.notifier.language()
        text = i18n.tr(lang, "SecWatch 状态\n节点 {total_nodes} 台 · 在线 {online_nodes} · 离线 {offline_nodes}\n"
                       "待处理高危告警 {open_high_alerts} · 24h 攻击 {attacks_24h} 次", **kpi)
        nodes = summary["nodes"]
        for index, node in enumerate(nodes):
            state = {"online": "在线", "offline": "离线"}.get(node["status"], "未知")
            status = i18n.tr(lang, state if node["enabled"] else "停用")
            ip = f" ({node['ip']})" if not self.config.mask_node_ip and node.get("ip") else ""
            traffic = node["traffic"]
            if traffic["has_data"]:
                usage = f"{traffic['used_bytes'] / 1024**3:.2f} GB"
                if traffic["quota_gb"] > 0:
                    usage += f" / {traffic['quota_gb']:g} GB ({traffic['used_pct']:g}%)"
            else:
                usage = i18n.tr(lang, "暂无数据")
            line = f"\n· {node['name']}{ip} · {status} · {i18n.tr(lang, '本期流量')} {usage}"
            if len(text) + len(line) > 3760:
                text += i18n.more_nodes(lang, len(nodes) - index)
                break
            text += line
        return text

    def _send_pending(self, token, chat_id, events, total) -> None:
        if not events:
            self._send_message(token, chat_id, i18n.tr(self.notifier.language(), "当前没有待处理的高危告警。"))
            return
        shown = events[:5]
        for event in shown:
            lang = self.notifier.language()
            sent = self._send_message(token, chat_id, format_event_text(event, lang),
                                      reply_markup=build_event_inline_keyboard(event, lang))
            message_id = sent.get("message_id") if isinstance(sent, dict) else None
            if type(message_id) is int and message_id > 0:
                self.db.record_telegram_message(self.notifier.telegram_destination(), message_id, event["id"])
        if total > len(shown):
            self._send_message(token, chat_id, i18n.pending_more(self.notifier.language(), total - len(shown)))
