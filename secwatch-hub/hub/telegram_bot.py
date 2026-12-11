"""Outbound Telegram long polling for Hub alerts and operator queries."""

import json
import logging
import re
import threading
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, build_opener

from hub.config import HubConfig
from hub.db import Database
from hub.notifier import (
    NoRedirectHandler,
    Notifier,
    TELEGRAM_MESSAGE_LIMIT,
    build_event_inline_keyboard,
    format_event_text,
    whitelist_source_ip,
)
from hub.rules import build_remediation_commands, parse_ip


LOG = logging.getLogger(__name__)
MAX_RESPONSE_BYTES = 256 * 1024
POLL_TIMEOUT = 25.0
BACKOFF_SECONDS = (2.0, 5.0, 15.0, 30.0)
CALLBACK = re.compile(r"ev:(resolve|ignore|cmd|wl_ask|wl_ok|wl_cancel):([1-9][0-9]{0,11})")
EMPTY_KEYBOARD = {"inline_keyboard": []}
HELP_TEXT = (
    "SecWatch Hub\n"
    "/status 查看节点状态、告警和流量\n"
    "/pending 查看最近待处理的高危告警\n"
    "/help 查看帮助\n"
    "告警按钮可标记已处理、忽略、查看排查命令，或确认后为当前节点和规则加白来源 IP。"
)


class TelegramAPIError(RuntimeError):
    """A Telegram request failed with a message safe to log."""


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
        exc.close()
        raise TelegramAPIError(f"Telegram HTTP {exc.code}") from None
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

    def __init__(self, db: Database, config: HubConfig, notifier: Notifier, sse, api_caller=None):
        self.db = db
        self.config = config
        self.notifier = notifier
        self.sse = sse
        self.api_caller = api_caller if api_caller is not None else default_tg_api_call
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread = None
        self._thread_lock = threading.Lock()
        self._confirmations: dict[tuple[str, int], tuple[int, tuple[str, str, str]]] = {}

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
        self._wake.set()

    def _call(self, token, method, payload, *, timeout=10.0):
        if self._stop.is_set():
            raise TelegramAPIError("Telegram worker is stopping")
        reply = self.api_caller(token, method, payload, timeout=timeout)
        if not isinstance(reply, dict) or reply.get("ok") is not True:
            raise TelegramAPIError("Telegram API rejected the request")
        return reply.get("result")

    def _settings(self) -> tuple[str, str, bool]:
        cfg = self.notifier.get_effective_settings()
        return cfg["telegram_bot_token"].strip(), str(cfg["telegram_chat_id"]).strip(), cfg["telegram_interactive"]

    def _run(self) -> None:
        settings = ("", "", False)
        offset = 0
        failures = 0
        while not self._stop.is_set():
            self._wake.clear()
            try:
                current = self._settings()
                if current != settings:
                    if current[0] != settings[0]:
                        offset = 0
                    self._confirmations.clear()
                    failures = 0
                    settings = current
                token, chat_id, enabled = settings
                if not (enabled and token and chat_id):
                    self._wake.wait(5.0)
                    continue

                updates = self._call(token, "getUpdates", {
                    "offset": offset,
                    "timeout": 20,
                    "limit": 20,
                    "allowed_updates": ["message", "callback_query"],
                }, timeout=POLL_TIMEOUT)
                if not isinstance(updates, list):
                    raise TelegramAPIError("Telegram returned invalid updates")
                failures = 0
                for update in updates:
                    if self._stop.is_set() or self._settings() != settings:
                        break
                    update_id = update.get("update_id") if isinstance(update, dict) else None
                    if type(update_id) is not int or update_id < offset:
                        continue
                    try:
                        self._handle_update(update, token, chat_id)
                    except Exception:
                        if not self._stop.is_set():
                            LOG.warning("Telegram update handling failed")
                    offset = update_id + 1
            except Exception:
                if self._stop.is_set():
                    break
                LOG.warning("Telegram polling failed; retrying")
                self._wake.wait(BACKOFF_SECONDS[failures])
                failures = min(failures + 1, len(BACKOFF_SECONDS) - 1)

    @staticmethod
    def _is_authorized(message, chat_id: str) -> bool:
        chat = message.get("chat") if isinstance(message, dict) else None
        actual = chat.get("id") if isinstance(chat, dict) else None
        return actual is not None and bool(chat_id) and str(actual).strip() == chat_id

    def _handle_update(self, update, token: str, chat_id: str) -> None:
        chat_id = str(chat_id).strip()
        callback = update.get("callback_query")
        if isinstance(callback, dict):
            message = callback.get("message")
            if self._is_authorized(message, chat_id):
                self._handle_callback(callback, message, token, chat_id)
            return

        message = update.get("message")
        if not self._is_authorized(message, chat_id):
            return
        text = message.get("text")
        if not isinstance(text, str) or not text.strip():
            return
        command = text.split(maxsplit=1)[0].split("@", 1)[0].lower()
        if command in {"/start", "/help"}:
            self._send_message(token, chat_id, HELP_TEXT)
        elif command == "/status":
            self._send_message(token, chat_id, self._format_status())
        elif command == "/pending":
            self._send_pending(token, chat_id)

    def _send_message(self, token, chat_id, text, **extra) -> None:
        self._call(token, "sendMessage", {
            "chat_id": chat_id,
            "text": text[:TELEGRAM_MESSAGE_LIMIT],
            "link_preview_options": {"is_disabled": True},
            **extra,
        })

    def _edit_markup(self, token, message_ref, markup) -> None:
        self._call(token, "editMessageReplyMarkup", {**message_ref, "reply_markup": markup})

    def _handle_callback(self, callback, message, token, chat_id) -> None:
        query_id = callback.get("id")
        if not isinstance(query_id, str) or not query_id:
            return
        try:
            self._call(token, "answerCallbackQuery", {"callback_query_id": query_id})
        except Exception:
            if self._stop.is_set():
                return
            # Expired Telegram acknowledgements should not prevent processing the action.
            LOG.warning("Telegram callback acknowledgement failed")

        data = callback.get("data")
        match = CALLBACK.fullmatch(data) if isinstance(data, str) else None
        message_id = message.get("message_id")
        if match is None or type(message_id) is not int or message_id <= 0 or self._stop.is_set():
            return
        if self._settings() != (token, chat_id, True):
            return
        action, raw_id = match.groups()
        event_id = int(raw_id)
        event = self.db.get_event(event_id)
        message_ref = {"chat_id": chat_id, "message_id": message_id}
        key = (chat_id, message_id)
        if event is None:
            self._confirmations.pop(key, None)
            self._edit_markup(token, message_ref, EMPTY_KEYBOARD)
            return

        if action in {"resolve", "ignore"}:
            status = "resolved" if action == "resolve" else "ignored"
            if self.db.update_event_status(event_id, status):
                self._confirmations.pop(key, None)
                self._publish_and_edit(token, message_ref, message, event_id, status)
        elif action == "cmd":
            commands = build_remediation_commands(event)
            lines = [f"{item['label']}\n{item['command']}" for item in commands]
            details = "\n\n".join(lines) or "此事件没有预设排查命令。"
            self._send_message(token, chat_id, f"📋 只读参考 · 仅供复制，Hub 不执行\n\n{details}")
        elif action == "wl_cancel":
            self._confirmations.pop(key, None)
            self._restore_markup(token, message_ref, event)
        elif action == "wl_ask":
            scope = self._whitelist_scope(event)
            if not scope:
                self._confirmations.pop(key, None)
                self._restore_markup(token, message_ref, event)
                return
            _, ip, rule_id = scope
            self._edit_markup(token, message_ref, {"inline_keyboard": [[
                {"text": f"⚠️ 确认仅加白 {ip} ({rule_id})", "callback_data": f"ev:wl_ok:{event_id}"},
                {"text": "↩️ 取消", "callback_data": f"ev:wl_cancel:{event_id}"},
            ]]})
            self._confirmations[key] = (event_id, scope)
            if len(self._confirmations) > 256:
                del self._confirmations[next(iter(self._confirmations))]
        elif action == "wl_ok":
            scope = self._confirm_whitelist(event_id, self._confirmations.get(key))
            self._confirmations.pop(key, None)
            if scope is None:
                self._restore_markup(token, message_ref, self.db.get_event(event_id))
                return
            _, ip, rule_id = scope
            note = f"已为当前节点的 {rule_id} 加白 {ip}，事件已忽略"
            self._publish_and_edit(token, message_ref, message, event_id, "ignored", note)

    def _restore_markup(self, token, message_ref, event) -> None:
        markup = build_event_inline_keyboard(event) if event and event["status"] == "open" else None
        self._edit_markup(token, message_ref, markup or EMPTY_KEYBOARD)

    @staticmethod
    def _whitelist_scope(event) -> tuple[str, str, str] | None:
        if event is None or event["status"] != "open":
            return None
        ip = whitelist_source_ip(event.get("src_ip"))
        node_id = (event.get("node_id") or "").strip()
        rule_id = (event.get("rule_id") or "").strip()
        if ip is None or not node_id or not rule_id:
            return None
        return node_id, str(ip), rule_id

    def _confirm_whitelist(self, event_id, confirmation) -> tuple[str, str, str] | None:
        if confirmation is None or confirmation[0] != event_id:
            return None
        with self.db.tx(immediate=True):
            scope = self._whitelist_scope(self.db.get_event(event_id))
            if scope != confirmation[1]:
                return None
            node_id, ip, rule_id = scope
            address = parse_ip(ip)
            if not any(
                row["node_id"] == node_id and row["rule_id"] == rule_id
                and row["action"] == "ignore" and parse_ip(row["src_ip_or_cidr"]) == address
                for row in self.db.list_whitelist()
            ):
                self.db.create_whitelist(node_id=node_id, src_ip_or_cidr=ip, rule_id=rule_id,
                                         action="ignore", note="通过 Telegram 告警加白")
            if not self.db.update_event_status(event_id, "ignored"):
                raise RuntimeError("Telegram whitelist event was not updated")
        return scope

    def _publish_and_edit(self, token, message_ref, message, event_id, status, note=None) -> None:
        self.sse.publish("event_update", {"id": event_id, "status": status, "source": "telegram"})
        if note is None:
            note = "已标记为已处理" if status == "resolved" else "已忽略"
        suffix = f"\n\nTelegram · {note}"
        original = message.get("text") or f"SecWatch 事件 #{event_id}"
        self._call(token, "editMessageText", {
            **message_ref,
            "text": original[:TELEGRAM_MESSAGE_LIMIT - len(suffix)] + suffix,
            "reply_markup": EMPTY_KEYBOARD,
            "link_preview_options": {"is_disabled": True},
        })

    def _format_status(self) -> str:
        summary = self.db.get_dashboard_summary(mask_node_ip=self.config.mask_node_ip)
        kpi = summary["kpi"]
        text = (
            f"SecWatch 状态\n节点 {kpi['total_nodes']} 台 · 在线 {kpi['online_nodes']} · 离线 {kpi['offline_nodes']}\n"
            f"待处理高危告警 {kpi['open_high_alerts']} · 24h 攻击 {kpi['attacks_24h']} 次"
        )
        nodes = summary["nodes"]
        for index, node in enumerate(nodes):
            status = {"online": "在线", "offline": "离线"}.get(node["status"], "未知")
            if not node["enabled"]:
                status = "停用"
            ip = f" ({node['ip']})" if not self.config.mask_node_ip and node.get("ip") else ""
            traffic = node["traffic"]
            if traffic["has_data"]:
                usage = f"{traffic['used_bytes'] / 1024**3:.2f} GB"
                if traffic["quota_gb"] > 0:
                    usage += f" / {traffic['quota_gb']:g} GB ({traffic['used_pct']:g}%)"
            else:
                usage = "暂无数据"
            line = f"\n· {node['name']}{ip} · {status} · 本期流量 {usage}"
            if len(text) + len(line) > 3760:
                text += f"\n… 另有 {len(nodes) - index} 台节点"
                break
            text += line
        return text

    def _send_pending(self, token, chat_id) -> None:
        events, total = self.db.query_events(status="open", severity="critical,high", limit=10)
        if not events:
            self._send_message(token, chat_id, "当前没有待处理的高危告警。")
            return
        shown = events[:5]
        for event in shown:
            self._send_message(token, chat_id, format_event_text(event), reply_markup=build_event_inline_keyboard(event))
        if total > len(shown):
            self._send_message(token, chat_id, f"还有 {total - len(shown)} 条待处理高危告警，可在看板查看。")
