"""Telegram Bot and generic Webhook notifier with cooldown deduplication."""

from collections import OrderedDict
from email.utils import parsedate_to_datetime
import ipaddress
import json
import math
import queue
import re
import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

from hub.config import HubConfig
from hub.db import Database
from hub.rules import HUB_ONLY_RULES, parse_ip

NOTIFICATION_QUEUE_SIZE = 128
NOTIFICATION_WORKERS = 2
NOTIFICATIONS_PER_NODE_PER_MINUTE = 12
MAX_COOLDOWN_KEYS = 4096
TELEGRAM_PRIVATE_INTERVAL = 1.0
TELEGRAM_GROUP_INTERVAL = 3.1
MAX_RETRY_AFTER = 5.0
TELEGRAM_MESSAGE_LIMIT = 4000


def whitelist_source_ip(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    addr = parse_ip(value)
    if addr is None:
        return None
    # IPv4-mapped IPv6 loopback and unspecified addresses have the same restrictions.
    effective = addr
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        effective = addr.ipv4_mapped
    return None if effective.is_loopback or effective.is_unspecified else addr


def build_event_inline_keyboard(event: dict) -> dict | None:
    event_id = event.get("id")
    if type(event_id) is not int or event_id <= 0:
        return None
    first_row = [
        {"text": "✅ 标记已处理", "callback_data": f"ev:resolve:{event_id}"},
        {"text": "🔇 忽略", "callback_data": f"ev:ignore:{event_id}"},
    ]
    second_row = [{"text": "📋 排查命令", "callback_data": f"ev:cmd:{event_id}"}]
    if event.get("rule_id") not in HUB_ONLY_RULES and whitelist_source_ip(event.get("src_ip")) is not None:
        second_row.append({"text": "🛡️ 本规则加白IP", "callback_data": f"ev:wl_ask:{event_id}"})
    return {"inline_keyboard": [first_row, second_row]}


def format_event_text(event: dict) -> str:
    sev = str(event.get("severity") or "").upper()
    node = event.get("node_name") or event.get("node_id") or "-"
    rule_id = event.get("rule_id") or "-"
    title = event.get("title") or "-"
    src_ip = event.get("src_ip") or "-"
    summary = event.get("summary") or ""
    return (
        f"[SecWatch {sev}] {title}\n"
        f"节点: {node}\n"
        f"规则: {rule_id}\n"
        f"来源IP: {src_ip}\n"
        f"详情: {summary}"
    )


def is_http_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.hostname) and port != 0


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class RateLimited(Exception):
    def __init__(self, retry_after: float) -> None:
        self.retry_after = retry_after


def _retry_after(exc: urllib.error.HTTPError) -> float:
    header = exc.headers.get("Retry-After", "") if exc.headers else ""
    try:
        delay = float(header)
    except ValueError:
        try:
            delay = parsedate_to_datetime(header).timestamp() - time.time()
        except (ValueError, OverflowError, OSError):
            try:
                delay = float(json.loads(exc.read(4096))["parameters"]["retry_after"])
            except (TypeError, ValueError, KeyError, OSError, RecursionError):
                delay = MAX_RETRY_AFTER
    return max(1.0, delay) if math.isfinite(delay) else MAX_RETRY_AFTER


def default_http_post(url: str, payload: Dict[str, Any], timeout: float = 5.0) -> Tuple[bool, str]:
    if not is_http_url(url):
        return False, "URL 必须使用 HTTP 或 HTTPS"
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "SecWatch-Hub/1.0"},
        method="POST",
    )
    try:
        with urllib.request.build_opener(NoRedirectHandler()).open(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300, f"HTTP {resp.status}"
    except urllib.error.HTTPError as exc:
        with exc:
            if exc.code == 429:
                raise RateLimited(_retry_after(exc)) from None
            return False, f"HTTP {exc.code}"
    except OSError as exc:
        return False, type(exc).__name__


class Notifier:
    """Dispatch high-severity alerts through a bounded queue and fixed worker pool."""

    def __init__(
        self,
        db: Database,
        config: HubConfig,
        poster: Optional[Callable[[str, Dict[str, Any]], Tuple[bool, str]]] = None,
        *, stop_event: Optional[threading.Event] = None,
    ) -> None:
        self.db = db
        self.config = config
        self.poster = poster or default_http_post
        self._lock = threading.Lock()
        self._last_sent: OrderedDict[tuple, float] = OrderedDict()
        self._pending: set[tuple] = set()
        self._q = queue.Queue(NOTIFICATION_QUEUE_SIZE)
        self._telegram_lock = threading.Lock()
        self._chat_next: OrderedDict[str, float] = OrderedDict()
        self._last_delivery: Dict[str, Any] = {}
        self._workers: list[threading.Thread] = []
        self._stop = stop_event or threading.Event()
        self._minute = -1
        self._node_usage: Dict[str, int] = {}
        self._send_minute = -1
        self._send_usage: Dict[str, int] = {}

    def get_effective_settings(self, *, include_version: bool = False) -> Dict[str, Any]:
        with self.db.active(self._stop) as active:
            if not active:
                raise RuntimeError("Notifier is stopping")
            stored = self.db.get_settings()

        def enabled(key):
            value = stored.get(key, "").strip().lower()
            if value in {"1", "true", "yes", "on"}:
                return True
            if value in {"0", "false", "no", "off"}:
                return False
            return getattr(self.config, key)

        try:
            cooldown = int(stored.get("notify_cooldown_seconds", self.config.notify_cooldown_seconds))
        except ValueError:
            cooldown = self.config.notify_cooldown_seconds
        result = {
            "telegram_bot_token": stored.get("telegram_bot_token", self.config.telegram_bot_token),
            "telegram_chat_id": stored.get("telegram_chat_id", self.config.telegram_chat_id).strip(),
            "telegram_interactive": enabled("telegram_interactive"),
            "telegram_group_actions": enabled("telegram_group_actions"),
            "telegram_allowed_user_ids": stored.get(
                "telegram_allowed_user_ids", ",".join(map(str, self.config.telegram_allowed_user_ids)),
            ),
            "webhook_url": stored.get("webhook_url", self.config.webhook_url),
            "notify_cooldown_seconds": max(0, cooldown),
        }
        if include_version:
            result["version"] = int(stored.get("notification_settings_version", 0))
        return result

    def get_last_delivery(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._last_delivery)

    def should_notify(self, event: Dict[str, Any], *, enqueue: bool = False) -> bool:
        if event.get("status") in ("ignored", "resolved") or self._stop.is_set():
            return False
        if event.get("severity") not in {"critical", "high"}:
            return False

        try:
            cfg = self.get_effective_settings(include_version=True)
        except RuntimeError:
            return False
        has_tg = bool(cfg["telegram_bot_token"] and cfg["telegram_chat_id"])
        has_wh = is_http_url(cfg["webhook_url"])
        if not (has_tg or has_wh):
            return False

        cooldown = int(cfg["notify_cooldown_seconds"])
        node_id = str(event.get("node_id") or "")
        rule_id = str(event.get("rule_id") or "")
        raw = event.get("raw")
        if not isinstance(raw, dict):
            raw = {}
        if rule_id == "TRAF-701":
            key = (node_id, rule_id, str(raw.get("period_key") or ""), str(raw.get("threshold") or ""))
        elif raw.get("target_gone_at_ingest") is True:
            key = (node_id, rule_id, str(event.get("src_ip") or ""), str(event.get("target") or ""))
        else:
            key = (node_id, rule_id, str(event.get("src_ip") or ""))
        key = (cfg["version"], *key)
        with self._lock:
            if self._stop.is_set():
                return False
            now = time.monotonic()
            while self._last_sent and now - next(iter(self._last_sent.values())) >= cooldown:
                self._last_sent.popitem(last=False)
            minute = int(now) // 60
            if minute != self._minute:
                self._minute = minute
                self._node_usage.clear()
            used = self._node_usage.get(node_id, 0)
            if used >= NOTIFICATIONS_PER_NODE_PER_MINUTE:
                return False
            if cooldown and (key in self._last_sent or key in self._pending):
                return False
            if enqueue:
                try:
                    self._q.put_nowait((event, cfg, key))
                except queue.Full:
                    return False
                if cooldown:
                    self._pending.add(key)
                self._node_usage[node_id] = used + 1
                if not self._workers:
                    for index in range(NOTIFICATION_WORKERS):
                        worker = threading.Thread(target=self._run, name=f"notifier-{index}", daemon=True)
                        worker.start()
                        self._workers.append(worker)
        return True

    def notify_event_async(self, event: Dict[str, Any]) -> None:
        self.should_notify(event, enqueue=True)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                event, cfg, key = self._q.get(timeout=0.25)
            except queue.Empty:
                continue
            results = {}
            try:
                if self._is_current(cfg) and self._take_send_slot(str(event.get("node_id") or "")):
                    results = self._send_all(event, cfg)
            finally:
                with self._lock:
                    self._pending.discard(key)
                    if cfg["notify_cooldown_seconds"] and "ok" in results.values():
                        self._last_sent[key] = time.monotonic()
                        self._last_sent.move_to_end(key)
                        if len(self._last_sent) > MAX_COOLDOWN_KEYS:
                            self._last_sent.popitem(last=False)
                self._q.task_done()

    def _take_send_slot(self, node_id: str) -> bool:
        # Queued work can cross a minute boundary, so check the budget at dispatch too.
        with self._lock:
            if self._stop.is_set():
                return False
            minute = int(time.monotonic()) // 60
            if minute != self._send_minute:
                self._send_minute = minute
                self._send_usage.clear()
            sent = self._send_usage.get(node_id, 0)
            if sent >= NOTIFICATIONS_PER_NODE_PER_MINUTE:
                return False
            self._send_usage[node_id] = sent + 1
            return True

    def stop(self) -> None:
        self._stop.set()
        with self._lock:
            workers = list(self._workers)
        for worker in workers:
            worker.join(timeout=0.3)

    def _is_current(self, cfg: dict) -> bool:
        if "version" not in cfg:
            return not self._stop.is_set()
        try:
            return self.get_effective_settings(include_version=True)["version"] == cfg["version"]
        except RuntimeError:
            return False

    def _send(self, url: str, payload: Dict[str, Any]) -> str:
        try:
            ok, msg = self.poster(url, payload)
            if ok:
                return "ok"
            return f"failed: {msg}" if isinstance(msg, str) and re.fullmatch(r"HTTP [1-5][0-9]{2}", msg) else "failed"
        except RateLimited:
            raise
        except Exception:
            return "failed"

    def _send_telegram(self, cfg, url, payload) -> str:
        chat = cfg["telegram_chat_id"]
        interval = TELEGRAM_GROUP_INTERVAL if chat.startswith("-") else TELEGRAM_PRIVATE_INTERVAL
        with self._telegram_lock:
            for attempt in range(2):
                wait = max(0.0, self._chat_next.get(chat, 0) - time.monotonic())
                if not self._is_current(cfg):
                    return "discarded"
                if wait > MAX_RETRY_AFTER:
                    return "failed: HTTP 429"
                if self._stop.wait(wait) or not self._is_current(cfg):
                    return "discarded"
                self._chat_next[chat] = time.monotonic() + interval
                self._chat_next.move_to_end(chat)
                if len(self._chat_next) > 128:
                    self._chat_next.popitem(last=False)
                try:
                    return self._send(url, payload)
                except RateLimited as exc:
                    self._chat_next[chat] = max(self._chat_next[chat], time.monotonic() + exc.retry_after)
                    if attempt or exc.retry_after > MAX_RETRY_AFTER:
                        return "failed: HTTP 429"
        return "failed: HTTP 429"

    def _send_all(self, event: Dict[str, Any], cfg: Dict[str, Any]) -> Dict[str, str]:
        results: Dict[str, str] = {}
        text = format_event_text(event)

        if cfg["telegram_bot_token"] and cfg["telegram_chat_id"] and self._is_current(cfg):
            token = urllib.parse.quote(cfg["telegram_bot_token"], safe=":")
            tg_url = f"https://api.telegram.org/bot{token}/sendMessage"
            payload = {
                "chat_id": cfg["telegram_chat_id"],
                "text": text[:TELEGRAM_MESSAGE_LIMIT],
                "disable_web_page_preview": True,
            }
            if cfg["telegram_interactive"]:
                markup = build_event_inline_keyboard(event)
                if markup:
                    payload["reply_markup"] = markup
            results["telegram"] = self._send_telegram(cfg, tg_url, payload)

        if cfg["webhook_url"] and self._is_current(cfg):
            url = cfg["webhook_url"]
            try:
                results["webhook"] = (
                    self._send(url, {"source": "secwatch", "text": text, "event": event})
                    if is_http_url(url) else "URL 必须使用 HTTP 或 HTTPS"
                )
            except RateLimited:
                results["webhook"] = "failed: HTTP 429"

        delivered = {channel: status for channel, status in results.items() if status != "discarded"}
        if delivered:
            with self._lock:
                self._last_delivery = {"at": int(time.time()), "channels": delivered}
        return delivered

    def send_test(self) -> Dict[str, Any]:
        try:
            cfg = self.get_effective_settings(include_version=True)
        except RuntimeError:
            return {"ok": False, "error": "Hub 正在停止"}
        if not ((cfg["telegram_bot_token"] and cfg["telegram_chat_id"]) or cfg["webhook_url"]):
            return {"ok": False, "error": "尚未配置 Telegram Bot 或 Webhook URL"}

        sample = {
            "node_id": "hub",
            "node_name": "SecWatch Hub",
            "rule_id": "TEST-000",
            "severity": "high",
            "title": "SecWatch 测试告警消息",
            "src_ip": "127.0.0.1",
            "summary": "这是一条来自 SecWatch 安全看板的连通性测试消息。",
        }
        results = self._send_all(sample, cfg)
        all_ok = bool(results) and all(v == "ok" for v in results.values())
        return {"ok": all_ok, "results": results}
