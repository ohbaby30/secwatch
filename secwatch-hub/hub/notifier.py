"""Telegram Bot and generic Webhook notifier with cooldown deduplication."""

from collections import OrderedDict
import ipaddress
import json
import queue
import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

from hub.config import HubConfig
from hub.db import Database
from hub.rules import parse_ip

NOTIFICATION_QUEUE_SIZE = 128
NOTIFICATION_WORKERS = 2
NOTIFICATIONS_PER_NODE_PER_MINUTE = 12
MAX_COOLDOWN_KEYS = 4096
MAX_ERROR_LENGTH = 200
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
    if whitelist_source_ip(event.get("src_ip")) is not None:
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
        exc.close()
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
    ) -> None:
        self.db = db
        self.config = config
        self.poster = poster or default_http_post
        self._lock = threading.Lock()
        self._last_sent: OrderedDict[Tuple[str, ...], float] = OrderedDict()
        self._q: queue.Queue[Tuple[Dict[str, Any], Dict[str, Any]]] = queue.Queue(NOTIFICATION_QUEUE_SIZE)
        self._workers: list[threading.Thread] = []
        self._stop = threading.Event()
        self._minute = -1
        self._node_usage: Dict[str, int] = {}
        self._send_minute = -1
        self._send_usage: Dict[str, int] = {}

    def get_effective_settings(self) -> Dict[str, Any]:
        stored = self.db.get_settings()
        tg_token = stored.get("telegram_bot_token") if "telegram_bot_token" in stored else self.config.telegram_bot_token
        tg_chat = stored.get("telegram_chat_id") if "telegram_chat_id" in stored else self.config.telegram_chat_id
        webhook = stored.get("webhook_url") if "webhook_url" in stored else self.config.webhook_url
        interactive = self.config.telegram_interactive
        interactive_raw = stored.get("telegram_interactive", "").strip().lower()
        if interactive_raw in {"1", "true", "yes", "on"}:
            interactive = True
        elif interactive_raw in {"0", "false", "no", "off"}:
            interactive = False
        cooldown_raw = stored.get("notify_cooldown_seconds")
        try:
            cooldown = int(cooldown_raw) if cooldown_raw is not None else self.config.notify_cooldown_seconds
        except ValueError:
            cooldown = self.config.notify_cooldown_seconds

        return {
            "telegram_bot_token": tg_token or "",
            "telegram_chat_id": tg_chat or "",
            "telegram_interactive": interactive,
            "webhook_url": webhook or "",
            "notify_cooldown_seconds": max(0, cooldown),
        }

    def should_notify(self, event: Dict[str, Any], *, enqueue: bool = False) -> bool:
        if event.get("status") in ("ignored", "resolved") or self._stop.is_set():
            return False
        if event.get("severity") not in {"critical", "high"}:
            return False

        cfg = self.get_effective_settings()
        has_tg = bool(cfg["telegram_bot_token"] and cfg["telegram_chat_id"])
        has_wh = is_http_url(cfg["webhook_url"])
        if not (has_tg or has_wh):
            return False

        cooldown = int(cfg["notify_cooldown_seconds"])
        node_id = str(event.get("node_id") or "")
        rule_id = str(event.get("rule_id") or "")
        if rule_id == "TRAF-701":
            raw = event.get("raw") or {}
            key = (node_id, rule_id, str(raw.get("period_key") or ""), str(raw.get("threshold") or ""))
        else:
            key = (node_id, rule_id, str(event.get("src_ip") or ""))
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
            if key in self._last_sent:
                return False
            if enqueue:
                try:
                    self._q.put_nowait((event, cfg))
                except queue.Full:
                    return False
                if not self._workers:
                    for index in range(NOTIFICATION_WORKERS):
                        worker = threading.Thread(target=self._run, name=f"notifier-{index}", daemon=True)
                        worker.start()
                        self._workers.append(worker)
            self._last_sent[key] = now
            self._last_sent.move_to_end(key)
            if len(self._last_sent) > MAX_COOLDOWN_KEYS:
                self._last_sent.popitem(last=False)
            self._node_usage[node_id] = used + 1
        return True

    def notify_event_async(self, event: Dict[str, Any]) -> None:
        self.should_notify(event, enqueue=True)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                event, cfg = self._q.get(timeout=0.25)
            except queue.Empty:
                continue
            try:
                if self._take_send_slot(str(event.get("node_id") or "")):
                    self._send_all(event, cfg)
            finally:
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

    def _send(self, url: str, payload: Dict[str, Any]) -> str:
        try:
            ok, msg = self.poster(url, payload)
            if ok:
                return "ok"
            return ("failed: " + str(msg).replace(url, "[URL]"))[:MAX_ERROR_LENGTH]
        except Exception as exc:
            return f"error: {type(exc).__name__}"[:MAX_ERROR_LENGTH]

    def _send_all(self, event: Dict[str, Any], cfg: Dict[str, Any]) -> Dict[str, str]:
        results: Dict[str, str] = {}
        text = format_event_text(event)

        if cfg["telegram_bot_token"] and cfg["telegram_chat_id"]:
            tg_url = f"https://api.telegram.org/bot{cfg['telegram_bot_token']}/sendMessage"
            payload = {
                "chat_id": cfg["telegram_chat_id"],
                "text": text[:TELEGRAM_MESSAGE_LIMIT],
                "disable_web_page_preview": True,
            }
            if cfg["telegram_interactive"]:
                markup = build_event_inline_keyboard(event)
                if markup:
                    payload["reply_markup"] = markup
            results["telegram"] = self._send(tg_url, payload)

        if cfg["webhook_url"]:
            url = cfg["webhook_url"]
            results["webhook"] = (
                self._send(url, {"source": "secwatch", "text": text, "event": event})
                if is_http_url(url) else "URL 必须使用 HTTP 或 HTTPS"
            )

        return results

    def send_test(self) -> Dict[str, Any]:
        cfg = self.get_effective_settings()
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
