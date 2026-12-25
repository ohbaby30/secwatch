"""Telegram Bot and generic Webhook notifier with cooldown deduplication."""

from __future__ import annotations

from collections import OrderedDict
from email.utils import parsedate_to_datetime
import hashlib
import http.client
import logging
import ipaddress
import json
import math
import queue
import re
import socket
import ssl
import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

from hub import english, i18n
from hub.config import MAX_NOTIFY_COOLDOWN, HubConfig
from hub.db import Database, OUTBOX_MAX_AGE
from hub.plain_text import render as render_plain_text
from hub.redaction import redact_fields
from hub.rules import HUB_ONLY_RULES, NODE_STATE_RULES, parse_ip

LOG = logging.getLogger(__name__)
RETRY_DELAYS = (10, 60, 300, 1800, 7200, 21600)
NOTIFICATION_QUEUE_SIZE = 128
NOTIFICATION_WORKERS = 2
NOTIFICATIONS_PER_NODE_PER_MINUTE = 12
MAX_COOLDOWN_KEYS = 4096
TELEGRAM_PRIVATE_INTERVAL = 1.0
TELEGRAM_GROUP_INTERVAL = 3.1
MAX_RETRY_AFTER = 5.0
TELEGRAM_MESSAGE_LIMIT = 4000
SYNC_IDLE_SECONDS = 30.0


def whitelist_source_ip(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    addr = parse_ip(value)
    if addr is None:
        return None
    # IPv4-mapped IPv6 loopback and unspecified addresses have the same restrictions.
    effective = addr
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        effective = addr.ipv4_mapped
    return None if effective.is_loopback or effective.is_unspecified else addr


def is_recovery_event(event: dict) -> bool:
    rule_id = str(event.get("rule_id") or "")
    raw = event.get("raw") if isinstance(event.get("raw"), dict) else {}
    return (rule_id in NODE_STATE_RULES and raw.get("recovered") is True) or rule_id == "NET-305"


def build_event_inline_keyboard(event: dict, lang="zh") -> dict | None:
    if is_recovery_event(event):
        return None
    event_id = event.get("id")
    if type(event_id) is not int or event_id <= 0:
        return None
    first_row = [
        {"text": i18n.tr(lang, "✅ 标记已处理"), "callback_data": f"ev:resolve:{event_id}"},
        {"text": i18n.tr(lang, "🔇 忽略"), "callback_data": f"ev:ignore:{event_id}"},
    ]
    second_row = [{"text": i18n.tr(lang, "📋 排查命令"), "callback_data": f"ev:cmd:{event_id}"}]
    if event.get("rule_id") not in HUB_ONLY_RULES and whitelist_source_ip(event.get("src_ip")) is not None:
        second_row.append({"text": i18n.tr(lang, "🛡️ 本规则加白IP"), "callback_data": f"ev:wl_ask:{event_id}"})
    return {"inline_keyboard": [first_row, second_row]}


def review_note(event: dict) -> str:
    """Short review outcome for an alert that was already delivered."""
    if event["status"] == "ignored":
        return "已忽略"
    if event.get("presence_state") == "gone" and not event.get("reviewed_at"):
        return "已恢复"
    return "已处理"


def format_event_text(event: dict, lang="zh") -> str:
    render = english.render if lang == "en" else render_plain_text
    return render(redact_fields(event), recovered=is_recovery_event(event))


def telegram_payload(event, cfg, lang, *, message_id=None):
    editing = message_id is not None
    opened = event.get("status", "open") == "open"
    note = ""
    if editing and not opened:
        note = f"\n\n{i18n.tr(lang, '状态')} · {i18n.tr(lang, review_note(event))}"
    payload = {
        "chat_id": cfg["telegram_chat_id"],
        "text": format_event_text(event, lang)[:TELEGRAM_MESSAGE_LIMIT - len(note)] + note,
        "link_preview_options": {"is_disabled": True},
    }
    markup = build_event_inline_keyboard(event, lang) if opened and cfg["telegram_interactive"] else None
    if editing:
        payload["message_id"] = message_id
    if markup or editing:
        payload["reply_markup"] = markup or {"inline_keyboard": []}
    return payload


def is_http_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.hostname) and port != 0


_DISALLOWED_WEBHOOK_HOSTS = frozenset({
    "localhost", "ip6-localhost", "ip6-loopback", "metadata",
    "metadata.google.internal", "metadata.goog", "instance-data",
    "instance-data.ec2.internal", "metadata.tencentyun.com",
    "metadata.platformequinix.com", "metadata.azure.internal",
})
_DISALLOWED_WEBHOOK_HOST_SUFFIXES = (".localhost", ".metadata.google.internal")
_DISALLOWED_WEBHOOK_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
_DISALLOWED_WEBHOOK_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("fd00:ec2::/32"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
)
_PRIVATE_WEBHOOK_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_disallowed_webhook_host(host: str, *, allow_private: bool = False) -> bool:
    norm = (host or "").strip().rstrip(".").lower()
    if not norm or norm in _DISALLOWED_WEBHOOK_HOSTS or norm.endswith(_DISALLOWED_WEBHOOK_HOST_SUFFIXES):
        return True
    if not allow_private and norm.endswith(_DISALLOWED_WEBHOOK_SUFFIXES):
        return True
    return False


def _is_disallowed_webhook_ip(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private: bool = False,
) -> bool:
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        else:
            if addr.sixtofour is not None and _is_disallowed_webhook_ip(addr.sixtofour, allow_private=allow_private):
                return True
            if addr.teredo is not None:
                if any(_is_disallowed_webhook_ip(part, allow_private=allow_private) for part in addr.teredo):
                    return True
    if (
        addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or any(addr in net for net in _DISALLOWED_WEBHOOK_NETWORKS)
    ):
        return True
    if allow_private:
        if any(addr in net for net in _PRIVATE_WEBHOOK_NETWORKS):
            return False
        return not addr.is_global or addr.is_private or addr.is_reserved
    return not addr.is_global or addr.is_private or addr.is_reserved


def _parse_literal_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = host.strip().strip("[]").split("%", 1)[0]
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        pass
    try:
        return ipaddress.IPv4Address(socket.inet_aton(cleaned))
    except OSError:
        return None


def is_safe_webhook_url(url: str, *, allow_private: bool = False) -> bool:
    """Validate that a webhook URL is HTTP(S) and not targeting disallowed addresses."""
    if not is_http_url(url):
        return False
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").strip().rstrip(".").lower()
    if _is_disallowed_webhook_host(host, allow_private=allow_private):
        return False
    literal = _parse_literal_ip(host)
    if literal is not None and _is_disallowed_webhook_ip(literal, allow_private=allow_private):
        return False
    return True


def _resolve_public_webhook_addrs(host: str, port: int, *, allow_private: bool = False) -> list:
    if _is_disallowed_webhook_host(host, allow_private=allow_private):
        raise OSError("Webhook 目标地址被禁止")
    literal = _parse_literal_ip(host)
    if literal is not None:
        if _is_disallowed_webhook_ip(literal, allow_private=allow_private):
            raise OSError("Webhook 禁止连接被限制的地址")
        return [(socket.AF_INET6 if literal.version == 6 else socket.AF_INET, str(literal), port)]
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise OSError("Webhook 主机名无法解析")
    targets = []
    for family, _socktype, _proto, _canonname, sockaddr in infos:
        ip_str = sockaddr[0]
        addr = parse_ip(ip_str)
        if addr is None or _is_disallowed_webhook_ip(addr, allow_private=allow_private):
            raise OSError("Webhook 解析到被禁止的地址")
        targets.append((family, str(addr), port))
    return targets


def _connect_public_socket(
    host: str, port: int, timeout: float | None, *, allow_private: bool = False,
) -> socket.socket:
    last_err: OSError | None = None
    deadline = time.monotonic() + (5.0 if timeout is None else timeout)
    # Validate every answer before trying a bounded number of allowed addresses.
    for _family, ip_str, target_port in _resolve_public_webhook_addrs(host, port, allow_private=allow_private)[:8]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("Webhook connection deadline exceeded")
        try:
            return socket.create_connection((ip_str, target_port), remaining)
        except OSError as exc:
            last_err = exc
    raise last_err or OSError("Webhook 连接失败")


class _PublicHTTPConnection(http.client.HTTPConnection):
    allow_private: bool = False

    def connect(self) -> None:
        self.sock = _connect_public_socket(self.host, self.port, self.timeout, allow_private=self.allow_private)


class _PublicHTTPSConnection(http.client.HTTPSConnection):
    allow_private: bool = False

    def connect(self) -> None:
        raw_sock = _connect_public_socket(self.host, self.port, self.timeout, allow_private=self.allow_private)
        ctx = self._context if self._context is not None else ssl.create_default_context()
        self.sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)


class _PrivateAllowedHTTPConnection(_PublicHTTPConnection):
    allow_private: bool = True


class _PrivateAllowedHTTPSConnection(_PublicHTTPSConnection):
    allow_private: bool = True


class _PublicHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, *, allow_private: bool = False) -> None:
        super().__init__()
        self._conn_cls = _PrivateAllowedHTTPConnection if allow_private else _PublicHTTPConnection

    def http_open(self, req):
        return self.do_open(self._conn_cls, req)


class _PublicHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, *, allow_private: bool = False) -> None:
        super().__init__()
        self._conn_cls = _PrivateAllowedHTTPSConnection if allow_private else _PublicHTTPSConnection

    def https_open(self, req):
        return self.do_open(self._conn_cls, req, context=self._context)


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


def default_http_post(
    url: str,
    payload: Dict[str, Any],
    timeout: float = 5.0,
    *,
    channel: str = "webhook",
    allow_private: bool = False,
) -> Tuple[bool, str]:
    if not is_http_url(url):
        return False, "URL 必须使用 HTTP 或 HTTPS"
    is_telegram_api = channel == "telegram"
    if not is_telegram_api and not is_safe_webhook_url(url, allow_private=allow_private):
        return False, "Webhook 禁止指向私网、回环或保留地址"
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "SecWatch-Hub/1.0"},
        method="POST",
    )
    handlers = [NoRedirectHandler()]
    if not is_telegram_api:
        handlers.extend([
            urllib.request.ProxyHandler({}),
            _PublicHTTPHandler(allow_private=allow_private),
            _PublicHTTPSHandler(allow_private=allow_private),
        ])
    try:
        with urllib.request.build_opener(*handlers).open(req, timeout=timeout) as resp:
            ok, reply = 200 <= resp.status < 300, f"HTTP {resp.status}"
            if ok and is_telegram_api:
                # The message is already delivered. A lost reply must not trigger a resend.
                try:
                    reply = resp.read(65536).decode("utf-8", "replace")
                except (OSError, http.client.HTTPException):
                    pass
            return ok, reply
    except urllib.error.HTTPError as exc:
        with exc:
            if exc.code == 429:
                raise RateLimited(_retry_after(exc)) from None
            return False, f"HTTP {exc.code}"
    except OSError as exc:
        return False, type(exc).__name__


class Notifier:
    """Persist alert deliveries per recipient. One dispatcher owns each channel."""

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
        # Legacy direct should_notify(enqueue=True) callers only. Hub events use stage().
        self._q = queue.Queue(NOTIFICATION_QUEUE_SIZE)
        self._telegram_lock = threading.Lock()
        self._chat_next: OrderedDict[str, float] = OrderedDict()
        self._last_delivery: Dict[str, Any] = {}
        self._last_event_id = None
        self._workers: list[threading.Thread] = []
        self._stop = stop_event or threading.Event()
        self._wake = {channel: threading.Event() for channel in ("telegram", "webhook")}
        self._dispatchers: list[threading.Thread] = []
        self._minute = -1
        self._node_usage: Dict[str, int] = {}
        self._send_minute = -1
        self._send_usage: Dict[str, int] = {}
        self._sync_after = 0.0

    def get_effective_settings(self, *, include_version: bool = False) -> Dict[str, Any]:
        with self.db.active(self._stop) as active:
            if not active:
                raise RuntimeError("Notifier is stopping")
            stored = self.db.get_settings()

        def enabled(key, default=False):
            value = stored.get(key, "").strip().lower()
            if value in {"1", "true", "yes", "on"}:
                return True
            if value in {"0", "false", "no", "off"}:
                return False
            return getattr(self.config, key, default)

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
            "notify_cooldown_seconds": min(max(0, cooldown), MAX_NOTIFY_COOLDOWN),
            "notify_recovery": enabled("notify_recovery", True),
        }
        if include_version:
            result["version"] = int(stored.get("notification_settings_version", 0))
        return result

    def get_last_delivery(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._last_delivery)

    @staticmethod
    def cooldown_key(event: dict) -> tuple:
        node_id = str(event.get("node_id") or "")
        rule_id = str(event.get("rule_id") or "")
        raw = event.get("raw")
        if not isinstance(raw, dict):
            raw = {}
        if rule_id == "TRAF-701":
            key = (node_id, rule_id, str(raw.get("period_key") or ""), str(raw.get("threshold") or ""))
        elif rule_id == "TRAF-702":
            key = (node_id, rule_id, str(raw.get("day_key") or ""), str(raw.get("threshold_gb") or ""))
        elif rule_id == "HUB-900" and raw.get("via_recovery") is True:
            key = (node_id, rule_id, "recovery", event.get("id"))
        elif rule_id == "HUB-901":
            key = (node_id, rule_id, raw.get("scope", "ip"), event.get("src_ip", ""))
        elif rule_id == "RES-715":  # Health and temperature of one disk alert separately.
            key = (node_id, rule_id, str(raw.get("check") or ""), raw.get("recovered") is True,
                   str(event.get("target") or ""), str(event.get("severity") or ""))
        elif rule_id == "SSH-102":
            key = (node_id, rule_id, str(event.get("src_ip") or ""), str(event.get("severity") or ""))
        elif is_recovery_event(event):
            if rule_id == "NODE-902":
                key = (node_id, "NODE-902", "recovered")
            elif rule_id in NODE_STATE_RULES:
                key = (node_id, rule_id, "recovered", str(event.get("target") or ""))
            else:
                key = (node_id, "NET-305", "recovered", str(event.get("target") or ""))
        elif rule_id == "DOCK-502" or rule_id in NODE_STATE_RULES and rule_id != "NODE-902":
            key = (node_id, rule_id, str(event.get("target") or ""), str(event.get("severity") or ""))
        elif event.get("reappeared"):
            key = (node_id, rule_id, event["id"])
        elif rule_id in {"PROC-301", "PROC-302", "FIM-201", "DOCK-501", "NET-304"} or raw.get("target_gone_at_ingest") is True:
            key = (node_id, rule_id, str(event.get("src_ip") or ""), str(event.get("finding_key") or event.get("target") or ""))
        elif rule_id in {"PRIV-103", "ACCT-104"}:
            key = (node_id, rule_id, str(event.get("src_ip") or ""), str(event.get("target") or ""))
            if rule_id == "PRIV-103":
                key += (str(raw.get("outcome") or ""),)
        else:
            key = (node_id, rule_id, str(event.get("src_ip") or ""))
        return key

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
        has_wh = is_safe_webhook_url(cfg["webhook_url"], allow_private=self.config.allow_private_webhook)
        if not (has_tg or has_wh):
            return False

        cooldown = int(cfg["notify_cooldown_seconds"])
        node_id = str(event.get("node_id") or "")
        key = (cfg["version"], *self.cooldown_key(event))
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

    @staticmethod
    def _destination(cfg: dict, channel: str) -> str:
        # Bind to the effective recipient, not unrelated changes to the other channel.
        parts = ([cfg["telegram_bot_token"], cfg["telegram_chat_id"]] if channel == "telegram"
                 else [cfg["webhook_url"]])
        return hashlib.sha256(json.dumps([channel, *parts]).encode()).hexdigest()

    def telegram_destination(self) -> str:
        return self._destination(self.get_effective_settings(), "telegram")

    def stage(self, event: dict) -> None:
        """Enqueue eligible channels inside the transaction that owns the event."""
        recovery = is_recovery_event(event)
        if not recovery and (event.get("status") != "open" or event["severity"] not in ("critical", "high")):
            return
        cfg = self.get_effective_settings(include_version=True)
        if recovery and not cfg.get("notify_recovery", True):
            return
        raw = event.get("raw") if isinstance(event.get("raw"), dict) else {}
        source_event_id = raw.get("source_event_id")
        for channel, enabled in (("telegram", cfg["telegram_bot_token"] and cfg["telegram_chat_id"]),
                                 ("webhook", is_safe_webhook_url(cfg["webhook_url"], allow_private=self.config.allow_private_webhook))):
            if enabled:
                destination = self._destination(cfg, channel)
                if recovery and not self.db.has_sent_outage_delivery(
                    channel=channel,
                    destination=destination,
                    rule_id=str(event.get("rule_id") or ""),
                    node_id=str(event.get("node_id") or ""),
                    target=str(event.get("target") or ""),
                    source_event_id=source_event_id,
                ):
                    continue
                key = hashlib.sha256(json.dumps([destination, self.cooldown_key(event)]).encode()).hexdigest()
                self.db.enqueue_delivery(redact_fields(event), channel, destination, key, cfg["notify_cooldown_seconds"])

    def start(self) -> None:
        with self._lock:
            if self._dispatchers or self._stop.is_set():
                return
            for channel in self._wake:
                worker = threading.Thread(target=self._dispatch, args=(channel,),
                                          name=f"outbox-{channel}", daemon=True)
                worker.start()
                self._dispatchers.append(worker)

    def notify_event_async(self, event: Dict[str, Any]) -> None:
        # Notification hints may be lost; the committed tasks are authoritative.
        for wake in self._wake.values():
            wake.set()

    def request_sync(self) -> None:
        """Ask the Telegram dispatcher to refresh messages after a review change."""
        self._sync_after = 0.0
        self._wake["telegram"].set()

    def _dispatch(self, channel: str) -> None:
        wake = self._wake[channel]
        while not self._stop.is_set():
            wake.clear()
            try:
                # New alerts always go first. Edits share the same per-chat rate limit.
                if self.dispatch_one(channel) or channel == "telegram" and self.sync_one():
                    continue
            except Exception as exc:
                LOG.error("Outbox %s worker failed (%s)", channel, type(exc).__name__)
            wake.wait(1.0)

    def dispatch_one(self, channel: str) -> bool:
        now = int(time.time())
        with self.db.active(self._stop) as active:
            if not active:
                return False
            task = self.db.claim_delivery(channel, now)
            if not task:
                return False
            cfg = self.get_effective_settings(include_version=True)
            if task["destination"] != self._destination(cfg, channel):
                self.db.finish_delivery(task, "cancelled", now, False)
                LOG.warning("Outbox %s task %d cancelled after settings change", channel, task["id"])
                return True
            if now - task["created_at"] >= OUTBOX_MAX_AGE:
                self.db.finish_delivery(task, "expired", now, False)
                LOG.error("Outbox %s task %d expired", channel, task["id"])
                return True
            event = json.loads(task["payload"])
            if self._source_event_recovered(task, event):
                self.db.finish_delivery(task, "cancelled", now, False)
                LOG.warning("Outbox %s task %d cancelled after source event recovered", channel, task["id"])
                return True
            if not self._take_send_slot(channel + ":" + event["node_id"]):
                self.db.finish_delivery(task, "pending", now + 15, False)
                return True

        # No database lock or transaction is held during network I/O.
        cfg["webhook_url" if channel == "telegram" else "telegram_bot_token"] = ""
        result = self._send_all(event, cfg).get(channel)
        with self.db.active(self._stop) as active:
            if not active:
                return False
            now = int(time.time())
            if result == "ok":
                self.db.finish_delivery(task, "sent", now, True)
            elif result is None:
                # Settings changed during dispatch. Re-check this recipient on the next claim.
                self.db.finish_delivery(task, "pending", now + 1, False)
            elif task["attempts"] >= len(RETRY_DELAYS):
                self.db.finish_delivery(task, "failed", now, True)
                LOG.error("Outbox %s task %d exhausted retries", channel, task["id"])
            else:
                delay = RETRY_DELAYS[task["attempts"]]
                self.db.finish_delivery(task, "pending", now + delay, True)
                LOG.warning("Outbox %s task %d retry in %ds", channel, task["id"], delay)
        return True

    def sync_one(self) -> bool:
        """Edit one delivered message whose shown status differs from the event."""
        started = time.monotonic()
        if started < self._sync_after:
            return False
        self._sync_after = started + SYNC_IDLE_SECONDS
        now = int(time.time())
        with self.db.active(self._stop) as active:
            if not active:
                return False
            cfg = self.get_effective_settings(include_version=True)
            if not (cfg["telegram_bot_token"] and cfg["telegram_chat_id"]):
                return False
            destination = self._destination(cfg, "telegram")
            item = self.db.next_telegram_sync(destination, now)
            event = self.db.get_event(item["event_id"]) if item else None
        if event is None:
            return False

        status = event["status"]
        token = urllib.parse.quote(cfg["telegram_bot_token"], safe=":")
        result = self._send_telegram(
            cfg, f"https://api.telegram.org/bot{token}/editMessageText",
            lambda lang: telegram_payload(event, cfg, lang, message_id=item["message_id"]),
        )
        self._sync_after = 0.0
        if result == "discarded":
            return False
        attempts = item["attempts"]
        # HTTP 400 means unchanged, deleted or no longer editable. Retrying cannot help.
        done = result in ("ok", "failed: HTTP 400") or attempts >= len(RETRY_DELAYS)
        with self.db.active(self._stop) as active:
            if active:
                self.db.finish_telegram_sync(
                    destination, item["message_id"], item["shown_status"], status if done else None,
                    0 if done else int(time.time()) + RETRY_DELAYS[attempts],
                )
        return True

    def _remember_message(self, cfg: dict, event: dict, reply: Any) -> None:
        event_id = event.get("id")
        if type(event_id) is not int or is_recovery_event(event):
            return
        try:
            message_id = json.loads(reply)["result"]["message_id"]
        except (TypeError, ValueError, KeyError, RecursionError):
            return
        if type(message_id) is not int or message_id <= 0:
            return
        try:
            with self.db.active(self._stop) as active:
                if active:
                    self.db.record_telegram_message(
                        self._destination(cfg, "telegram"), message_id, event_id, str(event.get("status") or "open"),
                    )
        except Exception as exc:
            # Already delivered: report success so the alert is not sent twice.
            LOG.warning("Telegram message reference was not saved (%s)", type(exc).__name__)

    def _source_event_recovered(self, task: dict, event: dict) -> bool:
        # Only node-state snapshots are cancelled after recovery; other rules keep their semantics.
        if event.get("rule_id") not in NODE_STATE_RULES or is_recovery_event(event):
            return False
        current = self.db.get_event(int(task["event_id"]))
        if current is None:
            return False
        return current.get("rule_id") in NODE_STATE_RULES and current.get("presence_state") == "gone"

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
            except Exception as exc:
                LOG.error("Notification worker failed (%s)", type(exc).__name__)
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
            workers = self._workers + self._dispatchers
        for wake in self._wake.values():
            wake.set()
        for worker in workers:
            worker.join(timeout=0.3)

    def _is_current(self, cfg: dict) -> bool:
        if "version" not in cfg:
            return not self._stop.is_set()
        try:
            return self.get_effective_settings(include_version=True)["version"] == cfg["version"]
        except RuntimeError:
            return False

    def _send(self, url: str, payload: Dict[str, Any], *, channel: str = "webhook", on_ok=None) -> str:
        try:
            if self.poster is default_http_post:
                ok, msg = self.poster(
                    url, payload, channel=channel, allow_private=self.config.allow_private_webhook,
                )
            else:
                ok, msg = self.poster(url, payload)
            if ok:
                if on_ok:
                    on_ok(msg)
                return "ok"
            return f"failed: {msg}" if isinstance(msg, str) and re.fullmatch(r"HTTP [1-5][0-9]{2}", msg) else "failed"
        except RateLimited:
            raise
        except Exception as exc:
            LOG.warning("Notification transport failed (%s)", type(exc).__name__)
            return "failed"

    def language(self):
        with self.db.active(self._stop) as active:
            return (self.db.ui_language() or "zh") if active else "zh"

    def _send_telegram(self, cfg, url, build_payload, on_ok=None) -> str:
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
                    return self._send(url, build_payload(self.language()), channel="telegram", on_ok=on_ok)
                except RateLimited as exc:
                    self._chat_next[chat] = max(self._chat_next[chat], time.monotonic() + exc.retry_after)
                    if attempt or exc.retry_after > MAX_RETRY_AFTER:
                        return "failed: HTTP 429"
        return "failed: HTTP 429"

    def _send_all(self, event: Dict[str, Any], cfg: Dict[str, Any]) -> Dict[str, str]:
        results: Dict[str, str] = {}
        event = redact_fields(event)

        if cfg["telegram_bot_token"] and cfg["telegram_chat_id"] and self._is_current(cfg):
            token = urllib.parse.quote(cfg["telegram_bot_token"], safe=":")
            tg_url = f"https://api.telegram.org/bot{token}/sendMessage"
            results["telegram"] = self._send_telegram(
                cfg, tg_url, lambda lang: telegram_payload(event, cfg, lang),
                lambda reply: self._remember_message(cfg, event, reply))

        if cfg["webhook_url"] and self._is_current(cfg):
            url = cfg["webhook_url"]
            lang = self.language()
            event.update(i18n.resolution(event, lang))
            if event.get("geo"):
                event["geo"] = i18n.localize_geo(event["geo"], lang)
            text = format_event_text(event, lang)
            try:
                results["webhook"] = (
                    self._send(url, {"source": "secwatch", "lang": lang, "text": text, "event": event})
                    if is_safe_webhook_url(url, allow_private=self.config.allow_private_webhook)
                    else "failed: webhook URL disallowed"
                )
            except RateLimited:
                results["webhook"] = "failed: HTTP 429"

        delivered = {channel: status for channel, status in results.items() if status != "discarded"}
        if delivered:
            with self._lock:
                event_id = event.get("id")
                channels = delivered
                if event_id and event_id == self._last_event_id:
                    channels = {**self._last_delivery["channels"], **delivered}
                self._last_event_id = event_id
                self._last_delivery = {"at": int(time.time()), "channels": channels}
        return delivered

    def send_notice(self, text: str | Callable[[str], str]) -> bool:
        """Send one maintenance notice to Telegram. It has no event and no buttons."""
        cfg = self.get_effective_settings(include_version=True)
        if not (cfg["telegram_bot_token"] and cfg["telegram_chat_id"]):
            return False
        token = urllib.parse.quote(cfg["telegram_bot_token"], safe=":")
        return self._send_telegram(cfg, f"https://api.telegram.org/bot{token}/sendMessage", lambda lang: {
            "chat_id": cfg["telegram_chat_id"], "text": text(lang) if callable(text) else text,
            "link_preview_options": {"is_disabled": True},
        }) == "ok"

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
