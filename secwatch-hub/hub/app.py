"""Main HTTP server, REST API, SSE broadcaster, and background tasks for SecWatch Hub."""

from __future__ import annotations

import gzip
import hashlib
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import logging
import math
import os
import queue
import re
import secrets
import selectors
import signal
import socket
import sqlite3
import stat
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.parse
import zlib

from hub import transfer, guests, i18n

from hub.auth import (
    RECOVERY_SESSION_TTL_SECONDS,
    attempt_login,
    build_otpauth_uri,
    check_login_rate_limit,
    ensure_initial_admin,
    generate_agent_token,
    generate_recovery_codes,
    generate_totp_secret,
    hash_password,
    match_totp_step,
    sha256_hex,
    verify_password,
    record_auth_failure,
)
from hub.config import HUB_VERSION, MAX_NOTIFY_COOLDOWN, TELEGRAM_TOKEN_PATTERN, HubConfig, load_config, parse_telegram_user_ids
from hub import node_alerts
from hub.collector_health import RULES as COLLECTOR_RULES
from hub.db import TOTP_SETUP_TTL, Database, finding_key
from hub.geoip import GeoIPWorker
from hub.notifier import Notifier, is_safe_webhook_url
from hub.qrcode_svg import make_qr_svg
from hub.redaction import redact_fields, redact_node_secret
from hub.rules import (
    AUTO_RESOLVED_PERIMETER_RULES,
    HUB_ONLY_RULES,
    MAX_SAFE_INTEGER,
    VALID_STATUSES,
    apply_whitelist,
    can_whitelist_source,
    is_valid_listening_port,
    is_valid_metric,
    normalize_raid,
    normalize_smart,
    is_valid_service_client,
    normalize_event,
    parse_ip,
    web_probe_succeeded,
)
from hub.telegram_bot import TelegramBotWorker


STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
STATIC_INDEX_PATH = os.path.join(STATIC_DIR, "index.html")
STATIC_AGENT_PATH = os.path.join(STATIC_DIR, "secwatch_agent.py")
STATIC_UPDATER_PATH = os.path.join(STATIC_DIR, "secwatch-update")
STATIC_INSTALLER_PATH = os.path.join(STATIC_DIR, "install-agent.sh")
STATIC_SERVICE_TMPL_PATH = os.path.join(STATIC_DIR, "secwatch-agent.service.tmpl")
STATIC_RELEASE_PATH = os.path.join(STATIC_DIR, "agent-release.json")
STATIC_FAVICON_ICO_PATH = os.path.join(STATIC_DIR, "favicon.ico")
STATIC_FAVICON_PNG_PATH = os.path.join(STATIC_DIR, "favicon.png")
STATIC_FAVICON_SVG_PATH = os.path.join(STATIC_DIR, "favicon.svg")
STATIC_APPLE_TOUCH_ICON_PATH = os.path.join(STATIC_DIR, "apple-touch-icon.png")
STATIC_ICON_ROUTES = {
    "/favicon.ico": (STATIC_FAVICON_ICO_PATH, "image/x-icon"),
    "/favicon.png": (STATIC_FAVICON_PNG_PATH, "image/png"),
    "/favicon.svg": (STATIC_FAVICON_SVG_PATH, "image/svg+xml"),
    "/apple-touch-icon.png": (STATIC_APPLE_TOUCH_ICON_PATH, "image/png"),
    "/apple-touch-icon-precomposed.png": (STATIC_APPLE_TOUCH_ICON_PATH, "image/png"),
}
SESSION_COOKIE_NAME = "secwatch_sid"
NODE_ID = r"(node-[0-9a-f]{8})"
MAX_SQLITE_ID = 2**63 - 1
MAX_SINCE_HOURS = 8760
BACKLOG_ALERTS = 100
BACKLOG_DB_BYTES = 500 * 1024**2
BACKLOG_NOTICE_SECONDS = 7 * 86400
# A login is critical when its source failed this often on other nodes within the window.
CROSS_NODE_SECONDS = 86400
CROSS_NODE_FAILS = 10
LOG = logging.getLogger(__name__)
HTTP_HEADER_SECONDS = 10.0
HTTP_BODY_SECONDS = 10.0
INGEST_BODY_SECONDS = 120.0
MAX_HTTP_CONNECTIONS = 64
MAX_PENDING_HEADERS = 32
MAX_HEADER_PARSERS = 8
MAX_QUEUED_REQUESTS = 32
REQUEST_QUEUE_SECONDS = 2.0
REQUEST_QUEUE_POLL = 0.005
MAX_SHARED_REQUESTS = 42
MAX_HEADER_BYTES = 64 * 1024
MAX_UNAUTHENTICATED = 8
MAX_GUEST_REQUESTS = 16
MAX_GUEST_STREAMS = 10
MAX_STREAMS_PER_GUEST = 3
INGEST_RESERVED = 5
HEALTH_RESERVED = 1
HEADER_END = re.compile(rb"\r?\n\r?\n")
HEALTH_REQUEST_LINE = re.compile(rb"GET /healthz(?:\?[^ \r\n]*)? HTTP/1\.[01]\r?\n")
SSE_WRITE_TIMEOUT = 5.0
SSE_SESSION_CHECK_INTERVAL = 1.0
SSE_PING_INTERVAL = 10.0
_REUSABLE_READ_PATHS = frozenset({
    "/api/auth/me",
    "/api/rules",
    "/api/dashboard/summary",
    "/api/events",
    "/api/nodes",
})
LOCAL_PROXY_NETWORKS = tuple(
    ipaddress.ip_network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)


def _match_row_id(path: str, prefix: str) -> Optional[int]:
    match = re.fullmatch(prefix + r"/([1-9][0-9]{0,18})", path)
    return int(match[1]) if match and int(match[1]) <= MAX_SQLITE_ID else None


def _etag_matches(if_none_match: str, etag: str) -> bool:
    """RFC 9110 weak comparison for If-None-Match (compatible with proxy W/ weakening)."""
    if not if_none_match:
        return False
    target = etag[2:] if etag.startswith("W/") else etag
    for raw_tag in if_none_match.split(","):
        tag = raw_tag.strip()
        if tag == "*":
            return True
        if tag.startswith("W/"):
            tag = tag[2:]
        if tag == target:
            return True
    return False


def _read_static_asset(path: str) -> bytes:
    if os.path.islink(os.path.dirname(path)):
        raise OSError("Symbolic link in static asset path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as asset:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("Static asset is not a regular file")
        return asset.read()


def _reject_json_constant(raw: str) -> None:
    raise ValueError(f"Non-finite JSON number: {raw}")


def _parse_json_float(raw: str) -> float:
    number = float(raw)
    if not math.isfinite(number):
        _reject_json_constant(raw)
    return number


class SessionExpired(Exception):
    pass


class SSEBroker:
    """Thread-safe Server-Sent Events fan-out broker."""

    def __init__(self, max_clients: int = 32) -> None:
        self.max_clients = max_clients
        self._lock = threading.Lock()
        self._clients: List["queue.Queue[str]"] = []

    def subscribe(self, compact=False, *, guest_name=None) -> Optional["queue.Queue[str]"]:
        q: "queue.Queue[str]" = queue.Queue(maxsize=128)
        q.guest_name = guest_name
        q.compact = compact
        q.next_heartbeat = 0.0
        with self._lock:
            if len(self._clients) >= self.max_clients:
                return None
            if guest_name is not None:
                names = [client.guest_name for client in self._clients if client.guest_name is not None]
                if len(names) >= MAX_GUEST_STREAMS or names.count(guest_name) >= MAX_STREAMS_PER_GUEST:
                    return None
            self._clients.append(q)
            return q

    def unsubscribe(self, q: "queue.Queue[str]") -> None:
        with self._lock:
            if q in self._clients:
                self._clients.remove(q)

    def publish(self, event_name: str, payload: Dict[str, Any]) -> None:
        msg = f"event: {event_name}\ndata: {json.dumps(payload, allow_nan=False)}\n\n"
        with self._lock:
            clients = list(self._clients)
        short = msg
        regular = event_name == "heartbeat" and "ingested" in payload
        if regular:
            short = "event: heartbeat\ndata: {}\n\n"
        elif event_name == "event":
            notice = {k: payload[k] for k in ("notify", "severity", "status", "title",
                      "node_name", "node_id", "src_ip", "summary") if k in payload} if payload.get("notify") else {}
            short = "event: event\ndata: " + transfer.encode(notice).decode() + "\n\n"
        for q in clients:
            if q.compact and regular:
                with self._lock:
                    now = time.monotonic()
                    if now < q.next_heartbeat:
                        continue
                    q.next_heartbeat = now + 15
            wire = short if q.compact else msg
            try:
                q.put_nowait(wire)
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait(wire)
                except Exception:
                    pass


class HubRuntime:
    """Holds shared Hub services and background maintenance threads."""

    def __init__(self, config: Optional[HubConfig] = None) -> None:
        self.config = config or load_config()
        self.db = Database(self.config.db_path)
        self.db.offline_seconds = self.config.offline_seconds
        self.initial_password_path = None
        try:
            with self.db.tx(immediate=True):
                password = ensure_initial_admin(self.db, self.config)
                if password:
                    path = self.config.db_path + ".initial-password"
                    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                    with os.fdopen(os.open(path, flags, 0o600), "w", encoding="ascii") as fh:
                        fh.write(password + "\n")
                        fh.flush()
                        os.fsync(fh.fileno())
                    self.initial_password_path = path
        except Exception:
            self.db.close()
            raise
        self._stop = threading.Event()
        self.geoip = GeoIPWorker(self.db, self.config, stop_event=self._stop)
        self.notifier = Notifier(self.db, self.config, stop_event=self._stop)
        self.dashboard_bases = transfer.Baselines()
        self.report_bases = transfer.Baselines()
        self.sse = SSEBroker(max_clients=self.config.max_sse_clients)
        self.telegram_bot = TelegramBotWorker(self.db, self.config, self.notifier, self.sse, stop_event=self._stop)
        self._ingest_lock = threading.Lock()
        self.sensitive_slots = threading.BoundedSemaphore(2)
        self._ingest_window = -1
        self._ingest_usage: Dict[str, Tuple[int, int]] = {}
        self._bg_threads: List[threading.Thread] = []
        self._worker_errors = set()
        self.server = None
        with open(STATIC_INDEX_PATH, "r", encoding="utf-8") as fh:
            self.index_html_bytes = fh.read().encode("utf-8")
        en_html_bytes = self.index_html_bytes.replace(b'<html lang="zh-CN"', b'<html lang="en"', 1)
        self.index_variants: Dict[Tuple[str, bool], Tuple[bytes, str]] = {}
        for lang_code, raw_html in (("zh", self.index_html_bytes), ("en", en_html_bytes)):
            gz_html = gzip.compress(raw_html, compresslevel=9, mtime=0)
            for compressed, payload in ((False, raw_html), (True, gz_html)):
                etag = f'"{hashlib.sha256(payload).hexdigest()[:16]}"'
                self.index_variants[(lang_code, compressed)] = (payload, etag)
        self.latest_agent_version = get_latest_agent_version()
        self.rules_variants: Dict[Tuple[str, bool], Tuple[bytes, str]] = {}
        for lang_code in i18n.LANGUAGES:
            raw_rules = json.dumps({"rules": i18n.catalog(lang_code)}, allow_nan=False).encode("utf-8")
            gz_rules = gzip.compress(raw_rules, compresslevel=9, mtime=0)
            for compressed, payload in ((False, raw_rules), (True, gz_rules)):
                etag_src = f"{HUB_VERSION}:{lang_code}:{'gz' if compressed else 'raw'}:".encode("ascii") + payload
                etag = f'"{hashlib.sha256(etag_src).hexdigest()[:16]}"'
                self.rules_variants[(lang_code, compressed)] = (payload, etag)
        icon_cache: Dict[str, Optional[bytes]] = {}
        self.icon_assets: Dict[str, Tuple[bytes, str]] = {}
        for route, (asset_path, content_type) in STATIC_ICON_ROUTES.items():
            if asset_path not in icon_cache:
                try:
                    icon_cache[asset_path] = _read_static_asset(asset_path)
                except OSError:
                    LOG.warning("Could not load static icon %s", os.path.basename(asset_path))
                    icon_cache[asset_path] = None
            asset = icon_cache[asset_path]
            if asset is not None:
                self.icon_assets[route] = (asset, content_type)

    def reserve_ingest_budget(self, node_id: str, *, requests: int = 0, events: int = 0) -> int:
        """Charge the current minute; return seconds until reset when over budget."""
        with self._ingest_lock:
            minute, elapsed = divmod(int(time.monotonic()), 60)
            if minute != self._ingest_window:
                self._ingest_usage.clear()
                self._ingest_window = minute
            used_requests, used_events = self._ingest_usage.get(node_id, (0, 0))
            total_requests, total_events = used_requests + requests, used_events + events
            if (
                total_requests > self.config.ingest_requests_per_minute
                or total_events > self.config.ingest_events_per_minute
            ):
                return 60 - elapsed
            self._ingest_usage[node_id] = (total_requests, total_events)
            return 0

    def healthy(self) -> bool:
        if self._stop.is_set() or not self.db.healthy():
            return False
        workers = self._bg_threads + self.notifier._dispatchers
        workers += [t for t in (self.geoip._thread, self.telegram_bot._thread) if t is not None]
        return all(worker.is_alive() for worker in workers) and not self._worker_errors

    def publish_event(self, event, notify):
        alert = bool(notify and event.get("status") == "open" and event.get("severity") in ("critical", "high"))
        if event.get("rule_id"):
            event = i18n.broadcast(event, self.db.ui_language())
        self.sse.publish("event", {**event, "notify": alert})

    def start_background(self) -> None:
        self.notifier.start()
        self.geoip.start()
        self.telegram_bot.start()
        t_offline = threading.Thread(target=self._offline_loop, name="offline-watchdog", daemon=True)
        t_cleanup = threading.Thread(target=self._cleanup_loop, name="retention-cleanup", daemon=True)
        t_offline.start()
        t_cleanup.start()
        self._bg_threads.extend([t_offline, t_cleanup])

    def stop(self) -> None:
        self._stop.set()
        if self.server is not None:
            self.server.stop_requests()
        self.telegram_bot.stop()
        self.geoip.stop()
        self.notifier.stop()
        for thread in self._bg_threads:
            thread.join()
        self.db.close()

    def check_offline_nodes_once(self) -> List[Dict[str, Any]]:
        with self.db.active(self._stop) as active:
            if not active:
                return []
            with self.db.tx(immediate=True):
                events = self.db.record_offline_alerts(self.config.offline_seconds)
                for event in events:
                    self.notifier.stage(event)
        for event in events:
            self.publish_event(event, True)
            self.notifier.notify_event_async(event)
        if events:
            self.sse.publish("node_update", {"offline": [ev["node_id"] for ev in events]})
        return events

    def _offline_loop(self) -> None:
        while not self._stop.wait(30.0):
            try:
                self.check_offline_nodes_once()
                self._worker_errors.discard("offline")
            except Exception as exc:
                self._worker_errors.add("offline")
                LOG.error("Offline watchdog failed (%s)", type(exc).__name__)

    def backlog(self) -> Optional[Dict[str, int]]:
        """Return cleanup advice only when a limit is reached."""
        days = self.config.retention_high_days
        stale, size = self.db.backlog(int(time.time()) - days * 86400)
        if stale < BACKLOG_ALERTS and size < BACKLOG_DB_BYTES:
            return None
        return {"stale": stale, "days": days, "db_mb": size // 1024**2 if size >= BACKLOG_DB_BYTES else 0}

    def check_backlog_once(self) -> bool:
        now = int(time.time())
        with self.db.active(self._stop) as active:
            if not active:
                return False
            info = self.backlog()
            last = int(self.db.get_settings().get("backlog_notified_at", 0))
        if not info or now - last < BACKLOG_NOTICE_SECONDS:
            return False
        if not self.notifier.send_notice(lambda lang: i18n.backlog(info, lang)):
            return False
        with self.db.active(self._stop) as active:
            if active:
                self.db.set_settings({"backlog_notified_at": str(now)})
        return True

    def _cleanup_loop(self) -> None:
        while not self._stop.wait(3600.0):
            try:
                self.db.cleanup_expired(
                    high_days=self.config.retention_high_days,
                    medium_days=self.config.retention_medium_days,
                    info_days=self.config.retention_info_days,
                    stop_event=self._stop,
                )
                self.check_backlog_once()
                self._worker_errors.discard("cleanup")
            except Exception as exc:
                self._worker_errors.add("cleanup")
                LOG.error("Retention cleanup failed (%s)", type(exc).__name__)

    def store_hub_event(self, **fields) -> dict:
        with self.db.tx(immediate=True):
            event = self.db.insert_event(**fields)
            self.notifier.stage(event)
        return event

    def emit_hub_lockout_event(self, ip: str, failures: int, scope: str = "ip") -> None:
        titles = {
            "ip": "来源 IP 登录受限",
            "username": "账号验证暂时受限",
            "global": "已启动全局登录保护",
            "recovery_rebind": "恢复重绑密码验证受限",
        }
        target = {
            "ip": "该来源 IP",
            "username": "同一账号",
            "global": "看板全局",
            "recovery_rebind": "恢复重绑流程",
        }[scope]
        with self.db.tx(immediate=True):
            ev = self.store_hub_event(
                node_id="hub", node_name="SecWatch Hub", rule_id="HUB-901", ts=int(time.time()),
                severity="high", category="hub", title=titles[scope],
                summary=f"{target}累计验证失败 {failures} 次，{titles[scope]}。",
                src_ip=ip if scope == "ip" else "", target="/api/auth/login",
                count=failures, status="open", whitelisted=0, raw={"scope": scope, "failures": failures},
            )
            self.db.after_commit(lambda: self._publish_lockout(ev))

    def _publish_lockout(self, ev: dict) -> None:
        if ev["src_ip"]:
            self.geoip.enqueue(ev["src_ip"])
        self.publish_event(ev, True)
        self.notifier.notify_event_async(ev)


def get_latest_agent_version() -> str:
    """Read AGENT_VERSION from hosted secwatch_agent.py (or fall back to HUB_VERSION)."""
    try:
        head = _read_static_asset(STATIC_AGENT_PATH)[:2048].decode("utf-8", errors="ignore")
    except OSError:
        return HUB_VERSION
    match = re.search(r'^AGENT_VERSION\s*=\s*["\']([^"\']+)["\']', head, re.MULTILINE)
    return match[1].strip() if match else HUB_VERSION


def _visitor_service(name, lang="zh"):
    return i18n.tr(lang, "未知服务") if re.fullmatch(r"port-[0-9]+", name or "") else name


def _public_node(node):
    """Reduce the internal snapshot to service labels before any browser response."""
    markers = {"ssh", "fim", "proc", "network", "docker", "frp", "firewall", "web", "service"}
    watched = {c.lower() for c in node.pop("collectors", [])} - markers
    listeners = node.pop("listening_ports", [])
    names = {(lp.get("process") or "").lower() for lp in listeners
             if isinstance(lp.get("process"), str) and lp.get("proto") in ("tcp", "udp")
             and type(lp.get("port")) is int and 0 < lp["port"] <= 65535}
    labels = [{"name": name, "docker": False} for name in sorted(watched & names)]
    partial = "docker:incomplete-scan" in watched
    for tag in sorted(watched - {"docker:incomplete-scan"}):
        if tag.startswith("docker:") and tag[7:]:
            labels.append({"name": tag[7:], "docker": True})
    node["monitored_services"] = labels
    node["bridge_partial"] = partial
    clients = node.pop("service_clients", [])
    node["visitor_count"] = len({(_visitor_service(c.get("service")), c["ip"]) for c in clients})
    return node


def _public_visitors(visitors, lang="zh"):
    grouped = {}
    for row in visitors:
        service = _visitor_service(row["service"], lang)
        key = (row["node_id"], row["ip"], service)
        if key in grouped:
            grouped[key]["connections"] += row["connections"]
        else:
            item = {k: row[k] for k in ("node_id", "node_seq", "node_name", "ip", "connections", "geo")}
            grouped[key] = dict(item, service=service)
    return sorted(grouped.values(), key=lambda item: (-item["connections"], item["node_seq"]))


def _annotate_nodes_version(nodes: List[Dict[str, Any]], latest_ver: str) -> List[Dict[str, Any]]:
    for n in nodes:
        ver = str(n.get("agent_version") or "")
        n["needs_update"] = (ver != latest_ver)
        _public_node(n)
    return nodes


def make_handler(runtime: HubRuntime):
    """Create HTTP handler class bound to HubRuntime."""

    class SecWatchHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        guest = None
        _admitted_token_hash: Optional[str] = None
        _admitted_user: Optional[Dict[str, Any]] = None
        _body_length = 0
        _body_seconds = HTTP_BODY_SECONDS

        def handle(self) -> None:
            # One request per connection keeps admission tied to the authenticated route.
            try:
                self.handle_one_request()
            except SessionExpired:
                try:
                    self._send_json(401, {"error": "会话已过期，请重新登录"})
                except OSError:
                    self.close_connection = True
            except OSError:
                self.close_connection = True

        def log_message(self, format: str, *args: Any) -> None:
            # Keep stdout clean in tests; errors can be traced via stderr if needed
            return

        def parse_request(self) -> bool:
            self._body_length = 0
            self._body_seconds = HTTP_BODY_SECONDS
            self._admitted_token_hash = None
            self._admitted_user = None
            if not super().parse_request():
                return False
            raw_target = self.requestline.split()[1]
            if raw_target.startswith("//") or "#" in raw_target:
                self._route_not_found()
                return False
            self.close_connection = True
            if not self._validate_body_length() or not self._admit_request():
                return False
            if self.headers.get("Expect", "").lower() == "100-continue" and self.request_version >= "HTTP/1.1":
                super().handle_expect_100()
            return True

        def handle_expect_100(self) -> bool:
            # Send Continue only after validation and admission have succeeded.
            return True

        def _admit_request(self) -> bool:
            if runtime._stop.is_set():
                return False
            try:
                path = urllib.parse.urlsplit(self.path).path
            except ValueError:
                self._route_not_found()
                return False
            token = self._get_session_token()
            self.guest = guests.session(runtime.db, sha256_hex(token)) if token else None
            if self.guest and (
                path.startswith("/api/v1/agent/")
                or (self.command != "GET" and (self.command, path) != ("POST", "/api/auth/logout"))
            ):
                self._send_json(403, {"error": "体验账号仅允许只读访问"})
                return False
            kind = "ordinary"
            if self.guest:
                kind = "guest"
            elif self.command == "GET" and path == "/healthz" and not self._body_length:
                kind = "health"
            elif self.command == "POST" and path in ("/api/v1/ingest", "/api/v2/ingest", "/api/v3/ingest"):
                self._ingest_node = self._authenticated_agent()
                if self._ingest_node is not None:
                    kind = "ingest"
                    self._body_seconds = INGEST_BODY_SECONDS
            elif (self.command, path) != ("POST", "/api/auth/login") and token:
                token_hash = sha256_hex(token)
                user = runtime.db.get_session_user(token_hash)
                if user:
                    kind = "session"
                    if self.command == "GET" and path in _REUSABLE_READ_PATHS:
                        self._admitted_token_hash = token_hash
                        self._admitted_user = user
            if self.server.admit(self.connection, kind):
                return True
            self._send_json(503, {"error": "请求连接数已达上限"})
            return False

        def _authenticated_agent(self) -> Optional[Dict[str, Any]]:
            header = self.headers.get("Authorization", "")
            if header.startswith("Bearer "):
                node = runtime.db.get_node_by_token_hash(sha256_hex(header[7:].strip()))
                if node and node["enabled"]:
                    return node
            return None

        def _validate_body_length(self) -> bool:
            lengths = self.headers.get_all("Content-Length", [])
            length = lengths[0].strip(" \t") if lengths else ""
            if self.headers.get_all("Transfer-Encoding") or len(lengths) > 1 or (
                lengths and not re.fullmatch(r"[0-9]+", length)
            ):
                self.close_connection = True
                self._send_json(400, {"error": "无效的请求体长度"})
                return False
            length = length.lstrip("0")
            if len(length) > len(str(runtime.config.max_body_bytes)) or int(length or "0") > runtime.config.max_body_bytes:
                self.close_connection = True
                self._send_json(413, {"error": "请求体过大"})
                return False
            self._body_length = int(length or "0")
            return True

        def send_response(self, code: int, message: Optional[str] = None) -> None:
            if code == 413 or self._body_length:
                self.close_connection = True
            super().send_response(code, message)

        def _route_not_found(self) -> None:
            self.close_connection = True
            self._send_json(404, {"error": "Not Found"})

        def _client_ip(self) -> str:
            peer_text = self.client_address[0] if self.client_address else ""
            peer = parse_ip(peer_text)
            if not runtime.config.trust_proxy or peer is None:
                return peer_text

            def trusted(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
                if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
                    addr = addr.ipv4_mapped
                if runtime.config.trusted_proxies:
                    return any(addr in net for net in runtime.config.trusted_proxies)
                return addr.is_loopback or addr.is_link_local or any(addr in net for net in LOCAL_PROXY_NETWORKS)

            if not trusted(peer):
                return peer_text
            xff = self.headers.get_all("X-Forwarded-For")
            if xff:
                for value in reversed(",".join(xff).split(",")):
                    addr = parse_ip(value.strip())
                    if addr is None:
                        return peer_text
                    if not trusted(addr):
                        return str(addr)
                return peer_text
            real_ip = parse_ip(self.headers.get("X-Real-IP"))
            return str(real_ip) if real_ip is not None and not trusted(real_ip) else peer_text

        def _read_json_body(self, *, compressed=False) -> Tuple[Optional[Dict[str, Any]], int]:
            length = self._body_length
            if length == 0:
                return {}, 200
            deadline = time.monotonic() + self._body_seconds
            raw = bytearray()
            try:
                while len(raw) < length:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return None, 408
                    self.connection.settimeout(remaining)
                    chunk = self.rfile.read1(min(64 * 1024, length - len(raw)))
                    if not chunk:
                        return None, 400
                    raw.extend(chunk)
            except TimeoutError:
                return None, 408
            finally:
                self.connection.settimeout(HTTP_BODY_SECONDS)
            self._body_length = 0
            if compressed:
                try:
                    raw = transfer.inflate(raw, runtime.config.max_body_bytes)
                except OverflowError:
                    return None, 413
                except (ValueError, zlib.error):
                    return None, 400
            try:
                data = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant, parse_float=_parse_json_float)
                # Escaped, unpaired surrogates cannot be encoded by SQLite.
                json.dumps(data, ensure_ascii=False).encode("utf-8")
            except (ValueError, RecursionError):
                return None, 400
            if not isinstance(data, dict):
                return None, 400
            return data, 200

        def _request_language(self, guest=None):
            with runtime.db.active(runtime._stop, lock=False) as active:
                return i18n.request_language(runtime.db, self.headers, guest) if active else "zh"

        @property
        def lang(self):
            return self._request_language(self.guest)

        def _localize_geo(self, items, lang, *, inline=False):
            """Return names in one language. Guests never trigger external lookups."""
            for item in items:
                geo = item if inline else item.get("geo")
                if not geo:
                    continue
                if not self.guest and i18n.geo_missing(geo, lang):
                    runtime.geoip.enqueue(item.get("ip") or item.get("src_ip"), node_id="display")
                localized = i18n.localize_geo(geo, lang)
                if inline:
                    item.clear()
                    item.update(localized)
                else:
                    item["geo"] = localized

        def _send_json(
            self,
            status: int,
            payload: Any,
            extra_headers: Optional[Dict[str, str]] = None,
        ) -> None:
            if isinstance(payload, dict) and "error" in payload:
                payload = dict(payload, error=i18n.error_message(payload["error"], self.lang))
            if self.guest and status == 200:
                payload = guests.redact(runtime.db, payload)
            body = json.dumps(payload, allow_nan=False).encode("utf-8")
            self._write_json(status, body, extra_headers)

        def _send_dashboard(self, payload):
            base = self.headers.get("X-SecWatch-Base")
            if base is None:
                self._send_json(200, payload)
                return
            token = self._get_session_token()
            if not token:
                self._send_json(401, {"error": "未登录"})
                return
            if self.guest:
                payload = guests.redact(runtime.db, payload)
            owner = (sha256_hex(token), sha256_hex(self.path))
            body, compressed = transfer.dashboard_body(
                runtime.dashboard_bases, owner, base, payload,
                transfer.accepts_gzip(self.headers.get("Accept-Encoding", "")))
            headers = {"Vary": "Accept-Encoding, X-SecWatch-Base"}
            if compressed:
                headers["Content-Encoding"] = "gzip"
            self._write_json(200, body, headers)

        def _write_json(self, status, body, extra_headers):
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if self.close_connection:
                self.send_header("Connection", "close")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self) -> None:
            lang = "en" if self._request_language() == "en" else "zh"
            compressed = transfer.accepts_gzip(self.headers.get("Accept-Encoding", ""))
            body, etag = runtime.index_variants[(lang, compressed)]
            not_modified = _etag_matches(self.headers.get("If-None-Match", ""), etag)
            self.send_response(304 if not_modified else 200)
            self.send_header("Vary", "Accept-Encoding, Accept-Language")
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; "
                "form-action 'self'; frame-ancestors 'none'; frame-src 'none'",
            )
            if not not_modified:
                if compressed:
                    self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            if not not_modified:
                self.wfile.write(body)

        def _send_rules(self) -> None:
            lang = "en" if self.lang == "en" else "zh"
            compressed = transfer.accepts_gzip(self.headers.get("Accept-Encoding", ""))
            body, etag = runtime.rules_variants[(lang, compressed)]
            not_modified = _etag_matches(self.headers.get("If-None-Match", ""), etag)
            self.send_response(304 if not_modified else 200)
            self.send_header("Vary", "Accept-Encoding, Accept-Language, X-SecWatch-Lang")
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "private, no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            if not not_modified:
                if compressed:
                    self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            if not not_modified:
                self.wfile.write(body)

        def _send_static_bytes(
            self,
            body: bytes,
            content_type: str,
            cache_control: str = "public, max-age=86400",
        ) -> None:
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", cache_control)
            self.send_header("X-Content-Type-Options", "nosniff")
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _get_session_token(self) -> Optional[str]:
            raw_cookie = self.headers.get("Cookie", "")
            if not raw_cookie:
                return None
            jar = cookies.SimpleCookie()
            try:
                jar.load(raw_cookie)
            except cookies.CookieError:
                return None
            morsel = jar.get(SESSION_COOKIE_NAME)
            return morsel.value if morsel else None

        def _require_reader(self):
            return self.guest or self._require_user()

        def _require_user(
            self, check_csrf: bool = False, *, allow_recovery: bool = False,
        ) -> Optional[Dict[str, Any]]:
            token = self._get_session_token()
            if not token:
                self._send_json(401, {"error": "未登录或会话已过期"})
                return None
            token_hash = sha256_hex(token)
            if (
                self.command == "GET"
                and not check_csrf
                and self._admitted_token_hash == token_hash
                and self._admitted_user is not None
            ):
                user = self._admitted_user
            else:
                user = runtime.db.get_session_user(token_hash)
            if not user:
                self._send_json(401, {"error": "未登录或会话已过期"})
                return None
            if user.get("via_recovery") and not allow_recovery:
                self._send_json(
                    403,
                    {"error": "当前为恢复码受限会话，请先完成两步验证重新绑定", "recovery_rebind_required": True},
                )
                return None
            if check_csrf and self.headers.get("X-SecWatch-CSRF") != "1":
                self._send_json(403, {"error": "缺少 CSRF 校验头"})
                return None
            return user

        def _admin_write(self, operation, *args, allow_recovery: bool = False, **kwargs):
            """Revalidate the browser session in the transaction that performs the write."""
            token = self._get_session_token()
            with runtime.db.active(runtime._stop) as active:
                if active:
                    with runtime.db.tx(immediate=True):
                        sess = runtime.db.get_session_user(sha256_hex(token)) if token else None
                        if sess and (allow_recovery or not sess.get("via_recovery")):
                            return operation(*args, **kwargs)
            raise SessionExpired

        def _build_session_cookie(self, value: str, max_age: int) -> str:
            parts = [
                f"{SESSION_COOKIE_NAME}={value}",
                "Path=/",
                "HttpOnly",
                "SameSite=Strict",
                f"Max-Age={max_age}",
            ]
            if runtime.config.secure_cookie:
                parts.append("Secure")
            return "; ".join(parts)

        # --- HTTP Verbs ---

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/":
                self._send_html()
                return
            icon_asset = runtime.icon_assets.get(path)
            if icon_asset is not None:
                self._send_static_bytes(icon_asset[0], icon_asset[1])
                return
            if path == "/healthz":
                healthy = runtime.healthy()
                self._send_json(200 if healthy else 503, {"status": "ok" if healthy else "degraded"})
                return
            if path == "/guest":
                self.send_response(302)
                self.send_header("Location", "/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path == "/api/guests":
                if self._require_user():
                    self._send_json(200, guests.accounts(runtime.db))
                return
            if path in ("/api/auth/me", "/api/guest/view"):
                token = self._get_session_token()
                digest = sha256_hex(token) if token else ""
                guest = self.guest
                if path == "/api/guest/view":
                    if not guest:
                        self._send_json(401, {"error": "体验会话已结束"})
                        return
                    raw = qs.get("node", ["1"])[0]
                    selected = int(raw) if re.fullmatch(r"[0-9]{1,8}", raw) else 1
                    data = guests.dashboard(runtime.db, _public_node, selected)
                    guest = guests.session(runtime.db, digest)
                    if not guest:
                        self._send_json(401, {"error": "体验会话已结束"})
                        return
                    self._send_json(200, dict(data, access=guest))
                    return
                if guest:
                    self._send_json(200, dict(guest, lang=self.lang))
                    return
                user = self._require_user(check_csrf=False, allow_recovery=True)
                if user:
                    self._send_json(200, {
                        "username": user["username"],
                        "user_id": user["user_id"],
                        "lang": self.lang,
                        "via_recovery": bool(user.get("via_recovery")),
                    })
                return
            if path == "/api/rules":
                if not self._require_reader():
                    return
                self._send_rules()
                return
            if path == "/api/dashboard/summary":
                if not self._require_reader():
                    return
                node_id = qs.get("node_id", [""])[0].strip()
                summary = runtime.db.get_dashboard_summary(
                    node_id=node_id,
                    guest=bool(self.guest),
                    mask_node_ip=bool(self.guest) or runtime.config.mask_node_ip,
                )
                latest_ver = runtime.latest_agent_version
                _annotate_nodes_version(summary.get("nodes", []), latest_ver)
                summary["lang"] = self.lang
                summary["active_service_visitors"] = _public_visitors(summary["active_service_visitors"], summary["lang"])
                self._localize_geo(summary["top_ips"], summary["lang"], inline=True)
                self._localize_geo(summary["active_service_visitors"], summary["lang"])
                summary["generated_at"] = int(time.time())
                summary["hub_version"] = HUB_VERSION
                summary["latest_agent_version"] = latest_ver
                if not self.guest:
                    summary["backlog"] = runtime.backlog()
                if "X-SecWatch-Base" in self.headers:
                    transfer.compact_nodes(summary["nodes"])
                self._send_dashboard(summary)
                return
            if path == "/api/events":
                if not self._require_reader():
                    return
                self._handle_list_events(qs)
                return
            if path == "/api/events/statuses":
                if not self._require_user():
                    return
                values = qs.get("ids", [])
                ids = values[0].split(",") if len(values) == 1 else []
                if not 1 <= len(ids) <= 100 or any(
                    not re.fullmatch(r"[1-9][0-9]{0,18}", v) or int(v) > MAX_SQLITE_ID for v in ids
                ):
                    self._send_json(400, {"error": "参数无效"})
                    return
                self._send_json(200, {"statuses": runtime.db.event_statuses([int(v) for v in ids])})
                return
            event_id = _match_row_id(path, "/api/events")
            if event_id is not None:
                if not self._require_reader():
                    return
                self._handle_get_event(event_id)
                return
            if path == "/api/traffic/today" or (
                path.startswith("/api/nodes/") and path.endswith("/traffic/today")
            ):
                if not self._require_reader():
                    return
                if path == "/api/traffic/today":
                    report = runtime.db.traffic_today()
                else:
                    match = re.fullmatch(rf"/api/nodes/{NODE_ID}/traffic/today", path)
                    report = runtime.db.traffic_today(match.group(1)) if match else None
                if report is None:
                    self._send_json(404, {"error": "节点不存在"})
                else:
                    self._send_json(200, report)
                return
            if path == "/api/nodes":
                if not self._require_reader():
                    return
                latest_ver = runtime.latest_agent_version
                nodes = _annotate_nodes_version(
                    runtime.db.list_nodes(mask_ip=bool(self.guest) or runtime.config.mask_node_ip, guest=bool(self.guest)),
                    latest_ver,
                )
                self._send_json(200, {"nodes": nodes, "hub_version": HUB_VERSION, "latest_agent_version": latest_ver})
                return
            if path == "/api/auth/login-history":
                if not self._require_user():
                    return
                history = runtime.db.list_login_history(limit=50)
                self._localize_geo(history, self.lang)
                self._send_json(200, {"history": history})
                return
            if path == "/api/auth/2fa/status":
                user = self._require_user(allow_recovery=True)
                if not user:
                    return
                db_user = runtime.db.get_user_by_id(int(user["user_id"]))
                enabled = bool(db_user and db_user.get("totp_enabled"))
                remaining = runtime.db.count_unused_recovery_codes(int(user["user_id"])) if enabled else 0
                self._send_json(200, {
                    "enabled": enabled,
                    "recovery_codes_remaining": remaining,
                    "via_recovery": bool(user.get("via_recovery")),
                })
                return
            if path == "/api/whitelist":
                if not self._require_user():
                    return
                self._send_json(200, {"rules": runtime.db.list_whitelist()})
                return
            if path == "/api/settings/notifications":
                if not self._require_user():
                    return
                cfg = runtime.notifier.get_effective_settings()
                # Mask bot token in GET response
                masked = dict(cfg)
                if masked["telegram_bot_token"]:
                    tok = masked["telegram_bot_token"]
                    masked["telegram_bot_token_masked"] = (tok[:6] + "..." + tok[-4:]) if len(tok) > 12 else "***"
                    masked["has_telegram_token"] = True
                else:
                    masked["telegram_bot_token_masked"] = ""
                    masked["has_telegram_token"] = False
                masked.pop("telegram_bot_token", None)

                wh = masked.get("webhook_url", "")
                if wh:
                    masked["webhook_url_masked"] = (wh[:14] + "..." + wh[-6:]) if len(wh) > 24 else "***"
                    masked["has_webhook_url"] = True
                else:
                    masked["webhook_url_masked"] = ""
                    masked["has_webhook_url"] = False
                masked.pop("webhook_url", None)

                masked["telegram_polling"] = runtime.telegram_bot.get_health()
                masked["last_delivery"] = runtime.notifier.get_last_delivery()
                self._send_json(200, masked)
                return
            if path == "/api/stream":
                if not self._require_reader():
                    return
                self._handle_sse(sha256_hex(self._get_session_token()), compact=qs.get("compact") == ["1"])
                return
            if path == "/api/v1/agent/script":
                self._handle_agent_download(
                    static_path=STATIC_AGENT_PATH,
                )
                return
            if path == "/api/v1/agent/updater":
                self._handle_agent_download(
                    static_path=STATIC_UPDATER_PATH,
                )
                return
            if path == "/api/v1/agent/release":
                self._handle_agent_download(
                    static_path=STATIC_RELEASE_PATH,
                    content_type="application/json; charset=utf-8",
                )
                return
            if path == "/api/v1/agent/install":
                self._handle_agent_download(
                    static_path=STATIC_INSTALLER_PATH,
                    content_type="text/x-shellscript; charset=utf-8",
                )
                return
            if path == "/api/v1/agent/service-tmpl":
                self._handle_agent_download(
                    static_path=STATIC_SERVICE_TMPL_PATH,
                    content_type="text/plain; charset=utf-8",
                )
                return

            self._route_not_found()

        def do_POST(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if path in ("/api/v1/ingest", "/api/v2/ingest", "/api/v3/ingest"):
                try:
                    self._handle_ingest()
                except RecursionError:
                    self._send_json(400, {"error": "上报内容嵌套过深"})
                return
            if path == "/api/auth/login":
                self._handle_login()
                return
            if path == "/api/auth/logout":
                self._handle_logout()
                return
            if path == "/api/guests":
                admin = self._require_user(check_csrf=True)
                if admin:
                    self._manage_guests(admin)
                return
            if path == "/api/auth/change-password":
                user = self._require_user(check_csrf=True)
                if user:
                    self._sensitive_request(self._handle_change_password, user)
                return
            if path == "/api/auth/2fa/setup":
                user = self._require_user(check_csrf=True)
                if user:
                    self._handle_2fa_setup(user)
                return
            if path == "/api/auth/2fa/enable":
                user = self._require_user(check_csrf=True)
                if user:
                    self._sensitive_request(self._handle_2fa_enable, user)
                return
            if path == "/api/auth/2fa/disable":
                user = self._require_user(check_csrf=True)
                if user:
                    self._sensitive_request(self._handle_2fa_disable, user)
                return
            if path == "/api/auth/2fa/recovery-codes/regenerate":
                user = self._require_user(check_csrf=True)
                if user:
                    self._sensitive_request(self._handle_2fa_regenerate_recovery_codes, user)
                return
            if path == "/api/auth/2fa/recovery-rebind/start":
                user = self._require_user(check_csrf=True, allow_recovery=True)
                if user:
                    self._sensitive_request(self._handle_2fa_recovery_rebind_start, user)
                return
            if path == "/api/auth/2fa/recovery-rebind/confirm":
                user = self._require_user(check_csrf=True, allow_recovery=True)
                if user:
                    self._handle_2fa_recovery_rebind_confirm(user)
                return
            if path == "/api/collector-issues/view":
                if self._require_user(check_csrf=True):
                    self._handle_view_collector_issues()
                return
            if path == "/api/events/batch-status":
                if self._require_user(check_csrf=True):
                    self._handle_batch_status()
                return
            if path == "/api/events/resolve-stale":
                if self._require_user(check_csrf=True):
                    self._handle_resolve_stale()
                return
            if path.endswith("/whitelist"):
                event_id = _match_row_id(path[:-10], "/api/events")
                if event_id is not None:
                    if self._require_user(check_csrf=True):
                        self._handle_event_whitelist(event_id)
                    return
            if path == "/api/nodes":
                if self._require_user(check_csrf=True):
                    self._handle_create_node()
                return
            node_match = re.fullmatch(rf"/api/nodes/{NODE_ID}/rotate-token", path)
            if node_match:
                if self._require_user(check_csrf=True):
                    self._handle_rotate_token(node_match[1])
                return
            retire_match = re.fullmatch(rf"/api/nodes/{NODE_ID}/collectors/([a-z]{{2,16}})/retire", path)
            if retire_match:
                if self._require_user(check_csrf=True):
                    self._handle_retire_collector(retire_match[1], retire_match[2])
                return
            if path == "/api/whitelist":
                if self._require_user(check_csrf=True):
                    self._handle_create_whitelist()
                return
            if path == "/api/settings/language":
                if not self._require_user(check_csrf=True):
                    return
                body, code = self._read_json_body()
                if body is None:
                    self._send_json(code, {"error": "无效请求体"})
                    return
                lang = body.get("lang")
                if lang not in i18n.LANGUAGES:
                    self._send_json(400, {"error": "语言必须为 zh 或 en"})
                    return
                self._admin_write(runtime.db.set_settings, {"ui_lang": lang})
                runtime.sse.publish("node_update", {"language": True})
                self._send_json(200, {"ok": True, "lang": lang})
                return
            if path == "/api/settings/notifications/test":
                if self._require_user(check_csrf=True):
                    self.server.mark_network_only(self.connection)
                    res = runtime.notifier.send_test()
                    self._send_json(200 if res.get("ok") else 400, res)
                return

            self._route_not_found()

        def do_PATCH(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            event_id = _match_row_id(path, "/api/events")
            if event_id is not None:
                if self._require_user(check_csrf=True):
                    self._handle_patch_event(event_id)
                return
            node_match = re.fullmatch(rf"/api/nodes/{NODE_ID}", path)
            if node_match:
                if self._require_user(check_csrf=True):
                    self._handle_patch_node(node_match[1])
                return
            self._route_not_found()

        def do_PUT(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/api/settings/notifications":
                if self._require_user(check_csrf=True):
                    self._handle_put_notifications()
                return
            if parsed.path == "/api/nodes/order":
                if self._require_user(check_csrf=True):
                    self._handle_reorder_nodes()
                return
            node_match = re.fullmatch(rf"/api/nodes/{NODE_ID}/traffic", parsed.path)
            if node_match:
                if self._require_user(check_csrf=True):
                    self._handle_put_node_traffic(node_match[1])
                return
            self._route_not_found()

        def do_DELETE(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            node_match = re.fullmatch(rf"/api/nodes/{NODE_ID}", path)
            if node_match:
                if self._require_user(check_csrf=True):
                    if self._admin_write(runtime.db.delete_node, node_match[1]):
                        LOG.info("Admin action=delete_node target=%s", node_match[1])
                        self._send_json(200, {"ok": True})
                    else:
                        self._send_json(404, {"error": "节点不存在"})
                return
            rule_id = _match_row_id(path, "/api/whitelist")
            if rule_id is not None:
                if self._require_user(check_csrf=True):
                    if self._admin_write(runtime.db.delete_whitelist, rule_id):
                        LOG.info("Admin action=delete_whitelist target=%s", rule_id)
                        self._send_json(200, {"ok": True})
                    else:
                        self._send_json(404, {"error": "规则不存在"})
                return
            self._route_not_found()

        # --- Endpoint implementations ---

        def _sensitive_request(self, handler, user) -> None:
            if not runtime.sensitive_slots.acquire(blocking=False):
                self.close_connection = True
                self._send_json(429, {"error": "验证请求较多，请稍后重试"}, {"Retry-After": "1"})
                return
            try:
                handler(user)
            finally:
                runtime.sensitive_slots.release()

        def _check_sensitive_auth_rate_limit(self, client_ip: str, user_id: int, username: str) -> Optional[int]:
            allowed, retry_after = check_login_rate_limit(
                runtime.db, runtime.config, client_ip, account_id=user_id, username=username,
            )
            return None if allowed else retry_after

        def _record_sensitive_auth_failure(
            self, client_ip: str, user_id: int, username: str, reason: str,
        ) -> Tuple[Optional[int], int]:
            ua = redact_node_secret(self.headers.get("User-Agent", ""))
            lockout_failures = 0
            retry_after: Optional[int] = None
            with runtime.db.tx(immediate=True):
                allowed, retry = check_login_rate_limit(
                    runtime.db, runtime.config, client_ip, account_id=user_id, username=username,
                )
                if not allowed:
                    retry_after = retry
                else:
                    _, crossed = record_auth_failure(
                        runtime.db, runtime.config, client_ip, username, ua, reason, user_id,
                        runtime.emit_hub_lockout_event,
                    )
                    if crossed:
                        lockout_failures = runtime.config.login_max_failures
            return retry_after, lockout_failures

        def _rebind_failure_limit(self) -> int:
            return min(5, runtime.config.login_max_failures) if runtime.config.login_max_failures > 0 else 5

        def _check_rebind_auth_rate_limit(self, user_id: int, token_hash: str) -> Optional[int]:
            remaining = runtime.db.rebind_retry_after(
                user_id, "rebind_fail:" + token_hash[:16],
                self._rebind_failure_limit(),
                runtime.config.login_window_seconds,
                runtime.config.login_lock_seconds,
                int(time.time()),
            )
            return None if remaining <= 0 else remaining

        def _record_rebind_auth_failure(
            self, client_ip: str, user_id: int, username: str, token_hash: str,
        ) -> Optional[int]:
            ua = redact_node_secret(self.headers.get("User-Agent", ""))
            limit = self._rebind_failure_limit()
            reason = "rebind_fail:" + token_hash[:16]
            with runtime.db.tx(immediate=True):
                now = int(time.time())
                before = runtime.db.rebind_retry_after(
                    user_id, reason, limit,
                    runtime.config.login_window_seconds,
                    runtime.config.login_lock_seconds,
                    now,
                )
                if before > 0:
                    return before
                runtime.db.record_login_attempt(client_ip, False, username, ua, reason, account_id=user_id)
                after = runtime.db.rebind_retry_after(
                    user_id, reason, limit,
                    runtime.config.login_window_seconds,
                    runtime.config.login_lock_seconds,
                    now,
                )
                if after > 0:
                    runtime.emit_hub_lockout_event(client_ip, limit, "recovery_rebind")
            return None

        def _manage_guests(self, admin):
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求"})
                return
            generated, hashed = None, None
            if body.get("action") == "create":
                password = body.get("password", "")
                if password == "":
                    generated = password = secrets.token_urlsafe(18)
                if not isinstance(password, str) or len(password.strip()) < 10 or len(password) > 128:
                    self._send_json(400, {"error": "密码需 10 至 128 位"})
                    return
                hashed = hash_password(password)
            try:
                self._admin_write(guests.change, runtime.db, body, admin["username"], self._client_ip(), hashed)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            reply = {"ok": True}
            if generated:
                reply["generated_password"] = generated
            self._send_json(200, reply)

        def _handle_login(self) -> None:
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效的请求体"})
                return
            username = str(body.get("username") or "").strip()
            password = str(body.get("password") or "")
            totp_input = str(body.get("totp_code") or "").strip()
            recovery_code = str(body.get("recovery_code") or "").strip()
            if not username or not password:
                self._send_json(400, {"error": "请输入用户名和密码"})
                return

            client_ip = self._client_ip()
            ua = redact_node_secret(self.headers.get("User-Agent", ""))
            token = self._get_session_token()
            has_valid_session = bool(token and runtime.db.get_session_user(sha256_hex(token)))
            res = attempt_login(
                runtime.db,
                runtime.config,
                username=username,
                password=password,
                ip=client_ip,
                user_agent=ua,
                totp_input=totp_input,
                recovery_code=recovery_code,
                stage_lockout=runtime.emit_hub_lockout_event,
                skip_global_limit=has_valid_session,
                initial_language=i18n.accept_language(self.headers.get("Accept-Language", "")),
            )
            if not res["ok"]:
                if client_ip:
                    runtime.geoip.enqueue(client_ip)
                self._send_json(
                    res["status"],
                    {"error": res["error"], "totp_required": bool(res.get("totp_required"))},
                    {"Retry-After": str(res["retry_after"])} if res.get("retry_after") else None,
                )
                return

            if client_ip:
                runtime.geoip.enqueue(client_ip)
            if res.get("guest"):
                self._send_json(200, {"ok": True, "guest": True},
                                {"Set-Cookie": self._build_session_cookie(res["token"], runtime.config.session_ttl_seconds)})
                return
            is_new_ip = bool(res.get("is_new_ip"))
            via_recovery = bool(res.get("via_recovery"))
            force_alert = is_new_ip or via_recovery
            if via_recovery:
                ev_title = "管理员使用恢复码登录看板"
                ev_summary = f"账号 {username} 从 {client_ip or '-'} 使用单次恢复码登录（受限恢复会话）" + ("，来源为首次出现的新 IP" if is_new_ip else "")
            else:
                ev_title = "陌生 IP 登录监控看板" if is_new_ip else "管理员登录监控看板"
                ev_summary = f"账号 {username} 从 {client_ip or '-'} 登录成功" + ("（首次出现的新 IP）" if is_new_ip else "")
            ev = runtime.store_hub_event(
                node_id="hub",
                node_name="SecWatch Hub",
                rule_id="HUB-900",
                ts=int(time.time()),
                severity="high" if force_alert else "info",
                category="hub",
                title=ev_title,
                summary=ev_summary,
                src_ip=client_ip,
                target=username,
                count=1,
                status="open" if force_alert else "resolved",
                whitelisted=0,
                raw={
                    "username": username,
                    "ip": client_ip,
                    "is_new_ip": is_new_ip,
                    "via_recovery": via_recovery,
                    "user_agent": ua[:200],
                },
            )
            runtime.publish_event(ev, force_alert)
            if force_alert:
                runtime.notifier.notify_event_async(ev)

            ttl = RECOVERY_SESSION_TTL_SECONDS if via_recovery else runtime.config.session_ttl_seconds
            cookie_val = self._build_session_cookie(res["token"], ttl)
            resp_body: Dict[str, Any] = {"ok": True, "username": username, "via_recovery": via_recovery}
            if via_recovery:
                resp_body["recovery_rebind_required"] = True
            self._send_json(
                200,
                resp_body,
                extra_headers={"Set-Cookie": cookie_val},
            )

        def _handle_2fa_setup(self, user: Dict[str, Any]) -> None:
            db_user = runtime.db.get_user_by_id(int(user["user_id"]))
            if not db_user:
                self._send_json(404, {"error": "用户不存在"})
                return
            if db_user.get("totp_enabled"):
                self._send_json(400, {"error": "两步验证已开启，如需重置请先关闭"})
                return
            secret = generate_totp_secret()
            uri = build_otpauth_uri(db_user["username"], secret, issuer="SecWatch")
            setup_token = secrets.token_urlsafe(32)
            payload = {"secret": secret, "otpauth_uri": uri, "qr_svg": "", "setup_token": setup_token}
            try:
                payload["qr_svg"] = make_qr_svg(uri, module_px=5, quiet=4)
            except ValueError:
                payload["qr_hint"] = i18n.tr(self.lang, "账号名称过长，无法显示二维码。请在验证器中手动输入密钥。")
            if not self._admin_write(
                runtime.db.set_pending_user_totp, db_user["id"], secret, user["auth_version"], sha256_hex(setup_token),
            ):
                self._send_json(409, {"error": "账号认证设置已变更，请刷新后再试"})
                return
            self._send_json(200, payload)

        def _handle_2fa_enable(self, user: Dict[str, Any]) -> None:
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            totp_input = str(body.get("code") or "").strip()
            db_user = runtime.db.get_user_by_id(int(user["user_id"]))
            setup_token = body.get("setup_token")
            setup_hash = sha256_hex(setup_token) if isinstance(setup_token, str) and setup_token else ""
            if (not db_user or db_user["totp_enabled"] or not db_user.get("totp_secret")
                    or not setup_hash or not secrets.compare_digest(setup_hash, db_user["totp_setup_token_hash"])
                    or int(time.time()) - db_user["updated_at"] >= TOTP_SETUP_TTL):
                self._send_json(409, {"error": "此两步验证设置页已失效，请重新生成密钥和二维码"})
                return
            user_id = int(user["user_id"])
            client_ip = self._client_ip()
            retry_after = self._check_sensitive_auth_rate_limit(client_ip, user_id, db_user["username"])
            if retry_after is not None:
                self._send_json(429, {"error": f"验证失败次数过多，请在 {retry_after} 秒后重试"}, {"Retry-After": str(retry_after)})
                return
            password = str(body.get("password") or "")
            if not verify_password(password, db_user["password_hash"]):
                retry_after, _ = self._record_sensitive_auth_failure(
                    client_ip, user_id, db_user["username"], "2fa_enable_bad_password",
                )
                if retry_after is not None:
                    self._send_json(429, {"error": f"验证失败次数过多，请在 {retry_after} 秒后重试"}, {"Retry-After": str(retry_after)})
                else:
                    self._send_json(400, {"error": "当前密码错误", "password_invalid": True})
                return
            matched_step = match_totp_step(str(db_user["totp_secret"]), totp_input)
            if matched_step is None:
                retry_after, _ = self._record_sensitive_auth_failure(
                    client_ip, user_id, db_user["username"], "2fa_enable_bad_totp",
                )
                if retry_after is not None:
                    self._send_json(429, {"error": f"验证失败次数过多，请在 {retry_after} 秒后重试"}, {"Retry-After": str(retry_after)})
                else:
                    self._send_json(400, {"error": "动态验证码错误，请确认设备时间同步后重试"})
                return
            secret = db_user["totp_secret"]
            recovery_codes, recovery_hashes = generate_recovery_codes()
            if not self._admin_write(
                runtime.db.set_user_totp, db_user["id"], secret, enabled=True,
                auth_version=user["auth_version"], expected_secret=secret,
                expected_setup_token_hash=setup_hash, recovery_code_hashes=recovery_hashes, matched_step=matched_step,
            ):
                self._send_json(409, {"error": "此两步验证设置页已失效，请重新生成密钥和二维码"})
                return
            LOG.info("Admin action=2fa_enable target=%s", user["username"])
            self._send_json(
                200,
                {"ok": True, "enabled": True, "recovery_codes": recovery_codes, "relogin_required": True},
                extra_headers={"Set-Cookie": self._build_session_cookie("", 0)},
            )

        def _handle_2fa_disable(self, user: Dict[str, Any]) -> None:
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            password = str(body.get("password") or "")
            totp_input = str(body.get("code") or "").strip()
            user_id = int(user["user_id"])
            client_ip = self._client_ip()
            db_user = runtime.db.get_user_by_id(user_id)
            if not db_user:
                self._send_json(401, {"error": "未登录或会话已过期"})
                return
            retry_after = self._check_sensitive_auth_rate_limit(client_ip, user_id, db_user["username"])
            if retry_after is not None:
                self._send_json(429, {"error": f"验证失败次数过多，请在 {retry_after} 秒后重试"}, {"Retry-After": str(retry_after)})
                return
            if not verify_password(password, db_user["password_hash"]):
                retry_after, _ = self._record_sensitive_auth_failure(
                    client_ip, user_id, db_user["username"], "2fa_disable_bad_password",
                )
                if retry_after is not None:
                    self._send_json(429, {"error": f"验证失败次数过多，请在 {retry_after} 秒后重试"}, {"Retry-After": str(retry_after)})
                else:
                    self._send_json(401, {"error": "当前密码错误", "password_invalid": True})
                return
            if db_user.get("totp_enabled"):
                matched_step = match_totp_step(str(db_user.get("totp_secret") or ""), totp_input)
                if matched_step is None:
                    retry_after, _ = self._record_sensitive_auth_failure(
                        client_ip, user_id, db_user["username"], "2fa_disable_bad_totp",
                    )
                    if retry_after is not None:
                        self._send_json(429, {"error": f"验证失败次数过多，请在 {retry_after} 秒后重试"}, {"Retry-After": str(retry_after)})
                    else:
                        self._send_json(400, {"error": "两步验证码错误"})
                    return
                outcome = self._admin_write(
                    runtime.db.disable_user_totp_with_step, user_id,
                    auth_version=user["auth_version"], matched_step=matched_step,
                )
                if outcome == "replay":
                    retry_after, _ = self._record_sensitive_auth_failure(
                        client_ip, user_id, db_user["username"], "2fa_disable_totp_replay",
                    )
                    if retry_after is not None:
                        self._send_json(429, {"error": f"验证失败次数过多，请在 {retry_after} 秒后重试"}, {"Retry-After": str(retry_after)})
                    else:
                        self._send_json(400, {"error": "两步验证码已使用，请等待下一组动态码"})
                    return
                if outcome != "ok":
                    self._send_json(409, {"error": "账号认证设置已变更，请刷新后再试"})
                    return
            elif not self._admin_write(runtime.db.set_user_totp, db_user["id"], "", enabled=False, auth_version=user["auth_version"]):
                self._send_json(409, {"error": "账号认证设置已变更，请刷新后再试"})
                return
            LOG.info("Admin action=2fa_disable target=%s", user["username"])
            self._send_json(
                200, {"ok": True, "enabled": False, "relogin_required": True},
                extra_headers={"Set-Cookie": self._build_session_cookie("", 0)},
            )

        def _handle_2fa_regenerate_recovery_codes(self, user: Dict[str, Any]) -> None:
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            password = str(body.get("password") or "")
            totp_input = str(body.get("code") or "").strip()
            user_id = int(user["user_id"])
            client_ip = self._client_ip()
            db_user = runtime.db.get_user_by_id(user_id)
            if not db_user or not db_user.get("totp_enabled"):
                self._send_json(400, {"error": "尚未开启两步验证"})
                return
            retry_after = self._check_sensitive_auth_rate_limit(client_ip, user_id, db_user["username"])
            if retry_after is not None:
                self._send_json(429, {"error": f"验证失败次数过多，请在 {retry_after} 秒后重试"}, {"Retry-After": str(retry_after)})
                return
            if not verify_password(password, db_user["password_hash"]):
                retry_after, _ = self._record_sensitive_auth_failure(
                    client_ip, user_id, db_user["username"], "regen_recovery_bad_password",
                )
                if retry_after is not None:
                    self._send_json(429, {"error": f"验证失败次数过多，请在 {retry_after} 秒后重试"}, {"Retry-After": str(retry_after)})
                else:
                    self._send_json(400, {"error": "当前密码错误", "password_invalid": True})
                return
            matched_step = match_totp_step(str(db_user.get("totp_secret") or ""), totp_input)
            if matched_step is None:
                retry_after, _ = self._record_sensitive_auth_failure(
                    client_ip, user_id, db_user["username"], "regen_recovery_bad_totp",
                )
                if retry_after is not None:
                    self._send_json(429, {"error": f"验证失败次数过多，请在 {retry_after} 秒后重试"}, {"Retry-After": str(retry_after)})
                else:
                    self._send_json(400, {"error": "两步验证码错误"})
                return
            recovery_codes, recovery_hashes = generate_recovery_codes()
            outcome = self._admin_write(
                runtime.db.replace_recovery_codes_with_totp, user_id, recovery_hashes,
                auth_version=user["auth_version"], matched_step=matched_step,
            )
            if outcome == "replay":
                retry_after, _ = self._record_sensitive_auth_failure(
                    client_ip, user_id, db_user["username"], "regen_recovery_totp_replay",
                )
                if retry_after is not None:
                    self._send_json(429, {"error": f"验证失败次数过多，请在 {retry_after} 秒后重试"}, {"Retry-After": str(retry_after)})
                else:
                    self._send_json(400, {"error": "两步验证码已使用，请等待下一组动态码"})
                return
            if outcome != "ok":
                self._send_json(409, {"error": "账号认证设置已变更，请刷新后再试"})
                return
            LOG.info("Admin action=2fa_regenerate_recovery_codes target=%s", user["username"])
            self._send_json(200, {"ok": True, "recovery_codes": recovery_codes})

        def _handle_2fa_recovery_rebind_start(self, user: Dict[str, Any]) -> None:
            if not user.get("via_recovery"):
                self._send_json(403, {"error": "仅恢复码受限会话可使用此重绑接口"})
                return
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            client_ip = self._client_ip()
            user_id = int(user["user_id"])
            db_user = runtime.db.get_user_by_id(user_id)
            if not db_user or not db_user.get("totp_enabled"):
                self._send_json(400, {"error": "当前账号未启用两步验证"})
                return
            token_hash = sha256_hex(self._get_session_token() or "")
            retry_after = self._check_rebind_auth_rate_limit(user_id, token_hash)
            if retry_after is not None:
                self._send_json(429, {"error": f"密码验证失败次数过多，请在 {retry_after} 秒后重试"}, {"Retry-After": str(retry_after)})
                return
            password = str(body.get("password") or "")
            password_ok = verify_password(password, db_user["password_hash"])
            if not password_ok:
                retry_after = self._record_rebind_auth_failure(
                    client_ip, user_id, db_user["username"], token_hash,
                )
                if retry_after is not None:
                    self._send_json(429, {"error": f"密码验证失败次数过多，请在 {retry_after} 秒后重试"}, {"Retry-After": str(retry_after)})
                else:
                    self._send_json(400, {"error": "当前密码错误", "password_invalid": True})
                return
            secret = generate_totp_secret()
            uri = build_otpauth_uri(db_user["username"], secret, issuer="SecWatch")
            payload: Dict[str, Any] = {"secret": secret, "otpauth_uri": uri, "qr_svg": ""}
            try:
                payload["qr_svg"] = make_qr_svg(uri, module_px=5, quiet=4)
            except ValueError:
                payload["qr_hint"] = i18n.tr(self.lang, "账号名称过长，无法显示二维码。请在验证器中手动输入密钥。")
            token = self._get_session_token() or ""
            if not self._admin_write(
                runtime.db.set_session_pending_totp, sha256_hex(token), secret, allow_recovery=True,
            ):
                self._send_json(401, {"error": "恢复会话已过期，请重新登录"})
                return
            self._send_json(200, payload)

        def _handle_2fa_recovery_rebind_confirm(self, user: Dict[str, Any]) -> None:
            if not user.get("via_recovery"):
                self._send_json(403, {"error": "仅恢复码受限会话可使用此重绑接口"})
                return
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            totp_input = str(body.get("code") or "").strip()
            pending_secret = str(user.get("pending_totp_secret") or "")
            pending_at = int(user.get("pending_totp_at") or 0)
            if not pending_secret or int(time.time()) - pending_at >= TOTP_SETUP_TTL:
                self._send_json(409, {"error": "重绑二维码已过期，请重新验证密码并生成新密钥"})
                return
            matched_step = match_totp_step(pending_secret, totp_input)
            if matched_step is None:
                self._send_json(400, {"error": "新两步验证码错误，请确认设备时间同步后重试"})
                return
            recovery_codes, recovery_hashes = generate_recovery_codes()
            token = self._get_session_token() or ""
            new_token = secrets.token_urlsafe(32)
            ttl = runtime.config.session_ttl_seconds
            expires_at = int(time.time()) + ttl
            client_ip = self._client_ip()
            ua = redact_node_secret(self.headers.get("User-Agent", ""))

            def complete_and_audit() -> Optional[dict]:
                # Nested writes share the immediate transaction opened by _admin_write.
                if not runtime.db.complete_recovery_totp_rebind(
                    int(user["user_id"]), pending_secret, recovery_hashes,
                    auth_version=int(user["auth_version"]),
                    session_token_hash=sha256_hex(token), matched_step=matched_step,
                    new_session=(sha256_hex(new_token), client_ip[:64], ua[:256], expires_at),
                    username=user["username"],
                ):
                    return None
                return runtime.store_hub_event(
                    node_id="hub",
                    node_name="SecWatch Hub",
                    rule_id="HUB-900",
                    ts=int(time.time()),
                    severity="info",
                    category="hub",
                    title="管理员完成 2FA 恢复重绑",
                    summary=f"账号 {user['username']} 从 {client_ip or '-'} 完成两步验证恢复重绑，已吊销旧会话并签发新会话",
                    src_ip=client_ip,
                    target=user["username"],
                    count=1,
                    status="resolved",
                    whitelisted=0,
                    raw={
                        "action": "recovery_rebind",
                        "username": user["username"],
                        "ip": client_ip,
                        "user_agent": ua[:200],
                    },
                )

            try:
                ev = self._admin_write(complete_and_audit, allow_recovery=True)
            except SessionExpired:
                raise
            except Exception as exc:
                LOG.error("Recovery rebind transaction failed (%s)", type(exc).__name__)
                self._send_json(503, {"error": "暂时无法完成重绑，请稍后重试"})
                return
            if ev is None:
                self._send_json(409, {"error": "账号认证状态已变更，请重新登录"})
                return
            # A failed live update must not withhold the new cookie or one-time codes.
            try:
                runtime.publish_event(ev, False)
            except Exception as exc:
                LOG.warning("Recovery rebind live update failed (%s)", type(exc).__name__)
            LOG.info("Admin action=2fa_recovery_rebind target=%s", user["username"])
            self._send_json(
                200,
                {"ok": True, "enabled": True, "recovery_codes": recovery_codes, "relogin_required": False},
                extra_headers={"Set-Cookie": self._build_session_cookie(new_token, ttl)},
            )

        def _handle_logout(self) -> None:
            if self.headers.get("X-SecWatch-CSRF") != "1":
                self._send_json(403, {"error": "缺少 CSRF 校验头"})
                return
            token = self._get_session_token()
            if token:
                runtime.db.delete_session(sha256_hex(token))
            self._send_json(
                200,
                {"ok": True},
                extra_headers={"Set-Cookie": self._build_session_cookie("", 0)},
            )

        def _handle_change_password(self, user: Dict[str, Any]) -> None:
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            old_pw = str(body.get("old_password") or "")
            new_pw = str(body.get("new_password") or "")
            if len(new_pw) < 10:
                self._send_json(400, {"error": "新密码长度不能少于 10 位"})
                return
            user_id = int(user["user_id"])
            client_ip = self._client_ip()
            db_user = runtime.db.get_user_by_username(user["username"])
            if not db_user:
                self._send_json(401, {"error": "未登录或会话已过期"})
                return
            retry_after = self._check_sensitive_auth_rate_limit(client_ip, user_id, db_user["username"])
            if retry_after is not None:
                self._send_json(429, {"error": f"密码验证失败次数过多，请在 {retry_after} 秒后重试"}, {"Retry-After": str(retry_after)})
                return
            if not verify_password(old_pw, db_user["password_hash"]):
                retry_after, _ = self._record_sensitive_auth_failure(
                    client_ip, user_id, db_user["username"], "change_password_bad_old_password",
                )
                if retry_after is not None:
                    self._send_json(429, {"error": f"密码验证失败次数过多，请在 {retry_after} 秒后重试"}, {"Retry-After": str(retry_after)})
                else:
                    self._send_json(401, {"error": "原密码错误", "password_invalid": True})
                return
            if not self._admin_write(runtime.db.update_user_password, db_user["id"], hash_password(new_pw), auth_version=user["auth_version"]):
                self._send_json(409, {"error": "账号认证设置已变更，请刷新后再试"})
                return
            LOG.info("Admin action=change_password target=%s", user["username"])
            self._send_json(
                200,
                {"ok": True, "relogin_required": True},
                extra_headers={"Set-Cookie": self._build_session_cookie("", 0)},
            )

        def _handle_agent_download(
            self,
            *,
            static_path: str,
            content_type: str = "text/x-python; charset=utf-8",
        ) -> None:
            auth_header = self.headers.get("Authorization", "")
            if not auth_header.startswith("Bearer "):
                self._send_json(401, {"error": "缺少 Agent Bearer Token"})
                return
            token = auth_header[7:].strip()
            node = runtime.db.get_node_by_token_hash(sha256_hex(token))
            if not node or not node["enabled"]:
                self._send_json(401, {"error": "无效或已禁用的节点 Token"})
                return
            retry_after = runtime.reserve_ingest_budget(node["id"], requests=1)
            if retry_after:
                self.close_connection = True
                self._send_json(429, {"error": "节点请求频率超限"}, {"Retry-After": str(retry_after)})
                return

            try:
                raw = _read_static_asset(static_path)
            except OSError:
                self._send_json(404, {"error": "托管脚本不存在"})
                return
            digest = hashlib.sha256(raw).hexdigest()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-SecWatch-SHA256", digest)
            self.send_header("Cache-Control", "no-store")
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _handle_ingest(self) -> None:
            auth_header = self.headers.get("Authorization", "")
            if not auth_header.startswith("Bearer "):
                self._send_json(401, {"error": "缺少 Agent Bearer Token"})
                return
            node_secret = auth_header[7:].strip()
            token_hash = sha256_hex(node_secret)
            node = self._ingest_node
            if node is None:
                self._send_json(401, {"error": "无效或已禁用的节点 Token"})
                return
            retry_after = runtime.reserve_ingest_budget(node["id"], requests=1)
            if retry_after:
                self.close_connection = True
                self._send_json(429, {"error": "节点请求频率超限"}, {"Retry-After": str(retry_after)})
                return

            v3 = urllib.parse.urlsplit(self.path).path == "/api/v3/ingest"
            encoding = self.headers.get_all("Content-Encoding", [])
            if encoding and (not v3 or len(encoding) != 1 or encoding[0].lower() != "gzip"):
                self._send_json(415, {"error": "不支持的上报编码"})
                return
            body, code = self._read_json_body(compressed=True) if encoding else self._read_json_body()
            if body is None or (v3 and not body):
                self._send_json(code if body is None else 400, {"error": "无效的 JSON 负载"})
                return
            owner = (node["id"], token_hash)
            base = body.get("base") if v3 else None
            if v3:
                try:
                    transfer.expand_report(runtime.report_bases, owner, body, runtime.config.max_body_bytes)
                except LookupError:
                    self._send_json(409, {"error": "需要完整上报", "full_required": True})
                    return
                except OverflowError:
                    self._send_json(413, {"error": "还原后请求体过大"})
                    return
                except (ValueError, TypeError):
                    self._send_json(400, {"error": "无效的增量上报"})
                    return

            os_info = str(body.get("os_info") or "")
            metrics = redact_fields(body.get("metrics", {}), node_secret)
            raw_collectors = body.get("collectors")
            if raw_collectors is not None:
                if (
                    not isinstance(raw_collectors, list)
                    or len(raw_collectors) > 64
                    or not all(isinstance(c, str) for c in raw_collectors)
                ):
                    self._send_json(400, {"error": "collectors 必须为最多 64 项的字符串列表"})
                    return
                collectors: List[str] = []
                for item in raw_collectors:
                    val = item.strip()[:32]
                    if val and val not in collectors:
                        collectors.append(val)
                        if len(collectors) >= 32:
                            break
            else:
                collectors = []
            listening_ports = body.get("listening_ports", [])
            service_clients = body.get("service_clients", [])
            raw_events = body.get("events", [])
            if not isinstance(raw_events, list):
                self._send_json(400, {"error": "events 必须为对象列表"})
                return
            if len(raw_events) > 500:
                self._send_json(413, {"error": "单次上报最多 500 条事件"})
                return
            if not all(isinstance(item, dict) for item in raw_events):
                self._send_json(400, {"error": "events 必须为对象列表"})
                return
            if not isinstance(metrics, dict) or not all(is_valid_metric(k, v) for k, v in metrics.items()):
                self._send_json(400, {"error": "metrics 包含无效的指标"})
                return
            if (
                not isinstance(listening_ports, list) or len(listening_ports) > 100
                or not all(is_valid_listening_port(item) for item in listening_ports)
            ):
                self._send_json(400, {"error": "listening_ports 必须为最多 100 项的有效监听对象列表"})
                return
            if (
                not isinstance(service_clients, list) or len(service_clients) > 200
                or not all(is_valid_service_client(item) for item in service_clients)
            ):
                self._send_json(400, {"error": "service_clients 无效或超过 200 项"})
                return
            retry_after = runtime.reserve_ingest_budget(node["id"], events=len(raw_events))
            if retry_after:
                self._send_json(429, {"error": "节点事件上报频率超限"}, {"Retry-After": str(retry_after)})
                return
            strict_ack = v3 or urllib.parse.urlsplit(self.path).path == "/api/v2/ingest"
            batch_id = body.get("batch_id")
            def valid_id(value):
                return isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", value)
            if (strict_ack or "batch_id" in body) and not valid_id(batch_id):
                self._send_json(400, {"error": "无效 batch_id"})
                return
            events = []
            for item in raw_events:
                event = normalize_event(redact_fields(item, node_secret))
                if strict_ack or "event_uid" in item:
                    if not valid_id(item.get("event_uid")):
                        self._send_json(400, {"error": "无效 event_uid"})
                        return
                    event["event_uid"] = item["event_uid"]
                events.append(event)
            if any(event["rule_id"].upper() in HUB_ONLY_RULES for event in events):
                self._send_json(400, {"error": "上报包含 Hub 专属规则"})
                return
            observed_ip = self._client_ip()
            client_ip = observed_ip or str(body.get("host_ip") or "")
            agent_version = str(body.get("agent_version") or "").strip()[:32]

            raw_findings = body.get("active_findings")
            active_findings = {}
            if isinstance(raw_findings, dict):
                for rule_id in runtime.db.STATEFUL_RULES:
                    targets = raw_findings.get(rule_id)
                    if isinstance(targets, list) and all(isinstance(t, str) and t.strip() for t in targets):
                        active_findings[rule_id] = {redact_node_secret(t, node_secret).strip()[:300] for t in targets}

            node_id = node["id"]
            try:
                published = self._store_ingest(
                    node_id, token_hash, redact_node_secret(os_info, node_secret), redact_node_secret(client_ip, node_secret),
                    metrics, redact_fields(collectors, node_secret), redact_fields(listening_ports, node_secret),
                    redact_fields(service_clients, node_secret), redact_node_secret(agent_version, node_secret),
                    events, active_findings, body.get("collector_health"), body.get("active_finding_keys"),
                    normalize_raid(redact_fields(body.get("raid"), node_secret)),
                    normalize_smart(redact_fields(body.get("smart"), node_secret)),
                )
            except sqlite3.Error as exc:
                LOG.error("Ingest transaction failed (%s)", type(exc).__name__)
                self._send_json(503, {"error": "上报暂时无法持久化，请稍后重试"})
                return
            if published is None:
                self._send_json(401, {"error": "无效或已禁用的节点 Token"})
                return
            for sc in service_clients:
                runtime.geoip.enqueue(sc["ip"], node_id=node_id)
            for event, should_notify in published:
                if event.get("src_ip"):
                    runtime.geoip.enqueue(event["src_ip"], node_id=node_id)
                runtime.publish_event(event, should_notify)
                if should_notify:
                    runtime.notifier.notify_event_async(event)
            runtime.sse.publish("heartbeat", {"node_id": node_id, "ingested": len(events)})
            # ingested counts acknowledged items, including durable duplicates.
            ack = {"ok": True, "ingested": len(events)}
            if batch_id is not None:
                ack["batch_id"] = batch_id
            if v3 or (strict_ack and self.headers.get("X-SecWatch-Delta") == "1"):
                fields = {k: body[k] for k in transfer.SNAPSHOT_FIELDS if k in body}
                if fields:
                    ack["base"] = runtime.report_bases.put(owner, transfer.encode(fields), replace=base)
            self._send_json(200, ack)

        def _store_ingest(
            self, node_id: str, token_hash: str, os_info: str, client_ip: str,
            metrics: Dict[str, Any], collectors: List[Any], listening_ports: List[Dict[str, Any]],
            service_clients: List[Dict[str, Any]], agent_version: str, events: List[Dict[str, Any]],
            active_findings: Dict[str, set[str]], reports=None, key_lists=None, raid=None, smart=None,
        ) -> Optional[List[Tuple[Dict[str, Any], bool]]]:
            # The heartbeat rechecks the token inside the transaction that writes the entire batch.
            published = []
            with runtime.db.tx(immediate=True):
                if runtime._stop.is_set():
                    return None
                heartbeat = runtime.db.record_node_heartbeat(
                    node_id,
                    os_info=os_info,
                    ip=client_ip,
                    metrics=metrics,
                    collectors=[str(c)[:32] for c in collectors],
                    listening_ports=listening_ports,
                    service_clients=service_clients,
                    agent_version=agent_version,
                    token_hash=token_hash,
                )
                if heartbeat is None:
                    return None
                was_offline, node_name, traffic_alert = heartbeat
                health = runtime.db.record_health(node_id, reports)
                runtime.db.record_raid(node_id, raid)
                runtime.db.record_smart(node_id, smart)
                active_findings = {rule:targets for rule, targets in active_findings.items()
                                   if health.get(COLLECTOR_RULES[rule], {}).get("status") == "ok"
                                   and not health[COLLECTOR_RULES[rule]]["stale"]}
                keys = {}
                if isinstance(key_lists, dict) and "PROC-302" in key_lists and "PROC-302" in active_findings:
                    values = key_lists["PROC-302"]
                    if isinstance(values, list) and all(isinstance(k, str) and 0 < len(k) <= 300 for k in values):
                        keys["PROC-302"] = set(values)
                    else:
                        active_findings.pop("PROC-302")

                if traffic_alert:
                    mode_labels = {"both": "双向合计", "out": "仅出站", "in": "仅入站", "max": "出入站取大值"}
                    used_gb = traffic_alert["used_bytes"] / (1024 ** 3)
                    traf_ev = runtime.db.insert_event(
                        node_id=node_id,
                        node_name=node_name,
                        rule_id="TRAF-701",
                        ts=int(time.time()),
                        severity=traffic_alert["severity"],
                        category="network",
                        title=f"月流量配额预警: {node_name} 已达 {traffic_alert['used_pct']:.1f}%",
                        summary=(
                            f"本周期（{traffic_alert['period_key']} 起，{mode_labels.get(traffic_alert['mode'], traffic_alert['mode'])}）"
                            f"已用 {used_gb:.2f} GB / 配额 {traffic_alert['quota_gb']:.1f} GB（触发 {traffic_alert['threshold']}% 阈值）"
                        ),
                        src_ip="",
                        target=traffic_alert["iface"] or node_id,
                        count=1,
                        status="open",
                        whitelisted=0,
                        raw=traffic_alert,
                    )
                    published.append((traf_ev, True))

                daily_alert = runtime.db.check_daily_traffic_alert(
                    node_id, runtime.config.daily_traffic_alert_gb,
                )
                if daily_alert:
                    total_gb = daily_alert["total_bytes"] / (1024 ** 3)
                    tx_gb = daily_alert["tx_bytes"] / (1024 ** 3)
                    rx_gb = daily_alert["rx_bytes"] / (1024 ** 3)
                    thr_gb = daily_alert["threshold_gb"]
                    daily_ev = runtime.db.insert_event(
                        node_id=node_id,
                        node_name=node_name,
                        rule_id="TRAF-702",
                        ts=int(time.time()),
                        severity="high",
                        category="network",
                        title=f"单日流量超限: {node_name} {daily_alert['day_key']} 已用 {total_gb:.2f} GB",
                        summary=(
                            f"{daily_alert['day_key']} 主网卡双向总流量已达 {total_gb:.2f} GB"
                            f"（↑ {tx_gb:.2f} GB / ↓ {rx_gb:.2f} GB），超过单日阈值 {thr_gb:g} GB"
                        ),
                        src_ip="",
                        target=daily_alert["iface"] or node_id,
                        count=1,
                        status="open",
                        whitelisted=0,
                        raw=daily_alert,
                    )
                    published.append((daily_ev, True))

                if was_offline:
                    latest_offline = runtime.db.get_latest_offline_event(node_id)
                    runtime.db.auto_resolve_offline_events(node_id)
                    now_rec = int(time.time())
                    rec_raw: Dict[str, Any] = {"recovered": True}
                    rec_summary = f"节点 {node_name} 已恢复心跳上报"
                    if latest_offline:
                        rec_raw["source_event_id"] = latest_offline["id"]
                        offline_raw = latest_offline.get("raw") if isinstance(latest_offline.get("raw"), dict) else {}
                        started_at = offline_raw.get("last_seen_at") or latest_offline.get("ts")
                        if type(started_at) in (int, float) and started_at > 0:
                            offline_sec = max(0, now_rec - int(started_at))
                            rec_raw["offline_seconds"] = offline_sec
                            rec_summary = f"节点 {node_name} 已恢复心跳上报（失联约 {_format_offline_duration(offline_sec)}）"
                    rec_ev = runtime.db.insert_event(
                        node_id=node_id,
                        node_name=node_name,
                        rule_id="NODE-902",
                        ts=now_rec,
                        severity="info",
                        category="hub",
                        title=f"节点恢复上线: {node_name}",
                        summary=rec_summary,
                        src_ip="",
                        target=node_id,
                        count=1,
                        status="resolved",
                        whitelisted=0,
                        raw=rec_raw,
                    )
                    published.append((rec_ev, True))

                published.extend(node_alerts.evaluate(
                    runtime.db, node_id, node_name, metrics, health,
                    {"disk": runtime.config.disk_alert_pct, "memory": runtime.config.memory_alert_pct,
                     "load": runtime.config.load_alert_pct}, int(time.time()), raid,
                    smart["disks"] if smart and smart["status"] == "on" else None,
                ))

                if events:
                    whitelist_rules = runtime.db.list_whitelist()
                    now = int(time.time())
                    pre_batch_max_id = runtime.db.get_max_event_id()
                    accepted_events: List[Dict[str, Any]] = []
                    for norm in events:
                        uid = norm.get("event_uid")
                        if uid and not runtime.db.accept_event_once(node_id, uid, now):
                            continue
                        accepted_events.append(norm)
                    # Pre-scan deduplicated same-batch SSH-101 explicit failures for order-independent correlation.
                    batch_ssh101: Dict[str, List[Dict[str, Any]]] = {}
                    for item in accepted_events:
                        if item.get("rule_id") != "SSH-101" or not item.get("src_ip"):
                            continue
                        _s, st_chk, wl_chk = apply_whitelist(item, node_id, whitelist_rules)
                        if st_chk == "ignored" or wl_chk:
                            continue
                        raw_item = item.get("raw") if isinstance(item.get("raw"), dict) else {}
                        reasons = raw_item.get("reasons") if isinstance(raw_item.get("reasons"), dict) else {}
                        pf = reasons.get("password_fail") if type(reasons.get("password_fail")) is int and reasons.get("password_fail") > 0 else 0
                        pkf = reasons.get("pubkey_fail") if type(reasons.get("pubkey_fail")) is int and reasons.get("pubkey_fail") > 0 else 0
                        exp = raw_item.get("explicit_fail_count")
                        total_exp = exp if type(exp) is int and exp >= 0 else (pf + pkf)
                        if total_exp > 0:
                            batch_ssh101.setdefault(item["src_ip"], []).append({
                                "ev_ts": min(item["ts"], now + 300) if item["ts"] is not None else now,
                                "total": total_exp,
                                "password_fail": pf,
                                "pubkey_fail": pkf,
                                "first_fail_seq": raw_item.get("first_fail_seq"),
                                "last_fail_seq": raw_item.get("last_fail_seq"),
                                "batch_source": raw_item.get("batch_source"),
                            })
                    for norm in accepted_events:
                        ev_ts = min(norm["ts"], now + 300) if norm["ts"] is not None else now
                        sev, status, wl_flag = apply_whitelist(norm, node_id, whitelist_rules)
                        active_targets = active_findings.get(norm["rule_id"])
                        recovered = active_targets is not None and norm["target"] not in active_targets
                        if norm["rule_id"] in keys:
                            recovered = finding_key(norm["rule_id"], norm["target"], norm["raw"]) not in keys[norm["rule_id"]]
                        rule_id = norm["rule_id"]
                        raw = dict(norm["raw"])
                        raw.pop("target_gone_at_ingest", None)
                        raw.pop("cross_node_attack", None)
                        if rule_id == "DOCK-502" and status == "open" and wl_flag == 0:
                            sev = node_alerts.container_severity(runtime.db, norm, node_id, ev_ts)
                        # Correlate SSH-102 with prior 15-minute SSH-101 explicit auth failures from same source.
                        if rule_id == "SSH-102" and status == "open" and wl_flag == 0 and norm["src_ip"]:
                            prior = runtime.db.count_prior_ssh_explicit_fails(
                                node_id, norm["src_ip"], ev_ts - 900, ev_ts, max_id=pre_batch_max_id,
                            )
                            total_exp = prior["total"]
                            pwd_fails = prior["password_fail"]
                            pub_fails = prior["pubkey_fail"]
                            login_seq = raw.get("batch_seq")
                            login_src = raw.get("batch_source")
                            has_exact_prior = (
                                type(raw.get("prior_batch_explicit_fails")) is int
                                and raw["prior_batch_explicit_fails"] >= 0
                            )
                            same_ts_exact_applied = False
                            for b101 in batch_ssh101.get(norm["src_ip"], ()):
                                if b101["ev_ts"] < ev_ts and b101["ev_ts"] >= ev_ts - 900:
                                    total_exp += b101["total"]
                                    pwd_fails += b101["password_fail"]
                                    pub_fails += b101["pubkey_fail"]
                                elif b101["ev_ts"] == ev_ts and login_src and b101.get("batch_source") == login_src:
                                    if has_exact_prior:
                                        if not same_ts_exact_applied:
                                            same_ts_exact_applied = True
                                            p_exp = raw["prior_batch_explicit_fails"]
                                            p_pwd = raw.get("prior_batch_password_fails")
                                            p_pub = raw.get("prior_batch_pubkey_fails")
                                            total_exp += p_exp
                                            pwd_fails += p_pwd if type(p_pwd) is int and p_pwd > 0 else 0
                                            pub_fails += p_pub if type(p_pub) is int and p_pub > 0 else 0
                                    elif (
                                        type(login_seq) is int
                                        and type(b101.get("last_fail_seq")) is int
                                        and b101["last_fail_seq"] < login_seq
                                    ):
                                        total_exp += b101["total"]
                                        pwd_fails += b101["password_fail"]
                                        pub_fails += b101["pubkey_fail"]
                            method = str(raw.get("method") or "").lower()
                            escalate = (
                                (pwd_fails >= 10 or (pwd_fails > 0 and total_exp >= 10) or pub_fails >= 15)
                                if method == "publickey"
                                else total_exp >= 10
                            )
                            if escalate:
                                sev = "critical"
                                raw["correlated_brute_force"] = {
                                    "window_seconds": 900,
                                    "prior_explicit_fails": total_exp,
                                    "password_fail": pwd_fails,
                                    "pubkey_fail": pub_fails,
                                }
                            other, nodes = runtime.db.ssh_fails_on_other_nodes(
                                node_id, norm["src_ip"], ev_ts - CROSS_NODE_SECONDS, ev_ts,
                            )
                            # A stored key can be rejected often on healthy hosts, so only passwords count there.
                            if other["password_fail" if method == "publickey" else "total"] >= CROSS_NODE_FAILS:
                                sev = "critical"
                                raw["cross_node_attack"] = {
                                    "window_seconds": CROSS_NODE_SECONDS,
                                    "fails": other["total"],
                                    "node_count": len(nodes),
                                    "nodes": nodes[:3],
                                }
                        target_gone = recovered and sev in {"critical", "high"}
                        web_success = rule_id == "WEB-401" and web_probe_succeeded(raw)
                        perimeter_noise = sev == "medium" and rule_id in AUTO_RESOLVED_PERIMETER_RULES
                        should_archive = sev == "info" or (recovered and not target_gone) or perimeter_noise
                        if status == "open" and should_archive and not web_success:
                            status = "resolved"
                        if norm["rule_id"] in runtime.db.STATEFUL_RULES:
                            stored, should_notify = runtime.db.upsert_stateful_event(
                                node_id=node_id,
                                node_name=node_name,
                                rule_id=norm["rule_id"],
                                ts=ev_ts,
                                severity=sev,
                                category=norm["category"],
                                title=norm["title"],
                                summary=norm["summary"],
                                src_ip=norm["src_ip"],
                                target=norm["target"],
                                count=norm["count"],
                                status=status,
                                whitelisted=wl_flag,
                                raw=raw,
                                target_gone=target_gone,
                            )
                        else:
                            stored = runtime.db.insert_event(
                                node_id=node_id,
                                node_name=node_name,
                                rule_id=norm["rule_id"],
                                ts=ev_ts,
                                severity=sev,
                                category=norm["category"],
                                title=norm["title"],
                                summary=norm["summary"],
                                src_ip=norm["src_ip"],
                                target=norm["target"],
                                count=norm["count"],
                                status=status,
                                whitelisted=wl_flag,
                                raw=raw,
                            )
                            should_notify = not recovered
                        published.append((stored, should_notify))

                auto_resolved = runtime.db.reconcile_stateful_events(node_id, active_findings, finding_keys=keys)
                if auto_resolved:
                    published.append(({"reconciled": auto_resolved, "node_id": node_id}, False))
                for event, should_notify in published:
                    if should_notify:
                        runtime.notifier.stage(event)
            return published

        def _handle_list_events(self, qs: Dict[str, List[str]]) -> None:
            def _q(name: str, default: str = "") -> str:
                vals = qs.get(name)
                return vals[0].strip() if vals else default

            def _qi(name: str, default: int) -> int:
                try:
                    return int(_q(name, str(default)))
                except ValueError:
                    return default

            try:
                since_hours, offset = int(_q("since_hours", "0")), int(_q("offset", "0"))
            except ValueError:
                since_hours = offset = -1
            if not 0 <= since_hours <= MAX_SINCE_HOURS or not 0 <= offset <= MAX_SQLITE_ID:
                self._send_json(400, {"error": "参数无效"})
                return
            items, total = runtime.db.query_events(
                guest=bool(self.guest),
                node_id=_q("node_id"),
                severity=_q("severity"),
                category=_q("category"),
                rule_id=_q("rule_id"),
                status=_q("status"),
                src_ip=_q("src_ip"),
                q=_q("q"),
                since_hours=since_hours,
                limit=_qi("limit", 50),
                offset=offset,
            )
            lang = self.lang
            self._localize_geo(items, lang)
            for item in items:
                view = i18n.presentation(item, lang)
                view.pop("action_steps")
                item.update(view)
                if "X-SecWatch-Base" in self.headers:
                    for key in ("raw", "first_raw", "instance_samples"):
                        item.pop(key, None)
            self._send_dashboard({"events": items, "total": total})

        def _handle_get_event(self, event_id: int) -> None:
            ev = runtime.db.get_event(event_id, guest=bool(self.guest))
            if not ev:
                self._send_json(404, {"error": "事件不存在"})
                return
            lang = self.lang
            self._localize_geo([ev], lang)
            ev.update(i18n.presentation(ev, lang))
            ev["recent_clues"] = i18n.clues(runtime.db.recent_clue_data(ev, guest=bool(self.guest)), lang)
            ev["can_whitelist"] = ev["status"] == "open" and can_whitelist_source(
                ev["node_id"], ev["rule_id"], ev["src_ip"]
            )
            hidden = self.guest and ev["rule_id"] == "SVC-501"
            ev["remediation_commands"] = i18n.commands(dict(ev, src_ip="") if hidden else ev, lang)
            self._send_json(200, {"event": ev})

        def _handle_patch_event(self, event_id: int) -> None:
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            status = str(body.get("status") or "").strip().lower()
            if status not in VALID_STATUSES:
                self._send_json(400, {"error": "无效的状态值"})
                return
            if not self._admin_write(runtime.db.update_event_status, event_id, status):
                self._send_json(404, {"error": "事件不存在"})
                return
            runtime.sse.publish("event_update", {"id": event_id, "status": status, "notify": False})
            runtime.notifier.request_sync()
            self._send_json(200, {"ok": True, "status": status})

        def _handle_batch_status(self) -> None:
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            status = str(body.get("status") or "").strip().lower()
            raw_ids = body.get("ids")
            if status not in VALID_STATUSES or not isinstance(raw_ids, list):
                self._send_json(400, {"error": "参数无效"})
                return
            expected_raw = body.get("expected_status")
            expected_status: Optional[str] = None
            if expected_raw is not None and str(expected_raw).strip() != "":
                expected_status = str(expected_raw).strip().lower()
                if expected_status not in VALID_STATUSES:
                    self._send_json(400, {"error": "expected_status 参数无效"})
                    return
            ids = []
            for item in raw_ids[:500]:
                try:
                    event_id = int(item)
                except (TypeError, ValueError, OverflowError):
                    continue
                if 1 <= event_id <= MAX_SQLITE_ID:
                    ids.append(event_id)
            ids = list(dict.fromkeys(ids))
            updated = self._admin_write(
                runtime.db.batch_update_event_status, ids, status, expected_status=expected_status,
            )
            skipped = max(0, len(ids) - updated)
            runtime.sse.publish("event_update", {"updated": updated, "notify": False})
            runtime.notifier.request_sync()
            self._send_json(200, {"ok": True, "updated": updated, "skipped": skipped})

        def _handle_resolve_stale(self) -> None:
            cutoff = int(time.time()) - runtime.config.retention_high_days * 86400
            updated = self._admin_write(runtime.db.resolve_stale_events, cutoff)
            LOG.info("Admin action=resolve_stale updated=%d", updated)
            runtime.sse.publish("event_update", {"updated": updated, "notify": False})
            runtime.notifier.request_sync()
            self._send_json(200, {"ok": True, "updated": updated})

        def _handle_create_node(self) -> None:
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            name = str(body.get("name") or "").strip()
            if not name:
                self._send_json(400, {"error": "节点名称不能为空"})
                return
            node_id = f"node-{secrets.token_hex(4)}"
            plain_token, token_hash = generate_agent_token()
            node = self._admin_write(runtime.db.create_node, node_id, name, token_hash)
            LOG.info("Admin action=create_node target=%s", node_id)
            self._send_json(201, {"node": _public_node(node), "token": plain_token})

        def _handle_patch_node(self, node_id: str) -> None:
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            name = str(body["name"]).strip() if "name" in body else None
            enabled = bool(body["enabled"]) if "enabled" in body else None
            if not self._admin_write(runtime.db.update_node_meta, node_id, name=name, enabled=enabled):
                self._send_json(404, {"error": "节点不存在或无更新项"})
                return
            LOG.info("Admin action=patch_node target=%s enabled=%s", node_id, enabled)
            self._send_json(200, {"ok": True})

        def _handle_reorder_nodes(self) -> None:
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            raw_ids = body.get("node_ids")
            if not isinstance(raw_ids, list) or not all(isinstance(x, str) for x in raw_ids):
                self._send_json(400, {"error": "node_ids 必须为字符串列表"})
                return
            if not self._admin_write(runtime.db.reorder_nodes, raw_ids):
                self._send_json(400, {"error": "没有可排序的有效节点"})
                return
            latest_ver = get_latest_agent_version()
            nodes = _annotate_nodes_version(
                runtime.db.list_nodes(mask_ip=runtime.config.mask_node_ip),
                latest_ver,
            )
            runtime.sse.publish("heartbeat", {"reordered": True})
            self._send_json(200, {"ok": True, "nodes": nodes})

        def _handle_put_node_traffic(self, node_id: str) -> None:
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            try:
                quota_gb = float(body.get("quota_gb", 0) or 0)
                reset_day = int(body.get("reset_day", 1) or 1)
            except (TypeError, ValueError, OverflowError):
                self._send_json(400, {"error": "配额或重置日格式无效"})
                return
            if not math.isfinite(quota_gb):
                self._send_json(400, {"error": "配额必须为有限数值"})
                return
            mode = str(body.get("mode") or "both").strip().lower()
            cal_raw = body.get("calibrated_used_gb")
            cal_gb: Optional[float] = None
            if cal_raw is not None and str(cal_raw).strip() != "":
                try:
                    cal_gb = float(cal_raw)
                except (TypeError, ValueError, OverflowError):
                    self._send_json(400, {"error": "校准已用流量格式无效"})
                    return
                if not math.isfinite(cal_gb) or cal_gb * 1024**3 > MAX_SAFE_INTEGER:
                    self._send_json(400, {"error": "校准已用流量超出范围"})
                    return
            reset_usage = bool(body.get("reset_usage", False))
            updated = self._admin_write(
                runtime.db.update_node_traffic_config, node_id,
                quota_gb=quota_gb,
                mode=mode,
                reset_day=reset_day,
                calibrated_used_gb=cal_gb,
                reset_usage=reset_usage,
                mask_ip=runtime.config.mask_node_ip,
            )
            if not updated:
                self._send_json(404, {"error": "节点不存在"})
                return
            runtime.sse.publish("heartbeat", {"node_id": node_id, "traffic_updated": True})
            self._send_json(200, {"ok": True, "node": _public_node(updated)})

        def _handle_rotate_token(self, node_id: str) -> None:
            plain_token, token_hash = generate_agent_token()
            rotation = self._admin_write(runtime.db.update_node_token, node_id, token_hash)
            if rotation is None:
                self._send_json(404, {"error": "节点不存在"})
                return
            LOG.info("Admin action=rotate_token target=%s", node_id)
            self._send_json(200, {"ok": True, "node_id": node_id, "token": plain_token, **rotation})

        def _handle_view_collector_issues(self) -> None:
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            keys = body.get("keys")
            if (not isinstance(keys, list) or len(keys) > 256
                    or not all(isinstance(key, str) and 0 < len(key) <= 512 for key in keys)):
                self._send_json(400, {"error": "keys 必须为最多 256 项的有效字符串列表"})
                return
            result = self._admin_write(runtime.db.mark_collector_issues_viewed, keys)
            LOG.info("Admin action=view_collector_issues count=%s", result["viewed_count"])
            self._send_json(200, {"ok": True, **result})

        def _handle_retire_collector(self, node_id: str, collector: str) -> None:
            try:
                health = self._admin_write(runtime.db.retire_node_collector, node_id, collector)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            if health is None:
                self._send_json(404, {"error": "节点不存在"})
                return
            LOG.info("Admin action=retire_collector target=%s:%s", node_id, collector)
            runtime.sse.publish("node_update", {"node_id": node_id, "collector_retired": collector})
            self._send_json(200, {"ok": True, "health": health})

        def _handle_event_whitelist(self, event_id: int) -> None:
            outcome, ev, rule = self._admin_write(
                runtime.db.whitelist_event_source, event_id, note=i18n.tr(self.lang, "从事件 #{id} 一键加白", id=event_id),
            )
            if outcome == "not_found":
                self._send_json(404, {"error": "事件不存在"})
                return
            if outcome == "already_handled":
                self._send_json(409, {"error": "此事件已处理"})
                return
            if outcome != "ok":
                self._send_json(400, {"error": "此事件不支持来源 IP 加白"})
                return
            LOG.info("Admin action=event_whitelist target=%s rule_id=%s", event_id, rule["rule_id"])
            runtime.sse.publish("event_update", {"id": event_id, "status": "ignored", "notify": False})
            runtime.notifier.request_sync()
            self._localize_geo([ev], self.lang)
            self._send_json(200, {"ok": True, "event": ev, "rule": rule})

        def _handle_create_whitelist(self) -> None:
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            src_ip = str(body.get("src_ip_or_cidr") or "").strip()
            rule_id = str(body.get("rule_id") or "").strip()
            category = str(body.get("category") or "").strip()
            keyword = str(body.get("keyword") or "").strip()
            if not any([src_ip, rule_id, category, keyword]):
                self._send_json(400, {"error": "至少填写一项匹配条件（IP/CIDR、规则编号、分类或关键字）"})
                return
            created = self._admin_write(
                runtime.db.create_whitelist,
                node_id=str(body.get("node_id") or ""),
                src_ip_or_cidr=src_ip,
                rule_id=rule_id,
                category=category,
                keyword=keyword,
                action=str(body.get("action") or "ignore"),
                note=str(body.get("note") or ""),
            )
            LOG.info("Admin action=create_whitelist target=%s", created["id"])
            self._send_json(201, {"rule": created})

        def _handle_put_notifications(self) -> None:
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            updates: Dict[str, str] = {}
            if "telegram_bot_token" in body:
                if not isinstance(body["telegram_bot_token"], str):
                    self._send_json(400, {"error": "Telegram Bot Token 必须是字符串"})
                    return
                tok = body["telegram_bot_token"].strip()
                if tok != "__KEEP__":
                    if tok and not TELEGRAM_TOKEN_PATTERN.fullmatch(tok):
                        self._send_json(400, {"error": "Telegram Bot Token 格式无效"})
                        return
                    updates["telegram_bot_token"] = tok
            if "telegram_chat_id" in body:
                updates["telegram_chat_id"] = str(body["telegram_chat_id"] or "").strip()
            for key in ("telegram_interactive", "telegram_group_actions", "notify_recovery"):
                if key in body:
                    if type(body[key]) is not bool:
                        self._send_json(400, {"error": f"{key} 必须是布尔值"})
                        return
                    updates[key] = "1" if body[key] else "0"
            if "telegram_allowed_user_ids" in body:
                try:
                    ids = parse_telegram_user_ids(body["telegram_allowed_user_ids"])
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                updates["telegram_allowed_user_ids"] = ",".join(map(str, ids))
            if "webhook_url" in body:
                wh = str(body["webhook_url"] or "").strip()
                if wh != "__KEEP__":
                    if wh and not is_safe_webhook_url(wh, allow_private=runtime.config.allow_private_webhook):
                        self._send_json(400, {"error": "Webhook URL 必须为合法 HTTP/HTTPS 地址（禁止回环、链路本地及云元数据地址）"})
                        return
                    updates["webhook_url"] = wh
            if "notify_cooldown_seconds" in body:
                cooldown = body["notify_cooldown_seconds"]
                if type(cooldown) is not int or not 0 <= cooldown <= MAX_NOTIFY_COOLDOWN:
                    self._send_json(400, {"error": "通知冷却时间须为 0 至 604800 的整数秒"})
                    return
                updates["notify_cooldown_seconds"] = str(cooldown)
            self._admin_write(runtime.db.set_settings, updates)
            LOG.info("Admin action=put_notifications keys=%s", ",".join(sorted(updates)))
            runtime.telegram_bot.wake()
            self._send_json(200, {"ok": True})

        def _handle_sse(self, token_hash: str, *, compact=False) -> None:
            def valid():
                if self.guest:
                    return guests.session(runtime.db, token_hash)
                return runtime.db.get_session_user(token_hash)

            # The canonical username is unique and shared by every session of the account.
            q = runtime.sse.subscribe(compact=compact, guest_name=self.guest["username"] if self.guest else None)
            if q is None:
                self._send_json(503, {"error": "实时连接数已达上限"})
                return
            try:
                self.close_connection = True
                self.connection.settimeout(SSE_WRITE_TIMEOUT)
                if runtime._stop.is_set() or not valid():
                    self._send_json(401, {"error": "未登录或会话已过期"})
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.send_header("X-Accel-Buffering", "no")
                self.end_headers()
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()
                last_write = time.monotonic()
                while not runtime._stop.is_set():
                    try:
                        msg = q.get(timeout=SSE_SESSION_CHECK_INTERVAL)
                    except queue.Empty:
                        msg = None
                    if runtime._stop.is_set() or not valid():
                        break
                    if msg is None and time.monotonic() - last_write < SSE_PING_INTERVAL:
                        continue
                    if self.guest and msg is not None:
                        # Guests only need refresh signals. Never forward broadcast data.
                        kind = msg.partition("\n")[0]
                        if kind not in {"event: event", "event: event_update", "event: heartbeat", "event: node_update"}:
                            continue
                        msg = kind + "\ndata: {}\n\n"
                    self.wfile.write(msg.encode("utf-8") if msg is not None else b"event: ping\ndata: {}\n\n")
                    self.wfile.flush()
                    last_write = time.monotonic()
            except OSError:
                pass
            finally:
                self.close_connection = True
                runtime.sse.unsubscribe(q)

    return SecWatchHandler


def _format_offline_duration(seconds: int) -> str:
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds} 秒"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} 分钟"
    hours = minutes // 60
    rem_minutes = minutes % 60
    return f"{hours} 小时 {rem_minutes} 分钟" if rem_minutes else f"{hours} 小时"


def create_server(config: Optional[HubConfig] = None) -> Tuple[ThreadingHTTPServer, HubRuntime]:
    runtime = HubRuntime(config)
    handler_cls = make_handler(runtime)

    class ReusableThreadingHTTPServer(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True
        request_queue_size = 64

        def __init__(self, address, handler):
            self._slots = threading.BoundedSemaphore(MAX_HTTP_CONNECTIONS)
            self._pending = {}
            self._queued = {}
            self._selector = None
            self._stop_loop = False
            self._loop_done = threading.Event()
            self._requests = {}
            self._network_only = set()
            self._changed = threading.Condition()
            super().__init__(address, handler)

        def serve_forever(self, poll_interval=0.05):
            # The stock loop only watches the listening socket, so a header that arrives just
            # after its connection would sit until the next poll. Watch those sockets as well.
            self._loop_done.clear()
            try:
                with selectors.DefaultSelector() as selector:
                    self._selector = selector
                    selector.register(self, selectors.EVENT_READ)
                    while not self._stop_loop:
                        timeout = min(poll_interval, REQUEST_QUEUE_POLL) if self._queued else poll_interval
                        ready = selector.select(timeout)
                        if self._stop_loop:
                            break
                        if any(key.fileobj is self for key, _ in ready):
                            self._handle_request_noblock()
                        self.service_actions()
            finally:
                self._selector = None
                self._stop_loop = False
                self._loop_done.set()

        def shutdown(self):
            self._stop_loop = True
            self._loop_done.wait()

        def _unwatch(self, conn):
            if self._selector is not None:
                try:
                    self._selector.unregister(conn)
                except (KeyError, ValueError):
                    pass

        def _reject(self, conn, status=b"503 Service Unavailable"):
            try:
                conn.setblocking(False)
                conn.sendall(b"HTTP/1.1 " + status + b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            finally:
                self.shutdown_request(conn)

        def process_request(self, request, client_address):
            # Do not start a thread until the full header is ready. At saturation,
            # replace the oldest incomplete header so new health/Agent connections get a look.
            with self._changed:
                if runtime._stop.is_set():
                    self._reject(request)
                    return
                if len(self._pending) >= MAX_PENDING_HEADERS:
                    oldest = next(iter(self._pending))
                    self._pending.pop(oldest)
                    self._unwatch(oldest)
                    self._reject(oldest)
                request.setblocking(False)
                self._pending[request] = (client_address, time.monotonic() + HTTP_HEADER_SECONDS)
                if self._selector is not None:
                    self._selector.register(request, selectors.EVENT_READ)

        def service_actions(self):
            with self._changed:
                self._start_queued()
                for conn, (addr, deadline) in list(reversed(self._pending.items())):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        self._pending.pop(conn)
                        self._unwatch(conn)
                        self._reject(conn, b"408 Request Timeout")
                        continue
                    try:
                        head = conn.recv(MAX_HEADER_BYTES + 1, socket.MSG_PEEK)
                    except BlockingIOError:
                        continue
                    except OSError:
                        head = b""
                    # Peeked bytes stay readable, so watching a partial header would spin.
                    # The regular poll picks up the rest.
                    self._unwatch(conn)
                    end = HEADER_END.search(head)
                    if not head or (not end and len(head) > MAX_HEADER_BYTES):
                        self._pending.pop(conn)
                        self._reject(conn, b"431 Request Header Fields Too Large" if head else b"400 Bad Request")
                    elif end:
                        self._pending.pop(conn)
                        counts = tuple(self._requests.values())
                        health_probe = (HEALTH_REQUEST_LINE.match(head)
                                        and counts.count("health_headers") + counts.count("health") < HEALTH_RESERVED)
                        if health_probe:
                            self._start_request(conn, addr, deadline, "health_headers")
                        elif len(self._queued) < MAX_QUEUED_REQUESTS:
                            wait_until = min(deadline, time.monotonic() + REQUEST_QUEUE_SECONDS)
                            self._queued[conn] = (addr, deadline, wait_until)
                        else:
                            self._reject(conn)
                self._start_queued()

        def _start_queued(self):
            """Start complete requests in arrival order as parser slots free up."""
            for conn, (addr, deadline, wait_until) in list(self._queued.items()):
                if time.monotonic() >= wait_until:
                    self._queued.pop(conn)
                    self._reject(conn)
                elif tuple(self._requests.values()).count("headers") < MAX_HEADER_PARSERS:
                    self._queued.pop(conn)
                    self._start_request(conn, addr, deadline, "headers")

        def _start_request(self, conn, addr, deadline, kind):
            if not self._slots.acquire(blocking=False):
                self._reject(conn)
                return
            conn.settimeout(max(0.001, deadline - time.monotonic()))
            self._requests[conn] = kind
            try:
                super().process_request(conn, addr)
            except BaseException:
                self._requests.pop(conn)
                self._slots.release()
                raise

        def admit(self, conn, kind):
            with self._changed:
                if runtime._stop.is_set():
                    return False
                counts = tuple(self._requests.values())
                if kind == "health":
                    admitted = (
                        self._requests[conn] == "health_headers"
                        or counts.count("health_headers") + counts.count("health") < HEALTH_RESERVED
                    )
                elif kind == "ingest" and counts.count("ingest") < INGEST_RESERVED:
                    admitted = True
                else:
                    admitted = counts.count("session") + counts.count("ordinary") + counts.count("guest") < MAX_SHARED_REQUESTS
                    if kind == "ordinary":
                        admitted = admitted and counts.count("ordinary") < MAX_UNAUTHENTICATED
                    elif kind == "guest":
                        admitted = admitted and counts.count("guest") < MAX_GUEST_REQUESTS
                    elif kind == "ingest":
                        kind = "session"  # Borrow an available slot from the shared pool.
                if admitted:
                    self._requests[conn] = kind
                return admitted

        def mark_network_only(self, conn):
            # The notifier guards its remaining settings reads with the stop flag.
            with self._changed:
                self._network_only.add(conn)
                self._changed.notify_all()

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                with self._changed:
                    self._slots.release()
                    self._requests.pop(request)
                    self._network_only.discard(request)
                    self._changed.notify_all()

        def stop_requests(self):
            with self._changed:
                for conn in (*self._pending, *self._queued):
                    self.shutdown_request(conn)
                self._pending.clear()
                self._queued.clear()
                for conn in self._requests:
                    try:
                        conn.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                self._changed.wait_for(lambda: self._network_only.issuperset(self._requests))

    server = ReusableThreadingHTTPServer((runtime.config.host, runtime.config.port), handler_cls)
    runtime.server = server
    return server, runtime


def main() -> None:
    server, runtime = create_server()
    shutting_down = False

    def request_shutdown(signum, frame):
        nonlocal shutting_down
        if not shutting_down:
            shutting_down = True
            threading.Thread(target=server.shutdown, name="http-shutdown", daemon=True).start()

    signal.signal(signal.SIGTERM, request_shutdown)
    signal.signal(signal.SIGINT, request_shutdown)
    runtime.start_background()
    print(f"[SecWatch Hub] Listening on http://{runtime.config.host}:{runtime.config.port}", flush=True)
    if runtime.config.trust_proxy and not runtime.config.trusted_proxies:
        print(
            "[SecWatch Hub] Warning: SECWATCH_TRUST_PROXY=true with empty SECWATCH_TRUSTED_PROXIES "
            "trusts loopback/RFC1918/link-local peers for X-Forwarded-For. "
            "Set SECWATCH_TRUSTED_PROXIES explicitly behind a reverse proxy.",
            flush=True,
        )
    if runtime.initial_password_path:
        print(f"[SecWatch Hub] Retrieve initial password from {runtime.initial_password_path} "
              "and remove that file after changing the password.", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        runtime.stop()


if __name__ == "__main__":
    main()
