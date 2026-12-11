"""Main HTTP server, REST API, SSE broadcaster, and background tasks for SecWatch Hub."""

import hashlib
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import queue
import re
import secrets
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.parse

from hub.auth import (
    attempt_login,
    build_otpauth_uri,
    ensure_initial_admin,
    generate_agent_token,
    generate_totp_secret,
    hash_password,
    sha256_hex,
    verify_password,
    verify_totp,
)
from hub.config import HUB_VERSION, HubConfig, load_config
from hub.db import Database
from hub.geoip import GeoIPWorker
from hub.notifier import Notifier
from hub.qrcode_svg import make_qr_svg
from hub.rules import (
    VALID_STATUSES,
    apply_whitelist,
    build_remediation_commands,
    list_rules_dict,
    normalize_event,
)


STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
STATIC_INDEX_PATH = os.path.join(STATIC_DIR, "index.html")
STATIC_AGENT_PATH = os.path.join(STATIC_DIR, "secwatch_agent.py")
STATIC_UPDATER_PATH = os.path.join(STATIC_DIR, "secwatch-update")
STATIC_INSTALLER_PATH = os.path.join(STATIC_DIR, "install-agent.sh")
STATIC_SERVICE_TMPL_PATH = os.path.join(STATIC_DIR, "secwatch-agent.service.tmpl")
SESSION_COOKIE_NAME = "secwatch_sid"


class SSEBroker:
    """Thread-safe Server-Sent Events fan-out broker."""

    def __init__(self, max_clients: int = 32) -> None:
        self.max_clients = max_clients
        self._lock = threading.Lock()
        self._clients: List["queue.Queue[str]"] = []

    def subscribe(self) -> Optional["queue.Queue[str]"]:
        q: "queue.Queue[str]" = queue.Queue(maxsize=128)
        with self._lock:
            if len(self._clients) >= self.max_clients:
                return None
            self._clients.append(q)
            return q

    def unsubscribe(self, q: "queue.Queue[str]") -> None:
        with self._lock:
            if q in self._clients:
                self._clients.remove(q)

    def publish(self, event_name: str, payload: Dict[str, Any]) -> None:
        msg = f"event: {event_name}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
        with self._lock:
            clients = list(self._clients)
        for q in clients:
            try:
                q.put_nowait(msg)
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait(msg)
                except Exception:
                    pass


class HubRuntime:
    """Holds shared Hub services and background maintenance threads."""

    def __init__(self, config: Optional[HubConfig] = None) -> None:
        self.config = config or load_config()
        self.db = Database(self.config.db_path)
        self.generated_password = ensure_initial_admin(self.db, self.config)
        self.geoip = GeoIPWorker(self.db, self.config)
        self.notifier = Notifier(self.db, self.config)
        self.sse = SSEBroker(max_clients=self.config.max_sse_clients)
        self._stop = threading.Event()
        self._bg_threads: List[threading.Thread] = []
        with open(STATIC_INDEX_PATH, "r", encoding="utf-8") as fh:
            self.index_html_bytes = fh.read().encode("utf-8")

    def start_background(self) -> None:
        self.geoip.start()
        t_offline = threading.Thread(target=self._offline_loop, name="offline-watchdog", daemon=True)
        t_cleanup = threading.Thread(target=self._cleanup_loop, name="retention-cleanup", daemon=True)
        t_offline.start()
        t_cleanup.start()
        self._bg_threads.extend([t_offline, t_cleanup])

    def stop(self) -> None:
        self._stop.set()
        self.geoip.stop()
        self.db.close()

    def check_offline_nodes_once(self) -> List[Dict[str, Any]]:
        cutoff = int(time.time()) - self.config.offline_seconds
        newly_offline = self.db.find_newly_offline_nodes(cutoff)
        for node in newly_offline:
            ev = self.db.insert_event(
                node_id=node["id"],
                node_name=node["name"],
                rule_id="NODE-902",
                ts=int(time.time()),
                severity="high",
                category="hub",
                title=f"节点失联: {node['name']}",
                summary=f"节点 {node['name']} 超过 {self.config.offline_seconds} 秒未上报心跳",
                src_ip="",
                target=node["id"],
                count=1,
                status="open",
                whitelisted=0,
                raw={"last_seen_at": node["last_seen_at"]},
            )
            self.sse.publish("event", ev)
            self.notifier.notify_event_async(ev)
        if newly_offline:
            self.sse.publish("node_update", {"offline": [n["id"] for n in newly_offline]})
        return newly_offline

    def _offline_loop(self) -> None:
        while not self._stop.wait(30.0):
            try:
                self.check_offline_nodes_once()
            except Exception:
                pass

    def _cleanup_loop(self) -> None:
        while not self._stop.wait(3600.0):
            try:
                self.db.cleanup_expired(
                    high_days=self.config.retention_high_days,
                    medium_days=self.config.retention_medium_days,
                    info_days=self.config.retention_info_days,
                )
            except Exception:
                pass

    def emit_hub_lockout_event(self, ip: str, failures: int) -> None:
        ev = self.db.insert_event(
            node_id="hub",
            node_name="SecWatch Hub",
            rule_id="HUB-901",
            ts=int(time.time()),
            severity="high",
            category="hub",
            title="监控看板登录遭到爆破并已锁定 IP",
            summary=f"来源 IP {ip} 短时间连续 {failures} 次登录失败，已自动锁定",
            src_ip=ip,
            target="/api/auth/login",
            count=failures,
            status="open",
            whitelisted=0,
            raw={"ip": ip, "failures": failures},
        )
        self.geoip.enqueue(ip)
        self.sse.publish("event", ev)
        self.notifier.notify_event_async(ev)


def get_latest_agent_version(runtime: HubRuntime) -> str:
    """Read AGENT_VERSION from hosted secwatch_agent.py (or fall back to HUB_VERSION)."""
    override = os.path.join(os.path.dirname(runtime.config.db_path), "secwatch_agent.py")
    for p in (override, STATIC_AGENT_PATH):
        if p and os.path.isfile(p):
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as fh:
                    head = fh.read(2048)
                m = re.search(r'^AGENT_VERSION\s*=\s*["\']([^"\']+)["\']', head, re.MULTILINE)
                if m:
                    return m.group(1).strip()
            except OSError:
                pass
    return HUB_VERSION


def _annotate_nodes_version(nodes: List[Dict[str, Any]], latest_ver: str) -> List[Dict[str, Any]]:
    for n in nodes:
        ver = str(n.get("agent_version") or "")
        n["needs_update"] = (ver != latest_ver)
    return nodes


def make_handler(runtime: HubRuntime):
    """Create HTTP handler class bound to HubRuntime."""

    class SecWatchHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            # Keep stdout clean in tests; errors can be traced via stderr if needed
            return

        def _client_ip(self) -> str:
            if runtime.config.trust_proxy:
                xff = self.headers.get("X-Forwarded-For", "").strip()
                if xff:
                    return xff.split(",")[0].strip()[:64]
                xri = self.headers.get("X-Real-IP", "").strip()
                if xri:
                    return xri[:64]
            return self.client_address[0] if self.client_address else ""

        def _read_json_body(self) -> Tuple[Optional[Dict[str, Any]], int]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None, 400
            if length <= 0:
                return {}, 200
            if length > runtime.config.max_body_bytes:
                return None, 413
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                return None, 400
            if not isinstance(data, dict):
                return None, 400
            return data, 200

        def _send_json(
            self,
            status: int,
            payload: Any,
            extra_headers: Optional[Dict[str, str]] = None,
        ) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, body: bytes) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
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

        def _require_user(self, check_csrf: bool = False) -> Optional[Dict[str, Any]]:
            token = self._get_session_token()
            if not token:
                self._send_json(401, {"error": "未登录或会话已过期"})
                return None
            user = runtime.db.get_session_user(sha256_hex(token))
            if not user:
                self._send_json(401, {"error": "未登录或会话已过期"})
                return None
            if check_csrf and self.headers.get("X-SecWatch-CSRF") != "1":
                self._send_json(403, {"error": "缺少 CSRF 校验头"})
                return None
            return user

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
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/":
                self._send_html(runtime.index_html_bytes)
                return
            if path == "/healthz":
                self._send_json(200, {"status": "ok"})
                return
            if path == "/api/auth/me":
                user = self._require_user(check_csrf=False)
                if user:
                    self._send_json(200, {"username": user["username"], "user_id": user["user_id"]})
                return
            if path == "/api/rules":
                if not self._require_user():
                    return
                self._send_json(200, {"rules": list_rules_dict()})
                return
            if path == "/api/dashboard/summary":
                if not self._require_user():
                    return
                node_id = qs.get("node_id", [""])[0].strip()
                summary = runtime.db.get_dashboard_summary(
                    node_id=node_id,
                    mask_node_ip=runtime.config.mask_node_ip,
                )
                latest_ver = get_latest_agent_version(runtime)
                _annotate_nodes_version(summary.get("nodes", []), latest_ver)
                summary["hub_version"] = HUB_VERSION
                summary["latest_agent_version"] = latest_ver
                self._send_json(200, summary)
                return
            if path == "/api/events":
                if not self._require_user():
                    return
                self._handle_list_events(qs)
                return
            if path.startswith("/api/events/"):
                if not self._require_user():
                    return
                self._handle_get_event(path)
                return
            if path == "/api/nodes":
                if not self._require_user():
                    return
                latest_ver = get_latest_agent_version(runtime)
                nodes = _annotate_nodes_version(
                    runtime.db.list_nodes(mask_ip=runtime.config.mask_node_ip),
                    latest_ver,
                )
                self._send_json(200, {"nodes": nodes, "hub_version": HUB_VERSION, "latest_agent_version": latest_ver})
                return
            if path == "/api/auth/login-history":
                if not self._require_user():
                    return
                self._send_json(200, {"history": runtime.db.list_login_history(limit=50)})
                return
            if path == "/api/auth/2fa/status":
                user = self._require_user()
                if not user:
                    return
                db_user = runtime.db.get_user_by_id(int(user["user_id"]))
                self._send_json(200, {"enabled": bool(db_user and db_user.get("totp_enabled"))})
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

                self._send_json(200, masked)
                return
            if path == "/api/stream":
                if not self._require_user():
                    return
                self._handle_sse()
                return
            if path == "/api/v1/agent/script":
                self._handle_agent_download(
                    override_path=os.path.join(os.path.dirname(runtime.config.db_path), "secwatch_agent.py"),
                    builtin_path=STATIC_AGENT_PATH,
                )
                return
            if path == "/api/v1/agent/updater":
                self._handle_agent_download(
                    override_path=os.path.join(os.path.dirname(runtime.config.db_path), "secwatch-update"),
                    builtin_path=STATIC_UPDATER_PATH,
                )
                return
            if path == "/api/v1/agent/install":
                self._handle_agent_download(
                    override_path=os.path.join(os.path.dirname(runtime.config.db_path), "install-agent.sh"),
                    builtin_path=STATIC_INSTALLER_PATH,
                    content_type="text/x-shellscript; charset=utf-8",
                )
                return
            if path == "/api/v1/agent/service-tmpl":
                self._handle_agent_download(
                    override_path=os.path.join(os.path.dirname(runtime.config.db_path), "secwatch-agent.service.tmpl"),
                    builtin_path=STATIC_SERVICE_TMPL_PATH,
                    content_type="text/plain; charset=utf-8",
                )
                return

            self._send_json(404, {"error": "Not Found"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if path == "/api/v1/ingest":
                self._handle_ingest()
                return
            if path == "/api/auth/login":
                self._handle_login()
                return
            if path == "/api/auth/logout":
                self._handle_logout()
                return
            if path == "/api/auth/change-password":
                user = self._require_user(check_csrf=True)
                if user:
                    self._handle_change_password(user)
                return
            if path == "/api/auth/2fa/setup":
                user = self._require_user(check_csrf=True)
                if user:
                    self._handle_2fa_setup(user)
                return
            if path == "/api/auth/2fa/enable":
                user = self._require_user(check_csrf=True)
                if user:
                    self._handle_2fa_enable(user)
                return
            if path == "/api/auth/2fa/disable":
                user = self._require_user(check_csrf=True)
                if user:
                    self._handle_2fa_disable(user)
                return
            if path == "/api/events/batch-status":
                if self._require_user(check_csrf=True):
                    self._handle_batch_status()
                return
            if path == "/api/nodes":
                if self._require_user(check_csrf=True):
                    self._handle_create_node()
                return
            if path.startswith("/api/nodes/") and path.endswith("/rotate-token"):
                if self._require_user(check_csrf=True):
                    self._handle_rotate_token(path)
                return
            if path == "/api/whitelist":
                if self._require_user(check_csrf=True):
                    self._handle_create_whitelist()
                return
            if path == "/api/settings/notifications/test":
                if self._require_user(check_csrf=True):
                    res = runtime.notifier.send_test()
                    self._send_json(200 if res.get("ok") else 400, res)
                return

            self._send_json(404, {"error": "Not Found"})

        def do_PATCH(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if path.startswith("/api/events/"):
                if self._require_user(check_csrf=True):
                    self._handle_patch_event(path)
                return
            if path.startswith("/api/nodes/"):
                if self._require_user(check_csrf=True):
                    self._handle_patch_node(path)
                return
            self._send_json(404, {"error": "Not Found"})

        def do_PUT(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/api/settings/notifications":
                if self._require_user(check_csrf=True):
                    self._handle_put_notifications()
                return
            if parsed.path == "/api/nodes/order":
                if self._require_user(check_csrf=True):
                    self._handle_reorder_nodes()
                return
            if parsed.path.startswith("/api/nodes/") and parsed.path.endswith("/traffic"):
                if self._require_user(check_csrf=True):
                    self._handle_put_node_traffic(parsed.path)
                return
            self._send_json(404, {"error": "Not Found"})

        def do_DELETE(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if path.startswith("/api/nodes/"):
                if self._require_user(check_csrf=True):
                    node_id = path.split("/")[3] if len(path.split("/")) >= 4 else ""
                    if node_id and runtime.db.delete_node(node_id):
                        self._send_json(200, {"ok": True})
                    else:
                        self._send_json(404, {"error": "节点不存在"})
                return
            if path.startswith("/api/whitelist/"):
                if self._require_user(check_csrf=True):
                    try:
                        rid = int(path.split("/")[3])
                    except (IndexError, ValueError):
                        self._send_json(400, {"error": "无效的规则 ID"})
                        return
                    if runtime.db.delete_whitelist(rid):
                        self._send_json(200, {"ok": True})
                    else:
                        self._send_json(404, {"error": "规则不存在"})
                return
            self._send_json(404, {"error": "Not Found"})

        # --- Endpoint implementations ---

        def _handle_login(self) -> None:
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效的请求体"})
                return
            username = str(body.get("username") or "").strip()
            password = str(body.get("password") or "")
            totp_input = str(body.get("totp_code") or "").strip()
            if not username or not password:
                self._send_json(400, {"error": "请输入用户名和密码"})
                return

            client_ip = self._client_ip()
            ua = self.headers.get("User-Agent", "")
            res = attempt_login(
                runtime.db,
                runtime.config,
                username=username,
                password=password,
                ip=client_ip,
                user_agent=ua,
                totp_input=totp_input,
                on_lockout=runtime.emit_hub_lockout_event,
            )
            if not res["ok"]:
                if client_ip:
                    runtime.geoip.enqueue(client_ip)
                self._send_json(
                    res["status"],
                    {"error": res["error"], "totp_required": bool(res.get("totp_required"))},
                )
                return

            if client_ip:
                runtime.geoip.enqueue(client_ip)
            is_new_ip = bool(res.get("is_new_ip"))
            ev = runtime.db.insert_event(
                node_id="hub",
                node_name="SecWatch Hub",
                rule_id="HUB-900",
                ts=int(time.time()),
                severity="high" if is_new_ip else "info",
                category="hub",
                title="陌生 IP 登录监控看板" if is_new_ip else "管理员登录监控看板",
                summary=f"账号 {username} 从 {client_ip or '-'} 登录成功" + ("（首次出现的新 IP）" if is_new_ip else ""),
                src_ip=client_ip,
                target=username,
                count=1,
                status="open" if is_new_ip else "resolved",
                whitelisted=0,
                raw={"username": username, "ip": client_ip, "is_new_ip": is_new_ip, "user_agent": ua[:200]},
            )
            runtime.sse.publish("event", ev)
            if is_new_ip:
                runtime.notifier.notify_event_async(ev)

            cookie_val = self._build_session_cookie(res["token"], runtime.config.session_ttl_seconds)
            self._send_json(
                200,
                {"ok": True, "username": username},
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
            runtime.db.set_user_totp(int(db_user["id"]), secret, enabled=False)
            uri = build_otpauth_uri(db_user["username"], secret, issuer="SecWatch")
            qr_svg = make_qr_svg(uri, module_px=5, quiet=4)
            self._send_json(200, {"secret": secret, "otpauth_uri": uri, "qr_svg": qr_svg})

        def _handle_2fa_enable(self, user: Dict[str, Any]) -> None:
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            totp_input = str(body.get("code") or "").strip()
            db_user = runtime.db.get_user_by_id(int(user["user_id"]))
            if not db_user or not db_user.get("totp_secret"):
                self._send_json(400, {"error": "请先生成两步验证密钥"})
                return
            if not verify_totp(str(db_user["totp_secret"]), totp_input):
                self._send_json(400, {"error": "动态验证码错误，请确认设备时间同步后重试"})
                return
            runtime.db.set_user_totp(int(db_user["id"]), str(db_user["totp_secret"]), enabled=True)
            self._send_json(200, {"ok": True, "enabled": True})

        def _handle_2fa_disable(self, user: Dict[str, Any]) -> None:
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            password = str(body.get("password") or "")
            totp_input = str(body.get("code") or "").strip()
            db_user = runtime.db.get_user_by_id(int(user["user_id"]))
            if not db_user or not verify_password(password, db_user["password_hash"]):
                self._send_json(401, {"error": "当前密码错误"})
                return
            if db_user.get("totp_enabled") and not verify_totp(str(db_user.get("totp_secret") or ""), totp_input):
                self._send_json(400, {"error": "两步验证码错误"})
                return
            runtime.db.set_user_totp(int(db_user["id"]), "", enabled=False)
            self._send_json(200, {"ok": True, "enabled": False})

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
            db_user = runtime.db.get_user_by_username(user["username"])
            if not db_user or not verify_password(old_pw, db_user["password_hash"]):
                self._send_json(401, {"error": "原密码错误"})
                return
            runtime.db.update_user_password(int(db_user["id"]), hash_password(new_pw))
            self._send_json(
                200,
                {"ok": True, "relogin_required": True},
                extra_headers={"Set-Cookie": self._build_session_cookie("", 0)},
            )

        def _handle_agent_download(
            self,
            *,
            override_path: str,
            builtin_path: str,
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

            target_path = override_path if (override_path and os.path.isfile(override_path)) else builtin_path
            if not os.path.isfile(target_path):
                self._send_json(404, {"error": "托管脚本不存在"})
                return
            with open(target_path, "rb") as fh:
                raw = fh.read()
            digest = hashlib.sha256(raw).hexdigest()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-SecWatch-SHA256", digest)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _handle_ingest(self) -> None:
            auth_header = self.headers.get("Authorization", "")
            if not auth_header.startswith("Bearer "):
                self._send_json(401, {"error": "缺少 Agent Bearer Token"})
                return
            token = auth_header[7:].strip()
            node = runtime.db.get_node_by_token_hash(sha256_hex(token))
            if not node or not node["enabled"]:
                self._send_json(401, {"error": "无效或已禁用的节点 Token"})
                return

            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效的 JSON 负载"})
                return

            os_info = str(body.get("os_info") or "")
            metrics = body.get("metrics") if isinstance(body.get("metrics"), dict) else {}
            collectors = body.get("collectors") if isinstance(body.get("collectors"), list) else []
            listening_ports = body.get("listening_ports") if isinstance(body.get("listening_ports"), list) else []
            service_clients = body.get("service_clients") if isinstance(body.get("service_clients"), list) else []
            client_ip = str(body.get("host_ip") or self._client_ip())
            agent_version = str(body.get("agent_version") or "").strip()[:32]

            was_offline, node_name, traffic_alert = runtime.db.record_node_heartbeat(
                node["id"],
                os_info=os_info,
                ip=client_ip,
                metrics=metrics,
                collectors=[str(c)[:32] for c in collectors],
                listening_ports=listening_ports,
                service_clients=service_clients,
                agent_version=agent_version,
            )

            if traffic_alert:
                mode_labels = {"both": "双向合计", "out": "仅出站", "in": "仅入站", "max": "出入站取大值"}
                used_gb = traffic_alert["used_bytes"] / (1024 ** 3)
                traf_ev = runtime.db.insert_event(
                    node_id=node["id"],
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
                    target=traffic_alert["iface"] or node["id"],
                    count=1,
                    status="open",
                    whitelisted=0,
                    raw=traffic_alert,
                )
                runtime.sse.publish("event", traf_ev)
                runtime.notifier.notify_event_async(traf_ev)

            # Enqueue geoip for active service visitors too
            for sc in service_clients:
                if isinstance(sc, dict) and sc.get("ip"):
                    runtime.geoip.enqueue(str(sc["ip"]))

            if was_offline:
                runtime.db.auto_resolve_offline_events(node["id"])
                rec_ev = runtime.db.insert_event(
                    node_id=node["id"],
                    node_name=node_name,
                    rule_id="NODE-902",
                    ts=int(time.time()),
                    severity="info",
                    category="hub",
                    title=f"节点恢复上线: {node_name}",
                    summary=f"节点 {node_name} 已恢复心跳上报",
                    src_ip="",
                    target=node["id"],
                    count=1,
                    status="resolved",
                    whitelisted=0,
                    raw={"recovered": True},
                )
                runtime.sse.publish("event", rec_ev)

            raw_events = body.get("events")
            ingested = 0
            if isinstance(raw_events, list):
                whitelist_rules = runtime.db.list_whitelist()
                now = int(time.time())
                for item in raw_events[:500]:
                    if not isinstance(item, dict):
                        continue
                    norm = normalize_event(item)
                    ev_ts = norm["ts"] if norm["ts"] is not None else now
                    sev, status, wl_flag = apply_whitelist(norm, node["id"], whitelist_rules)
                    # Normal INFO events are archived directly so they don't clutter pending review
                    if sev == "info" and status == "open":
                        status = "resolved"
                    if norm["rule_id"] in runtime.db.STATEFUL_RULES and status == "open":
                        stored, should_notify = runtime.db.upsert_stateful_event(
                            node_id=node["id"],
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
                            raw=norm["raw"],
                        )
                    else:
                        stored = runtime.db.insert_event(
                            node_id=node["id"],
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
                            raw=norm["raw"],
                        )
                        should_notify = True
                    if norm["src_ip"]:
                        runtime.geoip.enqueue(norm["src_ip"])
                    runtime.sse.publish("event", stored)
                    if should_notify:
                        runtime.notifier.notify_event_async(stored)
                    ingested += 1

            active_findings = body.get("active_findings")
            if isinstance(active_findings, dict):
                auto_resolved = runtime.db.reconcile_stateful_events(node["id"], active_findings)
                if auto_resolved > 0:
                    runtime.sse.publish("event", {"reconciled": auto_resolved, "node_id": node["id"]})

            runtime.sse.publish("heartbeat", {"node_id": node["id"], "ingested": ingested})
            self._send_json(200, {"ok": True, "ingested": ingested})

        def _handle_list_events(self, qs: Dict[str, List[str]]) -> None:
            def _q(name: str, default: str = "") -> str:
                vals = qs.get(name)
                return vals[0].strip() if vals else default

            def _qi(name: str, default: int) -> int:
                try:
                    return int(_q(name, str(default)))
                except ValueError:
                    return default

            items, total = runtime.db.query_events(
                node_id=_q("node_id"),
                severity=_q("severity"),
                category=_q("category"),
                rule_id=_q("rule_id"),
                status=_q("status"),
                src_ip=_q("src_ip"),
                q=_q("q"),
                since_hours=_qi("since_hours", 0),
                limit=_qi("limit", 50),
                offset=_qi("offset", 0),
            )
            self._send_json(200, {"events": items, "total": total})

        def _handle_get_event(self, path: str) -> None:
            try:
                event_id = int(path.split("/")[3])
            except (IndexError, ValueError):
                self._send_json(400, {"error": "无效的事件 ID"})
                return
            ev = runtime.db.get_event(event_id)
            if not ev:
                self._send_json(404, {"error": "事件不存在"})
                return
            ev["remediation_commands"] = build_remediation_commands(ev)
            self._send_json(200, {"event": ev})

        def _handle_patch_event(self, path: str) -> None:
            try:
                event_id = int(path.split("/")[3])
            except (IndexError, ValueError):
                self._send_json(400, {"error": "无效的事件 ID"})
                return
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            status = str(body.get("status") or "").strip().lower()
            if status not in VALID_STATUSES:
                self._send_json(400, {"error": "无效的状态值"})
                return
            if not runtime.db.update_event_status(event_id, status):
                self._send_json(404, {"error": "事件不存在"})
                return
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
            ids = []
            for item in raw_ids[:500]:
                try:
                    ids.append(int(item))
                except (TypeError, ValueError):
                    continue
            updated = runtime.db.batch_update_event_status(ids, status)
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
            node = runtime.db.create_node(node_id, name, token_hash)
            self._send_json(201, {"node": node, "token": plain_token})

        def _handle_patch_node(self, path: str) -> None:
            parts = path.split("/")
            node_id = parts[3] if len(parts) >= 4 else ""
            if not node_id:
                self._send_json(400, {"error": "无效节点 ID"})
                return
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            name = str(body["name"]).strip() if "name" in body else None
            enabled = bool(body["enabled"]) if "enabled" in body else None
            if not runtime.db.update_node_meta(node_id, name=name, enabled=enabled):
                self._send_json(404, {"error": "节点不存在或无更新项"})
                return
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
            if not runtime.db.reorder_nodes(raw_ids):
                self._send_json(400, {"error": "没有可排序的有效节点"})
                return
            latest_ver = get_latest_agent_version(runtime)
            nodes = _annotate_nodes_version(
                runtime.db.list_nodes(mask_ip=runtime.config.mask_node_ip),
                latest_ver,
            )
            runtime.sse.publish("heartbeat", {"reordered": True})
            self._send_json(200, {"ok": True, "nodes": nodes})

        def _handle_put_node_traffic(self, path: str) -> None:
            parts = path.split("/")
            node_id = parts[3] if len(parts) >= 5 else ""
            if not node_id:
                self._send_json(400, {"error": "无效节点 ID"})
                return
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            try:
                quota_gb = float(body.get("quota_gb", 0) or 0)
                reset_day = int(body.get("reset_day", 1) or 1)
            except (TypeError, ValueError):
                self._send_json(400, {"error": "配额或重置日格式无效"})
                return
            mode = str(body.get("mode") or "both").strip().lower()
            cal_raw = body.get("calibrated_used_gb")
            cal_gb: Optional[float] = None
            if cal_raw is not None and str(cal_raw).strip() != "":
                try:
                    cal_gb = float(cal_raw)
                except (TypeError, ValueError):
                    self._send_json(400, {"error": "校准已用流量格式无效"})
                    return
            reset_usage = bool(body.get("reset_usage", False))
            updated = runtime.db.update_node_traffic_config(
                node_id,
                quota_gb=quota_gb,
                mode=mode,
                reset_day=reset_day,
                calibrated_used_gb=cal_gb,
                reset_usage=reset_usage,
            )
            if not updated:
                self._send_json(404, {"error": "节点不存在"})
                return
            runtime.sse.publish("heartbeat", {"node_id": node_id, "traffic_updated": True})
            self._send_json(200, {"ok": True, "node": updated})

        def _handle_rotate_token(self, path: str) -> None:
            parts = path.split("/")
            node_id = parts[3] if len(parts) >= 4 else ""
            if not node_id:
                self._send_json(400, {"error": "无效节点 ID"})
                return
            plain_token, token_hash = generate_agent_token()
            if not runtime.db.update_node_token(node_id, token_hash):
                self._send_json(404, {"error": "节点不存在"})
                return
            self._send_json(200, {"ok": True, "node_id": node_id, "token": plain_token})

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
            created = runtime.db.create_whitelist(
                node_id=str(body.get("node_id") or ""),
                src_ip_or_cidr=src_ip,
                rule_id=rule_id,
                category=category,
                keyword=keyword,
                action=str(body.get("action") or "ignore"),
                note=str(body.get("note") or ""),
            )
            self._send_json(201, {"rule": created})

        def _handle_put_notifications(self) -> None:
            body, code = self._read_json_body()
            if body is None:
                self._send_json(code, {"error": "无效请求体"})
                return
            updates: Dict[str, str] = {}
            if "telegram_bot_token" in body:
                tok = str(body["telegram_bot_token"] or "").strip()
                if tok != "__KEEP__":
                    updates["telegram_bot_token"] = tok
            if "telegram_chat_id" in body:
                updates["telegram_chat_id"] = str(body["telegram_chat_id"] or "").strip()
            if "webhook_url" in body:
                wh = str(body["webhook_url"] or "").strip()
                if wh != "__KEEP__":
                    updates["webhook_url"] = wh
            if "notify_cooldown_seconds" in body:
                try:
                    updates["notify_cooldown_seconds"] = str(max(0, int(body["notify_cooldown_seconds"])))
                except (TypeError, ValueError):
                    pass
            runtime.db.set_settings(updates)
            self._send_json(200, {"ok": True})

        def _handle_sse(self) -> None:
            q = runtime.sse.subscribe()
            if q is None:
                self._send_json(503, {"error": "实时连接数已达上限"})
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            try:
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()
                while not runtime._stop.is_set():
                    try:
                        msg = q.get(timeout=25.0)
                        self.wfile.write(msg.encode("utf-8"))
                        self.wfile.flush()
                    except queue.Empty:
                        self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                runtime.sse.unsubscribe(q)

    return SecWatchHandler


def create_server(config: Optional[HubConfig] = None) -> Tuple[ThreadingHTTPServer, HubRuntime]:
    runtime = HubRuntime(config)
    handler_cls = make_handler(runtime)

    class ReusableThreadingHTTPServer(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    server = ReusableThreadingHTTPServer((runtime.config.host, runtime.config.port), handler_cls)
    return server, runtime


def main() -> None:
    server, runtime = create_server()
    runtime.start_background()
    print(f"[SecWatch Hub] Listening on http://{runtime.config.host}:{runtime.config.port}", flush=True)
    if runtime.generated_password:
        print(
            f"[SecWatch Hub] Initial admin user: {runtime.config.admin_user} | "
            f"Generated password (shown once): {runtime.generated_password}",
            flush=True,
        )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
        runtime.stop()
        sys.exit(0)


if __name__ == "__main__":
    main()
