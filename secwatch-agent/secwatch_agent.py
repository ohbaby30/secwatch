#!/usr/bin/env python3
"""SecWatch Agent — Lightweight Debian/Ubuntu security collector (stdlib only)."""

from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import errno
import fcntl
import fnmatch
import glob
import gzip
import hashlib
import heapq
import http.client
import ipaddress
import io
import json
import os
import pwd
import re
import secrets
import selectors
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple
import urllib.error
import urllib.parse
import urllib.request


AGENT_VERSION = "4.5.2"
CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
MAX_QUEUE_BYTES = 5 * 1024 * 1024
MAX_FIM_FILE_BYTES = 2 * 1024 * 1024
MAX_FIM_SCAN_BYTES = 8 * 1024 * 1024
MAX_EVENTS_PER_REQUEST = 200
MAX_EVENT_BATCH_BYTES = 1024 * 1024
MAX_LOG_LINE_BYTES = 64 * 1024
MAX_LOG_COMMAND_BYTES = 2 * 1024 * 1024
MAX_SSH_IP_SLOTS = 2000
MAX_SSH_USERS_PER_IP = 10
JOURNAL_FAILURE_LIMIT = 3
JOURNAL_RECOVERY_SECONDS = 15 * 60
CURSOR_PRUNE_INTERVAL = 3600
SVC_COOLDOWN_SECONDS = 6 * 3600
VIRTUAL_IFACE_PREFIXES = (
    "lo", "docker", "br-", "veth", "virbr", "tailscale",
    "wg", "tun", "tap", "flannel", "cni", "kube", "cali", "cilium", "podman",
)

# Regex patterns for SSH / Auth
RE_AUTH_HOST = re.compile(r"\S+\s+")
RE_AUTH_IDENT = re.compile(r"([a-zA-Z0-9_-]+)(?:\[\d+\])?:[ \t]+")
RE_AUTH_REPEAT = re.compile(r"message repeated \d+ times: \[(.*)\]")
# Greedy usernames leave the last complete peer suffix for fullmatch.
# sshd splits user:style. Stop key-bearing usernames at ':' so a certificate
# ID containing another peer suffix cannot take over the match.
_SSH_PEER = r"(?P<ip>[0-9a-fA-F]*[.:][0-9a-fA-F:.]+)(?: port \d+)?(?: ssh2)?"
RE_SSH_FAIL = re.compile(
    r"(?:(?:(?P<password_fail>Failed password)|(?P<pubkey_fail>Failed publickey)) for (?:invalid user )?|"
    r"(?P<invalid_user>Invalid user) |(?P<auth_disconnect>Connection closed by authenticating user|Disconnected from authenticating user) )"
    r"(?P<user>(?(pubkey_fail)[^:\n]*|.*)) (?(auth_disconnect)|from )" + _SSH_PEER
    + r"(?(pubkey_fail)(?:: .+)?)(?: \[preauth\])?"
)
RE_SSH_ACCEPT = re.compile(
    r"Accepted (\S+) for ([^:\n]*) from " + _SSH_PEER + r"(?:: (.+))?(?: \[preauth\])?"
)
RE_SUDO_PAM_FAIL = re.compile(
    r"pam_unix\(sudo:auth\):\s+authentication failure;?(.*)"
)
RE_SUDO_PAM_USER = re.compile(r"(?<!\S)(user|ruser|logname)=([a-zA-Z0-9_.-]+)")
RE_SUDO = re.compile(r"(\S+)\s*:\s*(.+)")
RE_SUDO_FAIL_MARKER = re.compile(
    r"(?:\b\d+\s+incorrect password attempts?|\buser NOT in sudoers|\bNOT in sudoers"
    r"|\bauthentication failure|\bcommand not allowed|\buser NOT authorized)",
    re.I,
)
RE_SUDO_COMMAND = re.compile(r"\bCOMMAND=(.+)")
# su writes one such line for every attempt. The PAM lines around it would only repeat it.
RE_SU = re.compile(r"(FAILED SU )?\(to (\S+)\) (\S*) on (\S+)")
# RHEL sends that line to /var/log/messages. Only the PAM lines reach /var/log/secure.
RE_SU_PAM = re.compile(
    r"pam_unix\(su(?:-l)?:(?:auth\): authentication failure;(?P<failure>.*)|"
    r"session\): session opened for user (?P<account>[^\s(]+)(?:\(uid=\d+\))? by (?P<actor>[^\s(]*)\(uid=(?P<uid>\d+)\))"
)
ACCOUNT_TOOLS = ("useradd", "usermod", "userdel", "groupadd", "passwd", "chpasswd", "adduser", "deluser", "gpasswd")
RE_ACCOUNT_USER = re.compile(
    r"(?:\bnew user:\s*name=|\bpassword for (?=')|\bpassword (?:changed|change failed) for (?:user )?|"
    r"\b(?:adding|removing|delete|change|modify|rename|lock|unlock) user\s+|"
    r"\b(?:add|remove|delete)\s+(?=['\"‘“\x60])|^user\s+)"
    r"['\"‘“\x60]?([a-z_][a-z0-9_.-]{0,63}\$?)(?=$|[\s,'\"’”])", re.I | re.ASCII
)

# Regex patterns for Firewall
RE_F2B = re.compile(r"fail2ban\.actions.*NOTICE\s+\[([^\]]+)\]\s+(Ban|Unban)\s+([0-9a-fA-F:.]+)")
# firewalld names its rejects after the zone. Its STATE_INVALID_DROP and rpfilter_DROP are mostly stray packets.
RE_FW_BLOCK = re.compile(r"(?:\[UFW BLOCK\]|NFT-DROP|IPTABLES-DROP|\b(?:FINAL|filter_IN_[\w-]+)_(?:REJECT|DROP): ).*SRC=([0-9a-fA-F:.]+).*?DPT=(\d+)")

# Regex patterns for Web logs
RE_NGINX_COMBINED = re.compile(
    r'^(\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"[A-Z]+\s+(\S+)\s+[^"]+"\s+(\d{3})\s+\d+'
)
WEB_SENSITIVE_PATHS = (
    "/.env", "/.git", "/wp-login.php", "/xmlrpc.php", "/phpmyadmin",
    "/actuator", "/cgi-bin", "/.aws", "/config.php", "/backup.sql",
)
WEB_INJECTION_PATTERNS = ("../", "..%2f", "union select", "${jndi:", "/etc/passwd", "<script")

# Regex patterns for Process cmdline
SUSPICIOUS_CMD_PATTERNS = (
    re.compile(r"bash\s+-i\s+>&\s+/dev/tcp/"),
    re.compile(r"\bnc\b.*(?:\s-e\s|\s-c\s)"),
    re.compile(r"(?:curl|wget)\s+[^\n|]+\|\s*(?:sh|bash)\b"),
    re.compile(r"\b(?:xmrig|minerd|cpuminer|kdevtmpfsi|kinsing)\b", re.IGNORECASE),
    re.compile(r"python[23]?\s+-c\s+.*socket\.socket.*connect"),
)

DEFAULT_WATCH_SERVICES = (
    "xray",
    "sing-box",
    "v2ray",
    "frps",
    "hysteria",
    "hysteria2",
    "tuic",
    "trojan",
    "realm",
    "gost",
    "snell-server",
    "ssserver",
    "ss-server",
    "go-shadowsocks2",
    "trojan-go",
    "tuic-server",
    "brook",
    "anytls-server",
    "shadow-tls",
    "danted",
    "3proxy",
)

# Regex for ss -tunap
RE_SS_LINE = re.compile(
    r"^(tcp|udp)\s+(LISTEN|ESTAB|UNCONN)\s+\d+\s+\d+\s+(\S+)\s+(\S+)(?:\s+users:\(\(\"([^\"]+)\",pid=(\d+))?"
)
RE_DOCKER_TIMESTAMP = re.compile(rb"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z ")

# Regex for FRP (frps / frpc)
RE_FRP_CLIENT_LOGIN = re.compile(
    r"client login info:\s+ip\s+\[([0-9a-fA-F:.]+):\d+\](?:.*version\s+\[([^\]]+)\])?"
)
RE_FRP_AUTH_FAIL = re.compile(
    r"(?:token in login doesn't match|invalid token|authorization failed|client\s+login\s+failed)",
    re.IGNORECASE,
)
RE_FRP_BRACKET_IP = re.compile(r"\[([0-9a-fA-F:.]+):\d+\]")
RE_FRP_NEW_PROXY = re.compile(r"new proxy\s+\[([^\]]+)\]")
RE_FRPC_LOGIN_OK = re.compile(r"login to server success", re.IGNORECASE)
RE_FRPC_LOGIN_FAIL = re.compile(r"(?:login to server failed|connect to server error|start error:)", re.IGNORECASE)
RE_FRPC_START_PROXY = re.compile(r"\[([^\]]+)\]\s+start proxy success", re.IGNORECASE)


def parse_critical_ports(raw: str) -> Tuple[Tuple[str, int], ...]:
    """Parse comma-separated critical listening ports such as tcp/22,tcp/443,udp/51820."""
    seen: Set[Tuple[str, int]] = set()
    result: List[Tuple[str, int]] = []
    for item in (raw or "").split(","):
        port_spec = item.strip().lower()
        if not port_spec or "/" not in port_spec:
            continue
        proto, port_s = port_spec.split("/", 1)
        proto = proto.strip()
        port_s = port_s.strip()
        if proto not in ("tcp", "udp") or not port_s.isdigit():
            continue
        port = int(port_s)
        if 1 <= port <= 65535 and (proto, port) not in seen:
            seen.add((proto, port))
            result.append((proto, port))
    return tuple(result)


@dataclass
class AgentConfig:
    hub_url: str
    token: str
    node_name: str
    state_dir: str = "/var/lib/secwatch-agent"
    heartbeat_interval: int = 15
    scan_interval: int = 30
    max_lines_per_tick: int = 2000
    web_logs: Tuple[str, ...] = ()
    frp_logs: Tuple[str, ...] = ()
    watch_services: Tuple[str, ...] = DEFAULT_WATCH_SERVICES
    watch_ports: Tuple[int, ...] = ()
    critical_ports: Tuple[Tuple[str, int], ...] = ()
    net_iface: str = ""
    insecure_tls: bool = False
    once: bool = False
    svc_min_scans: int = 2
    allow_http: bool = False

    @classmethod
    def from_env(cls) -> "AgentConfig":
        web_raw = os.environ.get("SECWATCH_WEB_LOGS", "").strip()
        web_logs = tuple(p.strip() for p in web_raw.split(",") if p.strip())
        frp_raw = os.environ.get("SECWATCH_FRP_LOGS", "").strip()
        frp_logs = tuple(p.strip() for p in frp_raw.split(",") if p.strip())
        svc_raw = os.environ.get("SECWATCH_WATCH_SERVICES", "").strip()
        extra_svcs = [s.strip().lower() for s in svc_raw.split(",") if s.strip()]
        merged_svcs: List[str] = list(DEFAULT_WATCH_SERVICES)
        for s in extra_svcs:
            if s not in merged_svcs:
                merged_svcs.append(s)
        port_raw = os.environ.get("SECWATCH_WATCH_PORTS", "").strip()
        watch_ports = []
        for item in port_raw.split(","):
            item = item.strip()
            if item.isdigit():
                watch_ports.append(int(item))
        critical_ports = parse_critical_ports(os.environ.get("SECWATCH_CRITICAL_PORTS", ""))
        return cls(
            hub_url=os.environ.get("SECWATCH_HUB_URL", "").strip().rstrip("/"),
            token=os.environ.get("SECWATCH_TOKEN", "").strip(),
            node_name=os.environ.get("SECWATCH_NODE_NAME", "").strip() or socket.gethostname(),
            state_dir=os.environ.get("SECWATCH_STATE_DIR", "/var/lib/secwatch-agent").strip(),
            heartbeat_interval=max(5, int(os.environ.get("SECWATCH_HEARTBEAT_INTERVAL", "15") or "15")),
            scan_interval=max(10, int(os.environ.get("SECWATCH_SCAN_INTERVAL", "30") or "30")),
            max_lines_per_tick=max(100, int(os.environ.get("SECWATCH_MAX_LINES_PER_TICK", "2000") or "2000")),
            web_logs=web_logs,
            frp_logs=frp_logs,
            watch_services=tuple(merged_svcs),
            watch_ports=tuple(watch_ports),
            critical_ports=critical_ports,
            net_iface=os.environ.get("SECWATCH_NET_IFACE", "").strip(),
            insecure_tls=os.environ.get("SECWATCH_INSECURE_TLS", "").lower() in {"1", "true", "yes"},
            once=os.environ.get("SECWATCH_ONCE", "").lower() in {"1", "true", "yes"},
            svc_min_scans=max(1, min(20, int(os.environ.get("SECWATCH_SVC_MIN_SCANS", "2") or "2"))),
            allow_http=os.environ.get("SECWATCH_ALLOW_HTTP") == "1",
        )


def is_private_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        check_addr = getattr(addr, "ipv4_mapped", None) or addr
        if isinstance(check_addr, ipaddress.IPv4Address) and check_addr in CGNAT_NETWORK:
            return True
        return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_unspecified
    except ValueError:
        return True


def parse_host_port(endpoint: str) -> Tuple[str, int]:
    """Parse ss endpoint such as 0.0.0.0:443, [::]:443, [::ffff:1.2.3.4]:52100."""
    ep = endpoint.strip()
    if ep.startswith("["):
        idx = ep.rfind("]:")
        if idx != -1:
            host = ep[1:idx]
            port_s = ep[idx + 2:]
            host = host.split("%")[0]
            if host.startswith("::ffff:"):
                host = host[7:]
            return host, int(port_s) if port_s.isdigit() else 0
    idx = ep.rfind(":")
    if idx != -1:
        host = ep[:idx].split("%")[0]
        port_s = ep[idx + 1:]
        if host.startswith("::ffff:"):
            host = host[7:]
        return host, int(port_s) if port_s.isdigit() else 0
    return ep, 0


def _safe_utf8(text: str) -> str:
    try:
        return text.encode("utf-8", errors="surrogateescape").decode("utf-8", errors="replace")
    except UnicodeEncodeError:
        return re.sub(r"[\ud800-\udfff]", "\ufffd", text)


_PATH_BYTES_PREFIX = "fs-bytes:"


def _state_path(path: str) -> str:
    # Keep distinct filenames distinct even if their display names use U+FFFD.
    if path != _safe_utf8(path) or path.startswith(_PATH_BYTES_PREFIX):
        return _PATH_BYTES_PREFIX + os.fsencode(path).hex()
    return path


def _original_path(key: str) -> str:
    if key.startswith(_PATH_BYTES_PREFIX):
        try:
            return os.fsdecode(bytes.fromhex(key[len(_PATH_BYTES_PREFIX):]))
        except ValueError:
            pass
    return key


def _sync_directory(path: str) -> None:
    fd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write(path: str, write: Callable) -> None:
    with tempfile.NamedTemporaryFile(dir=os.path.dirname(path) or ".", delete=False) as fh:
        try:
            write(fh)
            fh.flush()
            os.fsync(fh.fileno())
            os.replace(fh.name, path)
            _sync_directory(path)
        finally:
            if os.path.exists(fh.name):
                os.unlink(fh.name)


STATE_BACKUPS = 3


class StateStore:
    """Persists collector cursors, FIM baselines, and cooldowns."""

    def __init__(self, state_dir: str) -> None:
        self.state_dir = state_dir
        os.makedirs(state_dir, mode=0o700, exist_ok=True)
        self.path = os.path.join(state_dir, "state.json")
        self.data: Dict[str, Any] = self._load()
        self._saved = self._serialize()
        self.journal_failures: Dict[str, int] = {}
        self._missing: Set[str] = set()
        self._next_prune = 0.0
        self._next_docker_prune = 0.0

    def _load(self) -> Dict[str, Any]:
        empty: Dict[str, Any] = {"files": {}, "fim": {}, "ports": [], "svc_seen": {}, "docker": {}}
        try:
            with open(self.path, "rb") as fh:
                content = fh.read()
        except FileNotFoundError:
            return empty
        except OSError as exc:
            raise RuntimeError(f"状态文件读取失败（{type(exc).__name__}）") from exc
        try:
            loaded = json.loads(content.decode("utf-8"))
            if isinstance(loaded, dict):
                return loaded
        except (ValueError, RecursionError):
            pass
        return self._reset(content, empty)

    def _reset(self, content: bytes, state: Dict[str, Any]) -> Dict[str, Any]:
        """Keep the damaged file, then persist an empty state that still owes an alert.

        The marker is written with the new state, so a crash before the alert is queued
        cannot turn the loss of every baseline into a silent first run.
        """
        backup = f"{self.path}.corrupt-{hashlib.sha256(content).hexdigest()[:16]}"
        state["state_reset"] = {"event_uid": secrets.token_hex(16), "ts": int(time.time()),
                                "backup": os.path.basename(backup)}
        try:
            _atomic_write(backup, lambda fh: fh.write(content))
            _atomic_write(self.path, lambda fh: fh.write(json.dumps(state).encode("utf-8")))
        except OSError as exc:
            raise RuntimeError(f"状态文件损坏，备份或重建失败（{type(exc).__name__}）") from exc
        print(f"[SecWatch Agent] state.json is damaged: saved as {backup}, baselines were reset",
              file=sys.stderr, flush=True)
        try:
            others = [entry for entry in os.scandir(self.state_dir)
                      if entry.name.startswith("state.json.corrupt-") and entry.path != backup]
            others.sort(key=lambda entry: entry.stat().st_mtime, reverse=True)
            for entry in others[STATE_BACKUPS - 1:]:
                os.unlink(entry.path)
        except OSError:
            pass
        return state

    def _serialize(self) -> bytes:
        return json.dumps(self.data, ensure_ascii=False, sort_keys=True).encode("utf-8")

    def save(self) -> None:
        current = self._serialize()
        if current != self._saved or not os.path.isfile(self.path):
            _atomic_write(self.path, lambda fh: fh.write(current))
            self._saved = current

    def rollback(self) -> None:
        self.data = json.loads(self._saved)

    def prune(self, units: List[str]) -> None:
        now = time.monotonic()
        if now < self._next_prune:
            return
        self._next_prune = now + CURSOR_PRUNE_INTERVAL
        files = self.data.get("files", {})
        journal_keys = set(self.data) | set(self.journal_failures) | set(self.data.get("journal_positions", {}))
        active_keys = {f"journal_frp_{_state_path(unit)}_cursor" for unit in units}
        missing_files = {key for key in files if not os.path.exists(_original_path(key))}
        missing_units = {key for key in journal_keys - active_keys if key.startswith("journal_frp_")}
        for path in missing_files & self._missing:
            del files[path]
        for key in missing_units & self._missing:
            self.data.pop(key, None)
            self.data.get("journal_positions", {}).pop(key, None)
            self.journal_failures.pop(key, None)
        self._missing = missing_files | missing_units

    def prune_docker(self, container_ids: Iterable[str]) -> None:
        now = time.monotonic()
        if now < self._next_docker_prune:
            return
        self._next_docker_prune = now + CURSOR_PRUNE_INTERVAL
        present = set(container_ids)
        for key in ("frp_docker_since", "frp_docker_cursors"):
            cursors = self.data.get(key, {})
            for cid in cursors.keys() - present:
                del cursors[cid]


def _file_fingerprint(fh, offset: int) -> str:
    start = max(0, offset - 64)
    fh.seek(start)
    return hashlib.sha256(fh.read(offset - start)).hexdigest()


def _complete_log_end(fh, size: int, floor: int = 0) -> int:
    start = max(floor, size - MAX_LOG_LINE_BYTES)
    fh.seek(start)
    newline = fh.read(size - start).rfind(b"\n")
    return floor if newline < 0 else start + newline + 1


def _read_log_batch(fh, size: int, offset: int, max_lines: int) -> Tuple[List[str], int, bool]:
    lines: List[str] = []
    start = offset
    fh.seek(offset)
    while offset < size and len(lines) < max_lines and offset - start < MAX_LOG_COMMAND_BYTES:
        raw = fh.readline(min(size - offset, MAX_LOG_LINE_BYTES + 1))
        if not raw.endswith(b"\n"):
            if len(raw) > MAX_LOG_LINE_BYTES:
                end = _complete_log_end(fh, size, offset)
                return lines, end, end > offset
            return lines, offset, False
        offset += len(raw)
        lines.append(raw.rstrip(b"\r\n").decode("utf-8", errors="replace"))
    end = _complete_log_end(fh, size, offset) if offset < size else offset
    return lines, end, end > offset


def read_incremental_lines(
    path: str,
    state: StateStore,
    max_lines: int,
    *, issues: Optional[List[str]] = None,
) -> Tuple[List[str], bool]:
    """Tail complete lines from the open file and detect rotation or truncation."""
    files_state = state.data.setdefault("files", {})
    key = _state_path(path)
    prev = files_state.get(key)
    try:
        with open(path, "rb") as fh:
            st = os.fstat(fh.fileno())
            lines: List[str] = []
            truncated = False
            if prev is None:
                offset = _complete_log_end(fh, st.st_size)
            else:
                offset = int(prev.get("offset", 0))
                same_file = prev.get("inode") == st.st_ino and prev.get("device", st.st_dev) == st.st_dev
                fingerprint = prev.get("fingerprint")
                reset = (not same_file or offset > st.st_size or
                         (fingerprint and fingerprint != _file_fingerprint(fh, offset)))
                if reset:
                    # logrotate leaves the previous uncompressed file at .1, or at -YYYYMMDD with dateext.
                    previous = path + ".1"
                    if not os.path.exists(previous):
                        previous = max(glob.glob(glob.escape(path) + "-" + "[0-9]" * 8), default=previous)
                    try:
                        with open(previous, "rb") as rotated:
                            old = os.fstat(rotated.fileno())
                            old_inode = (prev.get("inode") == old.st_ino and
                                         prev.get("device", old.st_dev) == old.st_dev)
                            if offset <= old.st_size and (
                                (same_file and fingerprint and fingerprint == _file_fingerprint(rotated, offset))
                                or (not same_file and old_inode)
                            ):
                                lines, _, truncated = _read_log_batch(rotated, old.st_size, offset, max_lines)
                            elif same_file:
                                print(f"[SecWatch Agent] 无法验证轮转副本，可能有日志缺口: {_safe_utf8(path)}",
                                      file=sys.stderr, flush=True)
                    except OSError:
                        if same_file:
                            print(f"[SecWatch Agent] 无法读取轮转副本，可能有日志缺口: {_safe_utf8(path)}",
                                  file=sys.stderr, flush=True)
                    offset = 0
                if len(lines) < max_lines:
                    fresh, offset, hit_fuse = _read_log_batch(fh, st.st_size, offset, max_lines - len(lines))
                    lines.extend(fresh)
                    truncated = truncated or hit_fuse
            files_state[key] = {
                "device": st.st_dev, "inode": st.st_ino, "offset": offset,
                "fingerprint": _file_fingerprint(fh, offset),
            }
    except OSError as exc:
        _issue(issues, exc)
        return [], False
    return lines, truncated


# --- Collectors ---


# Shared with the standalone Agent. Keep the two implementations byte-identical.
_REDACTED = "[已脱敏]"
_SECRET_NAME = (
    r"_{0,4}(?:[a-z0-9]{1,32}[-_]){0,8}"
    r"(?:token|accessToken|refreshToken|idToken|authToken|password|passwd|passphrase|pwd|pass|"
    r"pgpassword|mysql_pwd|rediscli_auth|secret|clientSecret|secret[-_]?key|api[-_]?key|access[-_]?key|private[-_]?key|authorization|cookie)"
)
_SECRET_KEY = re.compile(_SECRET_NAME, re.I)
_USERINFO = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]{0,30}://)[^/\s?#@]+(?:@[^/\s?#@]+)*@")
_MYSQL_DSN = re.compile(r"(?i)(?<![\w./-])[\w.-]{1,128}:[^\s@]+@(?=(?:tcp|unix)\()")
_SECRET_OPTION = re.compile(r"--" + _SECRET_NAME, re.I)
_SHORT_OPTIONS = (
    # Only sshpass's own -p is a password. A subsequent ssh -p selects a port.
    (re.compile(r"(?:^|[\s/=])sshpass\s+(?:-v+\s+)*(?=-p)"), re.compile(r"-p\s*")),
    (re.compile(r"(?:^|[\s/])(?:mysql|mariadb|mysqldump)\s"), re.compile(r"(?<!\S)-p(?=\S)")),
    (re.compile(r"(?:^|[\s/])curl\s"), re.compile(r"(?<!\S)(?:-u|--user[= ])\s*")),
    (re.compile(r"(?:^|[\s/])redis-cli\s"), re.compile(r"(?<!\S)-a\s+")),
    (re.compile(r"(?:^|[\s/])aws\s+configure\s+set\s+", re.I),
     re.compile(r"(?:--[a-z0-9_-]+(?:=\S+|\s+[^-\s]\S*)?\s+){0,16}" + _SECRET_NAME + r"\s+", re.I)),
    (re.compile(r"(?:^|[\s/])(?:docker|podman|nerdctl)\s+login\s+"),
     re.compile(r"(?<!\S)-p(?:\s*=\s*|\s+|(?=\S))")),
    (re.compile(r"(?:^|[\s/])htpasswd\s+"),
     re.compile(
         r"(?<!\S)-(?:(?=[a-zA-Z]*b)(?=[a-zA-Z]*n)[a-zA-Z]+\s+(?:-\S+\s+){0,8}\S+\s+|"
         r"(?=[a-zA-Z]*b)(?![a-zA-Z]*n)[a-zA-Z]+\s+(?:-\S+\s+){0,8}\S+\s+\S+\s+)"
     )),
    (re.compile(r"(?:^|[\s/])openssl\s+"), re.compile(r"(?<!\S)-k\s+")),
)
# Command and sudo logs may flatten quoted arguments. After an ambiguous secret
# argument never try to guess where a password containing spaces ends.
_CREDENTIAL = re.compile(
    r"""(?ix)(?<![\w./-])(?!(?-i:PWD)=/)(?P<label>
        (?:--""" + _SECRET_NAME + r"""(?:\s*=\s*|\s+)
        |""" + _SECRET_NAME + r"""["']?\s*[:=]\s*
        |(?:bearer|basic)\s+(?=[a-z0-9+/_.=-]{8,})))
    """
)


def redact_node_secret(text: str, node_secret: str = "") -> str:
    if node_secret:
        text = text.replace(node_secret, _REDACTED)
    text = _USERINFO.sub(r"\1" + _REDACTED + "@", text)
    text = _MYSQL_DSN.sub(_REDACTED + "@", text)
    match = _CREDENTIAL.search(text)
    end = match.end() if match else None
    for command, option in _SHORT_OPTIONS:
        found = command.search(text)
        if found:
            arg = option.search(text, found.end())
            if arg and (end is None or arg.end() < end):
                end = arg.end()
    return text if end is None else text[:end] + _REDACTED


def redact_fields(value: Any, node_secret: str = "") -> Any:
    """Scrub event text and structured metadata before storage or forwarding."""
    if isinstance(value, str):
        return redact_node_secret(value, node_secret)
    if isinstance(value, dict):
        return {redact_node_secret(k, node_secret) if isinstance(k, str) else k:
                _REDACTED if isinstance(k, str) and _SECRET_KEY.fullmatch(k) else redact_fields(v, node_secret)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        result = []
        secret_next = sshpass_options = False
        for item in value:
            if secret_next:
                result.append(_REDACTED)
                secret_next = sshpass_options = False
                continue
            if sshpass_options and isinstance(item, str) and item.startswith("-p"):
                secret_next = item == "-p"
                result.append("-p" if secret_next else "-p" + _REDACTED)
                sshpass_options = False
                continue
            result.append(redact_fields(item, node_secret))
            secret_next = isinstance(item, str) and _SECRET_OPTION.fullmatch(item)
            sshpass_options = isinstance(item, str) and (
                item.rsplit("/", 1)[-1] == "sshpass" or (sshpass_options and re.fullmatch("-v+", item))
            )
        return result
    return value


SUDO_FAIL_ESCALATION_WINDOW = 300
SUDO_FAIL_RETENTION_WINDOW = 1800
SUDO_DEDUP_RETENTION_SECONDS = 1800
MAX_SUDO_DEDUP_ENTRIES = 256
# A default collection tick can contain 2,000 records. Retain compact identities
# for overflow, without retaining usernames, messages or raw journal cursors.
MAX_SUDO_OVERFLOW_IDS = 2048
SUDO_CROSS_SOURCE_SKEW_SECONDS = 1
SUDO_FAIL_FUTURE_SKEW = 300
SUDO_FAIL_ESCALATION_THRESHOLD = 3
MAX_SUDO_FAIL_ACTORS = 64
MAX_SUDO_FAIL_TIMESTAMPS = 20

_RE_RFC3339_PREFIX = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})\s+"
)
_RE_BSD_SYSLOG_PREFIX = re.compile(
    r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+"
)
_SYSLOG_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
_RE_SUDO_IDENT_PREFIX = re.compile(r"\bsudo(?:\[\d+\])?:\s*")


def _journal_event_ts(item: Dict[str, Any], now: int) -> Optional[int]:
    """Parse trusted journald __REALTIME_TIMESTAMP (microseconds) to epoch seconds."""
    raw_us = item.get("__REALTIME_TIMESTAMP")
    if raw_us is None or isinstance(raw_us, bool):
        return None
    try:
        us = int(raw_us)
    except (TypeError, ValueError):
        return None
    if us <= 0:
        return None
    ev_ts = us // 1_000_000
    if ev_ts <= 0 or ev_ts > now + SUDO_FAIL_FUTURE_SKEW:
        return None
    return ev_ts


def _parse_syslog_line_ts(line: str, now: int) -> Tuple[Optional[int], bool]:
    """Return (event_ts, has_prefix) for RFC 3339 or BSD syslog lines (Python 3.8 compatible)."""
    m_iso = _RE_RFC3339_PREFIX.match(line)
    if m_iso:
        year_s, month_s, day_s, hour_s, min_s, sec_s, tz_raw = m_iso.groups()
        try:
            if tz_raw == "Z":
                tz_obj = timezone.utc
            else:
                tz_clean = tz_raw.replace(":", "")
                sign = 1 if tz_clean[0] == "+" else -1
                tz_h = int(tz_clean[1:3])
                tz_m = int(tz_clean[3:5])
                if not (0 <= tz_h <= 23 and 0 <= tz_m <= 59):
                    return None, True
                tz_obj = timezone(timedelta(hours=sign * tz_h, minutes=sign * tz_m))
            dt = datetime(
                int(year_s), int(month_s), int(day_s),
                int(hour_s), int(min_s), int(sec_s), tzinfo=tz_obj,
            )
            ev_ts = int(dt.timestamp())
        except (ValueError, OverflowError, OSError):
            return None, True
        if ev_ts <= 0 or ev_ts > now + SUDO_FAIL_FUTURE_SKEW:
            return None, True
        return ev_ts, True

    m_bsd = _RE_BSD_SYSLOG_PREFIX.match(line)
    if m_bsd:
        mon_str, day_s, hour_s, min_s, sec_s = m_bsd.groups()
        month = _SYSLOG_MONTHS[mon_str]
        day = int(day_s)
        hour = int(hour_s)
        minute = int(min_s)
        second = int(sec_s)
        now_lt = time.localtime(now)
        year = now_lt.tm_year
        candidates = (year, year - 1) if (month == 2 and day == 29) else (year,)
        dt_valid = None
        ev_ts = 0
        for cand_year in candidates:
            try:
                dt_valid = datetime(cand_year, month, day, hour, minute, second)
                ev_ts = int(time.mktime((cand_year, month, day, hour, minute, second, 0, 0, -1)))
                break
            except (ValueError, OverflowError, OSError):
                dt_valid = None
        if dt_valid is None:
            return None, True
        if ev_ts > now + SUDO_FAIL_FUTURE_SKEW:
            # Handle Dec -> Jan year rollover with strict calendar validation.
            try:
                datetime(dt_valid.year - 1, month, day, hour, minute, second)
                ev_ts = int(time.mktime((dt_valid.year - 1, month, day, hour, minute, second, 0, 0, -1)))
            except (ValueError, OverflowError, OSError):
                return None, True
        if ev_ts <= 0 or ev_ts > now + SUDO_FAIL_FUTURE_SKEW:
            return None, True
        return ev_ts, True

    return None, False


def _sudo_failure_body_fp(actor: str, line: str) -> str:
    """Compute a canonical body fingerprint independent of timestamp for ±1s cross-source dedup."""
    m = _RE_SUDO_IDENT_PREFIX.search(line)
    body = line[m.end():] if m else line
    body = " ".join(redact_node_secret(body).split())
    payload = f"{actor}|{body}".encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()[:16]


def _normalize_sudo_entries(raw_list: Any, cutoff: int) -> List[Dict[str, Any]]:
    """Normalize legacy integer timestamps or v3.0.6 dict entries within retention window."""
    if not isinstance(raw_list, list):
        return []
    out: List[Dict[str, Any]] = []
    for item in raw_list:
        if isinstance(item, dict):
            raw_ts = item.get("ts")
            if isinstance(raw_ts, bool) or not isinstance(raw_ts, (int, float)):
                continue
            t_val = int(raw_ts)
            if t_val <= cutoff:
                continue
            srcs = item.get("srcs")
            clean_srcs = [str(s)[:32] for s in srcs if isinstance(s, str) and s] if isinstance(srcs, list) else []
            entry: Dict[str, Any] = {
                "ts": t_val,
                "fp": str(item.get("fp") or "")[:16],
                "cur": str(item.get("cur") or "")[:16],
                "srcs": clean_srcs[:4],
            }
            if item.get("legacy") is True:
                entry["legacy"] = True
            out.append(entry)
        elif not isinstance(item, bool) and isinstance(item, (int, float)):
            t_val = int(item)
            if t_val > cutoff:
                out.append({"ts": t_val, "fp": "", "cur": "", "srcs": [], "legacy": True})
    out.sort(key=lambda e: e["ts"])
    return out[-MAX_SUDO_FAIL_TIMESTAMPS:]


def _normalize_sudo_dedup(raw_dedup: Any, cutoff: int) -> Dict[str, Any]:
    """Restore the previous batch, including compact overflow identities."""
    if not isinstance(raw_dedup, dict):
        raw_dedup = {}
    raw_entries = raw_dedup.get("entries")
    entries: List[Dict[str, Any]] = []
    if isinstance(raw_entries, list):
        for item in raw_entries:
            if not isinstance(item, dict):
                continue
            raw_ts = item.get("ts")
            if isinstance(raw_ts, bool) or not isinstance(raw_ts, (int, float)):
                continue
            t_val = int(raw_ts)
            if t_val <= cutoff:
                continue
            srcs = item.get("srcs")
            clean_srcs = [str(s)[:32] for s in srcs if isinstance(s, str) and s] if isinstance(srcs, list) else []
            file_ts = item.get("file_ts")
            entries.append({
                "ts": t_val,
                "actor": str(item.get("actor") or "unknown")[:64],
                "bfp": str(item.get("bfp") or "")[:16],
                "cur": str(item.get("cur") or "")[:16],
                "srcs": clean_srcs[:4],
                "file_ts": file_ts if isinstance(file_ts, int) else t_val,
            })
    older = []
    overflow = raw_dedup.get("overflow")
    if isinstance(overflow, list):
        for row in overflow[-MAX_SUDO_OVERFLOW_IDS:]:
            if not isinstance(row, list) or len(row) != 5:
                continue
            ts, bfp, cur, mask, file_ts = row
            if (not isinstance(ts, int) or ts <= cutoff or not isinstance(bfp, str)
                    or not isinstance(cur, str) or not isinstance(file_ts, int)
                    or not isinstance(mask, int) or mask not in (1, 2, 3)):
                continue
            sources = [name for bit, name in ((1, "journald"), (2, "/var/log/auth.log")) if mask & bit]
            older.append({"ts": ts, "bfp": bfp[:16], "cur": cur[:16], "srcs": sources, "file_ts": file_ts})
    # Older rows must precede newer rows with the same timestamp.
    entries = older + entries
    entries.sort(key=lambda e: e["ts"])
    lost = {}
    raw_lost = raw_dedup.get("lost")
    if isinstance(raw_lost, dict):
        for key, ts in raw_lost.items():
            if isinstance(key, str) and len(key) == 17 and isinstance(ts, int) and ts > cutoff:
                lost[key] = ts
    return {"entries": entries, "lost": lost}


def _save_sudo_dedup(state: dict, entries: List[dict], lost: dict, cutoff: int) -> None:
    entries = sorted((e for e in entries if e["ts"] > cutoff), key=lambda e: e["ts"])
    overflow = entries[:-MAX_SUDO_DEDUP_ENTRIES]
    for e in overflow[:-MAX_SUDO_OVERFLOW_IDS]:
        for name in e["srcs"]:
            key = ("j" if name == "journald" else "f") + e["bfp"]
            lost[key] = max(e["ts"], lost.get(key, 0))
    compact = []
    for e in overflow[-MAX_SUDO_OVERFLOW_IDS:]:
        mask = int("journald" in e["srcs"]) | (2 if "/var/log/auth.log" in e["srcs"] else 0)
        if mask:
            compact.append([e["ts"], e["bfp"], e["cur"], mask, e.get("file_ts", e["ts"])])
    state.clear()
    state.update(entries=entries[-MAX_SUDO_DEDUP_ENTRIES:], overflow=compact,
                 lost=dict(heapq.nlargest(MAX_SUDO_DEDUP_ENTRIES, lost.items(), key=lambda pair: pair[1])))


def _record_sudo_failure(stats: Dict[str, List[Any]], actor: str, item: dict) -> int:
    """Count in arrival order, using event times for the rolling window."""
    if actor not in stats and len(stats) >= MAX_SUDO_FAIL_ACTORS:
        oldest = min(stats, key=lambda key: stats[key][-1]["ts"])
        del stats[oldest]
    entries = stats.setdefault(actor, [])
    ev_ts = item["ts"]
    entries.append(item)
    entries.sort(key=lambda e: e["ts"])
    if len(entries) > MAX_SUDO_FAIL_TIMESTAMPS:
        del entries[:-MAX_SUDO_FAIL_TIMESTAMPS]

    times = [e["ts"] for e in entries]
    max_count = 0
    for t_end in times:
        if ev_ts <= t_end < ev_ts + SUDO_FAIL_ESCALATION_WINDOW:
            win_start = t_end - SUDO_FAIL_ESCALATION_WINDOW
            cnt = sum(1 for t in times if win_start < t <= t_end)
            if cnt > max_count:
                max_count = cnt
    return max_count


def _apply_sudo_batch(
    events: List[Dict[str, Any]], pending: List[Tuple[int, str, str]],
    stats: Dict[str, List[Any]], dedup: Dict[str, Any],
    now: int, source: str, recovered: bool,
) -> None:
    """Match a batch against prior observations before counting any new failures."""
    if not pending:
        return
    # The state file knows one name for the fallback log, whichever file the distribution uses.
    source = "/var/log/auth.log" if source == "/var/log/secure" else source[:32]
    anchor = max(now, max(events[i]["ts"] for i, _, _ in pending))
    for actor in list(stats):
        kept = _normalize_sudo_entries(stats[actor], anchor - SUDO_FAIL_RETENTION_WINDOW)
        if kept:
            stats[actor] = kept
        else:
            del stats[actor]

    cutoff = anchor - SUDO_DEDUP_RETENTION_SECONDS
    previous = _normalize_sudo_dedup(dedup, cutoff)
    entries = previous["entries"]
    cursors = {e["cur"] for e in entries if e["cur"]}
    cross = defaultdict(deque)
    same = Counter()
    for e in entries:
        if source in e["srcs"]:
            observed = e["file_ts"] if source == "/var/log/auth.log" else e["ts"]
            same[e["bfp"], observed] += 1
        elif source and e["srcs"]:
            # The body fingerprint includes the actor. Each observation is used once.
            cross[e["bfp"]].append(e)
    legacy = {key: deque(e for e in items if e.get("legacy")) for key, items in stats.items()}
    duplicates: Set[int] = set()
    fresh = {}
    # Both sides sorted by event time: take the earliest feasible counterpart.
    # A nearest-first match can steal the only match for the next adjacent second.
    for i, bfp, cursor in sorted(pending, key=lambda x: events[x[0]]["ts"]):
        event = events[i]
        ts = event["ts"]
        actor = event["target"][:64]
        cur = hashlib.sha256(cursor.encode("utf-8", errors="replace")).hexdigest()[:16] if cursor else ""
        if cur:
            if cur in cursors:
                duplicates.add(i)
                continue
            cursors.add(cur)
        elif recovered and source and same[bfp, ts]:
            same[bfp, ts] -= 1
            duplicates.add(i)
            continue
        candidates = cross[bfp]
        while candidates and candidates[0]["ts"] < ts - SUDO_CROSS_SOURCE_SKEW_SECONDS:
            candidates.popleft()
        if candidates and candidates[0]["ts"] <= ts + SUDO_CROSS_SOURCE_SKEW_SECONDS:
            match = candidates.popleft()
            match["srcs"].append(source)
            if source == "/var/log/auth.log":
                match["file_ts"] = ts
            if cur:
                match["cur"] = cur
            duplicates.add(i)
            continue

        # A timestamp alone cannot prove duplication. Beyond both identity
        # limits, keep ambiguous replay evidence but don't count it toward high.
        own, other = ("j", "f") if source == "journald" else ("f", "j")
        lost = previous["lost"]
        possible_replay = recovered and ts <= lost.get(own + bfp, 0)
        possible_mirror = other + bfp in lost and ts <= lost[other + bfp] + SUDO_CROSS_SOURCE_SKEW_SECONDS
        if ts <= cutoff or possible_replay or possible_mirror:
            event["raw"]["dedup_uncertain"] = True
            continue
        sources = [source] if source else []
        item = {"ts": ts, "fp": bfp, "cur": cur, "srcs": sources}
        entries.append({"ts": ts, "actor": actor, "bfp": bfp, "cur": cur, "srcs": sources})
        old = legacy.get(actor)
        while old and old[0]["ts"] < ts - SUDO_CROSS_SOURCE_SKEW_SECONDS:
            old.popleft()
        if (recovered or source) and old and old[0]["ts"] <= ts + SUDO_CROSS_SOURCE_SKEW_SECONDS:
            match = old.popleft()
            match.clear()
            match.update(item)
            duplicates.add(i)
        else:
            fresh[i] = item

    _save_sudo_dedup(dedup, entries, previous["lost"], cutoff)
    for i, _, _ in pending:
        if i not in fresh:
            continue
        event = events[i]
        count = _record_sudo_failure(stats, event["target"][:64], fresh[i])
        if count >= SUDO_FAIL_ESCALATION_THRESHOLD:
            event["severity"] = "high"
            event["raw"]["recent_fail_count"] = count
            event["summary"] = (event["summary"] + f"（近 5 分钟累计失败 {count} 次）")[:240]
    if duplicates:
        events[:] = [event for i, event in enumerate(events) if i not in duplicates]


def _su_attempt(message: str, batch_source: str) -> Optional[Tuple[bool, str, str]]:
    """Return (failed, account, actor) for one su attempt."""
    match = RE_SU.fullmatch(message)
    if match:
        return bool(match[1]), match[2], match[3]
    match = RE_SU_PAM.fullmatch(message) if batch_source == "/var/log/secure" else None
    if not match:
        return None
    if match["failure"] is not None:
        fields = dict(RE_SUDO_PAM_USER.findall(match["failure"]))
        return True, fields.get("user", "unknown"), fields.get("ruser", "")
    actor = match["actor"]
    if not actor:
        try:
            actor = pwd.getpwuid(int(match["uid"])).pw_name
        except (KeyError, OverflowError):
            actor = f"uid={match['uid']}"
    return False, match["account"], actor


def parse_ssh_auth_lines(
    lines: Iterable[str],
    now: Optional[int] = None,
    *,
    batch_source: str = "",
    issues: Optional[List[str]] = None,
    sudo_fail_state: Optional[Dict[str, List[Any]]] = None,
    sudo_dedup_state: Optional[Dict[str, Any]] = None,
    recovered: bool = False,
    line_meta: Optional[Sequence[Tuple[Optional[int], str]]] = None,
) -> List[Dict[str, Any]]:
    """Parse SSH/sudo/account log lines into structured events."""
    ts = now or int(time.time())
    events: List[Dict[str, Any]] = []
    ssh_fail_agg: Dict[str, Dict[str, Any]] = {}
    sudo_failures: Dict[str, List[Any]] = sudo_fail_state if sudo_fail_state is not None else {}
    sudo_dedup: Dict[str, Any] = sudo_dedup_state if sudo_dedup_state is not None else {}
    pending_sudo: List[Tuple[int, str, str]] = []
    truncated_stats = False
    seq = 0

    for idx, line in enumerate(lines):
        seq += 1
        if line_meta is not None and idx < len(line_meta):
            ev_ts, ev_cursor = line_meta[idx]
        else:
            parsed_ts, has_prefix = _parse_syslog_line_ts(line, ts)
            if has_prefix:
                ev_ts = parsed_ts
            else:
                ev_ts = None if (batch_source or recovered) else ts
            ev_cursor = ""
        stamp = _RE_RFC3339_PREFIX.match(line) or _RE_BSD_SYSLOG_PREFIX.match(line)
        start = 0
        if stamp:
            host = RE_AUTH_HOST.match(line, stamp.end())
            if not host:
                continue
            start = host.end()
        tag = RE_AUTH_IDENT.match(line, start)
        if not tag:
            continue
        ident = tag.group(1)
        message = line[tag.end():].rstrip()
        repeated = RE_AUTH_REPEAT.fullmatch(message)
        if repeated:
            message = repeated.group(1).strip()

        is_ssh = ident in ("sshd", "sshd-session", "ssh")
        m_acc = RE_SSH_ACCEPT.fullmatch(message) if is_ssh else None
        if m_acc:
            method, user, src_ip, fp = m_acc.groups()
            raw_acc: Dict[str, Any] = {
                "method": method,
                "user": user,
                "fingerprint": (fp or "").strip(),
                "line": line[:400],
            }
            if batch_source:
                cur_bucket = ssh_fail_agg.get(src_ip)
                cur_reasons = cur_bucket["reasons"] if cur_bucket else {}
                raw_acc["batch_seq"] = seq
                raw_acc["batch_source"] = batch_source
                raw_acc["prior_batch_explicit_fails"] = cur_bucket["explicit_fail_count"] if cur_bucket else 0
                raw_acc["prior_batch_password_fails"] = cur_reasons.get("password_fail", 0)
                raw_acc["prior_batch_pubkey_fails"] = cur_reasons.get("pubkey_fail", 0)
            events.append({
                "rule_id": "SSH-102",
                "ts": ts,
                "severity": "high",
                "category": "ssh",
                "title": f"SSH 登录成功: {user}",
                "summary": f"用户 {user} 通过 {method} 从 {src_ip} 成功登录",
                "src_ip": src_ip,
                "target": user,
                "count": 1,
                "raw": raw_acc,
            })
            continue

        m_fail = RE_SSH_FAIL.fullmatch(message) if is_ssh else None
        if m_fail:
            user, src_ip = m_fail["user"], m_fail["ip"]
            if m_fail["auth_disconnect"] and user.endswith(" from"):
                user = user[:-5]
            reason = next(k for k in ("password_fail", "pubkey_fail", "invalid_user", "auth_disconnect") if m_fail[k])
            bucket = ssh_fail_agg.get(src_ip)
            if bucket is None:
                if len(ssh_fail_agg) >= MAX_SSH_IP_SLOTS:
                    truncated_stats = True
                    continue
                bucket = {
                    "count": 0,
                    "users": set(),
                    "sample": line[:300],
                    "reasons": {},
                    "explicit_fail_count": 0,
                    "first_fail_seq": None,
                    "last_fail_seq": None,
                    "users_truncated": False,
                }
                ssh_fail_agg[src_ip] = bucket
            reasons = bucket["reasons"]
            reasons[reason] = reasons.get(reason, 0) + 1
            bucket["count"] += 1
            if reason in ("password_fail", "pubkey_fail"):
                bucket["explicit_fail_count"] += 1
                if bucket["first_fail_seq"] is None:
                    bucket["first_fail_seq"] = seq
                bucket["last_fail_seq"] = seq
            if user not in bucket["users"]:
                if len(bucket["users"]) < MAX_SSH_USERS_PER_IP:
                    bucket["users"].add(user)
                else:
                    bucket["users_truncated"] = True
                    truncated_stats = True
            continue

        m_sudo_pam = m_sudo = None
        if ident == "sudo":
            sudo_prefix = re.split(r"\b(?:COMMAND|TTY|PWD|USER|TSID|ENV)=", message, maxsplit=1)[0]
            m_sudo_pam = RE_SUDO_PAM_FAIL.match(sudo_prefix)
            m_sudo = RE_SUDO.match(message)
        if m_sudo_pam:
            pam_body = m_sudo_pam.group(1) or ""
            pam = dict(RE_SUDO_PAM_USER.findall(pam_body))
            actor = pam.get("user") or pam.get("ruser") or pam.get("logname") or "unknown"
            if ev_ts is not None:
                pending_sudo.append((len(events), _sudo_failure_body_fp(actor, line), ev_cursor))
            summary = f"{actor} 使用 sudo 认证失败"
            raw_pam: Dict[str, Any] = {
                **pam,
                "actor": actor,
                "command": "",
                "outcome": "auth_failed",
                "line": redact_node_secret(line)[:400],
            }
            if ev_ts is not None:
                raw_pam["event_ts"] = ev_ts
            events.append({
                "rule_id": "PRIV-103",
                "ts": ev_ts if ev_ts is not None else ts,
                "severity": "medium",
                "category": "privilege",
                "title": f"sudo 认证失败: {actor}",
                "summary": summary[:240],
                "src_ip": "",
                "target": actor,
                "count": 1,
                "raw": raw_pam,
            })
            continue

        if m_sudo:
            actor = m_sudo.group(1)
            body = m_sudo.group(2) or ""
            # sudo places the result before its first structured field.
            result = sudo_prefix[m_sudo.start(2):]
            is_fail = bool(RE_SUDO_FAIL_MARKER.search(result))
            m_cmd = RE_SUDO_COMMAND.search(body)
            if is_fail or m_cmd:
                cmd = redact_node_secret((m_cmd.group(1) if m_cmd else "").strip())
                raw_sudo: Dict[str, Any] = {
                    "actor": actor,
                    "command": cmd,
                    "line": redact_node_secret(line)[:400],
                }
                if is_fail:
                    outcome = "not_in_sudoers" if re.search(
                        r"NOT in sudoers|command not allowed|NOT authorized", result, re.I
                    ) else "auth_failed"
                    if ev_ts is not None:
                        pending_sudo.append((len(events), _sudo_failure_body_fp(actor, line), ev_cursor))
                    title = f"sudo 权限/认证失败: {actor}"
                    summary = f"{actor} sudo 认证失败或无权限" + (f"（尝试命令: {cmd}）" if cmd else "")
                    if ev_ts is not None:
                        raw_sudo["event_ts"] = ev_ts
                    severity = "medium"
                else:
                    outcome = "command"
                    title = f"sudo 提权活动: {actor}"
                    summary = f"{actor} 执行 sudo: {cmd}"
                    severity = "high"
                raw_sudo["outcome"] = outcome
                events.append({
                    "rule_id": "PRIV-103",
                    "ts": (ev_ts if ev_ts is not None else ts) if is_fail else ts,
                    "severity": severity,
                    "category": "privilege",
                    "title": title,
                    "summary": summary[:240],
                    "src_ip": "",
                    "target": actor,
                    "count": 1,
                    "raw": raw_sudo,
                })
                continue

        su_attempt = _su_attempt(message, batch_source) if ident == "su" else None
        if su_attempt:
            failed, account, actor = su_attempt
            # Files name only the login account. For journald, _trusted_auth_line has checked the real UID.
            if actor == "root" and batch_source != "journald":
                continue
            actor = actor or "unknown"
            events.append({
                "rule_id": "PRIV-103",
                "ts": ts,
                "severity": "high" if failed or account == "root" else "medium",
                "category": "privilege",
                "title": f"su {'切换失败' if failed else '切换账号'}: {actor} → {account}",
                "summary": f"{actor} 使用 su 切换到 {account}" + ("失败" if failed else ""),
                "src_ip": "",
                "target": actor,
                "count": 1,
                "raw": {"actor": actor, "su_target": account, "outcome": "auth_failed" if failed else "su",
                        "line": redact_node_secret(line)[:400]},
            })
            continue

        if ident in ACCOUNT_TOOLS and message:
            operation = ident
            match = RE_ACCOUNT_USER.search(message) if operation != "groupadd" else None
            account = match.group(1) if match else ""
            events.append({
                "rule_id": "ACCT-104",
                "ts": ts,
                "severity": "high",
                "category": "privilege",
                "title": "系统账号或密码变更",
                "summary": redact_node_secret(message)[:240],
                "src_ip": "",
                "target": account,
                "count": 1,
                "raw": {"operation": operation, "user": account, "line": redact_node_secret(line)[:400]},
            })

    _apply_sudo_batch(events, pending_sudo, sudo_failures, sudo_dedup, ts, batch_source, recovered)

    if truncated_stats and issues is not None and "truncated" not in issues:
        issues.append("truncated")

    for src_ip, info in ssh_fail_agg.items():
        users_list = sorted(info["users"])[:MAX_SSH_USERS_PER_IP]
        raw_fail: Dict[str, Any] = {
            "users": users_list,
            "sample": info["sample"],
            "reasons": info["reasons"],
        }
        if batch_source:
            raw_fail["batch_source"] = batch_source
            raw_fail["explicit_fail_count"] = info["explicit_fail_count"]
            if info["first_fail_seq"] is not None:
                raw_fail["first_fail_seq"] = info["first_fail_seq"]
                raw_fail["last_fail_seq"] = info["last_fail_seq"]
        if info["users_truncated"] or truncated_stats:
            raw_fail["stats_truncated"] = True
        events.append({
            "rule_id": "SSH-101",
            "ts": ts,
            "severity": "medium",
            "category": "ssh",
            "title": f"SSH 认证异常 (×{info['count']})",
            "summary": f"来自 {src_ip} 尝试登录用户: {', '.join(users_list)}",
            "src_ip": src_ip,
            "target": ",".join(users_list),
            "count": info["count"],
            "raw": raw_fail,
        })

    return events


def _stream_log_lines(
    cmd: List[str], accept: Callable[[bytes], bool], *, timeout: float = 5,
    max_bytes: int = MAX_LOG_COMMAND_BYTES, merge_stderr: bool = False,
) -> str:
    """Read complete records within one wall-clock and byte budget."""
    deadline = time.monotonic() + timeout
    stderr = subprocess.STDOUT if merge_stderr else subprocess.PIPE
    try:
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=stderr) as proc:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    if proc.stderr is not None:
                        selector.register(proc.stderr, selectors.EVENT_READ)
                    pending = b""
                    remaining = max_bytes
                    while selector.get_map():
                        wait = deadline - time.monotonic()
                        if wait <= 0:
                            return "timeout"
                        for key, _ in selector.select(wait):
                            chunk = os.read(key.fd, min(16 * 1024, remaining))
                            if not chunk:
                                selector.unregister(key.fileobj)
                                continue
                            remaining -= len(chunk)
                            if key.fileobj is proc.stdout:
                                *records, pending = (pending + chunk).split(b"\n")
                                for record in records:
                                    if not accept(record):
                                        return "limit"
                            if remaining <= 0:
                                return "limit"
                result = proc.wait(timeout=max(0, deadline - time.monotonic()))
                if result != 0:
                    return "error"
                if pending and not accept(pending):
                    return "limit"
                return "ok"
            finally:
                if proc.poll() is None:
                    proc.kill()
    except subprocess.TimeoutExpired:
        return "timeout"
    except OSError:
        return "error"


def _journal_record(raw: bytes) -> Optional[Dict[str, Any]]:
    try:
        item = json.loads(raw)
    except (ValueError, UnicodeError):
        return None
    if isinstance(item, dict) and isinstance(item.get("__CURSOR"), str) and item["__CURSOR"]:
        return item
    return None


def _read_journal(
    state: StateStore, key: str, filters: List[str], max_lines: int,
    *, issues: Optional[List[str]] = None,
) -> Tuple[Optional[List[Dict[str, Any]]], bool]:
    cursor = state.data.get(key)
    positions = state.data.get("journal_positions", {})
    position = positions.get(key, {})
    failures = state.journal_failures.get(key, 0)
    recovering = failures >= JOURNAL_FAILURE_LIMIT
    since = position.get("since")
    cmd = [
        "journalctl", "-o", "json", "--no-pager",
        "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_COMM,_UID,_SYSTEMD_UNIT,_EXE,_PID",
    ]
    initialize = not cursor and since is None and not recovering
    if initialize:
        cmd.extend(["-n", "1"])
    else:
        cmd.extend(filters)
        if recovering or since is not None:
            floor = (int(time.time()) - JOURNAL_RECOVERY_SECONDS) * 1_000_000
            since = max(floor, since or position.get("realtime", floor))
            cmd.extend(["--since", f"@{since // 1_000_000}.{since % 1_000_000:06d}"])
        else:
            cmd.extend(["--cursor", cursor])

    records: List[Dict[str, Any]] = []
    at_start = True

    def accept(raw: bytes) -> bool:
        nonlocal at_start
        item = _journal_record(raw)
        if item is None:
            return True
        same_start = item["__CURSOR"] == cursor and (at_start or since is not None)
        at_start = False
        if same_start:
            return True
        if len(records) >= max_lines:
            return False
        records.append(item)
        return True

    result = _stream_log_lines(cmd, accept, timeout=3 if initialize else 5)
    if result == "error" or (result != "ok" and not records):
        state.journal_failures[key] = failures + 1
        if issues is not None:
            code = "command_timeout" if result == "timeout" else "command_failed"
            if code not in issues:
                issues.append(code)
        return None, False
    state.journal_failures.pop(key, None)
    if result == "timeout" and issues is not None and "command_timeout" not in issues:
        issues.append("command_timeout")
    if initialize and not records:
        return None, False
    if records:
        last = records[-1]
        state.data[key] = _safe_utf8(last["__CURSOR"])
        try:
            realtime = int(last.get("__REALTIME_TIMESTAMP", 0))
        except (TypeError, ValueError):
            realtime = 0
        new_position = {"realtime": realtime} if realtime > 0 else {}
        if new_position or key in positions:
            state.data.setdefault("journal_positions", {})[key] = new_position
    elif recovering:
        # A successful empty recovery is a valid position for subsequent rounds.
        state.data.setdefault("journal_positions", {})[key] = {"since": since}

    return ([] if initialize else records), recovering


# Newer Ubuntu releases install sudo-rs and the original sudo under these resolved paths.
SUDO_EXECUTABLES = {"/usr/bin/sudo", "/bin/sudo", "/usr/bin/sudo.ws", "/usr/lib/cargo/bin/sudo"}
SU_EXECUTABLES = {"/usr/bin/su", "/bin/su"}
PASSWD_EXECUTABLES = {"/usr/bin/passwd", "/bin/passwd"}
SSH_JOURNAL_UNITS = {"ssh.service", "sshd.service", "ssh@.service", "sshd@.service", "sshd-session.service"}


def _trusted_auth_line(item: Dict[str, Any]) -> Optional[str]:
    ident = item.get("SYSLOG_IDENTIFIER") or item.get("_COMM")
    msg = item.get("MESSAGE")
    if not isinstance(ident, str) or not isinstance(msg, str) or not msg:
        return None
    unit = item.get("_SYSTEMD_UNIT")
    ssh_unit = isinstance(unit, str) and (
        unit in SSH_JOURNAL_UNITS or
        (unit.startswith(("ssh@", "sshd@", "sshd-session@")) and unit.endswith(".service"))
    )
    # Records of these setuid programs carry the invoking user's real UID.
    trusted_exe = item.get("_EXE") in {
        "sudo": SUDO_EXECUTABLES, "su": SU_EXECUTABLES, "passwd": PASSWD_EXECUTABLES,
    }.get(ident, ())
    # A user's mistyped current password is not an account change.
    if ident == "passwd" and item.get("_UID") != "0" and "password changed for " not in msg:
        return None
    if item.get("_UID") != "0" and not (ident in {"ssh", "sshd", "sshd-session"} and ssh_unit) and not trusted_exe:
        return None
    # root needs no password for su and gains nothing, as in service scripts and cron jobs.
    if ident == "su" and item.get("_UID") == "0":
        return None
    pid = item.get("_PID")
    # Keep the PID in su/account-management evidence.
    if ident == "su" or ident in ACCOUNT_TOOLS:
        ident = f"{ident}[{pid if isinstance(pid, str) and pid.isdigit() else '0'}]"
    return f"{ident}: {msg}"


def _journal_recovery_event(target: str) -> Dict[str, Any]:
    return {
        "rule_id": "AGENT-801", "ts": int(time.time()), "severity": "medium",
        "category": "system", "title": "journald 游标恢复",
        "summary": "连续读取失败后从最近 15 分钟内的可信时间续读，较早记录可能缺失",
        "src_ip": "", "target": target, "count": 1, "raw": {"reason": "cursor_reset"},
    }


def collect_ssh_auth(state: StateStore, max_lines: int, *, issues=None) -> List[Dict[str, Any]]:
    """Read SSH/sudo events via journalctl cursor or fall back to the auth log file."""
    events: List[Dict[str, Any]] = []
    has_journalctl = bool(shutil.which("journalctl"))
    journal_issues: List[str] = []
    if has_journalctl:
        filters = [
            "-t", "sshd", "-t", "sshd-session", "-t", "ssh", "-t", "sudo", "-t", "su",
        ]
        for tool in ACCOUNT_TOOLS:
            filters.extend(["-t", tool])
        records, recovered = _read_journal(
            state, "journal_auth_cursor", filters, max_lines, issues=journal_issues,
        )
        if records is not None:
            if journal_issues and issues is not None:
                for code in journal_issues:
                    if code not in issues:
                        issues.append(code)
            if recovered:
                events.append(_journal_recovery_event("journald"))
            now_ts = int(time.time())
            trusted_lines: List[str] = []
            trusted_meta: List[Tuple[Optional[int], str]] = []
            for item in records:
                line = _trusted_auth_line(item)
                if line is not None:
                    cur = item.get("__CURSOR")
                    trusted_lines.append(line)
                    trusted_meta.append((_journal_event_ts(item, now_ts), cur if isinstance(cur, str) else ""))
            sudo_state = state.data.setdefault("sudo_fail_ts", {}) if state is not None else None
            sudo_dedup = state.data.setdefault("sudo_seen_dedup", {}) if state is not None else None
            events.extend(parse_ssh_auth_lines(
                trusted_lines, now=now_ts, batch_source="journald", issues=issues,
                sudo_fail_state=sudo_state, sudo_dedup_state=sudo_dedup,
                recovered=recovered, line_meta=trusted_meta,
            ))
            return events

    # RHEL-family systems write /var/log/secure instead.
    auth_log = "/var/log/auth.log"
    if not os.path.exists(auth_log) and os.path.exists("/var/log/secure"):
        auth_log = "/var/log/secure"
    file_issues: List[str] = []
    lines, truncated = read_incremental_lines(auth_log, state, max_lines, issues=file_issues)
    if file_issues and issues is not None:
        fallback_missing = file_issues == ["io_error"] and not os.path.exists(auth_log)
        if fallback_missing and journal_issues:
            for code in journal_issues:
                if code not in issues:
                    issues.append(code)
        elif fallback_missing:
            if "source_missing" not in issues:
                issues.append("source_missing")
        else:
            for code in file_issues:
                if code not in issues:
                    issues.append(code)
    if truncated:
        events.append({
            "rule_id": "AGENT-801",
            "ts": int(time.time()),
            "severity": "medium",
            "category": "system",
            "title": f"{os.path.basename(auth_log)} 日志洪峰熔断",
            "summary": f"{auth_log} 单轮超过 {max_lines} 行，已快进保护宿主性能",
            "src_ip": "",
            "target": auth_log,
            "count": 1,
            "raw": {"limit": max_lines},
        })
    sudo_state = state.data.setdefault("sudo_fail_ts", {}) if state is not None else None
    sudo_dedup = state.data.setdefault("sudo_seen_dedup", {}) if state is not None else None
    events.extend(parse_ssh_auth_lines(
        lines, batch_source=auth_log, issues=issues,
        sudo_fail_state=sudo_state, sudo_dedup_state=sudo_dedup,
    ))
    return events


HOME_AUTHORIZED_KEYS_PATTERN = "/home/*/.ssh/authorized_keys"
LEGACY_FIM_PATTERNS = (
    "/etc/passwd",
    "/etc/group",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/sudoers.d/*",
    "/etc/ssh/sshd_config",
    "/etc/ssh/sshd_config.d/*.conf",
    "/root/.ssh/authorized_keys",
    HOME_AUTHORIZED_KEYS_PATTERN,
    "/etc/crontab",
    "/etc/cron.d/*",
    "/var/spool/cron/crontabs/*",
    "/etc/systemd/system/*.service",
    "/etc/rc.local",
)
DEFAULT_FIM_PATTERNS = LEGACY_FIM_PATTERNS + (
    "/etc/systemd/system/*.timer",
    # User crontabs on RHEL, Fedora and Arch, then on openSUSE.
    "/var/spool/cron/*",
    "/var/spool/cron/tabs/*",
)


def _issue(issues, exc):
    if issues is not None:
        code = "permission_denied" if isinstance(exc, PermissionError) else "io_error"
        if code not in issues:
            issues.append(code)


class _SpecialFile(OSError):
    pass


def _open_fim_file(path: str) -> int:
    if not os.path.isabs(path):
        path = os.path.join(os.getcwd(), path)
    parts = [part for part in path.split("/") if part and part != "."]
    if not parts or ".." in parts:
        raise OSError("invalid FIM path")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open("/", dir_flags)
    try:
        for part in parts[:-1]:
            child = os.open(part, dir_flags, dir_fd=parent)
            os.close(parent)
            parent = child
        mode = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False).st_mode
        if not stat.S_ISREG(mode):
            raise _SpecialFile("symlink" if stat.S_ISLNK(mode) else "special")
        return os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY,
                       dir_fd=parent)
    finally:
        os.close(parent)


def _fim_candidates(pattern: str) -> Iterable[str]:
    """Enumerate components through directory descriptors. glob ignores access errors."""
    if not glob.has_magic(pattern):
        yield pattern
        return
    parts = os.path.abspath(pattern).split("/")[1:]
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

    def visit(fd, base, index):
        part = parts[index]
        if glob.has_magic(part):
            names = (name for name in os.listdir(fd)
                     if (not name.startswith(".") or part.startswith(".")) and fnmatch.fnmatchcase(name, part))
        else:
            names = (part,)
        for name in names:
            path = os.path.join(base, name)
            if index == len(parts) - 1:
                yield path
                continue
            try:
                child = os.open(name, flags, dir_fd=fd)
            except FileNotFoundError:
                continue
            except NotADirectoryError:
                # A wildcard may legitimately match a non-directory.
                if glob.has_magic(part):
                    continue
                raise
            try:
                yield from visit(child, path, index + 1)
            finally:
                os.close(child)

    root = os.open("/", flags)
    try:
        yield from visit(root, "/", 0)
    finally:
        os.close(root)


def _sha256_fd(fd: int, size: int) -> str:
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        chunk = os.read(fd, min(65536, remaining))
        if not chunk:
            return ""
        digest.update(chunk)
        remaining -= len(chunk)
    return digest.hexdigest()


def _fim_event(ts: int, path: str, title: str, summary: str, raw: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "rule_id": "FIM-201", "ts": ts, "severity": "high", "category": "fim",
        "title": f"{title}: {path}", "summary": summary, "src_ip": "",
        "target": path, "count": 1, "raw": {"path": path, **raw},
    }


def collect_fim(
    state: StateStore,
    patterns: Iterable[str] = DEFAULT_FIM_PATTERNS,
    *, issues: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Track file metadata and bounded hashes without following symbolic links."""
    ts = int(time.time())
    baseline: Dict[str, Dict[str, Any]] = state.data.setdefault("fim", {})
    is_initial = not state.data.get("fim_initialized", bool(baseline))
    migrating_legacy_fim = bool(baseline) and not state.data.get("fim_initialized", False)
    initialized = set(state.data.get("fim_initialized_patterns", () if is_initial else LEGACY_FIM_PATTERNS))
    completed = set()
    candidates = set()
    monitored = set()
    incomplete = False
    for pattern in patterns:
        try:
            # Keep partial enumeration from creating a partial first baseline.
            paths = set(_fim_candidates(pattern))
            candidates.update(paths)
            if pattern in initialized:
                monitored.update(paths)
            completed.add(pattern)
        except OSError as exc:
            _issue(issues, exc)
            incomplete = True
    events: List[Dict[str, Any]] = []
    new_baseline: Dict[str, Dict[str, Any]] = {}
    remaining = MAX_FIM_SCAN_BYTES

    for path in sorted(candidates):
        key = _state_path(path)
        display = _safe_utf8(path)
        prev = baseline.get(key)
        first_seen = prev is None and path not in monitored
        try:
            fd = _open_fim_file(path)
        except FileNotFoundError:
            continue
        except OSError as exc:
            if isinstance(exc, _SpecialFile) or exc.errno == errno.ELOOP:
                if prev is not None and not migrating_legacy_fim:
                    kind = str(exc) if isinstance(exc, _SpecialFile) else "symlink"
                    events.append(_fim_event(ts, display, "关键文件类型变化", "受监控的普通文件被替换",
                                             {"change": "type_changed", "new_type": kind}))
            else:
                _issue(issues, exc)
                if prev is not None:
                    new_baseline[key] = prev
            continue
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                if prev is not None:
                    events.append(_fim_event(ts, display, "关键文件类型变化", "普通文件被替换为特殊文件",
                                             {"change": "type_changed", "new_type": "special"}))
                continue
            size = st.st_size
            mode = oct(st.st_mode & 0o777)
            record = {"mtime_ns": st.st_mtime_ns, "size": size, "mode": mode,
                      "ctime_ns": st.st_ctime_ns, "inode": st.st_ino, "device": st.st_dev}
            unchanged = prev and prev.get("mtime_ns") == st.st_mtime_ns and prev.get("size") == size
            oversized = size > MAX_FIM_FILE_BYTES
            old_hash = prev.get("sha256", "") if prev else ""
            if oversized:
                file_hash = ""
                if not unchanged or old_hash:
                    print(f"[SecWatch Agent] FIM 文件超过 {MAX_FIM_FILE_BYTES} 字节，跳过哈希: {display}",
                          file=sys.stderr, flush=True)
            elif unchanged and old_hash and all(prev.get(field, record[field]) == record[field]
                                               for field in ("ctime_ns", "inode", "device")):
                file_hash = old_hash
            elif size <= remaining:
                remaining -= size
                file_hash = _sha256_fd(fd, size)
                after = os.fstat(fd)
                if (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (size, st.st_mtime_ns, st.st_ctime_ns):
                    file_hash = ""
            else:
                file_hash = ""
            if not file_hash and not oversized:
                if issues is not None and "hash_pending" not in issues:
                    issues.append("hash_pending")
                # Retain the last verified baseline until a later scan can hash this file.
                if prev is not None:
                    new_baseline[key] = prev
                elif first_seen:
                    new_baseline[key] = {**record, "sha256": "", "hash_pending": True}
                continue
        except OSError as exc:
            _issue(issues, exc)
            if prev is not None:
                new_baseline[key] = prev
            continue
        finally:
            os.close(fd)

        if not first_seen:
            limit_note = "，文件超限，未计算哈希" if oversized else ""
            if prev is None:
                events.append(_fim_event(ts, display, "新增关键持久化/配置文件",
                                         f"检测到新文件 (mode={mode}, size={size}){limit_note}",
                                         {"change": "created", "sha256": file_hash[:16], "mode": mode}))
            elif ((file_hash != old_hash and not (prev.get("hash_pending") and unchanged))
                  or (oversized and not unchanged)):
                summary = (f"文件元数据变化{limit_note}" if oversized else
                           f"文件校验和已变化 ({old_hash[:12]} -> {file_hash[:12]})")
                events.append(_fim_event(ts, display, "关键文件被修改", summary, {
                    "change": "modified", "old_sha256": old_hash[:16],
                    "new_sha256": file_hash[:16], "mode": mode,
                }))
            elif prev.get("mode") != mode:
                events.append(_fim_event(ts, display, "关键文件权限变更",
                                         f"权限从 {prev.get('mode')} 变更为 {mode}{limit_note}",
                                         {"change": "chmod", "old_mode": prev.get("mode"), "new_mode": mode}))

        new_baseline[key] = {**record, "sha256": file_hash}

    if not is_initial:
        for key in sorted(baseline.keys() - new_baseline.keys()):
            orig_path = _original_path(key)
            if orig_path in candidates and any(e["target"] == _safe_utf8(orig_path)
                                              and e["raw"]["change"] == "type_changed" for e in events):
                continue
            if migrating_legacy_fim and os.path.islink(orig_path):
                continue
            if incomplete and orig_path not in candidates:
                new_baseline[key] = baseline[key]
                continue
            display = _safe_utf8(orig_path)
            events.append(_fim_event(ts, display, "关键文件被删除", "受监控的普通文件已不存在",
                                     {"change": "deleted"}))

    state.data["fim"] = new_baseline
    state.data["fim_initialized_patterns"] = sorted(initialized | completed)
    state.data["fim_initialized"] = True
    return events


def _read_ephemeral_port_range(
    path: str = "/proc/sys/net/ipv4/ip_local_port_range",
) -> Tuple[int, int]:
    """Read Linux ephemeral port range, falling back to (32768, 65535)."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            parts = fh.read().split()
        if len(parts) >= 2:
            low = int(parts[0])
            high = int(parts[1])
            if 1 <= low <= high <= 65535:
                return low, high
    except (OSError, ValueError):
        pass
    return 32768, 65535


def _match_watch_service(
    proc_name: str,
    pid: int,
    watched: Sequence[str],
    proc: str = "/proc",
) -> str:
    """Return normalized watched service name, distinguishing ssservice server vs client mode."""
    lower = (proc_name or "").strip().lower()
    if not lower:
        return ""
    if lower in watched:
        return lower
    if lower == "ssservice" and "ssserver" in watched and pid > 0:
        try:
            with open(f"{proc}/{pid}/cmdline", "rb") as fh:
                raw = fh.read(4096)
        except OSError:
            return ""
        args = raw.split(b"\x00")[1:]
        skip_next = False
        for arg in args:
            if not arg:
                continue
            if skip_next:
                skip_next = False
                continue
            if arg == b"--":
                return ""
            if arg.startswith(b"-"):
                if arg == b"--log-config":
                    skip_next = True
                continue
            return "ssserver" if arg == b"server" else ""
    return ""


def _exclude_unanswered(clients, candidates, pid=None, deadline=None):
    """Subtract only confirmed silent TCP sockets from the visitor counts."""
    if not candidates:
        return
    timeout = 1.0 if deadline is None else min(1.0, deadline - time.monotonic())
    if timeout <= 0:
        return
    cmd = ["nsenter", "-t", str(pid), "-n"] if pid is not None else []
    cmd.extend(["ss", "-tni"])
    ports = sorted({local[1] for local, _ in candidates})
    if len(ports) <= 16:
        cmd.append("(")
        for i, port in enumerate(ports):
            if i:
                cmd.append("or")
            cmd.extend(["sport", "=", f":{port}"])
        cmd.append(")")
    silent = set()
    current = None

    def accept(raw):
        nonlocal current
        fields = raw.decode("ascii", errors="replace").split()
        if not fields:
            current = None
        elif fields[0] == "ESTAB" and len(fields) >= 5:
            current = (parse_host_port(fields[3]), parse_host_port(fields[4]))
        elif current is not None:
            # Only the immediately following TCP info line belongs to this socket.
            if (current in candidates and raw[:1].isspace()
                    and not fields[0].lower().startswith("mptcp")):
                counters = dict(token.split(":", 1) for token in fields if ":" in token)
                if (counters.get("segs_in", "").isdigit()
                        and counters.get("bytes_sent", "0") == "0"
                        and counters.get("bytes_acked", "0") == "0"):
                    silent.add(current)
            current = None
        return True

    try:
        if _stream_log_lines(cmd, accept, timeout=timeout) != "ok":
            return
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return
    for socket_key in silent:
        key = candidates[socket_key]
        clients[key] -= 1
        if not clients[key]:
            del clients[key]


def parse_ss_output(
    ss_stdout: str,
    watch_services: Tuple[str, ...],
    watch_ports: Tuple[int, ...],
    ephemeral_range: Optional[Tuple[int, int]] = None,
    proc: str = "/proc",
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Parse `ss -tunap` output into listening ports and watched service clients."""
    ephem_low, ephem_high = ephemeral_range if ephemeral_range is not None else _read_ephemeral_port_range()
    listening: List[Dict[str, Any]] = []
    client_counter: Dict[Tuple[str, int, str], int] = Counter()
    watched_listen_ports: Dict[Tuple[str, int], str] = {}
    established = []
    candidates = {}

    for line in io.StringIO(ss_stdout):
        match = RE_SS_LINE.match(line.lstrip())
        if not match:
            continue
        proto, status, local_ep, peer_ep, proc_name, pid = match.groups()
        host, port = parse_host_port(_safe_utf8(local_ep))
        proc_name = _safe_utf8(proc_name or "")
        pid_int = int(pid) if pid else 0
        matched_service = _match_watch_service(proc_name, pid_int, watch_services, proc)
        display_proc = matched_service if (matched_service and proc_name.lower() != matched_service) else proc_name
        if status == "LISTEN":
            if port <= 0:
                continue
            listening.append({
                "proto": proto, "host": host, "port": port,
                "process": display_proc or "", "pid": pid_int,
            })
            if matched_service and port > 0:
                watched_listen_ports[(proto, port)] = display_proc or matched_service
        elif proto == "udp" and status == "UNCONN":
            _, peer_port = parse_host_port(peer_ep)
            is_wildcard_peer = peer_port == 0 and (peer_ep.endswith(":*") or peer_ep in {"*", "*:*"})
            if port <= 0 or not is_wildcard_peer:
                continue
            if port not in watch_ports and ephem_low <= port <= ephem_high:
                continue
            listening.append({
                "proto": proto, "host": host, "port": port,
                "process": display_proc or "", "pid": pid_int,
            })
            if matched_service:
                watched_listen_ports[(proto, port)] = display_proc or matched_service
        elif status == "ESTAB" and 1 <= port <= 65535:
            peer, peer_port = parse_host_port(_safe_utf8(peer_ep))
            established.append((proto, host, port, peer, peer_port, display_proc or ""))

    for proto, host, port, peer, peer_port, service in established:
        if ((proto, port) in watched_listen_ports or port in watch_ports) and peer and "%" not in peer and not is_private_ip(peer):
            resolved = service or watched_listen_ports.get((proto, port)) or f"port-{port}"
            key = (resolved, port, peer)
            client_counter[key] += 1
            if (proto == "tcp" and (proto, port) in watched_listen_ports
                    and resolved.lower() in DEFAULT_WATCH_SERVICES and peer_port):
                candidates[((host, port), (peer, peer_port))] = key

    _exclude_unanswered(client_counter, candidates)

    service_clients = [
        {"service": svc, "port": port, "ip": ip, "connections": cnt}
        for (svc, port, ip), cnt in sorted(client_counter.items(), key=lambda kv: -kv[1])
    ]
    return listening, service_clients


SYSTEM_BIN_PREFIXES = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/lib/", "/usr/libexec/")


def scan_proc_anomalies(
    proc_root: str = "/proc",
    system_prefixes: Tuple[str, ...] = SYSTEM_BIN_PREFIXES,
    *, issues: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Scan /proc for executables running from /tmp|/dev/shm|(deleted) or suspicious cmdlines."""
    ts = int(time.time())
    events: List[Dict[str, Any]] = []
    try:
        entries = os.listdir(proc_root)
    except OSError as exc:
        _issue(issues, exc)
        if issues is not None:
            issues.append("failed")
        return events
    boot = read_boot_id()

    for entry in entries:
        if not entry.isascii() or not entry.isdigit():
            continue
        pid_dir = os.path.join(proc_root, entry)
        exe_path = ""
        cmdline = ""
        try:
            exe_link = os.path.join(pid_dir, "exe")
            try:
                exe_path = os.readlink(exe_link)
            except FileNotFoundError:
                # Kernel threads and exiting tasks can lack an exe link.
                pass
            with open(os.path.join(pid_dir, "cmdline"), "rb") as fh:
                cmdline = fh.read(4096).replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        except FileNotFoundError:
            continue
        except OSError as exc:
            _issue(issues, exc)
            continue

        is_tmp_exec = bool(exe_path and exe_path.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")))
        is_deleted = bool(exe_path and exe_path.endswith(" (deleted)"))
        if is_deleted and not is_tmp_exec:
            orig_path = exe_path[:-10]
            # Skip normal package upgrades where the upgraded binary exists at the same path
            if orig_path.startswith(system_prefixes) and os.path.exists(orig_path):
                is_deleted = False

        path_risk = is_tmp_exec or is_deleted
        if not path_risk and not any(pat.search(cmdline) for pat in SUSPICIOUS_CMD_PATTERNS):
            continue
        cmdline = redact_node_secret(cmdline)
        exe_path = _safe_utf8(exe_path)
        raw = {"pid": int(entry), "exe": exe_path, "cmdline": cmdline[:400]}
        try:
            with open(os.path.join(pid_dir, "stat"), "rb") as fh:
                # Fields after the final ')' start at field 3. Field 22 is starttime.
                start_time = int(fh.read(4096).rsplit(b")", 1)[1].split()[19])
            if boot:
                raw.update(boot_id=boot, start_time=start_time)
            elif issues is not None:
                issues.append("incomplete")
        except FileNotFoundError:
            pass  # Already exited. Keep the positive observation without inventing identity.
        except (OSError, ValueError, IndexError) as exc:
            _issue(issues, exc)
        events.append({
            "rule_id": "PROC-301" if path_risk else "PROC-302",
            "ts": ts, "severity": "critical", "category": "process",
            "title": (f"可疑路径或已删除进程 (PID {entry})" if path_risk else f"高危命令行特征 (PID {entry})"),
            "summary": f"exe={exe_path} | cmd={cmdline[:160]}" if path_risk else cmdline[:220],
            "src_ip": "", "target": exe_path or f"pid:{entry}", "count": 1, "raw": raw,
        })

    return events


def _reset_critical_port_misses(state: StateStore) -> None:
    """Reset pending miss counters on failed ss scans without clearing confirmed down states."""
    crit_state = state.data.get("critical_ports")
    if not isinstance(crit_state, dict):
        return
    for entry in crit_state.values():
        if isinstance(entry, dict) and not entry.get("down"):
            entry["miss"] = 0


def _docker_socket_owners(pid, watched, proc="/proc"):
    """Match listening socket inodes to actual processes, including entrypoint children."""
    owners = {}
    pending, seen = [pid], set()
    namespace = os.readlink(f"{proc}/{pid}/ns/net")
    while pending and len(seen) < 128:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        root = f"{proc}/{current}"
        try:
            if os.readlink(f"{root}/ns/net") != namespace:
                continue
            with open(f"{root}/comm", encoding="utf-8", errors="replace") as f:
                name = f.read().strip().lower()
            # A wrapper (e.g. tini) or non-main thread may spawn the real service process.
            try:
                with os.scandir(f"{root}/task") as tasks:
                    for t_idx, task in enumerate(tasks):
                        if t_idx >= 256:
                            raise ValueError("container thread snapshot truncated")
                        if not task.name.isdigit():
                            continue
                        try:
                            with open(f"{task.path}/children") as f:
                                pending.extend(int(x) for x in f.read(4096).split() if x.isdigit())
                        except FileNotFoundError:
                            pass
            except FileNotFoundError:
                pass
            service = _match_watch_service(name, current, watched, proc)
            if not service:
                continue
            with os.scandir(f"{root}/fd") as fds:
                for index, fd in enumerate(fds):
                    if index >= 65536:
                        raise ValueError("descriptor snapshot truncated")
                    try:
                        target = os.readlink(fd.path)
                    except FileNotFoundError:
                        continue
                    if target.startswith("socket:["):
                        owners[target[8:-1]] = service
        except (FileNotFoundError, ProcessLookupError):
            continue
    if pending:
        raise ValueError("container process snapshot truncated")
    return owners


def _proc_socket_ip(addr):
    packed = b"".join(int(addr[i:i+8], 16).to_bytes(4, sys.byteorder)
                      for i in range(0, len(addr), 8))
    ip = ipaddress.ip_address(packed)
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def _bridge_services(pid, published, watched, proc="/proc", *, pending_checks=None):
    """Use the container network tables, never the host docker-proxy process."""
    owners = _docker_socket_owners(pid, watched, proc)
    services, clients = set(), Counter()
    if not owners:
        return services, clients
    candidates = {}
    for table in ("tcp", "tcp6", "udp", "udp6"):
        proto = table[:3]
        if not any(key[0] == proto for key in published):
            continue
        try:
            stream = open(f"{proc}/{pid}/net/{table}", encoding="ascii")
        except FileNotFoundError:
            continue
        listeners, peers = set(), []
        with stream:
            next(stream, None)
            for idx, line in enumerate(stream):
                if idx >= 65536:
                    raise ValueError("socket snapshot truncated")
                fields = line.split()
                if len(fields) < 10:
                    continue
                inode = fields[9]
                if inode == "0":
                    continue
                port = int(fields[1].split(":")[1], 16)
                mapped = published.get((proto, port))
                name = owners.get(inode)
                if not mapped or not name:
                    continue
                rem_addr, _, rem_port = fields[2].partition(":")
                is_listener = (
                    (proto == "tcp" and fields[3] == "0A")
                    or (proto == "udp" and fields[3] == "07" and rem_port == "0000" and rem_addr.strip("0") == "")
                )
                if is_listener:
                    listeners.add((name, port))
                    services.add(name)
                elif proto == "tcp" and fields[3] == "01":
                    peer = _proc_socket_ip(rem_addr)
                    if not is_private_ip(peer):
                        peers.append((name, port, peer, fields[1], rem_port))
        for name, port, peer, local, rem_port in peers:
            if (name, port) in listeners:
                key = (name, published[(proto, port)], peer)
                clients[key] += 1
                if name in DEFAULT_WATCH_SERVICES:
                    try:
                        host = _proc_socket_ip(local.split(":")[0])
                        peer_port = int(rem_port, 16)
                    except (ValueError, OverflowError):
                        continue
                    if peer_port:
                        candidates[((host, port), (peer, peer_port))] = key
    if pending_checks is None:
        _exclude_unanswered(clients, candidates, pid)
    elif candidates:
        pending_checks.append((pid, candidates))
    return services, clients


def _published_container(item):
    mode = (item.get("HostConfig") or {}).get("NetworkMode")
    pid = (item.get("State") or {}).get("Pid")
    if mode in ("host", "none") or not isinstance(pid, int) or pid <= 0:
        return None
    published = {}
    for key, bindings in ((item.get("NetworkSettings") or {}).get("Ports") or {}).items():
        number, _, proto = key.partition("/")
        if proto not in ("tcp", "udp") or not number.isdigit():
            continue
        for binding in bindings or ():
            host = binding.get("HostPort", "")
            if isinstance(host, str) and host.isdigit() and 0 < int(host) <= 65535:
                published.setdefault((proto, int(number)), int(host))
    return (pid, published) if published else None


def _collect_port_events(state: StateStore, config: AgentConfig, listening: List[Dict[str, Any]],
                         ts: int) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    # Critical listening port down/recovery detection (opt-in via SECWATCH_CRITICAL_PORTS)
    crit_ports = tuple(getattr(config, "critical_ports", ()) or ())
    crit_state: Dict[str, Dict[str, Any]] = state.data.setdefault("critical_ports", {})
    configured_keys = {f"{proto}/{port}" for proto, port in crit_ports}
    for stale_key in list(crit_state.keys()):
        if stale_key not in configured_keys:
            del crit_state[stale_key]
    present_proto_ports = {(p["proto"], p["port"]) for p in listening}
    recovered_ports: Set[Tuple[str, int]] = set()
    for proto, port in crit_ports:
        key = f"{proto}/{port}"
        entry = crit_state.get(key)
        if not isinstance(entry, dict):
            entry = {"miss": 0, "down": False}
            crit_state[key] = entry
        if (proto, port) in present_proto_ports:
            if entry.get("down"):
                events.append({
                    "rule_id": "NET-305",
                    "ts": ts,
                    "severity": "info",
                    "category": "network",
                    "title": f"关键端口恢复监听 {proto.upper()}/{port}",
                    "summary": f"关键监听端口 {key} 已恢复监听",
                    "src_ip": "",
                    "target": key,
                    "count": 1,
                    "raw": {"proto": proto, "port": port},
                })
                recovered_ports.add((proto, port))
            entry["miss"] = 0
            entry["down"] = False
        else:
            entry["miss"] = int(entry.get("miss", 0)) + 1
            if entry["miss"] >= 2 and not entry.get("down"):
                entry["down"] = True
                events.append({
                    "rule_id": "NET-304",
                    "ts": ts,
                    "severity": "high",
                    "category": "network",
                    "title": f"关键端口停止监听 {proto.upper()}/{port}",
                    "summary": f"关键监听端口 {key} 连续 2 轮扫描未监听",
                    "src_ip": "",
                    "target": key,
                    "count": 1,
                    "raw": {"proto": proto, "port": port, "miss_count": entry["miss"]},
                })

    # Detect new listening ports after initial baseline (suppress duplicate NET-303 on same-tick NET-305 recovery)
    prev_ports = set(tuple(p) for p in state.data.get("ports", []))
    cur_ports = set((p["proto"], p["port"], p["process"]) for p in listening)
    if prev_ports:
        for proto, port, proc_name in sorted(cur_ports - prev_ports):
            if (proto, port) in recovered_ports:
                continue
            events.append({
                "rule_id": "NET-303",
                "ts": ts,
                "severity": "medium",
                "category": "network",
                "title": f"新增监听端口 {proto.upper()}/{port}",
                "summary": f"进程 {proc_name or 'unknown'} 新开启监听 {proto}/{port}",
                "src_ip": "",
                "target": f"{proto}/{port}",
                "count": 1,
                "raw": {"proto": proto, "port": port, "process": proc_name},
            })
    state.data["ports"] = [list(x) for x in sorted(cur_ports)]
    return events


def collect_network_and_services(
    state: StateStore,
    config: AgentConfig,
    ss_stdout: Optional[str] = None,
    *, issues=None, bridge_clients=None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Collect listening ports, watched service visitors, and SVC-501 / NET-303 / NET-304 / NET-305 events."""
    ts = int(time.time())
    ss_ok = True
    if ss_stdout is None:
        output = bytearray()

        def accept(raw: bytes) -> bool:
            output.extend(raw)
            output.append(10)
            return True

        if not shutil.which("ss"):
            ss_ok = False
            if issues is not None:
                issues.append("not_installed")
        elif _stream_log_lines(["ss", "-tunap"], accept) != "ok":
            ss_ok = False
            if issues is not None:
                issues.extend(("command_failed", "failed"))
        else:
            ss_stdout = output.decode("utf-8", errors="replace")

    if ss_ok:
        listening, service_clients = parse_ss_output(
            ss_stdout, config.watch_services, config.watch_ports
        )
        events = _collect_port_events(state, config, listening, ts)
    else:
        _reset_critical_port_misses(state)
        events, listening, service_clients = [], [], []

    if bridge_clients:
        service_clients.extend({"service": name, "port": port, "ip": peer, "connections": count}
                               for (name, port, peer), count in bridge_clients.items())

    # Require consecutive scans to filter brief public port probes from sustained proxy sessions.
    svc_pending: Dict[str, Dict[str, int]] = state.data.setdefault("svc_pending", {})
    next_pending: Dict[str, Dict[str, int]] = {}
    merged: Dict[Tuple[str, str], Dict[str, Any]] = {}
    max_gap = max(120, int(getattr(config, "scan_interval", 30) or 30) * 3)
    min_scans = max(1, int(getattr(config, "svc_min_scans", 2)))
    svc_seen: Dict[str, int] = state.data.setdefault("svc_seen", {})
    # Prune stale cooldown entries
    svc_seen = {ip: t for ip, t in svc_seen.items() if (ts - int(t)) < SVC_COOLDOWN_SECONDS}
    for sc in service_clients:
        ip = sc["ip"]
        key = f"{sc['service']}:{sc['port']}:{ip}"
        prev = svc_pending.get(key)
        if isinstance(prev, dict) and 0 <= ts - int(prev.get("last_ts", 0)) <= max_gap:
            entry = {"first_ts": int(prev.get("first_ts", ts)), "last_ts": ts, "scans": int(prev.get("scans", 0)) + 1}
        else:
            entry = {"first_ts": ts, "last_ts": ts, "scans": 1}
        next_pending[key] = entry
        if entry["scans"] < min_scans:
            continue
        client = merged.setdefault((sc["service"], ip), {**sc, "connections": 0})
        client["connections"] += sc["connections"]
        if type(client["port"]) is not int or not 1 <= client["port"] <= 65535:
            client["port"] = sc["port"]
        if ip not in svc_seen:
            events.append({
                "rule_id": "SVC-501",
                "ts": ts,
                "severity": "info",
                "category": "service",
                "title": f"持续 TCP 连接 {sc['service']}:{sc['port']}",
                "summary": f"公网 IP {ip} 持续连接（连续 {entry['scans']} 次扫描在线，当前 {sc['connections']} 条，待核实是否通过代理鉴权）",
                "src_ip": ip,
                "target": f"{sc['service']}:{sc['port']}",
                "count": sc["connections"],
                "raw": {**sc, "scans": entry["scans"], "duration_sec": max(0, ts - entry["first_ts"])},
            })
        svc_seen[ip] = ts
    state.data["svc_pending"] = next_pending
    state.data["svc_seen"] = svc_seen

    confirmed_clients = sorted(
        (c for c in merged.values() if type(c["port"]) is int and 1 <= c["port"] <= 65535),
        key=lambda c: (-c["connections"], c["service"], c["ip"]),
    )
    return events, listening, confirmed_clients


def parse_firewall_lines(lines: Iterable[str], now: Optional[int] = None) -> List[Dict[str, Any]]:
    ts = now or int(time.time())
    events: List[Dict[str, Any]] = []
    fw_agg: Dict[str, Dict[str, Any]] = {}

    for line in lines:
        m_f2b = RE_F2B.search(line)
        if m_f2b:
            jail, action, src_ip = m_f2b.groups()
            events.append({
                "rule_id": "FW-401",
                "ts": ts,
                "severity": "medium",
                "category": "firewall",
                "title": f"Fail2ban [{jail}] {action}: {src_ip}",
                "summary": f"Fail2ban 规则 {jail} 对 {src_ip} 执行 {action}",
                "src_ip": src_ip,
                "target": jail,
                "count": 1,
                "raw": {"jail": jail, "action": action, "line": line[:300]},
            })
            continue

        m_fw = RE_FW_BLOCK.search(line)
        if m_fw:
            src_ip, dpt = m_fw.groups()
            b = fw_agg.setdefault(src_ip, {"count": 0, "ports": set()})
            b["count"] += 1
            b["ports"].add(dpt)

    for src_ip, info in fw_agg.items():
        if info["count"] < 5 and len(info["ports"]) < 3:
            continue
        ports_str = ",".join(sorted(info["ports"])[:12])
        events.append({
            "rule_id": "FW-402",
            "ts": ts,
            "severity": "medium",
            "category": "firewall",
            "title": f"防火墙高频拦截 (×{info['count']})",
            "summary": f"{src_ip} 触发防火墙拦截 {info['count']} 次，涉及端口: {ports_str}",
            "src_ip": src_ip,
            "target": ports_str,
            "count": info["count"],
            "raw": {"ports": sorted(info["ports"])[:30]},
        })
    return events


def _state_reset_event(path: str, reset: Dict[str, Any]) -> Dict[str, Any]:
    # A fixed event_uid lets the Hub drop the copy if saving fails after the event is queued.
    return {"rule_id": "AGENT-803", "severity": "high", "category": "system", "ts": reset["ts"],
            "event_uid": reset["event_uid"], "title": "监控状态文件损坏",
            "summary": "状态文件无法解析，原文件已备份，监控基线已重建，此前的变更可能漏报",
            "src_ip": "", "target": _safe_utf8(path), "count": 1, "raw": {"backup": reset["backup"]}}


def _gap_event(path: str, limit: int) -> Dict[str, Any]:
    return {"rule_id": "AGENT-801", "severity": "medium", "category": "system", "ts": int(time.time()),
            "title": "日志采集存在缺口", "summary": f"达到单轮读取上限，部分日志已跳过（上限 {limit} 行）",
            "target": _safe_utf8(path), "raw": {"reason": "truncated", "limit": limit}}


def collect_firewall(state: StateStore, max_lines: int, *, issues=None) -> Tuple[List[Dict[str, Any]], bool]:
    """Read Fail2ban's own log, and firewall blocks from the kernel log."""
    events: List[Dict[str, Any]] = []
    active = False
    paths = ["/var/log/fail2ban.log"]
    records = None
    journal_issues: List[str] = []
    # Debian 12 and later have no kernel log files by default. A container never sees kernel messages.
    if shutil.which("journalctl") and not os.path.exists("/run/systemd/container"):
        records, recovered = _read_journal(
            state, "journal_kernel_cursor", ["_TRANSPORT=kernel"], max_lines, issues=journal_issues,
        )
    if records is None:
        paths += ["/var/log/ufw.log", "/var/log/kern.log"]
        if issues is not None and not any(os.path.exists(path) for path in paths[1:]):
            issues.extend(journal_issues)
    else:
        active = True
        if issues is not None:
            issues.extend(journal_issues)
        if recovered:
            events.append(_journal_recovery_event("journald"))
        events.extend(parse_firewall_lines(
            item["MESSAGE"] for item in records if isinstance(item.get("MESSAGE"), str)))
    for path in paths:
        if os.path.exists(path):
            active = True
            lines, skipped = read_incremental_lines(path, state, max_lines, issues=issues)
            if skipped:
                events.append(_gap_event(path, max_lines))
            events.extend(parse_firewall_lines(lines))
    return events, active


def parse_web_lines(lines: Iterable[str], now: Optional[int] = None) -> List[Dict[str, Any]]:
    """Parse Caddy JSON and Nginx combined log lines into WEB-401/402/403 events."""
    ts = now or int(time.time())
    sensitive_agg: Dict[str, Dict[str, Any]] = {}
    sqli_agg: Dict[str, Dict[str, Any]] = {}
    err_agg: Dict[str, int] = Counter()

    for line in lines:
        line_s = line.strip()
        if not line_s:
            continue
        src_ip = ""
        uri = ""
        status = 0

        if line_s.startswith("{"):
            try:
                obj = json.loads(line_s)
                req = obj.get("request") if isinstance(obj.get("request"), dict) else {}
                remote = _safe_utf8(str(req.get("client_ip") or req.get("remote_ip") or ""))
                src_ip, _ = parse_host_port(remote) if ":" in remote and not remote.count(":") > 1 else (remote, 0)
                uri = _safe_utf8(str(req.get("uri") or ""))
                status = int(obj.get("status") or 0)
            except Exception:
                continue
        else:
            m = RE_NGINX_COMBINED.match(line_s)
            if not m:
                continue
            src_ip = m.group(1)
            uri = m.group(2)
            status = int(m.group(3))

        if not src_ip or not uri:
            continue
        uri_lower = uri.lower()

        if any(pat in uri_lower for pat in WEB_INJECTION_PATTERNS):
            b = sqli_agg.setdefault(src_ip, {"count": 0, "uris": [], "statuses": set()})
            if 100 <= status <= 599:
                b["statuses"].add(status)
            b["count"] += 1
            if len(b["uris"]) < 5:
                b["uris"].append(uri[:120])
        elif any(pat in uri_lower for pat in WEB_SENSITIVE_PATHS):
            b = sensitive_agg.setdefault(src_ip, {"count": 0, "uris": [], "statuses": set()})
            b["count"] += 1
            if 100 <= status <= 599:
                b["statuses"].add(status)
            if len(b["uris"]) < 5:
                b["uris"].append(uri[:120])

        if status in (401, 403, 404):
            err_agg[src_ip] += 1

    events: List[Dict[str, Any]] = []
    for src_ip, info in sqli_agg.items():
        events.append({
            "rule_id": "WEB-402",
            "ts": ts,
            "severity": "high",
            "category": "web",
            "title": f"Web 注入/路径穿越探测 (×{info['count']})",
            "summary": f"{src_ip} 请求高危载荷: {', '.join(info['uris'])}",
            "src_ip": src_ip,
            "target": info["uris"][0],
            "count": info["count"],
            "raw": {"uris": info["uris"], "statuses": sorted(info["statuses"])},
        })

    for src_ip, info in sensitive_agg.items():
        events.append({
            "rule_id": "WEB-401",
            "ts": ts,
            "severity": "medium",
            "category": "web",
            "title": f"Web 敏感路径扫描 (×{info['count']})",
            "summary": f"{src_ip} 探测路径: {', '.join(info['uris'])}",
            "src_ip": src_ip,
            "target": info["uris"][0],
            "count": info["count"],
            "raw": {
                "uris": info["uris"],
                "statuses": sorted(info["statuses"]),
                "has_success": any(200 <= status < 400 for status in info["statuses"]),
            },
        })

    for src_ip, cnt in err_agg.items():
        if cnt >= 20:
            events.append({
                "rule_id": "WEB-403",
                "ts": ts,
                "severity": "medium",
                "category": "web",
                "title": f"Web 高频异常状态码 (×{cnt})",
                "summary": f"{src_ip} 短时间触发 {cnt} 次 401/403/404 响应",
                "src_ip": src_ip,
                "target": "",
                "count": cnt,
                "raw": {"error_4xx_count": cnt},
            })

    return events


def discover_web_logs(custom_paths: Tuple[str, ...]) -> List[str]:
    candidates: Set[str] = set()
    for pat in ("/var/log/caddy/*.log", "/var/log/nginx/*access*.log", *custom_paths):
        for p in glob.glob(pat):
            if os.path.isfile(p):
                candidates.add(p)
    return sorted(candidates)


def collect_web(state: StateStore, config: AgentConfig, *, issues=None) -> Tuple[List[Dict[str, Any]], bool]:
    logs = discover_web_logs(config.web_logs)
    if not logs:
        return [], False
    events: List[Dict[str, Any]] = []
    for path in logs:
        lines, truncated = read_incremental_lines(path, state, config.max_lines_per_tick, issues=issues)
        if truncated:
            path = _safe_utf8(path)
            events.append({
                "rule_id": "AGENT-801",
                "ts": int(time.time()),
                "severity": "medium",
                "category": "system",
                "title": f"Web 日志洪峰熔断: {os.path.basename(path)}",
                "summary": f"{path} 单轮超过 {config.max_lines_per_tick} 行，已快进保护宿主性能",
                "src_ip": "",
                "target": path,
                "count": 1,
                "raw": {"path": path},
            })
        for event in parse_web_lines(lines):
            event["raw"]["path"] = _safe_utf8(path)
            events.append(event)
    return events, True


def _classify_docker_error(err: Any) -> str:
    """Map raw Docker State.Error locally to a finite enum without uploading arbitrary error strings."""
    if not isinstance(err, str):
        return ""
    low = err.strip().lower()
    if not low:
        return ""
    if "oom" in low or "out of memory" in low or "cannot allocate memory" in low:
        return "oom"
    if "permission denied" in low or "operation not permitted" in low:
        return "permission"
    if "no such file" in low or "not found" in low or "executable file not found" in low:
        return "not_found"
    if "mount" in low or "bind" in low:
        return "mount_error"
    return "runtime_error"


def collect_docker(
    state: StateStore,
    *, issues: Optional[List[str]] = None, published_containers=None,
) -> Tuple[List[Dict[str, Any]], bool, List[Tuple[str, str]], Optional[List[str]]]:
    """Collect Docker container lifecycle, structured exit forensics & privilege events."""
    if not shutil.which("docker"):
        return [], False, [], None
    try:
        ps = subprocess.run(
            ["docker", "ps", "-a", "--format", "{{.ID}}|{{.Names}}|{{.State}}|{{.Status}}|{{.Image}}"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        if ps.returncode != 0:
            if issues is not None:
                issues.extend(("command_failed", "failed"))
            return [], False, [], None
    except subprocess.TimeoutExpired:
        if issues is not None:
            issues.extend(("command_timeout", "failed"))
        return [], False, [], None
    except Exception:
        if issues is not None:
            issues.extend(("command_failed", "failed"))
        return [], False, [], None

    ts = int(time.time())
    prev_snap: Dict[str, str] = state.data.setdefault("docker", {})
    prev_restarts: Dict[str, int] = state.data.setdefault("docker_restarts", {})
    is_initial = len(prev_snap) == 0
    cur_snap: Dict[str, str] = {}
    events: List[Dict[str, Any]] = []
    frp_containers: List[Tuple[str, str]] = []

    running_ids: List[str] = []
    restarting_ids: List[str] = []  # A crash loop is rarely caught while running.
    newly_exited: Dict[str, Tuple[str, str]] = {}
    complete = True
    for line in ps.stdout.splitlines():
        parts = line.split("|", 4)
        if len(parts) < 4:
            complete = False
            continue
        cid, name, cstate, cstatus = parts[0], parts[1], parts[2], parts[3]
        image = parts[4] if len(parts) > 4 else ""
        cur_snap[cid] = cstate
        if cstate == "restarting":
            restarting_ids.append(cid)
        elif cstate == "running":
            running_ids.append(cid)
            low_ni = f"{name} {image}".lower()
            if "frps" in low_ni:
                frp_containers.append((cid, "frps"))
            elif "frpc" in low_ni:
                frp_containers.append((cid, "frpc"))

        if not is_initial:
            old_state = prev_snap.get(cid)
            if old_state is None:
                events.append({
                    "rule_id": "DOCK-502",
                    "ts": ts,
                    "severity": "info",
                    "category": "docker",
                    "title": f"新容器出现: {name}",
                    "summary": f"容器 {name} ({cid}) 状态为 {cstate}: {cstatus}",
                    "src_ip": "",
                    "target": name,
                    "count": 1,
                    "raw": {"id": cid, "name": name, "state": cstate, "status": cstatus},
                })
            elif old_state in ("running", "restarting") and cstate == "exited":
                newly_exited[cid] = (name, cstatus)

    def _save_partial_snap() -> None:
        # Preserve newly_exited as running so abnormal-exit inspection retries on the next tick.
        fallback_snap = dict(cur_snap)
        for exit_cid in newly_exited:
            fallback_snap[exit_cid] = "running"
        state.data["docker"] = fallback_snap

    # A partial inventory cannot confirm that previously open findings have recovered.
    if not complete:
        _save_partial_snap()
        return events, True, frp_containers, None
    state.prune_docker(cur_snap)

    running_set = set(running_ids)
    inspect_ids = list(dict.fromkeys(running_ids + restarting_ids + list(newly_exited.keys())))
    inspected_running: List[Tuple[str, str, bool, bool, int, str]] = []
    inspected_exited: List[Tuple[str, str, str, Optional[int], Optional[bool], int, str, str]] = []
    cur_restarts: Dict[str, int] = {
        cid: int(val) for cid, val in prev_restarts.items()
        if cid in cur_snap and isinstance(val, int)
    }

    for start in range(0, len(inspect_ids), 40):
        batch = inspect_ids[start:start + 40]
        try:
            result = subprocess.run(
                ["docker", "inspect", "--type", "container", *batch],
                capture_output=True, text=True, timeout=5, check=False,
            )
            if result.returncode != 0:
                if issues is not None and "command_failed" not in issues:
                    issues.append("command_failed")
                _save_partial_snap()
                return events, True, frp_containers, None
            items = json.loads(result.stdout)
            if not isinstance(items, list) or len(items) != len(batch):
                _save_partial_snap()
                return events, True, frp_containers, None
            if {item["Id"][:12] for item in items} != set(batch):
                _save_partial_snap()
                return events, True, frp_containers, None
            for item in items:
                cid = item["Id"][:12]
                name = item["Name"].lstrip("/")
                if not name:
                    _save_partial_snap()
                    return events, True, frp_containers, None
                host_cfg = item.get("HostConfig") or {}
                privileged = bool(host_cfg.get("Privileged", False))
                root_mount = any(mount.get("Source") == "/" for mount in (item.get("Mounts") or []))
                st_obj = item.get("State") if isinstance(item.get("State"), dict) else {}
                restart_raw = item.get("RestartCount")
                restart_count = restart_raw if type(restart_raw) is int and restart_raw >= 0 else 0
                cur_restarts[cid] = restart_count
                if cid in running_set or cid in restarting_ids:
                    started_at = str(st_obj.get("StartedAt") or "")[:64]
                    if published_containers is not None and cid in running_set:
                        candidate = _published_container(item)
                        if candidate:
                            published_containers.append(candidate)
                    inspected_running.append((cid, name, privileged, root_mount, restart_count, started_at))
                elif cid in newly_exited:
                    _, cstatus = newly_exited[cid]
                    exit_raw = st_obj.get("ExitCode")
                    exit_code = exit_raw if type(exit_raw) is int else None
                    oom_raw = st_obj.get("OOMKilled")
                    oom_killed = bool(oom_raw) if isinstance(oom_raw, bool) else None
                    finished_at = str(st_obj.get("FinishedAt") or "")[:64]
                    error_kind = _classify_docker_error(st_obj.get("Error"))
                    inspected_exited.append((
                        cid, name, cstatus, exit_code, oom_killed, restart_count, finished_at, error_kind,
                    ))
        except subprocess.TimeoutExpired:
            if issues is not None and "command_timeout" not in issues:
                issues.append("command_timeout")
            _save_partial_snap()
            return events, True, frp_containers, None
        except OSError:
            if issues is not None and "command_failed" not in issues:
                issues.append("command_failed")
            _save_partial_snap()
            return events, True, frp_containers, None
        except (ValueError, TypeError, KeyError, AttributeError):
            _save_partial_snap()
            return events, True, frp_containers, None

    state.data["docker"] = cur_snap
    state.data["docker_restarts"] = cur_restarts

    for cid, name, cstatus, exit_code, oom_killed, restart_count, finished_at, error_kind in inspected_exited:
        is_abnormal = (exit_code is not None and exit_code != 0) or (oom_killed is True)
        if exit_code is None and oom_killed is None and "Exited (0)" not in cstatus:
            is_abnormal = True
        if not is_abnormal:
            continue
        reason_parts: List[str] = []
        if exit_code is not None:
            reason_parts.append(f"ExitCode={exit_code}")
        if oom_killed is True:
            reason_parts.append("OOMKilled=true")
        if error_kind:
            reason_parts.append(f"error={error_kind}")
        detail_str = ", ".join(reason_parts) or cstatus
        events.append({
            "rule_id": "DOCK-502",
            "ts": ts,
            "severity": "medium",
            "category": "docker",
            "title": f"容器异常退出: {name}",
            "summary": f"容器 {name} 非正常退出 ({detail_str})",
            "src_ip": "",
            "target": name,
            "count": 1,
            "raw": {
                "id": cid,
                "name": name,
                "event_kind": "abnormal_exit",
                "status": cstatus,
                "exit_code": exit_code,
                "oom_killed": oom_killed,
                "restart_count": restart_count,
                "finished_at": finished_at,
                "error_kind": error_kind,
            },
        })

    active_targets = set()
    for cid, name, privileged, root_mount, restart_count, started_at in inspected_running:
        if not is_initial and cid in prev_restarts and restart_count > int(prev_restarts[cid]):
            delta = restart_count - int(prev_restarts[cid])
            events.append({
                "rule_id": "DOCK-502",
                "ts": ts,
                "severity": "medium",
                "category": "docker",
                "title": f"检测到容器自动重启: {name}",
                "summary": f"容器 {name} 发生自动重启（累计重启 {restart_count} 次，退出原因未知）",
                "src_ip": "",
                "target": name,
                "count": delta,
                "raw": {
                    "id": cid,
                    "name": name,
                    "event_kind": "auto_restart",
                    "restart_count": restart_count,
                    "restart_delta": delta,
                    "started_at": started_at,
                    "exit_code": None,
                    "oom_killed": None,
                    "exit_reason": "unknown",
                },
            })
        if not (privileged or root_mount):
            continue
        active_targets.add(name)
        if not is_initial or prev_snap.get(f"risk:{cid}") != "1":
            cur_snap[f"risk:{cid}"] = "1"
            events.append({
                "rule_id": "DOCK-501",
                "ts": ts,
                "severity": "critical",
                "category": "docker",
                "title": f"高危特权或根挂载容器: {name}",
                "summary": f"Privileged={privileged}, HostRootMount={root_mount}",
                "src_ip": "",
                "target": name,
                "count": 1,
                "raw": {"id": cid, "name": name, "privileged": privileged, "root_mount": root_mount},
            })
    return events, True, frp_containers, sorted(active_targets)



def parse_frp_lines(
    lines: Iterable[str],
    role: str = "",
    now: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Parse frps/frpc log lines into FRP-601 (auth fail), FRP-602 (login/proxy), FRP-603 (frpc err)."""
    ts = now or int(time.time())
    events: List[Dict[str, Any]] = []
    auth_fail_agg: Dict[str, Dict[str, Any]] = {}

    for line in lines:
        line_s = line.strip()
        if not line_s:
            continue

        if RE_FRP_AUTH_FAIL.search(line_s):
            m_ip = RE_FRP_BRACKET_IP.search(line_s)
            src_ip = m_ip.group(1) if m_ip else ""
            b = auth_fail_agg.setdefault(src_ip, {"count": 0, "sample": line_s[:300]})
            b["count"] += 1
            continue

        m_cli = RE_FRP_CLIENT_LOGIN.search(line_s)
        if m_cli:
            src_ip, ver = m_cli.groups()
            events.append({
                "rule_id": "FRP-602",
                "ts": ts,
                "severity": "info",
                "category": "frp",
                "title": f"frps 客户端登录成功: {src_ip}",
                "summary": f"frpc ({ver or 'unknown'}) 从 {src_ip} 登录 frps 成功",
                "src_ip": src_ip,
                "target": "frps",
                "count": 1,
                "raw": {"role": "frps", "version": ver or "", "line": line_s[:300]},
            })
            continue

        m_px = RE_FRP_NEW_PROXY.search(line_s)
        if m_px:
            pname = m_px.group(1)
            events.append({
                "rule_id": "FRP-602",
                "ts": ts,
                "severity": "info",
                "category": "frp",
                "title": f"frps 新建隧道: {pname}",
                "summary": f"代理隧道 [{pname}] 已注册上线",
                "src_ip": "",
                "target": pname,
                "count": 1,
                "raw": {"role": "frps", "proxy": pname, "line": line_s[:300]},
            })
            continue

        if RE_FRPC_LOGIN_FAIL.search(line_s):
            events.append({
                "rule_id": "FRP-603",
                "ts": ts,
                "severity": "high",
                "category": "frp",
                "title": "frpc 登录或隧道启动失败",
                "summary": line_s[:240],
                "src_ip": "",
                "target": role or "frpc",
                "count": 1,
                "raw": {"role": role or "frpc", "line": line_s[:300]},
            })
            continue

        if RE_FRPC_LOGIN_OK.search(line_s):
            events.append({
                "rule_id": "FRP-602",
                "ts": ts,
                "severity": "info",
                "category": "frp",
                "title": "frpc 登录服务端成功",
                "summary": line_s[:240],
                "src_ip": "",
                "target": "frpc",
                "count": 1,
                "raw": {"role": "frpc", "line": line_s[:300]},
            })
            continue

        m_start = RE_FRPC_START_PROXY.search(line_s)
        if m_start:
            pname = m_start.group(1)
            events.append({
                "rule_id": "FRP-602",
                "ts": ts,
                "severity": "info",
                "category": "frp",
                "title": f"frpc 隧道启动成功: {pname}",
                "summary": f"本地客户端隧道 [{pname}] 启动成功",
                "src_ip": "",
                "target": pname,
                "count": 1,
                "raw": {"role": "frpc", "proxy": pname, "line": line_s[:300]},
            })

    for src_ip, info in auth_fail_agg.items():
        events.append({
            "rule_id": "FRP-601",
            "ts": ts,
            "severity": "high",
            "category": "frp",
            "title": f"frps 鉴权/Token 失败 (×{info['count']})",
            "summary": f"来源 {src_ip or '未知'} Token 不匹配或鉴权被拒 {info['count']} 次",
            "src_ip": src_ip,
            "target": "frps",
            "count": info["count"],
            "raw": {"sample": info["sample"]},
        })

    return events


def discover_frp_systemd_units() -> List[str]:
    units: Set[str] = set()
    for pat in (
        "/etc/systemd/system/*frp*.service",
        "/lib/systemd/system/*frp*.service",
        "/usr/lib/systemd/system/*frp*.service",
    ):
        for p in glob.glob(pat):
            if os.path.isfile(p):
                units.add(os.path.basename(p))
    if units and shutil.which("systemctl"):
        properties: Dict[str, str] = {}
        disabled: Set[str] = set()

        def accept(raw: bytes) -> bool:
            line = raw.decode("utf-8", errors="replace")
            if "=" in line:
                key, value = line.split("=", 1)
                properties[key] = value
            if not line or len(properties) == 3:
                if properties.get("ActiveState") == "inactive" and properties.get("UnitFileState") == "disabled":
                    disabled.add(properties.get("Id", ""))
                properties.clear()
            return True

        cmd = ["systemctl", "show", "--property=Id,ActiveState,UnitFileState", "--", *sorted(units)]
        if _stream_log_lines(cmd, accept, timeout=2) == "ok":
            units.difference_update(disabled)
    return sorted(units)


def discover_frp_logs(custom_paths: Tuple[str, ...]) -> List[str]:
    candidates: Set[str] = set()
    for pat in ("/var/log/frp/*.log", "/var/log/frps*.log", "/var/log/frpc*.log", *custom_paths):
        for p in glob.glob(pat):
            if os.path.isfile(p):
                candidates.add(p)
    return sorted(candidates)


def _read_docker_logs(
    cid: str, position: Any, max_lines: int,
    *, issues: Optional[List[str]] = None,
) -> Tuple[Optional[List[str]], Optional[Dict[str, Any]]]:
    cmd = ["docker", "logs", "--timestamps"]
    last_ts, last_count = "", 0
    if isinstance(position, dict):
        last_ts, last_count = position["timestamp"], position["count"]
        cmd.extend(["--since", last_ts])
    elif isinstance(position, int):
        # v1.x persisted a coarse query time. Read from it once and upgrade the cursor.
        cmd.extend(["--since", str(position)])
    else:
        cmd.extend(["--tail", "100"])
    cmd.append(cid)
    lines: List[str] = []
    seen_at_boundary = 0
    timestamp, count = last_ts, last_count

    def accept(raw: bytes) -> bool:
        nonlocal timestamp, count, seen_at_boundary
        match = RE_DOCKER_TIMESTAMP.match(raw)
        if not match:
            return True
        stamp = (match[1] + b"." + (match[2] or b"").ljust(9, b"0") + b"Z").decode("ascii")
        if stamp < timestamp:
            return True
        if stamp == last_ts:
            seen_at_boundary += 1
            if seen_at_boundary <= last_count:
                return True
        if len(lines) >= max_lines:
            return False
        count = count + 1 if stamp == timestamp else 1
        timestamp = stamp
        lines.append(raw[match.end():].decode("utf-8", errors="replace").rstrip("\r"))
        return True

    result = _stream_log_lines(cmd, accept, merge_stderr=True)
    if result == "error" or (result != "ok" and not lines):
        if issues is not None:
            code = "command_timeout" if result == "timeout" else "command_failed"
            if code not in issues:
                issues.append(code)
        return None, None
    if result == "timeout" and issues is not None and "command_timeout" not in issues:
        issues.append("command_timeout")
    if not lines:
        return [], position if isinstance(position, dict) else None
    return lines, {"timestamp": timestamp, "count": count}


def collect_frp(
    state: StateStore,
    config: AgentConfig,
    docker_frp_containers: Optional[List[Tuple[str, str]]] = None,
    *, issues=None,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Auto-discover and tail frps/frpc from systemd journald, log files, or Docker containers."""
    events: List[Dict[str, Any]] = []
    roles_found: Set[str] = set()

    # 1. Systemd journald
    units = discover_frp_systemd_units()
    state.prune(units)
    if units and shutil.which("journalctl"):
        for unit in units:
            role = "frps" if "frps" in unit.lower() else ("frpc" if "frpc" in unit.lower() else "frp")
            roles_found.add(role)
            journal_issues: List[str] = []
            records, recovered = _read_journal(
                state, f"journal_frp_{_state_path(unit)}_cursor", ["-u", unit],
                config.max_lines_per_tick, issues=journal_issues,
            )
            if records is not None:
                if journal_issues and issues is not None:
                    for code in journal_issues:
                        if code not in issues:
                            issues.append(code)
                messages = (item.get("MESSAGE") for item in records)
                events.extend(parse_frp_lines((msg for msg in messages if isinstance(msg, str)), role=role))
            elif issues is not None:
                for code in (journal_issues or ["command_failed"]):
                    if code not in issues:
                        issues.append(code)
            if recovered:
                events.append(_journal_recovery_event(_safe_utf8(unit)))

    # 2. Log files
    for path in discover_frp_logs(config.frp_logs):
        base = os.path.basename(path).lower()
        role = "frps" if "frps" in base else ("frpc" if "frpc" in base else "frp")
        roles_found.add(role)
        lines, skipped = read_incremental_lines(path, state, config.max_lines_per_tick, issues=issues)
        if skipped:
            events.append(_gap_event(path, config.max_lines_per_tick))
        events.extend(parse_frp_lines(lines, role=role))

    # 3. Docker containers running frps / frpc
    if docker_frp_containers:
        cursors = state.data.setdefault("frp_docker_cursors", {})
        legacy = state.data.get("frp_docker_since", {})
        for cid, role in docker_frp_containers:
            roles_found.add(role)
            docker_issues: List[str] = []
            lines, position = _read_docker_logs(
                cid, cursors.get(cid, legacy.get(cid)), config.max_lines_per_tick,
                issues=docker_issues,
            )
            if lines is None:
                if issues is not None:
                    for code in (docker_issues or ["command_failed"]):
                        if code not in issues:
                            issues.append(code)
            else:
                if docker_issues and issues is not None:
                    for code in docker_issues:
                        if code not in issues:
                            issues.append(code)
                if lines:
                    events.extend(parse_frp_lines(lines, role=role))
                if position is not None:
                    cursors[cid] = position

    return events, sorted(roles_found)


# --- Storage Arrays ---

RAID_LIMIT = 32
RAID_CARD_VENDORS = {
    "0x1000": "Broadcom/LSI", "0x103c": "HP/HPE", "0x1590": "HP/HPE", "0x9005": "Adaptec",
    "0x17d3": "Areca", "0x13c1": "3ware", "0x1103": "HighPoint", "0x1b4b": "Marvell",
}
RE_BTRFS_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _read_word(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(512).strip()
    except OSError:
        return ""


def _leading_int(text: str) -> Optional[int]:
    # raid_disks reads "4 (3)" while an array is being reshaped.
    first = text.split()[0] if text.split() else ""
    return int(first) if first.isdigit() else None


def _in_container(root: str = "") -> bool:
    """Containers see the arrays of their host, which reports them itself."""
    if os.path.exists(f"{root}/run/systemd/container"):
        return True
    try:
        with open(f"{root}/proc/1/environ", "rb") as fh:
            return any(item.startswith(b"container=") for item in fh.read(65536).split(b"\0"))
    except OSError:
        return False


def _md_arrays(root: str) -> List[Dict[str, Any]]:
    arrays: List[Dict[str, Any]] = []
    for path in sorted(glob.glob(f"{root}/sys/block/md*/md")):
        array_state = _read_word(f"{path}/array_state")
        level = _read_word(f"{path}/level")
        metadata = _read_word(f"{path}/metadata_version")
        # A firmware metadata container is always inactive. Its volumes are separate arrays.
        holder = metadata.startswith("external:") and metadata[9:10] not in ("/", "-")
        if array_state == "clear" or level == "container" or (holder and array_state == "inactive"):
            continue
        total = _leading_int(_read_word(f"{path}/raid_disks"))
        lost = _leading_int(_read_word(f"{path}/degraded"))
        item: Dict[str, Any] = {"kind": "md", "name": os.path.basename(os.path.dirname(path)), "level": level}
        if total:
            item["total"] = total
            if lost is not None:
                item["active"] = max(0, total - lost)
        faulty = sorted(os.path.basename(member)[4:] for member in glob.glob(f"{path}/dev-*")
                        if "faulty" in _read_word(f"{member}/state").split(","))
        if faulty:
            item["faulty"] = faulty[:16]
        spare = {"raid1": (total or 1) - 1, "raid4": 1, "raid5": 1, "raid6": 2}.get(level)
        if not array_state:
            item["state"] = "unknown"
        elif array_state in ("inactive", "broken") or (lost and spare is not None and lost > spare):
            item["state"] = "failed"
        elif lost and _read_word(f"{path}/sync_action") == "recover":
            item["state"] = "rebuilding"
            done = re.match(r"(\d+) / (\d+)$", _read_word(f"{path}/sync_completed"))
            if done and int(done[2]):
                item["progress"] = round(min(100.0, int(done[1]) * 100 / int(done[2])), 1)
        else:
            item["state"] = "degraded" if lost else "ok"
        arrays.append(item)
    return arrays


def _zfs_pools(root: str) -> List[Dict[str, Any]]:
    states = {"ONLINE": "ok", "DEGRADED": "degraded", "FAULTED": "failed", "SUSPENDED": "failed",
              "UNAVAIL": "failed", "OFFLINE": "failed", "REMOVED": "failed"}
    return [{"kind": "zfs", "name": os.path.basename(path), "level": "zfs",
             "state": states.get(_read_word(f"{path}/state").upper(), "unknown")}
            for path in sorted(glob.glob(f"{root}/proc/spl/kstat/zfs/*")) if os.path.isdir(path)]


def _btrfs_volumes(root: str) -> List[Dict[str, Any]]:
    volumes: List[Dict[str, Any]] = []
    for path in sorted(glob.glob(f"{root}/sys/fs/btrfs/*")):
        uuid = os.path.basename(path)
        if not RE_BTRFS_UUID.fullmatch(uuid):
            continue
        members = sorted(glob.glob(f"{path}/devinfo/*"))
        total = len(members) or len(glob.glob(f"{path}/devices/*"))
        if total < 2:
            continue
        missing = errors = 0
        known = bool(members)
        for member in members:
            flag = _read_word(f"{member}/missing")
            known = known and flag in ("0", "1")
            missing += flag == "1"
            # A disk that dies while mounted is not flagged missing. Only its error counters grow.
            for line in _read_word(f"{member}/error_stats").splitlines():
                key, _, value = line.partition(" ")
                if key in ("write_errs", "read_errs", "flush_errs") and value.isdigit():
                    errors += int(value)
        profile = [name for name in map(os.path.basename, glob.glob(f"{path}/allocation/data/*"))
                   if re.fullmatch(r"raid\w+|single|dup", name)]
        item = {"kind": "btrfs", "name": _read_word(f"{path}/label") or uuid[:8],
                "level": profile[0] if len(profile) == 1 else "btrfs", "total": total,
                "state": "degraded" if missing else "errors" if errors else "ok" if known else "unknown"}
        if known:
            item["active"] = total - missing
        if errors:
            item["errors"] = min(errors, 2 ** 53 - 1)
        volumes.append(item)
    return volumes


def collect_raid(root: str = "") -> List[Dict[str, Any]]:
    """Read array state from the kernel. Needs no tools, device access or configuration.

    Arrays whose state needs a vendor tool are listed as unsupported, never as healthy.
    """
    if _in_container(root):
        return []
    arrays = _md_arrays(root) + _zfs_pools(root) + _btrfs_volumes(root)
    mirrors = {name.split("_rimage_")[0] for name in map(_read_word, glob.glob(f"{root}/sys/block/dm-*/dm/name"))
               if "_rimage_" in name}
    arrays.extend({"kind": "lvm", "name": name, "level": "lvm", "state": "unsupported"} for name in sorted(mirrors))
    cards = set()
    for path in glob.glob(f"{root}/sys/bus/pci/devices/*"):
        # Intel and AMD use this class for chipset RAID, which md already covers.
        vendor = _read_word(f"{path}/vendor")
        if _read_word(f"{path}/class").startswith("0x0104") and vendor in RAID_CARD_VENDORS:
            cards.add(RAID_CARD_VENDORS[vendor])
    arrays.extend({"kind": "card", "name": name, "level": "", "state": "unsupported"} for name in sorted(cards))
    for item in arrays:
        item["name"] = " ".join(_safe_utf8(item["name"]).split())[:64] or "unnamed"
    return arrays[:RAID_LIMIT]


# --- Disk Health (SMART) ---

# The Agent has no device access. A separate hourly task reads the disks and leaves its result here.
SMART_FILE = "/run/secwatch-smart/disks.json"
SMART_TIMER = "/etc/systemd/system/secwatch-smart.timer"
SMART_MAX_AGE_SECONDS = 3 * 3600
SMART_COMMAND_TIMEOUT = 60
SMART_ASLEEP_EXIT = 3
DISK_LIMIT = 64
RE_VIRTUAL_DISK = re.compile(
    r"qemu|vbox|vmware|virtual|virtio|xen|msft|blockvolume|persistentdisk|elastic block|"
    r"^(?:do|hc) +volume|^(?:nutanix|openstack|lio-org|synology|google|amazon|alibaba|oracle)\b", re.I)


def _smartctl(tool: str, *args: str) -> Tuple[int, Dict[str, Any]]:
    """Run one read-only query. A disk that hangs must not hold up the others."""
    proc = subprocess.Popen([tool, "-j", *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    try:
        output, _ = proc.communicate(timeout=SMART_COMMAND_TIMEOUT)
    except subprocess.TimeoutExpired:
        proc.kill()  # Do not wait: a process stuck in a dead disk ignores the signal.
        return -1, {}
    try:
        data = json.loads(output.decode("utf-8", errors="replace"))
    except ValueError:
        data = None
    return proc.returncode, data if isinstance(data, dict) else {}


def _count(value: Any) -> Optional[int]:
    return value if type(value) is int and 0 <= value <= 2 ** 53 - 1 else None


def _parse_smart(name: str, data: Dict[str, Any]) -> Dict[str, Any]:
    """Keep the few fields that predict a failure. The Hub decides what they mean."""
    def section(key: str) -> Dict[str, Any]:
        value = data.get(key)
        return value if isinstance(value, dict) else {}

    def text(value: Any) -> str:
        return " ".join(_safe_utf8(value).split()) if isinstance(value, str) else ""

    model = text(data.get("model_name")) or text(data.get("scsi_model_name"))
    serial = text(data.get("serial_number"))
    rotation = data.get("rotation_rate")
    nvme = section("nvme_smart_health_information_log")
    kind = "nvme" if nvme or section("device").get("type") == "nvme" else ""
    if not kind and type(rotation) is int:
        kind = "hdd" if rotation else "ssd"
    item: Dict[str, Any] = {
        # sdX names move between boots. The full serial number stays on this server.
        "id": hashlib.sha256(f"{model}|{serial or name}".encode("utf-8")).hexdigest()[:12],
        "name": name, "model": model[:64], "tail": serial[-4:] if len(serial) >= 8 else "", "type": kind,
    }
    passed = section("smart_status").get("passed")
    if type(passed) is bool:
        item["passed"] = passed
    values: Dict[str, Any] = {
        "size": _count(section("user_capacity").get("bytes")),
        "temp": _count(section("temperature").get("current")),
        "hours": _count(section("power_on_time").get("hours")),
        "wear": _count(section("endurance_used").get("current_percent")),
        "reallocated": _count(data.get("scsi_grown_defect_list")),
    }
    if nvme:
        values.update(warning=_count(nvme.get("critical_warning")), media_errors=_count(nvme.get("media_errors")),
                      spare=_count(nvme.get("available_spare")), wear=_count(nvme.get("percentage_used")))
    failed = []
    table = section("ata_smart_attributes").get("table")
    for row in table if isinstance(table, list) else ():
        if not isinstance(row, dict) or not isinstance(row.get("name"), str):
            continue
        label, raw = row["name"], row.get("raw")
        if row.get("when_failed") == "now" and row.get("id") not in (190, 194):  # Temperature is judged separately.
            failed.append(label[:40])
        # The raw number may pack several counters. smartctl prints the relevant one first.
        count = _leading_int(raw["string"]) if isinstance(raw, dict) and isinstance(raw.get("string"), str) else None
        # Vendors reuse the numeric ids, so the name has to agree as well.
        for number, word, key in ((5, "Reallocated", "reallocated"), (197, "Pending", "pending"),
                                  (187, "Uncorrect", "uncorrectable"), (198, "Uncorrect", "uncorrectable"),
                                  (199, "CRC", "crc")):
            if row.get("id") == number and word in label and _count(count) is not None:
                values[key] = max(count or 0, values.get(key) or 0)
    if failed:
        values["failed"] = failed[:8]
    item.update({key: value for key, value in values.items() if value is not None})
    if not 0 < item.get("temp", 0) < 150:
        item.pop("temp", None)
    return item


def scan_disks(tool: str, previous: Sequence[Dict[str, Any]] = (), root: str = "") -> Optional[List[Dict[str, Any]]]:
    """Read every physical disk without waking sleeping ones. None means smartctl is too old."""
    code, listing = _smartctl(tool, "--scan")
    devices = listing.get("devices")
    if not isinstance(devices, list):
        # Without disks the list is absent, but any JSON at all proves the version.
        return [] if listing else None
    last = {item.get("name"): item for item in previous}
    disks: Dict[str, Dict[str, Any]] = {}
    behind_card = any("," in str(dev.get("type")) for dev in devices if isinstance(dev, dict))
    for dev in devices:
        if not isinstance(dev, dict) or not isinstance(dev.get("name"), str) or not dev["name"].startswith("/dev/"):
            continue
        path, access = dev["name"], str(dev.get("type") or "")
        name = path[5:]
        args = ["-i", "-H", "-A", "-n", f"standby,{SMART_ASLEEP_EXIT}"]
        # A plain scan calls SATA disks "scsi". Only addresses behind a card need the type.
        if "," in access:
            args += ["-d", access]
            name = access
        code, data = _smartctl(tool, *args, path)
        if code == SMART_ASLEEP_EXIT and "smart_status" not in data:
            item = {**last.get(name, {"id": name, "name": name, "model": "", "tail": "", "type": ""}), "asleep": True}
        else:
            item = _parse_smart(name, data)
            if RE_VIRTUAL_DISK.search(item["model"]):
                continue
            if "passed" not in item and ((behind_card and "," not in access) or
                                         "/usb" in os.path.realpath(f"{root}/sys/block/{name}")):
                continue  # Card volumes and USB sticks have no health data of their own.
        disks.setdefault(item["id"], item)
        if len(disks) >= DISK_LIMIT:
            break
    return list(disks.values())


def _read_smart_file(path: str) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.loads(fh.read(256 * 1024))
        return data if isinstance(data, dict) and isinstance(data.get("disks"), list) else {}
    except (OSError, ValueError):
        return {}


def run_smart_scan(path: str = SMART_FILE) -> None:
    """Entry point of secwatch-smart.service. Needs neither the Hub address nor the node key."""
    tool = shutil.which("smartctl", path="/usr/sbin:/usr/bin:/sbin:/usr/local/sbin")
    result: Dict[str, Any] = {"ts": time.time(), "status": "off", "disks": []}
    if tool:
        disks = scan_disks(tool, _read_smart_file(path).get("disks", []))
        result.update(status="old" if disks is None else "on", disks=disks or [])
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as fh:
        json.dump(result, fh, ensure_ascii=False)
    os.replace(temporary, path)


def _has_physical_disk(root: str = "") -> bool:
    for path in glob.glob(f"{root}/sys/block/sd*") + glob.glob(f"{root}/sys/block/nvme*"):
        label = f"{_read_word(path + '/device/vendor')} {_read_word(path + '/device/model')}".strip()
        if (label and _read_word(f"{path}/removable") != "1" and "/usb" not in os.path.realpath(path)
                and not RE_VIRTUAL_DISK.search(label)):
            return True
    return False


def collect_smart(root: str = "") -> Optional[Dict[str, Any]]:
    """Return the latest scan, or why there is none. Servers without physical disks report nothing."""
    if _in_container(root):
        return None
    data = _read_smart_file(root + SMART_FILE)
    ts = data.get("ts")
    if type(ts) in (int, float) and 0 <= time.time() - ts <= SMART_MAX_AGE_SECONDS and data.get("status") != "off":
        if data["disks"] or data.get("status") == "old":
            return {"status": data.get("status"), "disks": data["disks"]}
        return None
    if not _has_physical_disk(root):
        return None
    return {"status": "waiting" if os.path.exists(root + SMART_TIMER) and data.get("status") != "off" else "off",
            "disks": []}


# --- Host Metrics & Offline Queue ---


def collect_host_metrics() -> Tuple[str, Dict[str, Any]]:
    """Collect OS name and lightweight CPU/mem/disk metrics from /proc & statvfs."""
    os_info = "Linux"
    if os.path.exists("/etc/os-release"):
        try:
            with open("/etc/os-release", "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.startswith("PRETTY_NAME="):
                        os_info = line.split("=", 1)[1].strip().strip('"')
                        break
        except OSError:
            pass

    cpu_pct = 0.0
    try:
        with open("/proc/loadavg", "r", encoding="utf-8") as fh:
            load1 = float(fh.read().split()[0])
        cores = os.cpu_count() or 1
        cpu_pct = min(100.0, round((load1 / cores) * 100.0, 1))
    except Exception:
        pass

    mem_pct = 0.0
    try:
        meminfo: Dict[str, int] = {}
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split(":")
                if len(parts) == 2:
                    val = parts[1].strip().split()[0]
                    if val.isdigit():
                        meminfo[parts[0]] = int(val)
        total = meminfo.get("MemTotal", 0)
        avail = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
        if total > 0:
            mem_pct = round(((total - avail) / total) * 100.0, 1)
    except Exception:
        pass

    disk_pct = 0.0
    try:
        stv = os.statvfs("/")
        total_b = stv.f_blocks * stv.f_frsize
        free_b = stv.f_bavail * stv.f_frsize
        if total_b > 0:
            disk_pct = round(((total_b - free_b) / total_b) * 100.0, 1)
    except Exception:
        pass

    return os_info, {"cpu_pct": cpu_pct, "mem_pct": mem_pct, "disk_pct": disk_pct}


def is_virtual_iface(name: str) -> bool:
    n = name.strip().lower()
    if not n or n == "lo":
        return True
    return any(n.startswith(p) for p in VIRTUAL_IFACE_PREFIXES)


def read_proc_net_dev(path: str = "/proc/net/dev") -> Dict[str, Tuple[int, int]]:
    """Read cumulative (rx_bytes, tx_bytes) per interface from /proc/net/dev."""
    result: Dict[str, Tuple[int, int]] = {}
    if not os.path.exists(path):
        return result
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if ":" not in line:
                    continue
                iface_raw, rest = line.split(":", 1)
                iface = iface_raw.strip()
                cols = rest.split()
                if not iface or len(cols) < 9:
                    continue
                try:
                    rx_bytes = int(cols[0])
                    tx_bytes = int(cols[8])
                except ValueError:
                    continue
                if rx_bytes >= 0 and tx_bytes >= 0:
                    result[iface] = (rx_bytes, tx_bytes)
    except OSError:
        return {}
    return result


def detect_primary_interface(
    preferred: str = "",
    route_path: str = "/proc/net/route",
    dev_path: str = "/proc/net/dev",
) -> str:
    """Detect primary public/default-route network interface excluding container/virtual NICs."""
    devs = read_proc_net_dev(dev_path)
    pref = preferred.strip()
    if pref:
        return pref if pref in devs else ""

    default_candidates: List[Tuple[int, str]] = []
    try:
        with open(route_path, "r", encoding="utf-8", errors="replace") as fh:
            next(fh, None)
            for line in fh:
                cols = line.split()
                if len(cols) < 8 or cols[1] != "00000000" or cols[7] != "00000000":
                    continue
                iface = cols[0]
                if iface not in devs or is_virtual_iface(iface):
                    continue
                try:
                    flags, metric = int(cols[3], 16), int(cols[6])
                except ValueError:
                    continue
                if flags & 1 and metric >= 0:
                    default_candidates.append((metric, iface))
    except OSError:
        pass
    if default_candidates:
        return min(default_candidates)[1]

    # Fall back to a physical interface when there is no usable IPv4 default route.
    candidates = [(-(rx + tx), iface) for iface, (rx, tx) in devs.items() if not is_virtual_iface(iface)]
    return min(candidates)[1] if candidates else ""


def read_boot_id(path: str = "/proc/sys/kernel/random/boot_id") -> str:
    try:
        with open(path, "r", encoding="ascii") as fh:
            return fh.read(64).strip()[:36]
    except (OSError, UnicodeError):
        return ""


class OfflineQueue:
    """Bounded JSONL queue with a durable read offset tied to the file inode."""

    def __init__(self, state_dir: str, max_bytes: int = MAX_QUEUE_BYTES, *, node_secret: str = "") -> None:
        self._node_secret = node_secret
        self.path = os.path.join(state_dir, "queue.jsonl")
        self.head_path = os.path.join(state_dir, "queue.head")
        self.max_bytes = max_bytes
        self.serialization_errors = 0
        self._head = None
        try:
            with open(self.head_path, "r", encoding="ascii") as fh:
                dev, inode, offset = (int(field) for field in fh.read(128).split())
                self._head = (dev, inode, offset)
        except (OSError, ValueError):
            pass

        self._migrate_legacy()

    @staticmethod
    def _needs_uid(event: dict) -> bool:
        # Generic JSONL records have no event fields and are not Agent telemetry.
        fields = ("rule_id", "title", "target", "summary", "severity", "category", "src_ip", "raw", "ts", "count")
        return not event.get("event_uid") and not event.keys().isdisjoint(fields)

    def _prepare(self, event: Dict[str, Any]) -> Dict[str, Any]:
        if self._needs_uid(event):
            event["event_uid"] = secrets.token_hex(16)
        return redact_fields(event, self._node_secret)

    def _migrate_legacy(self) -> None:
        """Stamp unconfirmed pre-v2 records once, before any network I/O."""
        try:
            fh = open(self.path, "rb")
        except FileNotFoundError:
            return
        with fh:
            st = os.fstat(fh.fileno())
            start = self._offset(st)
            fh.seek(start)
            for row in fh:
                if not row.endswith(b"\n"):
                    continue
                try:
                    item = json.loads(row)
                except (ValueError, UnicodeError, RecursionError):
                    continue
                if isinstance(item, dict) and self._needs_uid(item):
                    break
            else:
                return
            if self._head is not None and self._head[:2] != (st.st_dev, st.st_ino):
                self.confirm((st.st_dev, st.st_ino, 0))

            def migrated_records():
                fh.seek(start)
                for row in fh:
                    if not row.endswith(b"\n"):
                        break
                    try:
                        item = json.loads(row)
                        if isinstance(item, dict):
                            row = json.dumps(self._prepare(item), ensure_ascii=False, allow_nan=False,
                                             separators=(",", ":")).encode("utf-8") + b"\n"
                    except (ValueError, UnicodeError, RecursionError):
                        self.serialization_errors += 1
                        continue
                    yield row

            retained = self._fit(migrated_records())
            _atomic_write(self.path, lambda out: out.writelines(retained))
            # Only unconfirmed rows survived. Retire the old offset before another
            # compaction can reuse the pre-migration inode.
            migrated = os.stat(self.path)
            self.confirm((migrated.st_dev, migrated.st_ino, 0))

    def _offset(self, st: os.stat_result) -> int:
        if self._head is not None:
            dev, inode, offset = self._head
            if (dev, inode) == (st.st_dev, st.st_ino) and 0 <= offset <= st.st_size:
                return offset
        return 0

    def _fit(self, rows: Iterable[bytes]) -> deque:
        # Evict the oldest low-priority record first, without reordering survivors.
        high, other = deque(), deque()
        size = dropped = urgent = 0
        for index, row in enumerate(rows):
            try:
                item = json.loads(row)
            except (ValueError, UnicodeError, RecursionError):
                item = None
            priority = isinstance(item, dict) and item.get("severity") in ("critical", "high")
            (high if priority else other).append((index, row))
            size += len(row)
            while size > self.max_bytes:
                urgent += int(not other)
                size -= len((other or high).popleft()[1])
                dropped += 1
        if dropped:
            print(f"[SecWatch Agent] queue full: evicted {dropped} events ({urgent} high/critical)",
                  file=sys.stderr, flush=True)
        return deque(row for _, row in heapq.merge(high, other))

    def append_events(self, events: List[Dict[str, Any]]) -> None:
        lines = deque()
        total = 0
        rejected = 0
        for event in events:
            try:
                line = json.dumps(self._prepare(event), ensure_ascii=False, allow_nan=False,
                                  separators=(",", ":")).encode("utf-8") + b"\n"
            except (TypeError, ValueError, OverflowError, RecursionError):
                rejected += 1
                continue
            if len(line) > min(self.max_bytes, MAX_EVENT_BATCH_BYTES):
                print("[SecWatch Agent] event exceeds queue record limit", file=sys.stderr, flush=True)
                continue
            lines.append(line)
            total += len(line)
            if total > 2 * self.max_bytes:
                lines = self._fit(lines)
                total = sum(map(len, lines))
        if rejected:
            self.serialization_errors += rejected
            print(f"[SecWatch Agent] skipped {rejected} event(s) with JSON/UTF-8 serialization errors "
                  f"(total={self.serialization_errors})", file=sys.stderr, flush=True)
        if not lines:
            return

        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        with os.fdopen(fd, "r+b") as fh:
            st = os.fstat(fh.fileno())
            end = st.st_size
            while end:
                # A crash while appending can leave a partial final record.
                fh.seek(end - 1)
                if fh.read(1) == b"\n":
                    break
                start = max(0, end - 16 * 1024)
                fh.seek(start)
                newline = fh.read(end - start).rfind(b"\n")
                end = start if newline < 0 else start + newline + 1

            if end + total <= self.max_bytes:
                fh.seek(end)
                fh.writelines(lines)
                fh.truncate()
                fh.flush()
                os.fsync(fh.fileno())
                if st.st_size == 0:
                    _sync_directory(self.path)
                return

            start = min(self._offset(st), end)
            if self._head is not None and self._head[:2] != (st.st_dev, st.st_ino):
                # Bind the head to this inode before another replacement can reuse an older inode.
                self.confirm((st.st_dev, st.st_ino, 0))
            def records():
                fh.seek(start)
                while fh.tell() < end:
                    row = fh.readline(end - fh.tell())
                    if not row:
                        raise OSError("queue shortened during compaction")
                    yield row
                yield from lines

            retained = self._fit(records())

            def compact(out):
                out.writelines(retained)

            # After rename an old read offset no longer matches the queue inode.
            _atomic_write(self.path, compact)

    @staticmethod
    def _skip_record(fh) -> bool:
        while True:
            chunk = fh.readline(16 * 1024)
            if not chunk:
                return False
            if chunk.endswith(b"\n"):
                return True

    def peek(self, limit: int = MAX_EVENTS_PER_REQUEST) -> Tuple[List[Dict[str, Any]], Optional[Tuple[int, int, int]]]:
        batch: List[Dict[str, Any]] = []
        remaining = MAX_EVENT_BATCH_BYTES
        try:
            fh = open(self.path, "rb")
        except FileNotFoundError:
            return batch, None
        with fh:
            st = os.fstat(fh.fileno())
            head = self._offset(st)
            fh.seek(head)
            while len(batch) < limit:
                offset = fh.tell()
                raw = fh.readline(MAX_EVENT_BATCH_BYTES + 1)
                if not raw:
                    break
                if not raw.endswith(b"\n"):
                    if not self._skip_record(fh):
                        fh.seek(offset)
                        break
                    continue
                if len(raw) > remaining:
                    if batch:
                        fh.seek(offset)
                        break
                    continue
                try:
                    item = json.loads(raw)
                except (ValueError, UnicodeError):
                    continue
                if isinstance(item, dict):
                    batch.append(item)
                    remaining -= len(raw)
            end = fh.tell()
        return batch, (st.st_dev, st.st_ino, end) if end > head else None

    def confirm(self, head: Optional[Tuple[int, int, int]]) -> None:
        if head is None:
            return
        st = os.stat(self.path)
        if head[:2] != (st.st_dev, st.st_ino) or not self._offset(st) <= head[2] <= st.st_size:
            raise RuntimeError("queue changed after peek")
        data = (" ".join(map(str, head)) + "\n").encode("ascii")
        _atomic_write(self.head_path, lambda fh: fh.write(data))
        self._head = head


class SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Keep Bearer requests on the original scheme, host, and port."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        def origin(url):
            parsed = urllib.parse.urlsplit(url)
            default_port = {"http": 80, "https": 443}.get(parsed.scheme)
            return parsed.scheme, parsed.hostname, parsed.port if parsed.port is not None else default_port

        try:
            same_origin = origin(req.full_url) == origin(newurl)
        except ValueError:
            return None
        if not same_origin:
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_SSL_CONTEXTS: Dict[bool, ssl.SSLContext] = {}


def _ssl_context(insecure_tls: bool) -> ssl.SSLContext:
    ctx = _SSL_CONTEXTS.get(insecure_tls)
    if ctx is None:
        ctx = ssl._create_unverified_context() if insecure_tls else ssl.create_default_context()
        _SSL_CONTEXTS[insecure_tls] = ctx
    return ctx


def validate_hub_url(hub_url: str, allow_http: bool = False) -> str:
    """Validate Hub base URL. Plain HTTP is rejected unless allow_http is explicitly enabled."""
    cleaned = str(hub_url or "").strip().rstrip("/")
    try:
        parsed = urllib.parse.urlsplit(cleaned)
        port = parsed.port
    except ValueError:
        raise ValueError("SECWATCH_HUB_URL 格式无效") from None
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise ValueError("SECWATCH_HUB_URL 必须使用 https://（仅本地调试可设 SECWATCH_ALLOW_HTTP=1 后使用 http://）")
    if not parsed.hostname or port == 0:
        raise ValueError("SECWATCH_HUB_URL 缺少有效主机名或端口无效")
    if scheme == "http" and not allow_http:
        raise ValueError("禁止明文 http:// 上报；请改用 https:// 或显式设置 SECWATCH_ALLOW_HTTP=1")
    return cleaned


def _parse_retry_after(header_value: str) -> float:
    raw = str(header_value or "").strip()
    if not raw:
        return 60.0
    try:
        delay = float(raw)
    except ValueError:
        try:
            delay = parsedate_to_datetime(raw).timestamp() - time.time()
        except (ValueError, OverflowError, OSError):
            return 60.0
    if delay != delay or delay in (float("inf"), float("-inf")):
        return 60.0
    return max(1.0, min(300.0, delay))


_RATE_LIMIT_LOCAL = threading.local()


def _get_rate_limit_delay() -> Optional[float]:
    return getattr(_RATE_LIMIT_LOCAL, "delay", None)


def _set_rate_limit_delay(value: Optional[float]) -> None:
    _RATE_LIMIT_LOCAL.delay = value


def post_ingest(
    config: AgentConfig,
    payload: Dict[str, Any],
    sender: Optional[Callable[..., Tuple[int, bytes]]] = None,
    on_rate_limit: Optional[Callable[[float], None]] = None,
) -> bool:
    _set_rate_limit_delay(None)
    try:
        base_url = validate_hub_url(config.hub_url, allow_http=getattr(config, "allow_http", False))
    except ValueError as exc:
        print(f"[SecWatch Agent] {exc}", file=sys.stderr, flush=True)
        return False
    # Only a validated v2 acknowledgement can opt this process into v3.
    # Invalidate before I/O: a lost reply never advances the baseline or queue.
    now = time.monotonic()
    owner = (base_url, hashlib.sha256(config.token.encode()).digest())
    previous = getattr(config, "_report_base", None)
    config._report_base = None
    delta = previous is not None and previous[0] == owner and now < previous[1]
    fields = {key: json.dumps(payload[key], sort_keys=True, ensure_ascii=False, separators=(",", ":"))
              for key in ("os_info", "node_name", "collectors", "listening_ports", "service_clients",
                          "collector_health", "active_findings", "active_finding_keys") if key in payload}
    batch_id = secrets.token_hex(16)
    report = {**payload, "batch_id": batch_id}
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {config.token}",
        "User-Agent": f"SecWatch-Agent/{AGENT_VERSION}",
    }
    if delta:
        url = f"{base_url}/api/v3/ingest"
        report["base"] = previous[2]
        report["reuse"] = [key for key, value in fields.items() if previous[3].get(key) == value]
        for key in report["reuse"]:
            del report[key]
    else:
        url = f"{base_url}/api/v2/ingest"
        if now >= getattr(config, "_delta_disabled_until", 0):
            headers["X-SecWatch-Delta"] = "1"
    data = json.dumps(report, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if delta and len(data) >= 512:
        packed = gzip.compress(data, compresslevel=3)
        if len(packed) < len(data):
            data = packed
            headers["Content-Encoding"] = "gzip"

    def full_report(code):
        # Only explicit route/encoding rejection or a missing baseline merits
        # immediate fallback. Timeouts and ambiguous failures stay queued.
        if code != 409 or now < getattr(config, "_last_miss_until", 0):
            config._delta_disabled_until = time.monotonic() + 600
        config._last_miss_until = now + 300
        return post_ingest(config, payload, sender, on_rate_limit)

    ctx = _ssl_context(True) if config.insecure_tls else None
    try:
        if sender is not None:
            status, raw = sender(url, data, headers, ctx)
            if status == 429:
                _set_rate_limit_delay(60.0)
                if on_rate_limit is not None:
                    on_rate_limit(60.0)
        else:
            req = urllib.request.Request(url, data=data, headers=headers, method="POST")
            opener = urllib.request.build_opener(
                SameOriginRedirectHandler(),
                urllib.request.HTTPSHandler(context=_ssl_context(config.insecure_tls)),
            )
            with opener.open(req, timeout=8) as resp:
                status, raw = resp.status, resp.read(4097)
        if delta and status in (404, 405, 409, 415):
            return full_report(status)
        if status != 200 or len(raw) > 4096:
            if delta and status in (400, 403, 413):
                config._delta_disabled_until = now + 600
            return False
        ack = json.loads(raw)
        valid = (isinstance(ack, dict) and ack.get("ok") is True
                and ack.get("batch_id") == batch_id
                and type(ack.get("ingested")) is int
                and ack["ingested"] == len(payload["events"]))
        if valid and isinstance(ack.get("base"), str) and re.fullmatch(r"[A-Za-z0-9_-]{22}", ack["base"]):
            config._report_base = (owner, previous[1] if delta else now + 300, ack["base"], fields)
        return valid
    except urllib.error.HTTPError as exc:
        retry_after = exc.headers.get("Retry-After", "") if exc.headers else ""
        code = exc.code
        exc.close()
        if delta and code in (404, 405, 409, 415):
            return full_report(code)
        if delta and code in (400, 403, 413):
            config._delta_disabled_until = now + 600
        if code == 429:
            delay = _parse_retry_after(retry_after)
            _set_rate_limit_delay(delay)
            if on_rate_limit is not None:
                on_rate_limit(delay)
        hint = " (requires Hub with v2 ingest)" if code in (404, 405) else ""
        print(f"[SecWatch Agent] ingest HTTP {code}{hint}", file=sys.stderr, flush=True)
    except (OSError, http.client.HTTPException, ValueError, TypeError, RecursionError, KeyError):
        return False
    return False


class SecWatchAgent:
    """Orchestrates incremental log tailing, periodic scans, and dual-channel delivery."""

    def __init__(self, config: AgentConfig) -> None:
        self.config = config
        os.makedirs(config.state_dir, mode=0o700, exist_ok=True)
        lock_path = os.path.join(config.state_dir, "agent.lock")
        lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        self._instance_lock = os.fdopen(lock_fd, "rb+")
        try:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise RuntimeError("SecWatch Agent 已有实例使用此状态目录") from exc
            self.state = StateStore(config.state_dir)
            self.queue = OfflineQueue(config.state_dir, node_secret=config.token)
        except BaseException:
            self.close()
            raise
        self._ready_at: Optional[float] = None
        self._reported = False
        self._last_scan = 0.0
        self._listening_ports: List[Dict[str, Any]] = []
        self._service_clients: List[Dict[str, Any]] = []
        self._docker_frp_containers: List[Tuple[str, str]] = []
        self._scan_tags: List[str] = []
        self._active_findings: Optional[Dict[str, List[str]]] = None
        self._active_collectors: List[str] = ["ssh", "fim", "proc"]
        self._active_keys: Dict[str, List[str]] = {}
        self._raid: Optional[List[Dict[str, Any]]] = None
        self._smart: Optional[Dict[str, Any]] = None
        self._boot_id = read_boot_id()
        self._last_net_sample: Optional[Tuple[float, str, int, int]] = None
        self._last_net_peak_sample: Optional[Tuple[float, str, int, int]] = None
        self._net_peak_iface: str = ""
        self._net_peak_rx_bps: int = 0
        self._net_peak_tx_bps: int = 0
        self._net_peak_samples: int = 0
        self._backoff_until: float = 0.0

    def close(self) -> None:
        self._instance_lock.close()

    def _write_health(self, ready_at: float, reported: bool) -> None:
        path = os.path.join(self.config.state_dir, "health.json")
        health = {"pid": os.getpid(), "version": AGENT_VERSION, "ts": ready_at, "reported": reported}
        _atomic_write(path, lambda fh: fh.write(json.dumps(health).encode("utf-8")))

    def _sample_net_peak(
        self,
        now_mono: Optional[float] = None,
        sample: Optional[Tuple[str, int, int]] = None,
    ) -> None:
        """Sample /proc/net/dev at ~1s cadence to track peak rate within the heartbeat window."""
        ts = now_mono if now_mono is not None else time.monotonic()
        if sample is None:
            iface = detect_primary_interface(self.config.net_iface)
            if not iface:
                return
            pair = read_proc_net_dev().get(iface)
            if not pair:
                return
            curr_rx, curr_tx = pair
        else:
            iface, curr_rx, curr_tx = sample
        if self._last_net_peak_sample is not None:
            prev_ts, prev_iface, prev_rx, prev_tx = self._last_net_peak_sample
            dt = ts - prev_ts
            if prev_iface != iface:
                self._net_peak_iface = iface
                self._net_peak_rx_bps = 0
                self._net_peak_tx_bps = 0
                self._net_peak_samples = 0
            elif 0.5 <= dt <= 10.0 and curr_rx >= prev_rx and curr_tx >= prev_tx:
                if self._net_peak_iface != iface:
                    self._net_peak_iface = iface
                    self._net_peak_rx_bps = 0
                    self._net_peak_tx_bps = 0
                    self._net_peak_samples = 0
                rx_rate = int((curr_rx - prev_rx) / dt)
                tx_rate = int((curr_tx - prev_tx) / dt)
                if rx_rate > self._net_peak_rx_bps:
                    self._net_peak_rx_bps = rx_rate
                if tx_rate > self._net_peak_tx_bps:
                    self._net_peak_tx_bps = tx_rate
                self._net_peak_samples += 1
        self._last_net_peak_sample = (ts, iface, curr_rx, curr_tx)

    def _collect_net_metrics(self, now_mono: float) -> Dict[str, Any]:
        metrics = {"net_boot_id": self._boot_id}
        iface = detect_primary_interface(self.config.net_iface)
        if not iface:
            return metrics
        devs = read_proc_net_dev()
        pair = devs.get(iface)
        if not pair:
            return metrics
        curr_rx, curr_tx = pair
        self._sample_net_peak(now_mono, sample=(iface, curr_rx, curr_tx))
        rx_bps = 0
        tx_bps = 0
        if self._last_net_sample is not None:
            prev_ts, prev_iface, prev_rx, prev_tx = self._last_net_sample
            dt = now_mono - prev_ts
            if prev_iface == iface and dt > 0.1:
                d_rx = curr_rx - prev_rx if curr_rx >= prev_rx else 0
                d_tx = curr_tx - prev_tx if curr_tx >= prev_tx else 0
                rx_bps = int(d_rx / dt)
                tx_bps = int(d_tx / dt)
        self._last_net_sample = (now_mono, iface, curr_rx, curr_tx)
        if self._net_peak_samples > 0 and self._net_peak_iface == iface:
            peak_rx_bps = max(self._net_peak_rx_bps, rx_bps)
            peak_tx_bps = max(self._net_peak_tx_bps, tx_bps)
        else:
            peak_rx_bps = rx_bps
            peak_tx_bps = tx_bps
        self._net_peak_iface = iface
        self._net_peak_rx_bps = 0
        self._net_peak_tx_bps = 0
        self._net_peak_samples = 0
        return {
            "net_iface": _safe_utf8(iface),
            **metrics,
            "net_rx_bytes": curr_rx,
            "net_tx_bytes": curr_tx,
            "net_rx_bps": rx_bps,
            "net_tx_bps": tx_bps,
            "net_rx_peak_bps": peak_rx_bps,
            "net_tx_peak_bps": peak_tx_bps,
        }

    @property
    def _collector_health(self):
        return self.state.data.setdefault("collector_health", {})

    def _collect_events(self, now: float) -> List[Dict[str, Any]]:
        events: List[Dict[str, Any]] = []
        collectors = ["ssh", "fim", "proc"]
        cfg = self.config

        def collect(name, fn, fallback, *args, **kwargs):
            issues = []
            periodic = name in ("proc", "fim", "docker", "network")
            enabled = bool((name == "web" and cfg.web_logs) or (name == "frp" and cfg.frp_logs))
            try:
                if name == "docker":
                    result = fn(*args, issues=issues, **kwargs)
                    if not result[1]:
                        if not issues:
                            issues.extend(("command_failed", "failed") if shutil.which("docker") else ("not_installed",))
                    elif result[3] is None and not issues:
                        issues.append("incomplete")
                else:
                    result = fn(*args, issues=issues, **kwargs)
            except Exception as exc:
                # Keep the other collectors and heartbeat alive, never send exception prose.
                print(f"[SecWatch Agent] {name} failed ({type(exc).__name__})", file=sys.stderr, flush=True)
                issues = ["permission_denied" if isinstance(exc, PermissionError) else "io_error", "failed"]
                result = fallback
            rows = result[0] if isinstance(result, tuple) else result
            events.extend(rows)
            for event in rows:
                if event.get("rule_id") == "AGENT-801":
                    raw = event.setdefault("raw", {})
                    raw["collector"] = name
                    code = raw.get("reason")
                    issue_code = code if code in ("truncated", "cursor_reset") else "truncated"
                    if issue_code not in issues:
                        issues.append(issue_code)
            if name in ("firewall", "web", "frp") and not result[1] and not issues:
                issues.append("source_missing" if enabled else "not_configured")
            status = "ok"
            if "failed" in issues:
                status = "failed"
            elif issues:
                status = "unavailable" if issues[0] in ("not_installed", "not_configured", "source_missing") else "partial"
            stamp = int(time.time())
            prior = self._collector_health.get(name, {})
            interval = max(cfg.scan_interval, cfg.heartbeat_interval) if periodic else cfg.heartbeat_interval
            record = dict(status=status, reason=issues[0] if issues else "", interval=interval, enabled=enabled,
                          last_run_ts=stamp, last_ok_ts=stamp if status == "ok" else prior.get("last_ok_ts", 0),
                          last_issue_ts=prior.get("last_issue_ts", 0),
                          last_issue_reason=prior.get("last_issue_reason", ""))
            if status in ("partial", "failed") or (status == "unavailable" and (enabled or record["last_ok_ts"])):
                record.update(last_issue_ts=stamp, last_issue_reason=record["reason"])
            self._collector_health[name] = record
            return result

        collect("ssh", collect_ssh_auth, [], self.state, cfg.max_lines_per_tick)
        if collect("firewall", collect_firewall, ([], False), self.state, cfg.max_lines_per_tick)[1]:
            collectors.append("firewall")
        if collect("web", collect_web, ([], False), self.state, cfg)[1]:
            collectors.append("web")

        if now - self._last_scan >= cfg.scan_interval or self._last_scan == 0.0:
            self._last_scan = now
            collect("fim", collect_fim, [], self.state)
            proc_events = collect("proc", scan_proc_anomalies, [])
            published = []
            _, docker, containers, targets = collect("docker", collect_docker, ([], False, [], None),
                                                     self.state, published_containers=published)
            bridge_names, bridge_clients = set(), Counter()
            bridge_partial = bool(docker and targets is None)
            pending_checks = []
            deadline = time.monotonic() + 2.0 if published else 0
            for pid, ports in published:
                if time.monotonic() >= deadline:
                    bridge_partial = True
                    break
                try:
                    names, peers = _bridge_services(pid, ports, cfg.watch_services,
                                                    pending_checks=pending_checks)
                    bridge_names.update(names)
                    bridge_clients.update(peers)
                except (OSError, ValueError, IndexError):
                    bridge_partial = True
            # Give the original container inventory priority over optional TCP details.
            for pid, candidates in pending_checks:
                _exclude_unanswered(bridge_clients, candidates, pid, deadline)
            _, listening, clients = collect("network", collect_network_and_services, ([], [], []),
                                            self.state, cfg, bridge_clients=bridge_clients)
            self._listening_ports, self._service_clients = listening, clients
            scan_tags = []
            if docker:
                scan_tags.append("docker")
            if clients:
                scan_tags.append("service")
            if bridge_partial:
                scan_tags.append("docker:incomplete-scan")
            for lp in listening:
                name = str(lp.get("process") or "").lower()
                if name in cfg.watch_services and name not in scan_tags:
                    scan_tags.append(name)
            scan_tags.extend("docker:" + name for name in sorted(bridge_names))

            try:
                self._raid = collect_raid()
            except Exception as exc:
                self._raid = None
                print(f"[SecWatch Agent] raid failed ({type(exc).__name__})", file=sys.stderr, flush=True)
            try:
                self._smart = collect_smart()
            except Exception as exc:
                self._smart = None
                print(f"[SecWatch Agent] smart failed ({type(exc).__name__})", file=sys.stderr, flush=True)

            self._docker_frp_containers = containers
            self._scan_tags = scan_tags
            self._active_findings = {}
            self._active_keys = {}
            if self._collector_health["proc"]["status"] == "ok":
                safe = redact_fields(proc_events, cfg.token)
                for rule in ("PROC-301", "PROC-302"):
                    self._active_findings[rule] = sorted({e["target"] for e in safe if e["rule_id"] == rule})
                self._active_keys["PROC-302"] = sorted({
                    hashlib.sha256((e["target"].strip()[:300] + "\0" + e["raw"]["cmdline"]).encode()).hexdigest()
                    for e in safe if e["rule_id"] == "PROC-302"
                })
            if self._collector_health["network"]["status"] == "ok":
                self._active_findings["NET-304"] = sorted(
                    k for k, v in self.state.data.get("critical_ports", {}).items()
                    if isinstance(v, dict) and v.get("down")
                )
            if targets is not None and self._collector_health["docker"]["status"] == "ok":
                self._active_findings["DOCK-501"] = targets

        _, roles = collect("frp", collect_frp, ([], []), self.state, cfg, self._docker_frp_containers)
        for tag in [*roles, *self._scan_tags]:
            if tag not in collectors:
                collectors.append(tag)
        self._active_collectors = collectors[:32]
        return events

    def run_tick(self, now_mono: Optional[float] = None) -> None:
        now = now_mono if now_mono is not None else time.monotonic()
        last_scan = self._last_scan
        try:
            events = self._collect_events(now)
            reset = self.state.data.pop("state_reset", None)
            if reset:
                events.insert(0, _state_reset_event(self.state.path, reset))
            self.queue.append_events(events)
            self.state.save()
        except Exception:
            self.state.rollback()
            self._last_scan = last_scan
            raise

        os_info, metrics = collect_host_metrics()
        metrics.update(self._collect_net_metrics(now))
        if self._ready_at is None:
            ready_at = time.time()
            self._write_health(ready_at, reported=False)
            self._ready_at = ready_at
        if not self.config.hub_url or not self.config.token:
            return
        if now < self._backoff_until:
            return

        payload: Dict[str, Any] = {
            "node_name": _safe_utf8(self.config.node_name),
            "agent_version": AGENT_VERSION,
            "os_info": os_info,
            "metrics": metrics,
            "collectors": self._active_collectors,
            "collector_health": self._collector_health,
            "active_finding_keys": self._active_keys,
            "listening_ports": self._listening_ports[:100],
            "service_clients": self._service_clients[:200],
        }
        if self._active_findings is not None:
            payload["active_findings"] = self._active_findings
        # Always sent in full: older Hubs reject unknown names in the delta field list.
        if self._raid is not None:
            payload["raid"] = self._raid
        if self._smart is not None:
            payload["smart"] = self._smart
        sent = False
        while True:
            batch, head = self.queue.peek()
            if not batch and sent and head is None:
                break
            payload["events"] = batch
            _set_rate_limit_delay(None)
            try:
                accepted = post_ingest(self.config, payload)
                if not accepted:
                    delay = _get_rate_limit_delay()
                    if delay is not None:
                        self._backoff_until = time.monotonic() + delay
                    break
            finally:
                _set_rate_limit_delay(None)
            self._backoff_until = 0.0
            self.queue.confirm(head)
            if not self._reported:
                try:
                    self._write_health(self._ready_at, reported=True)
                    self._reported = True
                except OSError as exc:
                    print(f"[SecWatch Agent] health report status write failed: {exc}", file=sys.stderr, flush=True)
            if not batch:
                break
            sent = True

    def run_forever(self) -> None:
        while True:
            try:
                self.run_tick()
            except Exception as exc:
                print(f"[SecWatch Agent] tick error: {exc}", file=sys.stderr, flush=True)
            if self.config.once:
                break
            deadline = time.monotonic() + self.config.heartbeat_interval
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(1.0, remaining))
                if deadline - time.monotonic() > 0.2:
                    try:
                        self._sample_net_peak()
                    except Exception:
                        pass


def main() -> None:
    if sys.argv[1:] == ["--smart-scan"]:
        run_smart_scan()
        return
    cfg = AgentConfig.from_env()
    if not cfg.hub_url or not cfg.token:
        print("Error: SECWATCH_HUB_URL and SECWATCH_TOKEN must be set.", file=sys.stderr)
        sys.exit(2)
    try:
        validate_hub_url(cfg.hub_url, allow_http=cfg.allow_http)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        agent = SecWatchAgent(cfg)
    except RuntimeError as exc:
        print(f"[SecWatch Agent] {exc}", file=sys.stderr, flush=True)
        sys.exit(1)
    try:
        agent.run_forever()
    except KeyboardInterrupt:
        pass
    finally:
        agent.close()


if __name__ == "__main__":
    main()
