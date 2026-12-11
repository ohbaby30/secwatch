#!/usr/bin/env python3
"""SecWatch Agent — Lightweight Debian/Ubuntu security collector (stdlib only)."""

from collections import Counter, defaultdict
from dataclasses import dataclass
import glob
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple
import urllib.error
import urllib.request


AGENT_VERSION = "1.5.0"
MAX_QUEUE_BYTES = 5 * 1024 * 1024
SVC_COOLDOWN_SECONDS = 6 * 3600
VIRTUAL_IFACE_PREFIXES = (
    "lo", "docker", "br-", "veth", "virbr", "tailscale",
    "wg", "tun", "tap", "flannel", "cni", "kube", "cali", "cilium", "podman",
)

# Regex patterns for SSH / Auth
RE_SSH_FAIL = re.compile(
    r"(?:Failed password|Invalid user|Failed publickey|Connection closed by authenticating user|Disconnected from authenticating user)\s+(?:for\s+(?:invalid user\s+)?)?(\S+)\s+from\s+([0-9a-fA-F:.]+)"
)
RE_SSH_INVALID = re.compile(r"Invalid user\s+(\S+)\s+from\s+([0-9a-fA-F:.]+)")
RE_SSH_ACCEPT = re.compile(
    r"Accepted\s+(\S+)\s+for\s+(\S+)\s+from\s+([0-9a-fA-F:.]+)(?:\s+port\s+\d+(?:\s+\S+:\s*(.+))?)?"
)
RE_SUDO = re.compile(r"sudo:\s+(\S+)\s*:.*(?:COMMAND=(.+)|authentication failure|NOT in sudoers)")
RE_SU_FAIL = re.compile(r"su\[\d+\]:\s+(?:FAILED SU|pam_unix\(su:auth\): authentication failure).*?(?:user=(\S+)|for\s+(\S+))")
RE_ACCT = re.compile(r"(?:useradd|usermod|userdel|groupadd|passwd)\[\d+\]:\s+(.+)")

# Regex patterns for Firewall
RE_F2B = re.compile(r"fail2ban\.actions.*NOTICE\s+\[([^\]]+)\]\s+(Ban|Unban)\s+([0-9a-fA-F:.]+)")
RE_FW_BLOCK = re.compile(r"(?:\[UFW BLOCK\]|NFT-DROP|IPTABLES-DROP).*SRC=([0-9a-fA-F:.]+).*?DPT=(\d+)")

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
)

# Regex for ss -tunap
RE_SS_LINE = re.compile(
    r"^(tcp|udp)\s+(LISTEN|ESTAB)\s+\d+\s+\d+\s+(\S+)\s+(\S+)(?:\s+users:\(\(\"([^\"]+)\",pid=(\d+))?"
)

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
    net_iface: str = ""
    insecure_tls: bool = False
    once: bool = False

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
            net_iface=os.environ.get("SECWATCH_NET_IFACE", "").strip(),
            insecure_tls=os.environ.get("SECWATCH_INSECURE_TLS", "").lower() in {"1", "true", "yes"},
            once=os.environ.get("SECWATCH_ONCE", "").lower() in {"1", "true", "yes"},
        )


def is_private_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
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


class StateStore:
    """Persists collector cursors, FIM baselines, and cooldowns."""

    def __init__(self, state_dir: str) -> None:
        self.state_dir = state_dir
        os.makedirs(state_dir, exist_ok=True)
        self.path = os.path.join(state_dir, "state.json")
        self.data: Dict[str, Any] = self._load()

    def _load(self) -> Dict[str, Any]:
        if not os.path.exists(self.path):
            return {"files": {}, "fim": {}, "ports": [], "svc_seen": {}, "docker": {}}
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                return loaded
        except Exception:
            pass
        return {"files": {}, "fim": {}, "ports": [], "svc_seen": {}, "docker": {}}

    def save(self) -> None:
        tmp = f"{self.path}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh, ensure_ascii=False)
        os.replace(tmp, self.path)


def read_incremental_lines(
    path: str,
    state: StateStore,
    max_lines: int,
) -> Tuple[List[str], bool]:
    """Tail a file by (inode, offset). Returns (lines, truncated_fuse)."""
    if not os.path.exists(path):
        return [], False
    try:
        st = os.stat(path)
    except OSError:
        return [], False

    files_state = state.data.setdefault("files", {})
    prev = files_state.get(path)
    inode = int(st.st_ino)
    size = int(st.st_size)

    if prev is None:
        # First time seeing this log: start at EOF so we don't replay gigabytes of history
        files_state[path] = {"inode": inode, "offset": size}
        return [], False

    offset = int(prev.get("offset", 0))
    if prev.get("inode") != inode or size < offset:
        offset = 0

    lines: List[str] = []
    truncated = False
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            fh.seek(offset)
            for _ in range(max_lines):
                line = fh.readline()
                if not line:
                    break
                lines.append(line.rstrip("\r\n"))
            new_offset = fh.tell()
            if len(lines) >= max_lines and new_offset < size:
                # Fuse triggered: fast-forward to EOF to protect host CPU
                truncated = True
                new_offset = size
    except OSError:
        return [], False

    files_state[path] = {"inode": inode, "offset": new_offset}
    return lines, truncated


# --- Collectors ---


def parse_ssh_auth_lines(lines: Iterable[str], now: Optional[int] = None) -> List[Dict[str, Any]]:
    """Parse SSH/sudo/account log lines into structured events."""
    ts = now or int(time.time())
    events: List[Dict[str, Any]] = []
    ssh_fail_agg: Dict[str, Dict[str, Any]] = {}

    for line in lines:
        m_acc = RE_SSH_ACCEPT.search(line)
        if m_acc:
            method, user, src_ip, fp = m_acc.groups()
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
                "raw": {"method": method, "user": user, "fingerprint": (fp or "").strip(), "line": line[:400]},
            })
            continue

        m_fail = RE_SSH_FAIL.search(line) or RE_SSH_INVALID.search(line)
        if m_fail:
            groups = m_fail.groups()
            user = groups[0]
            src_ip = groups[1]
            bucket = ssh_fail_agg.setdefault(src_ip, {"count": 0, "users": set(), "sample": line[:300]})
            bucket["count"] += 1
            bucket["users"].add(user)
            continue

        m_sudo = RE_SUDO.search(line)
        if m_sudo:
            actor = m_sudo.group(1)
            cmd = (m_sudo.group(2) or "").strip()
            events.append({
                "rule_id": "PRIV-103",
                "ts": ts,
                "severity": "high",
                "category": "privilege",
                "title": f"sudo 提权活动: {actor}",
                "summary": f"{actor} 执行 sudo: {cmd or '认证失败/无权限'}"[:240],
                "src_ip": "",
                "target": actor,
                "count": 1,
                "raw": {"actor": actor, "command": cmd, "line": line[:400]},
            })
            continue

        m_su = RE_SU_FAIL.search(line)
        if m_su:
            target_u = m_su.group(1) or m_su.group(2) or "root"
            events.append({
                "rule_id": "PRIV-103",
                "ts": ts,
                "severity": "high",
                "category": "privilege",
                "title": f"su 提权失败: {target_u}",
                "summary": f"检测到向 {target_u} 的 su 认证失败",
                "src_ip": "",
                "target": target_u,
                "count": 1,
                "raw": {"line": line[:400]},
            })
            continue

        m_acct = RE_ACCT.search(line)
        if m_acct:
            events.append({
                "rule_id": "ACCT-104",
                "ts": ts,
                "severity": "high",
                "category": "privilege",
                "title": "系统账号或密码变更",
                "summary": m_acct.group(1)[:240],
                "src_ip": "",
                "target": "",
                "count": 1,
                "raw": {"line": line[:400]},
            })

    for src_ip, info in ssh_fail_agg.items():
        users_list = sorted(info["users"])[:10]
        events.append({
            "rule_id": "SSH-101",
            "ts": ts,
            "severity": "medium",
            "category": "ssh",
            "title": f"SSH 爆破尝试 (×{info['count']})",
            "summary": f"来自 {src_ip} 尝试登录用户: {', '.join(users_list)}",
            "src_ip": src_ip,
            "target": ",".join(users_list),
            "count": info["count"],
            "raw": {"users": users_list, "sample": info["sample"]},
        })

    return events


def _get_latest_journal_cursor() -> Optional[str]:
    """Fetch the latest global journald __CURSOR without filters so initialization never stalls."""
    try:
        proc = subprocess.run(
            ["journalctl", "-n", "1", "-o", "json", "--no-pager"],
            capture_output=True, text=True, timeout=3, check=False,
        )
        if proc.returncode != 0:
            return None
        for tl in reversed(proc.stdout.splitlines()):
            if tl.strip().startswith("{"):
                cur = json.loads(tl).get("__CURSOR")
                if cur:
                    return str(cur)
    except Exception:
        pass
    return None


def collect_ssh_auth(state: StateStore, max_lines: int) -> List[Dict[str, Any]]:
    """Read SSH/sudo events via journalctl cursor or fallback to /var/log/auth.log."""
    events: List[Dict[str, Any]] = []
    if shutil.which("journalctl"):
        cursor = state.data.get("journal_auth_cursor")
        if not cursor:
            init_cursor = _get_latest_journal_cursor()
            if init_cursor:
                state.data["journal_auth_cursor"] = init_cursor
                return events
        else:
            # Pure -t list (OR logic in journalctl; never mix -u and -t which becomes AND)
            cmd = [
                "journalctl",
                "-t", "sshd",
                "-t", "sshd-session",
                "-t", "ssh",
                "-t", "sudo",
                "-t", "su",
                "-t", "useradd",
                "-t", "usermod",
                "-t", "userdel",
                "-t", "passwd",
                "-t", "groupadd",
                "-o", "json", "--no-pager",
                "--after-cursor", cursor,
            ]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
                if proc.returncode == 0:
                    lines: List[str] = []
                    last_cursor = cursor
                    raw_lines = proc.stdout.splitlines()
                    truncated = len(raw_lines) > max_lines
                    for raw in raw_lines[:max_lines]:
                        if raw.startswith("-- cursor: "):
                            last_cursor = raw.split("-- cursor: ", 1)[1].strip()
                            continue
                        if not raw.strip().startswith("{"):
                            continue
                        try:
                            obj = json.loads(raw)
                            last_cursor = obj.get("__CURSOR") or last_cursor
                            ident = obj.get("SYSLOG_IDENTIFIER") or obj.get("_COMM") or ""
                            msg = obj.get("MESSAGE") or ""
                            if msg:
                                lines.append(f"{ident}: {msg}" if ident else str(msg))
                        except json.JSONDecodeError:
                            continue
                    if truncated and raw_lines:
                        latest = _get_latest_journal_cursor()
                        if latest:
                            last_cursor = latest
                        events.append({
                            "rule_id": "AGENT-801",
                            "ts": int(time.time()),
                            "severity": "medium",
                            "category": "system",
                            "title": "journald 鉴权日志洪峰熔断",
                            "summary": f"单轮日志超过 {max_lines} 行，已快进游标保护宿主性能",
                            "src_ip": "",
                            "target": "journald",
                            "count": 1,
                            "raw": {"limit": max_lines},
                        })
                    if last_cursor:
                        state.data["journal_auth_cursor"] = last_cursor
                    events.extend(parse_ssh_auth_lines(lines))
                    return events
            except Exception:
                pass

    # Fallback to /var/log/auth.log
    lines, truncated = read_incremental_lines("/var/log/auth.log", state, max_lines)
    if truncated:
        events.append({
            "rule_id": "AGENT-801",
            "ts": int(time.time()),
            "severity": "medium",
            "category": "system",
            "title": "auth.log 日志洪峰熔断",
            "summary": f"/var/log/auth.log 单轮超过 {max_lines} 行，已快进保护宿主性能",
            "src_ip": "",
            "target": "/var/log/auth.log",
            "count": 1,
            "raw": {"limit": max_lines},
        })
    events.extend(parse_ssh_auth_lines(lines))
    return events


DEFAULT_FIM_PATTERNS = (
    "/etc/passwd",
    "/etc/group",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/sudoers.d/*",
    "/etc/ssh/sshd_config",
    "/etc/ssh/sshd_config.d/*.conf",
    "/root/.ssh/authorized_keys",
    "/home/*/.ssh/authorized_keys",
    "/etc/crontab",
    "/etc/cron.d/*",
    "/var/spool/cron/crontabs/*",
    "/etc/systemd/system/*.service",
    "/etc/rc.local",
)


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def collect_fim(
    state: StateStore,
    patterns: Iterable[str] = DEFAULT_FIM_PATTERNS,
) -> List[Dict[str, Any]]:
    """Fast stat-first FIM check. Never reads or leaks sensitive file contents."""
    ts = int(time.time())
    baseline: Dict[str, Dict[str, Any]] = state.data.setdefault("fim", {})
    is_initial = len(baseline) == 0

    current_paths: Set[str] = set()
    for pat in patterns:
        for p in glob.glob(pat):
            if os.path.isfile(p):
                current_paths.add(p)

    events: List[Dict[str, Any]] = []
    new_baseline: Dict[str, Dict[str, Any]] = {}

    for path in sorted(current_paths):
        try:
            st = os.stat(path)
        except OSError:
            continue
        mtime_ns = int(st.st_mtime_ns)
        size = int(st.st_size)
        mode = oct(st.st_mode & 0o777)
        prev = baseline.get(path)

        # Fast-path: if mtime & size unchanged, skip hashing
        if prev and prev.get("mtime_ns") == mtime_ns and prev.get("size") == size:
            file_hash = prev.get("sha256", "")
            if prev.get("mode") != mode and not is_initial:
                events.append({
                    "rule_id": "FIM-201",
                    "ts": ts,
                    "severity": "high",
                    "category": "fim",
                    "title": f"关键文件权限变更: {path}",
                    "summary": f"权限从 {prev.get('mode')} 变更为 {mode}",
                    "src_ip": "",
                    "target": path,
                    "count": 1,
                    "raw": {"path": path, "change": "chmod", "old_mode": prev.get("mode"), "new_mode": mode},
                })
        else:
            try:
                file_hash = _sha256_file(path)
            except OSError:
                continue
            if not is_initial:
                if prev is None:
                    events.append({
                        "rule_id": "FIM-201",
                        "ts": ts,
                        "severity": "high",
                        "category": "fim",
                        "title": f"新增关键持久化/配置文件: {path}",
                        "summary": f"检测到新文件 {path} (mode={mode}, size={size})",
                        "src_ip": "",
                        "target": path,
                        "count": 1,
                        "raw": {"path": path, "change": "created", "sha256": file_hash[:16], "mode": mode},
                    })
                elif prev.get("sha256") != file_hash:
                    events.append({
                        "rule_id": "FIM-201",
                        "ts": ts,
                        "severity": "high",
                        "category": "fim",
                        "title": f"关键文件被修改: {path}",
                        "summary": f"文件 {path} 校验和已变化 ({prev.get('sha256', '')[:12]} -> {file_hash[:12]})",
                        "src_ip": "",
                        "target": path,
                        "count": 1,
                        "raw": {
                            "path": path,
                            "change": "modified",
                            "old_sha256": prev.get("sha256", "")[:16],
                            "new_sha256": file_hash[:16],
                            "mode": mode,
                        },
                    })

        new_baseline[path] = {
            "mtime_ns": mtime_ns,
            "size": size,
            "mode": mode,
            "sha256": file_hash,
        }

    if not is_initial:
        for old_path in sorted(set(baseline.keys()) - set(new_baseline.keys())):
            events.append({
                "rule_id": "FIM-201",
                "ts": ts,
                "severity": "high",
                "category": "fim",
                "title": f"关键文件被删除: {old_path}",
                "summary": f"受监控文件 {old_path} 已不存在",
                "src_ip": "",
                "target": old_path,
                "count": 1,
                "raw": {"path": old_path, "change": "deleted"},
            })

    state.data["fim"] = new_baseline
    return events


def parse_ss_output(
    ss_stdout: str,
    watch_services: Tuple[str, ...],
    watch_ports: Tuple[int, ...],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Parse `ss -tunap` stdout into (listening_ports, outbound_conns, service_clients)."""
    listening: List[Dict[str, Any]] = []
    outbound: List[Dict[str, Any]] = []
    client_counter: Dict[Tuple[str, int, str], int] = Counter()
    watched_listen_ports: Set[int] = set(watch_ports)
    parsed_rows: List[Tuple[str, str, str, int, str, int, str, str]] = []

    for line in ss_stdout.splitlines():
        m = RE_SS_LINE.match(line.strip())
        if not m:
            continue
        proto, st, local_ep, peer_ep, proc_name, pid = m.groups()
        l_host, l_port = parse_host_port(local_ep)
        p_host, p_port = parse_host_port(peer_ep)
        proc_lower = (proc_name or "").lower()
        parsed_rows.append((proto, st, l_host, l_port, p_host, p_port, proc_name or "", proc_lower))

        if st == "LISTEN":
            listening.append({
                "proto": proto,
                "host": l_host,
                "port": l_port,
                "process": proc_name or "",
                "pid": int(pid) if pid else 0,
            })
            if proc_lower in watch_services and l_port > 0:
                watched_listen_ports.add(l_port)

    for proto, st, _l_host, l_port, p_host, p_port, proc_name, _proc_lower in parsed_rows:
        if st != "ESTAB":
            continue
        is_inbound_watched = l_port in watched_listen_ports
        if is_inbound_watched and p_host and not is_private_ip(p_host):
            svc_label = proc_name or f"port-{l_port}"
            client_counter[(svc_label, l_port, p_host)] += 1
        elif p_host and not is_private_ip(p_host):
            outbound.append({
                "proto": proto,
                "local_port": l_port,
                "remote_ip": p_host,
                "remote_port": p_port,
                "process": proc_name,
            })

    service_clients = [
        {"service": svc, "port": port, "ip": ip, "connections": cnt}
        for (svc, port, ip), cnt in sorted(client_counter.items(), key=lambda kv: -kv[1])
    ]
    return listening, outbound, service_clients


SYSTEM_BIN_PREFIXES = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/lib/")


def scan_proc_anomalies(
    proc_root: str = "/proc",
    system_prefixes: Tuple[str, ...] = SYSTEM_BIN_PREFIXES,
) -> List[Dict[str, Any]]:
    """Scan /proc for executables running from /tmp|/dev/shm|(deleted) or suspicious cmdlines."""
    ts = int(time.time())
    events: List[Dict[str, Any]] = []
    if not os.path.isdir(proc_root):
        return events

    for entry in os.listdir(proc_root):
        if not entry.isdigit():
            continue
        pid_dir = os.path.join(proc_root, entry)
        exe_path = ""
        cmdline = ""
        try:
            exe_link = os.path.join(pid_dir, "exe")
            if os.path.islink(exe_link):
                exe_path = os.readlink(exe_link)
            with open(os.path.join(pid_dir, "cmdline"), "rb") as fh:
                cmdline = fh.read().replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        except OSError:
            continue

        is_tmp_exec = bool(exe_path and exe_path.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")))
        is_deleted = bool(exe_path and exe_path.endswith(" (deleted)"))
        if is_deleted and not is_tmp_exec:
            orig_path = exe_path[:-10]
            # Skip normal apt/dpkg system upgrades where the upgraded binary exists at the same path
            if orig_path.startswith(system_prefixes) and os.path.exists(orig_path):
                is_deleted = False

        if is_tmp_exec or is_deleted:
            events.append({
                "rule_id": "PROC-301",
                "ts": ts,
                "severity": "critical",
                "category": "process",
                "title": f"可疑路径或已删除进程 (PID {entry})",
                "summary": f"exe={exe_path} | cmd={cmdline[:160]}",
                "src_ip": "",
                "target": exe_path,
                "count": 1,
                "raw": {"pid": int(entry), "exe": exe_path, "cmdline": cmdline[:400]},
            })
            continue

        if cmdline:
            for pat in SUSPICIOUS_CMD_PATTERNS:
                if pat.search(cmdline):
                    events.append({
                        "rule_id": "PROC-302",
                        "ts": ts,
                        "severity": "critical",
                        "category": "process",
                        "title": f"高危命令行特征 (PID {entry})",
                        "summary": cmdline[:220],
                        "src_ip": "",
                        "target": exe_path or f"pid:{entry}",
                        "count": 1,
                        "raw": {"pid": int(entry), "exe": exe_path, "cmdline": cmdline[:400]},
                    })
                    break

    return events


def collect_network_and_services(
    state: StateStore,
    config: AgentConfig,
    ss_stdout: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Collect listening ports, watched service visitors, and SVC-501 / NET-303 events."""
    ts = int(time.time())
    if ss_stdout is None:
        if not shutil.which("ss"):
            return [], [], []
        try:
            proc = subprocess.run(["ss", "-tunap"], capture_output=True, text=True, timeout=5, check=False)
            ss_stdout = proc.stdout if proc.returncode == 0 else ""
        except Exception:
            return [], [], []

    listening, _outbound, service_clients = parse_ss_output(
        ss_stdout, config.watch_services, config.watch_ports
    )
    events: List[Dict[str, Any]] = []

    # Detect new listening ports after initial baseline
    prev_ports = set(tuple(p) for p in state.data.get("ports", []))
    cur_ports = set((p["proto"], p["port"], p["process"]) for p in listening)
    if prev_ports:
        for proto, port, proc_name in sorted(cur_ports - prev_ports):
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

    # Detect new client IPs connecting to watched services (xray/sing-box/v2ray)
    svc_seen: Dict[str, int] = state.data.setdefault("svc_seen", {})
    # Prune stale cooldown entries
    svc_seen = {ip: t for ip, t in svc_seen.items() if (ts - int(t)) < SVC_COOLDOWN_SECONDS}
    for sc in service_clients:
        ip = sc["ip"]
        if ip not in svc_seen:
            events.append({
                "rule_id": "SVC-501",
                "ts": ts,
                "severity": "info",
                "category": "service",
                "title": f"新客户端连接 {sc['service']}:{sc['port']}",
                "summary": f"公网 IP {ip} 建立连接（当前 {sc['connections']} 条）",
                "src_ip": ip,
                "target": f"{sc['service']}:{sc['port']}",
                "count": sc["connections"],
                "raw": sc,
            })
        svc_seen[ip] = ts
    state.data["svc_seen"] = svc_seen

    return events, listening, service_clients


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


def collect_firewall(state: StateStore, max_lines: int) -> Tuple[List[Dict[str, Any]], bool]:
    events: List[Dict[str, Any]] = []
    active = False
    for path in ("/var/log/fail2ban.log", "/var/log/ufw.log", "/var/log/kern.log"):
        if os.path.exists(path):
            active = True
            lines, _ = read_incremental_lines(path, state, max_lines)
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
                remote = str(req.get("remote_ip") or req.get("client_ip") or "")
                src_ip, _ = parse_host_port(remote) if ":" in remote and not remote.count(":") > 1 else (remote, 0)
                uri = str(req.get("uri") or "")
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
            b = sqli_agg.setdefault(src_ip, {"count": 0, "uris": []})
            b["count"] += 1
            if len(b["uris"]) < 5:
                b["uris"].append(uri[:120])
        elif any(pat in uri_lower for pat in WEB_SENSITIVE_PATHS):
            b = sensitive_agg.setdefault(src_ip, {"count": 0, "uris": []})
            b["count"] += 1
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
            "raw": {"uris": info["uris"]},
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
            "raw": {"uris": info["uris"]},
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


def collect_web(state: StateStore, config: AgentConfig) -> Tuple[List[Dict[str, Any]], bool]:
    logs = discover_web_logs(config.web_logs)
    if not logs:
        return [], False
    events: List[Dict[str, Any]] = []
    for path in logs:
        lines, truncated = read_incremental_lines(path, state, config.max_lines_per_tick)
        if truncated:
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
        events.extend(parse_web_lines(lines))
    return events, True


def collect_docker(state: StateStore) -> Tuple[List[Dict[str, Any]], bool, List[Tuple[str, str]], List[str]]:
    """Collect Docker container lifecycle & privilege events, FRP containers, and active DOCK-501 targets."""
    if not shutil.which("docker"):
        return [], False, [], []
    try:
        ps = subprocess.run(
            ["docker", "ps", "-a", "--format", "{{.ID}}|{{.Names}}|{{.State}}|{{.Status}}|{{.Image}}"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        if ps.returncode != 0:
            return [], False, [], []
    except Exception:
        return [], False, [], []

    ts = int(time.time())
    prev_snap: Dict[str, str] = state.data.setdefault("docker", {})
    is_initial = len(prev_snap) == 0
    cur_snap: Dict[str, str] = {}
    events: List[Dict[str, Any]] = []
    frp_containers: List[Tuple[str, str]] = []

    running_ids: List[str] = []
    for line in ps.stdout.splitlines():
        parts = line.split("|", 4)
        if len(parts) < 4:
            continue
        cid, name, cstate, cstatus = parts[0], parts[1], parts[2], parts[3]
        image = parts[4] if len(parts) > 4 else ""
        cur_snap[cid] = cstate
        if cstate == "running":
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
            elif old_state == "running" and cstate == "exited" and "Exited (0)" not in cstatus:
                events.append({
                    "rule_id": "DOCK-502",
                    "ts": ts,
                    "severity": "medium",
                    "category": "docker",
                    "title": f"容器异常退出: {name}",
                    "summary": f"容器 {name} 非正常退出 ({cstatus})",
                    "src_ip": "",
                    "target": name,
                    "count": 1,
                    "raw": {"id": cid, "name": name, "status": cstatus},
                })

    # Inspect running containers for privileged mode or host root mount
    active_dock501_targets: List[str] = []
    if running_ids:
        try:
            insp = subprocess.run(
                ["docker", "inspect", *running_ids[:40]],
                capture_output=True, text=True, timeout=5, check=False,
            )
            if insp.returncode == 0:
                items = json.loads(insp.stdout)
                for obj in items:
                    cid = str(obj.get("Id", ""))[:12]
                    name = str(obj.get("Name", "")).lstrip("/")
                    priv = bool((obj.get("HostConfig") or {}).get("Privileged"))
                    mounts = obj.get("Mounts") or []
                    root_mount = any(m.get("Source") == "/" for m in mounts if isinstance(m, dict))
                    if priv or root_mount:
                        active_dock501_targets.append(name)
                    if (priv or root_mount) and (not is_initial or prev_snap.get(f"risk:{cid}") != "1"):
                        cur_snap[f"risk:{cid}"] = "1"
                        events.append({
                            "rule_id": "DOCK-501",
                            "ts": ts,
                            "severity": "critical",
                            "category": "docker",
                            "title": f"高危特权或根挂载容器: {name}",
                            "summary": f"Privileged={priv}, HostRootMount={root_mount}",
                            "src_ip": "",
                            "target": name,
                            "count": 1,
                            "raw": {"id": cid, "name": name, "privileged": priv, "root_mount": root_mount},
                        })
        except Exception:
            pass

    state.data["docker"] = cur_snap
    return events, True, frp_containers, sorted(set(active_dock501_targets))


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
    return sorted(units)


def discover_frp_logs(custom_paths: Tuple[str, ...]) -> List[str]:
    candidates: Set[str] = set()
    for pat in ("/var/log/frp/*.log", "/var/log/frps*.log", "/var/log/frpc*.log", *custom_paths):
        for p in glob.glob(pat):
            if os.path.isfile(p):
                candidates.add(p)
    return sorted(candidates)


def collect_frp(
    state: StateStore,
    config: AgentConfig,
    docker_frp_containers: Optional[List[Tuple[str, str]]] = None,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Auto-discover and tail frps/frpc from systemd journald, log files, or Docker containers."""
    events: List[Dict[str, Any]] = []
    roles_found: Set[str] = set()

    # 1. Systemd journald (only spawns journalctl if unit file actually exists)
    units = discover_frp_systemd_units()
    if units and shutil.which("journalctl"):
        for unit in units:
            role = "frps" if "frps" in unit.lower() else ("frpc" if "frpc" in unit.lower() else "frp")
            roles_found.add(role)
            cur_key = f"journal_frp_{unit}_cursor"
            cursor = state.data.get(cur_key)
            if not cursor:
                init_cursor = _get_latest_journal_cursor()
                if init_cursor:
                    state.data[cur_key] = init_cursor
                continue
            cmd = ["journalctl", "-u", unit, "-o", "json", "--no-pager", "--after-cursor", cursor]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
                if proc.returncode == 0:
                    lines: List[str] = []
                    last_cursor = cursor
                    raw_lines = proc.stdout.splitlines()
                    for raw in raw_lines[:config.max_lines_per_tick]:
                        if raw.startswith("-- cursor: "):
                            last_cursor = raw.split("-- cursor: ", 1)[1].strip()
                            continue
                        if not raw.strip().startswith("{"):
                            continue
                        try:
                            obj = json.loads(raw)
                            last_cursor = obj.get("__CURSOR") or last_cursor
                            msg = obj.get("MESSAGE") or ""
                            if msg:
                                lines.append(str(msg))
                        except json.JSONDecodeError:
                            continue
                    if last_cursor:
                        state.data[cur_key] = last_cursor
                    events.extend(parse_frp_lines(lines, role=role))
            except Exception:
                pass

    # 2. Log files
    for path in discover_frp_logs(config.frp_logs):
        base = os.path.basename(path).lower()
        role = "frps" if "frps" in base else ("frpc" if "frpc" in base else "frp")
        roles_found.add(role)
        lines, _ = read_incremental_lines(path, state, config.max_lines_per_tick)
        events.extend(parse_frp_lines(lines, role=role))

    # 3. Docker containers running frps / frpc
    if docker_frp_containers:
        now = int(time.time())
        docker_since: Dict[str, int] = state.data.setdefault("frp_docker_since", {})
        for cid, role in docker_frp_containers:
            roles_found.add(role)
            last_ts = docker_since.get(cid)
            if last_ts is None:
                docker_since[cid] = now
                continue
            try:
                proc = subprocess.run(
                    ["docker", "logs", "--since", str(last_ts), cid],
                    capture_output=True, text=True, timeout=5, check=False,
                )
                if proc.returncode == 0:
                    combined_lines = (proc.stdout + "\n" + proc.stderr).splitlines()[:config.max_lines_per_tick]
                    events.extend(parse_frp_lines(combined_lines, role=role, now=now))
                    docker_since[cid] = now
            except Exception:
                pass

    return events, sorted(roles_found)


# --- Host Metrics & Offline Queue ---


def collect_host_metrics() -> Tuple[str, Dict[str, Any]]:
    """Collect OS name and lightweight CPU/mem/disk metrics from /proc & statvfs."""
    os_info = "Linux"
    if os.path.exists("/etc/os-release"):
        try:
            with open("/etc/os-release", "r", encoding="utf-8") as fh:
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
    if not devs:
        return ""
    pref = preferred.strip()
    if pref and pref in devs:
        return pref

    if os.path.exists(route_path):
        default_candidates: List[str] = []
        try:
            with open(route_path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
            for line in lines[1:]:
                cols = line.split()
                if len(cols) < 4:
                    continue
                iface, dest, _, flags_hex = cols[0], cols[1], cols[2], cols[3]
                if dest != "00000000":
                    continue
                try:
                    if (int(flags_hex, 16) & 0x1) == 0:
                        continue
                except ValueError:
                    continue
                if iface in devs and iface not in default_candidates:
                    default_candidates.append(iface)
        except OSError:
            default_candidates = []
        for iface in default_candidates:
            if not is_virtual_iface(iface):
                return iface
        if default_candidates:
            return default_candidates[0]

    # Fallback for IPv6-only hosts without IPv4 default route
    non_virtual = [(iface, rx + tx) for iface, (rx, tx) in devs.items() if not is_virtual_iface(iface)]
    if non_virtual:
        non_virtual.sort(key=lambda item: (-item[1], item[0]))
        return non_virtual[0][0]
    non_lo = [(iface, rx + tx) for iface, (rx, tx) in devs.items() if iface != "lo"]
    if non_lo:
        non_lo.sort(key=lambda item: (-item[1], item[0]))
        return non_lo[0][0]
    return ""


class OfflineQueue:
    """5MB-capped JSONL queue for buffering events when Hub is unreachable."""

    def __init__(self, state_dir: str, max_bytes: int = MAX_QUEUE_BYTES) -> None:
        self.path = os.path.join(state_dir, "queue.jsonl")
        self.max_bytes = max_bytes

    def append_events(self, events: List[Dict[str, Any]]) -> None:
        if not events:
            return
        with open(self.path, "a", encoding="utf-8") as fh:
            for ev in events:
                fh.write(json.dumps(ev, ensure_ascii=False) + "\n")
        self._enforce_cap()

    def _enforce_cap(self) -> None:
        if not os.path.exists(self.path):
            return
        size = os.path.getsize(self.path)
        if size <= self.max_bytes:
            return
        with open(self.path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
        # Drop oldest lines until under cap
        kept: List[str] = []
        running = 0
        for line in reversed(lines):
            b = len(line.encode("utf-8"))
            if running + b > self.max_bytes:
                break
            kept.append(line)
            running += b
        kept.reverse()
        tmp = f"{self.path}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.writelines(kept)
        os.replace(tmp, self.path)

    def drain(self, limit: int = 200) -> List[Dict[str, Any]]:
        if not os.path.exists(self.path):
            return []
        with open(self.path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
        if not lines:
            return []
        batch: List[Dict[str, Any]] = []
        for raw in lines[:limit]:
            try:
                batch.append(json.loads(raw))
            except json.JSONDecodeError:
                continue
        remaining = lines[limit:]
        if remaining:
            tmp = f"{self.path}.tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.writelines(remaining)
            os.replace(tmp, self.path)
        else:
            os.remove(self.path)
        return batch


def post_ingest(
    config: AgentConfig,
    payload: Dict[str, Any],
    sender: Optional[Callable[[str, bytes, Dict[str, str], Optional[ssl.SSLContext]], int]] = None,
) -> bool:
    url = f"{config.hub_url}/api/v1/ingest"
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {config.token}",
        "User-Agent": "SecWatch-Agent/1.0",
    }
    ctx = ssl._create_unverified_context() if config.insecure_tls else None

    if sender is not None:
        return 200 <= sender(url, data, headers, ctx) < 300

    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=8, context=ctx) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False


class SecWatchAgent:
    """Orchestrates incremental log tailing, periodic scans, and dual-channel delivery."""

    def __init__(self, config: AgentConfig) -> None:
        self.config = config
        self.state = StateStore(config.state_dir)
        self.queue = OfflineQueue(config.state_dir)
        self._last_scan = 0.0
        self._listening_ports: List[Dict[str, Any]] = []
        self._service_clients: List[Dict[str, Any]] = []
        self._docker_frp_containers: List[Tuple[str, str]] = []
        self._scan_tags: List[str] = []
        self._active_findings: Optional[Dict[str, List[str]]] = None
        self._active_collectors: List[str] = ["ssh", "fim", "proc"]
        self._last_net_sample: Optional[Tuple[float, str, int, int]] = None

    def _collect_net_metrics(self, now_mono: float) -> Dict[str, Any]:
        iface = detect_primary_interface(self.config.net_iface)
        if not iface:
            return {}
        devs = read_proc_net_dev()
        pair = devs.get(iface)
        if not pair:
            return {}
        curr_rx, curr_tx = pair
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
        return {
            "net_iface": iface,
            "net_rx_bytes": curr_rx,
            "net_tx_bytes": curr_tx,
            "net_rx_bps": rx_bps,
            "net_tx_bps": tx_bps,
        }

    def run_tick(self, now_mono: Optional[float] = None) -> None:
        now = now_mono if now_mono is not None else time.monotonic()
        events: List[Dict[str, Any]] = []
        collectors: List[str] = ["ssh", "fim", "proc"]

        # 1. Incremental log collectors (every heartbeat)
        events.extend(collect_ssh_auth(self.state, self.config.max_lines_per_tick))
        fw_events, fw_active = collect_firewall(self.state, self.config.max_lines_per_tick)
        events.extend(fw_events)
        if fw_active:
            collectors.append("firewall")

        web_events, web_active = collect_web(self.state, self.config)
        events.extend(web_events)
        if web_active:
            collectors.append("web")

        # 2. Periodic state scans (FIM, /proc, ss, docker)
        if (now - self._last_scan) >= self.config.scan_interval or self._last_scan == 0.0:
            self._last_scan = now
            scan_tags: List[str] = []
            events.extend(collect_fim(self.state))
            proc_events = scan_proc_anomalies()
            events.extend(proc_events)
            net_events, listening, svc_clients = collect_network_and_services(self.state, self.config)
            events.extend(net_events)
            self._listening_ports = listening
            self._service_clients = svc_clients
            for lp in listening:
                pname = str(lp.get("process") or "").lower()
                if pname in self.config.watch_services and pname not in scan_tags:
                    scan_tags.append(pname)
            if svc_clients and "service" not in scan_tags:
                scan_tags.append("service")

            dock_events, dock_active, frp_containers, active_dock501 = collect_docker(self.state)
            events.extend(dock_events)
            self._docker_frp_containers = frp_containers
            if dock_active and "docker" not in scan_tags:
                scan_tags.append("docker")
            self._scan_tags = scan_tags
            self._active_findings = {
                "PROC-301": sorted({e["target"] for e in proc_events if e["rule_id"] == "PROC-301" and e.get("target")}),
                "PROC-302": sorted({e["target"] for e in proc_events if e["rule_id"] == "PROC-302" and e.get("target")}),
                "DOCK-501": active_dock501,
            }

        frp_events, frp_roles = collect_frp(self.state, self.config, self._docker_frp_containers)
        events.extend(frp_events)

        for tag in [*self._scan_tags, *frp_roles]:
            if tag not in collectors:
                collectors.append(tag)

        self._active_collectors = collectors
        self.state.save()

        # Drain buffered queue first if any
        queued = self.queue.drain(limit=200)
        combined = queued + events

        os_info, metrics = collect_host_metrics()
        metrics.update(self._collect_net_metrics(now))
        payload: Dict[str, Any] = {
            "node_name": self.config.node_name,
            "agent_version": AGENT_VERSION,
            "os_info": os_info,
            "metrics": metrics,
            "collectors": self._active_collectors,
            "listening_ports": self._listening_ports,
            "service_clients": self._service_clients,
            "events": combined,
        }
        if self._active_findings is not None:
            payload["active_findings"] = self._active_findings

        if not self.config.hub_url or not self.config.token:
            self.queue.append_events(combined)
            return

        if not post_ingest(self.config, payload):
            self.queue.append_events(combined)

    def run_forever(self) -> None:
        while True:
            try:
                self.run_tick()
            except Exception as exc:
                print(f"[SecWatch Agent] tick error: {exc}", file=sys.stderr, flush=True)
            if self.config.once:
                break
            time.sleep(self.config.heartbeat_interval)


def main() -> None:
    cfg = AgentConfig.from_env()
    if not cfg.hub_url or not cfg.token:
        print("Error: SECWATCH_HUB_URL and SECWATCH_TOKEN must be set.", file=sys.stderr)
        sys.exit(2)
    agent = SecWatchAgent(cfg)
    try:
        agent.run_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
