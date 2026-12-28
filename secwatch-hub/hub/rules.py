"""Rule catalog, whitelist matching, and read-only remediation command builder."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
import re
import shlex
import time
from typing import Any, Dict, List, Optional, Tuple

from hub.collector_health import LOG_SOURCES
from hub.plain_text import cross_node_attack


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    name: str
    default_severity: str
    category: str
    description: str


RULE_CATALOG: Dict[str, RuleMeta] = {
    "SSH-101": RuleMeta("SSH-101", "SSH 认证异常", "medium", "ssh", "SSH 密码或公钥认证失败、无效用户探测或认证阶段断开"),
    "SSH-102": RuleMeta("SSH-102", "SSH 登录成功", "high", "ssh", "捕获到新的 SSH 会话登录成功（含认证方式或公钥指纹）"),
    "PRIV-103": RuleMeta("PRIV-103", "特权提升行为", "high", "privilege", "检测到 sudo / su 提权执行或提权失败"),
    "ACCT-104": RuleMeta("ACCT-104", "账号或密码变更", "high", "privilege", "检测到 useradd/usermod/userdel/passwd/groupadd 等账号变更"),
    "FIM-201": RuleMeta("FIM-201", "关键文件防篡改告警", "high", "fim", "关键系统配置、authorized_keys、定时任务或 systemd 单元发生新增/修改/删除"),
    "PROC-301": RuleMeta("PROC-301", "可疑目录或已删除进程", "critical", "process", "进程从 /tmp、/var/tmp、/dev/shm 或 (deleted) 可执行路径运行"),
    "PROC-302": RuleMeta("PROC-302", "高危命令行特征", "critical", "process", "检测到疑似反弹 Shell、挖矿或管道下载执行等高危命令行"),
    "NET-303": RuleMeta("NET-303", "新增监听端口", "medium", "network", "检测到新增监听端口"),
    "NET-304": RuleMeta("NET-304", "关键监听端口丢失", "high", "network", "用户声明的关键监听端口连续两次扫描缺失，服务可能已停止监听"),
    "NET-305": RuleMeta("NET-305", "关键监听端口恢复", "info", "network", "此前丢失的关键监听端口已恢复监听"),
    "FW-401": RuleMeta("FW-401", "Fail2ban 封禁/解封", "medium", "firewall", "Fail2ban 触发封禁或解封动作"),
    "FW-402": RuleMeta("FW-402", "防火墙高频拦截", "medium", "firewall", "UFW / nftables / iptables 短时间高频拦截，疑似端口扫描"),
    "WEB-401": RuleMeta("WEB-401", "Web 敏感路径探测", "medium", "web", "Caddy / Nginx 捕获对 .env、.git、wp-login、phpmyadmin 等敏感路径扫描"),
    "WEB-402": RuleMeta("WEB-402", "Web 注入或路径穿越", "high", "web", "Caddy / Nginx 捕获 SQL 注入、JNDI、XSS 或路径穿越载荷"),
    "WEB-403": RuleMeta("WEB-403", "Web 高频异常状态码", "medium", "web", "单 IP 短时间触发大量 401/403/404 响应"),
    "DOCK-501": RuleMeta("DOCK-501", "高危 Docker 容器", "critical", "docker", "检测到特权容器（Privileged）或挂载宿主机根目录的容器"),
    "DOCK-502": RuleMeta("DOCK-502", "Docker 容器状态变动", "medium", "docker", "检测到新容器启动或容器异常退出（非 0 / OOMKilled）"),
    "SVC-501": RuleMeta("SVC-501", "受控服务持续连接", "info", "service", "公网 IP 在连续扫描中持续连接 Xray / sing-box / v2ray 等受监控服务（仅表示 TCP 持续存活，是否通过代理鉴权需结合服务日志核实）"),
    "FRP-601": RuleMeta("FRP-601", "frps 鉴权或 Token 失败", "high", "frp", "frps 服务端拦截到 Token 不匹配或客户端鉴权失败"),
    "FRP-602": RuleMeta("FRP-602", "FRP 登录或隧道上线", "info", "frp", "frps/frpc 客户端登录成功或新建隧道上线记录"),
    "FRP-603": RuleMeta("FRP-603", "frpc 登录或隧道异常", "high", "frp", "frpc 客户端连接服务端失败或隧道启动异常"),
    "TRAF-701": RuleMeta("TRAF-701", "月流量配额预警", "high", "network", "节点当前计费周期已用流量达到或超过设定配额阈值（85% / 95% / 100%）"),
    "TRAF-702": RuleMeta("TRAF-702", "单日流量超限预警", "high", "network", "节点当日主网卡双向总流量超过设定单日阈值（默认 100 GB）"),
    "AGENT-801": RuleMeta("AGENT-801", "日志采集缺口", "medium", "system", "日志读取达到上限或日志游标恢复，部分记录可能缺失"),
    "AGENT-802": RuleMeta("AGENT-802", "监控采集失效", "high", "system", "采集器持续 10 分钟异常，对应的安全事件可能漏报"),
    "AGENT-803": RuleMeta("AGENT-803", "监控状态文件损坏", "high", "system", "Agent 状态文件损坏并重建，文件、端口等监控基线已重置，此前的变更可能漏报"),
    "RES-711": RuleMeta("RES-711", "磁盘空间不足", "high", "system", "根分区使用率持续达到阈值"),
    "RES-712": RuleMeta("RES-712", "内存不足", "high", "system", "内存使用率持续达到阈值"),
    "RES-713": RuleMeta("RES-713", "系统负载过高", "high", "system", "1 分钟平均负载持续达到 CPU 核心数对应的阈值"),
    "RES-714": RuleMeta("RES-714", "存储阵列异常", "critical", "system", "RAID、ZFS 或 Btrfs 阵列降级、失效或出现读写错误"),
    "RES-715": RuleMeta("RES-715", "硬盘健康异常", "high", "system", "硬盘自检未通过，或出现坏扇区、寿命将尽、温度过高"),
    "HUB-900": RuleMeta("HUB-900", "看板管理员登录", "high", "hub", "监控看板管理员登录记录（陌生新 IP 登录将触发高危告警）"),
    "HUB-901": RuleMeta("HUB-901", "看板登录爆破锁定", "high", "hub", "监控来源 IP、账号或全局验证失败达到限制"),
    "NODE-902": RuleMeta("NODE-902", "节点失联或恢复", "high", "hub", "Agent 服务端心跳过期失联或恢复上线"),
}

VALID_SEVERITIES = {"critical", "high", "medium", "info"}
VALID_STATUSES = {"open", "resolved", "ignored"}
AUTO_RESOLVED_PERIMETER_RULES = frozenset({"SSH-101", "FW-401", "FW-402", "WEB-401", "WEB-403"})

# The Hub tracks these from start to recovery and sends paired notifications.
NODE_STATE_RULES = frozenset({"NODE-902", "AGENT-802", "RES-711", "RES-712", "RES-713", "RES-714", "RES-715"})
HUB_ONLY_RULES = NODE_STATE_RULES | {"HUB-900", "HUB-901", "TRAF-701", "TRAF-702"}
TARGET_GONE_HINT = "（最新扫描目标已消失，请复核）"


def _web_codes(raw):
    codes = [raw.get(key) for key in ("status", "status_code", "http_status", "http_status_code")]
    for key in ("statuses", "status_codes", "status_counts", "http_statuses", "http_status_codes"):
        value = raw.get(key)
        if isinstance(value, (list, dict)):
            codes.extend(value)
    return codes


def web_probe_succeeded(raw: Any) -> bool:
    if not isinstance(raw, dict):
        return False
    if raw.get("has_success") is True:
        return True
    return any(
        (type(code) is int and 200 <= code < 400)
        or (isinstance(code, str) and re.fullmatch(r"[23][0-9]{2}", code))
        for code in _web_codes(raw)
    )

MAX_SAFE_INTEGER = 2**53 - 1
MAX_EVENT_COUNT = 1_000_000
MAX_EVENT_RAW_BYTES = 8 * 1024


def parse_ip(value: Any) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    if not isinstance(value, str) or len(value) > 64 or "%" in value:
        return None
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def is_safe_number(value: Any) -> bool:
    return type(value) in (int, float) and -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER


def is_valid_metric(key: str, value: Any) -> bool:
    if key == "net_iface":
        return isinstance(value, str)
    if key == "net_boot_id":
        return isinstance(value, str) and len(value) <= 36
    if key in ("net_rx_bytes", "net_tx_bytes", "net_rx_peak_bps", "net_tx_peak_bps"):
        return type(value) is int and 0 <= value <= MAX_SAFE_INTEGER
    return is_safe_number(value)


RAID_KINDS = ("md", "zfs", "btrfs", "lvm", "card")
RAID_STATES = ("ok", "degraded", "failed", "rebuilding", "errors", "unknown", "unsupported")


def normalize_raid(value: Any) -> Optional[List[Dict[str, Any]]]:
    """Return the reported arrays with known fields only, or None when the report is unusable."""
    if not isinstance(value, list) or len(value) > 32:
        return None
    result: List[Dict[str, Any]] = []
    seen = set()
    for item in value:
        if not isinstance(item, dict) or item.get("kind") not in RAID_KINDS or item.get("state") not in RAID_STATES:
            return None
        name, level = item.get("name"), item.get("level", "")
        if not isinstance(name, str) or not name.strip() or not isinstance(level, str):
            return None
        clean = {"kind": item["kind"], "name": " ".join(name.split())[:64], "state": item["state"],
                 "level": level if re.fullmatch(r"[a-z0-9]{0,16}", level) else ""}
        if (clean["kind"], clean["name"]) in seen:
            continue
        seen.add((clean["kind"], clean["name"]))
        for key in ("total", "active", "errors"):
            if type(item.get(key)) is int and 0 <= item[key] <= MAX_SAFE_INTEGER:
                clean[key] = item[key]
        progress = item.get("progress")
        if type(progress) in (int, float) and 0 <= progress <= 100:
            clean["progress"] = progress
        faulty = item.get("faulty")
        if isinstance(faulty, list):
            clean["faulty"] = [disk[:32] for disk in faulty[:16]
                               if isinstance(disk, str) and re.fullmatch(r"[\w.:!-]+", disk)]
        result.append(clean)
    return result


DISK_COUNTERS = ("size", "temp", "hours", "wear", "spare", "warning", "media_errors",
                 "reallocated", "pending", "uncorrectable", "crc")
DISK_HOT = {"hdd": 60, "nvme": 80}
DISK_WORN_PCT = 90


def disk_reasons(disk: Dict[str, Any]) -> List[str]:
    """Name what is wrong with one disk, worst first. An empty list means nothing was found."""
    warning = disk.get("warning", 0)
    reasons = []
    # An NVMe disk also fails its self-check for heat alone, which bit 1 reports.
    if (disk.get("passed") is False and not warning) or warning & ~0x02:
        reasons.append("self_check")
    if disk.get("failed"):
        reasons.append("attributes")
    # Remapped blocks are normal wear on an SSD, but not on a hard disk.
    if (disk.get("pending") or disk.get("uncorrectable") or disk.get("media_errors")
            or (disk.get("reallocated") and disk.get("type") != "ssd")):
        reasons.append("sectors")
    if disk.get("wear", 0) >= DISK_WORN_PCT:
        reasons.append("wear")
    if warning & 0x02 or disk.get("temp", 0) >= DISK_HOT.get(disk.get("type"), 70):
        reasons.append("hot")
    return reasons


def normalize_smart(value: Any) -> Optional[Dict[str, Any]]:
    """Return the disk health report with known fields and a verdict, or None when unusable."""
    if not isinstance(value, dict) or value.get("status") not in ("on", "old", "off", "waiting"):
        return None
    disks = value.get("disks")
    if not isinstance(disks, list) or len(disks) > 64:
        return None
    result: Dict[str, Dict[str, Any]] = {}
    for item in disks:
        if (not isinstance(item, dict) or not isinstance(item.get("id"), str)
                or not re.fullmatch(r"[\w.,:/-]{1,64}", item["id"])
                or not isinstance(item.get("name"), str) or not item["name"].strip()):
            return None
        clean: Dict[str, Any] = {"id": item["id"], "name": " ".join(item["name"].split())[:32]}
        for key, size in (("model", 64), ("tail", 4)):
            text = item.get(key)
            clean[key] = " ".join(text.split())[:size] if isinstance(text, str) else ""
        clean["type"] = item["type"] if item.get("type") in ("hdd", "ssd", "nvme") else ""
        for key in DISK_COUNTERS:
            if type(item.get(key)) is int and 0 <= item[key] <= MAX_SAFE_INTEGER:
                clean[key] = item[key]
        for key in ("passed", "asleep"):
            if type(item.get(key)) is bool:
                clean[key] = item[key]
        failed = item.get("failed")
        if isinstance(failed, list):
            clean["failed"] = [name for name in failed[:8]
                               if isinstance(name, str) and re.fullmatch(r"[\w./-]{1,40}", name)]
        clean["reasons"] = disk_reasons(clean)
        clean["state"] = ("failing" if "self_check" in clean["reasons"] else "warning" if clean["reasons"]
                          else "ok" if "passed" in clean else "unknown")
        result.setdefault(clean["id"], clean)
    return {"status": value["status"], "disks": list(result.values())}


def is_valid_service_client(client: Any) -> bool:
    if not isinstance(client, dict) or parse_ip(client.get("ip")) is None:
        return False
    port, connections = client.get("port"), client.get("connections")
    return (
        type(port) is int and 1 <= port <= 65535
        and type(connections) is int and 1 <= connections <= MAX_SAFE_INTEGER
        and isinstance(client.get("service", ""), str)
    )


def is_valid_listening_port(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    if not set(item.keys()) <= {"proto", "host", "port", "process", "pid"}:
        return False
    port = item.get("port")
    if type(port) is not int or not (0 <= port <= 65535):
        return False
    if "proto" in item and (item["proto"] not in ("tcp", "udp")):
        return False
    if "host" in item and (not isinstance(item["host"], str) or len(item["host"]) > 64):
        return False
    if "process" in item and (not isinstance(item["process"], str) or len(item["process"]) > 128):
        return False
    if "pid" in item and item["pid"] is not None:
        if type(item["pid"]) is not int or not (0 <= item["pid"] <= 4_194_304):
            return False
    return True


def list_rules_dict() -> List[Dict[str, str]]:
    """Return rule catalog entries as serializable list."""
    return [
        {
            "rule_id": meta.rule_id,
            "name": meta.name,
            "default_severity": meta.default_severity,
            "category": meta.category,
            "description": meta.description,
        }
        for meta in RULE_CATALOG.values()
    ]


def normalize_event(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize and validate an incoming event dict from an agent."""
    rule_id = str(raw.get("rule_id") or "").strip()[:32] or "SYS-000"
    meta = RULE_CATALOG.get(rule_id)

    severity = str(raw.get("severity") or (meta.default_severity if meta else "info")).strip().lower()
    if severity not in VALID_SEVERITIES:
        severity = meta.default_severity if meta else "info"

    category = str(raw.get("category") or (meta.category if meta else "system")).strip().lower()[:32]
    src_ip = parse_ip(raw.get("src_ip"))

    count = raw.get("count", 1)
    try:
        count = max(1, min(MAX_EVENT_COUNT, int(count)))
    except (TypeError, ValueError, OverflowError):
        count = 1

    ts = raw.get("ts")
    try:
        ts_val = max(0, int(ts)) if ts is not None else None
    except (TypeError, ValueError, OverflowError):
        ts_val = None

    detail = raw.get("raw")
    event_raw = detail if isinstance(detail, dict) else {"detail": detail}
    if len(json.dumps(event_raw, ensure_ascii=False).encode("utf-8")) > MAX_EVENT_RAW_BYTES:
        event_raw = {"truncated": True}

    return {
        "rule_id": rule_id,
        "severity": severity,
        "category": category or "system",
        "title": str(raw.get("title") or (meta.name if meta else rule_id)).strip()[:200],
        "summary": str(raw.get("summary") or "").strip()[:1000],
        "src_ip": str(src_ip) if src_ip else "",
        "target": str(raw.get("target") or "").strip()[:300],
        "count": count,
        "ts": ts_val,
        "raw": event_raw,
    }


def _ip_matches_rule(src_ip: str, rule_cidr: str) -> bool:
    if not rule_cidr:
        return True
    if not src_ip:
        return False
    try:
        addr = ipaddress.ip_address(src_ip)
        net = ipaddress.ip_network(rule_cidr.strip(), strict=False)
        return addr in net
    except ValueError:
        return False


def apply_whitelist(
    event: Dict[str, Any],
    node_id: str,
    whitelist_rules: List[Dict[str, Any]],
) -> Tuple[str, str, int]:
    """Return (severity, status, whitelisted_flag) after evaluating whitelist rules."""
    severity = event["severity"]
    status = "open"
    whitelisted = 0

    for rule in whitelist_rules:
        r_node = (rule.get("node_id") or "").strip()
        if r_node and r_node != node_id:
            continue

        r_rule_id = (rule.get("rule_id") or "").strip()
        if r_rule_id and r_rule_id != event["rule_id"]:
            continue

        r_category = (rule.get("category") or "").strip().lower()
        if r_category and r_category != event["category"]:
            continue

        r_ip = (rule.get("src_ip_or_cidr") or "").strip()
        if r_ip and not _ip_matches_rule(event.get("src_ip", ""), r_ip):
            continue

        r_kw = (rule.get("keyword") or "").strip().lower()
        if r_kw:
            haystack = f"{event.get('title', '')} {event.get('summary', '')} {event.get('target', '')}".lower()
            if r_kw not in haystack:
                continue

        action = (rule.get("action") or "ignore").strip().lower()
        whitelisted = 1
        if action == "ignore":
            return severity, "ignored", 1
        if action == "downgrade_info":
            severity = "info"

    return severity, status, whitelisted


def _validate_public_or_valid_ip(src_ip: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    addr = parse_ip(src_ip)
    effective = getattr(addr, "ipv4_mapped", None) or addr
    if effective is None or effective.is_loopback or effective.is_unspecified:
        return None
    return addr


def can_whitelist_source(node_id, rule_id, src_ip):
    return bool(node_id and rule_id and rule_id not in HUB_ONLY_RULES and _validate_public_or_valid_ip(src_ip))


def _text(value: Any) -> str:
    return str(value) if type(value) in (str, int, float) else ""


def _values(raw, key):
    values = raw.get(key)
    return [_text(v) for v in values if _text(v)] if isinstance(values, list) else []


def gap_source(event, raw):
    code, path = gap_source_code(event, raw)
    return LOG_SOURCES[code], path


def gap_source_code(event, raw):
    path = _text(raw.get("path") or event.get("target"))
    name = path.lower()
    source = _text(raw.get("collector"))
    if source in ("ssh", "web", "firewall", "frp"):
        return source, path
    if "Web" in _text(event.get("title")):
        return "web", path
    if any(s in name for s in ("ufw.log", "kern.log", "fail2ban.log")):
        return "firewall", path
    if "frp" in name:
        return "frp", path
    if name == "journald" or name.endswith(("auth.log", "/secure")) or "ssh" in name:
        return "ssh", path
    if any(s in name for s in ("nginx", "caddy", "access.log")):
        return "web", path
    return "system", path


def _oracle_operation(raw, target):
    """Identify a narrow set of sudo requests. Never infer success or trust."""
    if raw.get("outcome") in ("auth_failed", "not_in_sudoers"):
        return None
    cmd, line = raw.get("command"), raw.get("line")
    if (target != "snap_daemon" or raw.get("actor") != target
            or not isinstance(cmd, str) or not isinstance(line, str)
            or raw.get("truncated") or raw.get("command_truncated") or len(line) >= 400
            or any(c in line for c in "\r\n\0") or line.count("COMMAND=") != 1
            or not line.endswith("COMMAND=" + cmd)):
        return None
    # Anchor the entire prefix: a path or another program can contain "sudo:".
    clock = r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
    syslog = rf"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +(?:0?[1-9]|[12][0-9]|3[01]) {clock}"
    iso = (rf"[0-9]{{4}}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T{clock}"
           r"(?:\.[0-9]+)?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])")
    match = re.fullmatch(
        rf"(?:(?:{syslog}|{iso}) [a-zA-Z0-9_.-]+ )?"
        r"sudo(?:\[[0-9]+\])?: +snap_daemon +: +PWD=/var/snap/oracle-cloud-agent/([0-9]+)"
        r" ; USER=(root|ocarun) ; ", line.split("COMMAND=", 1)[0])
    if not match:
        return None
    revision, user = match.groups()
    if user == "ocarun" and cmd == f"/snap/oracle-cloud-agent/{revision}/plugins/runcommand/runcommand":
        return revision, "启动远程命令插件", "核对 OCI 命令历史。仅启动插件无法证明有人下发了命令。"
    if user != "root":
        return None
    if cmd == "/usr/bin/apt update":
        return revision, "刷新软件包索引", "核对插件日志及软件源。刷新索引不代表已经安装升级。"
    if cmd == "/usr/bin/gpg --import /etc/oracle-cloud-agent/plugins/unifiedmonitoring/rpm-gpg-pub-key-centos8":
        return revision, "导入监控插件密钥", "对照可信安装包核实密钥指纹，文件路径不能证明密钥可信。"
    if re.fullmatch(r"/usr/bin/kill -9 -- -[1-9][0-9]{1,9}", cmd):
        return revision, "强制终止进程组", "核对同期插件退出日志与进程组编号，确认目标属于预期任务。"
    return None


_SUDO_FAIL_LINE_RE = re.compile(
    r"(?:\b\d+\s+incorrect password attempts?|\bNOT in sudoers|\bauthentication failure"
    r"|\bcommand not allowed|\buser NOT authorized)",
    re.I,
)


def _privilege_summary(raw, target):
    command = _text(raw.get("command"))
    line = _text(raw.get("line")).rstrip("\r\n")
    outcome = _text(raw.get("outcome"))
    account = _text(raw.get("su_target"))
    if account:
        return f"{target} 使用 su 切换到 {account} 账号" + ("时认证失败。" if outcome == "auth_failed" else "。")
    result = re.split(r"\b(?:COMMAND|TTY|PWD|USER|TSID|ENV)=", line, maxsplit=1)[0]
    if outcome in ("auth_failed", "not_in_sudoers") or (outcome != "command" and _SUDO_FAIL_LINE_RE.search(result)):
        if "su[" in line and ("FAILED SU" in line or "authentication failure" in line):
            return f"尝试切换到 {target} 账号时认证失败。"
        suffix = f"（尝试执行 {command}，未获放行）" if command else "。"
        recent = raw.get("recent_fail_count")
        extra = f" 近 5 分钟已累计失败 {recent} 次。" if type(recent) is int and recent >= 3 else ""
        return f"{target} 使用 sudo 时认证失败或权限不足{suffix}{extra}"
    if not command:
        if "su[" in line and ("FAILED SU" in line or "authentication failure" in line):
            return f"尝试切换到 {target} 账号时认证失败。"
        return f"发现与 {target} 有关的提权记录，请核对原始日志。"
    summary = f"{target} 请求用 sudo 执行 {command}"
    if (not raw.get("truncated") and not raw.get("command_truncated")
            and len(_text(raw.get("line"))) < 400 and line.count("COMMAND=") == 1
            and line.endswith("COMMAND=" + command)
            and re.fullmatch(r"/(?:usr/)?bin/systemctl is-active [a-zA-Z0-9_][a-zA-Z0-9_@.-]*\.(?:timer|service)", command)):
        summary += "，疑似只读状态查询（请对照原始命令核实）"
    return summary


def _web_summary(raw, target, rule):
    paths = "、".join(_values(raw, "uris")) or target
    codes = sorted({_text(v) for v in _web_codes(raw) if re.fullmatch("[1-5][0-9]{2}", _text(v))})
    response = "HTTP 响应码 " + "、".join(codes) if codes else "未记录具体响应码"
    kind = "敏感路径访问" if rule == "WEB-401" else "请求含疑似注入或路径穿越特征"
    return f"{kind}，{response}。请求示例 {paths}"


def event_presentation(event: Dict[str, Any]) -> Dict[str, Any]:
    """Derive UI text at read time. Keep the stored evidence and matching keys intact."""
    rule = event["rule_id"]
    raw = event.get("raw") if isinstance(event.get("raw"), dict) else {}
    target = event.get("target") or "未知对象"
    title = event.get("title", "")
    summary = event.get("summary") or title or rule
    gone = event.get("presence_state") == "gone"
    count = event.get("count", 1)
    steps = ["核对事发时间、目标和原始记录，确认是否为预期操作。"]

    extra = {}
    if rule == "SSH-101":
        title = f"SSH 认证异常 (×{count})"
        reasons = raw.get("reasons")
        labels = {"password_fail": "密码失败", "pubkey_fail": "公钥失败",
                  "invalid_user": "无效用户", "auth_disconnect": "认证断开"}
        detail = [f"{label} {reasons[k]} 次" for k, label in labels.items()
                  if isinstance(reasons, dict) and type(reasons.get(k)) is int and reasons[k] > 0]
        users = "、".join(_values(raw, "users")) or target
        summary = "SSH 认证异常，" + ("、".join(detail) or "未记录具体类型") + f"。涉及账号 {users}"
        steps = ["对照 SSH 日志，确认是否为自己的登录尝试。", "查看同源近期线索，优先核实陌生的登录成功记录。"]
    elif rule == "SSH-102":
        method = {"publickey": "公钥", "password": "密码"}.get(_text(raw.get("method")), _text(raw.get("method")))
        summary = f"账号 {target} 已通过 SSH 认证" + (f"，使用{method}登录。" if method else "。")
        corr = raw.get("correlated_brute_force")
        brute = isinstance(corr, dict) and type(corr.get("prior_explicit_fails")) is int and corr["prior_explicit_fails"] > 0
        if brute:
            title = f"疑似爆破后 SSH 登录成功 · {target}"
            summary += f" 此前 15 分钟内同源存在 {corr['prior_explicit_fails']} 次明确认证失败，请立即核实是否为暴力破解成功。"
        attack = cross_node_attack(raw)
        if attack:
            title = f"攻击来源 SSH 登录成功 · {target}"
            summary += f" 该 IP 24 小时内曾攻击{attack}。"
        if attack or brute:
            steps = ["立即核实该会话是否为本人操作，排查活跃 SSH 会话及新植入公钥。", "如非授权登录，立即断开会话、修改密码并轮换密钥。"]
        else:
            steps = ["核对登录时间、来源和密钥指纹，确认是谁登录。", "若非本人或授权操作，检查会话和新增公钥，撤销泄露的凭据。"]
    elif rule == "PRIV-103":
        summary = _privilege_summary(raw, target)
        steps = ["核对账号、完整命令和执行时间，查看是否由计划任务或监控服务触发。", "若来源不明，追查同一时段的登录和权限变更。"]
        operation = _oracle_operation(raw, target)
        if operation:
            revision, label, check = operation
            extra["oracle_revision"] = revision
            extra["oracle_action"] = label
            summary += f"。疑似 Oracle 云代理请求{label}，执行结果待核实。"
            steps = [check, "对照 Oracle Cloud Agent 的启停记录和同期登录，确认来源后再逐条审核。"]
    elif rule == "ACCT-104":
        tool = _text(raw.get("operation"))
        kind = {"useradd": "创建账号", "adduser": "添加账号或组成员", "deluser": "移除账号或组成员",
                "userdel": "删除账号", "usermod": "修改账号", "groupadd": "创建用户组",
                "passwd": "管理密码", "chpasswd": "更改密码", "gpasswd": "管理用户组"}.get(tool)
        if kind:
            summary = f"记录到{kind}操作（{tool}）" + (f"，涉及账号 {target}" if event.get("target") else "，请核对原始日志。")
        else:
            summary = "账号或用户组管理记录，" + summary
        steps = ["对照账号变更计划，核对账号和所属组。", "若未授权，检查管理权限、登录密钥和近期登录。"]
    elif rule == "FIM-201":
        change = {"created": "新增", "modified": "内容或元数据变化", "deleted": "删除",
                  "chmod": "权限变化", "type_changed": "文件类型变化"}.get(_text(raw.get("change")), "变动")
        summary = f"关键文件{change}，涉及 {target}。" + (event.get("summary") or "")
        steps = ["与最近一次可信备份对比内容、权限和修改时间。", "若无法解释变动，先留存证据，再检查相关服务和计划任务。"]
    elif rule in ("PROC-301", "PROC-302"):
        risk = "进程从可疑路径或已删除的文件运行" if rule == "PROC-301" else "进程命令行含高风险特征"
        summary = risk + ("，最新扫描未再发现该目标" if gone else "") + f"。{_text(raw.get('exe')) or target}  " + (
            _text(raw.get("cmdline")) or event.get("summary", ""))
        steps = ["按事发时间查进程日志，避免把复用的 PID 当作原进程。" if gone else "核对进程路径、启动账号和父进程。",
                 "对照部署记录，检查定时任务和服务是否会重新启动它。"]
    elif rule == "NET-303":
        summary = f"新增监听端口 {target}，进程为 {_text(raw.get('process')) or '未知'}。能否从公网访问还需核实。"
        steps = ["核对监听地址和所属服务。", "若无需对外开放，检查服务绑定地址与防火墙放行范围。"]
    elif rule == "NET-304":
        summary = f"关键监听端口 {target} 连续扫描未检测到监听" + ("（最新扫描已恢复）。" if gone else "，对应服务可能已停止或崩溃。")
        steps = ["核对对应服务运行状态与系统日志。", "确认服务是否意外退出、配置变更或被防火墙/端口占用阻断。"]
    elif rule == "NET-305":
        summary = f"关键监听端口 {target} 已恢复监听。"
        steps = ["确认服务功能正常，并回顾中断期间的日志。"]
    elif rule == "FW-401":
        action = {"ban": "封禁", "unban": "解封"}.get(_text(raw.get("action")).lower())
        if action:
            title = f"Fail2ban {action}记录 · {target}"
            summary = f"日志仅证明 Fail2ban 当时执行过{action}，当前封禁状态未知。"
        else:
            summary = "Fail2ban 动作不明，当前封禁状态未知。"
        steps = ["核对对应规则的日志和当前封禁列表。", "查看同源近期线索，确认有无异常登录。"]
    elif rule == "FW-402":
        ports = "、".join(_values(raw, "ports")) or target
        summary = f"防火墙拦截了 {count} 次连接，疑似端口扫描。涉及端口 {ports}。"
        steps = ["查看同源近期线索，区分端口探测、认证异常和登录成功。", "若出现陌生登录，核对登录账号、会话和密钥。"]
    elif rule in ("WEB-401", "WEB-402", "WEB-403"):
        summary = (f"短时间收到 {count} 次 401、403 或 404 响应，可能在探测网站路径。"
                   if rule == "WEB-403" else _web_summary(raw, target, rule))
        steps = ["对照网站访问日志，核对请求路径、响应码和返回内容。", "检查应用日志及文件变动，单凭响应码无法确定影响。"]
    elif rule == "DOCK-501":
        flags = [s for k, s in (("privileged", "以特权模式运行"), ("root_mount", "挂载了宿主机根目录")) if raw.get(k) is True]
        summary = f"容器 {target} " + ("，并且".join(flags) or "存在高权限配置") + "，可能影响宿主机。"
        if gone:
            summary += "最新扫描未再发现该风险。"
        steps = ["核对容器配置和挂载目录。", "确认业务需求，移除不必要的特权或宿主机挂载。"]
    elif rule == "DOCK-502":
        state = _text(raw.get("state"))
        status = _text(raw.get("status"))
        event_kind = _text(raw.get("event_kind"))
        if event_kind == "auto_restart":
            delta = raw.get("restart_delta")
            rc = raw.get("restart_count")
            title = f"检测到容器自动重启: {target}"
            summary = f"检测到容器 {target} 发生自动重启" + (f"（重启次数 +{delta}，累计 {rc} 次）" if type(delta) is int else "") + "，退出原因未知（容器已重新运行）。"
            steps = ["运行下方 docker logs --tail 50 命令检查重启前的容器日志。", "核对容器健康检查、内存限制及重启策略。"]
        elif not event_kind and event.get("severity") == "info" and state:
            summary = f"发现新容器 {target}，" + ("已启动" if state == "running" else "状态 " + state)
            steps = ["核对部署记录、镜像来源和开放端口。"]
        elif event_kind == "abnormal_exit" or status.startswith("Exited") or event.get("severity") == "medium":
            exit_code = raw.get("exit_code")
            oom = raw.get("oom_killed")
            err_kind = _text(raw.get("error_kind"))
            err_labels = {"oom": "内存不足", "permission": "权限错误", "not_found": "文件或命令不存在",
                          "mount_error": "挂载异常", "runtime_error": "运行时错误"}
            parts = []
            if type(exit_code) is int:
                parts.append(f"退出码 {exit_code}")
            if oom is True:
                parts.append("OOMKilled=true（触发内核内存杀手）")
            elif exit_code == 137:
                parts.append("收到 SIGKILL（OOMKilled 未置位，不直接断言 OOM）")
            if err_kind and err_kind in err_labels:
                parts.append(f"错误分类: {err_labels[err_kind]}")
            elif err_kind == "unknown":
                parts.append("存在运行时错误（请本地排查）")
            detail = "，".join(parts) or status or "退出原因待核实"
            summary = f"容器 {target} 异常退出（{detail}）。"
            steps = ["运行下方 docker logs --tail 50 命令查看容器退出前日志。", "检查退出码、内存限制、配置与依赖服务，再决定是否重启。"]
        elif state or event.get("severity") == "info":
            summary = f"发现新容器 {target}，" + ("已启动" if state == "running" else "状态 " + (state or "未记录"))
            steps = ["核对部署记录、镜像来源和开放端口。"]
        else:
            summary = f"容器 {target} 状态发生变化，具体状态待核实。"
            steps = ["查看容器状态和近期日志，核对部署记录。"]
    elif rule == "SVC-501":
        scans, connections = raw.get("scans"), raw.get("connections")
        summary = f"检测到与 {target} 的持续 TCP 连接。"
        if type(scans) is int and type(connections) is int and scans > 0 and connections > 0:
            summary = f"连续 {scans} 次扫描发现与 {target} 的 TCP 连接，当时有 {connections} 条。"
        summary += "仅凭连接无法确认用户身份或是否通过代理鉴权。"
        steps = ["按时间和来源 IP 查服务访问日志，核对账号及鉴权结果。"]
    elif rule in ("FRP-601", "FRP-602", "FRP-603"):
        if rule == "FRP-601":
            summary = f"FRP 服务端记录到 {count} 次认证失败，可能是客户端凭据不匹配。"
            steps = ["核对客户端来源和两端认证配置。", "若来源陌生，检查同期成功登录和新增隧道。"]
        elif rule == "FRP-602":
            summary = f"FRP 隧道 {target} 已上线。" if raw.get("proxy") else "FRP 客户端已成功登录服务端。"
            steps = ["核对客户端、隧道名称和映射端口是否符合配置。"]
        else:
            summary = "FRP 客户端登录或启动隧道失败。" + event.get("summary", "")
            steps = ["查看两端日志，核对服务地址、认证配置和端口占用。"]
    elif rule == "TRAF-701":
        summary = "本期流量已达到预警阈值。" + event.get("summary", "")
        steps = ["对照服务商用量，核实计费周期和剩余配额。", "检查主要流量来源，避免超额。"]
    elif rule == "TRAF-702":
        day_key = _text(raw.get("day_key"))
        if day_key and "今日已用" in title:
            title = title.replace("今日已用", f"{day_key} 已用")
        elif day_key and day_key not in title:
            total_bytes = raw.get("total_bytes")
            node = event.get("node_name") or event.get("node_id") or ""
            if type(total_bytes) in (int, float) and 0 <= total_bytes <= MAX_SAFE_INTEGER:
                title = f"单日流量超限: {node} {day_key} 已用 {total_bytes / (1024 ** 3):.2f} GB"
        summary = "当日双向总流量已超过单日阈值。" + event.get("summary", "")
        if day_key and day_key != time.strftime("%Y-%m-%d", time.localtime()):
            steps = [
                f"该告警统计日期为 {day_key}（非当天），看板流量明细仅覆盖当前自然日；请核对服务器或服务商对应日期的流量记录，确认异常冲高时段。",
                "检查该节点当前代理访客或活跃连接，必要时登录服务器核查实时流量。",
            ]
        else:
            steps = ["在看板「今日流量」查看该节点 5 分钟波段曲线，确认异常冲高时段。", "检查该节点当前代理访客或活跃连接，必要时登录服务器核查实时流量。"]
    elif rule == "AGENT-801":
        source, path = gap_source(event, raw)
        summary = f"{source} 日志可能不完整（{path or '路径未知'}）。" + event.get("summary", "")
        steps = ["查原始日志，补查该时段的活动。", "检查采集权限、日志量和采集器恢复情况。"]
    elif rule == "AGENT-802":
        if raw.get("recovered") is True or gone:
            steps = ["回顾失效期间的服务器日志，这段时间的事件可能不完整。"]
        else:
            summary = "以下采集项持续异常，对应的安全事件可能漏报：" + event.get("summary", "")
            steps = ["查看 Agent 日志，按提示的原因修复权限、依赖或日志来源。", "在看板的采集状态中确认各项已恢复。"]
    elif rule == "AGENT-803":
        summary = "Agent 状态文件损坏，文件、端口等监控基线已重建，此前的变更可能漏报。"
        if backup := _text(raw.get("backup")):
            summary += f"原文件已备份为 {backup}。"
        steps = ["核对关键文件、账号、监听端口和计划任务近期有无异常变更。", "检查磁盘空间与硬盘健康，确认状态文件是否遭人为改动。"]
    elif rule in ("RES-711", "RES-712", "RES-713"):
        if raw.get("recovered") is True or gone:
            steps = ["确认服务运行正常。"]
        elif rule == "RES-711":
            steps = ["找出占用空间最多的目录，清理前确认内容不再需要。", "检查日志、备份和 Docker 镜像是否持续增长。"]
        elif rule == "RES-712":
            steps = ["查看占用内存最多的进程，确认是否为预期负载。", "检查是否有服务被系统因内存不足终止。"]
        else:
            steps = ["查看占用 CPU 最多的进程，留意不认识的程序，可能是挖矿。", "检查磁盘读写是否拥堵。"]
    elif rule == "RES-714":
        if raw.get("recovered") is True or gone:
            steps = ["确认阵列成员数量和数据备份均正常。"]
        elif raw.get("state") == "rebuilding":
            steps = ["等待重建完成，期间避免重启和大量读写。", "重建完成前数据仍缺少保护，先确认备份可用。"]
        elif raw.get("state") == "errors":
            steps = ["确认备份可用，再检查硬盘、线缆和供电，错误持续增长时更换硬盘。",
                     "处理完成后清零错误计数，告警会自动恢复。"]
        else:
            steps = ["先确认重要数据的备份可用。", "找出掉线或故障的硬盘并尽快更换，更换前核对序列号，避免拔错盘。"]
    elif rule == "RES-715":
        reasons = raw.get("reasons") if isinstance(raw.get("reasons"), list) else []
        if raw.get("recovered") is True or gone:
            steps = ["确认硬盘仍在正常工作，备份可用。"]
        elif raw.get("check") == "temp":
            steps = ["检查风扇、风道和机房温度，留意硬盘是否贴得太近。", "温度降下来后告警会自动恢复。"]
        elif "self_check" in reasons:
            steps = ["立即备份这块硬盘上的重要数据。", "尽快更换，更换前核对型号与序列号，避免拔错盘。"]
        elif reasons == ["wear"]:
            steps = ["确认备份可用，安排更换这块固态硬盘。"]
        else:
            steps = ["先确认重要数据的备份可用。", "数量继续增加时尽快换盘；长期不变可以继续观察。"]
    elif rule == "HUB-900":
        action = _text(raw.get("action"))
        if action == "unlock_global":
            title = event.get("title") or "宿主机 CLI 重置全局登录限流"
            cleared = raw.get("cleared") if isinstance(raw.get("cleared"), int) else 0
            summary = f"管理员在宿主机通过 CLI 重置了全局登录失败计数水位（清除活跃计数 {cleared} 条），未删除审计日志。"
            steps = ["确认是否为本人在 Hub 监控器宿主机执行的应急解锁操作。", "查看同期登录失败记录与来源 IP，确认全局限流触发原因。"]
        elif action == "unlock_username":
            uname = _text(raw.get("username")) or "指定账号"
            cleared = raw.get("cleared") if isinstance(raw.get("cleared"), int) else 0
            title = event.get("title") or f"宿主机 CLI 解锁账号: {uname}"
            summary = f"管理员在宿主机通过 CLI 重置了账号 {uname} 的登录失败计数水位（清除活跃计数 {cleared} 条），未删除审计日志。"
            steps = ["确认是否为本人在 Hub 监控器宿主机执行的账号解锁操作。", "核对该账号同期失败记录，建议为管理员账号开启两步验证（2FA）。"]
        elif action == "recovery_rebind":
            uname = _text(raw.get("username")) or "管理员"
            title = event.get("title") or "管理员完成 2FA 恢复重绑"
            summary = f"账号 {uname} 已完成两步验证（2FA）恢复重绑，已吊销旧会话并签发新会话与新恢复码。"
            steps = ["确认是否为本人发起的 2FA 恢复重绑操作。", "请妥善离线保存新生成的一次性恢复码；如非本人操作，立即更换密码并在宿主机检查会话。"]
        elif raw.get("via_recovery") is True:
            title = "管理员使用恢复码登录看板"
            summary = "管理员通过单次恢复码登录看板（受限恢复会话，需重新绑定两步验证）。" + ("该来源 IP 首次出现。" if raw.get("is_new_ip") is True else "")
            steps = ["确认是否为本人发起的 2FA 恢复操作。", "若非本人操作，立即在宿主机通过 CLI 重新核查会话并修改密码。"]
        else:
            summary = "看板管理员登录成功。" + ("该来源 IP 首次出现。" if raw.get("is_new_ip") is True else "")
            steps = ["核对登录时间、来源 IP 和设备。", "若非本人操作，退出陌生会话并更换看板密码。"]
    elif rule == "HUB-901":
        scope = {"ip": "该来源 IP", "username": "同一账号", "global": "看板全局", "recovery_rebind": "恢复重绑流程"}.get(_text(raw.get("scope")), "看板登录")
        summary = f"{scope}累计验证失败 {count} 次，触发了看板自身的登录限制。"
        steps = ["检查是否为自己的设备反复输错密码。", "查看同期看板登录成功记录，核对陌生来源。"]
    elif rule == "NODE-902":
        if raw.get("recovered") is True or gone:
            summary = "节点已恢复上报心跳，失联期间的记录可能不完整。"
            steps = ["核对失联时段和采集状态，确认各项采集已恢复。"]
        else:
            summary = "看板未按时收到节点心跳，服务器是否停机仍需核实。"
            steps = ["检查节点网络和 Agent 服务状态。", "查看上报日志，核对看板地址和连接情况。"]

    if event.get("status") == "ignored" and event.get("whitelisted"):
        steps = steps[:1] + ["若不符合预期，检查命中的白名单规则并重开审核。"]
    return {"display_title": title, "display_summary": summary, "action_steps": steps, **extra}


def _safe_path(value):
    if (isinstance(value, str) and re.fullmatch(r"/[a-zA-Z0-9_./@+ -]{1,512}", value)
            and ".." not in value.split("/")):
        return shlex.quote(value)
    return ""


def _safe_name(value):
    if isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.@-]{0,127}", value):
        return shlex.quote(value)
    return ""


def build_remediation_commands(event: Dict[str, Any], *, include_mutations: bool = True) -> List[Dict[str, str]]:
    """Return copy-only checks first, followed by optional operator-run changes."""
    commands: List[Dict[str, str]] = []
    addr = _validate_public_or_valid_ip(event.get("src_ip", ""))
    rule_id = event.get("rule_id", "")
    meta = RULE_CATALOG.get(rule_id)
    category = meta.category if meta else event.get("category", "")
    raw = event.get("raw") if isinstance(event.get("raw"), dict) else {}
    target = event.get("target")

    def check(label, command):
        commands.append({"label": label, "command": command})

    if category == "ssh" or rule_id == "PRIV-103":
        check("复核近期 SSH 与提权日志", "sudo journalctl -t sshd -t sshd-session -t sudo -t su -n 100 --no-pager")
    elif rule_id == "ACCT-104":
        user = _safe_name(raw.get("user") or target)
        if user:
            check("核对账号和用户组", f"id -- {user}")
        check("查看账号管理日志", "sudo journalctl -t passwd -t chpasswd -t usermod -t useradd -t userdel "
              "-t adduser -t deluser -t gpasswd -t groupadd -n 100 --no-pager")
    elif category == "fim":
        path = _safe_path(raw.get("path") or target)
        if path:
            check("核对文件属性（已删除的文件需查备份）", f"stat -- {path}")
        else:
            check("核查关键账号与公钥文件", "sudo ls -la /etc/passwd /etc/shadow /etc/sudoers.d /root/.ssh/authorized_keys")
    elif category == "process":
        pid = _text(raw.get("pid"))
        if event.get("presence_state") != "gone" and re.fullmatch(r"[1-9][0-9]{0,8}", pid):
            check("核对进程和启动时间，注意 PID 可能复用", f"ps -p {shlex.quote(pid)} -o pid,ppid,user,lstart,args")
        ts = event.get("ts")
        window = ""
        if type(ts) is int and 1800 <= ts <= MAX_SAFE_INTEGER:
            window = f" --since @{shlex.quote(str(ts-1800))} --until @{shlex.quote(str(ts+1800))}"
        check("查看系统日志，核对启动来源", f"sudo journalctl{window} -n 200 --no-pager")
    elif rule_id in ("TRAF-701", "TRAF-702"):
        check("核查网卡统计与实时活跃连接", "ip -s link && sudo ss -tunap | head -n 40")
    elif category == "network":
        check("核查实时监听端口与进程", "sudo ss -tunlp")
    elif category == "docker":
        name = _safe_name(raw.get("name") or target)
        check("核对容器状态", "docker ps -a")
        if name:
            check("查看容器最近 50 行日志（人工排查）", f"docker logs --tail 50 -- {name}")
            check("核对容器权限、挂载与退出状态",
                  "docker inspect --format '{{.HostConfig.Privileged}} {{.Mounts}} {{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}} {{.RestartCount}}' " + name)
    elif category == "service":
        if addr:
            check("核查该 IP 当前连接状态", f"sudo ss -tunap | grep -F {shlex.quote(str(addr))}")
        raw_svc = str(raw.get("service") or "").strip()
        is_docker = raw_svc.startswith("docker:")
        svc = _safe_name(raw_svc[7:] if is_docker else raw_svc)
        if svc and not is_docker:
            check("核查代理服务访问日志（确认是否通过鉴权）", f"sudo journalctl -u {svc} -n 100 --no-pager")
            check("若为容器部署，核查对应容器与日志", "docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Ports}}'")
        elif is_docker:
            check("核查容器部署的代理服务与日志", "docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Ports}}'")
        else:
            check("核查代理服务访问日志（确认是否通过鉴权）", "sudo journalctl -u xray -u sing-box -u v2ray -n 100 --no-pager")
    elif category == "frp":
        check("复核近期 FRP 日志", "sudo journalctl -u frps -u frpc -n 100 --no-pager")
    elif category == "web":
        path = _safe_path(raw.get("path"))
        if path:
            check("核对实际访问日志", f"sudo tail -n 100 -- {path}")
        else:
            check("查看 Web 服务日志，访问记录请按站点配置核对", "sudo journalctl -u caddy -u nginx -n 100 --no-pager")
    elif rule_id == "FW-401":
        jail = _safe_name(raw.get("jail") or target)
        check("核对 Fail2ban 当前状态", "sudo fail2ban-client status" + (" " + jail if jail else ""))
    elif rule_id == "FW-402":
        check("核对内核防火墙日志", "sudo journalctl -k -n 100 --no-pager")
    elif rule_id == "AGENT-801":
        source, location = gap_source(event, raw)
        path = _safe_path(location)
        if path:
            check(f"复核{source}原始日志", f"sudo tail -n 100 -- {path}")
        elif source == "FRP":
            unit = _safe_name(location)
            check("复核 FRP 日志", "sudo journalctl -u " + (unit or "frps -u frpc") + " -n 100 --no-pager")
        elif source == "SSH":
            check("复核认证日志", "sudo journalctl -t sshd -t sshd-session -t sudo -n 100 --no-pager")
        else:
            check("复核采集服务日志", "sudo journalctl -u secwatch-agent -n 100 --no-pager")
    elif rule_id in ("AGENT-802", "AGENT-803"):
        check("复核采集服务日志", "sudo journalctl -u secwatch-agent -n 100 --no-pager")
    elif rule_id == "RES-711":
        check("查看各分区用量", "df -h")
        check("列出占用最多的目录", "sudo du -xhd2 / 2>/dev/null | sort -rh | head -n 20")
    elif rule_id == "RES-712":
        check("查看内存与占用最多的进程", "free -h; ps aux --sort=-%mem | head -n 15")
    elif rule_id == "RES-713":
        check("查看负载与占用最多的进程", "uptime; ps aux --sort=-%cpu | head -n 15")
    elif rule_id == "RES-714":
        kind, name = raw.get("kind"), _safe_name(event.get("target"))
        if kind == "zfs":
            check("查看 ZFS 存储池状态", "sudo zpool status -v" + (f" {name}" if name else ""))
        elif kind == "btrfs":
            check("查看 Btrfs 成员盘", "sudo btrfs filesystem show")
            check("查看 Btrfs 错误计数", "findmnt -no TARGET -t btrfs | sort -u | xargs -rd '\\n' -n1 sudo btrfs device stats")
        else:
            check("查看软 RAID 状态", "cat /proc/mdstat")
            if name:
                check("查看阵列成员盘", f"sudo mdadm --detail /dev/{name}")
        check("核对硬盘型号与序列号", "lsblk -d -o NAME,SIZE,MODEL,SERIAL")
    elif rule_id == "RES-715":
        name = _safe_name(event.get("target"))
        check("查看硬盘健康详情", f"sudo smartctl -x /dev/{name}" if name else "sudo smartctl --scan")
        check("核对硬盘型号与序列号", "lsblk -d -o NAME,SIZE,MODEL,SERIAL")
    elif rule_id == "NODE-902":
        check("核对 Agent 服务", "systemctl status secwatch-agent --no-pager")

    unban = rule_id == "FW-401" and _text(raw.get("action")).lower() == "unban"
    if addr and include_mutations and rule_id not in ("SVC-501", "HUB-900", "FRP-602") and not unban:
        quoted_ip = shlex.quote(str(addr))
        iptables = "ip6tables" if addr.version == 6 else "iptables"
        nft_family = "ip6" if addr.version == 6 else "ip"
        commands.append({
            "kind": "mutation",
            "label": "UFW 封禁来源 IP",
            "command": f"sudo ufw insert 1 deny from {quoted_ip}",
        })
        commands.append({
            "kind": "mutation",
            "label": f"{iptables} 立即丢弃来源 IP",
            "command": f"sudo {iptables} -I INPUT -s {quoted_ip} -j DROP",
        })
        commands.append({
            "kind": "mutation",
            "label": "nftables 临时封禁参考",
            "command": f"sudo nft add rule inet filter input {nft_family} saddr {quoted_ip} drop",
        })
        if category in {"ssh", "firewall"}:
            commands.append({
                "kind": "mutation",
                "label": "Fail2ban 手动封禁 (sshd)",
                "command": f"sudo fail2ban-client set sshd banip {quoted_ip}",
            })

    return commands


def describe_event_resolution(event: Dict[str, Any]) -> Tuple[str, str]:
    """Return a concise UI status badge and human-readable reason for an event."""
    status = str(event.get("status") or "open")
    severity = str(event.get("severity") or "")
    rule_id = str(event.get("rule_id") or "")
    presence = str(event.get("presence_state") or "")
    whitelisted = bool(event.get("whitelisted"))
    reviewed_at = event.get("reviewed_at")
    raw = event.get("raw") if isinstance(event.get("raw"), dict) else {}

    boundary = "，仅更新审核记录，未更改服务器"
    if status == "open":
        reason = "高危风险需人工复核（最新扫描目标已消失）" if presence == "gone" else "等待核实"
        return "待审核", reason + "，审核操作仅更新看板记录，未更改服务器"

    if status == "ignored":
        if whitelisted and not reviewed_at:
            return "已忽略", "命中白名单规则，入库时自动忽略"
        if whitelisted:
            return "已忽略", "管理员已忽略此白名单事件，仅更新看板规则或审核记录，未更改服务器"
        return "已忽略", "管理员手动标记为已忽略" + boundary

    if status == "resolved":
        if reviewed_at:
            return "已处理", "管理员手动标记为已处理" + boundary
        if severity == "info":
            if rule_id == "SVC-501":
                return "自动归档", "外露服务/代理连接记录（INFO），入库按常规行为自动归档"
            if rule_id == "DOCK-502":
                return "自动归档", "容器启动/常规状态变更记录（INFO），入库按常规行为自动归档"
            if rule_id == "FRP-602":
                return "自动归档", "FRP 正常登录或隧道上线记录（INFO），入库按常规行为自动归档"
            return "自动归档", "常规行为记录（INFO），入库自动归档，无需人工处置"
        if rule_id in AUTO_RESOLVED_PERIMETER_RULES and not (
            rule_id == "WEB-401" and web_probe_succeeded(raw)
        ):
            if rule_id == "FW-401":
                return "自动归档", "Fail2ban 动作日志按规则自动归档，当前封禁状态未知"
            if rule_id == "SSH-101":
                return "自动归档", "SSH 认证异常按外围扫描规则自动归档，未判定登录结果"
            if rule_id == "WEB-401":
                return "自动归档", "未记录 2xx 或 3xx 响应，按外围扫描规则自动归档"
            return "自动归档", "按外围扫描规则自动归档，未更改服务器"
        if rule_id == "NODE-902" and presence == "gone":
            return "自动归档", "节点已恢复上报心跳，失联告警由系统自动归档"
        if presence == "gone":
            return "自动归档", "后续扫描确认目标已消失或恢复，由系统自动归档"
        if rule_id == "NET-303":
            return "已处理", "已标记为已处理（本机监听端口变更，早于审核时间字段记录或已确认属正常服务）"
        return "已处理", "已标记为已处理（历史归档记录，早于审核时间字段记录）"

    return status, ""
