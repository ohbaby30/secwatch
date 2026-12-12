"""Rule catalog, whitelist matching, and read-only remediation command builder."""

from dataclasses import dataclass
import ipaddress
import json
import re
import shlex
from typing import Any, Dict, List, Optional, Tuple


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    name: str
    default_severity: str
    category: str
    description: str


RULE_CATALOG: Dict[str, RuleMeta] = {
    "SSH-101": RuleMeta("SSH-101", "SSH 爆破尝试", "medium", "ssh", "同源 IP 短时间内多次 SSH 认证失败或无效用户探测"),
    "SSH-102": RuleMeta("SSH-102", "SSH 登录成功", "high", "ssh", "捕获到新的 SSH 会话登录成功（含认证方式或公钥指纹）"),
    "PRIV-103": RuleMeta("PRIV-103", "特权提升行为", "high", "privilege", "检测到 sudo / su 提权执行或提权失败"),
    "ACCT-104": RuleMeta("ACCT-104", "账号或密码变更", "high", "privilege", "检测到 useradd/usermod/userdel/passwd/groupadd 等账号变更"),
    "FIM-201": RuleMeta("FIM-201", "关键文件防篡改告警", "high", "fim", "关键系统配置、authorized_keys、定时任务或 systemd 单元发生新增/修改/删除"),
    "PROC-301": RuleMeta("PROC-301", "可疑目录或已删除进程", "critical", "process", "进程从 /tmp、/var/tmp、/dev/shm 或 (deleted) 可执行路径运行"),
    "PROC-302": RuleMeta("PROC-302", "高危命令行特征", "critical", "process", "检测到疑似反弹 Shell、挖矿或管道下载执行等高危命令行"),
    "NET-303": RuleMeta("NET-303", "新增监听端口或异常外连", "medium", "network", "检测到新开放的监听端口或非常规公网外连"),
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
    "AGENT-801": RuleMeta("AGENT-801", "Agent 日志洪峰熔断", "medium", "system", "单轮日志行数超过上限触发快进保护，防止采集器拖垮宿主机"),
    "HUB-900": RuleMeta("HUB-900", "看板管理员登录", "high", "hub", "监控看板管理员登录记录（陌生新 IP 登录将触发高危告警）"),
    "HUB-901": RuleMeta("HUB-901", "看板登录爆破锁定", "high", "hub", "监控看板登录接口遭到连续爆破并已锁定来源 IP"),
    "NODE-902": RuleMeta("NODE-902", "节点失联或恢复", "high", "hub", "被控服务器心跳过期失联或恢复上线"),
}

VALID_SEVERITIES = {"critical", "high", "medium", "info"}
VALID_STATUSES = {"open", "resolved", "ignored"}
AUTO_RESOLVED_PERIMETER_RULES = frozenset({"SSH-101", "FW-401", "FW-402", "WEB-401", "WEB-403"})

HUB_ONLY_RULES = frozenset({"HUB-900", "HUB-901", "NODE-902", "TRAF-701"})
TARGET_GONE_HINT = "（最新扫描目标已消失，请复核）"


def web_probe_succeeded(raw: Any) -> bool:
    if not isinstance(raw, dict):
        return False
    if raw.get("has_success") is True:
        return True
    codes = [raw.get(key) for key in ("status", "status_code", "http_status", "http_status_code")]
    for key in ("statuses", "status_codes", "status_counts", "http_statuses", "http_status_codes"):
        value = raw.get(key)
        if isinstance(value, (list, dict)):
            codes.extend(value)
    return any(
        (type(code) is int and 200 <= code < 400)
        or (isinstance(code, str) and re.fullmatch(r"[23][0-9]{2}", code))
        for code in codes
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
    if key in ("net_rx_bytes", "net_tx_bytes"):
        return type(value) is int and 0 <= value <= MAX_SAFE_INTEGER
    return is_safe_number(value)


def is_valid_service_client(client: Any) -> bool:
    if not isinstance(client, dict) or parse_ip(client.get("ip")) is None:
        return False
    port, connections = client.get("port"), client.get("connections")
    return (
        type(port) is int and 1 <= port <= 65535
        and type(connections) is int and 1 <= connections <= MAX_SAFE_INTEGER
        and isinstance(client.get("service", ""), str)
    )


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
    if addr is None or addr.is_loopback or addr.is_unspecified:
        return None
    return addr


def build_remediation_commands(event: Dict[str, Any], *, include_mutations: bool = True) -> List[Dict[str, str]]:
    """Build copy-only CLI commands for manual operator verification/mitigation."""
    commands: List[Dict[str, str]] = []
    addr = _validate_public_or_valid_ip(event.get("src_ip", ""))
    category = event.get("category", "")
    rule_id = event.get("rule_id", "")

    if addr and include_mutations and rule_id != "SVC-501":
        quoted_ip = shlex.quote(str(addr))
        iptables = "ip6tables" if addr.version == 6 else "iptables"
        nft_family = "ip6" if addr.version == 6 else "ip"
        commands.append({
            "label": "UFW 封禁来源 IP",
            "command": f"sudo ufw insert 1 deny from {quoted_ip}",
        })
        commands.append({
            "label": f"{iptables} 立即丢弃来源 IP",
            "command": f"sudo {iptables} -I INPUT -s {quoted_ip} -j DROP",
        })
        commands.append({
            "label": "nftables 临时封禁参考",
            "command": f"sudo nft add rule inet filter input {nft_family} saddr {quoted_ip} drop",
        })
        if category in {"ssh", "firewall"}:
            commands.append({
                "label": "Fail2ban 手动封禁 (sshd)",
                "command": f"sudo fail2ban-client set sshd banip {quoted_ip}",
            })

    if category == "ssh" or rule_id in {"SSH-101", "SSH-102", "PRIV-103"}:
        commands.append({
            "label": "复核近期 SSH 与提权日志",
            "command": "sudo journalctl -u ssh -u sshd -n 100 --no-pager",
        })
    elif category == "fim":
        commands.append({
            "label": "核查关键账号与公钥文件",
            "command": "sudo ls -la /etc/passwd /etc/shadow /etc/sudoers.d /root/.ssh/authorized_keys",
        })
    elif category in {"process", "network"}:
        if rule_id == "TRAF-701":
            commands.append({
                "label": "核查网卡统计与实时活跃连接",
                "command": "ip -s link && sudo ss -tunap | head -n 40",
            })
        else:
            commands.append({
                "label": "核查实时监听端口与进程",
                "command": "sudo ss -tunap && ps auxf | head -n 40",
            })
    elif category == "docker":
        commands.append({
            "label": "核查运行中容器与挂载信息",
            "command": "docker ps -a && docker inspect --format '{{.Name}} Privileged={{.HostConfig.Privileged}} Mounts={{.Mounts}}' $(docker ps -q)",
        })
    elif rule_id == "SVC-501" or category == "service":
        if addr:
            commands.append({
                "label": "核查该 IP 当前连接状态",
                "command": f"sudo ss -tunap | grep -F {shlex.quote(str(addr))}",
            })
        commands.append({
            "label": "核查代理服务访问日志（确认是否通过鉴权）",
            "command": "sudo journalctl -u xray -u sing-box -u v2ray -n 100 --no-pager",
        })
    elif category == "frp":
        commands.append({
            "label": "复核近期 FRP (frps/frpc) 日志",
            "command": "sudo journalctl -u frps -u frpc -n 100 --no-pager",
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

    if status == "open":
        if presence == "gone":
            return "待审核", "高危风险需人工复核（最新扫描目标已消失）"
        return "待审核", "尚未审核，等待管理员确认或处置"

    if status == "ignored":
        if whitelisted and not reviewed_at:
            return "已忽略", "命中白名单规则，入库时自动忽略"
        if whitelisted:
            return "已忽略", "管理员审核加白并忽略该事件"
        return "已忽略", "管理员手动标记为已忽略"

    if status == "resolved":
        if reviewed_at:
            return "已处理", "管理员手动标记为已处理"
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
            return "自动归档", "系统判定为已被拦截的公网外围扫描/探测记录，入库按外围扫描自动归档"
        if presence == "gone":
            return "自动归档", "后续扫描确认目标已消失或恢复，由系统自动归档"
        if rule_id == "NET-303":
            return "已处理", "已标记为已处理（本机监听端口变更，早于审核时间字段记录或已确认属正常服务）"
        return "已处理", "已标记为已处理（历史归档记录，早于审核时间字段记录）"

    return status, ""
