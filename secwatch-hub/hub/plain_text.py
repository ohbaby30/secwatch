"""Concise alert text: one headline, one line of facts, one line of advice.

State only what the evidence shows. Agent fields are untrusted: check types and
collapse whitespace so a crafted value cannot forge extra lines.
"""

from __future__ import annotations

import time
from typing import Any, NamedTuple

LEVELS = {"critical": "🔴", "high": "🟠", "medium": "🟡", "info": "🔵"}
DETAIL_LIMIT = 600


class Notice(NamedTuple):
    headline: str
    what: str
    action: str = ""


def _clean(value: Any, limit: int = 120) -> str:
    text = " ".join(str(value).split()) if type(value) in (str, int, float) else ""
    return text if len(text) <= limit else text[:limit] + "…"


def _int(value: Any) -> int:
    return value if type(value) is int and value > 0 else 0


def cross_node_attack(raw: dict) -> str:
    """Name the other nodes a login source attacked, or return an empty string."""
    info = raw.get("cross_node_attack")
    if not isinstance(info, dict) or not _int(info.get("fails")) or not isinstance(info.get("nodes"), list):
        return ""
    names = [name for name in (_clean(item, 24) for item in info["nodes"][:3]) if name]
    total = _int(info.get("node_count"))
    more = f" 等 {total} 台服务器" if total > len(names) else ""
    return f"服务器 {'、'.join(names)}{more}，共失败 {info['fails']} 次" if names else ""


def _gb(value: Any) -> str:
    return f"{value / 1024 ** 3:.1f} GB" if type(value) in (int, float) and value > 0 else ""


def _duration(seconds: int) -> str:
    minutes = max(1, round(seconds / 60))
    if minutes < 60:
        return f"{minutes} 分钟"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours} 小时" + (f" {minutes} 分钟" if minutes else "")
    days, hours = divmod(hours, 24)
    return f"{days} 天" + (f" {hours} 小时" if hours else "")


def describe(event: dict, *, recovered: bool = False) -> Notice:
    rule = event.get("rule_id")
    raw = event.get("raw") if isinstance(event.get("raw"), dict) else {}
    target = _clean(event.get("target"))
    account = f"账号 {target or '未知'}"
    count = _int(event.get("count")) or 1

    if rule == "NODE-902":
        if recovered:
            seconds = _int(raw.get("offline_seconds"))
            return Notice("节点已恢复", f"中断约 {_duration(seconds)}。" if seconds else "已重新上报心跳。")
        return Notice("节点失联", "未收到心跳，可能是关机、断网或 Agent 停止。", "非计划维护请检查服务器状态。")
    if rule == "AGENT-802":
        if recovered:
            return Notice("监控采集已恢复", f"{_clean(event.get('summary'), 200)}。", "失效期间的事件可能不完整。")
        return Notice("监控采集失效", f"{_clean(event.get('summary'), 200)}。", "对应事件可能漏报，请检查 Agent 日志。")
    if rule == "AGENT-803":
        return Notice("监控状态文件损坏", "监控基线已重建，此前的变更可能漏报。", "请核对关键文件与端口，并检查磁盘。")
    if rule in ("RES-711", "RES-712", "RES-713"):
        value, limit = raw.get("value_pct"), raw.get("limit_pct")
        known = type(value) in (int, float) and type(limit) in (int, float)
        name, action = {"RES-711": ("磁盘空间不足", "写满后服务可能停止，请尽快清理。"),
                        "RES-712": ("内存不足", "服务可能被系统终止，请检查占用进程。"),
                        "RES-713": ("系统负载过高", "请检查占用 CPU 的进程，陌生程序可能是挖矿。")}[rule]
        if recovered:
            return Notice({"RES-711": "磁盘空间已恢复", "RES-712": "内存已恢复",
                           "RES-713": "系统负载已恢复"}[rule], f"当前 {value:g}%。" if known else "已低于阈值。")
        minutes = _int(raw.get("duration_sec")) // 60
        return Notice(name, f"{'根分区' if rule == 'RES-711' else '当前'} {value:g}%，阈值 {limit:g}%"
                      + (f"，已持续 {minutes} 分钟。" if minutes else "。") if known
                      else _clean(event.get("summary"), 200), action)
    if rule == "RES-714":
        detail = f"{_clean(event.get('summary'), 300)}。"
        if recovered:
            return Notice("存储阵列已恢复", detail)
        name, action = {
            "failed": ("存储阵列失效", "数据可能无法访问，请立即检查硬盘。"),
            "rebuilding": ("存储阵列正在重建", "完成前缺少冗余保护，请先确认备份可用。"),
            "errors": ("存储阵列读写错误", "可能有硬盘故障，请确认备份并检查硬盘。"),
        }.get(raw.get("state") if isinstance(raw.get("state"), str) else "",
              ("存储阵列降级", "再坏一块盘可能丢数据，请确认备份并尽快换盘。"))
        return Notice(name, detail, action)
    if rule == "RES-715":
        detail = f"{_clean(event.get('summary'), 300)}。"
        reasons = raw.get("reasons") if isinstance(raw.get("reasons"), list) else []
        if raw.get("check") == "temp":
            return (Notice("硬盘温度已恢复", detail) if recovered
                    else Notice("硬盘温度过高", detail, "请检查风扇与散热。"))
        if recovered:
            return Notice("硬盘健康已恢复", detail)
        if "self_check" in reasons:
            return Notice("硬盘即将故障", detail, "请立即备份并尽快换盘。")
        if reasons and set(reasons) <= {"wear", "hot"}:
            return Notice("固态硬盘寿命将尽", detail, "请确认备份并安排更换。")
        return Notice("硬盘出现坏扇区" if "sectors" in reasons else "硬盘健康指标异常", detail,
                      "请确认备份，数量继续增加时尽快换盘。")
    if rule == "DOCK-502":
        if raw.get("event_kind") == "auto_restart":
            return Notice("容器反复重启", f"容器 {target}，累计重启 {_int(raw.get('restart_count')) or count} 次。",
                          "请查看容器日志。")
        code = raw.get("exit_code")
        why = "内存不足被终止" if raw.get("oom_killed") is True else f"退出码 {code}" if type(code) is int else "原因未知"
        return Notice("容器异常退出", f"容器 {target}，{why}。", "请查看容器日志。")
    if rule == "NET-305":
        return Notice("关键端口已恢复", f"端口 {target}")
    if rule == "NET-304":
        return Notice("关键端口停止监听", f"端口 {target}，对应服务可能已停止。", "非计划维护请检查该服务。")
    if rule == "SSH-102":
        way = {"password": "，密码认证", "publickey": "，公钥认证"}.get(_clean(raw.get("method")), "")
        attack = cross_node_attack(raw)
        if attack:
            return Notice("攻击来源登录成功", f"该 IP 24 小时内曾攻击{attack}；现已登录{account}{way}。",
                          "非本人操作请立即断开会话并更换凭据。")
        brute = raw.get("correlated_brute_force")
        if isinstance(brute, dict):
            fails = _int(brute.get("prior_explicit_fails"))
            return Notice("疑似 SSH 爆破成功",
                          f"同一 IP {f'失败 {fails} 次' if fails else '多次失败'}后登录成功，{account}{way}。",
                          "非本人操作请立即断开会话并更换凭据。")
        return Notice("SSH 登录成功", f"{account}{way}。", "非本人操作请立即排查。")
    if rule == "PRIV-103":
        command = _clean(raw.get("command"), 200)
        switched = _clean(raw.get("su_target"))
        if switched:
            failed = raw.get("outcome") == "auth_failed"
            return Notice("su 切换失败" if failed else "su 切换账号",
                          f"{account} 尝试切换到 {switched}，认证失败。" if failed else f"{account} 切换到 {switched}。",
                          "非本人操作请排查近期登录。")
        if raw.get("outcome") == "command" or command and not raw.get("outcome"):
            return Notice("sudo 提权执行", f"{account} 执行：{command or '未记录'}", "非预期操作请排查。")
        return Notice("提权失败", f"{account}，认证失败或权限不足。", "非本人操作请排查近期登录。")
    if rule == "ACCT-104":
        kind = {"useradd": "创建账号", "adduser": "添加账号或组成员", "userdel": "删除账号",
                "deluser": "移除账号或组成员", "usermod": "修改账号", "groupadd": "创建用户组",
                "passwd": "密码管理", "chpasswd": "修改密码",
                "gpasswd": "修改用户组"}.get(_clean(raw.get("operation")), "账号或密码变更")
        return Notice("系统账号变更", kind + (f"：{target}" if target else "") + "。",
                      "安装软件也可能触发，非预期变更请立即排查。")
    if rule == "FIM-201":
        change = {"created": "新增", "deleted": "删除", "chmod": "权限变更",
                  "type_changed": "类型变更"}.get(_clean(raw.get("change")), "修改")
        return Notice("关键文件变动", f"{change}：{target or '路径未知'}", "非预期变更请立即排查。")
    if rule == "PROC-301":
        exe = _clean(raw.get("exe"), 200)
        if exe.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
            return Notice("可疑进程", f"从临时目录运行：{exe}", "来源不明请立即排查。")
        return Notice("可疑进程", f"程序文件已删除但仍在运行：{exe or target}",
                      "软件更新后未重启也会触发，否则请立即排查。")
    if rule == "PROC-302":
        return Notice("高危命令", _clean(raw.get("cmdline") or event.get("summary"), 200),
                      "疑似反弹 Shell、挖矿或下载执行，非本人操作请立即排查。")
    if rule == "DOCK-501":
        powers = [text for key, text in (("privileged", "特权模式"), ("root_mount", "挂载宿主机根目录"))
                  if raw.get(key) is True]
        return Notice("容器权限过高", f"容器 {target}：{'、'.join(powers) or '高权限配置'}。", "非业务必需请收紧权限。")
    if rule == "WEB-402":
        return Notice("Web 攻击尝试", f"收到 {count} 次注入或路径穿越请求，不代表攻击成功。", "请核对网站日志。")
    if rule == "FRP-601":
        return Notice("FRP 认证失败", f"共 {count} 次，可能是 Token 不匹配或外部试探。", "请核对来源与两端配置。")
    if rule == "FRP-603":
        return Notice("FRP 连接失败", "客户端登录或隧道启动失败，穿透服务可能中断。", "请检查服务端与两端配置。")
    if rule == "TRAF-701":
        pct, quota, used = raw.get("used_pct"), raw.get("quota_gb"), _gb(raw.get("used_bytes"))
        known = type(pct) in (int, float) and type(quota) in (int, float) and used
        return Notice("流量配额已用尽" if known and pct >= 100 else "流量配额预警",
                      f"本期已用 {used} / {quota:g} GB（{pct:g}%）。" if known else _clean(event.get("summary"), 300))
    if rule == "TRAF-702":
        total, limit = _gb(raw.get("total_bytes")), raw.get("threshold_gb")
        known = total and type(limit) in (int, float)
        return Notice("单日流量超限",
                      f"{_clean(raw.get('day_key')) or '当日'} 双向 {total}，阈值 {limit:g} GB。" if known
                      else _clean(event.get("summary"), 300))
    if rule == "HUB-900":
        user = _clean(raw.get("username")) or target or "未知"
        if raw.get("via_recovery") is True:
            return Notice("看板恢复码登录", f"账号 {user}。", "非本人操作请立即更换密码。")
        return Notice("看板新 IP 登录", f"账号 {user}，该 IP 首次出现。", "非本人操作请立即更换密码。")
    if rule == "HUB-901":
        scope = {"ip": "同一来源 IP", "username": "同一账号", "global": "全局累计",
                 "recovery_rebind": "恢复重绑"}.get(_clean(raw.get("scope")), "登录")
        return Notice("看板登录受限", f"{scope} 验证失败 {count} 次，已自动限制登录。")
    if rule == "TEST-000":
        return Notice("测试消息", "推送配置正常。")
    return Notice(_clean(event.get("title")) or "新告警", _clean(event.get("summary"), 300) or "无详细说明。")


def render(event: dict, *, recovered: bool = False) -> str:
    """Render a redacted event. Original evidence stays at the end."""
    notice = describe(event, recovered=recovered)
    level = "🟢" if recovered else LEVELS.get(str(event.get("severity") or "").lower(), LEVELS["info"])
    node = _clean(event.get("node_name") or event.get("node_id")) or "-"
    lines = [f"{level} {notice.headline} · {node}", notice.what]
    if notice.action:
        lines.append(notice.action)
    lines += ["", "—— 技术信息 ——"]
    ts = event.get("ts")
    if type(ts) is int and 0 < ts < 2 ** 33:
        lines.append("时间：" + time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)))
    lines.append(f"服务器：{node}")
    if event.get("src_ip"):
        lines.append(f"来源 IP：{_clean(event.get('src_ip'))}")
    lines.append(f"规则：{_clean(event.get('rule_id')) or '-'}")
    lines.append(f"原始记录：{_clean(event.get('title'), 200) or '-'}；{_clean(event.get('summary'), DETAIL_LIMIT) or '-'}")
    return "\n".join(lines)
