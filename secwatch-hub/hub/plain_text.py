"""Plain-language alert text for readers without server experience.

State only what the evidence shows. Agent fields are untrusted: check types and
collapse whitespace so a crafted value cannot forge extra lines.
"""

from __future__ import annotations

import time
from typing import Any, NamedTuple

LEVELS = {"critical": "🔴 严重", "high": "🟠 重要", "medium": "🟡 留意", "info": "🔵 提示"}
HELP = "找懂服务器的人处理"
DETAIL_LIMIT = 600


class Notice(NamedTuple):
    headline: str
    what: str
    check: str = ""
    action: str = ""


def _clean(value: Any, limit: int = 120) -> str:
    text = " ".join(str(value).split()) if type(value) in (str, int, float) else ""
    return text if len(text) <= limit else text[:limit] + "…"


def _int(value: Any) -> int:
    return value if type(value) is int and value > 0 else 0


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


def _file_role(path: str) -> str:
    for marker, role in (
        ("authorized_keys", "它决定谁能免密码登录服务器。"),
        ("sudoers", "它决定谁能获得最高权限。"),
        ("/etc/passwd", "它记录服务器上的账号。"),
        ("/etc/shadow", "它保存账号的密码信息。"),
        ("sshd_config", "它控制远程登录的规则。"),
        ("cron", "它控制定时自动运行的任务。"),
        ("systemd", "它控制开机和后台自动运行的程序。"),
    ):
        if marker in path:
            return role
    return "它属于重点保护的系统文件。"


def describe(event: dict, *, recovered: bool = False) -> Notice:
    rule = event.get("rule_id")
    raw = event.get("raw") if isinstance(event.get("raw"), dict) else {}
    node = _clean(event.get("node_name") or event.get("node_id")) or "服务器"
    target = _clean(event.get("target"))
    ip = _clean(event.get("src_ip"))
    source = f"来自 {ip} 的设备" if ip else "来源不明的设备"
    count = _int(event.get("count")) or 1

    if rule == "NODE-902":
        if recovered:
            seconds = _int(raw.get("offline_seconds"))
            return Notice(f"{node} 恢复联系",
                          "看板又能收到这台服务器的消息了" + (f"，中断约 {_duration(seconds)}。" if seconds else "。"),
                          action="打开你的网站或服务，确认能正常使用。中断期间的记录可能不完整。")
        return Notice(f"{node} 失去联系",
                      "看板收不到这台服务器的消息。可能是关机、断网，也可能只是监控程序停了。",
                      "你是否正在重启或维护它？它上面的网站或服务还能打开吗？",
                      f"如果不是维护，去服务商后台查看它是否在运行。服务也打不开时，尽快{HELP}。")
    if rule == "NET-305":
        return Notice(f"{node} 的服务端口已恢复", f"之前停止的端口 {target} 又开始工作了。",
                      action="打开对应的服务，确认能正常使用。")
    if rule == "NET-304":
        return Notice(f"{node} 有重要服务可能停了", f"你指定要盯住的端口 {target} 连续检查都没有程序在工作。",
                      "你是否正在重启或更新这个服务？", f"如果不是，打开对应服务试试。打不开就{HELP}。")
    if rule == "SSH-102":
        user = target or "未知账号"
        way = {"password": "用密码", "publickey": "用密钥"}.get(_clean(raw.get("method")), "")
        brute = raw.get("correlated_brute_force")
        if isinstance(brute, dict):
            fails = _int(brute.get("prior_explicit_fails"))
            return Notice(f"{node} 可能被人试出了登录方式",
                          f"{source}先登录失败{f' {fails} 次' if fails else '多次'}，随后{way}成功登录了账号 {user}。",
                          "刚才反复尝试登录的是你本人或同事吗？",
                          f"如果不是，按服务器已被入侵对待，立即{HELP}。联系不上人时，可先在服务商后台关机，网站和服务会随之中断。")
        return Notice(f"有人登录了 {node}", f"{source}{way}成功登录了账号 {user}。",
                      "这个时间登录的是你本人、同事或你的自动化工具吗？",
                      f"如果都不是，说明登录密码或密钥可能已泄露，立即{HELP}。")
    if rule == "PRIV-103":
        user = target or "未知账号"
        command = _clean(raw.get("command"), 200)
        if raw.get("outcome") == "command" or command and not raw.get("outcome"):
            return Notice(f"{node} 上有账号使用了管理员权限",
                          f"账号 {user} 以管理员权限运行了命令：{command or '未记录'}",
                          "这是你、同事或已安装的软件在操作吗？", "如果认不出来，把这条消息发给懂服务器的人核对。")
        return Notice(f"{node} 上有人获取管理员权限失败",
                      f"有人尝试取得账号 {user} 的权限或使用管理员权限，没有通过验证。",
                      "是你或同事输错了密码吗？", f"如果不是，说明可能有人已经进入服务器，尽快{HELP}。")
    if rule == "ACCT-104":
        kind = {"useradd": "新建了账号", "adduser": "添加了账号或组成员", "userdel": "删除了账号",
                "deluser": "移除了账号或组成员", "usermod": "修改了账号", "groupadd": "新建了用户组",
                "passwd": "进行了密码管理操作", "chpasswd": "修改了密码",
                "gpasswd": "修改了用户组"}.get(_clean(raw.get("operation")), "变更了账号或密码")
        return Notice(f"{node} 的账号或密码有变动", f"有人或程序在服务器上{kind}" + (f"，涉及 {target}。" if target else "。"),
                      "你或同事刚才改过账号，或安装过软件吗？安装软件有时会自动建账号。",
                      f"如果都没有，可能有人在给自己留后门，立即{HELP}。")
    if rule == "FIM-201":
        change = {"created": "新增", "deleted": "被删除", "chmod": "权限被修改",
                  "type_changed": "类型被改变"}.get(_clean(raw.get("change")), "被修改")
        return Notice(f"{node} 的重要文件有变动", f"文件 {target or '（路径未知）'} {change}。{_file_role(target)}",
                      "你或同事刚才改过设置、装过或更新过软件吗？", f"如果都没有，先不要改动或删除它，尽快{HELP}。")
    if rule == "PROC-301":
        exe = _clean(raw.get("exe"), 200)
        if exe.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
            what = f"有程序从临时目录运行：{exe}。正常软件很少这样做，恶意程序常这样做。"
        else:
            what = f"有程序还在运行，但它的文件已被删除：{exe or target}。软件更新后没有重启会这样，恶意程序隐藏自己也会这样。"
        return Notice(f"{node} 上有可疑程序在运行", what, "你或同事刚才更新或安装过软件吗？",
                      f"如果没有，或认不出这个程序，立即{HELP}。")
    if rule == "PROC-302":
        return Notice(f"{node} 上有程序的行为很可疑",
                      f"有程序的启动命令很像挖矿、远程控制或下载后直接运行：{_clean(raw.get('cmdline') or event.get('summary'), 200)}",
                      "这是你或同事正在运行的安装脚本或工具吗？", f"如果不是，按服务器可能已被入侵对待，立即{HELP}。")
    if rule == "DOCK-501":
        powers = [text for key, text in (("privileged", "拥有接近整台服务器的权限"), ("root_mount", "能访问服务器上的所有文件"))
                  if raw.get(key) is True]
        return Notice(f"{node} 上有容器权限过大", f"容器 {target} {'，并且'.join(powers) or '的权限设置过高'}。它一旦被攻破，整台服务器都会受影响。",
                      "这个容器是你装的吗？它的安装说明是否要求这种权限？有些管理工具确实需要。",
                      f"如果不认识它，立即{HELP}。如果认识但不确定是否需要，可以稍后请人核对。")
    if rule == "WEB-402":
        return Notice(f"有人在试探 {node} 上的网站漏洞",
                      f"{source}发来 {count} 次带攻击特征的访问。这只说明有人在尝试，不代表已经得手。",
                      "网站现在能正常打开吗？内容有没有异常？", f"网站正常时不用慌，保持软件更新即可。网站异常或反复收到此提醒时，{HELP}。")
    if rule == "FRP-601":
        return Notice(f"{node} 的内网穿透有人验证失败", f"{source}连接 FRP 时密钥不对，共 {count} 次。",
                      "你最近改过 FRP 的密钥，或新加过设备吗？", f"如果改过，检查两边密钥是否一致。如果没有，可能有人在试探，反复出现时{HELP}。")
    if rule == "FRP-603":
        return Notice(f"{node} 的内网穿透连接失败", "FRP 没能连上或没能启动，通过它访问的服务可能暂时打不开。",
                      "通过 FRP 访问的服务还能打开吗？", f"如果能打开，多半已自动恢复。打不开就{HELP}。")
    if rule == "TRAF-701":
        pct, quota = raw.get("used_pct"), raw.get("quota_gb")
        used = _gb(raw.get("used_bytes"))
        known = type(pct) in (int, float) and type(quota) in (int, float) and used
        over = known and pct >= 100
        return Notice(f"{node} 本期流量{'已用完' if over else '快用完了'}",
                      f"本计费周期已用 {used}，占套餐 {quota:g} GB 的 {pct:g}%。" if known else _clean(event.get("summary"), 300),
                      "最近的使用量和平时差不多吗？",
                      "到服务商后台核对用量，并确认超额后是扣费、限速还是停机。用量明显异常时，" + HELP + "。")
    if rule == "TRAF-702":
        total, limit = _gb(raw.get("total_bytes")), raw.get("threshold_gb")
        day = _clean(raw.get("day_key"))
        known = total and type(limit) in (int, float)
        return Notice(f"{node} 单日流量偏高",
                      f"{day or '当天'} 上传和下载共 {total}，超过了设定的 {limit:g} GB。" if known else _clean(event.get("summary"), 300),
                      "这一天有备份、大文件下载，或看视频较多吗？",
                      f"如果都没有，在看板的「今日流量」查看是什么时候升高的，再{HELP}。")
    if rule == "HUB-900":
        user = _clean(raw.get("username")) or target or "管理员"
        if raw.get("via_recovery") is True:
            return Notice("有人用恢复码登录了监控看板", f"{source}用一次性恢复码登录了账号 {user}。恢复码通常只在丢失验证器时使用。",
                          "是你本人在找回账号吗？", f"如果不是，恢复码和密码可能都已泄露，立即更换看板密码并{HELP}。")
        return Notice("有人从新地址登录了监控看板", f"{source}登录了账号 {user}，这个地址以前没有出现过。",
                      "是你本人吗？更换网络、用手机流量或开代理都会变成新地址。",
                      "如果不是，立即更换看板密码，并退出其他已登录的设备。")
    if rule == "HUB-901":
        scope = _clean(raw.get("scope"))
        who = {"username": "有人对同一个账号", "global": "短时间内，各处的登录加起来",
               "recovery_rebind": "有人在重新绑定两步验证时"}.get(scope, source)
        return Notice("有人反复登录监控看板失败", f"{who}连续验证失败 {count} 次，看板已自动限制登录。",
                      "是你或同事输错了密码吗？", "如果是，稍等一会再试。如果不是，看板已在限制，确认密码够强并开启两步验证。")
    if rule == "TEST-000":
        return Notice("测试消息", "推送设置正常，你能收到 SecWatch 的提醒。", action="不用处理。")
    return Notice(f"{node}：{_clean(event.get('title')) or '有新的提醒'}",
                  _clean(event.get("summary"), 300) or "没有更多说明。",
                  "这是你或同事刚才的操作吗？", f"如果不是，或看不明白，{HELP}。")


def render(event: dict, *, recovered: bool = False) -> str:
    """Render a redacted event. Original evidence stays at the end for whoever helps."""
    notice = describe(event, recovered=recovered)
    level = "🟢 已恢复" if recovered else LEVELS.get(str(event.get("severity") or "").lower(), LEVELS["info"])
    lines = [f"{level}｜{notice.headline}", "", f"发生了什么：{notice.what}"]
    if notice.check:
        lines.append(f"先确认：{notice.check}")
    if notice.action:
        lines.append(f"怎么办：{notice.action}")
    if notice.check:
        lines.append("确认没问题后标记已处理即可，标记只更新记录，不会改动服务器。")
    lines += ["", "—— 技术信息 ——"]
    ts = event.get("ts")
    if type(ts) is int and 0 < ts < 2 ** 33:
        lines.append("时间：" + time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)))
    lines.append(f"服务器：{_clean(event.get('node_name') or event.get('node_id')) or '-'}")
    if event.get("src_ip"):
        lines.append(f"来源 IP：{_clean(event.get('src_ip'))}")
    lines.append(f"规则：{_clean(event.get('rule_id')) or '-'}")
    lines.append(f"原始记录：{_clean(event.get('title'), 200) or '-'}；{_clean(event.get('summary'), DETAIL_LIMIT) or '-'}")
    return "\n".join(lines)
