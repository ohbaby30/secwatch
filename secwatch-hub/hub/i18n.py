"""Hub language selection and translations. Chinese source strings are the message keys."""

import re

from hub import collector_health, english, rules
from hub.english import quantity

LANGUAGES = ("zh", "en")


def accept_language(header):
    selected, best = "zh", 0
    for item in header.lower().split(","):
        tag, _, params = item.strip().partition(";")
        lang = tag.strip().split("-", 1)[0]
        if lang not in LANGUAGES:
            continue
        if params and not re.fullmatch(r"q=(?:0|1|0?\.[0-9]{1,3}|1\.0{1,3})", params.strip()):
            continue
        weight = float(params.strip()[2:]) if params else 1
        if best < weight <= 1:
            selected, best = lang, weight
    return selected


def request_language(db, headers, guest):
    override = headers.get("X-SecWatch-Lang")
    if guest and override in LANGUAGES:
        return override
    return db.ui_language() or accept_language(headers.get("Accept-Language", ""))


ERRORS = {
    "Not Found": "Not Found",
    "语言必须为 zh 或 en": "Language must be zh or en.",
    "会话已过期，请重新登录": "Session expired. Sign in again.",
    "体验账号仅允许只读访问": "Guest accounts have read-only access.",
    "请求连接数已达上限": "Connection limit reached.",
    "无效的请求体长度": "Invalid content length.",
    "请求体过大": "Request body too large.",
    "未登录": "Authentication required.",
    "未登录或会话已过期": "Authentication required or session expired.",
    "当前为恢复码受限会话，请先完成两步验证重新绑定": "Restricted recovery session. Reconfigure two-factor authentication first.",
    "缺少 CSRF 校验头": "Missing or invalid CSRF header.",
    "体验会话已结束": "Guest session ended.",
    "节点不存在": "Node not found.",
    "上报内容嵌套过深": "Report exceeds the nesting limit.",
    "规则不存在": "Rule not found.",
    "验证请求较多，请稍后重试": "Too many authentication requests. Try again later.",
    "无效请求": "Invalid request.",
    "密码需 10 至 128 位": "Password must contain 10 to 128 characters.",
    "无效的请求体": "Invalid request body.",
    "无效请求体": "Invalid request body.",
    "请输入用户名和密码": "Enter a username and password.",
    "用户不存在": "User not found.",
    "两步验证已开启，如需重置请先关闭": "Disable two-factor authentication before resetting it.",
    "账号认证设置已变更，请刷新后再试": "Authentication settings changed. Refresh the page and try again.",
    "此两步验证设置页已失效，请重新生成密钥和二维码": "Setup expired. Generate a new secret and QR code.",
    "当前密码错误": "Incorrect current password.",
    "动态验证码错误，请确认设备时间同步后重试": "Invalid one-time code. Check the device clock and try again.",
    "两步验证码错误": "Invalid two-factor authentication code.",
    "两步验证码已使用，请等待下一组动态码": "Code already used. Wait for the next code.",
    "尚未开启两步验证": "Two-factor authentication is disabled.",
    "仅恢复码受限会话可使用此重绑接口": "A recovery session is required to reconfigure two-factor authentication.",
    "当前账号未启用两步验证": "Two-factor authentication is disabled for this account.",
    "恢复会话已过期，请重新登录": "Recovery session expired. Sign in again.",
    "重绑二维码已过期，请重新验证密码并生成新密钥": "Recovery QR code expired. Verify your password and generate a new secret.",
    "新两步验证码错误，请确认设备时间同步后重试": "Invalid code for the new authenticator. Check the device clock and try again.",
    "暂时无法完成重绑，请稍后重试": "Unable to complete authenticator setup. Try again later.",
    "账号认证状态已变更，请重新登录": "Authentication state changed. Sign in again.",
    "新密码长度不能少于 10 位": "The new password must contain at least 10 characters.",
    "原密码错误": "Incorrect current password.",
    "缺少 Agent Bearer Token": "Missing Agent bearer token.",
    "无效或已禁用的节点 Token": "Invalid or disabled node token.",
    "节点请求频率超限": "Node request rate limit exceeded.",
    "托管脚本不存在": "Hosted script not found.",
    "不支持的上报编码": "Unsupported report encoding.",
    "无效的 JSON 负载": "Invalid JSON payload.",
    "需要完整上报": "A full report is required.",
    "还原后请求体过大": "Reconstructed request body too large.",
    "无效的增量上报": "Invalid incremental report.",
    "collectors 必须为最多 64 项的字符串列表": "collectors must be a list of up to 64 strings.",
    "events 必须为对象列表": "events must be a list of objects.",
    "单次上报最多 500 条事件": "A report can contain up to 500 events.",
    "metrics 包含无效的指标": "Invalid metric in metrics.",
    "listening_ports 必须为最多 100 项的有效监听对象列表": "listening_ports must contain up to 100 valid listener objects.",
    "service_clients 无效或超过 200 项": "Invalid service_clients list or more than 200 entries.",
    "节点事件上报频率超限": "Node event rate limit exceeded.",
    "无效 batch_id": "Invalid batch_id.",
    "无效 event_uid": "Invalid event_uid.",
    "上报包含 Hub 专属规则": "Report contains a Hub-only rule.",
    "上报暂时无法持久化，请稍后重试": "Unable to store the report. Try again later.",
    "事件不存在": "Event not found.",
    "无效的状态值": "Invalid event status.",
    "参数无效": "Invalid parameters.",
    "expected_status 参数无效": "Invalid expected_status.",
    "节点名称不能为空": "Node name is required.",
    "节点不存在或无更新项": "Node not found or no changes supplied.",
    "node_ids 必须为字符串列表": "node_ids must be a list of strings.",
    "没有可排序的有效节点": "No valid nodes to reorder.",
    "配额或重置日格式无效": "Invalid quota or reset day.",
    "配额必须为有限数值": "Quota must be a finite number.",
    "校准已用流量格式无效": "Invalid traffic usage adjustment.",
    "校准已用流量超出范围": "Traffic usage adjustment out of range.",
    "keys 必须为最多 256 项的有效字符串列表": "keys must be a list of up to 256 valid strings.",
    "此事件已处理": "This event has already been reviewed.",
    "此事件不支持来源 IP 加白": "The source IP cannot be added to the allowlist for this event.",
    "至少填写一项匹配条件（IP/CIDR、规则编号、分类或关键字）": "Specify an IP address or CIDR, rule ID, category or keyword.",
    "Telegram Bot Token 必须是字符串": "Telegram bot token must be a string.",
    "Telegram Bot Token 格式无效": "Invalid Telegram bot token format.",
    "通知冷却时间须为 0 至 604800 的整数秒": "The notification cooldown must be a whole number of seconds from 0 to 604800.",
    "Webhook URL 必须为合法 HTTP/HTTPS 地址（禁止回环、链路本地及云元数据地址）":
        "Use a valid HTTP or HTTPS webhook URL. Loopback, link-local and cloud metadata addresses are prohibited.",
    "实时连接数已达上限": "Live stream connection limit reached.",
    "恢复码无效或已使用": "Invalid or previously used recovery code.",
    "用户名或密码错误": "Incorrect username or password.",
    "请输入两步验证码": "Enter a two-factor authentication code.",
    "请输入有效的两步验证码": "Enter a valid two-factor authentication code.",
    "账号认证设置已变更，请重新登录": "Authentication settings changed. Sign in again.",
    "未知操作": "Unknown operation.",
    "有效期须为 1 至 8760 个整小时": "Validity must be a whole number of hours from 1 to 8760.",
    "账号限 1 至 48 位英文字母、数字、点、下划线或短横线":
        "Use 1 to 48 ASCII letters, digits, periods, underscores or hyphens for the username.",
    "请检查密码和备注（最多 120 字）": "Check the password and note. Notes are limited to 120 characters.",
    "账号已存在": "Account already exists.",
    "无效的体验账号": "Invalid guest account.",
    "体验账号不存在": "Guest account not found.",
    "剩余有效期不能超过 365 天": "Remaining validity cannot exceed 365 days.",
    "仅可选采集器支持确认停用": "Only optional collectors can be retired.",
    "未找到该采集器记录": "Collector record not found.",
    "节点离线或采集记录已过期，恢复上报后才能确认停用":
        "The node is offline or the collector record is stale. Wait for reporting to resume before retirement.",
    "仅未配置或未安装且处于降级状态的可选采集器可确认停用":
        "Retirement requires a degraded optional collector that is unconfigured or missing a dependency.",
    "Telegram 用户 ID 必须是逗号分隔的正整数，最多填写 256 个": "Enter up to 256 comma-separated positive Telegram user IDs.",
    "Hub 正在停止": "Hub is shutting down.",
    "尚未配置 Telegram Bot 或 Webhook URL": "Configure a Telegram bot or webhook URL first.",
}


def error_message(message, lang):
    if lang != "en":
        return message
    retry = re.fullmatch(r"(登录|密码验证|验证)失败次数过多，请在 ([0-9]+) 秒后重试", message)
    if retry:
        kind = {"登录": "login attempts", "密码验证": "password checks", "验证": "verification attempts"}[retry[1]]
        return f"Too many failed {kind}. Try again in {quantity(int(retry[2]), 'second')}."
    boolean = re.fullmatch(r"(telegram_interactive|telegram_group_actions|notify_recovery) 必须是布尔值", message)
    if boolean:
        return f"{boolean[1]} must be a boolean."
    return ERRORS.get(message, "Request failed.")


BADGES = {
    "待审核": ("open", "Open"), "已处理": ("resolved", "Resolved"),
    "已忽略": ("ignored", "Ignored"), "自动归档": ("auto_archived", "Auto-archived"),
}
REASONS = {
    "等待核实，审核操作仅更新看板记录，未更改服务器": "Awaiting review. Review actions only update dashboard records.",
    "高危风险需人工复核（最新扫描目标已消失），审核操作仅更新看板记录，未更改服务器":
        "Review required. The latest scan no longer detected the target. Review actions only update dashboard records.",
    "命中白名单规则，入库时自动忽略": "Ignored on ingestion by an allowlist rule.",
    "管理员已忽略此白名单事件，仅更新看板规则或审核记录，未更改服务器":
        "An administrator ignored this allowlisted event. Only dashboard rules or records changed.",
    "管理员手动标记为已忽略，仅更新审核记录，未更改服务器": "Ignored by an administrator. Only the review record changed.",
    "管理员手动标记为已处理，仅更新审核记录，未更改服务器": "Resolved by an administrator. Only the review record changed.",
    "外露服务/代理连接记录（INFO），入库按常规行为自动归档": "Service connection archived on ingestion.",
    "容器启动/常规状态变更记录（INFO），入库按常规行为自动归档": "Routine container state change archived on ingestion.",
    "FRP 正常登录或隧道上线记录（INFO），入库按常规行为自动归档": "FRP login or tunnel activation archived on ingestion.",
    "常规行为记录（INFO），入库自动归档，无需人工处置": "Informational event archived on ingestion. No review required.",
    "Fail2ban 动作日志按规则自动归档，当前封禁状态未知": "Fail2ban action archived. Current ban status unknown.",
    "SSH 认证异常按外围扫描规则自动归档，未判定登录结果":
        "SSH authentication anomaly archived by perimeter policy. Login outcome unknown.",
    "未记录 2xx 或 3xx 响应，按外围扫描规则自动归档": "No 2xx or 3xx response recorded. Archived by perimeter policy.",
    "按外围扫描规则自动归档，未更改服务器": "Archived by perimeter policy. No server changes made.",
    "节点已恢复上报心跳，失联告警由系统自动归档": "Heartbeat reporting resumed. The outage alert was archived automatically.",
    "后续扫描确认目标已消失或恢复，由系统自动归档": "Archived after a subsequent scan recorded recovery or target disappearance.",
    "已标记为已处理（本机监听端口变更，早于审核时间字段记录或已确认属正常服务）":
        "Listener change marked as resolved. Review time unavailable or service confirmed as expected.",
    "已标记为已处理（历史归档记录，早于审核时间字段记录）": "Historical event marked as resolved before review timestamps were recorded.",
}


def resolution(event, lang):
    badge, reason = rules.describe_event_resolution(event)
    code, label = BADGES.get(badge, ("open", "Open"))
    if lang == "en":
        badge, reason = label, REASONS.get(reason, "")
    return dict(status_code=code, status_badge=badge, status_reason=reason)


HAN = re.compile(r"[\u3400-\u9fff]")


def geo_missing(geo, lang):
    """True if cached names must be looked up again in this language."""
    if geo.get("is_private"):
        return False
    country, city, country_en = geo.get("country_name") or "", geo.get("city") or "", geo.get("country_en")
    if lang == "en":
        return not country_en and bool(HAN.search(country + city) or not country and geo.get("country_code"))
    return bool(country_en) and not country


def localize_geo(geo, lang):
    """Reduce cached names to one language. English output never contains Chinese names."""
    if not geo:
        return geo
    geo = dict(geo)
    names_en = geo.pop("country_en", ""), geo.pop("city_en", "")
    names = geo.get("country_name") or "", geo.get("city") or ""
    if lang == "en":
        if geo.get("is_private"):
            names = "Private network", ""
        elif names_en[0]:
            names = names_en
        geo.update({key: "" for key in ("asn", "org") if HAN.search(geo.get(key) or "")})
        names = ["" if HAN.search(name) else name for name in names]
    elif not names[0]:
        names = names_en
    geo["country_name"], geo["city"] = "" if names[0] == "-" else names[0], names[1]
    return geo


def presentation(event, lang):
    view = english.presentation(event) if lang == "en" else rules.event_presentation(event)
    return {**view, **resolution(event, lang)}


def broadcast(event, lang):
    data = {**event, **resolution(event, lang)}
    if "geo" in event:
        data["geo"] = localize_geo(event["geo"], lang)
    if lang == "en":
        view = english.presentation(event)
        data.update(title=view["display_title"], summary=view["display_summary"])
    return data


def catalog(lang):
    items = rules.list_rules_dict()
    if lang == "en":
        for item in items:
            item["name"], item["description"] = english.RULES[item["rule_id"]]
    return items


def clues(data, lang):
    if data is None:
        return None
    for item in data["events"]:
        rule = item["rule_id"]
        action = item.pop("action")
        if lang == "en":
            name = english.rule_name(rule)
            if rule == "FW-401":
                name = english.FAIL2BAN.get(action, name)
        else:
            name = rules.RULE_CATALOG[rule].name if rule in rules.RULE_CATALOG else rule
            if rule == "FW-401":
                name = {"ban": "Fail2ban 封禁记录", "unban": "Fail2ban 解封记录"}.get(action, name)
        item["name"] = name
    labels = english.LOG_SOURCES if lang == "en" else collector_health.LOG_SOURCES
    data["degraded"] = [labels[key] for key in data["degraded"]]
    data["note"] = ("Based on collected records only. Missing records do not rule out activity. "
                    "A shared IP address does not establish identity." if lang == "en" else
                    "仅基于当前已采集记录，未发现相关记录不代表未发生，同 IP 不代表同一人")
    return data


COMMANDS = {
    "复核近期 SSH 与提权日志": "Review recent SSH and privilege elevation logs",
    "核对账号和用户组": "Verify the account and group memberships",
    "查看账号管理日志": "Review account management logs",
    "核对文件属性（已删除的文件需查备份）": "Check file metadata or consult backups for deleted files",
    "核查关键账号与公钥文件": "Inspect account and authorized key files",
    "核对进程和启动时间，注意 PID 可能复用": "Verify process identity and start time to exclude PID reuse",
    "查看系统日志，核对启动来源": "Identify the launch source in system logs",
    "核查网卡统计与实时活跃连接": "Check interface counters and active connections",
    "核查实时监听端口与进程": "List current listeners and owning processes",
    "核对容器状态": "Check container state",
    "查看容器最近 50 行日志（人工排查）": "Review the last 50 container log entries",
    "核对容器权限、挂载与退出状态": "Inspect container privileges, mounts and exit status",
    "核查该 IP 当前连接状态": "Check active connections for this IP address",
    "核查代理服务访问日志（确认是否通过鉴权）": "Verify authentication in proxy access logs",
    "若为容器部署，核查对应容器与日志": "Identify the proxy container for log review",
    "核查容器部署的代理服务与日志": "Identify containerized proxy services for log review",
    "复核近期 FRP 日志": "Review recent FRP logs",
    "核对实际访问日志": "Review access logs",
    "查看 Web 服务日志，访问记录请按站点配置核对": "Review web server logs and check site-specific access logs",
    "核对 Fail2ban 当前状态": "Check current Fail2ban status",
    "核对内核防火墙日志": "Review kernel firewall logs",
    "复核 FRP 日志": "Review FRP logs",
    "复核认证日志": "Review authentication logs",
    "复核采集服务日志": "Review Agent logs",
    "查看各分区用量": "Check filesystem usage",
    "列出占用最多的目录": "Identify directories with the highest disk usage",
    "查看内存与占用最多的进程": "Check memory usage and top consumers",
    "查看负载与占用最多的进程": "Check load and top CPU consumers",
    "查看 ZFS 存储池状态": "Check ZFS pool status",
    "查看 Btrfs 成员盘": "List Btrfs members",
    "查看 Btrfs 错误计数": "Check Btrfs error counters",
    "查看软 RAID 状态": "Check software RAID status",
    "查看阵列成员盘": "Inspect array members",
    "核对硬盘型号与序列号": "Verify drive models and serial numbers",
    "查看硬盘健康详情": "Inspect drive health",
    "核对 Agent 服务": "Check the Agent service",
    "UFW 封禁来源 IP": "Block the source IP with UFW",
    "nftables 临时封禁参考": "Temporary nftables block",
    "Fail2ban 手动封禁 (sshd)": "Ban the source IP with Fail2ban (sshd)",
    **{f"{table} 立即丢弃来源 IP": f"Drop traffic from the source IP with {table}" for table in ("iptables", "ip6tables")},
    **{f"复核{label}原始日志": f"Review original {english.LOG_SOURCES[key]} logs"
       for key, label in collector_health.LOG_SOURCES.items()},
}


def commands(event, lang, *, include_mutations=True):
    items = rules.build_remediation_commands(event, include_mutations=include_mutations)
    if lang == "en":
        for item in items:
            item["label"] = COMMANDS[item["label"]]
    return items


MESSAGES = {
    "未知服务": "Unknown service",
    "从事件 #{id} 一键加白": "Added to the allowlist from event #{id}",
    "通过 Telegram 告警加白": "Added to the allowlist from a Telegram alert",
    "账号名称过长，无法显示二维码。请在验证器中手动输入密钥。":
        "The account name is too long for a QR code. Enter the secret manually in your authenticator.",
    "✅ 标记已处理": "✅ Resolve", "🔇 忽略": "🔇 Ignore", "📋 排查命令": "📋 Diagnostic commands",
    "🛡️ 本规则加白IP": "🛡️ Allowlist IP for this rule",
    "你没有权限执行此操作": "Permission denied.",
    "此按钮已失效": "This button has expired.",
    "群聊写操作未开启": "Write actions are disabled in group chats.",
    "此操作已处理": "Action already processed.",
    "此事件已失效": "Event no longer available.",
    "确认已失效或属于其他操作者": "Confirmation expired or belongs to another operator.",
    "📋 只读排查命令": "📋 Read-only diagnostic commands",
    "此事件没有预设的只读排查命令。": "No read-only diagnostic commands available for this event.",
    "已为当前节点的 {rule} 加白 {ip}，事件已忽略": "Added {ip} to the allowlist for {rule} on this node. Event ignored.",
    "⚠️ 确认仅加白 {ip} ({rule})": "⚠️ Allowlist only {ip} ({rule})",
    "↩️ 取消": "↩️ Cancel",
    "已标记为已处理": "Resolved", "已忽略": "Ignored", "已处理": "Resolved", "已恢复": "Recovered", "状态": "Status",
    "在线": "Online", "离线": "Offline", "未知": "Unknown", "停用": "Disabled", "暂无数据": "No data",
    "当前没有待处理的高危告警。": "No open high-severity or critical alerts.",
    "SecWatch 状态\n节点 {total_nodes} 台 · 在线 {online_nodes} · 离线 {offline_nodes}\n待处理高危告警 {open_high_alerts} · 24h 攻击 {attacks_24h} 次":
        "SecWatch status\nNodes {total_nodes} · Online {online_nodes} · Offline {offline_nodes}\n"
        "Open high and critical alerts {open_high_alerts} · Attack events (24h) {attacks_24h}",
    "本期流量": "Billing cycle usage",
}


def tr(lang, key, **values):
    if lang == "en":
        key = MESSAGES[key] if key in MESSAGES else ERRORS[key]
    return key.format(**values)


def backlog(info, lang):
    size, stale, days = info["db_mb"], info["stale"], info["days"]
    if lang == "en":
        lines = ["SecWatch · Data backlog"]
        if size:
            lines.append(f"Database size: {size} MB")
        if stale:
            lines.append(f"{quantity(stale, 'high-severity or critical alert')} open for more than {quantity(days, 'day')}. "
                         "Automatic deletion is disabled for open alerts.")
            lines.append("Review these alerts in the dashboard and apply a bulk action.")
        else:
            lines.append("Consider reducing retention periods with SECWATCH_RETENTION_*.")
    else:
        lines = ["SecWatch · 数据积压提醒"]
        if size:
            lines.append(f"数据库 {size} MB")
        if stale:
            lines.append(f"{stale} 条高危告警超过 {days} 天未处理，不会自动清理")
            lines.append("请在看板顶部确认并批量处理")
        else:
            lines.append("可调低 SECWATCH_RETENTION_* 保留天数")
    return "\n".join(lines)


def review_result(lang, status, *, updated=None, allowlisted=None, related=0):
    resolved = status == "resolved"
    if updated is not None:
        label = tr(lang, "已处理" if resolved else "已忽略")
        if lang == "en":
            note = f"{label}. Additional related alerts {label.lower()}: {updated}."
        else:
            note = f"{label}，另有 {updated} 条同类一并{label[1:]}"
    elif allowlisted:
        ip, rule = allowlisted
        note = tr(lang, "已为当前节点的 {rule} 加白 {ip}，事件已忽略", ip=ip, rule=rule)
    else:
        note = tr(lang, "已标记为已处理" if resolved else "已忽略")
    button = ""
    if related:
        if lang == "en":
            note += f"\n{quantity(related, 'related alert')} still open"
            button = ("Resolve" if resolved else "Ignore") + f" {quantity(related, 'related alert')}"
        else:
            note += f"\n另有 {related} 条同类告警待处理"
            button = f"一并{'处理' if resolved else '忽略'} {related} 条"
    return "\n\nTelegram · " + note, button


def pending_more(lang, remaining):
    if lang == "en":
        return f"View {quantity(remaining, 'additional open alert')} of high or critical severity on the dashboard."
    return f"还有 {remaining} 条待处理高危告警，可在看板查看。"


def more_nodes(lang, remaining):
    return f"\n… {quantity(remaining, 'additional node')}" if lang == "en" else f"\n… 另有 {remaining} 台节点"


HELP_TEXT = (
    "SecWatch Hub\n"
    "/status 查看节点状态、告警和流量\n"
    "/pending 查看最近待处理的高危告警\n"
    "/help 查看帮助\n"
    "告警按钮可标记已处理、忽略、查看排查命令，或确认后为当前节点和规则加白来源 IP。"
)
MESSAGES[HELP_TEXT] = (
    "SecWatch Hub\n"
    "/status Node health, alerts and traffic\n"
    "/pending Recent open high-severity and critical alerts\n"
    "/help Command reference\n"
    "Use alert buttons to resolve or ignore an event, view diagnostic commands or confirm a source IP "
    "allowlist entry for this node and rule."
)
