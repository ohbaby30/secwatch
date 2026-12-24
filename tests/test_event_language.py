"""English views must never inherit Hub or Agent prose from the stored evidence."""

import json
from pathlib import Path
import sys
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "secwatch-hub"))
from hub import english, i18n, notifier, rules  # noqa: E402

IP = "203.0.113.17"
HAN = r"[\u3400-\u9fff]"
CASES = {
    "SSH-101": ("SSH 认证异常 (×2)", f"来自 {IP} 尝试登录用户: demo", "demo",
                dict(reasons={"password_fail": 1, "invalid_user": 1}, users=["demo"])),
    "SSH-102": ("SSH 登录成功: demo", f"用户 demo 通过 password 从 {IP} 成功登录", "demo", dict(method="password")),
    "PRIV-103": ("sudo 认证失败: demo", "demo 使用 sudo 时认证失败", "demo", dict(outcome="auth_failed", actor="demo")),
    "ACCT-104": ("系统账号或密码变更", "账号 demo 密码已更改", "demo", dict(operation="passwd", user="demo")),
    "FIM-201": ("关键文件类型变化: /etc/demo", "受监控的普通文件被替换", "/etc/demo", dict(change="type_changed", new_type="symlink")),
    "PROC-301": ("可疑路径或已删除进程 (PID 7)", "可疑目录进程 exe=/tmp/demo", "/tmp/demo", dict(pid=7, exe="/tmp/demo", cmdline="demo")),
    "PROC-302": ("高危命令行特征 (PID 7)", "检测到高危命令行特征", "demo", dict(pid=7, cmdline="demo --token fixture")),
    "NET-303": ("新增监听端口 TCP/443", "进程 demo 新开启监听 tcp/443", "tcp/443", dict(proto="tcp", port=443, process="demo")),
    "NET-304": ("关键端口停止监听 TCP/443", "关键监听端口 tcp/443 连续 2 轮扫描未监听", "tcp/443", dict(port=443, miss_count=2)),
    "NET-305": ("关键端口恢复监听 TCP/443", "关键监听端口 tcp/443 已恢复监听", "tcp/443", dict(port=443, proto="tcp")),
    "FW-401": ("Fail2ban 封禁记录 · sshd", f"Fail2ban 规则 sshd 对 {IP} 执行 ban", "sshd", dict(action="ban", jail="sshd")),
    "FW-402": ("防火墙高频拦截 (×2)", f"{IP} 触发防火墙拦截 2 次，涉及端口: 22", "22", dict(ports=[22])),
    "WEB-401": ("Web 敏感路径扫描 (×2)", f"{IP} 探测路径: /.env", "/.env", dict(uris=["/.env"], statuses=[404])),
    "WEB-402": ("Web 注入/路径穿越探测 (×2)", f"{IP} 请求高危载荷: /demo", "/demo", dict(uris=["/demo"], statuses=[403])),
    "WEB-403": ("Web 高频异常状态码 (×2)", f"{IP} 短时间触发 2 次 401/403/404 响应", "", dict(error_4xx_count=2)),
    "DOCK-501": ("高危特权或根挂载容器: demo", "容器 demo 以特权模式运行", "demo", dict(name="demo", privileged=True)),
    "DOCK-502": ("容器异常退出: demo", "容器 demo 非正常退出 (退出码 137)", "demo", dict(event_kind="abnormal_exit", exit_code=137)),
    "SVC-501": ("持续 TCP 连接 demo:443", "公网 IP 持续连接（连续 2 次扫描在线，当前 1 条，待核实是否通过代理鉴权）",
                "demo:443", dict(service="demo", connections=1, scans=2)),
    "FRP-601": ("frps 鉴权/Token 失败 (×2)", f"来源 {IP} Token 不匹配或鉴权被拒 2 次", "frps", dict(sample="token mismatch")),
    "FRP-602": ("frps 新建隧道: demo", "代理隧道 [demo] 已注册上线", "demo", dict(role="frps", proxy="demo")),
    "FRP-603": ("frpc 登录或隧道启动失败", "客户端连接失败", "frpc", dict(role="frpc", line="login failed")),
    "TRAF-701": ("月流量配额预警: demo 已达 95.0%", "本周期已用 95 GB / 配额 100 GB（触发 95% 阈值）", "eth0",
                 dict(used_pct=95, used_bytes=95 * 1024**3, quota_gb=100, mode="both", period_key="2026-01-01")),
    "TRAF-702": ("单日流量超限: demo 2026-01-02 已用 101 GB", "主网卡双向总流量已达 101 GB，超过单日阈值 100 GB", "eth0",
                 dict(total_bytes=101 * 1024**3, threshold_gb=100, day_key="2026-01-02")),
    "AGENT-801": ("日志采集存在缺口", "达到单轮读取上限，部分日志已跳过（上限 50 行）", "/var/log/ufw.log",
                  dict(collector="firewall", reason="truncated", limit=50)),
    "AGENT-802": ("监控采集失效", "防火墙日志（权限不足）", "firewall", dict(collectors={"firewall": "permission_denied"})),
    "AGENT-803": ("监控状态文件损坏", "状态文件无法解析，原文件已备份，监控基线已重建，此前的变更可能漏报",
                  "/var/lib/secwatch-agent/state.json", dict(backup="state.json.corrupt-0123456789abcdef")),
    "RES-711": ("根分区使用率过高: 98%", "根分区使用率 98%，达到告警阈值 90%", "disk", dict(value_pct=98, limit_pct=90, duration_sec=300)),
    "RES-712": ("内存使用率过高: 96%", "内存使用率 96%，达到告警阈值 95%", "memory", dict(value_pct=96, limit_pct=95)),
    "RES-713": ("系统负载过高: 130%", "系统负载 130%，达到告警阈值 100%", "load", dict(value_pct=130, limit_pct=100)),
    "RES-714": ("存储阵列降级: md0", "阵列 md0，2 块成员盘中 1 块在线", "md0", dict(kind="md", state="degraded", active=1, total=2)),
    "RES-715": ("硬盘即将故障: sda", "硬盘 sda，自检未通过", "sda", dict(check="health", reasons=["self_check"])),
    "HUB-900": ("陌生 IP 登录监控看板", f"账号 demo 从 {IP} 登录成功（首次出现的新 IP）", "demo", dict(is_new_ip=True, username="demo")),
    "HUB-901": ("来源 IP 登录受限", "该来源 IP 累计验证失败 2 次，来源 IP 登录受限。", "/api/auth/login", dict(scope="ip")),
    "NODE-902": ("节点失联: demo", "节点 demo 超过 90 秒未上报心跳", "node-demo", dict(last_seen_at=1700000000)),
}


def event(rule, **fields):
    title, summary, target, raw = CASES[rule]
    meta = rules.RULE_CATALOG[rule]
    return {**dict(rule_id=rule, title=title, summary=summary, target=target, raw=raw, count=2, status="open",
                   severity=meta.default_severity, category=meta.category, node_id="node-demo", node_name="demo",
                   src_ip=IP, ts=1700000200, whitelisted=0), **fields}


def variants():
    for reason in ("pubkey_fail", "auth_disconnect", "invalid_user", "password_fail"):
        yield event("SSH-101", raw=dict(reasons={reason: 1}))
    brute = {"prior_explicit_fails": 12}
    attack = dict(nodes=["east", "west", "north"], node_count=4, fails=27)
    for method in ("publickey", "password", "keyboard-interactive"):
        for other, local in ((attack, None), (attack, brute), (None, brute), (None, None)):
            yield event("SSH-102", raw=dict(method=method, cross_node_attack=other, correlated_brute_force=local))
    for raw in (dict(su_target="operator", outcome="su"), dict(su_target="operator", outcome="auth_failed"),
                dict(outcome="not_in_sudoers", command="/bin/id", recent_fail_count=3),
                dict(line="su[42]: FAILED SU"), dict(line="sudo: 1 incorrect password attempt"),
                dict(outcome="command", command="/usr/bin/id"),
                dict(command="/bin/systemctl is-active demo.timer", line="sudo: COMMAND=/bin/systemctl is-active demo.timer")):
        yield event("PRIV-103", raw=raw)
    for tool in ("useradd", "usermod", "userdel", "adduser", "deluser", "groupadd", "chpasswd", "gpasswd", "other"):
        yield event("ACCT-104", raw=dict(operation=tool, line="account change"))
    for change in ("created", "deleted", "chmod", "modified"):
        yield event("FIM-201", raw=dict(change=change))
    yield event("PROC-301", raw=dict(exe="/usr/bin/demo (deleted)"))
    yield event("FW-401", raw=dict(action="unban"))
    yield event("FW-401", raw=dict(action="unknown"))
    yield event("WEB-401", raw=dict(status_counts={"200": 1}, uris=["/demo"]))
    yield event("WEB-402", raw=dict(uris=["/demo"]))
    for privileged in (True, False):
        yield event("DOCK-501", raw=dict(privileged=privileged, root_mount=True))
    for error in ("oom", "permission", "not_found", "mount_error", "runtime_error", "unknown"):
        yield event("DOCK-502", raw=dict(event_kind="abnormal_exit", error_kind=error, oom_killed=error == "oom"))
    yield event("DOCK-502", raw=dict(event_kind="auto_restart", restart_count=2, restart_delta=1))
    yield event("DOCK-502", severity="info", raw=dict(state="running"))
    yield event("SVC-501", raw=dict(service="docker:demo", scans=1, connections=3))
    yield event("FRP-602", raw=dict(role="frpc"))
    for mode in ("in", "out", "max"):
        yield event("TRAF-701", raw=dict(used_pct=100, used_bytes=1024**3, quota_gb=1, mode=mode))
    yield event("TRAF-702", raw=dict(total_bytes=1024**3, threshold_gb=0.5, day_key=time.strftime("%Y-%m-%d")))
    for collector in english.LOG_SOURCES:
        yield event("AGENT-801", target="/logs/demo", raw=dict(collector=collector, reason="truncated"))
    yield event("AGENT-801", target="journald", raw=dict(reason="cursor_reset"))
    yield event("AGENT-801", target="frps", raw=dict(collector="frp"))
    for reason in english.FAULTS:
        yield event("AGENT-802", raw=dict(collectors={key: reason for key in english.COLLECTORS}))
    for kind in ("zfs", "btrfs", "md"):
        for state in ("failed", "errors", "rebuilding", "degraded"):
            yield event("RES-714", raw=dict(kind=kind, state=state, faulty=["sdb"], progress=50, errors=1))
    for reason in ("attributes", "wear", "sectors", "hot"):
        yield event("RES-715", raw=dict(check="temp" if reason == "hot" else "health", reasons=[reason],
                                        temp=80, wear=95, media_errors=1, failed=["demo"]))
    for action in ("unlock_global", "unlock_username", "recovery_rebind"):
        yield event("HUB-900", raw=dict(action=action, username="demo", cleared=1))
    yield event("HUB-900", raw=dict(via_recovery=True, username="demo"))
    yield event("HUB-900", raw=dict(is_new_ip=False, username="demo"))
    for scope in ("global", "username", "recovery_rebind"):
        yield event("HUB-901", raw=dict(scope=scope))


class EventLanguageTests(unittest.TestCase):
    def test_quantity(self):
        for noun, plural in (("day", "days"), ("query", "queries"), ("entry", "entries"), ("error", "errors")):
            with self.subTest(noun=noun):
                self.assertEqual(english.quantity(1, noun), f"1 {noun}")
                self.assertEqual(english.quantity(2, noun), f"2 {plural}")

    def test_duration_precision(self):
        self.assertEqual(english._duration(2 * 86400 + 3661), "2 days 1 hour")
        self.assertEqual(english._duration(61), "1 minute 1 second")
        for seconds, expected in ((59, "59 seconds"), (60, "1 minute"), (119, "1 minute"),
                                  (3661, "1 hour 1 minute"), (2 * 86400 + 3661, "2 days 1 hour")):
            with self.subTest(seconds=seconds):
                ev = event("NODE-902", raw=dict(recovered=True, offline_seconds=seconds))
                summary = i18n.presentation(ev, "en")["display_summary"]
                self.assertIn(f"approximately {expected}.", summary)

    def check_view(self, ev):
        view = i18n.presentation(ev, "en")
        self.assertNotRegex(json.dumps(view, ensure_ascii=False), HAN)
        self.assertTrue(view["action_steps"])
        self.assertTrue(view["status_reason"])
        text = notifier.format_event_text(ev, "en")
        self.assertNotRegex(text, HAN)
        self.assertNotIn("Original record", text)
        self.assertLess(len(text), notifier.TELEGRAM_MESSAGE_LIMIT)
        commands = i18n.commands(ev, "en")
        self.assertNotRegex("".join(c["label"] for c in commands), HAN)
        self.assertEqual([c["command"] for c in commands], [c["command"] for c in rules.build_remediation_commands(ev)])
        return view

    def test_all_rules_and_status_variants(self):
        self.assertEqual(set(CASES), set(rules.RULE_CATALOG))
        for rule in CASES:
            with self.subTest(rule=rule):
                ev = event(rule)
                self.assertRegex(ev["title"], HAN)
                self.assertRegex(ev["summary"], HAN)
                view = self.check_view(ev)
                self.assertNotEqual(view["display_summary"], english.FALLBACK)
                self.assertEqual(view["status_code"], "open")
                self.assertEqual(i18n.presentation(ev, "zh")["display_summary"], rules.event_presentation(ev)["display_summary"])
                for fields in (dict(status="ignored", whitelisted=1), dict(status="ignored", whitelisted=1, reviewed_at=1),
                               dict(status="ignored"), dict(status="resolved", reviewed_at=1), dict(status="resolved"),
                               dict(status="resolved", severity="info"), dict(status="resolved", presence_state="gone"),
                               dict(presence_state="gone")):
                    variant = {**ev, **fields}
                    result = self.check_view(variant)
                    badge, _ = rules.describe_event_resolution(variant)
                    code = {"待审核": "open", "已忽略": "ignored", "已处理": "resolved", "自动归档": "auto_archived"}[badge]
                    self.assertEqual(result["status_code"], code)
                    if variant.get("whitelisted"):
                        self.assertIn("allowlist", result["action_steps"][-1])
                for raw in (None, {}, {"detail": None}, {"truncated": True, **ev["raw"]}):
                    result = self.check_view(dict(ev, raw=raw))
                    self.assertEqual(result["display_summary"], english.FALLBACK)
                    self.assertIn(ev["target"], result["display_title"])

    def test_specific_branches(self):
        for ev in variants():
            with self.subTest(rule=ev["rule_id"], raw=ev["raw"]):
                self.assertNotEqual(self.check_view(ev)["display_summary"], english.FALLBACK)
        self.assertIn("Successful login from attacking source", self.check_view(event("SSH-102", raw={
            "cross_node_attack": {"nodes": ["east"], "fails": 11}}))["display_title"])
        self.assertIn("Successful login after suspected brute force", self.check_view(event("SSH-102", raw={
            "correlated_brute_force": {"prior_explicit_fails": 11}}))["display_title"])
        self.assertIn("unverified", self.check_view(event("RES-714", presence_state="gone"))["display_summary"])
        self.assertIn("1 connection.", self.check_view(event("SVC-501"))["display_summary"])
        self.assertNotIn("fixture", notifier.format_event_text(event("PROC-302"), "en"))
        headline = notifier.format_event_text(event("SSH-102"), "en").splitlines()[0]
        self.assertEqual(headline, "🟠 Successful SSH login · demo")

    def test_recovery(self):
        for rule in rules.NODE_STATE_RULES:
            with self.subTest(rule=rule):
                ev = event(rule, title="监控状态已恢复", summary="已恢复正常", severity="info", status="resolved")
                ev["raw"] = dict(ev["raw"], recovered=True, source_event_id=1)
                if rule == "AGENT-802":
                    ev.update(target="ssh,firewall", title="监控采集已恢复", summary="SSH 与提权日志、防火墙日志",
                              raw=dict(recovered=True, source_event_id=1))
                if rule == "NODE-902":
                    ev["raw"]["offline_seconds"] = 5400
                view = self.check_view(ev)
                self.assertNotEqual(view["display_summary"], english.FALLBACK)
                self.assertTrue(notifier.format_event_text(ev, "en").startswith("🟢"))
                if rule == "AGENT-802":
                    self.assertIn("firewall logs", view["display_summary"])
                    self.assertIn("SSH", view["display_summary"])
                if rule == "NODE-902":
                    self.assertIn("1 hour 30 minutes", view["display_summary"])
        self.check_view(event("RES-715", raw=dict(recovered=True, check="temp", temp=40)))

    def test_oracle_actions(self):
        for cmd, user in (("/usr/bin/apt update", "root"), ("/usr/bin/kill -9 -- -1234", "root"),
                          ("/usr/bin/gpg --import /etc/oracle-cloud-agent/plugins/unifiedmonitoring/rpm-gpg-pub-key-centos8", "root"),
                          ("/snap/oracle-cloud-agent/42/plugins/runcommand/runcommand", "ocarun")):
            line = f"sudo: snap_daemon : PWD=/var/snap/oracle-cloud-agent/42 ; USER={user} ; COMMAND={cmd}"
            ev = event("PRIV-103", target="snap_daemon", raw=dict(actor="snap_daemon", line=line, command=cmd))
            view = self.check_view(ev)
            self.assertEqual(view["oracle_revision"], "42")
            self.assertIn("Suspected", view["display_summary"])
            self.assertIn(view["oracle_action"], view["display_summary"])

    def test_evidence_and_fallback(self):
        for rule in ("FRP-603", "ACCT-104"):
            self.check_view(event(rule, raw={"line": "原始日志行"}))
            view = self.check_view(event(rule, raw={"line": "fixture log line"}))
            self.assertIn("fixture log line", view["display_summary"])
        self.assertIn("2 authentication anomalies", self.check_view(event("SSH-101", raw={"users": ["demo"]}))["display_summary"])
        for rule in ("TRAF-701", "TRAF-702", "RES-711", "RES-712", "RES-713", "RES-714", "RES-715"):
            view = self.check_view(event(rule, raw={"unrelated": "未记录"}))
            self.assertEqual(view["display_summary"], english.FALLBACK)

    def test_malformed_fields(self):
        bad = {k: ["invalid"] for _, _, _, raw in CASES.values() for k in raw}
        for rule in CASES:
            with self.subTest(rule=rule):
                self.check_view(event(rule, raw=bad))
        text = notifier.format_event_text(event("PRIV-103", raw={"command": "demo --token private\nRule: injected"}), "en")
        self.assertNotIn("private", text)
        self.assertNotIn("injected", text)
