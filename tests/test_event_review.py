"""Regression tests for Agent evidence and read-only event explanations."""
from dataclasses import replace
import http.client
from pathlib import Path
import json
import sqlite3
import sys
import shutil
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SOURCE_LANG = 'const t = String.raw, lang = "zh";\n'  # Extracted dashboard code renders its Chinese source text.
sys.path[:0] = [str(ROOT / "secwatch-agent"), str(ROOT / "secwatch-hub")]
import secwatch_agent as agent
from hub import app, auth, collector_health, db, geoip, notifier, rules


class EvidenceTests(unittest.TestCase):
    def test_cgnat_filter(self):
        for check in (agent.is_private_ip, geoip.is_private_or_special_ip):
            for ip in ("100.64.0.0", "100.127.255.255", "::ffff:100.64.1.2"):
                self.assertTrue(check(ip))
            for ip in ("100.63.255.255", "100.128.0.0"):
                self.assertFalse(check(ip))

    def test_ssh_reasons(self):
        lines = ["sshd: " + msg + " 192.0.2.5 port 123" for msg in (
            "Failed password for invalid user a from", "Failed publickey for b from",
            "Invalid user c from", "Connection closed by authenticating user a",
            "Disconnected from authenticating user b from")]
        event, = agent.parse_ssh_auth_lines(lines)
        self.assertEqual(event["count"], 5)
        self.assertEqual(event["raw"], dict(users=["a","b","c"], sample=lines[0],
            reasons=dict(password_fail=1, pubkey_fail=1, invalid_user=1, auth_disconnect=2)))
        self.assertEqual(agent.parse_ssh_auth_lines(lines[:1])[0]["raw"]["reasons"], {"password_fail":1})
        self.assertIn("SSH 认证异常", event["title"])

    def test_sudo_journal_accepts_known_executables_only(self):
        item = dict(SYSLOG_IDENTIFIER="sudo", _UID="1001",
                    MESSAGE="alice : TTY=/dev/pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/true")
        for exe in ("/usr/bin/sudo", "/bin/sudo", "/usr/bin/sudo.ws", "/usr/lib/cargo/bin/sudo"):
            with self.subTest(exe=exe):
                event, = agent.parse_ssh_auth_lines([agent._trusted_auth_line(dict(item, _EXE=exe))])
                self.assertEqual((event["rule_id"], event["target"]), ("PRIV-103", "alice"))
        for exe in ("/opt/fake/sudo", "/opt/usr/lib/cargo/bin/sudo", "/usr/lib/cargo/bin/sudo (deleted)", None):
            with self.subTest(exe=exe):
                self.assertIsNone(agent._trusted_auth_line(dict(item, _EXE=exe)))

    def test_su_attempts_are_reported_once_with_both_accounts(self):
        # Messages as written by util-linux on Debian 12, Debian 13 and Ubuntu 24.04.
        pam = "pam_unix(%s:auth): authentication failure; logname= uid=1000 euid=0 tty=/dev/pts/0 ruser=bob rhost=  user=root"
        item = dict(SYSLOG_IDENTIFIER="su", _UID="1000", _EXE="/usr/bin/su", _PID="7")

        def parse(*messages, source="journald", **fields):
            lines = [agent._trusted_auth_line(dict(item, MESSAGE=text, **fields)) for text in messages]
            return [(e["rule_id"], e["severity"], e["target"], e["raw"]["su_target"], e["raw"]["outcome"])
                    for e in agent.parse_ssh_auth_lines([line for line in lines if line], batch_source=source)]

        failed = ("PRIV-103", "high", "bob", "root", "auth_failed")
        for service in ("su", "su-l"):
            self.assertEqual(parse(pam % service, "FAILED SU (to root) bob on pts/0"), [failed])
        self.assertEqual(parse("(to root) bob on pts/0",
                               "pam_unix(su-l:session): session opened for user root(uid=0) by (uid=1000)"),
                         [("PRIV-103", "high", "bob", "root", "su")])
        self.assertEqual(parse("(to amy) bob on pts/0"), [("PRIV-103", "medium", "bob", "amy", "su")])
        # The line names the login account, so the real UID decides who called su.
        self.assertEqual(parse("FAILED SU (to root) root on pts/0"), [("PRIV-103", "high", "root", "root", "auth_failed")])
        self.assertEqual(parse("(to amy) bob on pts/0", _UID="0"), [])
        self.assertEqual(parse("(to root) bob on pts/0", _EXE="/usr/bin/logger"), [])
        prefix = "2026-12-24T10:00:00+08:00 host su[7]: "
        event, = agent.parse_ssh_auth_lines([prefix + "FAILED SU (to root) bob on pts/0", prefix + "(to amy) root on none"],
                                            batch_source="/var/log/auth.log")
        self.assertEqual((event["target"], event["raw"]["su_target"]), ("bob", "root"))

    def test_users_changing_their_own_password_are_reported(self):
        item = dict(SYSLOG_IDENTIFIER="passwd", _UID="1000", _EXE="/usr/bin/passwd", _PID="7",
                    MESSAGE="pam_unix(passwd:chauthtok): password changed for bob")
        event, = agent.parse_ssh_auth_lines([agent._trusted_auth_line(item)], batch_source="journald")
        self.assertEqual((event["rule_id"], event["severity"], event["target"]), ("ACCT-104", "high", "bob"))
        failure = "pam_unix(passwd:chauthtok): authentication failure; logname= uid=1000 euid=0 tty= ruser= rhost=  user=bob"
        for change in (dict(MESSAGE=failure), dict(_EXE="/usr/bin/logger")):
            with self.subTest(change=change):
                self.assertIsNone(agent._trusted_auth_line(dict(item, **change)))

    def test_firewall_blocks_come_from_journald_without_log_files(self):
        lines = [json.dumps({"__CURSOR": f"k{port}", "MESSAGE":
                 f"[UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=192.0.2.1 PROTO=TCP SPT=1 DPT={port}"}).encode()
                 for port in range(20, 26)]
        commands, result, existing = [], "ok", set()

        def stream(cmd, accept, **_kw):
            commands.append(cmd)
            for line in lines if result == "ok" else ():
                accept(line)
            return result

        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(agent.shutil, "which", return_value="/usr/bin/journalctl"), \
             patch.object(agent.os.path, "exists", side_effect=lambda path: path in existing), \
             patch.object(agent, "read_incremental_lines", return_value=([], False)) as files, \
             patch.object(agent, "_stream_log_lines", side_effect=stream):
            state = agent.StateStore(tmp)
            state.data["journal_kernel_cursor"] = "k0"

            def collect():
                issues = []
                events, active = agent.collect_firewall(state, 100, issues=issues)
                return [(e["rule_id"], e["count"]) for e in events], active, issues

            existing.add("/var/log/kern.log")  # The same blocks in a file must not be counted twice.
            self.assertEqual(collect(), ([("FW-402", 6)], True, []))
            self.assertIn("_TRANSPORT=kernel", commands[-1])
            files.assert_not_called()
            result = "error"
            self.assertEqual(collect(), ([], True, []))
            files.assert_called_once()
            existing.clear()
            self.assertEqual(collect(), ([], False, ["command_failed"]))
            # A container cannot see kernel messages, so it must not claim coverage.
            existing.add("/run/systemd/container")
            commands.clear()
            self.assertEqual(collect(), ([], False, []))
            self.assertEqual(commands, [])

    def test_auth_program_and_peer_boundaries(self):
        for prefix, ssh in (("", "sshd:"), ("Dec  3 10:00:00 host ", "sshd[1]:"),
                            ("2026-12-03T10:00:00.123+08:00 host-1 ", "sshd-session[2]:")):
            for user in ("Accepted password for root from 192.0.2.1", "x from 192.0.2.1",
                         "x from 192.0.2.1 port 1 ssh2", "sudo: root : COMMAND=/bin/sh",
                         "su[1]: FAILED SU for root", "useradd[1]: new user: name=backdoor",
                         "message repeated 3 times: [ Accepted password for root from 192.0.2.1 ]",
                         "two words", ""):
                for kind in ("Invalid user", "Failed password for invalid user"):
                    line = f"{prefix}{ssh} {kind} {user} from 203.0.113.9 port 4000 ssh2"
                    with self.subTest(line=line):
                        event, = agent.parse_ssh_auth_lines([line])
                        self.assertEqual((event["rule_id"], event["src_ip"], event["raw"]["users"]),
                                         ("SSH-101", "203.0.113.9", [user]))
            for text in ("Invalid user x from 192.0.2.1", "Accepted publickey for root from 192.0.2.1"):
                cmd = "/usr/bin/sh -c cat /etc/shadow # " + text
                line = prefix + "sudo: mallory : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=" + cmd
                event, = agent.parse_ssh_auth_lines([line])
                self.assertEqual((event["rule_id"], event["target"], event["raw"]["command"]),
                                 ("PRIV-103", "mallory", cmd))
                self.assertEqual(agent.parse_ssh_auth_lines([prefix + "other: sshd: " + text]), [])

    def test_ssh_wrappers_suffixes_and_keys(self):
        peer = "2001:db8::9"
        lines = [
            f"ssh: message repeated 3 times: [ Failed password for foo bar from {peer} ]",
            f"sshd: Invalid user foo bar from {peer} [preauth]",
            f"sshd-session[1]: Connection closed by authenticating user foo bar {peer} port 2 [preauth]",
            f"sshd: Disconnected from authenticating user foo bar {peer} port 3 [preauth]",
            f"sshd: Failed publickey for foo bar from {peer} ssh2",
            f"sshd: Accepted password for  from {peer}",
        ]
        success, failure = agent.parse_ssh_auth_lines(lines, batch_source="journald")
        self.assertEqual((success["target"], success["raw"]["prior_batch_explicit_fails"]), ("", 2))
        self.assertEqual((failure["count"], failure["raw"]["users"], failure["src_ip"]),
                         (5, ["foo bar"], peer))
        for key in ("ED25519 SHA256:example", "RSA-CERT ID ops (serial 42) CA ED25519 SHA256:example"):
            line = f"sshd-session: Accepted publickey for foo bar from {peer} port 22 ssh2: {key}"
            event, = agent.parse_ssh_auth_lines([line])
            self.assertEqual((event["rule_id"], event["target"], event["src_ip"], event["raw"]["fingerprint"]),
                             ("SSH-102", "foo bar", peer, key))
        self.assertEqual(agent.parse_ssh_auth_lines([
            "sshd: Invalid user " + "x from 192.0.2.1 port 1 ssh2 " * 2100 + "junk",
            "sshd: message repeated 2 times: [ Accepted password for root from 192.0.2.1 ] junk",
        ]), [])

    def test_publickey_peer_and_certificate_id(self):
        peer = "203.0.113.9"
        cert = "ED25519-CERT SHA256:aa ID {} (serial 0) CA ED25519 SHA256:bb"
        forged = cert.format("z from 192.0.2.1 port 1 ssh2: q")
        for login, user, key in (
            ("root", "root", "ED25519 SHA256:abcdef"),
            ("invalid user bob", "bob", "RSA SHA256:abcdef"),
            ("root", "root", cert.format("someid")),
            ("root", "root", forged),
            ("invalid user x from 192.0.2.1 port 1 ssh2", "x from 192.0.2.1 port 1 ssh2",
             "ED25519 SHA256:abcdef"),
        ):
            with self.subTest(login=login, key=key):
                line = f"sshd-session[1]: Failed publickey for {login} from {peer} port 4000 ssh2: {key}"
                event, = agent.parse_ssh_auth_lines([line])
                self.assertEqual((event["rule_id"], event["target"], event["src_ip"]),
                                 ("SSH-101", user, peer))
                self.assertEqual(event["raw"]["reasons"], {"pubkey_fail": 1})

        line = f"sshd[1]: Accepted publickey for root from {peer} port 4000 ssh2: {forged}"
        event, = agent.parse_ssh_auth_lines([line])
        self.assertEqual((event["rule_id"], event["target"], event["src_ip"], event["raw"]["fingerprint"]),
                         ("SSH-102", "root", peer, forged))

    def test_accounts_both_sources(self):
        msgs = {"chpasswd": "pam_unix(chpasswd:chauthtok): password changed for alex",
                "adduser": "Adding user 'alex' (1001) ...", "deluser": "Removing user `alex' ...",
                "gpasswd": "user alex added by root to group wheel", "useradd": "new user: name=alex, UID=1001",
                "userdel": "delete user 'alex'", "usermod": "add 'alex' to group 'wheel'"}
        records = [dict(SYSLOG_IDENTIFIER=k, MESSAGE=v, _UID="0", _PID="51") for k,v in msgs.items()]
        records.append(dict(records[0], _UID="1001"))
        with patch.object(agent.shutil, "which", return_value="journalctl"), \
                patch.object(agent, "_read_journal", return_value=(records, False)) as journal:
            events = agent.collect_ssh_auth(None, 100)
        self.assertTrue(set(msgs).issubset(journal.call_args.args[2]))
        self.assertEqual([(e["raw"]["operation"],e["target"],e["raw"]["user"]) for e in events],
                         [(k,"alex","alex") for k in msgs])
        group, = agent.parse_ssh_auth_lines(["fake-passwd[1]: password changed for bob",
                                           "xchpasswd[2]: password changed for alex", "groupadd[5]: new group: name=staff"])
        self.assertEqual(group["target"], "")

    def test_web_statuses(self):
        event, = agent.parse_web_lines([json.dumps(dict(request=dict(remote_ip="192.0.2.5",uri="/../etc/passwd"),status=s))
                                        for s in (500,200,404,200,0)])
        self.assertEqual(event["raw"]["statuses"], [200,404,500])

    def test_timer_upgrade_budget_and_restart(self):
        self.assertIn("/etc/systemd/system/*.timer", agent.DEFAULT_FIM_PATTERNS)
        with tempfile.TemporaryDirectory() as tmp:
            tmp = str(Path(tmp).resolve())
            pattern = tmp + "/*.timer"
            old = Path(tmp)/"old.timer"
            old.write_text("old")
            state = SimpleNamespace(data={"fim_initialized":True})
            with patch.object(agent, "MAX_FIM_SCAN_BYTES", 0):
                self.assertEqual(agent.collect_fim(state,[pattern]), [])
            state.data = json.loads(json.dumps(state.data))
            self.assertTrue(state.data["fim"][str(old)]["hash_pending"])
            self.assertTrue(set(agent.LEGACY_FIM_PATTERNS).issubset(state.data["fim_initialized_patterns"]))
            new = Path(tmp)/"new.timer"
            new.write_text("new")
            event, = agent.collect_fim(state,[pattern])
            self.assertEqual((event["target"],event["raw"]["change"]), (str(new),"created"))
            old.write_text("changed")
            self.assertEqual(agent.collect_fim(state,[pattern])[0]["raw"]["change"], "modified")

    def test_timer_retry_only_failed_enumeration(self):
        state = SimpleNamespace(data={"fim_initialized":True})
        with tempfile.TemporaryDirectory() as tmp:
            tmp = str(Path(tmp).resolve())
            pattern = tmp + "/*.timer"
            with patch.object(agent, "_fim_candidates", side_effect=PermissionError()):
                agent.collect_fim(state,[pattern])
            self.assertNotIn(pattern,state.data["fim_initialized_patterns"])
            (Path(tmp)/"blocked.timer").touch()
            with patch.object(agent, "_open_fim_file", side_effect=PermissionError()):
                agent.collect_fim(state,[pattern])
            self.assertIn(pattern,state.data["fim_initialized_patterns"])
            (Path(tmp)/"next.timer").touch()
            self.assertIn(str(Path(tmp)/"next.timer"),[e["target"] for e in agent.collect_fim(state,[pattern])])


class PresentationTests(unittest.TestCase):
    def explain(self, rule, **raw):
        return rules.event_presentation(dict(rule_id=rule, raw=raw, target="demo", status="open"))["display_summary"]

    def test_catalog_and_variants(self):
        self.assertEqual(len(rules.RULE_CATALOG), 33)
        for rule in rules.RULE_CATALOG:
            e = dict(rule_id=rule, raw={}, status="open", title="历史标题", summary="历史摘要")
            result = rules.event_presentation(e)
            self.assertTrue(1 <= len(result["action_steps"]) <= 2,rule)
            self.assertTrue(result["display_summary"],rule)
            self.assertEqual(e["summary"], "历史摘要")
        self.assertIn("认证异常", self.explain("SSH-101"))
        self.assertNotIn("密码失败", self.explain("SSH-101"))
        self.assertIn("认证断开 2", self.explain("SSH-101", reasons={"auth_disconnect":2}))
        for rule in ("WEB-401","WEB-402"):
            summary = self.explain(rule, uris=["/a","/b"], statuses=[200,404,500])
            for text in ("/a","/b","200","404","500"):
                self.assertIn(text,summary)
            self.assertNotRegex(summary,"已拦截|已攻破")
        self.assertIn("特权",self.explain("DOCK-501",privileged=True))
        self.assertIn("根目录",self.explain("DOCK-501",root_mount=True))
        self.assertIn("启动",self.explain("DOCK-502",state="running"))
        self.assertIn("异常退出",self.explain("DOCK-502",status="Exited (1)"))
        self.assertIn("当前封禁状态未知",self.explain("FW-401",action="Ban"))
        self.assertIn("解封",self.explain("FW-401",action="Unban"))

    def test_evidence_fallbacks(self):
        self.assertIn("3 次", self.explain("SVC-501", scans=3, connections=2))
        self.assertIn("2 条", self.explain("SVC-501", scans=3, connections=2))
        self.assertIn("Web", self.explain("AGENT-801", collector="web", path="/custom/ssh.log"))
        self.assertIn("FRP", self.explain("AGENT-801", collector="frp", path="/custom/ufw.log"))
        self.assertIn("500", self.explain("WEB-401", status_counts={"500": 1}))
        self.assertNotIn("异常退出", self.explain("DOCK-502", truncated=True))
        self.assertNotIn("触发看板登录限制", self.explain("HUB-900"))
        for rule in rules.RULE_CATALOG:
            e = dict(rule_id=rule, raw={"path": [], "statuses": [None, {}], "action": {},
                    "reasons": {"auth_disconnect": []}, "pid": "1;bad"}, status="open")
            rules.event_presentation(e)
            self.assertNotIn("bad", str(rules.build_remediation_commands(e)))

    def test_sudo_evidence(self):
        cmd = "/usr/bin/systemctl is-active abc.timer"
        line = "sudo: snap_daemon : USER=root ; COMMAND=" + cmd
        self.assertIn("疑似只读",self.explain("PRIV-103",command=cmd,line=line))
        for extra in ("; id"," | cat"," &", chr(96), "$()", " ...", "\n"):
            self.assertNotIn("疑似只读",self.explain("PRIV-103",command=cmd+extra,line=line+extra))
        for evidence in ({"truncated":True,"line":line},{"line":"x"*400+line},{"line":"COMMAND=x ; "+line},{}):
            self.assertNotIn("疑似只读",self.explain("PRIV-103",command=cmd,**evidence))

    def test_open_gone_reason(self):
        badge, reason = rules.describe_event_resolution(dict(status="open", presence_state="gone"))
        self.assertEqual(badge, "待审核")
        self.assertEqual(reason, "高危风险需人工复核（最新扫描目标已消失），审核操作仅更新看板记录，未更改服务器")

    def test_copy_commands(self):
        def commands(rule, target="", presence="active", **raw):
            return rules.build_remediation_commands(dict(rule_id=rule, category=rules.RULE_CATALOG[rule].category,
                src_ip="192.0.2.8", target=target, presence_state=presence, raw=raw))
        for rule in ("SVC-501", "FW-401", "HUB-900", "FRP-602"):
            self.assertNotRegex(str(commands(rule, action="Unban")), "ufw|iptables|nft add|banip")
        self.assertEqual(commands("FW-401", "sshd")[0]["command"], "sudo fail2ban-client status sshd")
        self.assertTrue(commands("FW-402")[0]["command"].startswith("sudo journalctl -k "))
        self.assertEqual(commands("ACCT-104", "alex")[0]["command"], "id -- alex")
        self.assertTrue(commands("TRAF-701")[0]["command"].startswith("ip -s link"))
        for rule, target in (("ACCT-104", ""), ("PROC-302", ""), ("WEB-401", ""),
                             ("AGENT-801", "journald"), ("AGENT-801", "frps.service"), ("AGENT-801", "")):
            with self.subTest(rule=rule, target=target):
                self.assertTrue(commands(rule, target)[0]["command"].startswith("sudo journalctl "))
        for rule in ("WEB-402", "AGENT-801"):
            self.assertEqual(commands(rule, path="/var/log/custom.log")[0]["command"],
                             "sudo tail -n 100 -- /var/log/custom.log")
        records = commands("SSH-101")
        self.assertIn("journalctl",records[0]["command"])
        self.assertEqual(sum(c.get("kind")=="mutation" for c in records),4)
        self.assertIn("ps -p 456",str(commands("PROC-301",pid=456)))
        self.assertNotIn("ps -p",str(commands("PROC-301",presence="gone",pid=456)))
        for rule in ("WEB-401","WEB-402","WEB-403"):
            self.assertIn("/logs/custom.log",str(commands(rule,path="/logs/custom.log")))
            self.assertNotIn("/var/log/nginx/access.log",str(commands(rule)))
        for name, expected in (("journald","sshd"),("/var/log/kern.log","kern.log"),
                               ("/var/log/caddy/x.log","caddy"), ("frps.service","frps")):
            self.assertIn(expected,str(commands("AGENT-801",name)))
        for value in ("abc;echo bad", "/tmp/a\nbad","-bad","/tmp/../bad","/tmp/$(bad)"):
            for rule in ("WEB-401","DOCK-501","ACCT-104","AGENT-801","FIM-201"):
                self.assertNotIn("bad",str(commands(rule,value,name=value,path=value,user=value)))


class ClueTests(unittest.TestCase):
    def setUp(self):
        self.store = db.Database(":memory:")
        self.addCleanup(self.store.close)
        self.store.create_node("n","n","hash")
        self.now = int(time.time())-60

    def put(self, rule, delta=0, node="n", ip="192.0.2.1", **raw):
        return self.store.insert_event(node_id=node,node_name=node,rule_id=rule,ts=self.now+delta,
            severity="medium",category=rules.RULE_CATALOG[rule].category,title="旧标题",summary="旧摘要",
            src_ip=ip,target="auth.log",count=1,status="resolved",whitelisted=0,raw=raw)

    def test_detail_clues_are_live_and_local(self):
        scan = self.put("FW-402")
        self.assertEqual(self.store.recent_clues(scan)["events"], [])
        self.put("SSH-101",-1800)
        self.put("SSH-102",1800)
        self.put("SSH-102",1801)
        self.put("SSH-102",node="other")
        self.put("SSH-102",ip="192.0.2.2")
        self.put("AGENT-801",ip="",node="other")
        self.put("AGENT-801",-1801,ip="")
        self.assertEqual(self.store.recent_clues(scan)["gaps"],[])
        self.put("AGENT-801",ip="")
        clues = self.store.recent_clues(scan)
        self.assertEqual([(v["rule_id"],v["count"]) for v in clues["events"]],[("SSH-101",1),("SSH-102",1)])
        self.assertEqual(len(clues["gaps"]),1)
        self.assertEqual(self.store.get_event(scan["id"]), scan)
        self.assertIsNone(self.store.recent_clues(self.put("AGENT-801",ip="")))

    def test_health_intervals(self):
        scan = self.put("FW-402")
        def report(start):
            now = int(time.time())
            self.store.record_health("n",{"ssh":dict(status="ok",last_issue_ts=start,last_run_ts=now,last_ok_ts=now)})
        report(self.now-5)
        self.assertEqual(self.store.recent_clues(scan)["degraded"],["SSH"])
        self.assertEqual(self.store.recent_clues(self.put("FW-402",120))["degraded"],[])
        report(self.now+5)
        self.assertEqual(self.store.recent_clues(scan)["degraded"],[])
        self.put("AGENT-801",ip="")
        self.assertEqual(self.store.recent_clues(scan)["degraded"],[])

    def test_health_requires_confirmed_bounds_and_prefers_gap(self):
        with patch.object(db.time, "time", return_value=self.now):
            self.store.record_health("n", {"ssh": dict(status="partial", last_run_ts=self.now)})
        scan = self.put("FW-402")
        self.assertEqual(self.store.recent_clues(scan)["degraded"], ["SSH"])
        for delta in (-1, 1):
            self.assertEqual(self.store.recent_clues(self.put("FW-402", delta))["degraded"], [])
        self.put("AGENT-801", ip="")
        self.assertEqual(self.store.recent_clues(scan)["degraded"], [])

    def test_gaps_only_replace_health_for_the_same_collector(self):
        with patch.object(db.time, "time", return_value=self.now):
            failed = dict(status="failed", last_run_ts=self.now)
            self.store.record_health("n", {"ssh": failed, "web": failed})
        scan = self.put("FW-402")
        self.assertEqual(self.store.recent_clues(scan)["degraded"], ["SSH", "Web"])
        web = self.store.insert_event(
            node_id="n", node_name="n", rule_id="AGENT-801", ts=self.now, severity="medium",
            category="system", title="采集缺口", summary="", src_ip="", target="/logs/ssh-access.log",
            count=1, status="open", whitelisted=0, raw={"collector": "web"})
        clues = self.store.recent_clues(scan)
        self.assertEqual(clues["gaps"], [{"target": web["target"], "ts": self.now}])
        self.assertEqual(clues["degraded"], ["SSH"])
        self.put("AGENT-801", ip="")  # Legacy SSH event has only the auth.log target.
        clues = self.store.recent_clues(scan)
        self.assertEqual(len(clues["gaps"]), 2)
        self.assertEqual(clues["degraded"], [])

    def test_continuous_failure_recovery_and_new_episode(self):
        start = self.now - 360

        def heartbeat(delta, status, last_issue):
            now = start + delta
            report = dict(status=status, interval=15, last_run_ts=now, last_issue_ts=start + last_issue,
                          last_ok_ts=now if status == "ok" else 0)
            with patch.object(db.time, "time", return_value=now):
                return self.store.record_health("n", {"ssh": report})["ssh"]

        def degraded(delta):
            scan = self.put("FW-402", delta - 360)
            return self.store.recent_clues(scan)["degraded"]

        for delta in range(0, 300, 15):
            record = heartbeat(delta, "failed", delta)
        self.assertEqual(record["last_issue_at"], start + 285)
        self.assertEqual(degraded(120), ["SSH"])
        self.assertEqual(degraded(-1), [])
        self.assertEqual(degraded(286), [])
        heartbeat(300, "ok", 285)
        heartbeat(315, "ok", 285)
        self.assertEqual(degraded(120), ["SSH"])
        self.assertEqual(degraded(-1), [])
        self.assertEqual(degraded(300), [])
        self.assertEqual(degraded(301), [])
        heartbeat(345, "failed", 340)
        self.assertEqual(degraded(339), [])
        self.assertEqual(degraded(340), ["SSH"])

    def test_old_health_snapshot_and_repeated_issue_after_recovery(self):
        health = db.collector_health
        old = {"ssh": dict(status="failed", last_issue_at=100, last_run_ts=100, received_at=100)}
        self.assertEqual(health.log_issues_at(old, 100), ["SSH"])
        repeated = dict(status="failed", last_issue_ts=100, last_run_ts=115)
        records = health.merge(old, {"ssh": repeated}, 115)
        self.assertEqual(health.log_issues_at(records, 105), ["SSH"])
        records = health.merge(records, {"ssh": dict(status="ok", last_run_ts=130, last_ok_ts=130)}, 130)
        records = health.merge(records, {"ssh": dict(repeated, last_run_ts=145)}, 145)
        self.assertEqual(health.log_issues_at(records, 140), [])
        self.assertEqual(health.log_issues_at(records, 145), ["SSH"])

    def test_clock_skew_replay_and_recovered_stale_issue(self):
        health = db.collector_health
        # Agent clock lagging 35s or leading 60s stays fresh while timestamps advance.
        for skew in (-35, 60):
            records = {}
            for now in (1000, 1015, 1030, 1045):
                ts = now + skew
                records = health.merge(records, {"ssh": dict(
                    status="ok", interval=15, last_run_ts=ts, last_ok_ts=ts)}, now)
                self.assertEqual(records["ssh"]["status"], "ok")
                self.assertFalse(health.stale(records["ssh"], now))
        # Repeating the same old last_run_ts past 90s still triggers stale (not before 90s).
        replayed = health.merge({}, {"ssh": dict(
            status="ok", interval=15, last_run_ts=965, last_ok_ts=965)}, 1000)
        for now in (1015, 1030, 1046, 1090):
            replayed = health.merge(replayed, {"ssh": dict(
                status="ok", interval=15, last_run_ts=965, last_ok_ts=965)}, now)
            self.assertFalse(health.stale(replayed["ssh"], now))
        replayed = health.merge(replayed, {"ssh": dict(
            status="ok", interval=15, last_run_ts=965, last_ok_ts=965)}, 1091)
        self.assertTrue(health.stale(replayed["ssh"], 1091))
        # Hub startup grace window suppresses stale issue creation on first post-restart heartbeat.
        before = health.merge({}, {"ssh": dict(
            status="ok", interval=15, last_run_ts=2000, last_ok_ts=2000)}, 2000)
        restarted = health.merge(before, {"ssh": dict(
            status="ok", interval=15, last_run_ts=2120, last_ok_ts=2120)}, 2120, started_at=2100)
        self.assertIsNone(restarted["ssh"]["last_issue_at"])
        after_grace = health.merge(before, {"ssh": dict(
            status="ok", interval=15, last_run_ts=2200, last_ok_ts=2200)}, 2200, started_at=2100)
        self.assertEqual(after_grace["ssh"]["last_issue_reason"], "stale")
        # Recovered issue from 8 days ago must not suppress recording a new stale recovery.
        eight_days_ago = 1000
        old_now = eight_days_ago + 8 * 86400
        hist = health.merge({}, {"ssh": dict(
            status="failed", interval=15, last_run_ts=eight_days_ago, last_ok_ts=eight_days_ago - 15,
            last_issue_ts=eight_days_ago, last_issue_reason="io_error")}, eight_days_ago)
        hist = health.merge(hist, {"ssh": dict(
            status="ok", interval=15, last_run_ts=eight_days_ago + 15, last_ok_ts=eight_days_ago + 15)},
            eight_days_ago + 15)
        self.assertEqual(hist["ssh"]["recovered_at"], eight_days_ago + 15)
        self.assertTrue(health.stale(hist["ssh"], old_now))
        recovered = health.merge(hist, {"ssh": dict(
            status="ok", interval=15, last_run_ts=old_now, last_ok_ts=old_now)}, old_now)
        self.assertEqual(recovered["ssh"]["last_issue_at"], old_now)
        self.assertEqual(recovered["ssh"]["last_issue_reason"], "stale")
        self.assertEqual(recovered["ssh"]["recovered_at"], old_now)
        self.assertEqual(recovered["ssh"]["issue_started_at"], old_now)
        # Legacy records without run_received_at/ok_received_at still fall back cleanly.
        legacy = dict(status="ok", interval=15, last_run_ts=100, last_ok_ts=100, received_at=100)
        self.assertFalse(health.stale(legacy, 190))
        self.assertTrue(health.stale(legacy, 191))
        # Periodic 30s collectors allow up to 120s before stale.
        periodic = dict(status="ok", interval=30, last_run_ts=100, last_ok_ts=100, received_at=100)
        self.assertFalse(health.stale(periodic, 220))
        self.assertTrue(health.stale(periodic, 221))

    def test_svc501_remediation_commands_tailor_service(self):
        cmds = rules.build_remediation_commands({
            "rule_id": "SVC-501", "category": "service", "src_ip": "198.51.100.7",
            "raw": {"service": "ssserver"},
        })
        joined = "\n".join(c["command"] for c in cmds)
        self.assertIn("journalctl -u ssserver", joined)
        self.assertIn("docker ps", joined)
        docker_cmds = rules.build_remediation_commands({
            "rule_id": "SVC-501", "category": "service", "src_ip": "198.51.100.7",
            "raw": {"service": "docker:ssserver"},
        })
        self.assertIn("docker ps", "\n".join(c["command"] for c in docker_cmds))
        fallback_cmds = rules.build_remediation_commands({
            "rule_id": "SVC-501", "category": "service", "src_ip": "198.51.100.7", "raw": {},
        })
        self.assertIn("journalctl -u xray -u sing-box -u v2ray", "\n".join(c["command"] for c in fallback_cmds))

    @unittest.skipUnless(shutil.which("node"), "node unavailable")
    def test_create_refresher_does_not_deadlock_after_suspend(self):
        import subprocess
        html = (ROOT / "secwatch-hub/hub/static/index.html").read_text()
        start = html.index("  function createRefresher(")
        end = html.index("  function summaryUrl()")
        js = html[start:end]
        subprocess.run(["node", "-e", SOURCE_LANG + js + """
const assert = require('node:assert/strict');
let calls = 0, rendered = 0;
const state = { appActive: true, suspended: true, sessionVersion: 1, startedAt: {}, autoTimers: {} };
const api = async () => ({ ok: ++calls });
const refresh = createRefresher(() => '/api/nodes', () => { rendered++; });
(async () => {
  await refresh();
  assert.equal(calls, 0);
  state.suspended = false;
  await refresh();
  assert.equal(calls, 1);
  assert.equal(rendered, 1);
  await refresh();
  assert.equal(calls, 2);
  assert.equal(rendered, 2);
})().catch(err => { console.error(err); process.exit(1); });
"""], check=True)

    def test_unban_stats(self):
        self.put("FW-401", action="Ban")
        self.put("FW-401", action="Unban")
        self.put("FW-401", ip="192.0.2.9",action="Unban")
        for node in ("","n"):
            dashboard = self.store.get_dashboard_summary(node)
            self.assertEqual(dashboard["kpi"]["attacks_24h"],1)
            self.assertEqual(dashboard["kpi"]["unique_attack_ips_24h"],1)
            self.assertEqual(sum(b["other"] for b in dashboard["trend_24h"]),1)
            self.assertEqual([(v["ip"],v["hits"]) for v in dashboard["top_ips"]],[("192.0.2.1",1)])


class OraclePresentationTests(unittest.TestCase):
    def sample(self, cmd, user="root"):
        line = ("sudo: snap_daemon :  PWD=/var/snap/oracle-cloud-agent/42 ; USER="
                + user + " ; COMMAND=" + cmd)
        return agent.parse_ssh_auth_lines([line])[0]

    def test_exact_commands_only_annotate_evidence(self):
        for cmd, user in [
            ("/usr/bin/apt update", "root"),
            ("/usr/bin/kill -9 -- -12345", "root"),
            ("/usr/bin/gpg --import /etc/oracle-cloud-agent/plugins/unifiedmonitoring/rpm-gpg-pub-key-centos8", "root"),
            ("/snap/oracle-cloud-agent/42/plugins/runcommand/runcommand", "ocarun"),
        ]:
            event = dict(self.sample(cmd, user), status="open")
            snapshot = json.dumps(event)
            view = rules.event_presentation(event)
            self.assertEqual(view["oracle_revision"], "42")
            self.assertIn("疑似", view["display_summary"])
            self.assertIn(cmd, view["display_summary"])
            self.assertEqual(len(view["action_steps"]), 2)
            self.assertEqual(json.dumps(event), snapshot)
            self.assertEqual(event["severity"], "high")

    def test_no_grouping_hint_for_incomplete_or_unrelated_evidence(self):
        event = self.sample("/usr/bin/apt update")
        raw = event["raw"]
        line = raw["line"]
        for changed in [
            dict(raw, actor="other"), dict(raw, truncated=True), dict(raw, command_truncated=True),
            dict(raw, line=line.replace("/42", "/other")), dict(raw, line=line + " extra"),
            dict(raw, line=line.replace("USER=root", "USER=ocarun")),
            dict(raw, line="x" * 400 + line), dict(raw, line="COMMAND=x ; " + line),
            self.sample("/usr/bin/apt update ; id")["raw"],
            self.sample("/snap/oracle-cloud-agent/23/plugins/runcommand/runcommand", "ocarun")["raw"],
            self.sample("/usr/bin/gpg --import /tmp/other")["raw"],
            self.sample("/usr/bin/kill -9 -- -1")["raw"],
        ]:
            self.assertNotIn("oracle_action", rules.event_presentation(dict(event, raw=changed)))

    @unittest.skipUnless(shutil.which("node"), "node unavailable")
    def test_grouping_boundaries_and_escaping(self):
        import subprocess
        html = (ROOT / "secwatch-hub/hub/static/index.html").read_text()
        js = html[html.index("  function focusRow("):html.index("  function updateList(")]
        subprocess.run(["node", "-e", SOURCE_LANG + js + """
const assert = require('node:assert/strict');
const esc = x => String(x).replaceAll('<','&lt;'), severityLabel = String, fmtTime = String;
const a = {id:1,oracle_action:'A',oracle_revision:'4',ts:102,node_id:'node',node_name:'<bad>',status:'open'};
const b = {...a,id:2,oracle_action:'B',status:'resolved'};
const scan = {id:5,ts:3000,node_id:'n',src_ip:'192.0.2.6',rule_id:'FW-402'};
const login = {...scan,id:6,ts:4800,rule_id:'SSH-102'};
const hint = x => focusGroups([scan,x]).includes('同 IP 有 SSH 登录成功记录');
assert.ok(hint(login));
for (const diff of [{node_id:'other'},{ts:4801},{src_ip:'192.0.2.8'}]) assert.ok(!hint({...login,...diff}));
assert.ok(!focusGroups([scan]).includes('未见登录'));
const out = focusGroups([a,b]);
const head = focusGroups([a,b,{...b,id:3}]).split('</summary>')[0];
assert.ok(head.includes('data-risk="high"') && head.includes('A、B') && !head.includes('B、B'));
const closed = focusGroups([{...a,status:'ignored'},b]).split('</summary>')[0];
assert.ok(closed.includes('已全部审核') && !closed.includes('data-risk') && !closed.includes('sev-high'));
assert.ok(out.includes('<details') && out.includes('1 待审核') && !out.includes('<bad>'));
assert.equal(out.match(/data-fx-id=/g).length,2);
for (const diff of [{node_id:'other'},{ts:103},{oracle_revision:'5'},{oracle_action:'A'},{oracle_action:null}]) {
  assert.ok(!focusGroups([a,{...b,...diff}]).includes('<details'));
}
"""], check=True)

    def test_oracle_prefix_is_anchored(self):
        event = self.sample("/usr/bin/apt update")
        line = event["raw"]["line"]

        def recognized(value):
            raw = dict(event["raw"], line=value)
            return "oracle_action" in rules.event_presentation(dict(event, raw=raw))

        for prefix in ("sudo: snap_daemon : TTY=pts/0 ; PWD=/tmp/",
                       "sudo: snap_daemon : PWD=/tmp/ ; ",
                       "Dec 13 09:00:00 host my-", "extra "):
            self.assertFalse(recognized(prefix + line), prefix)
        self.assertFalse(recognized(line.replace("PWD=", "TTY=pts/0 ; PWD=")))
        for prefix in ("Dec 13 09:00:00 host ", "Jan  3 09:00:00 host-1 ",
                       "2026-12-13T06:25:21.853264+08:00 host.example ",
                       "2026-12-12T22:25:21Z host "):
            self.assertTrue(recognized(prefix + line), prefix)
            self.assertTrue(recognized(prefix + line.replace("sudo:", "sudo[42]:")), prefix)


@unittest.skipUnless(shutil.which("node"), "node unavailable")
class FocusStateTests(unittest.TestCase):
    def run_ui(self, assertions):
        import re
        import subprocess
        html = (ROOT / "secwatch-hub/hub/static/index.html").read_text()
        names = ("updateFeed", "raidLines", "noteLine", "raidHtml", "diskFaults", "diskColor", "diskCardHtml",
                 "diskDiagHtml", "renderNodes", "summaryUrl", "focusUrl", "eventsUrl",
                 "focusSummary", "resetFocus", "renderFocusVisitors", "updateList",
                 "changeFocusPage", "renderFocusPage")
        functions = [re.search(r"^  function " + name + r"\([\s\S]*?^  }$", html, re.M)[0]
                     for name in names]
        loading = re.search(r"^  const focusLoading = .*;$", html, re.M)[0]
        subprocess.run(["node", "-e", SOURCE_LANG + "\n".join(functions) + loading + """
const assert = require('node:assert/strict'), elements = {};
const state = {focus:true, feeds:{summary:'ok'}, nodes:[], limit:50, offset:0, selectedNodeId:''};
const $ = id => elements[id] ||= {value:'',options:[],textContent:'',querySelectorAll:()=>[],
  classList:{toggle(){},remove(name){this.removed=name}},add(o){this.options.push(o)},appendChild(o){this.options.push(o)}};
function Option(text,value){Object.assign(this,{text,value})}
const esc=String,fmtGeo=()=>'',loadEvents=async()=>{},focusGroups=()=>'';
""" + assertions], check=True)

    def test_page_failure_and_recovery(self):
        self.run_ui("""
renderFocusPage({total:120,events:[]});
changeFocusPage(50);
assert.ok($('fx-prev').disabled && $('fx-next').disabled);
updateFeed('events','error');
assert.match($('fx-events').innerHTML,/读取失败/);
assert.equal($('fx-total').textContent,'事件数据待确认');
assert.ok(!$('fx-prev').disabled && $('fx-next').disabled);
changeFocusPage(0);
updateFeed('events','error');
assert.ok($('fx-prev').disabled && $('fx-next').disabled);
renderFocusPage({total:120,events:[]});
updateFeed('events','ok');
assert.ok($('fx-prev').disabled && !$('fx-next').disabled);
assert.match($('fx-total').textContent,/第 1 页/);
""")

    def test_disk_lines(self):
        self.run_ui("""
const ok = {id:'a',name:'sda',model:'WD40EFRX',tail:'1234',type:'hdd',size:4000787030016,temp:38,hours:28032,reasons:[],state:'ok',passed:true};
const node = (disks,status='on',online='online') => ({status:online,smart:{status,disks}});
const strip = html => html.split('</div>').filter(Boolean).map(l=>l.replace(/<[^>]*>/g,''));
assert.equal(diskCardHtml({status:'online'}),'');
assert.equal(diskCardHtml({status:'online',smart:{}}),'');
assert.equal(diskCardHtml(node([],'off')),'');
assert.equal(diskCardHtml(node([ok],'on','offline')),'');
assert.deepEqual(strip(diskCardHtml(node([ok,{...ok,name:'sdb',state:'unknown'}]))),['硬盘健康 1 块正常 · 1 块无法读取']);
const failing = {...ok,name:'sdc',state:'failing',reasons:['self_check'],passed:false};
const bad = {...ok,name:'sdb',state:'warning',reasons:['sectors','hot'],pending:8,temp:61};
assert.deepEqual(strip(diskCardHtml(node([ok,bad,failing]))),
  ['硬盘即将故障 sdc · 自检未通过','硬盘异常 sdb · 待处理扇区 8 · 温度过高 61°C','硬盘健康 1 块正常']);
assert.match(diskCardHtml(node([failing])),/--critical/);
assert.match(strip(diskDiagHtml(node([],'off')))[0],/smartmontools/);
assert.equal(diskDiagHtml({status:'online'}),'');
assert.deepEqual(strip(diskDiagHtml(node([ok,{...ok,state:'unknown',asleep:true}]))),
  ['sda · WD40EFRX · 尾号 1234 · 4 TB · 正常 · 38°C · 通电 3.2 年','sda · WD40EFRX · 尾号 1234 · 4 TB · 休眠中，暂无数据']);
""")

    def test_array_lines(self):
        self.run_ui("""
const md = {kind:'md',name:'md0',level:'raid1',total:2,active:2,state:'ok'};
const text = raid => raidLines({status:'online',raid}).map(l=>l.text);
assert.deepEqual(text(undefined),[]);
assert.deepEqual(text([]),[]);
assert.deepEqual(raidLines({status:'offline',raid:[md]}),[]);
assert.deepEqual(text([md,{kind:'zfs',name:'tank',level:'zfs',state:'ok'}]),['阵列正常 md0 · RAID1、tank · ZFS']);
assert.deepEqual(text([{...md,name:'md1'},{...md,state:'degraded',active:1,faulty:['sdb1']}]),
  ['阵列降级 md0 · RAID1 · 1/2 盘在线 · 故障盘 sdb1','阵列正常 md1 · RAID1']);
assert.deepEqual(text([{...md,state:'rebuilding',active:1,progress:0}]),['阵列重建中 md0 · RAID1 · 1/2 盘在线 · 0%']);
assert.deepEqual(text([{kind:'card',name:'Adaptec',level:'',state:'unsupported'}]),['检测到阵列卡 Adaptec，无法读取状态']);
assert.match(raidHtml({status:'online',raid:[{...md,state:'failed'}]},'x'),/--critical/);
""")

    def test_removed_node_scope_and_matrix_reset(self):
        self.run_ui("""
state.selectedNodeId='node-a';
renderNodes([]);
focusSummary({nodes:[],active_service_visitors:[]});
for (const id of ['fx-node','f-node']) {
  assert.equal($(id).options[0].text,'节点已移除');
  assert.equal($(id).value,'node-a');
}
const scope = url => new URL(url,'http://localhost').searchParams.get('node_id');
assert.equal(scope(eventsUrl()),'node-a');
state.focus=false;
$('f-node').value='';
assert.equal(scope(eventsUrl()),'node-a');
assert.equal(scope(summaryUrl()),'node-a');
resetFocus();
assert.equal($('app-screen').classList.removed,'matrix');
assert.equal($('fx-matrix').textContent,'查看节点与采集状态');
""")

    def test_empty_visitor_health_and_service_options(self):
        self.run_ui("""
focusSummary({nodes:[],active_service_visitors:[{service:''},{service:'Xray'}]});
assert.equal($('fx-service').innerHTML.match(/value=""/g).length,1);
state.visitors=[];
state.selectedNodeId='a';
const check=(pattern,status='ok')=>{
  updateFeed('summary',status);
  assert.match($('fx-visitors').innerHTML,pattern);
};
check(/已移除/);
const n={id:'a',enabled:false,status:'offline'};
state.nodes=[n];
check(/禁用/);
n.enabled=true;
check(/失联/);
n.status='online';
n.collector_health={network:{degraded:true}};
check(/采集异常/);
check(/摘要不可用/,'error');
check(/摘要不可用/,'stale');
    n.collector_health.network.degraded=false;
check(/未见持续连接/);
""")

    def test_node_health_chinese_reasons_retry_and_recovery_tip(self):
        # Verify collector_health.merge keeps only latest reason across cursor_reset -> command_timeout -> ok.
        now = 1000
        merged = collector_health.merge({}, {"ssh": {
            "status": "partial", "reason": "cursor_reset", "interval": 15,
            "last_run_ts": now, "last_ok_ts": now - 15,
        }}, now)
        merged = collector_health.merge(merged, {"ssh": {
            "status": "partial", "reason": "command_timeout", "interval": 15,
            "last_run_ts": now + 15, "last_ok_ts": now - 15,
        }}, now + 15)
        merged = collector_health.merge(merged, {"ssh": {
            "status": "ok", "reason": "", "interval": 15,
            "last_run_ts": now + 30, "last_ok_ts": now + 30,
        }}, now + 30)
        self.assertEqual(merged["ssh"]["last_issue_reason"], "command_timeout")
        self.assertEqual(merged["ssh"]["issue_started_at"], now)
        self.assertEqual(merged["ssh"]["recovered_at"], now + 30)
        payload = json.dumps({
            "ssh": dict(merged["ssh"], degraded=False, stale=False),
            "web": {"status": "ok", "degraded": False, "stale": False,
                    "last_issue_reason": "truncated", "issue_started_at": 100,
                    "last_issue_at": 100, "recovered_at": 100 + 3599},
            "frp": {"status": "ok", "degraded": False, "stale": False,
                    "last_issue_reason": "cursor_reset", "issue_started_at": 100,
                    "last_issue_at": 100, "recovered_at": 100 + 7199},
            "fim": {"status": "ok", "degraded": False, "stale": False,
                    "last_issue_reason": "command_failed", "issue_started_at": 100,
                    "last_issue_at": 100, "recovered_at": 100},
            "proc": {"status": "ok", "degraded": False, "stale": False,
                     "last_issue_reason": "command_failed", "last_issue_at": 100},
        })
        self.run_ui("""
const fmtTime=t=>'T'+t,fmtBytes=String,trafficModeLabel=String,renderNodeVersionBadge=()=>'',document={createElement:()=>({})};
renderNodes([{
  id:'n1',seq:1,name:'tokyo',enabled:true,status:'online',coverage_state:'degraded',
  metrics:{},collectors:['ssh','fim','proc','frps','xray','service','docker'],visitor_count:5,traffic:{},
  collector_health:{
    ssh:{status:'partial',degraded:true,stale:false,last_issue_reason:'command_timeout',last_issue_at:100},
    docker:{status:'failed',degraded:false,stale:false,last_issue_reason:'cursor_reset',issue_started_at:100,last_issue_at:120,recovered_at:220},
    frp:{status:'ok',degraded:false,stale:false,last_issue_reason:'command_timeout',issue_started_at:100,last_issue_at:115,recovered_at:130},
  },
}]);
const degradedHtml=$('nodes-grid').innerHTML;
assert.doesNotMatch(degradedHtml,/>(ssh|fim|proc|frps|xray|service|docker)</);
assert.match(degradedHtml,/服务访客 5/);
assert.match(degradedHtml,/SSH · 采集超时（自动重试中） · T100/);
renderNodes([{
  id:'n2',seq:2,name:'seoul',enabled:true,status:'online',coverage_state:'ok',
  metrics:{},collectors:[],service_clients:[],traffic:{},
  collector_health:""" + payload + """,
}]);
const okHtml=$('nodes-grid').innerHTML;
assert.doesNotMatch(okHtml,/服务访客/);
assert.doesNotMatch(okHtml,/监控覆盖降级/);
assert.doesNotMatch(okHtml,/自动重试中/);
assert.doesNotMatch(okHtml,/未触发游标重置/);
assert.doesNotMatch(okHtml,/已记录 AGENT-801/);
assert.match(okHtml,/SSH · 采集超时 · 持续 30 秒 · 恢复 T1030 · 采集已恢复，期间日志完整性待核实/);
assert.match(okHtml,/Web · 日志洪峰熔断 · 持续 1 小时 · 恢复 T3699 · 已触发日志熔断，部分记录可能缺失/);
assert.match(okHtml,/FRP · 游标重置续读 · 持续 2 小时 · 恢复 T7299 · 已重置游标续读，较早日志可能缺失/);
assert.match(okHtml,/文件完整性 · 命令执行失败 · 恢复 T100 · 采集已恢复，期间日志完整性待核实/);
assert.match(okHtml,/进程 · 命令执行失败 · 采集已恢复，期间日志完整性待核实/);
""")

    def test_single_clickable_recovered_issue_entry_and_current_warning_banner(self):
        self.run_ui("""
const now = Math.floor(Date.now() / 1000);
const clsState = {};
const track = id => {
  const el = $(id);
  el.classList = {
    toggle(name, force) { clsState[id + ':' + name] = force === undefined ? !clsState[id + ':' + name] : Boolean(force); },
    remove(name) { clsState[id + ':' + name] = false; },
  };
  return el;
};
for (const id of ['coverage-banner','kpi-nodes-sub','kpi-nodes','kpi-high','kpi-attacks','kpi-ips','ev-total-badge','btn-gap-entry']) track(id);
state.feeds = {summary:'ok', events:'ok'};
state.kpi = {online_nodes:2,total_nodes:2,offline_nodes:0,open_high_alerts:0,attacks_24h:0,unique_attack_ips_24h:0};
const baseNode = (id, ch, lastIssueAt) => ({
  id, enabled:true, status:'online', coverage_state:'ok',
  collector_health: ch, last_issue_at: lastIssueAt,
});
const recovered = (reason, start, issue, recoveredAt, extra = {}) => ({
  status:'ok', degraded:false, stale:false, last_issue_reason:reason,
  issue_key:reason + issue, issue_started_at:start, last_issue_at:issue, recovered_at:recoveredAt, ...extra,
});

// 1. All recent recovered issues (brief jitter, truncated, cursor_reset) merge into one clickable entry; zeros stay 0.
state.nodes = [
  baseNode('n1', {
    ssh: recovered('io_error', now - 300, now - 280, now - 277),
    web: recovered('truncated', now - 200, now - 100, now - 80),
  }, now - 100),
  baseNode('n2', {
    docker: recovered('command_timeout', now - 100, now - 85, now - 81),
    frp: recovered('cursor_reset', now - 90, now - 70, now - 50),
  }, now - 70),
];
updateFeed('summary', 'ok');
assert.equal($('coverage-banner').textContent, '');
assert.equal(clsState['coverage-banner:hidden'], true);
assert.equal($('kpi-nodes-sub').textContent, '全部受控主机正常');
assert.equal($('kpi-high').textContent, '0');
assert.equal($('kpi-attacks').textContent, '0');
assert.equal($('kpi-ips').textContent, '0');
assert.equal(clsState['btn-gap-entry:hidden'], false);
assert.match($('btn-gap-entry').textContent, /近 24 小时有 4 项采集异常已恢复，点击查看/);
assert.equal(state.unviewedGapKeys.length, 4);

// 2. Viewed records disappear from homepage; a new occurrence gets a new key and remains unviewed.
state.nodes[0].collector_health.ssh.issue_viewed = true;
state.nodes[0].collector_health.web.issue_viewed = true;
state.nodes[1].collector_health.docker.issue_viewed = true;
state.nodes[1].collector_health.frp.issue_viewed = true;
updateFeed('summary', 'ok');
assert.equal(clsState['btn-gap-entry:hidden'], true);
assert.equal($('btn-gap-entry').textContent, '');
state.nodes[1].collector_health.frp = recovered('cursor_reset', now - 10, now - 5, now - 1, {issue_viewed:false});
updateFeed('summary', 'ok');
assert.equal(clsState['btn-gap-entry:hidden'], false);
assert.match($('btn-gap-entry').textContent, /近 24 小时有 1 项采集异常已恢复/);

// 3. Active/current abnormalities still show the warning banner and mask zero KPIs.
state.nodes = [{
  id:'n3', enabled:true, status:'online', coverage_state:'degraded',
  collector_health:{docker:{status:'partial',degraded:true,stale:false,last_issue_reason:'command_timeout',last_issue_at:now - 20}},
  last_issue_at: now - 20,
}];
updateFeed('summary', 'ok');
assert.match($('btn-gap-entry').textContent, /监控覆盖降级/);
assert.equal(clsState['coverage-banner:hidden'], true);
assert.equal($('kpi-high').textContent, '—');
assert.equal(clsState['btn-gap-entry:hidden'], false);

// Acknowledging a recovery must leave a simultaneous current problem actionable.
state.nodes[0].collector_health.ssh = recovered('cursor_reset', now - 40, now - 30, now - 10);
updateFeed('summary', 'ok');
assert.match($('btn-gap-entry').textContent, /监控覆盖降级.*1 项采集异常已恢复/);
state.nodes[0].collector_health.ssh.issue_viewed = true;
updateFeed('summary', 'ok');
assert.match($('btn-gap-entry').textContent, /监控覆盖降级/);
assert.doesNotMatch($('btn-gap-entry').textContent, /已恢复/);
assert.equal($('kpi-high').textContent, '—');

// 4. Unconfirmed gaps (missing recovered_at / missing collector_health) still warn and mask zeros.
const assertUnconfirmed = (label, nodes) => {
  state.nodes = nodes;
  updateFeed('summary', 'ok');
  assert.match($('btn-gap-entry').textContent, /近一天存在未确认恢复的监控缺口/, label);
  assert.equal(clsState['coverage-banner:hidden'], true, label);
  assert.equal(clsState['btn-gap-entry:hidden'], false, label);
  assert.equal($('kpi-high').textContent, '—', label);
};
assertUnconfirmed('missing recovered_at', [baseNode('n1', {
  ssh: {status:'ok', degraded:false, stale:false, last_issue_reason:'io_error',
        issue_started_at: now - 60, last_issue_at: now - 50},
}, now - 50)]);
assertUnconfirmed('missing collector_health', [baseNode('n1', {}, now - 50)]);

// 5. Issue older than 24h -> neither banner nor entry; zeros show 0.
state.nodes = [baseNode('n1', {
  ssh: recovered('io_error', now - 90020, now - 90000, now - 89997),
}, now - 90000)];
updateFeed('summary', 'ok');
assert.equal($('coverage-banner').textContent, '');
assert.equal(clsState['coverage-banner:hidden'], true);
assert.equal(clsState['btn-gap-entry:hidden'], true);
assert.equal($('kpi-high').textContent, '0');
""")

    def test_diagnostics_renders_recent_recovered_jitter_details(self):
        import re
        import subprocess
        html = (ROOT / "secwatch-hub/hub/static/index.html").read_text()
        diag_fn = "\n".join(re.search(r"^  (?:async )?function " + name + r"\([\s\S]*?^  }$", html, re.M)[0]
                            for name in ("raidLines", "noteLine", "raidHtml", "diskFaults", "diskColor", "diskDiagHtml", "loadDiagnostics"))
        script = diag_fn + r"""
const assert = require('node:assert/strict'), elements = {};
const $ = id => elements[id] ||= {textContent:'',innerHTML:''};
const esc = s => String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
const fmtTime = t => 'T' + t;
const now = Math.floor(Date.now() / 1000);
const network = {status:'ok', degraded:false, stale:false};
const node = {
  id:'n1', seq:1, name:'node<1>', status:'online', agent_version:'3.0.6', coverage_state:'ok',
  monitored_services:['xray','sing-box','ssserver','frps','custom<img>'].map(name=>({name,docker:name==='ssserver'})),
  collector_health:{
    network,
    firewall:{status:'unavailable', degraded:false, stale:false, reason:'not_installed'},
    web:{status:'unavailable', degraded:false, stale:false, reason:'not_configured'},
    ssh:{status:'ok', degraded:false, stale:false, last_issue_reason:'io_error',
         issue_started_at: now - 300, last_issue_at: now - 280, recovered_at: now - 277},
    proc:{status:'ok', degraded:false, stale:false, last_issue_reason:'io_error',
          last_issue_at: now - 30},
    docker:{status:'partial', degraded:true, stale:false, reason:'command_timeout',
            last_issue_reason:'command_timeout', last_issue_at: now - 20},
    frp:{status:'unavailable', degraded:true, stale:false, reason:'not_configured',
         can_retire:true, last_issue_reason:'not_configured', last_issue_at: now - 10},
  },
};
const state = {isGuest:false};
const api = async url => {
  if (url === '/api/nodes') return {
    hub_version:'3.0.6', latest_agent_version:'3.0.6',
    nodes:[node],
  };
  return {total:0, events:[]};
};
(async () => {
  await loadDiagnostics();
  assert.match($('diag-summary').textContent, /近 24h 采集缺口事件 0 条 · 采集抖动\/异常记录 4 条/);
  assert.match($('diag-matrix').innerHTML, /node&lt;1&gt;/);
  assert.match($('diag-matrix').innerHTML, /近 24h 已恢复：SSH · 日志读取异常 · 持续 23 秒/);
  assert.match($('diag-matrix').innerHTML, /待确认恢复：进程 · 日志读取异常/);
  assert.match($('diag-matrix').innerHTML, /当前异常：Docker · 采集超时/);
  assert.match($('diag-matrix').innerHTML, /当前异常：FRP · 未配置.*确认已停用/);
  const rendered = $('diag-matrix').innerHTML;
  state.isGuest = true;
  await loadDiagnostics();
  assert.doesNotMatch($('diag-matrix').innerHTML, /data-retire-node|确认已停用/);
  state.isGuest = false;
  assert.match(rendered, /采集器健康/);
  assert.match(rendered, /badge st-resolved[^>]*>SSH · 正常/);
  assert.match(rendered, /badge sev-high[^>]*>Docker · 部分可用/);
  assert.match(rendered, /badge sev-high[^>]*>FRP · 不可用/);
  assert.doesNotMatch(rendered, /防火墙 ·|Web ·/);
  assert.match(rendered, /已识别监控服务/);
  for (const name of ['Xray','sing-box','SS-Rust · Docker','FRPS','custom&lt;img&gt;']) {
    assert.ok(rendered.includes('<span class="badge diag-service">'+name+'</span>'));
  }
  assert.doesNotMatch(rendered, /<details|<summary|<img>|TCP|UDP|访客/);
  for (const [status, health] of [
    ['offline',network], ['online',{status:'failed', degraded:true}],
    ['online',{...network, stale:true}], ['online',undefined],
  ]) {
    node.status = status;
    node.collector_health.network = health;
    await loadDiagnostics();
    assert.match($('diag-matrix').innerHTML, /当前监听状态不可确认/);
    assert.doesNotMatch($('diag-matrix').innerHTML, /<details|TCP\/443/);
  }
})().catch(e => { console.error(e); process.exitCode = 1; });
"""
        subprocess.run(["node", "-e", SOURCE_LANG + script], check=True)

    def test_visitor_node_selection(self):
        import re
        import subprocess
        html = (ROOT / "secwatch-hub/hub/static/index.html").read_text()
        script = "\n".join(re.search(r"^  function " + name + r"\([\s\S]*?^  }$", html, re.M)[0]
                           for name in ("toggleNode", "renderVisitors"))
        subprocess.run(["node", "-e", SOURCE_LANG + script + """
const assert = require('node:assert/strict'), handlers = {}, state = {nodes:[{id:'n1',seq:7,name:'Node-A'}], selectedNodeId:'', offset:20};
let refresh = 0, scroll = 0, prevented = 0, hidden;
const row = {getAttribute: () => 'n1'};
const makeEvent = (extra={}) => ({target:{closest: (sel) => sel === '[data-visitor-node]' ? row : null}, ...extra});
const box = {addEventListener: (k, fn) => { assert.equal(handlers[k], undefined); handlers[k] = fn; },
  classList:{toggle:(k,v) => hidden=v}, scrollIntoView:() => scroll++};
const $ = () => box, esc = String, fmtGeo = () => '上海 · 联通', syncNodeSelection = () => {}, refreshAll = () => { refresh++; return Promise.resolve(); };
const visitors = [{node_id:'n1', node_seq:7, node_name:'Node-A', ip:'1.1.1.1', service:'xray', connections:1}];
renderVisitors(visitors);
assert.match(box.innerHTML, /data-visitor-node="n1"/);
assert.match(box.innerHTML, /role="button" tabindex="0"/);
assert.match(box.innerHTML, /#7 Node-A · 上海 · 联通/);
assert.doesNotMatch(box.innerHTML, /aria-pressed/);
handlers.click(makeEvent());
assert.deepEqual([state.selectedNodeId, box.value, hidden, state.offset], ['n1','n1',false,0]);
renderVisitors(visitors);
// Event delegation attaches listeners only once across re-renders.
assert.equal(box._visitorDelegated, true);
assert.match(box.innerHTML, /class="list-item active"/);
// When a single node is selected, visitor row omits duplicated node name.
assert.doesNotMatch(box.innerHTML, /#7 Node-A · 上海/);
assert.match(box.innerHTML, /上海 · 联通/);
// Clicking the already selected node's visitor keeps it selected instead of toggling back.
handlers.click(makeEvent());
assert.deepEqual([state.selectedNodeId, box.value], ['n1', 'n1']);
for (const key of ['Enter','Escape',' ']) {
  handlers.keydown(makeEvent({key, preventDefault: () => prevented++}));
  assert.equal(box.value, 'n1');
}
assert.deepEqual([refresh, scroll, prevented], [1,4,2]);
"""], check=True)

    @unittest.skipUnless(shutil.which("node"), "node unavailable")
    def test_focus_summary_and_visitors_dedup(self):
        import re
        import subprocess
        html = (ROOT / "secwatch-hub/hub/static/index.html").read_text()
        names = ("renderSummary", "renderTrend", "renderFocusVisitors", "focusSummary", "updateList")
        script = "\n".join(re.search(r"^  function " + name + r"\([\s\S]*?^  }$", html, re.M)[0]
                           for name in names)
        subprocess.run(["node", "-e", SOURCE_LANG + script + """
const assert = require('node:assert/strict');
const els = {};
const el = (id) => els[id] ||= {value:'', innerHTML:'', textContent:'', options:[],
  classList:{remove(){}, toggle(){}}, querySelectorAll:()=>[], add(o){this.options.push(o);}};
const $ = el, esc = String;
const state = {focus:true, feeds:{summary:'ok'}, nodes:[{id:'n1',name:'Node-A',enabled:true,status:'online'}], selectedNodeId:'', visitors:[]};
let classicVisitors = 0, classicTopIps = 0, geoCalls = 0, nodeRenders = 0;
const renderNodes = () => nodeRenders++;
const renderVisitors = () => classicVisitors++;
const renderTopIps = () => classicTopIps++;
const fmtGeo = () => { geoCalls++; return '上海 · 联通'; };
renderSummary({
  hub_version:'4.2.0',
  generated_at: Date.now()/1000,
  kpi:{online_nodes:1,offline_nodes:0,total_nodes:1,open_high_alerts:0,attacks_24h:0,unique_attack_ips_24h:0},
  nodes:[{id:'n1',name:'Node-A',enabled:true,status:'online'}],
  trend_24h:[{high:1,other:2}],
  top_ips:[],
  active_service_visitors:[{node_id:'n1',node_name:'Node-A',ip:'1.1.1.1',service:'xray',connections:2,geo:{}}]
});
assert.equal(nodeRenders, 1);
assert.equal(classicVisitors, 0);
assert.equal(classicTopIps, 0);
assert.match(el('fx-trend').innerHTML, /rect/);
assert.equal(el('trend-svg').innerHTML, '');
// All-node view shows node name; empty search calls fmtGeo exactly once per visitor.
geoCalls = 0;
renderFocusVisitors();
assert.equal(geoCalls, 1);
assert.match(el('fx-visitors').innerHTML, /<small>Node-A<\/small>/);
// Single-node view omits duplicated <small> node name.
geoCalls = 0;
state.selectedNodeId = 'n1';
renderFocusVisitors();
assert.equal(geoCalls, 1);
assert.doesNotMatch(el('fx-visitors').innerHTML, /<small>Node-A<\/small>/);
assert.match(el('fx-visitors').innerHTML, /上海 · 联通/);
"""], check=True)

    @unittest.skipUnless(shutil.which("node"), "node unavailable")
    def test_modal_reopen_reloads_active_tab_only(self):
        import re
        import subprocess
        html = (ROOT / "secwatch-hub/hub/static/index.html").read_text()
        names = ("getActiveModalTab", "loadModalTab", "switchModalTab", "openManageModal")
        script = "\n".join(re.search(r"^  (?:async )?function " + name + r"\([\s\S]*?^  }$", html, re.M)[0]
                           for name in names)
        subprocess.run(["node", "-e", SOURCE_LANG + script + """
const assert = require('node:assert/strict');
const calls = [];
const state = {isGuest:false};
const activeBtn = {getAttribute: () => 'diag'};
const els = {
  'modal-backdrop': {classList:{remove(){}}, querySelector: () => activeBtn, querySelectorAll: () => []},
  'diag-matrix': {requestId: null},
};
const $ = (id) => els[id] ||= {classList:{toggle(){}}};
const parkTrafficBox = () => {};
const clearGuestForm = () => {};
const showToast = (m) => { throw new Error('unexpected toast: ' + m); };
const loadNodesManage = async () => calls.push('nodes');
const loadWhitelistManage = async () => calls.push('whitelist');
const loadNotifySettings = async () => calls.push('notify');
const loadAccountSecurity = async () => calls.push('account');
const loadDiagnostics = async () => calls.push('diag');
(async () => {
  await openManageModal();
  assert.deepEqual(calls, ['diag']);
})().catch((e) => { console.error(e); process.exitCode = 1; });
"""], check=True)

    @unittest.skipUnless(shutil.which("node"), "node unavailable")
    def test_fmt_geo_chinese_and_isp_labels(self):
        import subprocess
        html = (ROOT / "secwatch-hub/hub/static/index.html").read_text()
        start = html.index("  const _regionNames = ")
        end = html.index("  function fmtBytes(")
        subprocess.run(["node", "-e", SOURCE_LANG + html[start:end] + """
const assert = require('node:assert/strict');
assert.equal(fmtGeo({is_private: true}), '内网');
assert.equal(
  fmtGeo({country_code:'CN', country_name:'China', city:'Shanghai', asn:'17621', org:'China Unicom Shanghai network'}),
  '中国 · 上海 · 中国联通（China Unicom Shanghai network）'
);
assert.equal(
  fmtGeo({country_code:'CN', country_name:'China', city:'', org:'CHINANET SHANGHAI PROVINCE NETWORK'}),
  '中国 · 上海 · 中国电信（CHINANET SHANGHAI PROVINCE NETWORK）'
);
assert.equal(
  fmtGeo({country_code:'CN', country_name:'China', city:'', org:'Asia Pacific Network Information Centre'}),
  '中国（Asia Pacific Network Information Centre）'
);
assert.equal(
  fmtGeo({country_code:'DE', country_name:'Germany', city:'Frankfurt am Main', org:'Infrawatch Limited'}),
  '德国 · Frankfurt am Main（Infrawatch Limited）'
);
"""], check=True)

    def test_geoip_prefers_isp_region_fallback_and_refreshes_stale_apnic(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = db.Database(str(Path(tmp) / "test.db"))
            cfg = geoip.HubConfig(
                host="127.0.0.1", port=8780, db_path="", admin_user="admin", admin_pass="",
                trust_proxy=False, secure_cookie=False, offline_seconds=90,
                retention_high_days=30, retention_medium_days=14, retention_info_days=7,
                geoip_enabled=True, geoip_endpoint="https://ipwho.is/{ip}?lang=zh-CN",
                telegram_bot_token="", telegram_chat_id="", webhook_url="", notify_cooldown_seconds=0,
            )
            calls = []
            def fetcher(url):
                calls.append(url)
                return {
                    "success": True, "country_code": "CN", "country": "中国",
                    "region": "上海市", "city": "",
                    "connection": {"asn": 17621, "org": "Asia Pacific Network Information Centre",
                                   "isp": "China Unicom Shanghai network"},
                }
            worker = geoip.GeoIPWorker(store, cfg, fetcher=fetcher)
            store.upsert_geoip("1.2.3.4", country_code="CN", country_name="China",
                               city="", asn="17621", org="Asia Pacific Network Information Centre")
            worker.enqueue("1.2.3.4")
            worker.resolve_one("1.2.3.4")
            row = store.get_geoip("1.2.3.4")
            self.assertEqual(row["city"], "上海市")
            self.assertEqual(row["org"], "China Unicom Shanghai network")
            self.assertEqual(len(calls), 1)
            self.assertTrue(calls[0].endswith("?lang=zh-CN"))
            store.close()

    def test_diagnostics_highlights_targets_then_marks_viewed_and_keeps_on_failure(self):
        import re
        import subprocess
        html = (ROOT / "secwatch-hub/hub/static/index.html").read_text()
        diag_fn = "\n".join(re.search(r"^  (?:async )?function " + name + r"\([\s\S]*?^  }$", html, re.M)[0]
                            for name in ("raidLines", "noteLine", "raidHtml", "diskFaults", "diskColor", "diskDiagHtml", "loadDiagnostics"))
        script = diag_fn + """
const assert = require('node:assert/strict'), elements = {}, toasts = [], marked = [];
const document = {hidden:false}, requestAnimationFrame = fn => fn();
let rejectOld = false, failMark = false, rows = [], rendered = '';
const now = Math.floor(Date.now() / 1000);
const mkRow = (key) => {
  const classes = new Set();
  return {
    key, textContent: '',
    classList: { add(c) { classes.add(c); }, has(c) { return classes.has(c); } },
    getAttribute(n) { return n === 'data-diag-issue-key' ? key : null; },
    scrollIntoView() { this.scrolled = true; },
  };
};
const matrix = {
  getClientRects() { return [1]; },
  textContent: '',
  get innerHTML() { return rendered; },
  set innerHTML(v) {
    rendered = v;
    rows = [...v.matchAll(/data-diag-issue-key="([^"]+)"/g)].map(m => mkRow(m[1]));
  },
  querySelectorAll() { return rows; },
};
const $ = id => id === 'diag-matrix' ? matrix : (elements[id] ||= {textContent:'',innerHTML:''});
const esc = s => String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
const fmtTime = t => 'T' + t;
const state = {
  nodes: [{id:'n1', collector_health:{ssh:{status:'ok',degraded:false,stale:false,
    last_issue_reason:'cursor_reset', issue_started_at:now-60, last_issue_at:now-55,
    recovered_at:now-50, issue_key:'key-old', issue_viewed:false}}}],
  feeds: {summary:'ok'},
};
let feedUpdated = 0;
const updateFeed = () => { feedUpdated++; };
const showToast = (m) => toasts.push(m);
const api = async (url, opts) => {
  if (url === '/api/nodes') return {
    hub_version:'4.0.3', latest_agent_version:'4.0.0',
    nodes: state.nodes.map(n => ({
      id:n.id, seq:1, name:'node1', status:'online', agent_version:'4.0.0', coverage_state:'ok',
      collector_health: Object.fromEntries(Object.entries(n.collector_health).map(([k,v]) => [k, {...v}])),
    })),
  };
  if (url === '/api/events?rule_id=AGENT-801&since_hours=24&limit=20') return {total:0, events:[]};
  if (url === '/api/collector-issues/view') {
    if (failMark) throw new Error('boom');
    if (rejectOld) return {ok:true, viewed:[]};
    marked.push(JSON.parse(opts.body));
    return {ok:true, viewed:JSON.parse(opts.body).keys, viewed_count:1};
  }
  throw new Error('unexpected ' + url);
};
(async () => {
  const stateNode = state.nodes[0];
  await loadDiagnostics(['key-old']);
  assert.equal(marked.length, 1);
  assert.deepEqual(marked[0].keys, ['key-old']);
  assert.equal(rows[0].classList.has('diag-issue-highlight'), true);
  assert.equal(rows[0].scrolled, true);
  assert.equal(stateNode.collector_health.ssh.issue_viewed, true);

  assert.equal(feedUpdated, 1);
  assert.match(toasts.at(-1), /已查看 1 项/);

  // Mark API failure keeps pending key, issue unviewed and homepage entry intact.

  stateNode.collector_health.ssh.issue_viewed = false;
  const closed = loadDiagnostics(['key-old']);
  matrix.requestId = null;
  await closed;
  document.hidden = true;
  await loadDiagnostics(['key-old']);
  document.hidden = false;
  await loadDiagnostics();
  assert.equal(marked.length, 1);
  rejectOld = true;
  await loadDiagnostics(['key-old']);
  assert.equal(stateNode.collector_health.ssh.issue_viewed, false);
  rejectOld = false;
  failMark = true;
  const before = feedUpdated;
  await loadDiagnostics(['key-old']);
  assert.equal(stateNode.collector_health.ssh.issue_viewed, false);

  assert.equal(feedUpdated, before);
  assert.match(toasts.at(-1), /标记已查看失败：boom/);

  for (const [docker, partial] of [
    [{status:'failed'}, true], [{degraded:true}, true], [{stale:true}, true],
    [{status:'unknown'}, false], [{status:'unavailable', reason:'not_installed'}, false],
    [{degraded:true, reason:'not_configured'}, false],
  ]) {
    stateNode.collector_health = {network:{status:'ok'}, docker};
    await loadDiagnostics();
    assert.equal(rendered.includes('部分 Docker 服务无法确认'), partial);
    assert.equal(rendered.includes('当前未识别到监控服务'), !partial);
  }
})().catch(e => { console.error(e); process.exitCode = 1; });
"""
        subprocess.run(["node", "-e", SOURCE_LANG + script], check=True)

    def test_retire_optional_collector_lifecycle_and_auth(self):
        from test_security_hardening import _HubTestHarness
        h = _HubTestHarness()
        self.addCleanup(h.close)
        node_id = "node-0000cafe"
        h.runtime.db.create_node(node_id, "seoul", "secret-hash")
        now = int(time.time())
        base_ok = {"status": "ok", "reason": "", "interval": 15, "last_run_ts": now, "last_ok_ts": now}
        h.runtime.db.record_health(node_id, {
            "ssh": base_ok,
            "fim": base_ok,
            "proc": base_ok,
            "network": base_ok,
            "frp": dict(base_ok),
            "web": dict(base_ok, enabled=True),
        })
        # FRP stopped -> unavailable (not_configured) -> degraded and retirable
        h.runtime.db.record_health(node_id, {
            "ssh": base_ok,
            "fim": base_ok,
            "proc": base_ok,
            "network": base_ok,
            "frp": {"status": "unavailable", "reason": "not_configured", "enabled": False,
                    "interval": 15, "last_run_ts": now, "last_ok_ts": now - 60,
                    "last_issue_ts": now, "last_issue_reason": "not_configured"},
            "web": {"status": "unavailable", "reason": "source_missing", "enabled": True,
                    "interval": 15, "last_run_ts": now, "last_ok_ts": now - 60,
                    "last_issue_ts": now, "last_issue_reason": "source_missing"},
        })
        node = h.runtime.db.get_node(node_id)
        self.assertEqual(node["coverage_state"], "degraded")
        self.assertTrue(node["collector_health"]["frp"]["can_retire"])
        self.assertFalse(node["collector_health"]["web"]["can_retire"])
        self.assertFalse(node["collector_health"]["ssh"]["can_retire"])

        # Auth and CSRF checks
        path = f"/api/nodes/{node_id}/collectors/frp/retire"
        self.assertEqual(h.request("POST", path, {})[0], 401)
        st, cookie, _ = h.login()
        self.assertEqual(st, 200)
        self.assertEqual(h.request("POST", path, {}, cookie=cookie, headers={"X-SecWatch-CSRF": ""})[0], 403)
        self.assertEqual(h.request("POST", "/api/nodes/node-deadbeef/collectors/frp/retire", {}, cookie=cookie)[0], 404)
        # Stale/offline collector cannot be retired until fresh heartbeat arrives
        h.runtime.db.record_health(node_id, {
            "ssh": base_ok, "fim": base_ok, "proc": base_ok, "network": base_ok, "docker": dict(base_ok),
        })
        frp_unavail = {"status": "unavailable", "reason": "not_configured", "enabled": False,
                       "interval": 15, "last_run_ts": now, "last_ok_ts": now - 60,
                       "last_issue_ts": now, "last_issue_reason": "not_configured"}
        h.runtime.db.record_health(node_id, {
            "ssh": base_ok, "fim": base_ok, "proc": base_ok, "network": base_ok,
            "frp": frp_unavail,
            "docker": {"status": "unavailable", "reason": "not_installed", "enabled": False,
                       "interval": 15, "last_run_ts": now, "last_ok_ts": now - 60,
                       "last_issue_ts": now, "last_issue_reason": "not_installed"},
        })
        self.assertTrue(h.runtime.db.get_node(node_id)["collector_health"]["docker"]["can_retire"])
        with h.runtime.db.tx() as conn:
            conn.execute("UPDATE nodes SET last_seen_at = ? WHERE id = ?", (now - 300, node_id))
        self.assertFalse(h.runtime.db.get_node(node_id)["collector_health"]["docker"]["can_retire"])
        self.assertEqual(h.request("POST", f"/api/nodes/{node_id}/collectors/docker/retire", {}, cookie=cookie)[0], 400)
        with h.runtime.db.tx() as conn:
            conn.execute("UPDATE nodes SET last_seen_at = ? WHERE id = ?", (now, node_id))

        # Core collector, ok collector, enabled=True/malformed collector cannot be retired
        self.assertEqual(h.request("POST", f"/api/nodes/{node_id}/collectors/ssh/retire", {}, cookie=cookie)[0], 400)
        self.assertEqual(h.request("POST", f"/api/nodes/{node_id}/collectors/web/retire", {}, cookie=cookie)[0], 400)
        h.runtime.db.record_health(node_id, {
            "ssh": base_ok, "fim": base_ok, "proc": base_ok, "network": base_ok,
            "frp": frp_unavail,
            "firewall": {"status": "unavailable", "reason": "not_configured", "enabled": "invalid",
                         "interval": 15, "last_run_ts": now, "last_ok_ts": now - 60,
                         "last_issue_ts": now, "last_issue_reason": "not_configured"},
        })
        self.assertEqual(h.request("POST", f"/api/nodes/{node_id}/collectors/firewall/retire", {}, cookie=cookie)[0], 400)

        # Restricted recovery session cannot retire collectors
        from hub.auth import RECOVERY_SESSION_TTL_SECONDS, sha256_hex
        rec_token = "rec-tok-retire"
        admin_user = h.runtime.db.get_user_by_username("admin")
        with h.runtime.db.tx() as conn:
            conn.execute(
                "INSERT INTO sessions(token_hash, user_id, ip, user_agent, created_at, expires_at, via_recovery) VALUES(?,?,?,?,?,?,1)",
                (sha256_hex(rec_token), admin_user["id"], "127.0.0.1", "ua", now, now + RECOVERY_SESSION_TTL_SECONDS),
            )
        self.assertEqual(h.request("POST", path, {}, cookie=f"secwatch_sid={rec_token}")[0], 403)

        # Retire FRP -> clears degraded and suppresses subsequent v3.0.6 not_configured heartbeats
        status, _, body = h.request("POST", path, {}, cookie=cookie)
        self.assertEqual(status, 200)
        retired = json.loads(body)["health"]["collector_health"]["frp"]
        self.assertFalse(retired["expected"])
        self.assertFalse(retired["degraded"])
        self.assertIsNone(retired["last_issue_at"])

        later = now + 5
        later_ok = {"status": "ok", "reason": "", "interval": 15, "last_run_ts": later, "last_ok_ts": later}
        h.runtime.db.record_health(node_id, {
            "ssh": later_ok,
            "fim": later_ok,
            "proc": later_ok,
            "network": later_ok,
            "docker": later_ok,
            "firewall": later_ok,
            "web": later_ok,
            "frp": {"status": "unavailable", "reason": "not_configured", "enabled": False,
                    "interval": 15, "last_run_ts": later, "last_ok_ts": now - 60,
                    "last_issue_ts": later, "last_issue_reason": "not_configured"},
        })
        node = h.runtime.db.get_node(node_id)
        self.assertEqual(node["coverage_state"], "ok")
        self.assertFalse(node["collector_health"]["frp"]["degraded"])
        self.assertIsNone(node["collector_health"]["frp"]["last_issue_at"])

        # Service restarts while still carrying old retired not_configured issue -> no rebound;
        # stops again -> degrades again
        restarted = now + 10
        h.runtime.db.record_health(node_id, {
            "frp": {"status": "ok", "reason": "", "interval": 15,
                    "last_run_ts": restarted, "last_ok_ts": restarted,
                    "last_issue_ts": now, "last_issue_reason": "not_configured"},
        })
        restarted_frp = h.runtime.db.get_node(node_id)["collector_health"]["frp"]
        self.assertTrue(restarted_frp["expected"])
        self.assertIsNone(restarted_frp["last_issue_at"])
        stopped_again = now + 15
        h.runtime.db.record_health(node_id, {
            "frp": {"status": "unavailable", "reason": "not_configured", "enabled": False,
                    "interval": 15, "last_run_ts": stopped_again, "last_ok_ts": restarted,
                    "last_issue_ts": stopped_again, "last_issue_reason": "not_configured"},
        })
        again = h.runtime.db.get_node(node_id)["collector_health"]["frp"]
        self.assertTrue(again["expected"])
        self.assertTrue(again["degraded"])
        self.assertTrue(again["can_retire"])


class CollectorIssueViewTests(unittest.TestCase):
    def test_persisted_views_auth_csrf_new_issue_history_and_expiry(self):
        from test_security_hardening import _HubTestHarness
        h = _HubTestHarness()
        self.addCleanup(h.close)
        node_id = "node-0000beef"
        h.runtime.db.create_node(node_id, "tokyo", "secret-hash")
        base = int(time.time())

        def ok(ts):
            return {"status": "ok", "reason": "", "interval": 15,
                    "last_run_ts": ts, "last_ok_ts": ts}

        def issue(ts, reason):
            return {"status": "partial", "reason": reason, "interval": 15,
                    "last_run_ts": ts, "last_ok_ts": ts - 15,
                    "last_issue_ts": ts, "last_issue_reason": reason}

        def full_ok(ts, **overrides):
            reports = {name: ok(ts) for name in collector_health.COLLECTORS}
            reports.update(overrides)
            return reports

        with patch.object(db.time, "time", return_value=base):
            h.runtime.db.record_health(node_id, full_ok(
                base,
                ssh=issue(base - 120, "cursor_reset"),
                web=issue(base - 90, "truncated"),
                docker=issue(base - 60, "command_timeout"),
            ))
            h.runtime.db.record_health(node_id, full_ok(base))
        node = h.runtime.db.get_node(node_id)
        self.assertEqual(node["coverage_state"], "ok")
        for name, reason in (("ssh", "cursor_reset"), ("web", "truncated"),
                             ("docker", "command_timeout")):
            rec = node["collector_health"][name]
            self.assertEqual(rec["last_issue_reason"], reason)
            self.assertTrue(rec["issue_key"])
            self.assertFalse(rec["issue_viewed"])
        keys = [node["collector_health"][name]["issue_key"]
                for name in ("ssh", "web", "docker")]

        # Authentication, CSRF and restricted recovery session are all enforced.
        path = "/api/collector-issues/view"
        self.assertEqual(h.request("POST", path, {"keys": keys})[0], 401)
        status, cookie, _ = h.login()
        self.assertEqual(status, 200)
        self.assertEqual(h.request(
            "POST", path, {"keys": keys}, cookie=cookie,
            headers={"X-SecWatch-CSRF": "0"},
        )[0], 403)
        self.assertEqual(h.request("POST", path, {"keys": "bad"}, cookie=cookie)[0], 400)
        from hub.auth import RECOVERY_SESSION_TTL_SECONDS, sha256_hex
        rec_token = "rec-tok-view"
        admin_user = h.runtime.db.get_user_by_username("admin")
        now_real = int(time.time())
        with h.runtime.db.tx() as conn:
            conn.execute(
                "INSERT INTO sessions(token_hash, user_id, ip, user_agent, created_at, expires_at, via_recovery) VALUES(?,?,?,?,?,?,1)",
                (sha256_hex(rec_token), admin_user["id"], "127.0.0.1", "ua",
                 now_real, now_real + RECOVERY_SESSION_TTL_SECONDS),
            )
        self.assertEqual(h.request(
            "POST", path, {"keys": keys}, cookie=f"secwatch_sid={rec_token}",
        )[0], 403)

        # Marking persists on the Hub and is visible from a second login/device.
        status, _, body = h.request("POST", path, {"keys": keys}, cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["viewed_count"], 3)
        status, cookie2, _ = h.login()
        self.assertEqual(status, 200)
        status, _, body = h.request("GET", "/api/dashboard/summary", cookie=cookie2)
        self.assertEqual(status, 200)
        second_view = json.loads(body)["nodes"][0]
        for name in ("ssh", "web", "docker"):
            self.assertTrue(second_view["collector_health"][name]["issue_viewed"])

        # Reopening the database keeps viewed flags and all historical issue fields.
        reopened = db.Database(h.runtime.db.db_path)
        try:
            persisted = reopened.get_node(node_id)
        finally:
            reopened.close()
        for name in ("ssh", "web", "docker"):
            self.assertTrue(persisted["collector_health"][name]["issue_viewed"])
        ssh = persisted["collector_health"]["ssh"]
        self.assertEqual(
            (ssh["last_issue_reason"], ssh["issue_started_at"], ssh["last_issue_at"], ssh["recovered_at"]),
            ("cursor_reset", base - 120, base, base),
        )

        # A new occurrence of the same reason on the same collector is a new issue.
        t2, t3 = base + 60, base + 70
        with patch.object(db.time, "time", return_value=t2):
            h.runtime.db.record_health(node_id, full_ok(t2, ssh=issue(t2, "cursor_reset")))
        active = h.runtime.db.get_node(node_id)["collector_health"]["ssh"]
        self.assertTrue(active["degraded"])
        self.assertEqual(active["issue_key"], "")
        self.assertFalse(active["issue_viewed"])
        with patch.object(db.time, "time", return_value=t3):
            h.runtime.db.record_health(node_id, full_ok(t3))
        new_rec = h.runtime.db.get_node(node_id)["collector_health"]["ssh"]
        self.assertNotEqual(new_rec["issue_key"], keys[0])
        self.assertFalse(new_rec["issue_viewed"])
        status, _, body = h.request("POST", path, {"keys": [keys[0]]}, cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["viewed_count"], 0)
        self.assertFalse(h.runtime.db.get_node(node_id)["collector_health"]["ssh"]["issue_viewed"])
        status, _, body = h.request(
            "POST", path, {"keys": [new_rec["issue_key"]]}, cookie=cookie,
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["viewed_count"], 1)

        # After 24 hours the issue and its persisted acknowledgement expire automatically.
        future = base + 2 * 86400
        with patch.object(db.time, "time", return_value=future):
            # Advance without triggering a new stale episode first, then verify expiry.
            expired = h.runtime.db.get_node(node_id)["collector_health"]["ssh"]
            h.runtime.db.cleanup_expired(high_days=30, medium_days=14, info_days=7)
        self.assertEqual(expired["issue_key"], "")
        self.assertFalse(expired["issue_viewed"])
        stored = json.loads(h.runtime.db.get_settings().get(db.COLLECTOR_ISSUE_VIEWS_KEY, "{}"))
        self.assertEqual(stored, {})


class AgentReliabilityFixTests(unittest.TestCase):
    def test_post_ingest_reuses_ssl_context(self):
        class FakeResp:
            status = 200
            def __init__(self, batch_id):
                self._raw = json.dumps({"ok": True, "batch_id": batch_id, "ingested": 0}).encode()
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def read(self, _n):
                return self._raw

        class FakeOpener:
            def open(self, req, timeout=8):
                return FakeResp(json.loads(req.data)["batch_id"])

        saved = dict(agent._SSL_CONTEXTS)
        agent._SSL_CONTEXTS.clear()
        try:
            seen_ctx = []
            def fake_handler(context=None):
                seen_ctx.append(context)
                return object()
            with patch.object(agent.ssl, "create_default_context", side_effect=lambda: object()) as mk_safe, \
                 patch.object(agent.ssl, "_create_unverified_context", side_effect=lambda: object()) as mk_insec, \
                 patch.object(agent.urllib.request, "HTTPSHandler", side_effect=fake_handler), \
                 patch.object(agent.urllib.request, "build_opener", return_value=FakeOpener()):
                safe_cfg = agent.AgentConfig("https://hub.example", "tok", "node", insecure_tls=False)
                upper_cfg = agent.AgentConfig("HTTPS://hub.example", "tok", "node", insecure_tls=False)
                http_cfg = agent.AgentConfig("http://hub.example", "tok", "node", insecure_tls=False, allow_http=True)
                insec_cfg = agent.AgentConfig("https://hub.example", "tok", "node", insecure_tls=True)
                self.assertTrue(agent.post_ingest(safe_cfg, {"events": []}))
                self.assertTrue(agent.post_ingest(safe_cfg, {"events": []}))
                self.assertTrue(agent.post_ingest(upper_cfg, {"events": []}))
                self.assertTrue(agent.post_ingest(http_cfg, {"events": []}))
                self.assertTrue(agent.post_ingest(insec_cfg, {"events": []}))
                self.assertTrue(agent.post_ingest(insec_cfg, {"events": []}))
                self.assertEqual(mk_safe.call_count, 1)
                self.assertEqual(mk_insec.call_count, 1)
                self.assertTrue(all(ctx is not None for ctx in seen_ctx))
                self.assertIs(seen_ctx[0], seen_ctx[1])
                self.assertIs(seen_ctx[0], seen_ctx[2])
                self.assertIs(seen_ctx[0], seen_ctx[3])
                self.assertIs(seen_ctx[4], seen_ctx[5])
                self.assertIsNot(seen_ctx[0], seen_ctx[4])
        finally:
            agent._SSL_CONTEXTS.clear()
            agent._SSL_CONTEXTS.update(saved)

        # Keep sender contract compatible: None for default TLS, cached context for insecure_tls.
        cfg_safe = agent.AgentConfig("https://hub.example", "tok", "node", insecure_tls=False)
        cfg_insec = agent.AgentConfig("https://hub.example", "tok", "node", insecure_tls=True)
        got = []
        def sender(_url, data, _headers, ctx):
            got.append(ctx)
            return 200, json.dumps({"ok": True, "batch_id": json.loads(data)["batch_id"], "ingested": 0}).encode()
        self.assertTrue(agent.post_ingest(cfg_safe, {"events": []}, sender=sender))
        self.assertTrue(agent.post_ingest(cfg_insec, {"events": []}, sender=sender))
        self.assertIsNone(got[0])
        self.assertIsNotNone(got[1])

    def test_partial_output_timeout_preserves_records_and_reports_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            # SSH journald: 1 valid record then timeout -> keeps event & cursor, records command_timeout, no failure bump.
            state = agent.StateStore(tmp)
            state.data["journal_auth_cursor"] = "c0"
            ssh_rec = json.dumps({
                "__CURSOR": "c1", "__REALTIME_TIMESTAMP": "1700000000000000",
                "SYSLOG_IDENTIFIER": "sshd", "_UID": "0",
                "MESSAGE": "Accepted publickey for root from 203.0.113.10 port 22 ssh2",
            }).encode()
            def stream_ssh(_cmd, accept, **_kw):
                accept(ssh_rec)
                return "timeout"
            issues = []
            with patch.object(agent.shutil, "which", return_value="/usr/bin/journalctl"), \
                 patch.object(agent, "_stream_log_lines", side_effect=stream_ssh):
                events = agent.collect_ssh_auth(state, 50, issues=issues)
            self.assertEqual([e["rule_id"] for e in events], ["SSH-102"])
            self.assertEqual(state.data["journal_auth_cursor"], "c1")
            self.assertEqual(state.journal_failures, {})
            self.assertEqual(issues, ["command_timeout"])

            # limit with 1 valid record must NOT report command_timeout.
            ssh_rec2 = json.dumps({
                "__CURSOR": "c2", "__REALTIME_TIMESTAMP": "1700000000000000",
                "SYSLOG_IDENTIFIER": "sshd", "_UID": "0",
                "MESSAGE": "Accepted publickey for root from 203.0.113.11 port 22 ssh2",
            }).encode()
            def stream_ssh_limit(_cmd, accept, **_kw):
                accept(ssh_rec2)
                return "limit"
            issues = []
            with patch.object(agent.shutil, "which", return_value="/usr/bin/journalctl"), \
                 patch.object(agent, "_stream_log_lines", side_effect=stream_ssh_limit):
                events = agent.collect_ssh_auth(state, 50, issues=issues)
            self.assertEqual([e["rule_id"] for e in events], ["SSH-102"])
            self.assertEqual(issues, [])

            # FRP journald: 1 valid record then timeout -> keeps event & cursor, records command_timeout.
            state.data["journal_frp_frps.service_cursor"] = "f0"
            cfg = agent.AgentConfig("", "", "fixture", state_dir=tmp)
            frp_rec = json.dumps({
                "__CURSOR": "f1", "__REALTIME_TIMESTAMP": "1700000000000000",
                "MESSAGE": "client login info: ip [203.0.113.20:1234] version [0.58.0]",
            }).encode()
            def stream_frp_j(_cmd, accept, **_kw):
                accept(frp_rec)
                return "timeout"
            issues = []
            with patch.object(agent, "discover_frp_systemd_units", return_value=["frps.service"]), \
                 patch.object(agent, "discover_frp_logs", return_value=[]), \
                 patch.object(agent.shutil, "which", return_value="/usr/bin/journalctl"), \
                 patch.object(agent, "_stream_log_lines", side_effect=stream_frp_j):
                events, roles = agent.collect_frp(state, cfg, issues=issues)
            self.assertEqual([e["rule_id"] for e in events], ["FRP-602"])
            self.assertEqual(roles, ["frps"])
            self.assertEqual(state.data["journal_frp_frps.service_cursor"], "f1")
            self.assertEqual(issues, ["command_timeout"])

            # FRP docker logs: 1 valid line then timeout -> keeps event & cursor, records command_timeout.
            dock_line = b"2026-12-13T01:02:03.000000000Z client login info: ip [203.0.113.21:1234] version [0.58.0]\n"
            def stream_frp_d(_cmd, accept, **_kw):
                accept(dock_line)
                return "timeout"
            issues = []
            with patch.object(agent, "discover_frp_systemd_units", return_value=[]), \
                 patch.object(agent, "discover_frp_logs", return_value=[]), \
                 patch.object(agent, "_stream_log_lines", side_effect=stream_frp_d):
                events, roles = agent.collect_frp(state, cfg, [("cid-frps", "frps")], issues=issues)
            self.assertEqual([e["rule_id"] for e in events], ["FRP-602"])
            self.assertEqual(state.data["frp_docker_cursors"]["cid-frps"], {
                "timestamp": "2026-12-13T01:02:03.000000000Z", "count": 1,
            })
            self.assertEqual(issues, ["command_timeout"])

            # limit on docker logs must NOT report command_timeout.
            dock_line2 = b"2026-12-13T01:02:04.000000000Z client login info: ip [203.0.113.22:1234] version [0.58.0]\n"
            def stream_frp_d_limit(_cmd, accept, **_kw):
                accept(dock_line2)
                return "limit"
            issues = []
            with patch.object(agent, "discover_frp_systemd_units", return_value=[]), \
                 patch.object(agent, "discover_frp_logs", return_value=[]), \
                 patch.object(agent, "_stream_log_lines", side_effect=stream_frp_d_limit):
                events, _ = agent.collect_frp(state, cfg, [("cid-frps", "frps")], issues=issues)
            self.assertEqual([e["rule_id"] for e in events], ["FRP-602"])
            self.assertEqual(issues, [])

    def test_docker_inspect_failure_reasons_and_active_finding_protection(self):
        ps_ok = SimpleNamespace(
            returncode=0,
            stdout="cid123456789|frps|running|Up 1 hour|snowdreamtech/frps:latest\n",
            stderr="",
        )
        cases = (
            ("timeout", agent.subprocess.TimeoutExpired("docker", 5), "command_timeout"),
            ("nonzero", SimpleNamespace(returncode=1, stdout="", stderr="err"), "command_failed"),
            ("bad_json", SimpleNamespace(returncode=0, stdout="{invalid", stderr=""), "incomplete"),
            ("mismatch", SimpleNamespace(returncode=0, stdout="[]", stderr=""), "incomplete"),
        )
        for label, inspect_effect, expected_reason in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                inst = agent.SecWatchAgent(agent.AgentConfig("", "", "fixture", state_dir=tmp))
                self.addCleanup(inst.close)
                def fake_run(cmd, **_kw):
                    if cmd[1] == "ps":
                        return ps_ok
                    if isinstance(inspect_effect, BaseException):
                        raise inspect_effect
                    return inspect_effect
                with patch.object(agent.shutil, "which", return_value="/usr/bin/docker"), \
                     patch.object(agent.subprocess, "run", side_effect=fake_run), \
                     patch.object(agent, "collect_ssh_auth", return_value=[]), \
                     patch.object(agent, "collect_firewall", return_value=([], False)), \
                     patch.object(agent, "collect_frp", return_value=([], [])), \
                     patch.object(agent, "collect_web", return_value=([], False)), \
                     patch.object(agent, "collect_fim", return_value=[]), \
                     patch.object(agent, "scan_proc_anomalies", return_value=[]), \
                     patch.object(agent, "collect_network_and_services", return_value=([], [], [])):
                    inst._collect_events(50)
                self.assertEqual(inst._docker_frp_containers, [("cid123456789", "frps")])
                self.assertEqual(inst._collector_health["docker"]["status"], "partial")
                self.assertEqual(inst._collector_health["docker"]["reason"], expected_reason)
                self.assertNotIn("DOCK-501", inst._active_findings)

    def test_ssh_and_docker_reason_classification_and_hub_whitelist(self):
        import builtins
        import io
        real_open = builtins.open

        def auth_open_stub(behavior):
            def _open(path, *args, **kwargs):
                if path == "/var/log/auth.log":
                    if isinstance(behavior, BaseException):
                        raise behavior
                    return behavior()
                return real_open(path, *args, **kwargs)
            return _open

        with tempfile.TemporaryDirectory() as tmp:
            state = agent.StateStore(tmp)
            # journalctl timeout + FileNotFoundError on /var/log/auth.log -> command_timeout (isolated from host)
            issues = []
            with patch.object(builtins, "open", side_effect=auth_open_stub(FileNotFoundError())), \
                 patch.object(agent.shutil, "which", return_value="/usr/bin/journalctl"), \
                 patch.object(agent, "_stream_log_lines", return_value="timeout"), \
                 patch.object(agent.os.path, "exists", return_value=False):
                self.assertEqual(agent.collect_ssh_auth(state, 50, issues=issues), [])
            self.assertEqual(issues, ["command_timeout"])

            # journalctl error + FileNotFoundError on /var/log/auth.log -> command_failed
            issues = []
            with patch.object(builtins, "open", side_effect=auth_open_stub(FileNotFoundError())), \
                 patch.object(agent.shutil, "which", return_value="/usr/bin/journalctl"), \
                 patch.object(agent, "_stream_log_lines", return_value="error"), \
                 patch.object(agent.os.path, "exists", return_value=False):
                self.assertEqual(agent.collect_ssh_auth(state, 50, issues=issues), [])
            self.assertEqual(issues, ["command_failed"])

            # no journalctl + FileNotFoundError on /var/log/auth.log -> source_missing
            issues = []
            with patch.object(builtins, "open", side_effect=auth_open_stub(FileNotFoundError())), \
                 patch.object(agent.shutil, "which", return_value=None), \
                 patch.object(agent.os.path, "exists", return_value=False):
                self.assertEqual(agent.collect_ssh_auth(state, 50, issues=issues), [])
            self.assertEqual(issues, ["source_missing"])

            # PermissionError on /var/log/auth.log -> permission_denied
            issues = []
            with patch.object(builtins, "open", side_effect=auth_open_stub(PermissionError("denied"))), \
                 patch.object(agent.shutil, "which", return_value="/usr/bin/journalctl"), \
                 patch.object(agent, "_stream_log_lines", return_value="timeout"):
                self.assertEqual(agent.collect_ssh_auth(state, 50, issues=issues), [])
            self.assertEqual(issues, ["permission_denied"])

            # Other OSError when /var/log/auth.log exists -> io_error
            issues = []
            with patch.object(builtins, "open", side_effect=auth_open_stub(OSError("disk"))), \
                 patch.object(agent.shutil, "which", return_value="/usr/bin/journalctl"), \
                 patch.object(agent, "_stream_log_lines", return_value="timeout"), \
                 patch.object(agent.os.path, "exists", return_value=True):
                self.assertEqual(agent.collect_ssh_auth(state, 50, issues=issues), [])
            self.assertEqual(issues, ["io_error"])

            # Readable fallback /var/log/auth.log after journalctl failure -> issues=[] and parses event
            sample = b"Dec 13 01:00:00 host sshd[1]: Accepted publickey for root from 203.0.113.30 port 22 ssh2\n"
            state.data["files"]["/var/log/auth.log"] = {"device": 1, "inode": 2, "offset": 0, "fingerprint": ""}
            fake_stat = SimpleNamespace(st_size=len(sample), st_ino=2, st_dev=1)
            class FakeAuthFile(io.BytesIO):
                def fileno(self):
                    return 99
            issues = []
            with patch.object(builtins, "open", side_effect=auth_open_stub(lambda: FakeAuthFile(sample))), \
                 patch.object(agent.os, "fstat", return_value=fake_stat), \
                 patch.object(agent.shutil, "which", return_value="/usr/bin/journalctl"), \
                 patch.object(agent, "_stream_log_lines", return_value="error"):
                events = agent.collect_ssh_auth(state, 50, issues=issues)
            self.assertEqual(issues, [])
            self.assertEqual([e["rule_id"] for e in events], ["SSH-102"])

            # docker ps -a timeout vs non-zero exit code
            issues = []
            with patch.object(agent.shutil, "which", return_value="/usr/bin/docker"), \
                 patch.object(agent.subprocess, "run", side_effect=agent.subprocess.TimeoutExpired("docker", 5)):
                self.assertEqual(agent.collect_docker(state, issues=issues), ([], False, [], None))
            self.assertEqual(issues, ["command_timeout", "failed"])

            issues = []
            with patch.object(agent.shutil, "which", return_value="/usr/bin/docker"), \
                 patch.object(agent.subprocess, "run", return_value=SimpleNamespace(returncode=1, stdout="", stderr="")):
                self.assertEqual(agent.collect_docker(state, issues=issues), ([], False, [], None))
            self.assertEqual(issues, ["command_failed", "failed"])

            # _journal_recovery_event propagated as cursor_reset in _collect_events
            inst = agent.SecWatchAgent(agent.AgentConfig("", "", "fixture", state_dir=tmp))
            self.addCleanup(inst.close)
            with patch.object(agent, "collect_ssh_auth", return_value=[agent._journal_recovery_event("journald")]), \
                 patch.object(agent, "collect_firewall", return_value=([], False)), \
                 patch.object(agent, "collect_frp", return_value=([], [])), \
                 patch.object(agent, "collect_web", return_value=([], False)), \
                 patch.object(agent, "collect_fim", return_value=[]), \
                 patch.object(agent, "scan_proc_anomalies", return_value=[]), \
                 patch.object(agent, "collect_network_and_services", return_value=([], [], [])), \
                 patch.object(agent, "collect_docker", return_value=([], False, [], None)):
                inst._collect_events(50)
            self.assertEqual(inst._collector_health["ssh"]["reason"], "cursor_reset")
            self.assertEqual(inst._collector_health["ssh"]["last_issue_reason"], "cursor_reset")

        # Hub collector_health preserves command_timeout without mapping to invalid.
        now = int(time.time())
        merged = collector_health.merge({}, {"ssh": {
            "status": "partial", "reason": "command_timeout", "interval": 15,
            "last_run_ts": now, "last_ok_ts": now - 15,
        }}, now)
        self.assertEqual(merged["ssh"]["reason"], "command_timeout")
        self.assertEqual(merged["ssh"]["last_issue_reason"], "command_timeout")


class NodeOfflineRecoveryTests(unittest.TestCase):
    def test_node_recovery_auto_resolves_open_offline_alert(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = db.Database(str(Path(tmp) / "secwatch.db"))
            self.addCleanup(store.close)
            store.create_node("node-1", "Node-1", "tok-1")
            now = int(time.time())
            store.record_node_heartbeat(
                "node-1", os_info="Debian 12", ip="198.51.100.10",
                metrics={}, collectors=[], listening_ports=[], service_clients=[],
                now_ts=now - 120,
            )

            offline_events = store.record_offline_alerts(90)
            self.assertEqual(len(offline_events), 1)
            ev_id = offline_events[0]["id"]
            self.assertEqual((offline_events[0]["status"], offline_events[0]["presence_state"]), ("open", "active"))
            self.assertEqual(store.get_dashboard_summary()["kpi"]["open_high_alerts"], 1)

            self.assertEqual(store.auto_resolve_offline_events("node-1"), 1)
            resolved_ev = store.get_event(ev_id)
            assert resolved_ev is not None
            self.assertEqual(resolved_ev["status"], "resolved")
            self.assertEqual(resolved_ev["presence_state"], "gone")
            self.assertIsNone(resolved_ev["reviewed_at"])
            self.assertEqual(resolved_ev["status_badge"], "自动归档")
            self.assertEqual(resolved_ev["status_reason"], "节点已恢复上报心跳，失联告警由系统自动归档")
            self.assertEqual(store.get_dashboard_summary()["kpi"]["open_high_alerts"], 0)

            # Reopened historical NODE-902 (already presence_state='gone') must not be auto-closed on later recovery.
            self.assertTrue(store.update_event_status(ev_id, "open"))
            self.assertEqual(store.auto_resolve_offline_events("node-1"), 0)
            reopened_ev = store.get_event(ev_id)
            assert reopened_ev is not None
            self.assertEqual(reopened_ev["status"], "open")

            # Manually ignored NODE-902 during outage stays ignored with reviewed_at intact after recovery.
            store.record_node_heartbeat(
                "node-1", os_info="Debian 12", ip="198.51.100.10",
                metrics={}, collectors=[], listening_ports=[], service_clients=[],
                now_ts=now - 10,
            )
            with store.tx() as conn:
                conn.execute("UPDATE nodes SET last_seen_at = ? WHERE id = ?", (now - 200, "node-1"))
            second_events = store.record_offline_alerts(90)
            self.assertEqual(len(second_events), 1)
            ev2_id = second_events[0]["id"]
            self.assertTrue(store.update_event_status(ev2_id, "ignored"))
            self.assertEqual(store.auto_resolve_offline_events("node-1"), 1)
            ignored_ev = store.get_event(ev2_id)
            assert ignored_ev is not None
            self.assertEqual(ignored_ev["status"], "ignored")
            self.assertEqual(ignored_ev["presence_state"], "gone")
            self.assertIsNotNone(ignored_ev["reviewed_at"])


class OfflineNotificationAndReopenRegressionTests(unittest.TestCase):
    def _offline_fixture(self, store):
        store.create_node("node-1", "Node-1", "tok-1")
        now = int(time.time())
        store.record_node_heartbeat(
            "node-1", os_info="Debian 12", ip="198.51.100.10",
            metrics={}, collectors=[], listening_ports=[], service_clients=[],
            now_ts=now - 200,
        )
        events = store.record_offline_alerts(90)
        self.assertEqual(len(events), 1)
        return now, events[0]

    def test_pending_notifications_cancelled_after_recovery_without_blocking_new_outage(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = db.Database(str(Path(tmp) / "secwatch.db"))
            self.addCleanup(store.close)
            now, offline = self._offline_fixture(store)
            cfg = SimpleNamespace(
                telegram_bot_token="123456:abcdefghijklmnopqrstuvwxyz",
                telegram_chat_id="100",
                telegram_interactive=False,
                telegram_group_actions=False,
                telegram_allowed_user_ids=(),
                webhook_url="https://hooks.example.com/alert",
                notify_cooldown_seconds=300,
                allow_private_webhook=False,
            )
            calls = []
            fail = True

            def poster(url, payload):
                calls.append((url, payload))
                return (False, "timeout") if fail else (True, "HTTP 200")

            nt = notifier.Notifier(store, cfg, poster=poster)
            with store.tx():
                nt.stage(offline)
            with store.tx() as conn:
                self.assertEqual(conn.execute(
                    "SELECT COUNT(*) FROM notification_outbox WHERE event_id=? AND state='pending'",
                    (offline["id"],),
                ).fetchone()[0], 2)
                conn.execute("UPDATE notification_outbox SET due_at=0 WHERE state='pending'")

            # First delivery attempt fails, leaving both channel tasks as pending retries.
            self.assertTrue(nt.dispatch_one("webhook"))
            self.assertTrue(nt.dispatch_one("telegram"))
            self.assertEqual(len(calls), 2)
            with store.tx() as conn:
                rows = conn.execute(
                    "SELECT channel,state,attempts FROM notification_outbox WHERE event_id=? ORDER BY channel",
                    (offline["id"],),
                ).fetchall()
                self.assertEqual([(r["channel"], r["state"], r["attempts"]) for r in rows],
                                 [("telegram", "pending", 1), ("webhook", "pending", 1)])

            # Recovery archives the offline event; a fresh outage arrives before the old retry is due.
            self.assertEqual(store.auto_resolve_offline_events("node-1"), 1)
            store.record_node_heartbeat(
                "node-1", os_info="Debian 12", ip="198.51.100.10",
                metrics={}, collectors=[], listening_ports=[], service_clients=[],
                now_ts=now,
            )
            with store.tx() as conn:
                conn.execute("UPDATE nodes SET last_seen_at = ? WHERE id = ?", (now - 200, "node-1"))
            new_offline = store.record_offline_alerts(90)[0]
            with store.tx():
                nt.stage(new_offline)
            with store.tx() as conn:
                rows = conn.execute(
                    "SELECT event_id,channel,state FROM notification_outbox ORDER BY id"
                ).fetchall()
                self.assertEqual([(r["event_id"], r["channel"], r["state"]) for r in rows], [
                    (offline["id"], "telegram", "pending"),
                    (offline["id"], "webhook", "pending"),
                    (new_offline["id"], "telegram", "pending"),
                    (new_offline["id"], "webhook", "pending"),
                ])
                conn.execute("UPDATE notification_outbox SET due_at=0 WHERE state='pending'")

            # Old retries are cancelled before network I/O; the new outage still delivers normally.
            fail = False
            calls.clear()
            self.assertTrue(nt.dispatch_one("webhook"))
            self.assertTrue(nt.dispatch_one("webhook"))
            self.assertTrue(nt.dispatch_one("telegram"))
            self.assertTrue(nt.dispatch_one("telegram"))
            self.assertEqual(len(calls), 2)
            sent_ids = {payload["event"]["id"] for _url, payload in calls if "event" in payload}
            self.assertEqual(sent_ids, {new_offline["id"]})
            with store.tx() as conn:
                rows = conn.execute(
                    "SELECT event_id,channel,state,attempts,payload FROM notification_outbox ORDER BY id"
                ).fetchall()
                by_event = {(r["event_id"], r["channel"]): r for r in rows}
                for channel in ("telegram", "webhook"):
                    old = by_event[(offline["id"], channel)]
                    self.assertEqual((old["state"], old["attempts"], old["payload"]), ("cancelled", 1, ""))
                    new = by_event[(new_offline["id"], channel)]
                    self.assertEqual((new["state"], new["attempts"]), ("sent", 1))

    def test_other_rule_pending_retry_keeps_existing_semantics(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = db.Database(str(Path(tmp) / "secwatch.db"))
            self.addCleanup(store.close)
            store.create_node("node-1", "Node-1", "tok-1")
            cfg = SimpleNamespace(
                telegram_bot_token="123456:abcdefghijklmnopqrstuvwxyz",
                telegram_chat_id="100",
                telegram_interactive=False,
                telegram_group_actions=False,
                telegram_allowed_user_ids=(),
                webhook_url="https://hooks.example.com/alert",
                notify_cooldown_seconds=300,
                allow_private_webhook=False,
            )
            ev = store.insert_event(
                node_id="node-1", node_name="Node-1", rule_id="SSH-102", ts=int(time.time()),
                severity="high", category="ssh", title="SSH 登录成功", summary="demo",
                src_ip="198.51.100.20", target="root", count=1, status="open", whitelisted=0, raw={},
            )
            calls = []
            nt = notifier.Notifier(store, cfg, poster=lambda url, payload: (calls.append(payload) or (True, "HTTP 200")))
            with store.tx():
                nt.stage(ev)
            self.assertTrue(store.update_event_status(ev["id"], "resolved"))
            with store.tx() as conn:
                conn.execute("UPDATE notification_outbox SET due_at=0 WHERE state='pending'")
            self.assertTrue(nt.dispatch_one("webhook"))
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0]["event"]["id"], ev["id"])

    def test_reopened_offline_alert_stays_open_after_recovery_single_and_batch(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = db.Database(str(Path(tmp) / "secwatch.db"))
            self.addCleanup(store.close)
            now = int(time.time())
            for node_id in ("node-1", "node-2", "node-3"):
                store.create_node(node_id, node_id, "tok-" + node_id)
                store.record_node_heartbeat(
                    node_id, os_info="Debian 12", ip="198.51.100.10",
                    metrics={}, collectors=[], listening_ports=[], service_clients=[],
                    now_ts=now - 200,
                )
            events = {ev["node_id"]: ev for ev in store.record_offline_alerts(90)}
            self.assertEqual(set(events), {"node-1", "node-2", "node-3"})

            # Single reopen after ignore.
            ev1_id = events["node-1"]["id"]
            self.assertTrue(store.update_event_status(ev1_id, "ignored"))
            self.assertFalse(store.get_event(ev1_id)["reopened"])
            self.assertTrue(store.update_event_status(ev1_id, "open"))
            self.assertTrue(store.get_event(ev1_id)["reopened"])

            # Batch reopen after batch resolve/ignore; node-3 stays an untouched open alert.
            ev2_id, ev3_id = events["node-2"]["id"], events["node-3"]["id"]
            self.assertEqual(store.batch_update_event_status([ev2_id], "resolved"), 1)
            self.assertEqual(store.batch_update_event_status([ev2_id], "open", expected_status="resolved"), 1)
            self.assertTrue(store.get_event(ev2_id)["reopened"])
            self.assertFalse(store.get_event(ev3_id)["reopened"])

            for node_id in ("node-1", "node-2", "node-3"):
                self.assertEqual(store.auto_resolve_offline_events(node_id), 1)
            for node_id in ("node-1", "node-2"):
                ev = store.get_event(events[node_id]["id"])
                assert ev is not None
                self.assertEqual((ev["status"], ev["presence_state"], ev["reopened"], ev["reviewed_at"]),
                                 ("open", "gone", True, None))
                self.assertEqual(ev["status_badge"], "待审核")
                self.assertIn("最新扫描目标已消失", ev["status_reason"])
            untouched = store.get_event(ev3_id)
            assert untouched is not None
            self.assertEqual((untouched["status"], untouched["presence_state"], untouched["reopened"]),
                             ("resolved", "gone", False))
            self.assertEqual(store.get_dashboard_summary()["kpi"]["open_high_alerts"], 2)

    def test_legacy_db_migration_adds_reopen_marker_without_changing_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "legacy.db")
            cx = sqlite3.connect(path)
            cx.execute("""CREATE TABLE events(
                id INTEGER PRIMARY KEY AUTOINCREMENT, node_id TEXT, node_name TEXT, rule_id TEXT,
                ts INTEGER, severity TEXT, category TEXT, title TEXT, summary TEXT, src_ip TEXT,
                target TEXT, count INTEGER, status TEXT, whitelisted INTEGER, raw_json TEXT, created_at INTEGER)""")
            cx.executemany("""INSERT INTO events VALUES
                (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", [
                (1, 'n1', 'n1', 'NODE-902', 100, 'high', 'hub', '节点失联: n1', 'offline', '', 'n1',
                 1, 'open', 0, '{"last_seen_at": 1}', 100),
                (2, 'n1', 'n1', 'NODE-902', 90, 'high', 'hub', '节点失联: n1', 'offline', '', 'n1',
                 1, 'resolved', 0, '{}', 90),
                (3, 'n1', 'n1', 'SSH-101', 80, 'medium', 'ssh', 'history', 'kept', '198.51.100.7', 'ssh',
                 1, 'ignored', 0, '{}', 80),
            ])
            cx.commit()
            cx.close()
            for _ in range(2):
                store = db.Database(path)
                try:
                    rows = [store.get_event(i) for i in (1, 2, 3)]
                    self.assertEqual([r["status"] for r in rows], ["open", "resolved", "ignored"])
                    self.assertEqual([r["reopened"] for r in rows], [False, False, False])
                finally:
                    store.close()
            store = db.Database(path)
            self.addCleanup(store.close)
            self.assertTrue(store.update_event_status(2, "open"))
            reopened = store.get_event(2)
            assert reopened is not None
            self.assertEqual((reopened["status"], reopened["reopened"]), ("open", True))
            self.assertEqual(store.auto_resolve_offline_events("n1"), 2)
            self.assertEqual(store.get_event(1)["status"], "resolved")
            self.assertEqual(store.get_event(2)["status"], "open")
            self.assertEqual(store.get_event(2)["presence_state"], "gone")
            self.assertEqual(store.get_event(3)["status"], "ignored")


class RecoveryNotificationAndSuspectedIpsTests(unittest.TestCase):
    def _make_server(self, tmp: str, *, poster=None, **overrides):
        cfg = replace(
            app.load_config(),
            host="127.0.0.1",
            port=0,
            db_path=str(Path(tmp) / "hub.db"),
            admin_user="admin",
            admin_pass="fixture-strong-pass",
            geoip_enabled=False,
            telegram_bot_token="123456:ABCDEFGHIJKLMNOPQRSTUVWXYZabc",
            telegram_chat_id="-1001234567890",
            webhook_url="",
            notify_cooldown_seconds=300,
            **overrides,
        )
        httpd, runtime = app.create_server(cfg)
        if poster is not None:
            runtime.notifier.poster = poster
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        return httpd, runtime, thread

    def test_node_902_recovery_notification_requires_sent_outage_and_omits_buttons(self):
        sent_payloads = []

        def fake_poster(url, payload):
            sent_payloads.append((url, payload))
            return True, "HTTP 200"

        with tempfile.TemporaryDirectory() as tmp:
            httpd, runtime, _thread = self._make_server(tmp, poster=fake_poster)
            try:
                now = int(time.time())
                node_id = "node-rec-1"
                token = "tok-rec-1"
                runtime.db.create_node(node_id, "Node-A", auth.sha256_hex(token))
                with runtime.db.tx() as cx:
                    cx.execute(
                        "UPDATE nodes SET status='online', last_seen_at=?, offline_alerted=0 WHERE id=?",
                        (now - 300, node_id),
                    )
                offline_events = runtime.db.record_offline_alerts(90)
                self.assertEqual(len(offline_events), 1)
                runtime.notifier.stage(offline_events[0])
                self.assertTrue(runtime.notifier.dispatch_one("telegram"))
                self.assertEqual(len(sent_payloads), 1)
                self.assertIn("reply_markup", sent_payloads[0][1])

                # Node recovers via ingest -> recovery notification staged and delivered without buttons
                conn = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5)
                try:
                    body = json.dumps({"batch_id": "rec-1", "events": []}).encode("utf-8")
                    conn.request(
                        "POST",
                        "/api/v2/ingest",
                        body=body,
                        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                    )
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 200)
                    resp.read()
                finally:
                    conn.close()

                self.assertTrue(runtime.notifier.dispatch_one("telegram"))
                self.assertEqual(len(sent_payloads), 2)
                rec_payload = sent_payloads[1][1]
                self.assertIn("🟢 ", rec_payload["text"])
                self.assertIn("失联约", rec_payload["text"])
                self.assertNotIn("reply_markup", rec_payload)
            finally:
                httpd.shutdown()
                httpd.server_close()
                runtime.stop()

    def test_node_902_recovery_skipped_when_outage_never_sent_or_disabled(self):
        sent_payloads = []

        def fake_poster(url, payload):
            sent_payloads.append((url, payload))
            return True, "HTTP 200"

        with tempfile.TemporaryDirectory() as tmp:
            httpd, runtime, _thread = self._make_server(tmp, poster=fake_poster)
            try:
                now = int(time.time())
                node_id = "node-rec-2"
                token = "tok-rec-2"
                runtime.db.create_node(node_id, "Node-B", auth.sha256_hex(token))
                with runtime.db.tx() as cx:
                    cx.execute(
                        "UPDATE nodes SET status='online', last_seen_at=?, offline_alerted=0 WHERE id=?",
                        (now - 300, node_id),
                    )
                offline_events = runtime.db.record_offline_alerts(90)
                runtime.notifier.stage(offline_events[0])
                # Outage is still pending (never sent) when node recovers -> cancel outage, no recovery staged
                conn = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5)
                try:
                    body = json.dumps({"batch_id": "rec-2", "events": []}).encode("utf-8")
                    conn.request(
                        "POST",
                        "/api/v2/ingest",
                        body=body,
                        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                    )
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 200)
                    resp.read()
                finally:
                    conn.close()

                # Dispatch cancels the stale pending outage, and no recovery task exists
                runtime.notifier.dispatch_one("telegram")
                self.assertEqual(sent_payloads, [])

                # Now test notify_recovery=False even when outage was sent
                runtime.db.set_settings({"notify_recovery": "0"})
                with runtime.db.tx() as cx:
                    cx.execute(
                        "UPDATE nodes SET status='online', last_seen_at=?, offline_alerted=0 WHERE id=?",
                        (now - 600, node_id),
                    )
                offline2 = runtime.db.record_offline_alerts(90)
                runtime.notifier.stage(offline2[0])
                self.assertTrue(runtime.notifier.dispatch_one("telegram"))
                self.assertEqual(len(sent_payloads), 1)
                conn = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5)
                try:
                    body = json.dumps({"batch_id": "rec-3", "events": []}).encode("utf-8")
                    conn.request(
                        "POST",
                        "/api/v2/ingest",
                        body=body,
                        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                    )
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 200)
                    resp.read()
                finally:
                    conn.close()
                self.assertFalse(runtime.notifier.dispatch_one("telegram"))
                self.assertEqual(len(sent_payloads), 1)
            finally:
                httpd.shutdown()
                httpd.server_close()
                runtime.stop()

    def test_net_305_recovery_notification_pairing(self):
        sent_payloads = []

        def fake_poster(url, payload):
            sent_payloads.append((url, payload))
            return True, "HTTP 200"

        with tempfile.TemporaryDirectory() as tmp:
            httpd, runtime, _thread = self._make_server(tmp, poster=fake_poster)
            try:
                node_id = "node-port-1"
                token = "tok-port-1"
                runtime.db.create_node(node_id, "Node-P", auth.sha256_hex(token))

                def ingest(batch_id, events):
                    conn = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5)
                    try:
                        body = json.dumps({"batch_id": batch_id, "events": events}).encode("utf-8")
                        conn.request(
                            "POST",
                            "/api/v2/ingest",
                            body=body,
                            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                        )
                        resp = conn.getresponse()
                        self.assertEqual(resp.status, 200)
                        resp.read()
                    finally:
                        conn.close()

                # NET-304 sent -> NET-305 triggers recovery notification without buttons
                ingest("p1", [{"event_uid": "u1", "rule_id": "NET-304", "target": "tcp:443", "title": "关键端口丢失: tcp:443", "summary": "missing"}])
                self.assertTrue(runtime.notifier.dispatch_one("telegram"))
                self.assertEqual(len(sent_payloads), 1)
                ingest("p2", [{"event_uid": "u2", "rule_id": "NET-305", "target": "tcp:443", "title": "关键端口恢复: tcp:443", "summary": "restored"}])
                self.assertTrue(runtime.notifier.dispatch_one("telegram"))
                self.assertEqual(len(sent_payloads), 2)
                self.assertIn("🟢 ", sent_payloads[1][1]["text"])
                self.assertNotIn("reply_markup", sent_payloads[1][1])

                # NET-304 never sent -> NET-305 does not stage recovery notification
                ingest("p3", [{"event_uid": "u3", "rule_id": "NET-304", "target": "tcp:8443", "title": "关键端口丢失: tcp:8443", "summary": "missing"}])
                ingest("p4", [{"event_uid": "u4", "rule_id": "NET-305", "target": "tcp:8443", "title": "关键端口恢复: tcp:8443", "summary": "restored"}])
                with runtime.db.tx() as cx:
                    cnt = cx.execute(
                        "SELECT COUNT(*) FROM notification_outbox o JOIN events e ON e.id = o.event_id WHERE e.rule_id = 'NET-305' AND e.target = 'tcp:8443'"
                    ).fetchone()[0]
                self.assertEqual(cnt, 0)
            finally:
                httpd.shutdown()
                httpd.server_close()
                runtime.stop()

    def test_notifications_settings_api_notify_recovery_boolean(self):
        with tempfile.TemporaryDirectory() as tmp:
            httpd, runtime, _thread = self._make_server(tmp)
            try:
                conn = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5)
                try:
                    raw = json.dumps({"username": "admin", "password": "fixture-strong-pass"}).encode("utf-8")
                    conn.request("POST", "/api/auth/login", body=raw, headers={"Content-Type": "application/json"})
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 200)
                    cookie = resp.getheader("Set-Cookie", "").split(";", 1)[0]
                    login_data = json.loads(resp.read().decode("utf-8"))
                    csrf = login_data.get("csrf_token", "")
                finally:
                    conn.close()

                def call(method, path, body=None):
                    conn = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5)
                    try:
                        headers = {"Cookie": cookie}
                        if method != "GET":
                            headers["X-SecWatch-CSRF"] = "1"
                        raw = b""
                        if body is not None:
                            raw = json.dumps(body).encode("utf-8")
                            headers["Content-Type"] = "application/json"
                        conn.request(method, path, body=raw, headers=headers)
                        resp = conn.getresponse()
                        return resp.status, json.loads(resp.read().decode("utf-8"))
                    finally:
                        conn.close()

                code, data = call("GET", "/api/settings/notifications")
                self.assertEqual((code, data["notify_recovery"]), (200, True))
                code, _ = call("PUT", "/api/settings/notifications", {"notify_recovery": "yes"})
                self.assertEqual(code, 400)
                code, _ = call("PUT", "/api/settings/notifications", {"notify_recovery": False})
                self.assertEqual(code, 200)
                code, data = call("GET", "/api/settings/notifications")
                self.assertEqual((code, data["notify_recovery"]), (200, False))
            finally:
                httpd.shutdown()
                httpd.server_close()
                runtime.stop()

    def test_geoip_city_returned_in_visitors_and_top_ips(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = db.Database(str(Path(tmp) / "hub.db"))
            self.addCleanup(store.close)
            now = int(time.time())
            store.create_node("n1", "Node-1", auth.sha256_hex("t1"))
            store.create_node("n2", "Node-2", auth.sha256_hex("t2"))
            store.record_node_heartbeat(
                "n1", "linux", "1.2.3.4", {}, [], [],
                [{"service": "xray", "port": 443, "ip": "198.51.100.50", "connections": 1}],
                now_ts=now,
            )
            store.upsert_geoip(
                "198.51.100.50",
                country_code="CN",
                country_name="China",
                city="Nanjing",
                asn="AS4134",
                org="No.31,Jin-rong Street",
                is_private=False,
            )
            for nid, name in (("n1", "Node-1"), ("n2", "Node-2")):
                store.insert_event(
                    node_id=nid, node_name=name, rule_id="SSH-101", ts=now,
                    severity="medium", category="ssh", title="ssh fail", summary="s",
                    src_ip="198.51.100.50", target="ssh", count=2, status="open", whitelisted=0, raw={},
                )
            summary = store.get_dashboard_summary()
            self.assertEqual(summary["active_service_visitors"][0]["geo"]["city"], "Nanjing")
            self.assertEqual(summary["top_ips"][0]["city"], "Nanjing")
