"""Regression tests for Agent evidence and read-only event explanations."""
from pathlib import Path
import json
import sys
import shutil
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "secwatch-agent"), str(ROOT / "secwatch-hub")]
import secwatch_agent as agent
from hub import db, rules


class EvidenceTests(unittest.TestCase):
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
            self.assertTrue(set(agent.DEFAULT_FIM_PATTERNS[:-1]).issubset(state.data["fim_initialized_patterns"]))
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
        self.assertEqual(len(rules.RULE_CATALOG),24)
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
        subprocess.run(["node", "-e", js + """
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
        names = ("updateFeed", "renderNodes", "summaryUrl", "focusUrl", "eventsUrl",
                 "focusSummary", "resetFocus", "renderFocusVisitors", "updateList",
                 "changeFocusPage", "renderFocusPage")
        functions = [re.search(r"^  function " + name + r"\([\s\S]*?^  }$", html, re.M)[0]
                     for name in names]
        loading = re.search(r"^  const focusLoading = .*;$", html, re.M)[0]
        subprocess.run(["node", "-e", "\n".join(functions) + loading + """
const assert = require('node:assert/strict'), elements = {};
const state = {focus:true, feeds:{summary:'ok'}, nodes:[], limit:50, offset:0, selectedNodeId:''};
const $ = id => elements[id] ||= {value:'',options:[],textContent:'',querySelectorAll:()=>[],
  classList:{toggle(){},remove(name){this.removed=name}},add(o){this.options.push(o)}};
function Option(text,value){Object.assign(this,{text,value})}
const esc=String,fmtGeo=()=>'',focusSide=()=>{},loadEvents=async()=>{},focusGroups=()=>'';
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
