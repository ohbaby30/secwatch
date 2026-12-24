"""A login whose source attacked other nodes is raised to critical and says so."""

import json
import sqlite3
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_security_hardening import _HubTestHarness  # noqa: E402

from hub import auth  # noqa: E402
from hub.notifier import format_event_text  # noqa: E402
from hub.rules import event_presentation  # noqa: E402

IP = "203.0.113.9"


class CrossNodeLoginTests(unittest.TestCase):
    def setUp(self):
        self.h = _HubTestHarness()
        self.addCleanup(self.h.close)
        self.db = self.h.runtime.db
        self.now = int(time.time())
        for name in ("a", "b", "c", "d", "e"):
            self.db.create_node(name, f"server-{name}", auth.sha256_hex(f"fixture-{name}"))

    def fail(self, node, password=0, pubkey=0, age=3600, **extra):
        return self.db.insert_event(**{**dict(
            node_id=node, node_name=f"server-{node}", rule_id="SSH-101", ts=self.now - age, severity="medium",
            category="ssh", title="t", summary="s", src_ip=IP, target="sshd", count=password + pubkey,
            status="resolved", whitelisted=0, raw={"reasons": {"password_fail": password, "pubkey_fail": pubkey},
                                                   "explicit_fail_count": password + pubkey}), **extra})

    def login(self, node="c", method="password", raw=None):
        payload = {"batch_id": f"b-{node}", "events": [{
            "event_uid": f"uid-{node}-{method}", "rule_id": "SSH-102", "ts": self.now, "severity": "high",
            "category": "ssh", "title": "SSH 登录成功", "summary": "root 登录", "src_ip": IP, "target": "root",
            "count": 1, "raw": {"user": "root", "method": method, **(raw or {})}}]}
        status, _, _ = self.h.request("POST", "/api/v2/ingest", payload,
                                      headers={"Authorization": f"Bearer fixture-{node}"})
        self.assertEqual(status, 200)
        return self.db.query_events(rule_id="SSH-102", limit=1)[0][0]

    def assertOrdinary(self, event):
        self.assertEqual(event["severity"], "high")
        self.assertNotIn("cross_node_attack", event["raw"])
        self.assertIn("SSH 登录成功", format_event_text(event).splitlines()[0])

    def test_login_from_source_that_attacked_other_nodes_is_critical(self):
        self.fail("a", password=300)
        self.fail("b", password=26)
        event = self.login()
        self.assertEqual(event["severity"], "critical")
        self.assertEqual(event["raw"]["cross_node_attack"],
                         {"window_seconds": 86400, "fails": 326, "node_count": 2, "nodes": ["server-a", "server-b"]})
        text = format_event_text(event)
        self.assertTrue(text.startswith("🔴 攻击来源登录成功 · server-c\n"), text)
        self.assertIn("该 IP 24 小时内曾攻击服务器 server-a、server-b，共失败 326 次；现已登录账号 root，密码认证。", text)
        shown = event_presentation(event)
        self.assertIn("攻击来源", shown["display_title"])
        self.assertIn("server-a、server-b，共失败 326 次", shown["display_summary"])
        self.assertIsNotNone(self.h.runtime.notifier.cooldown_key(event))

    def test_long_node_list_is_shortened(self):
        for node, count in (("a", 40), ("b", 30), ("d", 20), ("e", 10)):
            self.fail(node, password=count)
        self.assertIn("服务器 server-a、server-b、server-d 等 4 台服务器，共失败 100 次", format_event_text(self.login()))

    def test_few_mistakes_stay_ordinary(self):
        self.fail("a", password=5)
        self.fail("b", password=4)
        self.assertOrdinary(self.login())

    def test_same_node_old_ignored_and_whitelisted_failures_do_not_count(self):
        self.fail("c", password=50)
        self.fail("a", password=50, age=86400 + 60)
        self.fail("a", password=50, status="ignored")
        self.fail("b", password=50, whitelisted=1)
        self.fail("b", password=50, src_ip="203.0.113.10")
        self.assertOrdinary(self.login())

    def test_rejected_keys_alone_do_not_raise_a_key_login(self):
        self.fail("a", pubkey=60)
        self.assertOrdinary(self.login(method="publickey"))

    def test_password_attack_raises_a_key_login(self):
        self.fail("a", password=10)
        self.assertEqual(self.login(method="publickey")["severity"], "critical")

    def test_whitelisted_source_stays_quiet(self):
        self.fail("a", password=50)
        self.db.create_whitelist(src_ip_or_cidr=IP)
        event = self.login()
        self.assertNotEqual(event["severity"], "critical")
        self.assertNotIn("cross_node_attack", event["raw"])

    def test_agent_cannot_forge_the_finding(self):
        forged = {"cross_node_attack": {"fails": 99, "node_count": 1, "nodes": ["fake"]}}
        self.assertOrdinary(self.login(raw=forged))

    def test_malformed_stored_value_is_ignored(self):
        event = self.login()
        for bad in (None, [], {"fails": "9", "nodes": ["x"]}, {"fails": 9, "nodes": "x"}, {"fails": 9, "nodes": [None]}):
            self.assertIn("SSH 登录成功", format_event_text({**event, "raw": {"cross_node_attack": bad}}))

    def test_lookup_uses_the_source_index(self):
        with sqlite3.connect(self.h.cfg.db_path) as conn:
            plan = " ".join(str(row[3]) for row in conn.execute(
                "EXPLAIN QUERY PLAN SELECT raw_json FROM events WHERE rule_id='SSH-101' AND src_ip=? "
                "AND ts BETWEEN ? AND ? AND node_id != ?", (IP, 0, self.now, "c")))
        self.assertIn("idx_events_rule_ip", plan)

    def test_manual_query_is_gone(self):
        _, cookie, _ = self.h.login()
        self.assertEqual(self.h.request("GET", "/api/analytics/cross-node-ips", cookie=cookie)[0], 404)
        self.assertNotIn("跨节点异常 IP 聚合", self.h.request("GET", "/", cookie=cookie)[2].decode())


if __name__ == "__main__":
    unittest.main()
