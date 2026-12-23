"""Resource, collector and container alerts: one push per episode, paired recovery, no noise."""

from pathlib import Path
import json
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "secwatch-hub"))
sys.path.insert(0, str(ROOT / "secwatch-agent"))

import secwatch_agent as agent  # noqa: E402
from hub import node_alerts  # noqa: E402
from hub.db import Database  # noqa: E402
from hub.notifier import Notifier, format_event_text  # noqa: E402
from hub.rules import HUB_ONLY_RULES, build_remediation_commands, describe_event_resolution, event_presentation  # noqa: E402

LIMITS = {"disk": 90.0, "memory": 95.0, "load": 100.0}
OK = {"status": "ok", "reason": "", "degraded": False, "stale": False, "can_retire": False}
STEP = 30


def broken(reason="permission_denied", **fields):
    return {**OK, "status": "failed", "reason": reason, "degraded": True, **fields}


class NodeAlertCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Database(str(Path(temp.name) / "hub.db"))
        self.addCleanup(self.db.close)
        self.db.create_node("n1", "jp-1", "hash")
        self.now = int(time.time()) - 86400

    def beat(self, seconds=STEP, *, metrics=None, health=None, limits=LIMITS):
        """Send heartbeats for a period and return the events they published."""
        events = []
        for _ in range(max(1, seconds // STEP)):
            self.now += STEP
            events += [event for event, push in node_alerts.evaluate(
                self.db, "n1", "jp-1", metrics or {}, health or {}, limits, self.now) if push]
        return events


class ResourceTests(NodeAlertCase):
    def test_disk_alerts_once_and_recovers_once(self):
        self.assertEqual(self.beat(270, metrics={"disk_pct": 92.0}), [])
        fired = self.beat(7200, metrics={"disk_pct": 92.0})
        self.assertEqual([(e["rule_id"], e["severity"], e["status"]) for e in fired], [("RES-711", "high", "open")])
        self.assertEqual(self.beat(3600, metrics={"disk_pct": 88.0}), [])  # Below the limit, inside the margin.
        self.assertEqual(self.beat(270, metrics={"disk_pct": 60.0}), [])
        recovered = self.beat(600, metrics={"disk_pct": 60.0})
        self.assertEqual([(e["severity"], e["raw"]["source_event_id"]) for e in recovered], [("info", fired[0]["id"])])
        old = self.db.get_event(fired[0]["id"])
        self.assertEqual((old["status"], old["presence_state"]), ("resolved", "gone"))
        self.assertEqual(self.beat(3600, metrics={"disk_pct": 60.0}), [])

    def test_nearly_full_disk_escalates_once(self):
        first = self.beat(600, metrics={"disk_pct": 92.0})
        second = self.beat(3600, metrics={"disk_pct": 98.0})
        self.assertEqual([e["severity"] for e in first + second], ["high", "critical"])
        self.assertEqual(self.db.get_event(first[0]["id"])["presence_state"], "gone")
        self.assertEqual(len(self.beat(3600, metrics={"disk_pct": 94.0})), 0)
        self.assertNotEqual(Notifier.cooldown_key(first[0]), Notifier.cooldown_key(second[0]))

    def test_short_spikes_and_flapping_stay_quiet(self):
        for _ in range(20):
            self.assertEqual(self.beat(300, metrics={"mem_pct": 99.0, "cpu_pct": 100.0}), [])
            self.assertEqual(self.beat(30, metrics={"mem_pct": 50.0, "cpu_pct": 10.0}), [])

    def test_memory_and_load_need_their_own_duration(self):
        fired = self.beat(660, metrics={"mem_pct": 97.0, "cpu_pct": 100.0})
        self.assertEqual([e["rule_id"] for e in fired], ["RES-712"])
        self.assertEqual([e["rule_id"] for e in self.beat(300, metrics={"mem_pct": 97.0, "cpu_pct": 100.0})], ["RES-713"])

    def test_silence_restarts_the_clock(self):
        self.beat(270, metrics={"disk_pct": 92.0})
        self.now += 3600
        self.assertEqual(self.beat(270, metrics={"disk_pct": 92.0}), [])

    def test_unreadable_or_missing_values_are_not_recovery(self):
        self.assertEqual(len(self.beat(600, metrics={"disk_pct": 92.0})), 1)
        for metrics in ({"disk_pct": 0.0}, {}, {"disk_pct": None}, {"disk_pct": True}, {"disk_pct": "1"}):
            self.assertEqual(self.beat(900, metrics=metrics), [])

    def test_zero_limit_turns_an_alert_off_and_closes_it(self):
        fired = self.beat(600, metrics={"disk_pct": 92.0})
        off = {**LIMITS, "disk": 0}
        self.assertEqual(self.beat(900, metrics={"disk_pct": 99.0}, limits=off), [])
        self.assertEqual(self.db.get_event(fired[0]["id"])["presence_state"], "gone")

    def test_operator_review_is_kept(self):
        fired = self.beat(600, metrics={"disk_pct": 92.0})[0]
        self.db._conn.execute("UPDATE events SET status='ignored' WHERE id=?", (fired["id"],))
        self.assertEqual(self.beat(3600, metrics={"disk_pct": 92.0}), [])
        self.beat(600, metrics={"disk_pct": 50.0})
        self.assertEqual(self.db.get_event(fired["id"])["status"], "ignored")

    def test_deleting_a_node_removes_its_state(self):
        self.beat(metrics={"disk_pct": 92.0})
        self.db.delete_node("n1")
        self.assertEqual(self.db._conn.execute("SELECT COUNT(*) FROM node_alert_state").fetchone()[0], 0)


class CollectorTests(NodeAlertCase):
    def test_simultaneous_failures_share_one_alert_and_one_recovery(self):
        bad = {"ssh": broken(), "fim": broken("io_error"), "proc": OK}
        self.assertEqual(self.beat(600, health=bad), [])
        fired = self.beat(3600, health=bad)
        self.assertEqual([e["rule_id"] for e in fired], ["AGENT-802"])
        self.assertIn("SSH 与提权日志（权限不足）；关键文件（读取错误）", fired[0]["summary"])
        self.assertEqual(self.beat(900, health={**bad, "ssh": OK}), [])
        recovered = self.beat(900, health={"ssh": OK, "fim": OK, "proc": OK})
        self.assertEqual([e["raw"]["source_event_id"] for e in recovered], [fired[0]["id"]])

    def test_expected_states_do_not_alert(self):
        for record in (broken("hash_pending", status="partial"), broken("not_installed", can_retire=True),
                       broken("", status="unknown"), OK):
            self.assertEqual(self.beat(3600, health={"docker": record}), [])

    def test_frozen_collector_alerts(self):
        fired = self.beat(700, health={"network": {**OK, "degraded": True, "stale": True}})
        self.assertIn("采集停止更新", fired[0]["summary"])

    def test_retired_collector_closes_without_claiming_recovery(self):
        fired = self.beat(700, health={"docker": broken("command_failed")})
        off = {**OK, "status": "unavailable", "reason": "not_installed"}
        self.assertEqual(self.beat(900, health={"docker": off}), [])
        self.assertEqual(self.db.get_event(fired[0]["id"])["presence_state"], "gone")


class ContainerTests(NodeAlertCase):
    def store(self, count=1, ago=0, severity="medium", target="web", kind="auto_restart"):
        self.db.insert_event(node_id="n1", node_name="jp-1", rule_id="DOCK-502", ts=self.now - ago,
                             severity=severity, category="docker", title="t", summary="s", src_ip="",
                             target=target, count=count, status="open", whitelisted=0, raw={"event_kind": kind})

    def severity(self, count=1, **raw):
        return node_alerts.container_severity(
            self.db, {"severity": "medium", "target": "web", "count": count, "raw": raw}, "n1", self.now)

    def test_exit_codes(self):
        for code, oom, expected in ((1, False, "high"), (137, True, "high"), (None, None, "high"),
                                    (137, False, "medium"), (143, False, "medium"), (130, None, "medium")):
            with self.subTest(code=code, oom=oom):
                self.assertEqual(self.severity(event_kind="abnormal_exit", exit_code=code, oom_killed=oom), expected)

    def test_new_container_keeps_its_severity(self):
        self.assertEqual(self.severity(state="running"), "medium")

    def test_restart_loop(self):
        self.assertEqual(self.severity(event_kind="auto_restart"), "medium")
        self.assertEqual(self.severity(3, event_kind="auto_restart"), "high")
        self.store(count=5, ago=900)
        self.store(count=5, target="other")
        self.store(ago=60)
        self.assertEqual(self.severity(event_kind="auto_restart"), "medium")
        self.store(ago=30)
        self.assertEqual(self.severity(event_kind="auto_restart"), "high")
        self.store(severity="high")
        self.assertEqual(self.severity(9, event_kind="auto_restart"), "medium")
        self.now += 6 * 3600 + 1
        self.assertEqual(self.severity(9, event_kind="auto_restart"), "high")

    def test_agent_reports_a_container_caught_restarting(self):
        state = mock.Mock(data={"docker": {"abc123abc123": "running"}, "docker_restarts": {"abc123abc123": 1}})

        def run(argv, **_):
            if argv[1] == "ps":
                return subprocess.CompletedProcess(argv, 0, "abc123abc123|web|restarting|Restarting (1)|img\n", "")
            item = {"Id": "abc123abc123ff", "Name": "/web", "RestartCount": 6, "State": {"StartedAt": "x"}}
            return subprocess.CompletedProcess(argv, 0, json.dumps([item]), "")

        published = []
        with mock.patch.object(agent.shutil, "which", return_value="/usr/bin/docker"), \
                mock.patch.object(agent.subprocess, "run", side_effect=run):
            events = agent.collect_docker(state, published_containers=published)[0]
        self.assertEqual([(e["raw"]["event_kind"], e["count"]) for e in events], [("auto_restart", 5)])
        self.assertEqual(published, [])


class DeliveryTests(NodeAlertCase):
    def outbox(self):
        return [tuple(row) for row in self.db._conn.execute("SELECT event_id,state FROM notification_outbox ORDER BY id")]

    def notifier(self):
        notifier = Notifier.__new__(Notifier)
        notifier.db = self.db
        notifier.config = mock.Mock(allow_private_webhook=False)
        notifier.get_effective_settings = lambda **_: {
            "telegram_bot_token": "t", "telegram_chat_id": "1", "webhook_url": "",
            "notify_cooldown_seconds": 300, "notify_recovery": True}
        return notifier

    def test_recovery_is_pushed_only_after_a_delivered_alert(self):
        notifier = self.notifier()
        for delivered in (True, False):
            with self.subTest(delivered=delivered):
                self.db._conn.execute("DELETE FROM notification_outbox")
                fired = self.beat(600, metrics={"disk_pct": 92.0})[0]
                notifier.stage(fired)
                self.assertEqual(self.outbox(), [(fired["id"], "pending")])
                if delivered:
                    self.db._conn.execute("UPDATE notification_outbox SET state='sent', finished_at=1")
                recovery = self.beat(600, metrics={"disk_pct": 50.0})[0]
                self.assertTrue(notifier._source_event_recovered({"event_id": fired["id"]}, fired))
                notifier.stage(recovery)
                self.assertEqual(len(self.outbox()), 2 if delivered else 1)

    def test_messages(self):
        text = format_event_text(self.beat(600, metrics={"disk_pct": 92.5})[0])
        self.assertTrue(text.startswith("🟠 磁盘空间不足 · jp-1\n根分区 92.5%，阈值 90%，已持续 5 分钟。\n"), text)
        text = format_event_text(self.beat(600, metrics={"disk_pct": 40.0})[0])
        self.assertTrue(text.startswith("🟢 磁盘空间已恢复 · jp-1\n当前 40%。"), text)
        text = format_event_text(self.beat(700, health={"ssh": broken()})[0])
        self.assertTrue(text.startswith("🟠 监控采集失效 · jp-1\nSSH 与提权日志（权限不足）。\n"), text)

    def test_details_and_rule_ownership(self):
        events = self.beat(1000, metrics={"disk_pct": 92.0, "mem_pct": 97.0, "cpu_pct": 100.0}, health={"ssh": broken()})
        self.assertEqual(len(events), 4)
        for event in events:
            self.assertIn(event["rule_id"], HUB_ONLY_RULES)
            self.assertTrue(event_presentation(event)["action_steps"])
            self.assertTrue(build_remediation_commands(event))
            self.db.close_state_event(event["id"])
            self.assertEqual(describe_event_resolution(self.db.get_event(event["id"]))[0], "自动归档")


if __name__ == "__main__":
    unittest.main()
