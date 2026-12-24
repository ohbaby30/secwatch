"""A damaged Agent state file must raise an alert, never pass for a first installation."""

from contextlib import ExitStack
from pathlib import Path
import json
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "secwatch-agent"), str(ROOT / "secwatch-hub"), str(ROOT / "tests")]

import secwatch_agent as agent  # noqa: E402
from hub import auth, plain_text, rules  # noqa: E402
from test_security_hardening import _HubTestHarness  # noqa: E402

DAMAGED = (b"", b'{"files": {', b"[]", b"null", b"\xff\xfe\x00", b"[" * 200000)


class StateResetTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.path = self.dir / "state.json"
        self.stderr = patch.object(agent.sys, "stderr")
        self.stderr.start()
        self.addCleanup(self.stderr.stop)

    def backups(self):
        return sorted(self.dir.glob("state.json.corrupt-*"))

    def runner(self):
        inst = agent.SecWatchAgent(agent.AgentConfig("", "", "fixture", state_dir=str(self.dir)))
        self.addCleanup(inst.close)
        return inst

    def tick(self, inst, events=()):
        with ExitStack() as stack:
            stack.enter_context(patch.object(inst, "_collect_events", return_value=list(events)))
            stack.enter_context(patch.object(agent, "collect_host_metrics", return_value=("", {})))
            stack.enter_context(patch.object(inst, "_collect_net_metrics", return_value={}))
            inst.run_tick(100.0)

    def queued(self, inst):
        return [e for e in inst.queue.peek()[0] if e["rule_id"] == "AGENT-803"]

    def test_first_install_and_valid_state_stay_silent(self):
        state = agent.StateStore(str(self.dir))
        self.assertNotIn("state_reset", state.data)
        state.data["fim"] = {"/etc/demo": "hash"}
        state.save()
        inst = self.runner()
        self.assertEqual(inst.state.data["fim"], {"/etc/demo": "hash"})
        self.tick(inst)
        self.assertEqual(self.queued(inst), [])
        self.assertEqual(self.backups(), [])

    def test_damage_is_backed_up_and_reported_once(self):
        uids = set()
        for content in DAMAGED:
            with self.subTest(content=content[:12]):
                self.path.write_bytes(content)
                inst = self.runner()
                self.assertIn(content, [p.read_bytes() for p in self.backups()])
                self.assertEqual(inst.state.data["fim"], {})
                before = len(self.queued(inst))
                self.tick(inst)
                self.tick(inst)
                events = self.queued(inst)
                self.assertEqual(len(events), before + 1)
                event = events[-1]
                self.assertEqual((event["severity"], event["target"]), ("high", str(self.path)))
                self.assertEqual((self.dir / event["raw"]["backup"]).read_bytes(), content)
                self.assertRegex(event["event_uid"], r"\A[0-9a-f]{32}\Z")
                uids.add(event["event_uid"])
                self.assertNotIn("state_reset", json.loads(self.path.read_bytes()))
                self.assertLessEqual(len(self.backups()), agent.STATE_BACKUPS)
                inst.close()
        self.assertEqual(len(uids), len(DAMAGED))

    def test_same_damage_twice_reports_twice_with_one_backup(self):
        uids = []
        for _ in range(2):
            self.path.write_bytes(b"{")
            inst = self.runner()
            self.tick(inst)
            uids.append(self.queued(inst)[-1]["event_uid"])
            inst.close()
        self.assertNotEqual(*uids)
        self.assertEqual(len(self.backups()), 1)

    def test_alert_survives_a_restart_and_a_failed_save(self):
        self.path.write_bytes(b"{")
        inst = self.runner()
        uid = inst.state.data["state_reset"]["event_uid"]
        inst.close()
        inst = self.runner()
        self.assertEqual(inst.state.data["state_reset"]["event_uid"], uid)
        with patch.object(inst.queue, "append_events", side_effect=OSError), self.assertRaises(OSError):
            self.tick(inst)
        self.assertEqual(self.queued(inst), [])
        with patch.object(inst.state, "save", side_effect=OSError), self.assertRaises(OSError):
            self.tick(inst)
        self.tick(inst)
        self.assertEqual([e["event_uid"] for e in self.queued(inst)], [uid, uid])
        self.tick(inst)
        self.assertEqual(len(self.queued(inst)), 2)

    def test_unreadable_state_or_failed_recovery_stops_the_agent(self):
        self.path.write_bytes(b"{")
        real = agent._atomic_write
        for failing in ("backup", "state"):
            def write(path, fn, failing=failing):
                if (path == str(self.path)) == (failing == "state"):
                    raise OSError("disk full")
                real(path, fn)
            with self.subTest(failing=failing), patch.object(agent, "_atomic_write", write), \
                    self.assertRaises(RuntimeError):
                self.runner()
            self.assertEqual(self.path.read_bytes(), b"{")
        with patch("builtins.open", side_effect=PermissionError), self.assertRaises(RuntimeError):
            agent.StateStore(str(self.dir))
        self.assertEqual(self.path.read_bytes(), b"{")

    def test_hub_stores_the_alert_once_and_explains_it(self):
        self.path.write_bytes(b"{")
        inst = self.runner()
        self.tick(inst)
        batch = self.queued(inst)
        hub = _HubTestHarness()
        self.addCleanup(hub.close)
        token, digest = auth.generate_agent_token()
        hub.runtime.db.create_node("n1", "node-1", digest)
        for batch_id in ("reset-1", "reset-2"):
            status = hub.request("POST", "/api/v2/ingest", {"batch_id": batch_id, "events": batch},
                                 headers={"Authorization": "Bearer " + token})[0]
            self.assertEqual(status, 200)
        events, total = hub.runtime.db.query_events(rule_id="AGENT-803")
        self.assertEqual((total, events[0]["severity"], events[0]["status"]), (1, "high", "open"))
        self.assertIn(batch[0]["raw"]["backup"], rules.event_presentation(events[0])["display_summary"])
        self.assertEqual(plain_text.describe(events[0]).headline, "监控状态文件损坏")
        self.assertTrue(all(c.get("kind") != "mutation" for c in rules.build_remediation_commands(events[0])))


if __name__ == "__main__":
    unittest.main()
