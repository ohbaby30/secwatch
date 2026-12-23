"""Storage arrays: detected without tools or configuration, and never healthy by assumption."""

from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "secwatch-hub"))
sys.path.insert(0, str(ROOT / "secwatch-agent"))
sys.path.insert(0, str(ROOT / "tests"))

import secwatch_agent as agent  # noqa: E402
from hub.notifier import Notifier, format_event_text  # noqa: E402
from hub.rules import build_remediation_commands, event_presentation, normalize_raid  # noqa: E402
from hub import node_alerts  # noqa: E402
import test_node_alerts  # noqa: E402

UUID = "0a1b2c3d-0000-4000-8000-00000000abcd"


class DetectionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, base, **files):
        for name, value in files.items():
            path = self.root / base / name.replace("__", "/")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(value + "\n")

    def md(self, name="md0", level="raid1", disks="2", degraded="0", array_state="clean", action="idle",
           metadata_version="1.2", **files):
        if degraded is not None:
            files.update(degraded=degraded, sync_action=action)
        self.write(f"sys/block/{name}/md", level=level, raid_disks=disks, array_state=array_state,
                   metadata_version=metadata_version, **files)

    def only(self):
        items = agent.collect_raid(str(self.root))
        self.assertEqual(len(items), 1, items)
        self.assertEqual(normalize_raid(items), items)
        return items[0]

    def test_no_arrays(self):
        self.assertEqual(agent.collect_raid(str(self.root)), [])

    def test_md_healthy_even_while_scrubbing(self):
        self.md(action="check", array_state="active", sync_completed="1 / 2")
        self.assertEqual(self.only(), {"kind": "md", "name": "md0", "level": "raid1", "total": 2,
                                       "active": 2, "state": "ok"})

    def test_md_degraded_names_the_faulty_disk(self):
        self.md(degraded="1")
        self.write("sys/block/md0/md", **{"dev-sda1__state": "in_sync", "dev-sdb1__state": "faulty"})
        item = self.only()
        self.assertEqual((item["state"], item["active"], item["faulty"]), ("degraded", 1, ["sdb1"]))

    def test_md_rebuilding_with_progress(self):
        self.md(level="raid5", disks="4", degraded="1", action="recover", sync_completed="432 / 1000")
        item = self.only()
        self.assertEqual((item["state"], item["progress"]), ("rebuilding", 43.2))
        self.write("sys/block/md0/md", sync_completed="delayed")
        self.assertNotIn("progress", self.only())

    def test_md_failed(self):
        for case in (dict(level="raid5", disks="4", degraded="2"), dict(level="raid6", disks="6", degraded="3"),
                     dict(level="raid0", degraded=None, array_state="broken"), dict(array_state="inactive")):
            with self.subTest(case):
                self.md(**case)
                self.assertEqual(self.only()["state"], "failed")
        self.md(level="raid6", disks="6", degraded="2", array_state="clean")
        self.assertEqual(self.only()["state"], "degraded")

    def test_md_containers_and_empty_devices_are_not_arrays(self):
        self.md("md127", level="container", degraded=None, array_state="inactive", metadata_version="external:imsm")
        self.md("md126", level="", degraded=None, array_state="inactive", metadata_version="external:ddf")
        self.md("md9", degraded=None, array_state="clear")
        self.assertEqual(agent.collect_raid(str(self.root)), [])
        self.md("md125", metadata_version="external:/md127/0", degraded="1")
        self.assertEqual(self.only()["state"], "degraded")

    def test_unreadable_state_is_not_healthy(self):
        self.write("sys/block/md0/md", level="raid1")
        self.assertEqual(self.only()["state"], "unknown")

    def test_zfs(self):
        for word, state in (("ONLINE", "ok"), ("DEGRADED", "degraded"), ("SUSPENDED", "failed"),
                            ("FAULTED", "failed"), ("TRANSITIONING", "unknown")):
            self.write("proc/spl/kstat/zfs/tank", state=word)
            self.assertEqual(self.only()["state"], state)
        (self.root / "proc/spl/kstat/zfs/tank/state").unlink()  # Old releases have no state file.
        self.assertEqual(self.only()["state"], "unknown")

    def test_btrfs(self):
        base = f"sys/fs/btrfs/{UUID}"
        self.write("sys/fs/btrfs/features", raid1c34="0")
        clean = "write_errs 0\nread_errs 0\nflush_errs 0\ncorruption_errs 0\ngeneration_errs 0"
        self.write(base, label="data", devinfo__1__missing="0", devinfo__1__error_stats=clean)
        self.assertEqual(agent.collect_raid(str(self.root)), [])  # A single disk is not an array.
        self.write(base, devinfo__2__missing="0", devinfo__2__error_stats=clean,
                   allocation__data__raid1__total_bytes="1", allocation__data__flags="1")
        self.assertEqual(self.only(), {"kind": "btrfs", "name": "data", "level": "raid1", "total": 2,
                                       "active": 2, "state": "ok"})
        self.write(base, devinfo__2__error_stats="write_errs 7\nread_errs 2\nflush_errs 0")
        self.assertEqual((self.only()["state"], self.only()["errors"]), ("errors", 9))
        self.write(base, devinfo__2__missing="1")
        self.assertEqual((self.only()["state"], self.only()["active"]), ("degraded", 1))

    def test_cards_and_lvm_are_listed_as_unreadable(self):
        self.write("sys/bus/pci/devices/0", **{"class": "0x010400", "vendor": "0x1000"})
        self.write("sys/bus/pci/devices/1", **{"class": "0x010400", "vendor": "0x8086"})  # Chipset RAID.
        self.write("sys/bus/pci/devices/2", **{"class": "0x010700", "vendor": "0x1000"})  # Plain HBA.
        self.write("sys/block/dm-1/dm", name="vg-root_rimage_0")
        self.write("sys/block/dm-2/dm", name="vg-root_rimage_1")
        items = agent.collect_raid(str(self.root))
        self.assertEqual([(i["kind"], i["name"], i["state"]) for i in items],
                         [("lvm", "vg-root", "unsupported"), ("card", "Broadcom/LSI", "unsupported")])

    def test_containers_leave_arrays_to_their_host(self):
        self.md(degraded="1")
        self.write("run/systemd", container="lxc")
        self.assertEqual(agent.collect_raid(str(self.root)), [])

    def test_hub_rejects_malformed_reports(self):
        good = {"kind": "md", "name": "md0", "level": "raid1", "state": "ok"}
        for bad in (None, {}, "x", [1], [good] * 33, [{**good, "state": "fine"}], [{**good, "kind": []}],
                    [{**good, "name": " "}], [{**good, "level": 1}]):
            self.assertIsNone(normalize_raid(bad), bad)
        noisy = {**good, "level": "<b>", "total": True, "active": -1, "progress": float("nan"),
                 "faulty": ["sda1", 5, "a b"], "extra": "x"}
        self.assertEqual(normalize_raid([noisy, good]), [{**good, "level": "", "faulty": ["sda1"]}])


class AlertTests(test_node_alerts.NodeAlertCase):
    def raid(self, seconds, **fields):
        item = {"kind": "md", "name": "md0", "level": "raid1", "total": 2, "active": 2, "state": "ok", **fields}
        return self.arrays(seconds, [item])

    def arrays(self, seconds, raid):
        events = []
        for _ in range(max(1, seconds // 30)):
            self.now += 30
            events += [event for event, _ in node_alerts.evaluate(
                self.db, "n1", "jp-1", {}, {}, {}, self.now, raid)]
        return events

    def test_one_alert_and_one_recovery(self):
        self.assertEqual(self.raid(600), [])
        self.assertEqual(self.raid(30, state="degraded", active=1), [])
        fired = self.raid(7200, state="degraded", active=1, faulty=["sdb1"])
        self.assertEqual([(e["rule_id"], e["severity"], e["status"], e["target"]) for e in fired],
                         [("RES-714", "critical", "open", "md0")])
        text = format_event_text(fired[0])
        self.assertTrue(text.startswith("🔴 存储阵列降级 · jp-1\nRAID1 阵列 md0，2 块成员盘中 1 块在线，故障盘 sdb1。\n"), text)
        self.assertEqual(self.raid(3600, state="rebuilding", active=1, progress=40.0), [])  # Same episode.
        recovered = self.raid(900)
        self.assertEqual([(e["severity"], e["raw"]["source_event_id"]) for e in recovered], [("info", fired[0]["id"])])
        self.assertTrue(format_event_text(recovered[0]).startswith("🟢 存储阵列已恢复 · jp-1\n"))
        self.assertEqual(self.db.get_event(fired[0]["id"])["status"], "resolved")

    def test_interrupted_rebuild_escalates(self):
        fired = self.raid(300, state="rebuilding", active=1) + self.raid(300, state="degraded", active=1)
        self.assertEqual([e["severity"] for e in fired], ["high", "critical"])
        self.assertNotEqual(*map(Notifier.cooldown_key, fired))

    def test_unreadable_is_neither_fault_nor_recovery(self):
        self.assertEqual(self.raid(3600, state="unknown") + self.raid(3600, state="unsupported"), [])
        fired = self.raid(300, state="failed")
        self.assertEqual(self.raid(3600, state="unknown"), [])
        self.assertEqual(self.arrays(3600, None), [])
        self.assertEqual(self.db.get_event(fired[0]["id"])["status"], "open")

    def test_vanished_array_stays_open_for_review(self):
        fired = self.raid(300, state="failed")
        self.assertEqual(self.arrays(900, []), [])
        event = self.db.get_event(fired[0]["id"])
        self.assertEqual((event["status"], event["presence_state"]), ("open", "gone"))
        self.assertEqual(self.db._conn.execute("SELECT COUNT(*) FROM node_alert_state").fetchone()[0], 0)

    def test_arrays_alert_separately_with_advice(self):
        base = {"level": "", "state": "degraded"}
        fired = self.arrays(300, [{**base, "kind": "zfs", "name": "tank"}, {**base, "kind": "md", "name": "md1"},
                                  {**base, "kind": "btrfs", "name": "my data", "state": "errors", "errors": 3}])
        self.assertEqual({e["target"] for e in fired}, {"tank", "md1", "my data"})
        for event in fired:
            self.assertTrue(event_presentation(event)["action_steps"])
            commands = build_remediation_commands(event)
            self.assertTrue(commands and all(c.get("kind") != "mutation" for c in commands), commands)
        self.assertIn("sudo zpool status -v tank", [c["command"] for c in build_remediation_commands(fired[0])])


class CollectionTests(unittest.TestCase):
    def test_unexpected_failure_reports_nothing_and_keeps_the_agent_alive(self):
        with tempfile.TemporaryDirectory() as temp, \
                mock.patch.object(agent, "collect_raid", side_effect=ValueError):
            runner = agent.SecWatchAgent(agent.AgentConfig("", "", "x", state_dir=temp))
            self.addCleanup(runner.close)
            runner._collect_events(1000.0)
            self.assertIsNone(runner._raid)


if __name__ == "__main__":
    unittest.main()
