"""Disk health: read-only collection, cautious verdicts, one alert per problem."""

import importlib.machinery
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "secwatch-hub"))
sys.path.insert(0, str(ROOT / "secwatch-agent"))
sys.path.insert(0, str(ROOT / "tests"))

import secwatch_agent as agent  # noqa: E402
from hub import node_alerts  # noqa: E402
from hub.notifier import Notifier, format_event_text  # noqa: E402
from hub.rules import build_remediation_commands, event_presentation, normalize_smart  # noqa: E402
import test_node_alerts  # noqa: E402

loader = importlib.machinery.SourceFileLoader("smart_updater", str(ROOT / "secwatch-agent/secwatch-update"))
updater = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(updater)


def ata(attributes=(), **extra):
    return {"device": {"type": "sat"}, "model_name": "WDC WD40EFRX", "serial_number": "WD-WCC4E1234567",
            "rotation_rate": 5400, "smart_status": {"passed": True}, "temperature": {"current": 38},
            "power_on_time": {"hours": 28000}, "user_capacity": {"bytes": 4000787030016},
            "ata_smart_attributes": {"table": [
                {"id": number, "name": name, "when_failed": failed, "raw": {"value": 0, "string": raw}}
                for number, name, raw, failed in attributes]}, **extra}


def nvme(**log):
    return {"device": {"type": "nvme"}, "model_name": "Samsung SSD 980", "serial_number": "S64ANS0T123456X",
            "smart_status": {"passed": not log.get("critical_warning")}, "temperature": {"current": 45},
            "nvme_smart_health_information_log": {"critical_warning": 0, "available_spare": 100,
                                                  "percentage_used": 3, "media_errors": 0, **log}}


def judge(data):
    report = normalize_smart({"status": "on", "disks": [agent._parse_smart("sda", data)]})
    return report["disks"][0]


class VerdictTests(unittest.TestCase):
    def state(self, data):
        disk = judge(data)
        return disk["state"], disk["reasons"]

    def test_hard_disks(self):
        self.assertEqual(self.state(ata([(5, "Reallocated_Sector_Ct", "0", ""), (199, "UDMA_CRC_Error_Count", "9", "")])), ("ok", []))
        self.assertEqual(self.state(ata([(5, "Reallocated_Sector_Ct", "8 (0 5)", "")])), ("warning", ["sectors"]))
        self.assertEqual(self.state(ata([(197, "Current_Pending_Sector", "1", "")])), ("warning", ["sectors"]))
        self.assertEqual(self.state(ata([(187, "Reported_Uncorrect", "2", "")])), ("warning", ["sectors"]))
        self.assertEqual(self.state(ata([(3, "Spin_Up_Time", "1", "now")])), ("warning", ["attributes"]))
        self.assertEqual(self.state(ata([(190, "Airflow_Temperature_Cel", "50", "now"), (1, "Raw_Read_Error_Rate", "1", "past")])), ("ok", []))
        self.assertEqual(self.state(ata(smart_status={"passed": False})), ("failing", ["self_check"]))
        self.assertEqual(self.state(ata(temperature={"current": 60})), ("warning", ["hot"]))

    def test_reused_attribute_numbers_and_ssd_wear_are_not_faults(self):
        self.assertEqual(self.state(ata([(197, "ECC_Uncorr_Count", "7", ""), (187, "Vendor_Specific", "7", "")])), ("ok", []))
        self.assertEqual(self.state(ata([(5, "Reallocated_Sector_Ct", "4", "")], rotation_rate=0)), ("ok", []))
        self.assertEqual(self.state(ata(rotation_rate=0, endurance_used={"current_percent": 93})), ("warning", ["wear"]))

    def test_nvme(self):
        self.assertEqual(self.state(nvme()), ("ok", []))
        self.assertEqual(self.state(nvme(critical_warning=1)), ("failing", ["self_check"]))
        self.assertEqual(self.state(nvme(critical_warning=2)), ("warning", ["hot"]))  # Heat also fails the self-check.
        self.assertEqual(self.state(nvme(media_errors=3)), ("warning", ["sectors"]))
        self.assertEqual(self.state(nvme(percentage_used=95)), ("warning", ["wear"]))

    def test_sas_and_unreadable_disks(self):
        self.assertEqual(self.state({"scsi_model_name": "SEAGATE ST4000", "rotation_rate": 7200,
                                     "smart_status": {"passed": True}, "scsi_grown_defect_list": 12}), ("warning", ["sectors"]))
        self.assertEqual(self.state({}), ("unknown", []))

    def test_serial_number_stays_on_the_server(self):
        item = agent._parse_smart("sda", ata())
        self.assertNotIn("WCC4E", json.dumps(item))
        self.assertEqual(item["tail"], "4567")
        self.assertEqual(item["id"], agent._parse_smart("sdb", ata())["id"])  # Same disk after a rename.

    def test_hub_rejects_malformed_reports(self):
        good = {"id": "a", "name": "sda"}
        for bad in (None, [], {}, {"status": "x", "disks": []}, {"status": "on"}, {"status": "on", "disks": [good] * 65},
                    {"status": "on", "disks": [1]}, {"status": "on", "disks": [{**good, "id": "<b>"}]}):
            self.assertIsNone(normalize_smart(bad), bad)
        noisy = {**good, "temp": True, "pending": -1, "wear": "9", "type": [], "passed": "yes", "failed": ["<i>", 3], "x": 1}
        self.assertEqual(normalize_smart({"status": "on", "disks": [noisy, good]})["disks"],
                         [{"id": "a", "name": "sda", "model": "", "tail": "", "type": "", "failed": [],
                           "reasons": [], "state": "unknown"}])


class ScanTests(unittest.TestCase):
    def scan(self, devices, answers, previous=(), root="/nonexistent"):
        self.calls = []

        def run(tool, *args):
            self.calls.append(args)
            return (0, {"devices": devices}) if args == ("--scan",) else answers[args[-1] if "-d" not in args else args[6]]

        with mock.patch.object(agent, "_smartctl", run):
            return agent.scan_disks("smartctl", previous, root)

    def test_every_query_is_read_only_and_spares_sleeping_disks(self):
        self.scan([{"name": "/dev/sda", "type": "scsi"}], {"/dev/sda": (0, ata())})
        self.assertEqual(self.calls[1], ("-i", "-H", "-A", "-n", "standby,3", "/dev/sda"))

    def test_sleeping_disk_keeps_its_last_reading(self):
        device = [{"name": "/dev/sda", "type": "scsi"}]
        first = self.scan(device, {"/dev/sda": (0, ata())})
        asleep = self.scan(device, {"/dev/sda": (3, {})}, first)
        self.assertEqual(asleep, [{**first[0], "asleep": True}])
        unseen = self.scan(device, {"/dev/sda": (3, {})})
        self.assertEqual(normalize_smart({"status": "on", "disks": unseen})["disks"][0]["state"], "unknown")

    def test_virtual_disks_are_skipped_and_hanging_ones_are_unknown(self):
        disks = self.scan([{"name": f"/dev/sd{x}", "type": "scsi"} for x in "abc"],
                          {"/dev/sda": (0, ata(model_name="QEMU HARDDISK")), "/dev/sdb": (-1, {}), "/dev/sdc": (0, ata())})
        self.assertEqual([(d["name"], "passed" in d) for d in disks], [("sdb", False), ("sdc", True)])

    def test_disks_behind_a_card_replace_its_volume(self):
        disks = self.scan([{"name": "/dev/sda", "type": "scsi"}, {"name": "/dev/bus/0", "type": "megaraid,8"}],
                          {"/dev/sda": (4, {}), "megaraid,8": (0, ata())})
        self.assertEqual([d["name"] for d in disks], ["megaraid,8"])

    def test_old_or_missing_tool(self):
        with mock.patch.object(agent, "_smartctl", return_value=(1, {})):
            self.assertIsNone(agent.scan_disks("smartctl"))
        with mock.patch.object(agent, "_smartctl", return_value=(0, {"smartctl": {}})):
            self.assertEqual(agent.scan_disks("smartctl"), [])

    def test_a_hanging_command_is_abandoned(self):
        with tempfile.TemporaryDirectory() as temp:
            tool = Path(temp) / "smartctl"
            tool.write_text("#!/bin/sh\nexec sleep 5\n")
            tool.chmod(0o755)
            started = time.monotonic()
            with mock.patch.object(agent, "SMART_COMMAND_TIMEOUT", 0.2):
                self.assertEqual(agent._smartctl(str(tool), "--scan"), (-1, {}))
            self.assertLess(time.monotonic() - started, 3)


class ReportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value)

    def collect(self):
        return agent.collect_smart(str(self.root))

    def result(self, age=0, **fields):
        self.write(agent.SMART_FILE[1:], json.dumps({"ts": time.time() - age, "status": "on", "disks": [], **fields}))

    def test_scan_result_round_trip(self):
        path = self.root / "disks.json"
        disk = agent._parse_smart("sda", ata())
        with mock.patch.object(agent.shutil, "which", return_value="/usr/sbin/smartctl"), \
                mock.patch.object(agent, "scan_disks", return_value=[disk]):
            agent.run_smart_scan(str(path))
        self.write(agent.SMART_FILE[1:], path.read_text())
        self.assertEqual(self.collect(), {"status": "on", "disks": [disk]})

    def test_servers_without_physical_disks_stay_silent(self):
        self.assertIsNone(self.collect())
        self.write("sys/block/sda/device/vendor", "QEMU")
        self.write("sys/block/sda/device/model", "QEMU HARDDISK")
        self.write("sys/block/sdb/device/vendor", "ORACLE")
        self.write("sys/block/sdb/device/model", "BlockVolume")
        self.write("sys/block/nvme0n1/device/model", "Amazon Elastic Block Store")
        self.assertIsNone(self.collect())
        self.result()
        self.assertIsNone(self.collect())

    def test_physical_server_says_why_there_is_no_data(self):
        self.write("sys/block/sda/device/vendor", "ATA")
        self.write("sys/block/sda/device/model", "WDC WD40EFRX")
        self.assertEqual(self.collect()["status"], "off")
        self.write(agent.SMART_TIMER[1:], "")
        self.assertEqual(self.collect()["status"], "waiting")
        self.result(age=4 * 3600, disks=[{"id": "a", "name": "sda"}])
        self.assertEqual(self.collect(), {"status": "waiting", "disks": []})  # Stale data is not shown as current.
        self.result(status="old")
        self.assertEqual(self.collect()["status"], "old")
        self.write("run/systemd/container", "lxc")
        self.assertIsNone(self.collect())


class AlertTests(test_node_alerts.NodeAlertCase):
    def disk(self, seconds, **fields):
        report = normalize_smart({"status": "on", "disks": [
            {"id": "ab12", "name": "sda", "model": "WD40EFRX", "tail": "4567", "type": "hdd", "passed": True,
             "temp": 38, **fields}]})
        return self.beat_disks(seconds, report["disks"])

    def beat_disks(self, seconds, disks):
        events = []
        for _ in range(max(1, seconds // 60)):
            self.now += 60
            events += [event for event, _ in node_alerts.evaluate(
                self.db, "n1", "nas", {}, {}, {}, self.now, None, disks)]
        return events

    def test_failing_disk_alerts_once_and_recovers_after_replacement(self):
        self.assertEqual(self.disk(7200), [])
        fired = self.disk(7200, passed=False)
        self.assertEqual([(e["rule_id"], e["severity"], e["target"]) for e in fired], [("RES-715", "critical", "sda")])
        self.assertTrue(format_event_text(fired[0]).startswith(
            "🔴 硬盘即将故障 · nas\n硬盘 sda（WD40EFRX），序列号尾号 4567，自检未通过。\n"), format_event_text(fired[0]))
        self.assertTrue(event_presentation(fired[0])["action_steps"])
        self.assertIn("sudo smartctl -x /dev/sda", [c["command"] for c in build_remediation_commands(fired[0])])
        recovered = self.disk(900)
        self.assertEqual([e["severity"] for e in recovered], ["info"])
        self.assertTrue(format_event_text(recovered[0]).startswith("🟢 硬盘健康已恢复"))

    def test_bad_sectors_alert_again_only_on_real_growth(self):
        self.assertEqual([e["severity"] for e in self.disk(600, pending=8)], ["high"])
        self.assertEqual(self.disk(86400, pending=9), [])
        self.assertEqual(self.disk(600, pending=17), [])
        self.assertEqual(len(self.disk(600, pending=18)), 1)
        self.assertEqual(self.disk(600, pending=30), [])
        self.assertEqual([e["severity"] for e in self.disk(600, pending=30, passed=False)], ["critical"])

    def test_heat_needs_two_readings_and_stays_apart_from_health(self):
        self.assertEqual(self.disk(3600, temp=62), [])
        self.assertEqual(self.disk(3600), [])
        fired = self.disk(7200, temp=62)
        self.assertEqual([e["title"] for e in fired], ["硬盘温度过高: sda"])
        both = self.disk(300, temp=62, pending=1)
        self.assertEqual([e["title"] for e in both], ["硬盘出现坏扇区: sda"])
        self.assertNotEqual(Notifier.cooldown_key(fired[0]), Notifier.cooldown_key(both[0]))
        self.assertEqual(self.disk(7200, temp=57, pending=1), [])  # Within the margin.
        self.assertEqual([e["title"] for e in self.disk(7200, temp=40, pending=1)], ["硬盘温度已恢复: sda"])

    def test_missing_readings_are_neither_fault_nor_recovery(self):
        fired = self.disk(600, passed=False)
        unknown = normalize_smart({"status": "on", "disks": [{"id": "ab12", "name": "sda"}]})["disks"]
        self.assertEqual(self.beat_disks(7200, unknown) + self.beat_disks(7200, None), [])
        self.assertEqual(self.disk(7200, asleep=True), [])
        self.assertEqual(self.db.get_event(fired[0]["id"])["status"], "open")
        self.assertEqual(self.beat_disks(7200, []), [])
        event = self.db.get_event(fired[0]["id"])
        self.assertEqual((event["status"], event["presence_state"]), ("open", "gone"))


class SetupTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.units = Path(temp.name) / "units"
        self.units.mkdir()
        self.agent = Path(temp.name) / "agent.py"
        self.agent.write_bytes((ROOT / "secwatch-agent/secwatch_agent.py").read_bytes())

    def sync(self, tool="/usr/sbin/smartctl", container=False):
        self.commands = []

        def run(args, **_kwargs):
            self.commands.append(" ".join(args))
            return mock.Mock(returncode=0 if args[0] == "systemctl" or container else 1)

        with mock.patch.object(updater.shutil, "which", return_value=tool), \
                mock.patch.object(updater.subprocess, "run", run):
            return updater.sync_disk_health(str(self.units), str(self.agent))

    def test_follows_the_tool(self):
        self.assertIsNone(self.sync(tool=None))
        self.assertIn("已启用", self.sync())
        self.assertIn("systemctl enable secwatch-smart.timer", self.commands)
        self.assertEqual(sorted(p.name for p in self.units.iterdir()), ["secwatch-smart.service", "secwatch-smart.timer"])
        self.assertIsNone(self.sync())
        self.assertIn("已停用", self.sync(tool=None))
        self.assertEqual(list(self.units.iterdir()), [])

    def test_skips_containers_and_older_agents(self):
        self.assertIsNone(self.sync(container=True))
        self.agent.write_text("AGENT_VERSION = '4.1.0'\n")
        self.assertIsNone(self.sync())
        self.assertEqual(list(self.units.iterdir()), [])

    def test_task_never_sees_the_node_key_and_cannot_reach_the_network(self):
        unit = updater.SMART_UNITS["secwatch-smart.service"]
        self.assertNotIn("EnvironmentFile", unit)
        for line in ("PrivateNetwork=yes", "NoNewPrivileges=yes", "ProtectSystem=strict"):
            self.assertIn(line, unit)
        self.assertIn(f"RuntimeDirectory={Path(agent.SMART_FILE).parent.name}\n", unit)
        self.assertEqual(agent.SMART_TIMER, f"{updater.UNIT_DIR}/secwatch-smart.timer")

    def test_task_runs_without_agent_settings(self):
        with mock.patch.object(agent.sys, "argv", ["agent", "--smart-scan"]), \
                mock.patch.object(agent, "run_smart_scan") as scan, \
                mock.patch.object(agent.AgentConfig, "from_env", side_effect=AssertionError):
            agent.main()
        scan.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
