"""Isolated Hub traffic tests, also run under each supported test TZ."""
import json
import os
import secrets
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_security_hardening import _HubTestHarness
from hub import db

NODE = "node-00000001"
OTHER = "node-00000002"


class TrafficToday(unittest.TestCase):
    def setUp(self):
        self.start = db.get_local_day_bounds()["day_start_ts"]
        clock = patch("hub.db.time.time", return_value=self.start + 1200)
        self.clock = clock.start()
        self.addCleanup(clock.stop)
        self.db = db.Database(":memory:")
        self.addCleanup(self.db.close)
        self.conn = self.db._conn
        self.db.create_node(NODE, "alpha", "hash")

    def beat(self, offset, rx, tx, iface="eth0", boot="boot", node=NODE, peak_rx=None, peak_tx=None):
        metrics = dict(net_iface=iface, net_boot_id=boot, net_rx_bytes=rx, net_tx_bytes=tx)
        if peak_rx is not None:
            metrics["net_rx_peak_bps"] = peak_rx
        if peak_tx is not None:
            metrics["net_tx_peak_bps"] = peak_tx
        self.db.record_node_heartbeat(node, "", "", metrics, [], [], [], now_ts=self.start + offset)

    def direct_beat(self, offset, rx, tx, iface="eth0", boot="boot", node=NODE, peak_rx=None, peak_tx=None):
        now = self.start + offset
        day = db.get_local_day_bounds(now)
        with self.db.tx(immediate=True) as conn:
            row = conn.execute("""SELECT traffic_sample_ts, traffic_sample_rx, traffic_sample_tx,
                traffic_sample_iface, traffic_sample_boot_id FROM nodes WHERE id=?""", (node,)).fetchone()
            return db._sample_traffic(conn, node, row, now, rx, tx, iface, boot, day,
                                      peak_rx=peak_rx, peak_tx=peak_tx)

    def buckets(self):
        return list(self.conn.execute("SELECT * FROM node_traffic_5m ORDER BY bucket_ts"))

    def baseline(self):
        return tuple(self.conn.execute("""SELECT traffic_sample_ts, traffic_sample_rx,
            traffic_sample_tx, traffic_sample_iface, traffic_sample_boot_id FROM nodes""").fetchone())

    def test_upgrade_idempotent(self):
        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / "old.db")
            old = sqlite3.connect(path)
            old.executescript(db.SCHEMA_SQL.split("CREATE TABLE IF NOT EXISTS node_traffic_5m")[0])
            old.execute("ALTER TABLE nodes ADD COLUMN traffic_last_raw_rx INTEGER NOT NULL DEFAULT -1")
            old.execute("INSERT INTO nodes(id,name,token_hash,created_at,traffic_last_raw_rx) VALUES('n','n','h',1,42)")
            old.commit()
            old.close()
            for _ in range(2):
                upgraded = db.Database(path)
                try:
                    row = upgraded._conn.execute("SELECT * FROM nodes").fetchone()
                    self.assertEqual(row["traffic_last_raw_rx"], 42)
                    self.assertEqual([row["traffic_sample_" + k] for k in ("ts","rx","tx","iface","boot_id")],
                                     [0,-1,-1,"",""])
                    self.assertIn("idx_node_traffic_5m_ts", [r[1] for r in upgraded._conn.execute(
                        "PRAGMA index_list(node_traffic_5m)")])
                finally:
                    upgraded.close()

    def test_first_invalid_duplicate_and_zero(self):
        for v in (-1, None, True, 1.5, "1"):
            self.beat(5, v, 10)
        self.assertEqual(self.baseline()[0], 0)
        self.beat(10, 30, 40)
        self.beat(10, 30, 40)
        self.assertFalse(self.buckets())
        self.beat(25, 30, 40)
        self.beat(25, 30, 40)
        self.assertEqual(self.buckets()[0]["covered_sec"], 15)
        report = self.db.traffic_today(NODE)
        self.assertEqual(report["started_at"], self.start + 10)
        self.assertEqual(report["points"][0]["rx_bytes_per_sec"], 0)
        self.assertIsNone(report["points"][1]["rx_bytes_per_sec"])
        self.assertEqual(len(report["points"]), 5)

    def test_conservation(self):
        self.beat(299, 1, 2)
        self.beat(302, 12, 22)
        self.assertEqual([(r["rx_bytes"], r["tx_bytes"], r["covered_sec"]) for r in self.buckets()],
                         [(3, 6, 1), (8, 14, 2)])

    def test_midnight_split(self):
        self.beat(-50, 0, 0)
        self.beat(100, 100, 11)
        self.assertEqual([r["bucket_ts"] for r in self.buckets()], [self.start - 300, self.start])
        self.assertEqual(self.db.traffic_today()["summary"]["total_bytes"], 75)
        self.assertEqual(self.db.traffic_today(NODE)["started_at"], self.start)

    def test_long_gap_same_day(self):
        self.beat(43, 3, 5)
        self.beat(944, 100, 200)
        bucket, = self.buckets()
        self.assertEqual((bucket["rx_bytes"], bucket["tx_bytes"], bucket["covered_sec"]), (0, 0, 0))
        self.assertEqual(self.db.traffic_today()["summary"]["unallocated_bytes"], 292)
        self.assertEqual(self.db.traffic_today(NODE)["points"][3]["quality"], "unallocated")
        self.assertEqual(self.db.traffic_today(NODE)["started_at"], self.start + 43)

    def test_multi_day_gap(self):
        self.beat(-200000, 0, 0)
        self.beat(1000, 402000, 201000)
        bucket, = self.buckets()
        self.assertEqual((bucket["estimated_rx_bytes"], bucket["estimated_tx_bytes"]), (2000,1000))
        self.assertEqual(self.db.traffic_today()["summary"]["estimated_bytes"], 3000)
        tr = self.db.get_node(NODE)["traffic"]
        self.assertTrue(tr["today_estimated"] and tr["today_incomplete"])
        self.assertIsNone(tr["today_peak_tx"])

    def test_iface_boot_and_counter_change(self):
        self.beat(1, 30, 30)
        self.beat(2, 40, 40, "eth1")
        self.assertFalse(self.buckets())
        self.beat(3, 50, 50, "eth1", "new")
        self.beat(301, 49, 60, "eth1", "new")
        self.beat(601, 60, 70, "eth1", "")
        self.beat(901, 80, 90, "eth1", "again")
        self.assertEqual([r["quality_flags"] for r in self.buckets()], [1]*4)
        self.assertEqual(self.db.traffic_today()["summary"]["total_bytes"], 0)

    def test_partial_first_bucket_not_masked_by_current(self):
        self.clock.return_value = self.start + 410
        self.beat(50, 0, 0)
        self.beat(300, 10, 20)
        self.beat(410, 15, 30)
        tr = self.db.get_node(NODE)["traffic"]
        self.assertTrue(tr["today_incomplete"])
        self.assertEqual(tr["today_peak_rx"]["bucket_ts"], self.start)
        self.assertEqual(self.db.traffic_today(NODE)["started_at"], self.start + 50)

    def test_gap_and_normal_data_in_one_bucket(self):
        self.beat(1, 0, 0)
        self.beat(610, 50000, 70000)
        self.beat(900, 50290, 70580)
        report = self.db.traffic_today(NODE)
        point = report["points"][2]
        self.assertEqual((point["quality"], point["rx_bytes_per_sec"]), ("unallocated", 1))
        self.assertIsNone(self.db.traffic_today()["peaks"]["tx"])
        self.assertEqual(self.db.traffic_today()["summary"]["total_bytes"], 120870)

    def test_month_reset_independent_and_mode_after_sum(self):
        self.beat(0, 0, 0)
        self.beat(300, 100, 0)
        before = self.baseline()
        self.db.update_node_traffic_config(NODE, quota_gb=5, mode="max", reset_day=1, reset_usage=True)
        self.assertEqual(before, self.baseline())
        self.beat(600, 100, 110)
        self.db.update_node_traffic_config(NODE, quota_gb=5, mode="max", reset_day=1, calibrated_used_gb=1)
        tr = self.db.list_nodes()[0]["traffic"]
        self.assertEqual((tr["today_total_bytes"], tr["today_used_bytes"]), (210, 110))
        self.assertEqual(tr, self.db.get_node(NODE)["traffic"])

    def test_outer_rollback(self):
        self.beat(10, 1, 2)
        before = self.baseline()
        with self.assertRaises(RuntimeError), self.db.tx():
            self.beat(50, 100, 100)
            self.assertTrue(self.buckets())
            raise RuntimeError
        self.assertEqual(before, self.baseline())
        self.assertFalse(self.buckets())

    def test_delete_explicit_and_cascade(self):
        self.beat(1, 0, 0)
        self.beat(2, 1, 1)
        with self.assertRaises(RuntimeError), self.db.tx():
            self.conn.execute("DELETE FROM nodes")
            self.assertFalse(self.buckets())
            raise RuntimeError
        self.conn.execute("PRAGMA foreign_keys=OFF")
        self.assertTrue(self.db.delete_node(NODE))
        self.assertFalse(self.buckets())

    def test_cleanup_batches(self):
        cutoff = int(time.time()) - 48*3600
        with self.assertRaises(sqlite3.OperationalError):
            self.conn.execute("SELECT rowid FROM node_traffic_5m")
        with self.db.tx():
            self.conn.executemany("INSERT INTO node_traffic_5m(node_id,bucket_ts) VALUES (?,?)",
                                  ((NODE, cutoff-i) for i in range(2002)))
        stop = threading.Event()
        stop.set()
        args = dict(high_days=30, medium_days=14, info_days=7, stop_event=stop)
        self.assertEqual(self.db.cleanup_expired(**args), 0)
        self.assertEqual(len(self.buckets()), 2002)
        stop.clear()
        self.assertEqual(self.db.cleanup_expired(**args), 0)
        self.assertEqual([r["bucket_ts"] for r in self.buckets()], [cutoff])

    def test_peaks_and_disabled_offline(self):
        self.db.create_node(OTHER, "beta", "other")
        self.db.update_node_meta(OTHER, enabled=False)
        with self.db.tx():
            for node, ts, rx, tx, sec, flags in (
                (NODE,0,99999,99999,239,0), (NODE,300,240,480,240,0),
                (NODE,600,300,600,300,0), (NODE,900,99999,99999,300,1),
                (NODE,1200,99999,99999,250,0), (OTHER,0,300,0,300,0),
                (OTHER,300,0,600,300,0)):
                self.conn.execute("""INSERT INTO node_traffic_5m
                    (node_id,bucket_ts,rx_bytes,tx_bytes,covered_sec,quality_flags)
                    VALUES (?,?,?,?,?,?)""", (node,self.start+ts,rx,tx,sec,flags))
        data = self.db.traffic_today()
        self.assertEqual(data["peaks"]["rx"]["node_id"], OTHER)
        self.assertEqual(data["peaks"]["tx"]["node_id"], NODE)
        self.assertEqual(data["peaks"]["tx"]["bucket_ts"], self.start+300)
        self.assertEqual(data["peaks"]["tx"]["bytes_per_sec"], 2)
        self.assertEqual(data["summary"]["total_bytes"], sum(n["total_bytes"] for n in data["nodes"]))

    def test_safe_totals_and_single_group(self):
        self.db.create_node(OTHER, "beta", "other")
        with self.db.tx():
            for ts in (0, 0, 300):
                db._add_bucket(self.conn, NODE, self.start+ts, db.MAX_SAFE_INTEGER, 3, 200)
        sql = []
        self.conn.set_trace_callback(sql.append)
        tr = self.db.list_nodes()[0]["traffic"]
        self.assertEqual(sum("GROUP BY node_id" in q and "node_traffic_5m" in q for q in sql), 1)
        self.assertEqual(tr["today_total_bytes"], db.MAX_SAFE_INTEGER)
        self.assertEqual(self.buckets()[0]["covered_sec"], 300)

    def test_calendar_dst(self):
        for month, day, hours in ((3,8,23), (11,1,25)):
            stamp = time.mktime((2026,month,day,12,0,0,0,0,-1))
            bounds = db.get_local_day_bounds(stamp)
            zone = os.environ.get("TZ")
            if zone == "America/New_York":
                length = hours
            elif zone in ("Asia/Shanghai", "UTC"):
                length = 24
            else:
                midnight = time.mktime((2026, month, day, 0, 0, 0, 0, 0, -1))
                tomorrow = time.mktime((2026, month, day+1, 0, 0, 0, 0, 0, -1))
                length = (tomorrow - midnight) / 3600
            self.clock.return_value = bounds["next_day_start_ts"] - 1
            self.assertEqual(len(self.db.traffic_today(NODE)["points"]), length * 12)
            self.assertEqual(bounds["next_day_start_ts"] - bounds["day_start_ts"], length*3600)
            self.assertEqual(bounds["tz_offset_sec"], time.localtime(stamp).tm_gmtoff)
            self.assertEqual(time.localtime(bounds["next_day_start_ts"]).tm_hour, 0)

    def test_upgrade_adds_peak_columns_idempotent(self):
        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / "legacy_5m.db")
            old = sqlite3.connect(path)
            old.executescript(db.SCHEMA_SQL.replace(
                "    peak_rx_bps INTEGER NOT NULL DEFAULT 0,\n    peak_tx_bps INTEGER NOT NULL DEFAULT 0,\n", ""
            ))
            old.execute("INSERT INTO nodes(id,name,token_hash,created_at) VALUES('n','n','h',1)")
            old.execute("INSERT INTO node_traffic_5m(node_id,bucket_ts,rx_bytes,tx_bytes,covered_sec,quality_flags) VALUES('n',100,300,600,300,0)")
            old.commit()
            old.close()
            for _ in range(2):
                upgraded = db.Database(path)
                try:
                    cols = {r["name"] for r in upgraded._conn.execute("PRAGMA table_info(node_traffic_5m)")}
                    self.assertIn("peak_rx_bps", cols)
                    self.assertIn("peak_tx_bps", cols)
                    row = upgraded._conn.execute("SELECT peak_rx_bps, peak_tx_bps FROM node_traffic_5m WHERE node_id='n'").fetchone()
                    self.assertEqual((row["peak_rx_bps"], row["peak_tx_bps"]), (0, 0))
                finally:
                    upgraded.close()

    def test_stale_out_of_order_heartbeat_ignored(self):
        self.beat(0, 0, 0)
        for t in range(15, 301, 15):
            if t == 45:
                self.beat(t, t * 100, t * 200)
                before = self.baseline()
                # A delayed old packet arrives 8s later with smaller counters from the same boot.
                self.beat(t + 8, 3000, 6000)
                self.assertEqual(self.baseline(), before)
                bucket, = self.buckets()
                self.assertEqual((bucket["rx_bytes"], bucket["tx_bytes"], bucket["covered_sec"],
                                  bucket["quality_flags"]), (4500, 9000, 45, 0))
            else:
                self.beat(t, t * 100, t * 200)
        bucket, = self.buckets()
        self.assertEqual((bucket["rx_bytes"], bucket["tx_bytes"], bucket["covered_sec"],
                          bucket["quality_flags"]), (30000, 60000, 300, 0))

    def test_stale_out_of_order_heartbeat_does_not_inflate_monthly_quota(self):
        # Set a 0.5 GiB quota so any bogus 500 MiB addition would immediately trigger a critical alert.
        self.db.update_node_traffic_config(NODE, quota_gb=0.5, mode="both", reset_day=1)
        base_rx, base_tx = 500 * 1024 * 1024, 300 * 1024 * 1024
        self.beat(0, base_rx, base_tx)
        self.beat(15, base_rx + 2000, base_tx + 1000)
        # Delayed old packet arrives 8s later with slightly smaller counters: must not add 500MiB or trigger alert.
        _, _, alert = self.db.record_node_heartbeat(
            NODE, "", "",
            dict(net_iface="eth0", net_boot_id="boot", net_rx_bytes=base_rx + 1000, net_tx_bytes=base_tx + 500),
            [], [], [], now_ts=self.start + 23,
        )
        self.assertIsNone(alert)
        row = self.conn.execute(
            "SELECT traffic_rx_bytes, traffic_tx_bytes, traffic_last_raw_rx, traffic_last_raw_tx FROM nodes WHERE id=?",
            (NODE,),
        ).fetchone()
        self.assertEqual(
            (row["traffic_rx_bytes"], row["traffic_tx_bytes"], row["traffic_last_raw_rx"], row["traffic_last_raw_tx"]),
            (2000, 1000, base_rx + 2000, base_tx + 1000),
        )
        # Next normal heartbeat continues smoothly from the un-regressed baseline.
        self.beat(30, base_rx + 5000, base_tx + 2500)
        row = self.conn.execute(
            "SELECT traffic_rx_bytes, traffic_tx_bytes FROM nodes WHERE id=?", (NODE,),
        ).fetchone()
        self.assertEqual((row["traffic_rx_bytes"], row["traffic_tx_bytes"]), (5000, 2500))
        # Genuine reboot still counts post-boot counters normally.
        self.beat(45, 400, 600, boot="boot-2")
        row = self.conn.execute(
            "SELECT traffic_rx_bytes, traffic_tx_bytes FROM nodes WHERE id=?", (NODE,),
        ).fetchone()
        self.assertEqual((row["traffic_rx_bytes"], row["traffic_tx_bytes"]), (5400, 3100))

    def test_stale_packet_with_large_rx_burst_and_slight_tx_drop_ignored(self):
        self.db.update_node_traffic_config(NODE, quota_gb=100, mode="both", reset_day=1)
        gib = 1024 * 1024 * 1024
        self.beat(0, 100 * 1024 * 1024 + 512, 1000 * gib)
        _, _, alert = self.db.record_node_heartbeat(
            NODE, "", "",
            dict(net_iface="eth0", net_boot_id="boot", net_rx_bytes=512, net_tx_bytes=999 * gib),
            [], [], [], now_ts=self.start + 8,
        )
        self.assertIsNone(alert)
        row = self.conn.execute(
            "SELECT traffic_rx_bytes, traffic_tx_bytes, traffic_last_raw_rx, traffic_last_raw_tx FROM nodes WHERE id=?",
            (NODE,),
        ).fetchone()
        self.assertEqual(
            (row["traffic_rx_bytes"], row["traffic_tx_bytes"], row["traffic_last_raw_rx"], row["traffic_last_raw_tx"]),
            (0, 0, 100 * 1024 * 1024 + 512, 1000 * gib),
        )

    def test_real_32bit_single_direction_wrap_still_counted(self):
        self.beat(0, (1 << 32) - 1, 50000)
        self.beat(15, 2 * 1024 * 1024, 50000)
        row = self.conn.execute(
            "SELECT traffic_rx_bytes, traffic_tx_bytes, traffic_last_raw_rx, traffic_last_raw_tx FROM nodes WHERE id=?",
            (NODE,),
        ).fetchone()
        self.assertEqual(
            (row["traffic_rx_bytes"], row["traffic_tx_bytes"], row["traffic_last_raw_rx"], row["traffic_last_raw_tx"]),
            (2 * 1024 * 1024, 0, 2 * 1024 * 1024, 50000),
        )
        self.assertTrue(self.buckets()[0]["quality_flags"] & db.DISCONTINUITY)

    def test_64bit_high_bandwidth_stale_packet_not_treated_as_32bit_wrap(self):
        gib = 1024 * 1024 * 1024
        self.beat(0, 1 * gib, 50000)
        self.beat(15, 5 * gib, 50000)
        # Delayed 1 GiB packet arrives after 5 GiB (> 2**32 -> 64-bit counter, cannot be 32-bit wrap).
        self.beat(23, 1 * gib, 50000)
        self.beat(30, 5 * gib + 100, 50000)
        row = self.conn.execute(
            "SELECT traffic_rx_bytes, traffic_tx_bytes, traffic_last_raw_rx FROM nodes WHERE id=?",
            (NODE,),
        ).fetchone()
        self.assertEqual(
            (row["traffic_rx_bytes"], row["traffic_tx_bytes"], row["traffic_last_raw_rx"]),
            (4 * gib + 100, 0, 5 * gib + 100),
        )
        self.assertEqual(self.buckets()[0]["quality_flags"], 0)
        # Single-direction burst from 512 B to 5 GiB followed by stale 512 B packet (TX unchanged).
        self.db.create_node(OTHER, "beta", "other")
        self.beat(0, 512, 50000, node=OTHER)
        self.beat(15, 5 * gib, 50000, node=OTHER)
        self.beat(23, 512, 50000, node=OTHER)
        self.beat(30, 5 * gib + 100, 50000, node=OTHER)
        row = self.conn.execute(
            "SELECT traffic_rx_bytes, traffic_tx_bytes, traffic_last_raw_rx FROM nodes WHERE id=?",
            (OTHER,),
        ).fetchone()
        self.assertEqual(
            (row["traffic_rx_bytes"], row["traffic_tx_bytes"], row["traffic_last_raw_rx"]),
            (5 * gib + 100 - 512, 0, 5 * gib + 100),
        )
        other_bucket, = [r for r in self.buckets() if r["node_id"] == OTHER]
        self.assertEqual(other_bucket["quality_flags"], 0)
        # Near-4GiB drop paired with non-wrap drop to 0 on the opposite direction must still be treated as stale.
        self.assertFalse(db._traffic_counter_reset(3840 * 1024 * 1024, 50000, 2 * 1024 * 1024, 0))
        self.assertFalse(db._traffic_counter_reset(50000, 3840 * 1024 * 1024, 0, 2 * 1024 * 1024))

    def test_real_counter_reset_and_wrap_still_discontinuity(self):
        self.beat(1, 100000, 200000)
        self.beat(16, 0, 0)
        self.assertEqual(self.baseline()[:3], (self.start + 16, 0, 0))
        self.assertTrue(self.buckets()[0]["quality_flags"] & db.DISCONTINUITY)
        self.db.create_node(OTHER, "beta", "other")
        self.beat(1, 200 * 1024 * 1024, 200 * 1024 * 1024, node=OTHER)
        self.beat(16, 512, 512, node=OTHER)
        other_bucket, = [r for r in self.buckets() if r["node_id"] == OTHER]
        self.assertTrue(other_bucket["quality_flags"] & db.DISCONTINUITY)

    def test_same_second_and_small_clock_rollback_keep_traffic(self):
        self.beat(10, 1000, 2000)
        self.beat(25, 1300, 2600, peak_rx=50, peak_tx=60)
        self.beat(25, 1600, 3200, peak_rx=70, peak_tx=80)
        self.assertEqual(self.baseline()[:3], (self.start + 25, 1600, 3200))
        bucket, = self.buckets()
        self.assertEqual((bucket["rx_bytes"], bucket["tx_bytes"], bucket["covered_sec"],
                          bucket["quality_flags"]), (600, 1200, 15, 0))
        self.assertEqual((bucket["peak_rx_bps"], bucket["peak_tx_bps"]), (70, 80))
        # Heartbeat replay guard rejects earlier wall-clock stamps, so exercise the DB layer directly.
        self.direct_beat(20, 1900, 3800, peak_rx=90, peak_tx=100)
        self.assertEqual(self.baseline()[:3], (self.start + 25, 1900, 3800))
        bucket, = self.buckets()
        self.assertEqual((bucket["rx_bytes"], bucket["tx_bytes"], bucket["covered_sec"],
                          bucket["quality_flags"]), (900, 1800, 15, 0))
        self.assertEqual((bucket["peak_rx_bps"], bucket["peak_tx_bps"]), (90, 100))
        self.direct_beat(40, 2500, 5000)
        self.assertEqual(self.baseline()[:3], (self.start + 40, 2500, 5000))
        bucket, = self.buckets()
        self.assertEqual((bucket["rx_bytes"], bucket["tx_bytes"], bucket["covered_sec"],
                          bucket["quality_flags"]), (1500, 3000, 30, 0))

    def test_large_clock_rollback_still_discontinuity(self):
        self.direct_beat(500, 1000, 2000)
        self.direct_beat(380, 1500, 3000)
        bucket, = self.buckets()
        self.assertEqual(bucket["bucket_ts"], self.start + 300)
        self.assertTrue(bucket["quality_flags"] & db.DISCONTINUITY)

    def test_five_minute_boundary_grace_and_timeout(self):
        self.beat(0, 0, 0)
        for t in list(range(15, 600, 15)) + [592]:
            self.beat(t, t * 10, t * 20)
        self.clock.return_value = self.start + 605
        tr = self.db.get_node(NODE)["traffic"]
        self.assertFalse(tr["today_incomplete"])
        self.clock.return_value = self.start + 665
        tr = self.db.get_node(NODE)["traffic"]
        self.assertTrue(tr["today_incomplete"])

    def test_first_bucket_gap_not_masked_by_boundary_grace(self):
        self.beat(50, 0, 0)
        for t in list(range(300, 600, 15)) + [592]:
            self.beat(t, t * 10, t * 20)
        self.clock.return_value = self.start + 605
        tr = self.db.get_node(NODE)["traffic"]
        self.assertTrue(tr["today_incomplete"])

    def test_disabled_nodes_excluded_from_incomplete_summary(self):
        self.db.create_node(OTHER, "beta", "other")
        self.db.update_node_meta(OTHER, enabled=False)
        data = self.db.traffic_today()
        by_id = {n["node_id"]: n for n in data["nodes"]}
        self.assertTrue(by_id[NODE]["incomplete"])
        self.assertTrue(by_id[OTHER]["incomplete"])
        self.assertEqual(data["summary"]["incomplete_nodes"], 1)
        with self.db.tx():
            for ts in range(0, 1200, 300):
                db._add_bucket(self.conn, NODE, self.start + ts, 100, 100, 300)
        data = self.db.traffic_today()
        by_id = {n["node_id"]: n for n in data["nodes"]}
        self.assertFalse(by_id[NODE]["incomplete"])
        self.assertTrue(by_id[OTHER]["incomplete"])
        self.assertEqual(data["summary"]["incomplete_nodes"], 0)

    def test_one_second_peak_and_old_agent_fallback(self):
        # Bucket 0 (0..300): sustained 200 B/s avg, 300 B/s 1s peak
        self.beat(0, 0, 0)
        for t in range(15, 301, 15):
            self.beat(t, t * 200, t * 180, peak_rx=300, peak_tx=250)
        # Bucket 1 (300..600): low 5m avg (~50 B/s), but a 1s burst of 20000/19000 B/s
        rx, tx = 60000, 54000
        for t in range(315, 601, 15):
            if t == 450:
                rx += 15000
                tx += 14000
                self.beat(t, rx, tx, peak_rx=20000, peak_tx=19000)
            else:
                self.beat(t, rx, tx, peak_rx=0, peak_tx=0)
        # Bucket 2 (600..900): old agent without net_*_peak_bps -> falls back to 15s delta/dt
        for t in range(615, 901, 15):
            if t == 750:
                rx += 75000  # 5000 B/s over 15s
                tx += 60000  # 4000 B/s over 15s
            self.beat(t, rx, tx)

        data = self.db.traffic_today()
        self.assertEqual(data["peaks"]["rx"]["bucket_ts"], self.start + 300)
        self.assertEqual(data["peaks"]["rx"]["bytes_per_sec"], 20000)
        self.assertEqual(data["peaks"]["tx"]["bucket_ts"], self.start + 300)
        self.assertEqual(data["peaks"]["tx"]["bytes_per_sec"], 19000)

        points = self.db.traffic_today(NODE)["points"]
        # Bucket 0: 5m avg = 200, peak = 300
        self.assertEqual(points[0]["rx_bytes_per_sec"], 200)
        self.assertEqual(points[0]["rx_peak_bps"], 300)
        # Bucket 1: 5m avg = 50, peak = 20000
        self.assertEqual(points[1]["rx_bytes_per_sec"], 50)
        self.assertEqual(points[1]["rx_peak_bps"], 20000)
        self.assertEqual(points[1]["tx_peak_bps"], 19000)
        # Bucket 2: old agent fallback -> 5m avg = 250, 15s peak = 5000 / 4000
        self.assertEqual(points[2]["rx_bytes_per_sec"], 250)
        self.assertEqual(points[2]["rx_peak_bps"], 5000)
        self.assertEqual(points[2]["tx_peak_bps"], 4000)

    def test_agent_one_second_peak_sampling_and_reset(self):
        import sys
        agent_dir = str(Path(__file__).resolve().parent.parent / "secwatch-agent")
        if agent_dir not in sys.path:
            sys.path.insert(0, agent_dir)
        import secwatch_agent

        with tempfile.TemporaryDirectory() as folder:
            cfg = secwatch_agent.AgentConfig(
                hub_url="https://example.com",
                token=secrets.token_hex(16),
                node_name="peak-node",
                state_dir=folder,
                net_iface="eth0",
            )
            agent = secwatch_agent.SecWatchAgent(cfg)
            self.addCleanup(agent.close)
            samples = iter([
                {"eth0": (1000, 2000)},         # t=0 (initial baseline)
                {"eth0": (1100, 2200)},         # t=1 (+100, +200)
                {"eth0": (21100, 19200)},       # t=2 (+20000, +17000) <- 1s burst
                {"eth0": (21200, 19300)},       # t=3 (+100, +100)
                {"eth0": (21300, 19400)},       # t=15 (heartbeat collect)
                {"eth0": (21400, 19500)},       # t=16 (+100, +100)
                {"eth0": (21500, 19600)},       # t=30 (next heartbeat collect, peak must be reset)
            ])
            with patch.object(secwatch_agent, "detect_primary_interface", return_value="eth0"), \
                 patch.object(secwatch_agent, "read_proc_net_dev", side_effect=lambda: next(samples)):
                m0 = agent._collect_net_metrics(0.0)
                self.assertEqual(m0["net_rx_peak_bps"], 0)
                agent._sample_net_peak(1.0)
                agent._sample_net_peak(2.0)
                agent._sample_net_peak(3.0)
                m1 = agent._collect_net_metrics(15.0)
                self.assertEqual(m1["net_rx_peak_bps"], 20000)
                self.assertEqual(m1["net_tx_peak_bps"], 17000)
                # Next window must reset and not carry over 20000/17000
                agent._sample_net_peak(16.0)
                m2 = agent._collect_net_metrics(30.0)
                self.assertEqual(m2["net_rx_peak_bps"], 100)
                self.assertEqual(m2["net_tx_peak_bps"], 100)


class TrafficHTTP(unittest.TestCase):
    def test_auth_privacy_readonly_and_errors(self):
        h = _HubTestHarness()
        self.addCleanup(h.close)
        database = h.runtime.db
        database.create_node(NODE, "alpha", "secret-hash")
        database.record_node_heartbeat(NODE, "", "192.0.2.86", dict(net_rx_bytes=1,
            net_tx_bytes=2, net_boot_id="secret-boot"), [], [], [])
        paths = ["/api/traffic/today", "/api/nodes/" + NODE + "/traffic/today"]
        for path in paths:
            self.assertEqual(h.request("GET", path)[0], 401)
        status, cookie, _ = h.login()
        self.assertEqual(status, 200)
        conn = database._conn
        changes = conn.total_changes
        for path in paths + ["/api/nodes", "/api/dashboard/summary"]:
            status, headers, data = h.request("GET", path, cookie=cookie)
            self.assertEqual(status, 200)
            self.assertEqual(headers["cache-control"], "no-store")
            if path in paths:
                for private in (b"192.0.2.86", b"token_hash", b"secret-hash", b"boot_id", b"secret-boot", b"traffic_sample"):
                    self.assertNotIn(private, data)
            else:
                self.assertIn("today_total_bytes", json.loads(data)["nodes"][0]["traffic"])
        for nid in (OTHER, "illegal", "node-ABCDEF00"):
            self.assertEqual(h.request("GET", "/api/nodes/"+nid+"/traffic/today", cookie=cookie)[0], 404)
        self.assertEqual(conn.total_changes, changes)
        with database.tx():
            conn.execute("UPDATE sessions SET via_recovery=1")
        for path in paths:
            self.assertEqual(h.request("GET", path, cookie=cookie)[0], 403)

    def test_daily_traffic_alert_threshold_once_per_day_and_rollback(self):
        with tempfile.TemporaryDirectory() as folder:
            database = db.Database(str(Path(folder) / "daily.db"))
            self.addCleanup(database.close)
            database.create_node(NODE, "tokyo", "hash-1")
            bounds = db.get_local_day_bounds()
            day1 = bounds["day_start_ts"] + 600
            day2 = bounds["next_day_start_ts"] + 600
            gib = 1024 ** 3
            # Huge finite or negative threshold safely ignored/falls back
            self.assertIsNone(database.check_daily_traffic_alert(NODE, 1e300, now_ts=day1))
            self.assertIsNone(database.check_daily_traffic_alert(NODE, -1, now_ts=day1))
            # Midnight-straddling heartbeat pushing yesterday over 100 GiB still alerts for yesterday
            midnight_node = "node-00000099"
            database.create_node(midnight_node, "midnight", "hash-99")
            y_end = bounds["day_start_ts"] - 10
            t_start = bounds["day_start_ts"] + 10
            database.record_node_heartbeat(midnight_node, "", "", dict(net_iface="eth0", net_boot_id="m1", net_rx_bytes=0, net_tx_bytes=0), [], [], [], now_ts=y_end - 30)
            database.record_node_heartbeat(midnight_node, "", "", dict(net_iface="eth0", net_boot_id="m1", net_rx_bytes=60 * gib, net_tx_bytes=40 * gib), [], [], [], now_ts=y_end)
            self.assertIsNone(database.check_daily_traffic_alert(midnight_node, 100, now_ts=y_end))
            database.record_node_heartbeat(midnight_node, "", "", dict(net_iface="eth0", net_boot_id="m1", net_rx_bytes=61 * gib, net_tx_bytes=41 * gib), [], [], [], now_ts=t_start)
            y_alert = database.check_daily_traffic_alert(midnight_node, 100, now_ts=t_start)
            self.assertIsNotNone(y_alert)
            self.assertNotEqual(y_alert["day_key"], bounds["day_key"])
            self.assertEqual(y_alert["total_bytes"], 101 * gib)
            # Disabled when threshold is 0
            database.record_node_heartbeat(NODE, "", "", dict(net_iface="eth0", net_boot_id="b1", net_rx_bytes=0, net_tx_bytes=0), [], [], [], now_ts=day1 - 30)
            database.record_node_heartbeat(NODE, "", "", dict(net_iface="eth0", net_boot_id="b1", net_rx_bytes=60 * gib, net_tx_bytes=40 * gib), [], [], [], now_ts=day1)
            self.assertIsNone(database.check_daily_traffic_alert(NODE, 0, now_ts=day1))
            # Exactly 100 GiB does NOT trigger (strictly greater than)
            self.assertIsNone(database.check_daily_traffic_alert(NODE, 100, now_ts=day1))
            # +1 byte triggers once and rolls back cleanly with outer transaction
            database.record_node_heartbeat(NODE, "", "", dict(net_iface="eth0", net_boot_id="b1", net_rx_bytes=60 * gib + 1, net_tx_bytes=40 * gib), [], [], [], now_ts=day1 + 15)
            with self.assertRaises(RuntimeError), database.tx():
                alert = database.check_daily_traffic_alert(NODE, 100, now_ts=day1 + 15)
                self.assertIsNotNone(alert)
                raise RuntimeError("rollback")
            # After rollback, still triggers on commit
            alert = database.check_daily_traffic_alert(NODE, 100, now_ts=day1 + 15)
            self.assertIsNotNone(alert)
            self.assertEqual(alert["day_key"], bounds["day_key"])
            self.assertEqual(alert["total_bytes"], 100 * gib + 1)
            self.assertEqual(alert["iface"], "eth0")
            # Same day does NOT trigger again
            self.assertIsNone(database.check_daily_traffic_alert(NODE, 100, now_ts=day1 + 30))
            # Next day resets and triggers again when > 100 GiB
            database.record_node_heartbeat(NODE, "", "", dict(net_iface="eth0", net_boot_id="b1", net_rx_bytes=60 * gib + 1, net_tx_bytes=40 * gib), [], [], [], now_ts=day2 - 30)
            database.record_node_heartbeat(NODE, "", "", dict(net_iface="eth0", net_boot_id="b1", net_rx_bytes=120 * gib, net_tx_bytes=81 * gib), [], [], [], now_ts=day2)
            next_alert = database.check_daily_traffic_alert(NODE, 100, now_ts=day2)
            self.assertIsNotNone(next_alert)
            self.assertNotEqual(next_alert["day_key"], alert["day_key"])

    def test_daily_traffic_alert_end_to_end_and_spoof_rejected(self):
        from hub.auth import sha256_hex
        from hub.notifier import Notifier
        from hub.rules import build_remediation_commands, event_presentation
        h = _HubTestHarness()
        self.addCleanup(h.close)
        token = secrets.token_urlsafe(32)
        h.runtime.db.create_node(NODE, "seoul", sha256_hex(token))
        auth = {"Authorization": f"Bearer {token}"}
        # Agent cannot spoof HUB_ONLY rule TRAF-702
        st, _, _ = h.request("POST", "/api/v2/ingest", {
            "batch_id": "spoof-1",
            "events": [{"event_uid": "e1", "rule_id": "TRAF-702", "severity": "high", "title": "fake", "summary": "fake"}],
        }, headers=auth)
        self.assertEqual(st, 400)
        # Seed baseline + cross 100 GiB threshold inside ingest at midday
        now = db.get_local_day_bounds()["day_start_ts"] + 3600
        gib = 1024 ** 3
        with patch("hub.db.time.time", return_value=now):
            h.runtime.db.record_node_heartbeat(
                NODE, "", "192.0.2.1",
                dict(net_iface="eth0", net_boot_id="b1", net_rx_bytes=0, net_tx_bytes=0),
                [], [], [], now_ts=now - 15,
            )
            st, _, _ = h.request("POST", "/api/v2/ingest", {
                "batch_id": "traf-1",
                "metrics": {"net_iface": "eth0", "net_boot_id": "b1", "net_rx_bytes": 60 * gib, "net_tx_bytes": 41 * gib},
                "events": [],
            }, headers=auth)
            self.assertEqual(st, 200)
            events, _ = h.runtime.db.query_events(rule_id="TRAF-702")
            self.assertEqual(len(events), 1)
            ev = events[0]
            self.assertEqual(ev["severity"], "high")
            self.assertIn("单日流量超限", ev["title"])
            pres = event_presentation(ev)
            self.assertIn("今日流量", " ".join(pres["action_steps"]))
            self.assertTrue(build_remediation_commands(ev))
            self.assertEqual(
                Notifier.cooldown_key(ev),
                (NODE, "TRAF-702", str(ev["raw"]["day_key"]), str(ev["raw"]["threshold_gb"])),
            )
            # Second ingest same day does not duplicate TRAF-702
            st, _, _ = h.request("POST", "/api/v2/ingest", {
                "batch_id": "traf-2",
                "metrics": {"net_iface": "eth0", "net_boot_id": "b1", "net_rx_bytes": 65 * gib, "net_tx_bytes": 42 * gib},
                "events": [],
            }, headers=auth)
            self.assertEqual(st, 200)
            self.assertEqual(len(h.runtime.db.query_events(rule_id="TRAF-702")[0]), 1)

    def test_cross_midnight_daily_alert_title_and_guidance_use_actual_day_key(self):
        from hub.auth import sha256_hex
        from hub.rules import event_presentation
        h = _HubTestHarness()
        self.addCleanup(h.close)
        token = secrets.token_urlsafe(32)
        h.runtime.db.create_node(NODE, "midnight", sha256_hex(token))
        auth = {"Authorization": f"Bearer {token}"}
        bounds = db.get_local_day_bounds()
        yesterday_key = db.get_local_day_bounds(bounds["day_start_ts"] - 1)["day_key"]
        y_end = bounds["day_start_ts"] - 10
        t_start = bounds["day_start_ts"] + 10
        gib = 1024 ** 3
        h.runtime.db.record_node_heartbeat(
            NODE, "", "192.0.2.1",
            dict(net_iface="eth0", net_boot_id="m1", net_rx_bytes=0, net_tx_bytes=0),
            [], [], [], now_ts=y_end - 30,
        )
        h.runtime.db.record_node_heartbeat(
            NODE, "", "192.0.2.1",
            dict(net_iface="eth0", net_boot_id="m1", net_rx_bytes=60 * gib, net_tx_bytes=40 * gib),
            [], [], [], now_ts=y_end,
        )
        with patch("hub.db.time.time", return_value=t_start):
            st, _, _ = h.request("POST", "/api/v2/ingest", {
                "batch_id": "traf-midnight",
                "metrics": {"net_iface": "eth0", "net_boot_id": "m1",
                            "net_rx_bytes": 61 * gib, "net_tx_bytes": 41 * gib},
                "events": [],
            }, headers=auth)
            self.assertEqual(st, 200)
            events, _ = h.runtime.db.query_events(rule_id="TRAF-702")
            self.assertEqual(len(events), 1)
            ev = events[0]
            self.assertEqual(ev["raw"]["day_key"], yesterday_key)
            self.assertIn(yesterday_key, ev["title"])
            self.assertNotIn("今日", ev["title"])
            pres = event_presentation(ev)
            self.assertIn(yesterday_key, pres["display_title"])
            self.assertNotIn("今日已用", pres["display_title"])
            steps = " ".join(pres["action_steps"])
            self.assertIn(yesterday_key, steps)
            self.assertNotIn("今日流量", steps)
            # Historical rows stored with the old hard-coded title are normalized on display.
            legacy = dict(ev, title=f"单日流量超限: midnight 今日已用 {ev['raw']['total_bytes'] / gib:.2f} GB")
            legacy_pres = event_presentation(legacy)
            self.assertIn(yesterday_key, legacy_pres["display_title"])
            self.assertNotIn("今日已用", legacy_pres["display_title"])

    def test_traffic_view_hash_sync_and_reload_restore(self):
        html_path = Path(__file__).resolve().parent.parent / "secwatch-hub" / "hub" / "static" / "index.html"
        html = html_path.read_text(encoding="utf-8")
        self.assertIn('function leaveTraffic(clearHash = true)', html)
        self.assertIn('if (location.hash !== "#traffic") history.pushState(null, "", "#traffic");', html)
        self.assertIn('history.replaceState(null, "", location.pathname + location.search);', html)
        self.assertIn('window.addEventListener("hashchange"', html)
        self.assertIn('if (location.hash === "#traffic") openTraffic();', html)
        self.assertEqual(html.count('if (state.trafficOpen) leaveTraffic(false);'), 2)
