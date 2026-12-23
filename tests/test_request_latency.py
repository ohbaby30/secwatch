"""Request pickup, short queueing under bursts, and the shared dashboard summary."""
from concurrent.futures import ThreadPoolExecutor
import http.client
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "secwatch-hub"))

from hub import app
from hub.config import HubConfig
from hub.db import Database


def config(path):
    return HubConfig(
        host="127.0.0.1", port=0, db_path=str(path), admin_user="admin", admin_pass="fixture-password",
        trust_proxy=False, secure_cookie=False, offline_seconds=90, retention_high_days=90,
        retention_medium_days=30, retention_info_days=7, geoip_enabled=False, geoip_endpoint="",
        telegram_bot_token="", telegram_chat_id="", webhook_url="", notify_cooldown_seconds=300)


class RequestPickupTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.server, self.runtime = app.create_server(config(Path(temp.name) / "hub.db"))
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.runtime.stop)

    def start(self, poll):
        thread = threading.Thread(target=self.server.serve_forever, args=(poll,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 10)
        self.addCleanup(self.server.shutdown)

    def connect(self):
        conn = socket.create_connection(("127.0.0.1", self.server.server_port), timeout=5)
        self.addCleanup(conn.close)
        return conn

    def status(self, path="/api/auth/me"):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        try:
            conn.request("GET", path)
            response = conn.getresponse()
            response.read()
            return response.status
        finally:
            conn.close()

    def test_late_header_does_not_wait_for_the_poll(self):
        self.start(1.0)
        conn = self.connect()
        time.sleep(0.05)  # The connection is accepted before its header arrives.
        start = time.monotonic()
        conn.sendall(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        self.assertIn(b" 200 ", conn.recv(4096))
        self.assertLess(time.monotonic() - start, 0.5)

    def test_partial_header_does_not_spin_the_loop(self):
        self.start(0.05)
        self.connect().sendall(b"GET /healthz HTTP/1.1\r\nHost:")
        time.sleep(0.1)
        with mock.patch.object(self.server, "service_actions", wraps=self.server.service_actions) as ticks:
            time.sleep(0.5)
        self.assertLess(ticks.call_count, 30)

    def test_burst_waits_for_a_parser_slot(self):
        self.start(0.05)
        with self.runtime.db._lock, ThreadPoolExecutor(24) as pool:
            # Every parser blocks on the database, as it does behind a slow query.
            cookie = f"{app.SESSION_COOKIE_NAME}=fixture"

            def call(_):
                conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
                try:
                    conn.request("GET", "/api/rules", headers={"Cookie": cookie})
                    return conn.getresponse().status
                finally:
                    conn.close()

            with mock.patch.object(app, "MAX_UNAUTHENTICATED", 64):
                replies = [pool.submit(call, i) for i in range(24)]
                deadline = time.monotonic() + 1.5
                while len(self.server._queued) < 24 - app.MAX_HEADER_PARSERS and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(len(self.server._queued), 24 - app.MAX_HEADER_PARSERS)
                self.runtime.db._lock.release()
                try:
                    statuses = [reply.result(timeout=10) for reply in replies]
                finally:
                    self.runtime.db._lock.acquire()
        self.assertEqual(statuses, [401] * 24)

    def test_queue_wait_is_bounded(self):
        with mock.patch.object(app, "REQUEST_QUEUE_SECONDS", 0.2), mock.patch.object(app, "MAX_HEADER_PARSERS", 0):
            self.start(0.05)
            start = time.monotonic()
            self.assertEqual(self.status(), 503)
            self.assertLess(time.monotonic() - start, 1.5)
            self.assertEqual(self.status("/healthz"), 200)
        with mock.patch.object(app, "MAX_QUEUED_REQUESTS", 0):
            self.assertEqual(self.status(), 503)


class SummaryCacheTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Database(str(Path(temp.name) / "hub.db"))
        self.addCleanup(self.db.close)
        self.db.create_node("node-00000001", "first", "hash")

    def test_repeat_views_share_a_result_but_not_the_object(self):
        with mock.patch.object(self.db, "_build_dashboard_summary", wraps=self.db._build_dashboard_summary) as build:
            first = self.db.get_dashboard_summary()
            first["nodes"][0].pop("metrics")
            first["kpi"]["total_nodes"] = 99
            second = self.db.get_dashboard_summary()
            self.assertEqual(build.call_count, 1)
            self.assertIn("metrics", second["nodes"][0])
            self.assertEqual(second["kpi"]["total_nodes"], 1)

    def test_views_with_different_visibility_never_share(self):
        with mock.patch.object(self.db, "_build_dashboard_summary", wraps=self.db._build_dashboard_summary) as build:
            for args, guest in ((("", False), False), (("", True), False), (("", True), True),
                                (("node-00000001", True), True)):
                self.db.get_dashboard_summary(*args, guest=guest)
            self.assertEqual(build.call_count, 4)

    def test_any_write_and_age_refresh_the_result(self):
        self.db.get_dashboard_summary()
        self.db.update_node_meta("node-00000001", name="renamed")
        self.assertEqual(self.db.get_dashboard_summary()["nodes"][0]["name"], "renamed")
        now = time.time()
        with mock.patch.object(self.db, "_build_dashboard_summary", wraps=self.db._build_dashboard_summary) as build, \
                mock.patch("hub.db.time.time", return_value=now + 60):
            self.db.get_dashboard_summary()
            self.assertEqual(build.call_count, 1)

    def test_rolled_back_changes_are_not_kept(self):
        with self.assertRaises(RuntimeError), self.db.tx() as conn:
            conn.execute("UPDATE nodes SET name = 'draft'")
            self.assertEqual(self.db.get_dashboard_summary()["nodes"][0]["name"], "draft")
            raise RuntimeError
        self.assertEqual(self.db.get_dashboard_summary()["nodes"][0]["name"], "first")


if __name__ == "__main__":
    unittest.main()
