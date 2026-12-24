"""IP geolocation follows the display language, including addresses cached before an upgrade."""

import json
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest import mock

from test_event_language import event, HAN
from test_telegram_sync import SyncCase
from test_security_hardening import FIXTURE_PASSWORD, _HubTestHarness
from hub import auth, geoip, guests, i18n
from hub.db import Database

IP = "198.51.100.7"
NAMES = {"en": ("Hungary", "Budapest"), "zh": ("匈牙利", "布达佩斯")}


class GeoLanguageTests(SyncCase):
    def setUp(self):
        super().setUp()
        self.urls = []
        config = self.runtime.config.__class__(**{**self.runtime.config.__dict__, "geoip_enabled": True,
                                                  "geoip_endpoint": "https://geo.example.invalid/{ip}?lang=zh-CN&v=1"})
        self.worker = self.runtime.geoip = geoip.GeoIPWorker(self.db, config, fetcher=self.fetch)
        self.enterContext(mock.patch.object(geoip, "is_private_or_special_ip", return_value=False))

    def fetch(self, url):
        self.urls.append(url)
        country, city = NAMES["en" if "lang=en" in url else "zh"]
        return dict(success=True, country_code="HU", country=country, city=city, connection=dict(asn=1, isp="Demo ISP"))

    def drain(self):
        while not self.worker._q.empty():
            ip, node = self.worker._q.get_nowait()
            self.worker.resolve_one(ip)
            self.worker._finish(ip, node)

    def names(self, lang):
        geo = i18n.localize_geo({k: self.db.get_geoip(IP)[k] for k in (
            "country_code", "country_name", "city", "country_en", "city_en", "asn", "org", "is_private")}, lang)
        self.assertNotIn("country_en", geo)
        return geo["country_name"], geo["city"]

    def test_cached_chinese_is_hidden_then_replaced(self):
        self.db.upsert_geoip(IP, country_code="HU", country_name="匈牙利", city="布达佩斯", org="Demo ISP")
        self.worker.enqueue(IP)
        self.assertTrue(self.worker._q.empty())
        self.assertEqual(self.names("en"), ("", ""))
        self.db.set_settings({"ui_lang": "en"})
        self.worker.enqueue(IP)
        self.worker.enqueue(IP)
        self.drain()
        self.assertEqual(self.urls, [f"https://geo.example.invalid/{IP}?lang=en&v=1"])
        self.assertEqual(self.names("en"), NAMES["en"])
        self.assertEqual(self.names("zh"), NAMES["zh"])
        for lang in ("en", "zh"):
            self.db.set_settings({"ui_lang": lang})
            self.worker.enqueue(IP)
        self.assertTrue(self.worker._q.empty())

    def test_english_first_then_chinese(self):
        self.db.set_settings({"ui_lang": "en"})
        self.worker.enqueue(IP)
        self.drain()
        self.assertEqual(self.names("zh"), NAMES["en"])
        self.db.set_settings({"ui_lang": "zh"})
        self.worker.enqueue(IP)
        self.drain()
        self.assertEqual(self.names("zh"), NAMES["zh"])
        self.assertEqual(self.names("en"), NAMES["en"])

    def test_changed_country_discards_other_language(self):
        self.db.upsert_geoip(IP, country_code="DE", country_name="德国", city="柏林")
        self.db.upsert_geoip(IP, country_code="HU", country_name="Hungary", city="Budapest", lang="en")
        self.assertEqual(self.names("zh"), NAMES["en"])

    def test_unusable_results_are_not_queried_repeatedly(self):
        self.db.upsert_geoip(IP, country_name="匈牙利", city="布达佩斯")
        for reply, expected in ((dict(country="匈牙利", city="布达佩斯"), NAMES["zh"]), (dict(), ("", ""))):
            self.worker.fetcher = lambda url: self.urls.append(url) or dict(reply, success=True)
            for lang in ("en", "zh"):
                self.db.set_settings({"ui_lang": lang})
                self.worker.enqueue(IP)
                self.drain()
                queried = len(self.urls)
                self.worker.enqueue(IP)
                self.drain()
                self.assertEqual(len(self.urls), queried)
            self.assertEqual(self.names("en"), ("", ""))
            self.assertEqual(self.names("zh"), expected)
            with self.db.tx() as conn:
                conn.execute("DELETE FROM geoip_cache")

    def test_english_and_private_rows_need_no_lookup(self):
        for row in (dict(country_code="BG", country_name="Bulgaria", city="Sofia"),
                    dict(country_code="LAN", country_name="内网 / 保留地址", is_private=True)):
            geo = {**dict(city="", country_en="", city_en="", is_private=False), **row}
            self.assertFalse(i18n.geo_missing(geo, "en"))
            self.assertNotRegex(json.dumps(i18n.localize_geo(geo, "en"), ensure_ascii=False), HAN)
        self.assertIsNone(i18n.localize_geo(None, "en"))

    def test_webhook_and_live_stream(self):
        self.db.upsert_geoip(IP, country_code="HU", country_name="匈牙利", city="布达佩斯")
        self.db.set_settings({"ui_lang": "en", "webhook_url": "https://example.invalid/alerts"})
        stored = self.runtime.store_hub_event(**event("SSH-102", src_ip=IP))
        self.assertTrue(self.notifier.dispatch_one("webhook"))
        payload = self.posts[-1][1]
        for geo in (payload["event"]["geo"], i18n.broadcast(stored, "en")["geo"]):
            self.assertEqual(geo["country_code"], "HU")
            self.assertNotIn("country_en", geo)
            self.assertNotRegex(json.dumps(geo, ensure_ascii=False), HAN)
        self.assertNotRegex(payload["text"], HAN)


class GeoHttpTests(unittest.TestCase):
    def setUp(self):
        self.hub = _HubTestHarness()
        self.addCleanup(self.hub.close)
        db, now = self.hub.runtime.db, int(time.time())
        db.create_node("node-00000001", "demo", auth.sha256_hex("fixture"))
        db.record_node_heartbeat("node-00000001", "linux", "192.0.2.1", {}, [], [],
                                 [dict(service="xray", port=443, ip=IP, connections=1)], now_ts=now)
        self.event = db.insert_event(**event("SSH-101", node_id="node-00000001", ts=now, src_ip=IP, whitelisted=0))
        for ip in (IP, "127.0.0.1"):
            db.upsert_geoip(ip, country_code="HU", country_name="匈牙利", city="布达佩斯", asn="示例", org="示例")
        guests.change(db, dict(action="create", username="viewer", hours=1, note=""), "admin", "192.0.2.1",
                      auth.hash_password(FIXTURE_PASSWORD))

    def geo(self, cookie, headers=None, history=False):
        def get(path):
            status, _, body = self.hub.request("GET", path, cookie=cookie, headers=headers)
            self.assertEqual(status, 200)
            return json.loads(body)
        summary, event_id = get("/api/dashboard/summary"), get("/api/events")["events"][0]["id"]
        found = [summary["top_ips"][0], summary["active_service_visitors"][0]["geo"],
                 get("/api/events")["events"][0]["geo"], get(f"/api/events/{event_id}")["event"]["geo"]]
        if history:
            found.append(get("/api/auth/login-history")["history"][0]["geo"])
        for item in found:
            self.assertNotIn("country_en", item)
        return [(item["country_name"], item["city"], item["org"], item["asn"]) for item in found]

    def test_responses_and_guest_lookups(self):
        with mock.patch.object(self.hub.runtime.geoip, "enqueue") as enqueue:
            admin, guest = self.hub.login()[1], self.hub.login("viewer")[1]
            self.hub.runtime.db.set_settings({"ui_lang": "zh"})
            enqueue.reset_mock()
            self.assertEqual(self.geo(guest, {"X-SecWatch-Lang": "en"}), [("", "", "", "")] * 4)
            self.assertEqual({row[0] for row in self.geo(admin, history=True)}, {"匈牙利"})
            enqueue.assert_not_called()
            self.hub.runtime.db.set_settings({"ui_lang": "en"})
            self.geo(guest)
            enqueue.assert_not_called()
            self.assertEqual(self.geo(admin, history=True), [("", "", "", "")] * 5)
            self.assertIn(mock.call(IP, node_id="display"), enqueue.call_args_list)


class GeoMigrationTests(unittest.TestCase):
    def test_existing_cache_gains_english_columns(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "hub.db")
            with sqlite3.connect(path) as conn:
                conn.execute("""CREATE TABLE geoip_cache (ip TEXT PRIMARY KEY, country_code TEXT NOT NULL DEFAULT '',
                    country_name TEXT NOT NULL DEFAULT '', city TEXT NOT NULL DEFAULT '', asn TEXT NOT NULL DEFAULT '',
                    org TEXT NOT NULL DEFAULT '', is_private INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL)""")
                conn.execute("INSERT INTO geoip_cache VALUES (?, 'HU', '匈牙利', '布达佩斯', '', '', 0, ?)", (IP, int(time.time())))
            conn.close()
            for _ in range(2):
                store = Database(path)
                row = store.get_geoip(IP)
                store.close()
                self.assertEqual((row["country_name"], row["country_en"], row["city_en"]), ("匈牙利", "", ""))


if __name__ == "__main__":
    unittest.main()
