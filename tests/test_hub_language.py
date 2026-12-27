"""Language initialization, authenticated HTTP views and translated errors."""

import ast
from contextlib import nullcontext
import gzip
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from test_security_hardening import FIXTURE_PASSWORD, _HubTestHarness
from hub import app, auth, collector_health, db, english, guests, i18n, rules

IP = "192.0.2.17"
EN = {"Accept-Language": "fr, zh-Hans;q=0.3, en-GB;q=0.8"}
SWITCH = "/api/settings/language"
HAN = r"[\u3400-\u9fff]"


class InitializationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = str(Path(temp.name) / "hub.db")
        self.db = db.Database(self.path)
        self.addCleanup(lambda: self.db.close())
        self.db.create_user("operator", auth.hash_password(FIXTURE_PASSWORD))

    def restart(self):
        self.db.close()
        self.db = db.Database(self.path)

    def login(self, name="operator", password=FIXTURE_PASSWORD, lang="en"):
        return auth.attempt_login(self.db, app.load_config(), username=name, password=password, ip=IP,
                                  user_agent="fixture", initial_language=lang)["ok"]

    def test_existing_hub(self):
        self.db.set_settings({"admin_login_seen": "1"})
        self.restart()
        self.assertEqual(self.db.ui_language(), "zh")
        self.assertTrue(self.login())
        self.assertEqual(self.db.ui_language(), "zh")

    def test_new_hub_commits_language_with_login(self):
        self.assertFalse(self.login(password="invalid"))
        self.assertNotIn("ui_lang", self.db.get_settings())
        with patch.object(self.db, "initialize_language", side_effect=RuntimeError("rollback")):
            with self.assertRaises(RuntimeError):
                self.login()
        self.assertNotIn("admin_login_seen", self.db.get_settings())
        self.assertTrue(self.login())
        self.assertEqual(self.db.ui_language(), "en")
        self.assertTrue(self.login(lang="zh"))
        self.assertEqual(self.db.ui_language(), "en")

    def test_restart_before_and_after_initialization(self):
        self.restart()
        self.assertNotIn("ui_lang", self.db.get_settings())
        self.assertTrue(self.login())
        self.restart()
        self.assertEqual(self.db.ui_language(), "en")

    def test_guest_first(self):
        guests.change(self.db, dict(action="create", username="viewer", hours=2), "operator", IP,
                      auth.hash_password(FIXTURE_PASSWORD))
        self.assertTrue(self.login("viewer", lang="zh"))
        self.restart()
        self.assertNotIn("ui_lang", self.db.get_settings())
        self.assertNotIn("admin_login_seen", self.db.get_settings())
        self.assertTrue(self.login())
        self.assertEqual(self.db.ui_language(), "en")


class ResponseTests(unittest.TestCase):
    def setUp(self):
        self.h = _HubTestHarness()
        self.addCleanup(self.h.close)
        self.runtime = self.h.runtime
        self.db = self.runtime.db

    def request(self, path, cookie="", data=None, headers=None, status=200):
        code, _, raw = self.h.request("GET" if data is None else "POST", path, data, cookie, headers)
        self.assertEqual(code, status, raw[:200])
        return json.loads(raw)

    def test_html_during_shutdown(self):
        with patch.object(self.db, "active", return_value=nullcontext(False)), patch.object(self.db, "ui_language") as read:
            status, _, body = self.h.request("GET", "/", headers=EN)
            read.assert_not_called()
        self.assertEqual(status, 200)
        self.assertIn(b'<html lang="zh-CN"', body)

    def test_index_etag_and_precompression(self):
        status, headers, raw = self.h.request("GET", "/", headers={"Accept-Encoding": "gzip"})
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-encoding"], "gzip")
        self.assertEqual(headers["cache-control"], "no-cache")
        self.assertEqual(headers["vary"], "Accept-Encoding, Accept-Language")
        zh_gz_etag = headers["etag"]
        self.assertRegex(zh_gz_etag, r'^"[0-9a-f]{16}"$')
        self.assertIn(b'<html lang="zh-CN"', gzip.decompress(raw))

        # Strong ETag and proxy-weakened W/ ETag both return 304 with empty body.
        for inm in (zh_gz_etag, f"W/{zh_gz_etag}", f'"other", W/{zh_gz_etag}', "*"):
            code, h304, body304 = self.h.request("GET", "/", headers={"Accept-Encoding": "gzip", "If-None-Match": inm})
            self.assertEqual(code, 304)
            self.assertEqual(body304, b"")
            self.assertEqual(h304["etag"], zh_gz_etag)
            self.assertEqual(h304["cache-control"], "no-cache")
            self.assertEqual(h304["vary"], "Accept-Encoding, Accept-Language")

        # Switching language or encoding changes the representation ETag and returns 200.
        code_en, h_en, raw_en = self.h.request("GET", "/", headers={**EN, "Accept-Encoding": "gzip", "If-None-Match": zh_gz_etag})
        self.assertEqual(code_en, 200)
        self.assertNotEqual(h_en["etag"], zh_gz_etag)
        self.assertIn(b'<html lang="en"', gzip.decompress(raw_en))

        code_raw, h_raw, raw_plain = self.h.request("GET", "/", headers={"Accept-Encoding": "identity", "If-None-Match": zh_gz_etag})
        self.assertEqual(code_raw, 200)
        self.assertNotEqual(h_raw["etag"], zh_gz_etag)
        self.assertNotIn("content-encoding", h_raw)
        self.assertIn(b'<html lang="zh-CN"', raw_plain)

    def test_negotiation_html_and_sse(self):
        for header, expected in [("fr", "zh"), ("en;q=0", "zh"), ("EN-US,zh", "en"),
                                 ("en;q=bad,zh", "zh"), ("zh;q=0.8,en;q=0.8", "zh")]:
            self.assertEqual(i18n.accept_language(header), expected)
        _, headers, raw = self.h.request("GET", "/", headers={**EN, "Accept-Encoding": "gzip"})
        self.assertEqual(headers["vary"], "Accept-Encoding, Accept-Language")
        self.assertEqual(headers["cache-control"], "no-cache")
        self.assertIn(b'<html lang="en"', gzip.decompress(raw))
        self.assertNotIn("ui_lang", self.db.get_settings())
        self.assertEqual(self.request("/api/auth/me", headers=EN, status=401)["error"],
                         "Authentication required or session expired.")
        self.assertRegex(self.request("/api/auth/me", headers={"X-SecWatch-Lang": "en"}, status=401)["error"], HAN)
        events = self.runtime.sse.subscribe()
        cookie = self.h.login(headers=EN)[1]
        login = json.loads(events.get_nowait().split("data: ")[1])
        self.assertEqual(login["rule_id"], "HUB-900")
        self.assertNotRegex(login["title"] + login["summary"], HAN)
        self.assertRegex(self.db.get_event(login["id"])["summary"], HAN)
        self.runtime.publish_event({"reconciled": 2}, False)
        self.assertIn("reconciled", events.get_nowait())
        for path in ("/api/dashboard/summary", "/api/auth/me"):
            self.assertEqual(self.request(path, cookie, headers={"X-SecWatch-Lang": "zh"})["lang"], "en")
        for value in (None, 1, "fr", "EN", [], {}):
            self.assertNotRegex(self.request(SWITCH, cookie, {"lang": value}, status=400)["error"], HAN)
        self.request(SWITCH, cookie, {"lang": "zh"}, {"X-SecWatch-CSRF": "0"}, status=403)
        self.request(SWITCH, data={"lang": "zh"}, status=401)
        self.assertEqual(self.db.ui_language(), "en")
        compact = self.runtime.sse.subscribe(compact=True)
        self.runtime.publish_event({**login, "title": "管理员登录", "summary": "管理员登录成功",
                                    "status": "open", "severity": "high"}, True)
        notice = json.loads(compact.get_nowait().split("data: ")[1])
        self.assertTrue(notice["notify"])
        self.assertNotRegex(notice["title"] + notice["summary"], HAN)
        events.get_nowait()
        self.assertEqual(self.request(SWITCH, cookie, {"lang": "zh"}), dict(ok=True, lang="zh"))
        self.assertEqual(events.get_nowait(), 'event: node_update\ndata: {"language": true}\n\n')
        self.assertIn(b'<html lang="zh-CN"', self.h.request("GET", "/", headers=EN)[2])
        self.assertEqual(self.request("/api/dashboard/summary", cookie, headers=EN)["lang"], "zh")
        with self.db.tx() as conn:
            conn.execute("UPDATE sessions SET via_recovery=1")
        denial = self.request(SWITCH, cookie, {"lang": "en"}, status=403)
        self.assertTrue(denial["recovery_rebind_required"])
        self.assertEqual(self.db.ui_language(), "zh")

    def test_guest_override_and_cached_summary(self):
        admin = self.h.login()[1]
        self.db.create_node("node-demo", "demo", "fixture")
        clients = [dict(service="port-443", ip=IP, port=443, connections=1)]
        with self.db.tx() as conn:
            conn.execute("UPDATE nodes SET status='online', service_clients_json=?", (json.dumps(clients),))
        password = self.request("/api/guests", admin, dict(action="create", username="viewer", hours=1))["generated_password"]
        guest = self.h.login("viewer", password)[1]
        for override, expected in (("en", "en"), ("bad", "zh"), ("zh", "zh"), ("en", "en")):
            headers = {"X-SecWatch-Lang": override, **EN}
            self.assertEqual(self.request("/api/auth/me", guest, headers=headers)["lang"], expected)
            summary = self.request("/api/dashboard/summary", guest, headers=headers)
            self.assertEqual(summary["lang"], expected)
            self.assertEqual(summary["active_service_visitors"][0]["service"], "Unknown service" if expected == "en" else "未知服务")
            self.assertEqual(self.db.ui_language(), "zh")
        self.assertNotRegex(self.request(SWITCH, guest, {"lang": "en"}, headers, 403)["error"], HAN)
        self.assertEqual(self.db.ui_language(), "zh")
        self.assertNotRegex(json.dumps(self.request("/api/rules", guest, headers=headers), ensure_ascii=False), HAN)
        self.assertEqual(self.request("/api/rules", admin)["rules"], rules.list_rules_dict())

    def test_event_views_clues_and_notes(self):
        admin = self.h.login(headers=EN)[1]
        self.db.create_node("node-demo", "demo", "fixture")
        now = int(time.time())
        def insert(rule, raw, src=IP):
            return self.db.insert_event(node_id="node-demo", node_name="demo", rule_id=rule, ts=now, severity="high",
                                        category=rules.RULE_CATALOG[rule].category, title="SSH 登录成功: demo",
                                        summary="用户 demo 通过 password 成功登录", src_ip=src, target="demo",
                                        count=1, status="open", whitelisted=0, raw=raw)
        ev = insert("SSH-102", {"method": "password"})
        for action in ("ban", "unban"):
            insert("FW-401", {"action": action})
        insert("AGENT-801", {"collector": "web"}, "")
        report = dict(status="failed", last_run_ts=now)
        with patch("time.time", return_value=now):
            self.db.record_health("node-demo", {"firewall": report, "web": report})
        path = f"/api/events/{ev['id']}"
        detail = self.request(path, admin)["event"]
        clues = detail["recent_clues"]
        self.assertEqual({item["name"] for item in clues["events"]}, {"Fail2ban ban", "Fail2ban unban"})
        self.assertEqual(clues["degraded"], ["firewall"])
        self.assertNotRegex(json.dumps(clues, ensure_ascii=False), HAN)
        self.assertEqual(detail["status_code"], "open")
        self.assertEqual(detail["summary"], ev["summary"])
        item, = self.request("/api/events?rule_id=SSH-102", admin)["events"]
        for key in ("status_code", "status_badge", "status_reason", "display_title", "display_summary"):
            self.assertEqual(item[key], detail[key])
            self.assertNotRegex(item[key], HAN)
        self.request(path + "/whitelist", admin, {})
        note = self.db.list_whitelist()[0]["note"]
        self.assertIn("allowlist", note)
        self.request(SWITCH, admin, {"lang": "zh"})
        self.assertEqual(self.request("/api/whitelist", admin)["rules"][0]["note"], note)
        self.assertEqual(self.request(path, admin)["event"]["recent_clues"]["degraded"], ["防火墙"])

    def test_error_responses(self):
        admin = self.h.login(headers=EN)[1]
        for path, data, status in (("/api/guests", {"action": "invalid"}, 400),
                                   ("/api/nodes", {}, 400), ("/api/auth/2fa/enable", {}, 409),
                                   ("/api/settings/notifications/test", {}, 400), ("/api/events/99999", None, 404)):
            with self.subTest(path=path):
                error = self.request(path, admin, data, status=status)["error"]
                self.assertNotRegex(error, HAN)
                self.assertNotEqual(error, "Request failed.")
        with patch.object(app, "make_qr_svg", side_effect=ValueError):
            self.assertNotRegex(self.request("/api/auth/2fa/setup", admin, {})["qr_hint"], HAN)


class TranslationTests(unittest.TestCase):
    def test_dictionaries_and_errors(self):
        self.assertEqual(set(english.RULES), set(rules.RULE_CATALOG))
        self.assertEqual(set(english.LOG_SOURCES), set(collector_health.LOG_SOURCES))
        self.assertEqual(set(english.COLLECTORS), set(collector_health.COLLECTORS))
        self.assertEqual([r["rule_id"] for r in i18n.catalog("zh")], [r["rule_id"] for r in i18n.catalog("en")])
        for mapping in (i18n.MESSAGES, i18n.ERRORS, i18n.COMMANDS, i18n.REASONS, english.RULES):
            for key, text in mapping.items():
                self.assertTrue(text, key)
                self.assertNotRegex(str(text), HAN, key)
        directory = Path(app.__file__).parent
        for module in ("app", "auth", "collector_health", "config", "guests", "notifier"):
            tree = ast.parse((directory / f"{module}.py").read_text())
            errors = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Dict):
                    errors.extend(value for key, value in zip(node.keys, node.values)
                                  if isinstance(key, ast.Constant) and key.value == "error")
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    if node.func.id == "failed":
                        errors.append(node.args[1])
                    if node.func.id == "ValueError" and node.args and module in ("collector_health", "guests", "config"):
                        if not (isinstance(node.args[0], ast.Constant) and node.args[0].value.startswith("SECWATCH_TRUSTED_PROXIES")):
                            errors.append(node.args[0])
            for error in errors:
                if isinstance(error, ast.Constant) and error.value:
                    self.assertIn(error.value, i18n.ERRORS, module)
                elif isinstance(error, ast.JoinedStr):
                    fields = {"retry_after": "1", "key": "notify_recovery"}
                    message = "".join(part.value if isinstance(part, ast.Constant) else fields[part.value.id]
                                      for part in error.values)
                    self.assertNotEqual(i18n.error_message(message, "en"), "Request failed.")
        self.assertIn("1 second.", i18n.error_message("验证失败次数过多，请在 1 秒后重试", "en"))
        self.assertIn("2 seconds.", i18n.error_message("登录失败次数过多，请在 2 秒后重试", "en"))
