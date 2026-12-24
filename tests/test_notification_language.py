"""Outbox and Telegram language tests with a fake transport and isolated data."""

import json
from unittest.mock import patch

from test_event_language import event, HAN
from test_telegram_sync import SyncCase, TOKEN, CHAT
from hub import notifier


class NotificationLanguageTests(SyncCase):
    def setUp(self):
        super().setUp()
        self.db.set_settings({"webhook_url": "https://example.invalid/alerts"})

    def switch(self, lang):
        before = self.notifier.get_effective_settings(include_version=True)
        self.db.set_settings({"ui_lang": lang})
        after = self.notifier.get_effective_settings(include_version=True)
        self.assertEqual(before, after)
        for channel in ("telegram", "webhook"):
            self.assertEqual(self.notifier._destination(before, channel), self.notifier._destination(after, channel))

    def stage(self, rule="SSH-102", **fields):
        return self.runtime.store_hub_event(**event(rule, **fields))

    def assert_english(self, payload):
        text = payload.get("text", "")
        visible = "\n".join(line for line in text.splitlines() if not line.startswith("Original record: "))
        self.assertNotRegex(visible, HAN)
        self.assertNotRegex(json.dumps(payload.get("reply_markup"), ensure_ascii=False), HAN)

    def test_pending_retry_and_cooldown(self):
        stored = self.stage()
        self.assertEqual(self.notifier.language(), "zh")
        self.switch("en")
        self.assertTrue(self.notifier.dispatch_one("telegram"))
        self.assert_english(self.posts[-1][1])
        attempts = []
        def fail(url, payload):
            attempts.append(payload)
            return False, "HTTP 502"
        with patch.object(self.notifier, "poster", fail):
            self.assertTrue(self.notifier.dispatch_one("webhook"))
        first, = attempts
        self.assert_english(first)
        self.assertEqual(first["lang"], "en")
        self.assertEqual(first["event"]["status_badge"], "Open")
        self.assertNotRegex(first["event"]["status_reason"], HAN)
        for key in ("title", "summary", "raw"):
            self.assertEqual(first["event"][key], stored[key])
        self.switch("zh")
        self.stage()
        with self.db.tx() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM notification_outbox").fetchone()[0], 2)
            conn.execute("UPDATE notification_outbox SET due_at=0 WHERE state='pending'")
        self.assertTrue(self.notifier.dispatch_one("webhook"))
        retry = self.posts[-1][1]
        self.assertEqual(retry["lang"], "zh")
        self.assertIn("SSH 登录成功", retry["text"])
        self.assertEqual(retry["event"]["status_reason"], stored["status_reason"])
        self.assertEqual(retry["event"]["status_badge"], "待审核")
        self.assertFalse(self.notifier.dispatch_one("telegram"))
        self.assertFalse(self.notifier.dispatch_one("webhook"))

    def test_rate_limit_rebuilds_payload(self):
        calls = []
        def rate_limited(url, payload):
            calls.append(payload)
            if len(calls) == 1:
                self.switch("en")
                raise notifier.RateLimited(0)
            return True, "{}"
        self.stage()
        with patch.object(self.notifier, "poster", rate_limited):
            self.assertTrue(self.notifier.dispatch_one("telegram"))
        self.assertEqual(len(calls), 2)
        self.assertIn("SSH 登录成功", calls[0]["text"])
        self.assert_english(calls[1])

    def test_recovery_only_for_delivered_channel(self):
        source = self.stage("AGENT-802")
        self.assertTrue(self.notifier.dispatch_one("telegram"))
        self.switch("en")
        self.db.close_state_event(source["id"])
        self.stage("AGENT-802", title="监控采集已恢复", summary="防火墙日志", status="resolved",
                   severity="info", raw=dict(recovered=True, source_event_id=source["id"]))
        self.assertTrue(self.notifier.dispatch_one("telegram"))
        self.assert_english(self.posts[-1][1])
        self.assertIn("Collection restored", self.posts[-1][1]["text"])
        self.assertNotIn("reply_markup", self.posts[-1][1])
        self.assertTrue(self.notifier.dispatch_one("webhook"))
        self.assertFalse(self.notifier.dispatch_one("webhook"))
        self.assertEqual([method for method, _ in self.posts], ["sendMessage", "sendMessage"])

    def test_switch_only_edits_on_review(self):
        ev = self.stage()
        self.drain()
        self.switch("en")
        self.assertEqual(self.drain(), [])
        self.db.update_event_status(ev["id"], "resolved")
        edit, = self.drain()
        self.assert_english(edit)
        self.assertTrue(edit["text"].endswith("Status · Resolved"))
        self.switch("zh")
        self.assertEqual(self.drain(), [])
        self.db.update_event_status(ev["id"], "open")
        edit, = self.drain()
        self.assertIn("SSH 登录成功", edit["text"])
        self.assertIn("标记已处理", str(edit["reply_markup"]))

    def test_test_delivery_and_backlog(self):
        self.switch("en")
        self.assertTrue(self.notifier.send_test()["ok"])
        self.assertEqual(len(self.posts), 2)
        for _, payload in self.posts:
            self.assertNotRegex(payload["text"], HAN)
            self.assertIn("Test notification", payload["text"])
        for stale, days in ((0, 1), (1, 1), (20, 30)):
            self.db.set_settings({"backlog_notified_at": "0"})
            with patch.object(self.runtime, "backlog", return_value=dict(stale=stale, days=days, db_mb=100)):
                self.assertTrue(self.runtime.check_backlog_once())
                self.assert_english(self.posts[-1][1])
                if days == 30:
                    self.assertIn("30 days", self.posts[-1][1]["text"])

    def test_button_rerenders_before_language_initialization(self):
        self.assertFalse(self.db.ui_language())
        alert = self.alert(src_ip="192.0.2.17")
        edit = self.press("resolve", alert, text="旧消息")
        self.assertNotIn("旧消息", edit["text"])
        self.assertIn("SSH 登录成功", edit["text"])

    def test_commands_and_callbacks(self):
        self.switch("en")
        self.db.create_node("node-demo", "demo", "fixture")
        def command(text):
            self.bot._handle_update({"message": {"chat": {"id": int(CHAT)}, "text": text}}, TOKEN, CHAT)
        for text in ("/start", "/help", "/status", "/pending"):
            command(text)
        self.assertEqual(self.bot.api_caller.call_count, 4)
        alerts = [self.stage()["id"] for _ in range(6)]
        command("/pending")
        self.assertEqual(self.bot.api_caller.call_count, 10)
        first = alerts[0]
        for action in ("cmd", "invalid", "wl_ok", "wl_ask", "wl_cancel", "wl_ask", "wl_ok"):
            self.press(action, first, text="此前的中文消息")
        self.assertIn("allowlist", self.db.list_whitelist()[0]["note"])
        self.press("resolve", first)
        self.press("cmd", 99999)
        self.press("wl_ask", self.stage("HUB-900")["id"])
        self.press("cmd", self.stage("HUB-901")["id"])
        self.press("ignore_all", first, suffix=f":{alerts[-1]}")
        self.assertTrue(all(self.status(i) == "ignored" for i in alerts))
        for call in self.bot.api_caller.call_args_list:
            payload = call.args[2]
            self.assert_english(payload)
            self.assertNotIn("此前的中文消息", payload.get("text", ""))
        self.assertIn("Read-only diagnostic commands", str(self.bot.api_caller.call_args_list))
        self.assertIn("Confirmation expired", str(self.bot.api_caller.call_args_list))

    def test_language_changed_during_callback_acknowledgement(self):
        self.switch("zh")
        def acknowledge(token, method, payload, timeout):
            if method == "answerCallbackQuery":
                self.switch("en")
            return {"ok": True, "result": True}
        self.bot.api_caller.side_effect = acknowledge
        edit = self.press("ignore", self.stage()["id"], text="旧消息")
        self.assert_english(edit)
        self.assertTrue(edit["text"].endswith("Telegram · Ignored"))

    def test_button_edits_rerender_in_both_directions(self):
        first, last = self.stage()["id"], self.stage()["id"]
        self.drain()
        self.switch("en")
        edit = self.press("resolve", first, text="旧消息\n\nTelegram · 已忽略")
        self.assert_english(edit)
        self.assertIn("Successful SSH login", edit["text"])
        self.assertIn("1 related alert still open", edit["text"])
        self.switch("zh")
        bulk = self.press("resolve_all", first, suffix=f":{last}", text=edit["text"])
        self.assertIn("SSH 登录成功", bulk["text"])
        self.assertNotIn("Successful SSH login", bulk["text"])
        self.assertTrue(bulk["text"].endswith("已处理，另有 1 条同类一并处理"))
