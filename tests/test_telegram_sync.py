"""Review state stays aligned between the dashboard and delivered Telegram messages."""

from dataclasses import replace
from itertools import count
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "secwatch-hub"))

from hub import app, notifier  # noqa: E402

TOKEN = "123456:fixture-token-for-unit-tests"
CHAT = "4242"
DAY = 86400


class SyncCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        config = replace(
            app.load_config(), db_path=str(Path(temp.name) / "hub.db"), admin_user="admin",
            admin_pass="fixture-strong-pass", geoip_enabled=False, telegram_bot_token=TOKEN,
            telegram_chat_id=CHAT, webhook_url="", notify_cooldown_seconds=300, telegram_interactive=True,
            retention_high_days=30,
        )
        self.runtime = app.HubRuntime(config)
        self.addCleanup(self.runtime.stop)
        self.db = self.runtime.db
        self.notifier = self.runtime.notifier
        self.posts = []
        self.edit_result = (True, "{}")
        ids = count(100)

        def poster(url, payload):
            method = url.rsplit("/", 1)[1]
            self.posts.append((method, payload))
            if method == "sendMessage":
                return True, json.dumps({"ok": True, "result": {"message_id": next(ids)}})
            return self.edit_result

        self.notifier.poster = poster
        for name in ("TELEGRAM_PRIVATE_INTERVAL", "TELEGRAM_GROUP_INTERVAL"):
            patcher = mock.patch.object(notifier, name, 0)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.bot = self.runtime.telegram_bot
        self.bot.api_caller = mock.Mock(return_value={"ok": True, "result": True})
        self.queries = count(1)

    def alert(self, **fields):
        event = dict(node_id="n1", node_name="jp-1", rule_id="SSH-102", ts=int(time.time()), severity="high",
                     category="ssh", title="登录", summary="来源登录", src_ip="8.8.8.8", target="", count=1,
                     status="open", whitelisted=0, raw={})
        with self.db.tx(immediate=True):
            stored = self.db.insert_event(**{**event, **fields})
            self.notifier.stage(stored)
        return stored["id"]

    def drain(self):
        """Run the dispatcher until idle and return the edits it made."""
        start = len(self.posts)
        self.notifier.request_sync()
        for _ in range(50):
            if not (self.notifier.dispatch_one("telegram") or self.notifier.sync_one()):
                break
        else:
            self.fail("dispatcher did not become idle")
        return [payload for method, payload in self.posts[start:] if method == "editMessageText"]

    def press(self, action, event_id, message_id=100, suffix="", text="原文"):
        self.bot._handle_update({"callback_query": {
            "id": f"q{next(self.queries)}", "data": f"ev:{action}:{event_id}{suffix}", "from": {"id": 7},
            "message": {"chat": {"id": int(CHAT), "type": "private"}, "message_id": message_id, "text": text},
        }}, TOKEN, CHAT)
        edits = [c.args[2] for c in self.bot.api_caller.call_args_list if c.args[1] == "editMessageText"]
        return edits[-1] if edits else None

    def status(self, event_id):
        return self.db.get_event(event_id)["status"]


class DashboardToTelegram(SyncCase):
    def test_review_and_reopen_edit_the_message(self):
        event_id = self.alert()
        self.assertEqual(self.drain(), [])
        for status, note in (("resolved", "状态 · 已处理"), ("ignored", "状态 · 已忽略")):
            self.db.update_event_status(event_id, status)
            edit, = self.drain()
            self.assertEqual((edit["message_id"], edit["reply_markup"]), (100, {"inline_keyboard": []}))
            self.assertTrue(edit["text"].endswith(note))
            self.assertEqual(edit["link_preview_options"], {"is_disabled": True})
            self.assertEqual(self.drain(), [])
        self.db.update_event_status(event_id, "open")
        edit, = self.drain()
        self.assertNotIn("状态 ·", edit["text"])
        self.assertIn(f"ev:resolve:{event_id}", json.dumps(edit["reply_markup"]))

    def test_batch_and_whitelist_are_covered(self):
        ids = [self.alert(src_ip=f"8.8.8.{n}") for n in range(3)]
        self.drain()
        self.db.batch_update_event_status(ids[:2], "resolved")
        self.db.whitelist_event_source(ids[2])
        self.assertEqual(sorted(e["message_id"] for e in self.drain()), [100, 101, 102])

    def test_new_alert_is_sent_before_pending_edits(self):
        first = self.alert()
        self.drain()
        self.db.update_event_status(first, "resolved")
        self.alert(src_ip="9.9.9.9")
        self.posts.clear()
        self.drain()
        self.assertEqual([method for method, _ in self.posts], ["sendMessage", "editMessageText"])

    def test_failed_edit_is_retried_and_deleted_message_is_dropped(self):
        event_id = self.alert()
        self.drain()
        self.db.update_event_status(event_id, "resolved")
        self.edit_result = (False, "HTTP 502")
        self.assertEqual(len(self.drain()), 1)
        self.assertEqual(self.drain(), [])  # Backing off.
        self.db._conn.execute("UPDATE telegram_messages SET due_at=0")
        self.db._conn.commit()
        self.edit_result = (False, "HTTP 400")
        self.assertEqual(len(self.drain()), 1)
        self.db._conn.execute("UPDATE telegram_messages SET due_at=0")
        self.db._conn.commit()
        self.assertEqual(self.drain(), [])

    def test_automatic_recovery_is_not_called_reviewed(self):
        event_id = self.alert(rule_id="RES-711", src_ip="", target="disk")
        self.drain()
        self.db.close_state_event(event_id)
        edit, = self.drain()
        self.assertTrue(edit["text"].endswith("状态 · 已恢复"))

    def test_other_recipient_is_not_edited(self):
        event_id = self.alert()
        self.drain()
        self.db.set_settings({"telegram_chat_id": "9999"})
        self.db.update_event_status(event_id, "resolved")
        self.assertEqual(self.drain(), [])

    def test_unsaved_reference_does_not_resend_alert(self):
        self.alert()
        with mock.patch.object(self.db, "record_telegram_message", side_effect=RuntimeError("disk")):
            self.drain()
        self.drain()
        self.assertEqual([method for method, _ in self.posts], ["sendMessage"])

    def test_telegram_reply_body_is_returned_and_optional(self):
        response = mock.MagicMock(status=200)
        response.__enter__.return_value = response
        with mock.patch.object(notifier.urllib.request, "build_opener") as build:
            build.return_value.open.return_value = response
            response.read.return_value = b'{"ok":true}'
            self.assertEqual(notifier.default_http_post("https://api.telegram.org/x", {}, channel="telegram"),
                             (True, '{"ok":true}'))
            response.read.side_effect = TimeoutError
            self.assertTrue(notifier.default_http_post("https://api.telegram.org/x", {}, channel="telegram")[0])


class TelegramToDashboard(SyncCase):
    def test_suppressed_duplicates_are_offered_and_handled_together(self):
        ids = [self.alert() for _ in range(3)]
        other = self.alert(src_ip="9.9.9.9")
        self.drain()
        edit = self.press("resolve", ids[0])
        self.assertIn("另有 2 条同类告警待处理", edit["text"])
        button, = edit["reply_markup"]["inline_keyboard"][0]
        self.assertEqual(button["callback_data"], f"ev:resolve_all:{ids[0]}:{ids[2]}")
        self.assertEqual([self.status(i) for i in ids], ["resolved", "open", "open"])
        self.assertEqual(self.drain(), [])  # The button survives reconciliation.

        later = self.alert()
        updates = self.runtime.sse.subscribe()
        edit = self.press("resolve_all", ids[0], suffix=f":{ids[2]}", text=edit["text"])
        self.assertTrue(edit["text"].endswith("\n\nTelegram · 已处理，另有 2 条同类一并处理"))
        self.assertEqual(edit["text"].count("Telegram · "), 1)
        self.assertEqual(edit["reply_markup"], {"inline_keyboard": []})
        self.assertEqual([self.status(i) for i in ids + [other, later]],
                         ["resolved", "resolved", "resolved", "open", "open"])
        self.assertIn('"updated": 2', updates.get_nowait().replace('":', '": ').replace("  ", " "))

    def test_ignore_all_and_stale_bulk_button(self):
        ids = [self.alert() for _ in range(2)]
        self.drain()
        self.press("ignore", ids[0])
        self.db.update_event_status(ids[0], "open")
        self.press("ignore_all", ids[0], suffix=f":{ids[1]}")
        self.assertEqual(self.status(ids[1]), "open")
        self.press("ignore", ids[0])
        self.press("ignore_all", ids[0], suffix=f":{ids[1]}")
        self.assertEqual(self.status(ids[1]), "ignored")

    def test_group_permission_covers_bulk_buttons(self):
        ids = [self.alert() for _ in range(2)]
        self.db.update_event_status(ids[0], "resolved")
        self.bot._handle_update({"callback_query": {
            "id": "g1", "data": f"ev:resolve_all:{ids[0]}:{ids[1]}", "from": {"id": 7},
            "message": {"chat": {"id": int(CHAT), "type": "group"}, "message_id": 100, "text": "x"},
        }}, TOKEN, CHAT)
        self.assertEqual(self.status(ids[1]), "open")

    def test_failed_telegram_edit_is_repaired_by_dispatcher(self):
        event_id = self.alert()
        self.drain()
        self.bot.api_caller.side_effect = lambda token, method, payload, timeout: (
            {"ok": True, "result": True} if method == "answerCallbackQuery" else {"ok": False})
        self.press("resolve", event_id)
        edit, = self.drain()
        self.assertTrue(edit["text"].endswith("状态 · 已处理"))

    def test_old_message_becomes_syncable_after_a_click(self):
        event_id = self.alert()
        self.press("resolve", event_id, message_id=55)
        self.drain()
        self.db.update_event_status(event_id, "open")
        self.assertIn(55, [edit["message_id"] for edit in self.drain()])


class Backlog(SyncCase):
    def add_old(self, total, **fields):
        ids = [self.db.insert_event(**{**dict(
            node_id="n1", node_name="jp-1", rule_id="SSH-102", ts=int(time.time()), severity="high", category="ssh",
            title="t", summary="s", src_ip="8.8.8.8", target="", count=1, status="open", whitelisted=0, raw={},
        ), **fields})["id"] for _ in range(total)]
        with self.db.tx() as conn:
            conn.executemany("UPDATE events SET created_at=? WHERE id=?",
                             [(int(time.time()) - 31 * DAY, i) for i in ids])
        return ids

    def test_reminder_is_weekly_and_retries_after_failure(self):
        self.add_old(app.BACKLOG_ALERTS - 1)
        self.assertIsNone(self.runtime.backlog())
        self.assertFalse(self.runtime.check_backlog_once())
        self.add_old(1)
        self.assertEqual(self.runtime.backlog(), {"stale": 100, "days": 30, "db_mb": 0})
        with mock.patch.object(self.notifier, "poster", return_value=(False, "HTTP 502")):
            self.assertFalse(self.runtime.check_backlog_once())
        self.assertTrue(self.runtime.check_backlog_once())
        self.assertIn("100 条高危告警超过 30 天未处理", self.posts[-1][1]["text"])
        self.assertEqual(self.posts[-1][1]["link_preview_options"], {"is_disabled": True})
        self.assertFalse(self.runtime.check_backlog_once())
        self.db.set_settings({"backlog_notified_at": str(int(time.time()) - 8 * DAY)})
        self.assertTrue(self.runtime.check_backlog_once())

    def test_database_size_alone_is_reported(self):
        with mock.patch.object(app, "BACKLOG_DB_BYTES", 1024):
            self.assertEqual(self.runtime.backlog()["stale"], 0)
            self.assertTrue(self.runtime.check_backlog_once())
        self.assertIn("SECWATCH_RETENTION_", self.posts[-1][1]["text"])

    def test_bulk_review_skips_recent_and_ongoing_then_retention_deletes(self):
        old = self.add_old(3)
        ongoing, = self.add_old(1, rule_id="RES-711", src_ip="", target="disk")
        with self.db.tx() as conn:
            conn.execute("UPDATE events SET presence_state='active' WHERE id=?", (ongoing,))
        recent = self.alert()
        self.assertEqual(self.db.resolve_stale_events(int(time.time()) - 30 * DAY), 3)
        self.assertEqual((self.status(ongoing), self.status(recent)), ("open", "open"))
        self.db.record_telegram_message("d", 1, old[0])
        self.db.record_telegram_message("d", 2, recent)
        self.db.cleanup_expired(high_days=30, medium_days=14, info_days=7)
        self.assertIsNone(self.db.get_event(old[0]))
        rows = self.db._conn.execute("SELECT message_id FROM telegram_messages").fetchall()
        self.assertEqual([row[0] for row in rows], [2])


if __name__ == "__main__":
    unittest.main()
