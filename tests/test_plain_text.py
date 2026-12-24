"""Push text: concise, accurate, and safe with malformed Agent data."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "secwatch-hub"))

from hub.notifier import TELEGRAM_MESSAGE_LIMIT, format_event_text  # noqa: E402
from hub.plain_text import describe  # noqa: E402
from hub.rules import RULE_CATALOG, event_presentation  # noqa: E402

# Rules that can reach a push channel: high or critical, plus paired recoveries.
PUSHED = ("SSH-102", "PRIV-103", "ACCT-104", "FIM-201", "PROC-301", "PROC-302", "NET-304", "NET-305",
          "DOCK-501", "WEB-402", "FRP-601", "FRP-603", "TRAF-701", "TRAF-702", "HUB-900", "HUB-901", "NODE-902",
          "AGENT-802", "AGENT-803", "RES-711", "RES-712", "RES-713", "RES-714", "RES-715", "DOCK-502")


def event(rule_id, **fields):
    return {"id": 1, "rule_id": rule_id, "severity": "high", "status": "open", "node_id": "n1",
            "node_name": "jp-1", "title": "原始标题", "summary": "原始摘要", "src_ip": "", "target": "",
            "count": 1, "ts": 1766480000, "raw": {}, **fields}


class PlainTextTests(unittest.TestCase):
    def test_every_pushed_rule_has_its_own_wording(self):
        fallback = describe(event("UNKNOWN-1")).headline
        self.assertEqual(fallback, "原始标题")
        for rule_id in PUSHED:
            with self.subTest(rule_id):
                self.assertIn(rule_id, RULE_CATALOG)
                self.assertNotEqual(describe(event(rule_id)).headline, fallback)
                text = format_event_text(event(rule_id))
                body = text.split("\n\n—— 技术信息 ——")[0]
                self.assertLessEqual(len(body.splitlines()), 3)
                self.assertLessEqual(len(body), 90)
                for part in ("服务器：jp-1", f"规则：{rule_id}", "原始标题", "原始摘要"):
                    self.assertIn(part, text)

    def test_login_after_failures_is_not_reported_as_an_ordinary_login(self):
        text = format_event_text(event(
            "SSH-102", severity="critical", src_ip="203.0.113.5", target="root",
            raw={"method": "publickey", "correlated_brute_force": {"prior_explicit_fails": 37}}))
        self.assertTrue(text.startswith("🔴 疑似 SSH 爆破成功 · jp-1\n"))
        self.assertIn("同一 IP 失败 37 次后登录成功，账号 root，公钥认证。", text)
        plain = format_event_text(event("SSH-102", src_ip="203.0.113.5", target="root", raw={"method": "password"}))
        self.assertTrue(plain.startswith("🟠 SSH 登录成功 · jp-1\n账号 root，密码认证。\n"))

    def test_deleted_program_and_temporary_directory_differ(self):
        deleted = describe(event("PROC-301", raw={"exe": "/usr/bin/python3 (deleted)"})).action
        temporary = describe(event("PROC-301", raw={"exe": "/tmp/x (deleted)"})).what
        self.assertIn("软件更新后未重启", deleted)
        self.assertIn("临时目录", temporary)

    def test_privilege_failure_is_not_reported_as_success(self):
        self.assertIn("失败", describe(event("PRIV-103", target="root", raw={"line": "su: FAILED SU"})).headline)
        self.assertIn("失败", describe(event("PRIV-103", raw={"outcome": "auth_failed", "command": "/bin/ls"})).headline)
        self.assertIn("/bin/ls", describe(event("PRIV-103", raw={"outcome": "command", "command": "/bin/ls"})).what)
        failed = event("PRIV-103", target="bob", raw={"su_target": "root", "outcome": "auth_failed"})
        self.assertEqual(describe(failed)[:2], ("su 切换失败", "账号 bob 尝试切换到 root，认证失败。"))
        self.assertEqual(event_presentation(failed)["display_summary"], "bob 使用 su 切换到 root 账号时认证失败。")
        switched = event("PRIV-103", target="bob", raw={"su_target": "root", "outcome": "su"})
        self.assertEqual(describe(switched)[:2], ("su 切换账号", "账号 bob 切换到 root。"))

    def test_recovery_reports_duration(self):
        text = format_event_text(event("NODE-902", severity="info", raw={"recovered": True, "offline_seconds": 5400}))
        self.assertTrue(text.startswith("🟢 节点已恢复 · jp-1\n"))
        self.assertIn("中断约 1 小时 30 分钟", text)

    def test_traffic_numbers(self):
        month = {"used_bytes": 96 * 1024 ** 3, "quota_gb": 100.0, "used_pct": 96.0}
        self.assertIn("本期已用 96.0 GB / 100 GB（96%）", describe(event("TRAF-701", raw=month)).what)
        self.assertIn("配额预警", describe(event("TRAF-701", raw=month)).headline)
        self.assertIn("已用尽", describe(event("TRAF-701", raw={**month, "used_pct": 100.2})).headline)

    def test_malformed_and_hostile_fields(self):
        bad = {key: ["x"] for key in ("method", "outcome", "operation", "change", "exe", "cmdline", "scope", "username",
                                      "used_pct", "quota_gb", "used_bytes", "total_bytes", "threshold_gb", "day_key",
                                      "correlated_brute_force", "command")}
        for rule_id in (*PUSHED, "UNKNOWN-1"):
            for raw in (bad, None, {"truncated": True}):
                with self.subTest(rule_id=rule_id, raw=raw):
                    self.assertIn("—— 技术信息 ——", format_event_text(event(rule_id, raw=raw)))
        forged = format_event_text(event("SSH-102", target="root\n服务器：伪造", summary="a\n规则：X" + "长" * 5000))
        self.assertEqual(sum(line.startswith("服务器：") for line in forged.splitlines()), 1)
        self.assertEqual(sum(line.startswith("规则：") for line in forged.splitlines()), 1)
        self.assertLess(len(forged), TELEGRAM_MESSAGE_LIMIT)

    def test_secrets_stay_redacted(self):
        text = format_event_text(event("PRIV-103", raw={"outcome": "command", "command": "app --token hunter2value"}))
        self.assertNotIn("hunter2value", text)


if __name__ == "__main__":
    unittest.main()
