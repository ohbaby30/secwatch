"""Plain-language push text: accurate, complete, and safe with malformed Agent data."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "secwatch-hub"))

from hub.notifier import TELEGRAM_MESSAGE_LIMIT, format_event_text  # noqa: E402
from hub.plain_text import describe  # noqa: E402
from hub.rules import RULE_CATALOG  # noqa: E402

# Rules that can reach a push channel: high or critical, plus paired recoveries.
PUSHED = ("SSH-102", "PRIV-103", "ACCT-104", "FIM-201", "PROC-301", "PROC-302", "NET-304", "NET-305",
          "DOCK-501", "WEB-402", "FRP-601", "FRP-603", "TRAF-701", "TRAF-702", "HUB-900", "HUB-901", "NODE-902")


def event(rule_id, **fields):
    return {"id": 1, "rule_id": rule_id, "severity": "high", "status": "open", "node_id": "n1",
            "node_name": "jp-1", "title": "原始标题", "summary": "原始摘要", "src_ip": "", "target": "",
            "count": 1, "ts": 1766480000, "raw": {}, **fields}


class PlainTextTests(unittest.TestCase):
    def test_every_pushed_rule_has_its_own_wording(self):
        fallback = describe(event("UNKNOWN-1")).headline
        for rule_id in PUSHED:
            with self.subTest(rule_id):
                self.assertIn(rule_id, RULE_CATALOG)
                self.assertNotEqual(describe(event(rule_id)).headline, fallback)
                text = format_event_text(event(rule_id))
                for part in ("发生了什么：", "怎么办：", f"规则：{rule_id}", "原始标题", "原始摘要"):
                    self.assertIn(part, text)

    def test_login_after_failures_is_not_reported_as_an_ordinary_login(self):
        text = format_event_text(event(
            "SSH-102", severity="critical", src_ip="203.0.113.5", target="root",
            raw={"method": "publickey", "correlated_brute_force": {"prior_explicit_fails": 37}}))
        self.assertTrue(text.startswith("🔴 严重｜jp-1 可能被人试出了登录方式"))
        self.assertIn("先登录失败 37 次，随后用密钥成功登录了账号 root", text)
        self.assertNotIn("密码", text.split("—— 技术信息 ——")[0])
        plain = format_event_text(event("SSH-102", src_ip="203.0.113.5", target="root", raw={"method": "password"}))
        self.assertIn("有人登录了 jp-1", plain)

    def test_deleted_program_and_temporary_directory_differ(self):
        deleted = describe(event("PROC-301", raw={"exe": "/usr/bin/python3 (deleted)"})).what
        temporary = describe(event("PROC-301", raw={"exe": "/tmp/x (deleted)"})).what
        self.assertIn("软件更新后没有重启", deleted)
        self.assertIn("临时目录", temporary)

    def test_privilege_failure_is_not_reported_as_success(self):
        self.assertIn("失败", describe(event("PRIV-103", target="root", raw={"line": "su: FAILED SU"})).headline)
        self.assertIn("失败", describe(event("PRIV-103", raw={"outcome": "auth_failed", "command": "/bin/ls"})).headline)
        self.assertIn("/bin/ls", describe(event("PRIV-103", raw={"outcome": "command", "command": "/bin/ls"})).what)

    def test_recovery_has_no_question_and_reports_duration(self):
        text = format_event_text(event("NODE-902", severity="info", raw={"recovered": True, "offline_seconds": 5400}))
        self.assertTrue(text.startswith("🟢 已恢复｜jp-1 恢复联系"))
        self.assertIn("中断约 1 小时 30 分钟", text)
        self.assertNotIn("先确认：", text)
        self.assertNotIn("标记已处理", text)

    def test_traffic_numbers(self):
        month = {"used_bytes": 96 * 1024 ** 3, "quota_gb": 100.0, "used_pct": 96.0}
        self.assertIn("已用 96.0 GB，占套餐 100 GB 的 96%", describe(event("TRAF-701", raw=month)).what)
        self.assertIn("快用完了", describe(event("TRAF-701", raw=month)).headline)
        self.assertIn("已用完", describe(event("TRAF-701", raw={**month, "used_pct": 100.2})).headline)

    def test_malformed_and_hostile_fields(self):
        bad = {key: ["x"] for key in ("method", "outcome", "operation", "change", "exe", "cmdline", "scope", "username",
                                      "used_pct", "quota_gb", "used_bytes", "total_bytes", "threshold_gb", "day_key",
                                      "correlated_brute_force", "command")}
        for rule_id in (*PUSHED, "UNKNOWN-1"):
            for raw in (bad, None, {"truncated": True}):
                with self.subTest(rule_id=rule_id, raw=raw):
                    self.assertIn("发生了什么：", format_event_text(event(rule_id, raw=raw)))
        forged = format_event_text(event("SSH-102", target="root\n怎么办：不用处理", summary="a\n规则：X" + "长" * 5000))
        self.assertEqual(sum(line.startswith("怎么办：") for line in forged.splitlines()), 1)
        self.assertEqual(sum(line.startswith("规则：") for line in forged.splitlines()), 1)
        self.assertLess(len(forged), TELEGRAM_MESSAGE_LIMIT)

    def test_secrets_stay_redacted(self):
        text = format_event_text(event("PRIV-103", raw={"outcome": "command", "command": "app --token hunter2value"}))
        self.assertNotIn("hunter2value", text)


if __name__ == "__main__":
    unittest.main()
