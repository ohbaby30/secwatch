"""RHEL-family paths and log formats. The log samples were captured on Rocky Linux 9.9 and 10.3."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "secwatch-agent"), str(ROOT / "secwatch-hub")]
from hub import rules
import secwatch_agent as agent


class UpgradedProgramTest(unittest.TestCase):
    def scan(self, exe, *, replaced):
        real_exists = os.path.exists
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "42").mkdir()
            (Path(tmp) / "42/cmdline").write_bytes(b"program\0")
            os.symlink(exe + " (deleted)", Path(tmp) / "42/exe")
            with patch.object(agent.os.path, "exists", lambda p: replaced if p == exe else real_exists(p)):
                return [e["rule_id"] for e in agent.scan_proc_anomalies(tmp)]

    def test_replaced_libexec_program_is_a_package_upgrade(self):
        sshd = "/usr/libexec/openssh/sshd-session"
        self.assertEqual(self.scan(sshd, replaced=True), [])
        self.assertEqual(self.scan(sshd, replaced=False), ["PROC-301"])
        for path in ("/tmp/usr/libexec/x", "/usr/libexec-x/y", "/opt/usr/libexec/x"):
            self.assertEqual(self.scan(path, replaced=True), ["PROC-301"], path)


class RhelLogTest(unittest.TestCase):
    def test_firewalld_rejects(self):
        def blocked(prefix):
            line = prefix + "IN=eth0 OUT= SRC=192.0.2.7 DST=192.0.2.8 PROTO=TCP SPT=40000 DPT=3306 SYN"
            return [e["src_ip"] for e in agent.parse_firewall_lines([line] * 5)]

        for prefix in ("filter_IN_public_REJECT: ", "filter_IN_my-zone_DROP: ", "FINAL_REJECT: "):
            self.assertEqual(blocked(prefix), ["192.0.2.7"], prefix)
        for prefix in ("STATE_INVALID_DROP: ", "rpfilter_DROP: ", "filter_FWD_public_REJECT: "):
            self.assertEqual(blocked(prefix), [], prefix)

    def test_password_change_by_root_names_the_account(self):
        event, = agent.parse_ssh_auth_lines(["passwd[9]: password for 'bob' changed by 'root'"])
        self.assertEqual((event["rule_id"], event["target"]), ("ACCT-104", "bob"))

    def test_secure_log_is_the_fallback(self):
        line = ("Dec 24 10:00:54 host sshd-session[200]: "
                "Accepted publickey for bob from 192.0.2.7 port 34666 ssh2: ED25519 SHA256:x")
        for present, expected in (
            ({"/var/log/secure"}, "/var/log/secure"),
            ({"/var/log/secure", "/var/log/auth.log"}, "/var/log/auth.log"),
            (set(), "/var/log/auth.log"),
        ):
            read = []

            def fake_read(path, *_args, **_kwargs):
                read.append(path)
                return [line], True

            with patch.object(agent.shutil, "which", return_value=None), \
                 patch.object(agent.os.path, "exists", present.__contains__), \
                 patch.object(agent, "read_incremental_lines", fake_read):
                gap, login = agent.collect_ssh_auth(SimpleNamespace(data={}), 50, issues=[])
            self.assertEqual(read, [expected])
            self.assertEqual(gap["target"], expected)
            self.assertEqual((login["rule_id"], login["raw"]["batch_source"]), ("SSH-102", expected))
            self.assertEqual(rules.gap_source(gap, gap["raw"]), ("SSH", expected))

    def test_su_in_the_secure_log(self):
        failure = ("su[5]: pam_unix(su-l:auth): authentication failure; logname= uid=1000 euid=0 "
                   "tty= ruser=bob rhost=  user=root")
        opened = "su[5]: pam_unix(su:session): session opened for user {}(uid=0) by {}(uid={})"

        def parse(line, source="/var/log/secure"):
            return [(e["rule_id"], e["severity"], e["raw"]["outcome"], e["target"], e["raw"]["su_target"])
                    for e in agent.parse_ssh_auth_lines([line], batch_source=source)]

        self.assertEqual(parse(failure), [("PRIV-103", "high", "auth_failed", "bob", "root")])
        self.assertEqual(parse(opened.format("root", "carol", 1002)), [("PRIV-103", "high", "su", "carol", "root")])
        with patch.object(agent.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="carol")):
            self.assertEqual(parse(opened.format("bob", "", 1002)), [("PRIV-103", "medium", "su", "carol", "bob")])
        with patch.object(agent.pwd, "getpwuid", side_effect=KeyError):
            self.assertEqual(parse(opened.format("root", "", 1002)), [("PRIV-103", "high", "su", "uid=1002", "root")])
        self.assertEqual(parse(opened.format("bob", "root", 0)), [])
        # Elsewhere su's own line is in the same source, so the PAM lines would repeat it.
        for source in ("journald", "/var/log/auth.log"):
            self.assertEqual(parse(failure, source), [])

    def test_sudo_failure_in_both_sources_counts_once(self):
        message = ("sudo[5]: pam_unix(sudo:auth): authentication failure; logname= uid=1000 euid=0 "
                   "tty= ruser=bob rhost=  user=bob")
        for first, second in (("journald", "/var/log/secure"), ("/var/log/secure", "journald")):
            stats, dedup, now = {}, {}, 1_700_000_000
            counts = [len(agent.parse_ssh_auth_lines(
                [message], now=now, batch_source=source, sudo_fail_state=stats, sudo_dedup_state=dedup,
                line_meta=[(now, "c" if source == "journald" else "")],
            )) for source in (first, second)]
            self.assertEqual(counts, [1, 0], first)

    def test_dated_rotation_keeps_the_unread_tail(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "secure"
            log.write_text("old\n")
            state = SimpleNamespace(data={})
            agent.read_incremental_lines(str(log), state, 50)
            with log.open("a") as fh:
                fh.write("tail\n")
            (Path(tmp) / "secure-20261217").write_text("older\n")
            log.rename(Path(tmp) / "secure-20261224")
            log.write_text("new\n")
            self.assertEqual(agent.read_incremental_lines(str(log), state, 50), (["tail", "new"], False))


class RhelCrontabTest(unittest.TestCase):
    def test_user_crontabs_are_watched(self):
        self.assertIn("/var/spool/cron/*", agent.DEFAULT_FIM_PATTERNS)
        with tempfile.TemporaryDirectory() as tmp:
            spool = Path(tmp).resolve()
            (spool / "crontabs").mkdir()  # Debian keeps a directory here, which is not a finding.
            state, issues = SimpleNamespace(data={"fim_initialized": True}), []
            (spool / "root").write_text("existing")
            self.assertEqual(agent.collect_fim(state, [f"{spool}/*"], issues=issues), [])
            (spool / "bob").write_text("* * * * * x")
            event, = agent.collect_fim(state, [f"{spool}/*"], issues=issues)
            self.assertEqual((event["target"], event["raw"]["change"]), (str(spool / "bob"), "created"))
            self.assertEqual(issues, [])


if __name__ == "__main__":
    unittest.main()
