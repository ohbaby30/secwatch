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


if __name__ == "__main__":
    unittest.main()
