"""Offline release signature: signing tool, Hub endpoint and updater checks. Keys are generated per run."""

import contextlib
from dataclasses import replace
import http.client
import importlib.machinery
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "secwatch-hub"))

from hub import app, auth


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(module)
    return module


updater = load("signature_updater", ROOT / "secwatch-agent/secwatch-update")
signer = load("signature_signer", ROOT / "tools/sign-agent-release")

OLD = b'AGENT_VERSION = "4.0.0"\n'
NEW = b'AGENT_VERSION = "4.1.0"\n'
TOOL = b"new_updater = True\n"


class ReleaseGate(unittest.TestCase):
    def test_published_files_are_signed(self):
        """Fails until the maintainer runs tools/sign-agent-release on the final Agent files."""
        self.assertTrue(updater.RELEASE_KEYS, "RELEASE_KEYS is empty")
        for key in updater.RELEASE_KEYS:
            self.assertRegex(key, r"^(sk-)?ssh-ed25519(@openssh\.com)? [A-Za-z0-9+/=]+$")
        bundle = (ROOT / "secwatch-hub/hub/static/agent-release.json").read_bytes()
        self.assertEqual(updater.verify_signature(bundle), json.loads(signer.build_manifest(updater)))


class SignatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.keys = Path(tmp.name)
        for name in ("primary", "backup", "stranger"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(cls.keys / name)],
                           check=True)

    def public(self, name):
        return " ".join((self.keys / f"{name}.pub").read_text().split()[:2])

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.agent, self.tool = self.root / "agent", self.root / "static"
        self.agent.mkdir()
        self.tool.mkdir()
        self.enterContext(mock.patch.object(updater, "RELEASE_KEYS", (self.public("primary"), self.public("backup"))))
        self.enterContext(mock.patch.multiple(signer, ROOT=self.root, AGENT_DIR=self.agent, STATIC_DIR=self.tool,
                                              load_updater=lambda: updater))
        self.target = self.root / "installed.py"
        self.target.write_bytes(OLD)
        self.env = self.root / "agent.env"
        self.env.write_text("SECWATCH_HUB_URL=https://hub.example.invalid\nSECWATCH_TOKEN=fixture\n"
                            f"SECWATCH_STATE_DIR={self.root / 'state'}\n")
        self.publish()

    def publish(self, script=NEW, key="primary"):
        for folder in (self.agent, self.tool):
            (folder / "secwatch_agent.py").write_bytes(script)
            (folder / "secwatch-update").write_bytes(TOOL)
        self.sign("--key", str(self.keys / key))

    def sign(self, *args):
        with mock.patch.object(sys, "argv", ["sign-agent-release", *args]), \
                contextlib.redirect_stdout(io.StringIO()):
            signer.main()

    def hub(self, url, token, asset, *_args):
        name = {"script": "secwatch_agent.py", "updater": "secwatch-update", "release": "agent-release.json"}[asset]
        raw = (self.tool / name).read_bytes()
        return raw, updater._digest(raw)

    def update(self, **kwargs):
        kwargs.setdefault("target_path", str(self.target))
        with mock.patch.object(updater, "_download", self.hub):
            return updater.apply_update(env_path=str(self.env), restart_service=False, **kwargs)

    def assertRefused(self, pattern, **kwargs):
        before = self.target.read_bytes()
        with self.assertRaisesRegex(RuntimeError, pattern):
            self.update(**kwargs)
        self.assertEqual(self.target.read_bytes(), before)

    def test_signed_agent_and_updater_install_with_either_key(self):
        self.assertTrue(self.update()[0])
        self.assertEqual(self.target.read_bytes(), NEW)
        self.target.write_bytes(OLD)
        self.publish(key="backup")
        self.assertTrue(self.update()[0])
        tool = self.root / "updater"
        self.assertTrue(self.update(update_self=True, target_path=str(tool))[0])
        self.assertEqual(tool.read_bytes(), TOOL)

    def test_tampered_files_are_refused_even_with_a_matching_hub_digest(self):
        evil = NEW + b"evil = True\n"
        (self.tool / "secwatch_agent.py").write_bytes(evil)
        self.assertRefused("签名清单不一致")
        (self.tool / "secwatch-update").write_bytes(evil)
        self.assertRefused("签名清单不一致", update_self=True)
        # The signed updater must not be accepted in place of the Agent.
        (self.tool / "secwatch_agent.py").write_bytes(TOOL)
        self.assertRefused("签名清单不一致")

    def test_forged_manifest_signature_and_namespace_are_refused(self):
        path = self.tool / "agent-release.json"
        good = json.loads(path.read_text())

        def sign_as(key, namespace):
            manifest = self.root / "forged"
            manifest.write_text(good["manifest"])
            (self.root / "forged.sig").unlink(missing_ok=True)
            subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(self.keys / key), "-n", namespace,
                            str(manifest)], check=True, capture_output=True)
            return dict(good, signature=(self.root / "forged.sig").read_text())

        cases = {
            "edited": (dict(good, manifest=good["manifest"].replace("4.1.0", "9.9.9")), "签名验证失败"),
            "stranger": (sign_as("stranger", updater.SIGNATURE_NAMESPACE), "签名验证失败"),
            "namespace": (sign_as("primary", "git"), "签名验证失败"),
            "empty": (dict(good, signature=""), "签名验证失败"),
            "missing": ({"manifest": good["manifest"]}, "格式无效"),
            "list": ([], "格式无效"),
        }
        for name, (bundle, pattern) in cases.items():
            with self.subTest(name):
                path.write_text(json.dumps(bundle))
                self.assertRefused(pattern)

    def test_replayed_old_release_needs_an_explicit_flag(self):
        self.target.write_bytes(b'AGENT_VERSION = "4.10.0"\n')
        self.assertRefused("低于已安装")
        with mock.patch.object(updater, "TARGET_PATH", str(self.target)):
            self.assertRefused("低于已安装", update_self=True, target_path=str(self.root / "updater"))
        self.assertTrue(self.update(allow_downgrade=True)[0])

    def test_missing_requirements_fail_closed(self):
        with mock.patch.object(updater, "RELEASE_KEYS", ()):
            self.assertRefused("未内置签名公钥")
        with mock.patch.object(updater.shutil, "which", return_value=None):
            self.assertRefused("openssh-client")
        old = subprocess.CompletedProcess([], 1, b"", b"unknown option -- Y\nusage: ssh-keygen")
        with mock.patch.object(updater.subprocess, "run", return_value=old):
            self.assertRefused("OpenSSH 8.1")
        error = updater.urllib.error.HTTPError("https://hub.example.invalid", 404, "", {}, None)

        def without_release(url, token, asset, *args):
            if asset == "release":
                raise error
            return self.hub(url, token, asset)

        with mock.patch.object(updater, "_download", without_release), self.assertRaisesRegex(RuntimeError, "升级 Hub"):
            updater.apply_update(env_path=str(self.env), target_path=str(self.target), restart_service=False)
        self.assertEqual(self.target.read_bytes(), OLD)

    def test_current_version_needs_no_signature(self):
        self.target.write_bytes(NEW)
        (self.tool / "agent-release.json").unlink()
        self.assertFalse(self.update()[0])

    def test_signing_tool_rejects_untrusted_keys_stale_signatures_and_unsynced_files(self):
        release = self.tool / "agent-release.json"
        self.sign("--check")
        before = release.read_bytes()
        with self.assertRaisesRegex(RuntimeError, "签名验证失败"):
            self.sign("--key", str(self.keys / "stranger"))
        self.assertEqual(release.read_bytes(), before)
        (self.agent / "secwatch_agent.py").write_bytes(OLD)
        with self.assertRaisesRegex(SystemExit, "不一致"):
            self.sign("--check")
        (self.tool / "secwatch_agent.py").write_bytes(OLD)
        with self.assertRaisesRegex(SystemExit, "重新签名"):
            self.sign("--check")

    def test_hub_serves_the_release_to_nodes_only(self):
        config = replace(app.load_config(), host="127.0.0.1", port=0, db_path=str(self.root / "hub.db"),
                         admin_user="admin", admin_pass="fixture-strong-pass", geoip_enabled=False,
                         telegram_bot_token="", telegram_chat_id="", webhook_url="")
        httpd, runtime = app.create_server(config)
        self.addCleanup(runtime.stop)
        self.addCleanup(httpd.server_close)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.shutdown)
        runtime.db.create_node("node-1", "node-1", auth.sha256_hex("fixture"))

        def get(headers):
            conn = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5)
            try:
                conn.request("GET", "/api/v1/agent/release", headers=headers)
                response = conn.getresponse()
                return response.status, response.read()
            finally:
                conn.close()

        path = self.tool / "agent-release.json"
        with mock.patch.object(app, "STATIC_RELEASE_PATH", str(path)):
            self.assertEqual(get({})[0], 401)
            self.assertEqual(get({"Authorization": "Bearer fixture"}), (200, path.read_bytes()))
            path.unlink()
            self.assertEqual(get({"Authorization": "Bearer fixture"})[0], 404)


if __name__ == "__main__":
    unittest.main()
