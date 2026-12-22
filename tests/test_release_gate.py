"""In-repo CI release gate tests for SecWatch (sanitized, zero private config)."""

import ast
from dataclasses import replace
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
HUB_DIR = REPO_ROOT / "secwatch-hub"
AGENT_DIR = REPO_ROOT / "secwatch-agent"

if str(HUB_DIR) not in sys.path:
    sys.path.insert(0, str(HUB_DIR))
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

import secwatch_agent as agent
from hub import app, auth, db, redaction, rules


class ReleaseGateTests(unittest.TestCase):
    def test_syntax_static_parity_and_redaction_parity(self):
        # 1. Agent Python 3.8 AST compatibility
        agent_src = (AGENT_DIR / "secwatch_agent.py").read_text(encoding="utf-8")
        ast.parse(agent_src, feature_version=(3, 8))

        # 2. All Hub modules compile cleanly
        for py_file in sorted((HUB_DIR / "hub").glob("*.py")):
            compile(py_file.read_text(encoding="utf-8"), str(py_file), "exec")

        # 3. Updater Python syntax & installer bash -n syntax
        compile((AGENT_DIR / "secwatch-update").read_text(encoding="utf-8"), "secwatch-update", "exec")
        bash = subprocess.run(["bash", "-n", str(AGENT_DIR / "install-agent.sh")],
                              capture_output=True, text=True, timeout=10)
        self.assertEqual(bash.returncode, 0, bash.stderr)

        # 4. Inline JS syntax in index.html when node is installed
        node_bin = shutil.which("node")
        if node_bin:
            html = (HUB_DIR / "hub" / "static" / "index.html").read_text(encoding="utf-8")
            js = html.split("<script>", 1)[1].rsplit("</script>", 1)[0]
            proc = subprocess.run([node_bin, "-e", 'new (require("node:vm").Script)(require("node:fs").readFileSync(0, "utf8"));'],
                                  input=js, capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stderr)

        # 5. Four hosted Agent files match byte-for-byte with executable updater bit
        for name in ("secwatch_agent.py", "install-agent.sh", "secwatch-agent.service.tmpl", "secwatch-update"):
            src_path = AGENT_DIR / name
            dst_path = HUB_DIR / "hub" / "static" / name
            self.assertEqual(src_path.read_bytes(), dst_path.read_bytes(), f"Mismatch: {name}")
            src_mode = stat.S_IMODE(src_path.stat().st_mode)
            dst_mode = stat.S_IMODE(dst_path.stat().st_mode)
            self.assertEqual(src_mode, dst_mode, f"Mode mismatch: {name}")
            if name == "secwatch-update":
                self.assertTrue(src_mode & 0o111, "secwatch-update must be executable")

        # 6. Agent & Hub redaction block stays byte-identical
        hub_redaction = (HUB_DIR / "hub" / "redaction.py").read_text(encoding="utf-8")
        shared = hub_redaction.split("# Shared with the standalone Agent.", 1)[1].strip()
        self.assertIn(shared, agent_src)

    def test_d1_d2_d3_d4_d5_and_at09_core_regression(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = replace(
                app.load_config(),
                host="127.0.0.1", port=0, db_path=os.path.join(tmp, "hub.db"),
                admin_user="admin", admin_pass="fixture-strong-pass",
                geoip_enabled=False, telegram_bot_token="", telegram_chat_id="",
                webhook_url="https://fixture.invalid/hook",
            )
            httpd, runtime = app.create_server(cfg)
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                node_id = "node-00000001"
                token = "fixture-agent-token"
                runtime.db.create_node(node_id, "node-1", auth.sha256_hex(token))

                def call(method, path, body=None, bearer=token):
                    conn = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5)
                    try:
                        headers = {"Authorization": f"Bearer {bearer}"}
                        raw = b""
                        if body is not None:
                            raw = json.dumps(body).encode("utf-8")
                            headers["Content-Type"] = "application/json"
                        conn.request(method, path, body=raw, headers=headers)
                        resp = conn.getresponse()
                        return resp.status, json.loads(resp.read().decode("utf-8"))
                    finally:
                        conn.close()

                now = int(time.time())
                # D1 idempotent /api/v2/ingest + D4 outbox in same tx + observed IP priority
                ev = {
                    "event_uid": "uid-1",
                    "rule_id": "PROC-301",
                    "target": "/tmp/evil",
                    "count": 4,
                    "raw": {"cmdline": "tool --secret-key PRIVATE"},
                }
                payload = {
                    "batch_id": "b1",
                    "host_ip": "198.51.100.99",
                    "events": [ev, ev],
                    "active_findings": {"PROC-301": ["/tmp/evil"]},
                    "collector_health": {
                        "proc": {"status": "ok", "last_run_ts": now, "last_ok_ts": now, "interval": 30},
                    },
                }
                code, ack = call("POST", "/api/v2/ingest", payload)
                self.assertEqual((code, ack["batch_id"], ack["ingested"]), (200, "b1", 2))
                self.assertEqual(runtime.db.get_node(node_id)["ip"], "127.0.0.1")

                rows, total = runtime.db.query_events(node_id=node_id)
                self.assertEqual(total, 1)
                self.assertNotIn("PRIVATE", json.dumps(rows[0]))
                with runtime.db.tx() as cx:
                    self.assertEqual(cx.execute("SELECT COUNT(*) FROM notification_outbox").fetchone()[0], 1)

                # D5: summary counts distinct event rows (1), not cumulative count (4)
                summary = runtime.db.get_dashboard_summary(node_id=node_id)
                self.assertEqual(summary["kpi"]["attacks_24h"], 1)
                runtime.db.insert_event(
                    node_id=node_id, node_name="node-1", rule_id="SSH-101", ts=now,
                    severity="medium", category="ssh", title="brute", summary="s",
                    src_ip="203.0.113.10", target="ssh", count=9, status="open", whitelisted=0, raw={},
                )
                self.assertEqual(runtime.db.get_dashboard_summary(node_id=node_id)["kpi"]["attacks_24h"], 2)

                # AT-09 atomic event whitelist
                ssh_ev = runtime.db.query_events(node_id=node_id, rule_id="SSH-101")[0][0]
                outcome, updated_ev, rule = runtime.db.whitelist_event_source(ssh_ev["id"], note="gate")
                self.assertEqual((outcome, updated_ev["status"], rule["rule_id"]), ("ok", "ignored", "SSH-101"))
                self.assertEqual(runtime.db.whitelist_event_source(ssh_ev["id"])[0], "already_handled")

                # SVC-501 remediation commands are read-only only
                cmds = rules.build_remediation_commands({"rule_id": "SVC-501", "category": "service", "src_ip": "1.1.1.1"})
                self.assertTrue(cmds)
                self.assertFalse(any("ufw" in c["command"] or "iptables" in c["command"] for c in cmds))
            finally:
                httpd.shutdown()
                httpd.server_close()
                runtime.stop()

    def test_legacy_db_migration_preserves_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "legacy.db")
            cx = sqlite3.connect(path)
            cx.execute("""CREATE TABLE events(
                id INTEGER PRIMARY KEY AUTOINCREMENT, node_id TEXT, node_name TEXT, rule_id TEXT,
                ts INTEGER, severity TEXT, category TEXT, title TEXT, summary TEXT, src_ip TEXT,
                target TEXT, count INTEGER, status TEXT, whitelisted INTEGER, raw_json TEXT, created_at INTEGER)""")
            cx.execute("""INSERT INTO events VALUES
                (5,'n1','n1','PROC-301',100,'critical','process','old','','','/tmp/x',2,'open',0,'{}',100)""")
            cx.commit()
            cx.close()
            store = db.Database(path)
            self.addCleanup(store.close)
            row = store.get_event(5)
            self.assertEqual((row["id"], row["presence_state"], row["first_raw"]), (5, "unknown", None))

    def test_default_event_retention_days(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            cfg = app.load_config()
        self.assertEqual(
            (cfg.retention_high_days, cfg.retention_medium_days, cfg.retention_info_days),
            (30, 14, 7),
        )
        env_example = (HUB_DIR / ".env.example").read_text(encoding="utf-8")
        for expected in (
            "SECWATCH_RETENTION_HIGH_DAYS=30",
            "SECWATCH_RETENTION_MEDIUM_DAYS=14",
            "SECWATCH_RETENTION_INFO_DAYS=7",
        ):
            self.assertIn(expected, env_example)

    def test_no_unallowlisted_public_ipv4_in_tracked_files(self):
        import ipaddress
        import re

        ipv4_re = re.compile(r"(?<![0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9.])")
        svg_path_d_re = re.compile(r'(<path\b[^>]*\bd=")([^"]*)(")', re.IGNORECASE)
        doc_nets = (
            ipaddress.ip_network("192.0.2.0/24"),
            ipaddress.ip_network("198.51.100.0/24"),
            ipaddress.ip_network("203.0.113.0/24"),
            ipaddress.ip_network("100.64.0.0/10"),
        )
        allowed_public = {
            "1.1.1.1", "1.0.0.1", "1.1.1.10",
            "8.8.8.8", "8.8.4.4", "8.8.8.0", "9.9.9.9",
            "1.2.3.4",  # GeoIPWorker requires a non-private placeholder IP.
            "100.63.255.255", "100.128.0.0",  # CGNAT boundary test vectors.
            "192.0.0.192",  # Cloud metadata SSRF test vector.
        }
        tracked = subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "ls-files"],
            text=True,
        ).splitlines()
        hits = []
        for rel in tracked:
            path = REPO_ROOT / rel
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if path.suffix.lower() in {".html", ".svg"}:
                text = svg_path_d_re.sub(
                    lambda m: m.group(1) + re.sub(r"[^\n]", " ", m.group(2)) + m.group(3),
                    text,
                )
            for lineno, line in enumerate(text.splitlines(), 1):
                for match in ipv4_re.finditer(line):
                    ip_str = match.group(1)
                    if ip_str in allowed_public:
                        continue
                    try:
                        ip = ipaddress.IPv4Address(ip_str)
                    except ValueError:
                        continue
                    if (
                        ip.is_private or ip.is_loopback or ip.is_link_local
                        or ip.is_multicast or ip.is_unspecified or ip.is_reserved
                        or ip_str == "255.255.255.255"
                        or any(ip in net for net in doc_nets)
                    ):
                        continue
                    hits.append(f"{rel}:{lineno} -> {ip_str}")
        self.assertEqual(hits, [], "Unexpected public IPv4 literals found:\n" + "\n".join(hits))
