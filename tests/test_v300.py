"""Regression tests for SecWatch v3.0.0 features and security boundaries."""
from __future__ import annotations

from dataclasses import replace
import http.client
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "secwatch-agent"), str(ROOT / "secwatch-hub")]

import secwatch_agent as agent
from hub import app as hub_app
from hub import auth, cli, config, db, rules


class _HubTestHarness:
    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)
        self.cfg = replace(
            hub_app.load_config(),
            host="127.0.0.1",
            port=0,
            db_path=str(self.data_dir / "secwatch.db"),
            admin_user="admin",
            admin_pass="TestPassword#2026!",
            trust_proxy=False,
            secure_cookie=False,
            geoip_enabled=False,
            telegram_bot_token="",
            telegram_chat_id="",
            webhook_url="",
            mask_node_ip=False,
        )
        self.server, self.runtime = hub_app.create_server(self.cfg)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.runtime.stop()
        self._tmp.cleanup()

    def request(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        cookie: str = "",
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = dict(headers or {})
        if cookie:
            hdrs["Cookie"] = cookie
        raw = b""
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
            hdrs.setdefault("X-SecWatch-CSRF", "1")
        elif method not in ("GET", "HEAD"):
            hdrs.setdefault("X-SecWatch-CSRF", "1")
        try:
            conn.request(method, path, body=raw if body is not None else None, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, data
        finally:
            conn.close()

    def login(self, password: str = "TestPassword#2026!", totp_code: str = "", recovery_code: str = "") -> tuple[int, str, dict]:
        status, hdrs, data = self.request(
            "POST",
            "/api/auth/login",
            {"username": "admin", "password": password, "totp_code": totp_code, "recovery_code": recovery_code},
        )
        cookie = ""
        set_cookie = hdrs.get("set-cookie", "")
        if set_cookie:
            cookie = set_cookie.split(";", 1)[0]
        return status, cookie, json.loads(data.decode("utf-8"))


class TotpRecoveryAndRebindTests(unittest.TestCase):
    def setUp(self) -> None:
        self.h = _HubTestHarness()
        self.addCleanup(self.h.close)

    def test_recovery_code_lifecycle_restricted_session_and_atomic_rebind(self) -> None:
        # 1. Login & enable 2FA -> returns 10 one-time 128-bit recovery codes.
        st, cookie, _ = self.h.login()
        self.assertEqual(st, 200)
        st, _, setup_raw = self.h.request("POST", "/api/auth/2fa/setup", {}, cookie=cookie)
        self.assertEqual(st, 200)
        setup = json.loads(setup_raw)
        code_now = auth.totp_code(setup["secret"])
        st, _, enable_raw = self.h.request(
            "POST",
            "/api/auth/2fa/enable",
            {"code": code_now, "setup_token": setup["setup_token"]},
            cookie=cookie,
        )
        self.assertEqual(st, 200)
        enable_data = json.loads(enable_raw)
        codes = enable_data["recovery_codes"]
        self.assertEqual(len(codes), auth.RECOVERY_CODE_COUNT)
        self.assertEqual(len(set(codes)), auth.RECOVERY_CODE_COUNT)

        # 2. Login with recovery code -> restricted session (via_recovery=True), HUB-900 forced alert.
        rc0 = codes[0]
        st, rc_cookie, login_res = self.h.login(recovery_code=rc0)
        self.assertEqual(st, 200)
        self.assertTrue(login_res["via_recovery"])

        # Reusing the same recovery code must fail.
        st2, _, _ = self.h.login(recovery_code=rc0)
        self.assertEqual(st2, 401)

        # HUB-900 event recorded with via_recovery=True.
        events, _ = self.h.runtime.db.query_events(rule_id="HUB-900", limit=10)
        self.assertTrue(any(ev.get("raw", {}).get("via_recovery") is True for ev in events))

        # 3. Restricted session can reach /api/auth/me & /api/auth/2fa/status, but NOT dashboard/events/nodes.
        st, _, me_raw = self.h.request("GET", "/api/auth/me", cookie=rc_cookie)
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(me_raw)["via_recovery"])

        for blocked in ("/api/dashboard/summary", "/api/events", "/api/nodes", "/api/analytics/cross-node-ips"):
            st, _, err_raw = self.h.request("GET", blocked, cookie=rc_cookie)
            self.assertEqual(st, 403, blocked)
            self.assertTrue(json.loads(err_raw).get("recovery_rebind_required"), blocked)

        # 4. Recovery rebind start with wrong password returns 400 + password_invalid without kicking session.
        st, _, wrong_raw = self.h.request("POST", "/api/auth/2fa/recovery-rebind/start", {"password": "wrong"}, cookie=rc_cookie)
        self.assertEqual(st, 400)
        self.assertTrue(json.loads(wrong_raw).get("password_invalid"))
        st_me, _, _ = self.h.request("GET", "/api/auth/me", cookie=rc_cookie)
        self.assertEqual(st_me, 200)
        st, _, start_raw = self.h.request(
            "POST", "/api/auth/2fa/recovery-rebind/start", {"password": "TestPassword#2026!"}, cookie=rc_cookie
        )
        self.assertEqual(st, 200)
        new_secret = json.loads(start_raw)["secret"]
        self.assertNotEqual(new_secret, setup["secret"])

        # 5. Confirm rebind with new TOTP -> revokes old sessions & issues 10 new recovery codes.
        new_totp = auth.totp_code(new_secret)
        st, _, conf_raw = self.h.request(
            "POST", "/api/auth/2fa/recovery-rebind/confirm", {"code": new_totp}, cookie=rc_cookie
        )
        self.assertEqual(st, 200)
        new_codes = json.loads(conf_raw)["recovery_codes"]
        self.assertEqual(len(new_codes), auth.RECOVERY_CODE_COUNT)

        # Old recovery session is invalidated; old unused recovery code is invalidated.
        st, _, _ = self.h.request("GET", "/api/auth/me", cookie=rc_cookie)
        self.assertEqual(st, 401)
        st, _, _ = self.h.login(recovery_code=codes[1])
        self.assertEqual(st, 401)

        # Rebinding consumes the proof of possession; the next step grants access.
        self.assertEqual(self.h.login(totp_code=new_totp)[0], 401)
        next_time = (int(time.time()) // 30 + 1) * 30 + 1
        with patch.object(auth.time, "time", return_value=next_time):
            st, fresh_cookie, login_ok = self.h.login(totp_code=auth.totp_code(new_secret))
        self.assertEqual(st, 200)
        self.assertFalse(login_ok["via_recovery"])
        st, _, _ = self.h.request("GET", "/api/dashboard/summary", cookie=fresh_cookie)
        self.assertEqual(st, 200)
        # Wrong password on recovery-codes/regenerate returns 400 + password_invalid without revoking session.
        st, _, regen_err = self.h.request(
            "POST", "/api/auth/2fa/recovery-codes/regenerate", {"password": "wrong"}, cookie=fresh_cookie
        )
        self.assertEqual(st, 400)
        self.assertTrue(json.loads(regen_err).get("password_invalid"))
        st_me2, _, _ = self.h.request("GET", "/api/auth/me", cookie=fresh_cookie)
        self.assertEqual(st_me2, 200)

    def test_cli_issue_emergency_recovery_code(self) -> None:
        # Enable 2FA directly in DB, then issue 1 emergency code via CLI.
        user = self.h.runtime.db.get_user_by_username("admin")
        secret = auth.generate_totp_secret()
        self.h.runtime.db.set_user_totp(user["id"], secret, enabled=True)
        out_buf = []
        with patch("builtins.print", side_effect=lambda *a, **kw: out_buf.append(" ".join(str(x) for x in a))):
            rc = cli.main(["issue-recovery-code", "--username", "admin", "--db-path", str(self.h.cfg.db_path)])
        self.assertEqual(rc, 0)
        code_line = [line.strip() for line in out_buf if "-" in line and len(line.strip()) >= 20][0]
        st, rc_cookie, res = self.h.login(recovery_code=code_line)
        self.assertEqual(st, 200)
        self.assertTrue(res["via_recovery"])
        # 2FA must remain enabled.
        updated_user = self.h.runtime.db.get_user_by_username("admin")
        self.assertEqual(updated_user["totp_enabled"], 1)


class BatchOptimisticAndCrossNodeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.h = _HubTestHarness()
        self.addCleanup(self.h.close)
        _, self.cookie, _ = self.h.login()
        self.h.runtime.db.create_node("n1", "node-one", "h1")
        self.h.runtime.db.create_node("n2", "=CMD|node-two", "h2")

    def test_optimistic_batch_status_reports_updated_and_skipped(self) -> None:
        now = int(time.time())
        e1 = self.h.runtime.db.insert_event(
            node_id="n1", node_name="node-one", rule_id="SSH-101", ts=now, severity="high",
            category="ssh", title="t", summary="s", src_ip="198.51.100.1", target="sshd",
            count=1, status="open", whitelisted=0, raw={},
        )
        e2 = self.h.runtime.db.insert_event(
            node_id="n1", node_name="node-one", rule_id="SSH-101", ts=now, severity="high",
            category="ssh", title="t", summary="s", src_ip="198.51.100.2", target="sshd",
            count=1, status="ignored", whitelisted=0, raw={},
        )
        st, _, raw = self.h.request(
            "POST",
            "/api/events/batch-status",
            {"ids": [e1["id"], e2["id"]], "status": "resolved", "expected_status": "open"},
            cookie=self.cookie,
        )
        self.assertEqual(st, 200)
        res = json.loads(raw)
        self.assertEqual(res["updated"], 1)
        self.assertEqual(res["skipped"], 1)
        self.assertEqual(self.h.runtime.db.get_event(e1["id"])["status"], "resolved")
        self.assertEqual(self.h.runtime.db.get_event(e2["id"])["status"], "ignored")

    def test_cross_node_ips_query_and_safe_exports(self) -> None:
        now = int(time.time())
        for nid, nname in (("n1", "node-one"), ("n2", "=CMD|node-two")):
            self.h.runtime.db.insert_event(
                node_id=nid, node_name=nname, rule_id="SSH-101", ts=now, severity="medium",
                category="ssh", title="t", summary="s", src_ip="203.0.113.55", target="sshd",
                count=3, status="open", whitelisted=0, raw={},
            )
        # Single-node IP should not appear with min_nodes=2.
        self.h.runtime.db.insert_event(
            node_id="n1", node_name="node-one", rule_id="SSH-101", ts=now, severity="medium",
            category="ssh", title="t", summary="s", src_ip="203.0.113.99", target="sshd",
            count=5, status="open", whitelisted=0, raw={},
        )

        # Reject unsupported windows and formats.
        st, _, _ = self.h.request("GET", "/api/analytics/cross-node-ips?window=30d", cookie=self.cookie)
        self.assertEqual(st, 400)
        st, _, _ = self.h.request("GET", "/api/analytics/cross-node-ips/export?window=24h&format=json", cookie=self.cookie)
        self.assertEqual(st, 400)

        # Valid 24h query.
        st, _, raw = self.h.request("GET", "/api/analytics/cross-node-ips?window=24h&min_nodes=2", cookie=self.cookie)
        self.assertEqual(st, 200)
        data = json.loads(raw)
        self.assertEqual(len(data["items"]), 1)
        self.assertEqual(data["items"][0]["ip"], "203.0.113.55")
        self.assertEqual(data["items"][0]["node_count"], 2)

        # TXT export contains only validated IP.
        st, _, txt = self.h.request("GET", "/api/analytics/cross-node-ips/export?window=24h&format=txt", cookie=self.cookie)
        self.assertEqual(st, 200)
        self.assertEqual(txt.decode("utf-8").strip(), "203.0.113.55")

        # CSV export neutralizes formula injection in node names.
        st, _, csv_bytes = self.h.request("GET", "/api/analytics/cross-node-ips/export?window=24h&format=csv", cookie=self.cookie)
        self.assertEqual(st, 200)
        csv_text = csv_bytes.decode("utf-8")
        self.assertIn("203.0.113.55", csv_text)
        self.assertEqual(hub_app._csv_safe_cell("=CMD|calc"), "'=CMD|calc")
        self.assertEqual(hub_app._csv_safe_cell(" +SUM(A1)"), "' +SUM(A1)")


class CriticalPortsAndDockerForensicsTests(unittest.TestCase):
    def test_critical_ports_2miss_down_recovery_suppresses_net303_and_ss_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = agent.StateStore(tmp)
            cfg = agent.AgentConfig(
                "", "", "n", state_dir=tmp,
                critical_ports=agent.parse_critical_ports("tcp/443"),
            )
            ss_up = 'tcp LISTEN 0 128 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=1,fd=6))\n'
            ss_down = ""

            # Initial baseline up.
            evs, _, _ = agent.collect_network_and_services(state, cfg, ss_stdout=ss_up)
            self.assertEqual(evs, [])
            # Miss 1 -> no NET-304 yet.
            evs, _, _ = agent.collect_network_and_services(state, cfg, ss_stdout=ss_down)
            self.assertEqual([e["rule_id"] for e in evs], [])
            # Miss 2 -> NET-304 down.
            evs, _, _ = agent.collect_network_and_services(state, cfg, ss_stdout=ss_down)
            self.assertEqual([e["rule_id"] for e in evs], ["NET-304"])
            # Recovery -> NET-305 and suppresses same-tick NET-303.
            evs, _, _ = agent.collect_network_and_services(state, cfg, ss_stdout=ss_up)
            self.assertEqual([e["rule_id"] for e in evs], ["NET-305"])
            # ss failure resets consecutive miss counter.
            agent.collect_network_and_services(state, cfg, ss_stdout=ss_down)
            self.assertEqual(state.data["critical_ports"]["tcp/443"]["miss"], 1)
            with patch.object(agent.shutil, "which", return_value="/usr/bin/ss"), \
                 patch.object(agent, "_stream_log_lines", return_value="error"):
                issues = []
                agent.collect_network_and_services(state, cfg, issues=issues)
            self.assertIn("command_failed", issues)
            self.assertEqual(state.data["critical_ports"]["tcp/443"]["miss"], 0)

    def test_docker_structured_exit_and_auto_restart_without_raw_error_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = agent.StateStore(tmp)
            ps1 = SimpleNamespace(returncode=0, stdout="cid111111111|web|running|Up 1 hour|nginx:latest\n", stderr="")
            insp1 = SimpleNamespace(
                returncode=0,
                stdout=json.dumps([{
                    "Id": "cid111111111", "Name": "/web",
                    "HostConfig": {"Privileged": False, "NetworkMode": "bridge"},
                    "Mounts": [], "RestartCount": 0,
                    "State": {"Status": "running", "ExitCode": 0, "OOMKilled": False, "Error": "", "StartedAt": "2026-12-12T00:00:00Z", "FinishedAt": "0001-01-01T00:00:00Z"},
                }]),
                stderr="",
            )
            with patch.object(agent.shutil, "which", return_value="/usr/bin/docker"), \
                 patch.object(agent.subprocess, "run", side_effect=[ps1, insp1]):
                evs, ok, _, _ = agent.collect_docker(state)
            self.assertTrue(ok)
            self.assertEqual(evs, [])

            # Tick 2: container exited with code 137, OOMKilled=False, sensitive State.Error.
            ps2 = SimpleNamespace(returncode=0, stdout="cid111111111|web|exited|Exited (137) 5 seconds ago|nginx:latest\n", stderr="")
            insp2 = SimpleNamespace(
                returncode=0,
                stdout=json.dumps([{
                    "Id": "cid111111111", "Name": "/web",
                    "HostConfig": {"Privileged": False, "NetworkMode": "bridge"},
                    "Mounts": [], "RestartCount": 0,
                    "State": {
                        "Status": "exited", "ExitCode": 137, "OOMKilled": False,
                        "Error": "OCI runtime create failed: /secret/host/path permission denied",
                        "StartedAt": "2026-12-12T00:00:00Z", "FinishedAt": "2026-12-12T01:00:00Z",
                    },
                }]),
                stderr="",
            )
            with patch.object(agent.shutil, "which", return_value="/usr/bin/docker"), \
                 patch.object(agent.subprocess, "run", side_effect=[ps2, insp2]):
                evs, ok, _, _ = agent.collect_docker(state)
            self.assertTrue(ok)
            self.assertEqual(len(evs), 1)
            raw = evs[0]["raw"]
            self.assertEqual(raw["event_kind"], "abnormal_exit")
            self.assertEqual(raw["exit_code"], 137)
            self.assertFalse(raw["oom_killed"])
            self.assertEqual(raw["error_kind"], "permission")
            self.assertNotIn("/secret/host/path", json.dumps(evs[0]))
            # Presentation must NOT assert OOM when oom_killed is False.
            pres = rules.event_presentation(dict(evs[0], status="open"))
            self.assertNotIn("内存超限", pres["display_summary"])
            self.assertIn("SIGKILL", pres["display_summary"])

            # Tick 3: running again with RestartCount incremented -> auto_restart with exit_reason=unknown.
            state.data["docker"]["cid111111111"] = "running"
            state.data["docker_restarts"]["cid111111111"] = 0
            ps3 = SimpleNamespace(returncode=0, stdout="cid111111111|web|running|Up 2 seconds|nginx:latest\n", stderr="")
            insp3 = SimpleNamespace(
                returncode=0,
                stdout=json.dumps([{
                    "Id": "cid111111111", "Name": "/web",
                    "HostConfig": {"Privileged": False, "NetworkMode": "bridge"},
                    "Mounts": [], "RestartCount": 2,
                    "State": {"Status": "running", "ExitCode": 0, "OOMKilled": False, "Error": "", "StartedAt": "2026-12-12T02:00:00Z", "FinishedAt": "2026-12-12T01:59:58Z"},
                }]),
                stderr="",
            )
            with patch.object(agent.shutil, "which", return_value="/usr/bin/docker"), \
                 patch.object(agent.subprocess, "run", side_effect=[ps3, insp3]):
                evs, ok, _, _ = agent.collect_docker(state)
            self.assertTrue(ok)
            self.assertEqual(len(evs), 1)
            self.assertEqual(evs[0]["raw"]["event_kind"], "auto_restart")
            self.assertEqual(evs[0]["raw"]["exit_reason"], "unknown")
            pres = rules.event_presentation(dict(evs[0], status="open"))
            self.assertIn("自动重启", pres["display_summary"])


class SshCorrelationAndBoundsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.h = _HubTestHarness()
        self.addCleanup(self.h.close)
        self.node_token = "tok_test_node_v300"
        self.h.runtime.db.create_node("n-ssh", "ssh-box", auth.sha256_hex(self.node_token))

    def test_explicit_fail_count_excludes_invalid_user_and_auth_disconnect_and_bounds(self) -> None:
        lines = [
            "sshd[1]: Invalid user bob from 198.51.100.10 port 111",
            "sshd[1]: Failed password for invalid user bob from 198.51.100.10 port 111",
            "sshd[1]: Connection closed by authenticating user bob 198.51.100.10 port 111",
            "sshd[1]: Failed publickey for root from 198.51.100.10 port 112",
            "sshd[1]: Accepted password for root from 198.51.100.10 port 113 ssh2",
        ]
        issues = []
        evs = agent.parse_ssh_auth_lines(lines, batch_source="journald", issues=issues)
        fail_ev = [e for e in evs if e["rule_id"] == "SSH-101"][0]
        login_ev = [e for e in evs if e["rule_id"] == "SSH-102"][0]
        # Only password_fail (1) + pubkey_fail (1) = 2; invalid_user & auth_disconnect excluded.
        self.assertEqual(fail_ev["raw"]["explicit_fail_count"], 2)
        self.assertEqual(fail_ev["count"], 4)
        self.assertLess(fail_ev["raw"]["first_fail_seq"], login_ev["raw"]["batch_seq"])
        self.assertEqual(issues, [])

        # Bounded IP slot truncation sets issues=['truncated'] and raw['stats_truncated']=True.
        with patch.object(agent, "MAX_SSH_IP_SLOTS", 2):
            many = [
                f"sshd[1]: Failed password for root from 198.51.100.{i} port 100"
                for i in range(1, 5)
            ]
            trunc_issues = []
            trunc_evs = agent.parse_ssh_auth_lines(many, batch_source="journald", issues=trunc_issues)
            self.assertEqual(len(trunc_evs), 2)
            self.assertIn("truncated", trunc_issues)
            self.assertTrue(all(e["raw"].get("stats_truncated") is True for e in trunc_evs))

    def test_ingest_same_batch_and_db_window_ssh102_escalation_to_critical(self) -> None:
        now = int(time.time())
        # Send SSH-102 FIRST in payload list, SSH-101 SECOND, but with earlier seq -> order-independent escalation!
        payload = {
            "batch_id": "b-corr-1",
            "events": [
                {
                    "event_uid": "uid-ssh-102-1",
                    "rule_id": "SSH-102", "ts": now, "severity": "high", "category": "ssh",
                    "title": "SSH 登录成功", "summary": "root 登录", "src_ip": "198.51.100.77",
                    "target": "root", "count": 1,
                    "raw": {"user": "root", "method": "password", "batch_source": "journald", "batch_seq": 15},
                },
                {
                    "event_uid": "uid-ssh-101-1",
                    "rule_id": "SSH-101", "ts": now, "severity": "medium", "category": "ssh",
                    "title": "SSH 认证异常", "summary": "10 次失败", "src_ip": "198.51.100.77",
                    "target": "sshd", "count": 10,
                    "raw": {
                        "reasons": {"password_fail": 10}, "explicit_fail_count": 10,
                        "batch_source": "journald", "first_fail_seq": 1, "last_fail_seq": 10,
                    },
                },
            ],
        }
        st, _, raw = self.h.request(
            "POST",
            "/api/v2/ingest",
            payload,
            headers={"Authorization": f"Bearer {self.node_token}"},
        )
        self.assertEqual(st, 200)
        evs, _ = self.h.runtime.db.query_events(rule_id="SSH-102", limit=5)
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["severity"], "critical")
        corr = evs[0]["raw"].get("correlated_brute_force")
        self.assertIsInstance(corr, dict)
        self.assertEqual(corr.get("prior_explicit_fails"), 10)
        pres = rules.event_presentation(evs[0])
        self.assertIn("爆破后", pres["display_title"])

    def test_same_batch_ssh101_before_ssh102_no_double_count_and_duplicate_uid_ignored(self) -> None:
        now = int(time.time())
        # SSH-101 (5 fails, earlier ts) placed BEFORE SSH-102 + duplicate event_uid -> must stay 5 (not 10 or 15).
        payload = {
            "batch_id": "b-corr-dedup",
            "events": [
                {
                    "event_uid": "uid-dup-101",
                    "rule_id": "SSH-101", "ts": now - 5, "severity": "medium", "category": "ssh",
                    "title": "SSH 认证异常", "summary": "5 次失败", "src_ip": "198.51.100.88",
                    "target": "sshd", "count": 5,
                    "raw": {
                        "reasons": {"password_fail": 5}, "explicit_fail_count": 5,
                        "batch_source": "journald", "first_fail_seq": 1, "last_fail_seq": 5,
                    },
                },
                {
                    "event_uid": "uid-dup-101",
                    "rule_id": "SSH-101", "ts": now - 5, "severity": "medium", "category": "ssh",
                    "title": "SSH 认证异常", "summary": "5 次失败", "src_ip": "198.51.100.88",
                    "target": "sshd", "count": 5,
                    "raw": {
                        "reasons": {"password_fail": 5}, "explicit_fail_count": 5,
                        "batch_source": "journald", "first_fail_seq": 1, "last_fail_seq": 5,
                    },
                },
                {
                    "event_uid": "uid-ssh-102-dedup",
                    "rule_id": "SSH-102", "ts": now, "severity": "high", "category": "ssh",
                    "title": "SSH 登录成功", "summary": "root 登录", "src_ip": "198.51.100.88",
                    "target": "root", "count": 1,
                    "raw": {"user": "root", "method": "password", "batch_source": "journald", "batch_seq": 6},
                },
            ],
        }
        st, _, _ = self.h.request(
            "POST", "/api/v2/ingest", payload, headers={"Authorization": f"Bearer {self.node_token}"}
        )
        self.assertEqual(st, 200)
        evs, _ = self.h.runtime.db.query_events(rule_id="SSH-102", src_ip="198.51.100.88", limit=5)
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["severity"], "high")
        self.assertNotIn("correlated_brute_force", evs[0]["raw"])

    def test_post_login_failures_in_same_batch_not_counted_as_prior_brute_force(self) -> None:
        lines = [
            "sshd[1]: Failed password for root from 198.51.100.91 port 101",
            "sshd[1]: Accepted password for root from 198.51.100.91 port 102 ssh2",
        ] + [
            f"sshd[1]: Failed password for root from 198.51.100.91 port {200 + i}"
            for i in range(9)
        ]
        parsed = agent.parse_ssh_auth_lines(lines, batch_source="journald")
        login_ev = [e for e in parsed if e["rule_id"] == "SSH-102"][0]
        self.assertEqual(login_ev["raw"]["prior_batch_explicit_fails"], 1)
        self.assertEqual(login_ev["raw"]["prior_batch_password_fails"], 1)

        payload = {
            "batch_id": "b-post-login",
            "events": [dict(e, event_uid=f"uid-pl-{idx}") for idx, e in enumerate(parsed)],
        }
        st, _, _ = self.h.request(
            "POST", "/api/v2/ingest", payload, headers={"Authorization": f"Bearer {self.node_token}"}
        )
        self.assertEqual(st, 200)
        evs, _ = self.h.runtime.db.query_events(rule_id="SSH-102", src_ip="198.51.100.91", limit=5)
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["severity"], "high")
        self.assertNotIn("correlated_brute_force", evs[0]["raw"])


class ReviewFixRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.h = _HubTestHarness()
        self.addCleanup(self.h.close)

    def test_recovery_code_not_burned_when_session_insert_fails_on_auth_version_race(self) -> None:
        user = self.h.runtime.db.get_user_by_username("admin")
        secret = auth.generate_totp_secret()
        self.h.runtime.db.set_user_totp(user["id"], secret, enabled=True)
        codes, hashes = auth.generate_recovery_codes(count=2)
        self.h.runtime.db.replace_recovery_codes(user["id"], hashes)

        orig_create = self.h.runtime.db.create_session

        def _racy_create_session(
            token_hash, user_id, ip, user_agent, expires_at,
            auth_version=None, matched_step=None, via_recovery=False, recovery_code_hash=None,
        ):
            # Simulate concurrent auth_version increment right before atomic session insert.
            with self.h.runtime.db.tx() as conn:
                conn.execute("UPDATE users SET auth_version = auth_version + 1 WHERE id = ?", (user_id,))
            return orig_create(
                token_hash, user_id, ip, user_agent, expires_at,
                auth_version=auth_version,
                matched_step=matched_step,
                via_recovery=via_recovery,
                recovery_code_hash=recovery_code_hash,
            )

        with patch.object(self.h.runtime.db, "create_session", side_effect=_racy_create_session):
            st, _, _ = self.h.login(recovery_code=codes[0])
        self.assertEqual(st, 401)
        # Recovery code must still be unused and work on retry.
        st_ok, _, res_ok = self.h.login(recovery_code=codes[0])
        self.assertEqual(st_ok, 200)
        self.assertTrue(res_ok["via_recovery"])

    def test_recovery_rebind_start_rate_limit_and_session_binding(self) -> None:
        user = self.h.runtime.db.get_user_by_username("admin")
        secret = auth.generate_totp_secret()
        self.h.runtime.db.set_user_totp(user["id"], secret, enabled=True)
        codes, hashes = auth.generate_recovery_codes(count=1)
        self.h.runtime.db.replace_recovery_codes(user["id"], hashes)
        st, rc_cookie, _ = self.h.login(recovery_code=codes[0])
        self.assertEqual(st, 200)

        # Wrong session_token_hash must be rejected by complete_recovery_totp_rebind.
        self.assertFalse(
            self.h.runtime.db.complete_recovery_totp_rebind(
                user["id"], "NEWSECRET", ["h1"], auth_version=user["auth_version"], session_token_hash="wrong_hash"
            )
        )

        # Repeated wrong passwords trigger HUB-901 at limit and 429 lockout on next attempt.
        self.h.runtime.config = replace(self.h.runtime.config, login_max_failures=2)
        st1, _, _ = self.h.request("POST", "/api/auth/2fa/recovery-rebind/start", {"password": "bad1"}, cookie=rc_cookie)
        self.assertEqual(st1, 400)
        st2, _, _ = self.h.request("POST", "/api/auth/2fa/recovery-rebind/start", {"password": "bad2"}, cookie=rc_cookie)
        self.assertEqual(st2, 400)
        st3, _, _ = self.h.request("POST", "/api/auth/2fa/recovery-rebind/start", {"password": "bad3"}, cookie=rc_cookie)
        self.assertEqual(st3, 429)
        lockouts, _ = self.h.runtime.db.query_events(rule_id="HUB-901", limit=5)
        self.assertTrue(len(lockouts) >= 1)

    def test_cross_node_ips_index_plan_comma_node_name_and_cached_flag(self) -> None:
        import sqlite3
        _, cookie, _ = self.h.login()
        self.h.runtime.db.create_node("nc1", "Tokyo, JP", "hc1")
        self.h.runtime.db.create_node("nc2", "Frankfurt, DE", "hc2")
        now = int(time.time())
        for nid, nname in (("nc1", "Tokyo, JP"), ("nc2", "Frankfurt, DE")):
            self.h.runtime.db.insert_event(
                node_id=nid, node_name=nname, rule_id="SSH-101", ts=now, severity="medium",
                category="ssh", title="t", summary="s", src_ip="198.51.100.200", target="sshd",
                count=2, status="open", whitelisted=0, raw={},
            )

        # Verify EXPLAIN QUERY PLAN on fresh un-ANALYZEd DB uses idx_events_ts.
        with sqlite3.connect(self.h.cfg.db_path) as ro:
            plan_rows = ro.execute(
                "EXPLAIN QUERY PLAN " + db.Database.cross_node_ips_sql(),
                (now - 3600, now + 300, 2, 100),
            ).fetchall()
        plan_text = " ".join(str(r[3]) for r in plan_rows)
        self.assertIn("idx_events_ts", plan_text)
        self.assertNotIn("idx_events_rule_ip", plan_text)

        st1, _, raw1 = self.h.request("GET", "/api/analytics/cross-node-ips?window=24h&min_nodes=2", cookie=cookie)
        self.assertEqual(st1, 200)
        d1 = json.loads(raw1)
        self.assertFalse(d1["cached"])
        self.assertEqual(sorted(d1["items"][0]["nodes"]), ["Frankfurt, DE", "Tokyo, JP"])

        st2, _, raw2 = self.h.request("GET", "/api/analytics/cross-node-ips?window=24h&min_nodes=2", cookie=cookie)
        self.assertEqual(st2, 200)
        d2 = json.loads(raw2)
        self.assertTrue(d2["cached"])

    def test_docker_inspect_failure_preserves_running_state_for_next_tick_exit_alert(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = agent.StateStore(tmp)
            state.data["docker"] = {"cid222222222": "running"}
            ps_exit = SimpleNamespace(returncode=0, stdout="cid222222222|api|exited|Exited (137) 3s ago|app:1\n", stderr="")
            insp_fail = SimpleNamespace(returncode=1, stdout="", stderr="timeout")
            issues1: list[str] = []
            with patch.object(agent.shutil, "which", return_value="/usr/bin/docker"), \
                 patch.object(agent.subprocess, "run", side_effect=[ps_exit, insp_fail]):
                evs1, ok1, _, targets1 = agent.collect_docker(state, issues=issues1)
            self.assertTrue(ok1)
            self.assertIsNone(targets1)
            self.assertIn("command_failed", issues1)
            self.assertEqual(evs1, [])
            # State must still remember running so next successful tick does not lose the abnormal exit.
            self.assertEqual(state.data["docker"].get("cid222222222"), "running")

            insp_ok = SimpleNamespace(
                returncode=0,
                stdout=json.dumps([{
                    "Id": "cid222222222", "Name": "/api",
                    "HostConfig": {"Privileged": False, "NetworkMode": "bridge"},
                    "Mounts": [], "RestartCount": 0,
                    "State": {"Status": "exited", "ExitCode": 137, "OOMKilled": True, "Error": "", "FinishedAt": "2026-12-12T03:00:00Z"},
                }]),
                stderr="",
            )
            with patch.object(agent.shutil, "which", return_value="/usr/bin/docker"), \
                 patch.object(agent.subprocess, "run", side_effect=[ps_exit, insp_ok]):
                evs2, ok2, _, _ = agent.collect_docker(state)
            self.assertTrue(ok2)
            self.assertEqual(len(evs2), 1)
            self.assertEqual(evs2[0]["raw"]["event_kind"], "abnormal_exit")
            self.assertTrue(evs2[0]["raw"]["oom_killed"])

    def test_dock502_new_exited_info_presentation_csv_unicode_and_batch_dedup(self) -> None:
        # P2-1: Newly discovered exited container (severity=info) must not render as abnormal exit.
        pres = rules.event_presentation({
            "rule_id": "DOCK-502",
            "severity": "info",
            "title": "新容器出现: init-job",
            "target": "init-job",
            "status": "open",
            "raw": {"container": "init-job", "state": "exited", "status": "Exited (0) 2 hours ago", "image": "busybox"},
        })
        self.assertIn("发现新容器", pres["display_summary"])
        self.assertNotIn("异常退出", pres["display_summary"])

        # P2-4: Unicode whitespace & ASCII control chars neutralized in CSV export.
        self.assertEqual(hub_app._csv_safe_cell("\u00a0=CMD()"), "'\u00a0=CMD()")
        self.assertEqual(hub_app._csv_safe_cell("\u3000+1"), "'\u3000+1")
        self.assertEqual(hub_app._csv_safe_cell("\x1f=1"), "'\x1f=1")

        # P2-4: Duplicate IDs in batch-status are deduplicated before skipped count.
        _, cookie, _ = self.h.login()
        self.h.runtime.db.create_node("nd1", "node-d1", "hd1")
        now = int(time.time())
        e1 = self.h.runtime.db.insert_event(
            node_id="nd1", node_name="node-d1", rule_id="SSH-101", ts=now, severity="high",
            category="ssh", title="t", summary="s", src_ip="198.51.100.11", target="sshd",
            count=1, status="open", whitelisted=0, raw={},
        )
        e2 = self.h.runtime.db.insert_event(
            node_id="nd1", node_name="node-d1", rule_id="SSH-101", ts=now, severity="high",
            category="ssh", title="t", summary="s", src_ip="198.51.100.12", target="sshd",
            count=1, status="ignored", whitelisted=0, raw={},
        )
        st, _, raw = self.h.request(
            "POST",
            "/api/events/batch-status",
            {"ids": [e1["id"], e1["id"], e2["id"]], "status": "resolved", "expected_status": "open"},
            cookie=cookie,
        )
        self.assertEqual(st, 200)
        res = json.loads(raw)
        self.assertEqual(res["updated"], 1)
        self.assertEqual(res["skipped"], 1)


if __name__ == "__main__":
    unittest.main()
