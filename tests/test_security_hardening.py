"""Regression tests for SecWatch security hardening patches."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import sqlite3
import http.client
import io
import json
from email.message import Message
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.error

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "secwatch-agent"), str(ROOT / "secwatch-hub")]

import secwatch_agent as agent
from hub import app as hub_app
from hub import auth, db, notifier, redaction, rules


class _HubTestHarness:
    def __init__(self, **cfg_overrides) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)
        base_cfg = replace(
            hub_app.load_config(),
            host="127.0.0.1",
            port=0,
            db_path=str(self.data_dir / "secwatch.db"),
            admin_user="admin",
            admin_pass="TestPassword#2026!",
            trust_proxy=True,
            secure_cookie=False,
            geoip_enabled=False,
            telegram_bot_token="",
            telegram_chat_id="",
            webhook_url="",
            mask_node_ip=False,
        )
        self.cfg = replace(base_cfg, **cfg_overrides) if cfg_overrides else base_cfg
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

    def login(
        self,
        username: str = "admin",
        password: str = "TestPassword#2026!",
        totp_code: str = "",
        recovery_code: str = "",
        headers: dict[str, str] | None = None,
        cookie: str = "",
    ) -> tuple[int, str, dict]:
        status, hdrs, data = self.request(
            "POST",
            "/api/auth/login",
            {"username": username, "password": password, "totp_code": totp_code, "recovery_code": recovery_code},
            cookie=cookie,
            headers=headers,
        )
        new_cookie = ""
        set_cookie = hdrs.get("set-cookie", "")
        if set_cookie:
            new_cookie = set_cookie.split(";", 1)[0]
        return status, new_cookie, json.loads(data.decode("utf-8"))


class LoginHardeningTests(unittest.TestCase):
    def test_username_bucket_normalizes_and_uniformly_locks_nonexistent_user(self) -> None:
        h = _HubTestHarness(
            login_max_failures=100,
            login_username_max_failures=3,
            login_username_lock_seconds=60,
            login_global_soft_failures=0,
            login_global_max_failures=0,
        )
        self.addCleanup(h.close)
        variants = ["  GhostUser ", "ghostuser", "GHOSTUSER"]
        for idx, name in enumerate(variants):
            st, _, _ = h.login(
                username=name,
                password="wrong",
                headers={"X-Forwarded-For": f"198.51.100.{idx + 1}"},
            )
            self.assertEqual(st, 401)
        st_ghost, _, data_ghost = h.login(
            username="ghostuser",
            password="wrong",
            headers={"X-Forwarded-For": "198.51.100.99"},
        )
        self.assertEqual(st_ghost, 429)
        self.assertFalse(data_ghost["totp_required"])
        # Existing admin with case/space variants hits same uniform 429 structure.
        for idx, name in enumerate([" Admin ", "ADMIN", "admin"]):
            st, _, _ = h.login(
                username=name,
                password="wrong",
                headers={"X-Forwarded-For": f"203.0.113.{idx + 1}"},
            )
            self.assertEqual(st, 401)
        st_admin, _, data_admin = h.login(
            username="admin",
            password="wrong",
            headers={"X-Forwarded-For": "203.0.113.99"},
        )
        self.assertEqual(st_admin, 429)
        self.assertEqual(set(data_admin.keys()), set(data_ghost.keys()))

    def test_global_two_tier_bucket_soft_delay_hard_cap_and_session_exemption(self) -> None:
        h = _HubTestHarness(
            login_max_failures=100,
            login_username_max_failures=100,
            login_global_soft_failures=2,
            login_global_max_failures=4,
            login_global_window_seconds=60,
        )
        self.addCleanup(h.close)
        st, cookie, _ = h.login()
        self.assertEqual(st, 200)
        sleeps: list[float] = []
        for idx in range(4):
            res = auth.attempt_login(
                h.runtime.db,
                h.cfg,
                username=f"u{idx}",
                password="wrong",
                ip=f"198.51.100.{idx + 10}",
                user_agent="ua",
                sleep_fn=sleeps.append,
            )
            self.assertEqual(res["status"], 401)
        self.assertEqual(len(sleeps), 2)
        self.assertGreater(sleeps[0], 0)
        self.assertGreater(sleeps[1], sleeps[0])
        # Hard cap triggers 429 for unauthenticated rotating XFF.
        blocked = auth.attempt_login(
            h.runtime.db, h.cfg, username="admin", password="TestPassword#2026!",
            ip="198.51.100.250", user_agent="ua", sleep_fn=sleeps.append,
        )
        self.assertEqual(blocked["status"], 429)
        # Valid session cookie skips global bucket on HTTP login endpoint.
        st_exempt, _, _ = h.login(
            username="admin", password="TestPassword#2026!", cookie=cookie,
            headers={"X-Forwarded-For": "198.51.100.251"},
        )
        self.assertEqual(st_exempt, 200)

    def test_invalid_recovery_code_under_lock_counts_and_skips_verify_password(self) -> None:
        h = _HubTestHarness(
            login_max_failures=100,
            login_username_max_failures=2,
            login_username_lock_seconds=60,
            login_global_soft_failures=0,
            login_global_max_failures=0,
        )
        self.addCleanup(h.close)
        for i in range(2):
            h.login(username="admin", password="wrong", headers={"X-Forwarded-For": f"198.51.100.{i + 1}"})
        before = h.runtime.db.count_recent_global_failures(0)
        with patch.object(auth, "verify_password", side_effect=AssertionError("must not call verify_password")):
            res = auth.attempt_login(
                h.runtime.db, h.cfg, username="admin", password="wrong",
                ip="198.51.100.55", user_agent="ua", recovery_code="00000-00000-00000-00000-000000",
            )
        self.assertEqual(res["status"], 429)
        after = h.runtime.db.count_recent_global_failures(0)
        self.assertEqual(after, before + 1)

    def test_reverse_proxy_real_client_ip_preserved(self) -> None:
        h = _HubTestHarness(trusted_proxies=())
        self.addCleanup(h.close)
        handler = object.__new__(h.server.RequestHandlerClass)
        handler.client_address = ("172.18.0.1", 50000)
        handler.headers = Message()
        handler.headers["X-Forwarded-For"] = "1.2.3.4, 198.51.100.77"
        self.assertEqual(handler._client_ip(), "198.51.100.77")


class AgentHttpsAndBackoffTests(unittest.TestCase):
    def test_validate_hub_url_and_post_ingest_https_enforcement(self) -> None:
        self.assertEqual(agent.validate_hub_url("https://hub.example/"), "https://hub.example")
        with self.assertRaises(ValueError):
            agent.validate_hub_url("http://hub.example")
        self.assertEqual(agent.validate_hub_url("http://127.0.0.1:8780/", allow_http=True), "http://127.0.0.1:8780")
        with self.assertRaises(ValueError):
            agent.validate_hub_url("ftp://hub.example", allow_http=True)

        called = []
        def sender(url, data, headers, ctx):
            called.append(url)
            return 200, json.dumps({"ok": True, "batch_id": json.loads(data)["batch_id"], "ingested": 0}).encode()

        cfg_deny = agent.AgentConfig("http://127.0.0.1:8780", "tok", "node", allow_http=False)
        self.assertFalse(agent.post_ingest(cfg_deny, {"events": []}, sender=sender))
        self.assertEqual(called, [])

        cfg_allow = agent.AgentConfig("http://127.0.0.1:8780", "tok", "node", allow_http=True)
        self.assertTrue(agent.post_ingest(cfg_allow, {"events": []}, sender=sender))
        self.assertEqual(len(called), 1)

    def test_agent_429_retry_after_backoff(self) -> None:
        self.assertEqual(agent._parse_retry_after("45"), 45.0)
        self.assertEqual(agent._parse_retry_after("999"), 300.0)
        self.assertEqual(agent._parse_retry_after("0"), 1.0)
        self.assertEqual(agent._parse_retry_after("not-a-date"), 60.0)

        with tempfile.TemporaryDirectory() as tmp:
            cfg = agent.AgentConfig("https://hub.example", "tok", "node", state_dir=tmp)
            inst = agent.SecWatchAgent(cfg)
            self.addCleanup(inst.close)

            attempts = []

            def fake_post(c, payload):
                attempts.append(payload)
                if len(attempts) == 1:
                    agent._set_rate_limit_delay(30.0)
                    return False
                agent._set_rate_limit_delay(None)
                return True

            with patch.object(inst, "_collect_events", return_value=[]), \
                 patch.object(agent, "collect_host_metrics", return_value=("Linux", {})), \
                 patch.object(inst, "_collect_net_metrics", return_value={}), \
                 patch.object(agent, "post_ingest", side_effect=fake_post):
                with patch.object(agent.time, "monotonic", return_value=100.0):
                    inst.run_tick(now_mono=100.0)
                self.assertEqual(len(attempts), 1)
                self.assertEqual(inst._backoff_until, 130.0)
                # Inside backoff window: skips HTTP upload.
                inst.run_tick(now_mono=120.0)
                self.assertEqual(len(attempts), 1)
                # Past backoff window: resumes and clears backoff.
                inst.run_tick(now_mono=131.0)
                self.assertEqual(len(attempts), 2)
                self.assertEqual(inst._backoff_until, 0.0)

    def test_http_error_429_invokes_on_rate_limit(self) -> None:
        hdrs = Message()
        hdrs["Retry-After"] = "17"
        err = urllib.error.HTTPError("https://hub.example/api/v2/ingest", 429, "Too Many", hdrs, io.BytesIO(b""))
        delays = []
        with patch.object(agent.urllib.request, "build_opener") as mk_opener:
            mk_opener.return_value.open.side_effect = err
            cfg = agent.AgentConfig("https://hub.example", "tok", "node")
            ok = agent.post_ingest(cfg, {"events": []}, on_rate_limit=delays.append)
        self.assertFalse(ok)
        self.assertEqual(delays, [17.0])


class SudoAndRedactionTests(unittest.TestCase):
    def test_sudo_failure_and_pam_unix_parsing_and_presentation(self) -> None:
        lines = [
            "Dec 13 10:00:00 host sudo: alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id",
            "Dec 13 10:00:01 host sudo: bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow",
            "Dec 13 10:00:02 host sudo: pam_unix(sudo:auth): authentication failure; logname=carol uid=1001 euid=0 tty=/dev/pts/0 ruser=carol rhost= user=carol",
        ]
        events = agent.parse_ssh_auth_lines(lines, now=1700000000)
        self.assertEqual(len(events), 3)

        for ev in events:
            self.assertEqual(ev["rule_id"], "PRIV-103")
            self.assertEqual(ev["severity"], "medium")
            pres = rules.event_presentation(ev)
            self.assertNotIn("请求用 sudo 执行", pres["display_summary"])
            self.assertIn("认证失败或权限不足", pres["display_summary"])

        self.assertEqual(events[0]["target"], "alice")
        self.assertEqual(events[0]["raw"]["command"], "/usr/bin/id")
        self.assertEqual(events[0]["raw"]["outcome"], "auth_failed")
        self.assertEqual(events[1]["target"], "bob")
        self.assertEqual(events[1]["raw"]["outcome"], "not_in_sudoers")
        self.assertEqual(events[2]["target"], "carol")
        self.assertNotEqual(events[2]["target"], "pam_unix(sudo:auth)")

    def test_redaction_bypasses_and_pwd_preservation(self) -> None:
        cases = [
            ("aws configure set aws_secret_access_key ABC123SECRET", "ABC123SECRET"),
            ("_secret_key=ABC123SECRET", "ABC123SECRET"),
            ("a_b_c_d_e_secret_key=ABC123SECRET", "ABC123SECRET"),
            ("docker login -u admin -p Secret123", "Secret123"),
            ("htpasswd -b /etc/nginx/.htpasswd alice Secret123", "Secret123"),
            ("openssl enc -aes-256-cbc -k Secret123 -in a -out b", "Secret123"),
        ]
        for raw, secret in cases:
            scrubbed = redaction.redact_node_secret(raw)
            self.assertNotIn(secret, scrubbed, raw)
            self.assertIn("[已脱敏]", scrubbed, raw)
            self.assertEqual(agent.redact_node_secret(raw), scrubbed, raw)
        self.assertEqual(redaction.redact_node_secret("PWD=/root/app ls"), "PWD=/root/app ls")


class SensitiveAuthAndTotpReplayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.h = _HubTestHarness(
            login_max_failures=3,
            login_username_max_failures=10,
            login_global_soft_failures=0,
            login_global_max_failures=0,
        )
        self.addCleanup(self.h.close)
        _, self.cookie, _ = self.h.login()

    def _enable_2fa(self) -> tuple[str, str]:
        st, _, setup_raw = self.h.request("POST", "/api/auth/2fa/setup", {}, cookie=self.cookie)
        self.assertEqual(st, 200)
        setup = json.loads(setup_raw)
        step = int(time.time()) // 30
        with patch("hub.auth.time.time", return_value=step * 30 + 5):
            st, _, _ = self.h.request(
                "POST", "/api/auth/2fa/enable",
                {"code": auth.totp_code(setup["secret"], step * 30), "setup_token": setup["setup_token"]},
                cookie=self.cookie,
            )
        self.assertEqual(st, 200)
        with patch("hub.auth.time.time", return_value=step * 30 + 5):
            self.assertEqual(self.h.login(totp_code=auth.totp_code(setup["secret"], step * 30))[0], 401)
        with patch("hub.auth.time.time", return_value=(step + 1) * 30 + 5):
            st, fresh_cookie, _ = self.h.login(totp_code=auth.totp_code(setup["secret"], (step + 1) * 30))
        self.assertEqual(st, 200)
        return setup["secret"], fresh_cookie

    def test_change_password_rate_limit_and_lockout_event(self) -> None:
        for _ in range(3):
            st, _, _ = self.h.request(
                "POST", "/api/auth/change-password",
                {"old_password": "wrong", "new_password": "NewPassword#2026!"},
                cookie=self.cookie,
            )
            self.assertEqual(st, 401)
        st, _, _ = self.h.request(
            "POST", "/api/auth/change-password",
            {"old_password": "wrong", "new_password": "NewPassword#2026!"},
            cookie=self.cookie,
        )
        self.assertEqual(st, 429)
        events, _ = self.h.runtime.db.query_events(rule_id="HUB-901", limit=10)
        self.assertTrue(len(events) >= 1)

    def test_totp_replay_blocked_on_regenerate_and_disable(self) -> None:
        secret, cookie = self._enable_2fa()
        base_step = int(time.time()) // 30
        code_next = auth.totp_code(secret, (base_step + 2) * 30)
        with patch("hub.auth.time.time", return_value=(base_step + 2) * 30 + 5):
            # First regenerate succeeds and consumes step+2.
            st1, _, _ = self.h.request(
                "POST", "/api/auth/2fa/recovery-codes/regenerate",
                {"password": "TestPassword#2026!", "code": code_next},
                cookie=cookie,
            )
            self.assertEqual(st1, 200)
            # Replaying the exact same TOTP code on regenerate fails.
            st2, _, _ = self.h.request(
                "POST", "/api/auth/2fa/recovery-codes/regenerate",
                {"password": "TestPassword#2026!", "code": code_next},
                cookie=cookie,
            )
            self.assertEqual(st2, 400)
            # Replaying the exact same TOTP code on disable also fails.
            st3, _, _ = self.h.request(
                "POST", "/api/auth/2fa/disable",
                {"password": "TestPassword#2026!", "code": code_next},
                cookie=cookie,
            )
            self.assertEqual(st3, 400)


class IngestWebhookCsvCspTests(unittest.TestCase):
    def test_collectors_cap_and_listening_ports_validation(self) -> None:
        h = _HubTestHarness()
        self.addCleanup(h.close)
        token, token_hash = auth.generate_agent_token()
        h.runtime.db.create_node("n1", "node-1", token_hash)
        hdrs = {"Authorization": f"Bearer {token}"}
        # Too many collectors rejected.
        st, _, _ = h.request("POST", "/api/v2/ingest", {
            "batch_id": "b1", "collectors": [f"c{i}" for i in range(65)], "events": [],
        }, headers=hdrs)
        self.assertEqual(st, 400)
        # 50 collectors deduplicated and capped to 32.
        st, _, _ = h.request("POST", "/api/v2/ingest", {
            "batch_id": "b2", "collectors": [f"c{i}" for i in range(50)], "events": [],
        }, headers=hdrs)
        self.assertEqual(st, 200)
        self.assertEqual(len(h.runtime.db.get_node("n1")["collectors"]), 32)
        # Invalid listening_ports inner fields rejected.
        for bad_port in (
            {"port": "443"},
            {"port": 70000},
            {"port": 443, "extra": "x"},
            {"port": 443, "process": "x" * 200},
            {"port": 443, "pid": True},
        ):
            st, _, _ = h.request("POST", "/api/v2/ingest", {
                "batch_id": "b3", "listening_ports": [bad_port], "events": [],
            }, headers=hdrs)
            self.assertEqual(st, 400, bad_port)
        # Agent download endpoint shares node rate limit.
        with patch.object(h.runtime, "reserve_ingest_budget", return_value=42):
            st, rh, _ = h.request("GET", "/api/v1/agent/script", headers=hdrs)
            self.assertEqual(st, 429)
            self.assertEqual(rh.get("retry-after"), "42")

    def test_webhook_ssrf_blocks_private_loopback_and_dns(self) -> None:
        for bad in (
            "http://127.0.0.1/hook",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/hook",
            "http://192.168.1.1/hook",
            "http://[::1]/hook",
            "http://localhost/hook",
            "http://2130706433/hook",
            "http://0x7f000001/hook",
            "http://metadata.google.internal/hook",
        ):
            self.assertFalse(notifier.is_safe_webhook_url(bad), bad)
        self.assertTrue(notifier.is_safe_webhook_url("https://hooks.example.com/alert"))
        fake_info = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
        with patch.object(notifier.socket, "getaddrinfo", return_value=fake_info):
            with self.assertRaises(OSError):
                notifier._resolve_public_webhook_addrs("evil.example.com", 443)

    def test_csv_zero_width_cf_neutralization(self) -> None:
        for sample in ("\u200b=1+1", "\ufeff@x", "\u200d-2", "\u2060+1"):
            out = hub_app._csv_safe_cell(sample)
            self.assertTrue(out.startswith("'"), repr(sample))
        self.assertEqual(hub_app._csv_safe_cell("normal"), "normal")

    def test_csp_header_and_compose_hardening(self) -> None:
        h = _HubTestHarness()
        self.addCleanup(h.close)
        st, hdrs, _ = h.request("GET", "/")
        self.assertEqual(st, 200)
        csp = hdrs.get("content-security-policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertIn("script-src 'self' 'unsafe-inline'", csp)
        self.assertIn("style-src 'self' 'unsafe-inline'", csp)
        self.assertIn("img-src 'self' data:", csp)
        self.assertIn("connect-src 'self'", csp)
        self.assertIn("object-src 'none'", csp)
        self.assertIn("base-uri 'none'", csp)
        self.assertIn("form-action 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("frame-src 'none'", csp)
        compose = (ROOT / "secwatch-hub" / "docker-compose.yml").read_text(encoding="utf-8")
        for needle in ("read_only: true", "tmpfs:", "cap_drop:", "- ALL", "no-new-privileges:true"):
            self.assertIn(needle, compose)

    def test_analytics_cache_invalidated_on_node_and_whitelist_mutation(self) -> None:
        h = _HubTestHarness()
        self.addCleanup(h.close)
        h.runtime.db.create_node("n1", "n1", "h1")
        h.runtime.db._analytics_cache[("k",)] = (time.monotonic(), {"cached": True})
        wl = h.runtime.db.create_whitelist(src_ip_or_cidr="203.0.113.10")
        self.assertEqual(len(h.runtime.db._analytics_cache), 0)
        h.runtime.db._analytics_cache[("k",)] = (time.monotonic(), {"cached": True})
        self.assertTrue(h.runtime.db.delete_whitelist(wl["id"]))
        self.assertEqual(len(h.runtime.db._analytics_cache), 0)
        h.runtime.db._analytics_cache[("k",)] = (time.monotonic(), {"cached": True})
        self.assertTrue(h.runtime.db.delete_node("n1"))
        self.assertEqual(len(h.runtime.db._analytics_cache), 0)


class FinalAuthTests(unittest.TestCase):
    def setUp(self):
        self.h = _HubTestHarness(login_global_soft_failures=0)
        self.addCleanup(self.h.close)
        self.rt = self.h.runtime
        self.db = self.rt.db
        self.uid = self.db.get_user_by_username("admin")["id"]

    def test_recovery_budgets_precede_password_and_mask_history(self):
        codes, hashes = auth.generate_recovery_codes()
        self.db.set_user_totp(self.uid, auth.generate_totp_secret(), True, recovery_code_hashes=hashes)
        self.rt.config = replace(self.rt.config, login_max_failures=1)
        now = int(time.time())
        with patch.object(auth.time, "time", return_value=now):
            self.db.record_login_attempt("127.0.0.1", False, "admin")
            with patch.object(auth, "verify_password", return_value=False) as verify:
                for _ in range(5):
                    self.assertEqual(self.h.login(recovery_code=codes[0])[0], 429)
                for code in codes[:2]:
                    self.assertEqual(self.h.login(recovery_code=code)[0], 429)
                self.assertEqual(verify.call_count, 5)
            self.assertTrue(self.db.has_unused_recovery_code(self.uid, hashes[0]))
            history = self.db.list_login_history()
            self.assertEqual(sum(r["reason"] == "recovery_auth_failed" for r in history), 5)
            self.assertNotIn(hashes[0][:16], json.dumps(history))
            self.assertNotIn(codes[0], json.dumps(history))
            # Even with a different account filter the per-code budget remains active.
            self.assertEqual(self.db.recovery_retry_after(-1, "rc_fail:" + hashes[0][:16], now), 900)
        with patch.object(auth.time, "time", return_value=now + 900):
            self.assertEqual(self.h.login(recovery_code=codes[0])[0], 200)
            self.assertFalse(self.db.has_unused_recovery_code(self.uid, hashes[0]))

    def test_concurrent_recovery_code_has_one_winner(self):
        codes, hashes = auth.generate_recovery_codes()
        self.db.set_user_totp(self.uid, auth.generate_totp_secret(), True, recovery_code_hashes=hashes)
        self.rt.config = replace(self.rt.config, login_max_failures=1)
        self.db.record_login_attempt("127.0.0.1", False, "admin")
        barrier = threading.Barrier(2)
        checked = threading.local()
        original = self.db.has_unused_recovery_code
        def check(*args):
            unused = original(*args)
            if not getattr(checked, "done", False):
                checked.done = True
                barrier.wait(timeout=5)
            return unused
        with patch.object(self.db, "has_unused_recovery_code", side_effect=check), \
             patch.object(auth, "verify_password", wraps=auth.verify_password) as verify, \
             ThreadPoolExecutor(2) as pool:
            statuses = list(pool.map(lambda _: self.h.login(recovery_code=codes[0])[0], range(2)))
        self.assertCountEqual(statuses, [200, 429])
        self.assertEqual(verify.call_count, 1)
        self.assertFalse(original(self.uid, hashes[0]))

    def test_fixed_deadlines_and_real_retry_header(self):
        self.rt.config = cfg = replace(self.rt.config, login_window_seconds=300,
            login_lock_seconds=60, login_max_failures=2, login_username_max_failures=2,
            login_global_max_failures=2)
        now = int(time.time())
        with patch.object(auth.time, "time", return_value=now):
            for _ in range(2):
                self.db.record_login_attempt("192.0.2.1", False, "ADMIN", account_id=self.uid)
        for dt in (0, 59, 60, 61, 299):
            with patch.object(auth.time, "time", return_value=now + dt):
                for args in ({"username": "Admin"}, {"account_id": self.uid}, {"check_global": True}, {}):
                    ip = "192.0.2.2" if args else "192.0.2.1"
                    self.assertEqual(auth.check_login_rate_limit(self.db, cfg, ip, **args),
                                     (dt >= 60, max(0, 60 - dt)))
                if dt == 59:
                    st, hdrs, _ = self.h.request("POST", "/api/auth/login", {"username":"admin", "password":"wrong"})
                    self.assertEqual((st, hdrs["retry-after"]), (429, "1"))

    def test_scope_alerts_commit_once_and_rollback_is_silent(self):
        cfg = replace(self.rt.config, login_max_failures=9, login_username_max_failures=2,
                      login_global_max_failures=3)
        def fail(ip, username):
            auth.record_auth_failure(self.db, cfg, ip, username, "fixture", "bad_password",
                                     None, self.rt.emit_hub_lockout_event)
        with patch.object(self.rt, "publish_event") as sent, patch.object(self.rt.notifier, "notify_event_async") as wake:
            with self.assertRaises(RuntimeError), self.db.tx(immediate=True):
                fail("192.0.2.1", "alice")
                fail("192.0.2.2", "Alice")
                raise RuntimeError("rollback")
            self.assertEqual(self.db.query_events(rule_id="HUB-901")[1], 0)
            sent.assert_not_called()
            wake.assert_not_called()
            with self.db.tx(immediate=True):
                fail("192.0.2.1", "alice")
                fail("192.0.2.2", "Alice")
                fail("192.0.2.3", "alice")
                fail("192.0.2.4", "alice")
                sent.assert_not_called()
            self.assertEqual(wake.call_count, 2)
            self.assertEqual([c.args[0]["raw"]["scope"] for c in sent.call_args_list], ["username", "global"])
            for c in sent.call_args_list:
                self.assertNotIn("锁定 IP", c.args[0]["title"])
                self.assertEqual(c.args[0]["src_ip"], "")

    def test_sensitive_routes_share_two_slots(self):
        _, cookie, _ = self.h.login()
        with self.rt.sensitive_slots, self.rt.sensitive_slots, patch.object(hub_app, "verify_password") as check:
            for route in ("change-password", "2fa/disable", "2fa/recovery-codes/regenerate",
                          "2fa/recovery-rebind/start"):
                st, hdrs, _ = self.h.request("POST", "/api/auth/" + route, {}, cookie=cookie)
                self.assertEqual((st, hdrs.get("retry-after")), (429, "1"))
            check.assert_not_called()
        self.assertNotEqual(self.h.request("POST", "/api/auth/change-password", {}, cookie=cookie)[0], 429)

    def test_enrollment_atomic_step_rollback_and_concurrent_replay(self):
        secret = auth.generate_totp_secret()
        with self.assertRaises(RuntimeError), self.db.tx(immediate=True):
            self.db.set_user_totp(self.uid, secret, True, matched_step=100)
            raise RuntimeError("rollback")
        self.assertFalse(self.db.get_user_by_id(self.uid)["totp_enabled"])
        self.db.set_user_totp(self.uid, secret, True, matched_step=100)
        version = self.db.get_user_by_id(self.uid)["auth_version"]
        def regenerate(step):
            return self.db.replace_recovery_codes_with_totp(self.uid, ["fixture"], auth_version=version,
                                                           matched_step=step)
        self.assertEqual(regenerate(100), "replay")
        with self.assertRaises(RuntimeError), self.db.tx(immediate=True):
            self.assertEqual(regenerate(101), "ok")
            raise RuntimeError("rollback")
        with ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(pool.map(regenerate, [101, 101]), ["ok", "replay"])
        self.assertEqual(self.db.disable_user_totp_with_step(self.uid, auth_version=version, matched_step=102), "ok")
        self.assertEqual(self.db.get_user_by_id(self.uid)["totp_last_step"], -1)

    def test_cache_generation_nested_rollback_and_inflight_query(self):
        self.db.query_cross_node_ips()
        gen = self.db._cache_generation
        with self.assertRaises(RuntimeError), self.db.tx():
            self.db.create_whitelist(src_ip_or_cidr="192.0.2.8")
            self.assertTrue(self.db._analytics_cache)
            raise RuntimeError("rollback")
        self.assertEqual(self.db._cache_generation, gen)
        self.assertTrue(self.db._analytics_cache)
        original = self.db.cross_node_ips_sql
        started, resume = threading.Event(), threading.Event()
        def pause():
            started.set()
            self.assertTrue(resume.wait(5))
            return original()
        with patch.object(self.db, "cross_node_ips_sql", side_effect=pause), ThreadPoolExecutor(1) as pool:
            pending = pool.submit(self.db.query_cross_node_ips, window="7d")
            self.assertTrue(started.wait(5))
            try:
                with self.db.tx():
                    wl = self.db.create_whitelist(src_ip_or_cidr="192.0.2.8")
                    self.db.delete_whitelist(wl["id"])
                    self.assertEqual(self.db._cache_generation, gen)
                self.assertEqual(self.db._cache_generation, gen + 1)
            finally:
                resume.set()
            self.assertFalse(pending.result()["cached"])
            self.assertFalse(self.db._analytics_cache)

    def test_unicode_migration_preserves_original(self):
        path = str(self.h.data_dir / "legacy.db")
        original = "\u2003Änne\u2003"
        with sqlite3.connect(path) as conn:
            conn.execute("CREATE TABLE login_attempts(id INTEGER PRIMARY KEY, ip TEXT, ts INTEGER, success INTEGER, username TEXT)")
            conn.executemany("INSERT INTO login_attempts(ip,ts,success,username) VALUES ('x',1,0,?)",
                             [(original,)] * 513)
        conn.close()
        legacy = db.Database(path)
        self.addCleanup(legacy.close)
        self.assertEqual(legacy.count_recent_username_failures("änne", 0), 513)
        self.assertEqual(legacy.list_login_history(1)[0]["username"], original)
        self.assertIsNone(self.db.get_user_by_username("ADMIN"))


class TransportAndCollectorTests(unittest.TestCase):
    def test_explicit_channel_and_legacy_private_webhook(self):
        url = "https://api.telegram.org/example"
        with patch.object(notifier.urllib.request, "build_opener") as build:
            build.return_value.open.return_value.__enter__.return_value.status = 200
            self.assertFalse(notifier.default_http_post("https://127.0.0.1/", {})[0])
            build.assert_not_called()
            for channel in ("webhook", "telegram"):
                self.assertTrue(notifier.default_http_post(url, {}, channel=channel)[0])
                handlers = build.call_args.args
                proxies = [h.proxies for h in handlers if isinstance(h, notifier.urllib.request.ProxyHandler)]
                self.assertEqual(proxies, [{}] if channel == "webhook" else [])
                self.assertEqual(any(isinstance(h, notifier._PublicHTTPSHandler) for h in handlers),
                                 channel == "webhook")

    def test_socket_deadline_and_candidate_cap(self):
        addresses = [(socket.AF_INET, f"8.8.8.{i}", 443) for i in range(1, 12)]
        with patch.object(notifier, "_resolve_public_webhook_addrs", return_value=addresses), \
             patch.object(socket, "create_connection", side_effect=OSError) as dial:
            with patch.object(time, "monotonic", return_value=100), self.assertRaises(OSError):
                notifier._connect_public_socket("example.org", 443, 5)
            self.assertEqual(dial.call_count, 8)
            dial.reset_mock()
            with patch.object(time, "monotonic", side_effect=[100, 100, 104, 105]), self.assertRaises(socket.timeout):
                notifier._connect_public_socket("example.org", 443, 5)
            self.assertEqual([call.args[1] for call in dial.call_args_list], [5, 1])

    def test_redaction_bounded_options(self):
        for redact in (agent.redact_node_secret, redaction.redact_node_secret):
            start = time.perf_counter()
            for n in (24, 200):
                redact("aws configure set " + "--a " * n + "nomatch")
                redact("htpasswd " + "-a " * n)
                redact("_" * (n * 10) + "nomatch")
            self.assertLess(time.perf_counter() - start, 1.0)
            for options in ("--region us-east-1 ", "--profile=test ", "--a " * 16):
                self.assertNotIn("ExampleValue", redact("aws configure set " + options +
                                                        "aws_secret_access_key ExampleValue"))

    def test_sudo_metadata_and_pam_identity(self):
        nested = "sudo: alice : COMMAND=/bin/echo sudo: pam_unix(sudo:auth): authentication failure; user=bob"
        ev, = agent.parse_ssh_auth_lines([nested], now=1700000000)
        self.assertEqual((ev["target"], ev["raw"]["outcome"]), ("alice", "command"))
        for field in ("TTY", "PWD", "USER", "TSID", "ENV"):
            line = f"sudo: alice : {field}=/tmp/authentication failure ; COMMAND=/bin/grep NOT in sudoers"
            ev, = agent.parse_ssh_auth_lines([line], now=1700000000)
            self.assertEqual((ev["severity"], ev["raw"]["outcome"]), ("high", "command"))
            ev["raw"].pop("outcome")
            self.assertIn("请求用 sudo", rules.event_presentation(ev)["display_summary"])
        self.assertIn("请求用 sudo", rules._privilege_summary(
            dict(line="sudo: alice : authentication failure", command="id", outcome="command"), "alice"))
        for fields, name in (("logname=ops ruser=bob user=alice", "alice"),
                             ("logname=ops ruser=bob", "bob"), ("logname=ops", "ops"), ("uid=1", "unknown")):
            ev, = agent.parse_ssh_auth_lines(["sudo: pam_unix(sudo:auth): authentication failure; " + fields],
                                             now=1700000000)
            self.assertEqual(ev["target"], name)
            for key, val in (item.split("=") for item in fields.split() if not item.startswith("uid=")):
                self.assertEqual(ev["raw"][key], val)

    def test_listening_compatibility(self):
        for item in ({"port": 0}, {"port": 0, "proto": "tcp"}, {"port": 65535, "proto": "udp"}):
            self.assertTrue(rules.is_valid_listening_port(item))
        for proto in ("", None, [], "icmp", "TCP"):
            self.assertFalse(rules.is_valid_listening_port({"port": 1, "proto": proto}))
        ports, _ = agent.parse_ss_output("\n".join(f"tcp LISTEN 0 128 0.0.0.0:{p} 0.0.0.0:*"
                                                    for p in (0, 443)), (), (), (32768, 60999))
        self.assertEqual([p["port"] for p in ports], [443])

    def test_slow_tick_and_multi_batch_rate_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            inst = agent.SecWatchAgent(agent.AgentConfig("https://hub.example", "tok", "node", state_dir=tmp))
            self.addCleanup(inst.close)
            sent = []
            def post(cfg, payload):
                self.assertIsNone(agent._get_rate_limit_delay())
                sent.append(payload["events"][0]["id"])
                if len(sent) == 2:
                    agent._set_rate_limit_delay(30)
                return len(sent) == 1

            with patch.object(inst, "_collect_events", return_value=[]), \
                 patch.object(agent, "collect_host_metrics", return_value=("Linux", {})), \
                 patch.object(inst, "_collect_net_metrics", return_value={}), \
                 patch.object(inst.queue, "peek", side_effect=[([{"id": i}], i) for i in (1, 2, 2)]), \
                 patch.object(inst.queue, "confirm") as ack, patch.object(agent, "post_ingest", post), \
                 patch.object(time, "monotonic", return_value=130):
                inst.run_tick(now_mono=100)
                self.assertIsNone(agent._get_rate_limit_delay())
                self.assertEqual(inst._backoff_until, 160)
                inst.run_tick(now_mono=145)
                self.assertEqual(sent, [1, 2])
                inst.run_tick(now_mono=161)
                self.assertEqual(sent, [1, 2, 2])
                self.assertLessEqual(inst._backoff_until, 161)
                ack.assert_called_once_with(1)


class PostV301HardeningTests(unittest.TestCase):
    def test_2fa_account_delays_instead_of_hard_429_under_username_bucket(self) -> None:
        h = _HubTestHarness(
            login_max_failures=100,
            login_username_max_failures=2,
            login_username_lock_seconds=60,
            login_global_soft_failures=0,
            login_global_max_failures=0,
        )
        self.addCleanup(h.close)
        uid = h.runtime.db.get_user_by_username("admin")["id"]
        secret = auth.generate_totp_secret()
        h.runtime.db.set_user_totp(uid, secret, True)
        # Trigger username bucket from distinct IPs so IP bucket stays clear.
        for i in range(2):
            res = auth.attempt_login(
                h.runtime.db, h.cfg, username="admin", password="wrong",
                ip=f"198.51.100.{i + 1}", user_agent="ua",
            )
            self.assertEqual(res["status"], 401)
        slept = []
        ok_res = auth.attempt_login(
            h.runtime.db, h.cfg, username="admin", password="TestPassword#2026!",
            ip="198.51.100.99", user_agent="ua", totp_input=auth.totp_code(secret),
            sleep_fn=slept.append,
        )
        self.assertEqual(ok_res["status"], 200)
        self.assertTrue(slept and slept[0] > 0)
        # Success advanced username watermark: next single failure does NOT lock immediately.
        self.assertEqual(auth.check_login_rate_limit(h.runtime.db, h.cfg, "198.51.100.200", username="admin"), (True, 0))

    def test_non_2fa_hard_lock_and_cli_unlock_without_deleting_audit(self) -> None:
        from hub import cli
        import os
        h = _HubTestHarness(
            login_max_failures=100,
            login_username_max_failures=2,
            login_username_lock_seconds=60,
            login_global_soft_failures=0,
            login_global_max_failures=0,
        )
        self.addCleanup(h.close)
        for i in range(2):
            st, _, _ = h.login(password="wrong", headers={"X-Forwarded-For": f"198.51.100.{i + 1}"})
            self.assertEqual(st, 401)
        # Non-2FA account is hard-locked.
        st_locked, _, _ = h.login(password="TestPassword#2026!", headers={"X-Forwarded-For": "198.51.100.50"})
        self.assertEqual(st_locked, 429)
        before_rows = len(h.runtime.db.list_login_history(50))
        # Unknown user returns non-zero without altering DB.
        rc_missing = cli.main(["unlock", "--username", "no-such-user", "--db-path", str(h.cfg.db_path)])
        self.assertEqual(rc_missing, 1)
        # Unlock real admin: succeeds immediately, keeps audit rows intact.
        out = []
        with patch("builtins.print", side_effect=lambda *a, **kw: out.append(" ".join(str(x) for x in a))):
            rc_ok = cli.main(["unlock", "--username", "admin", "--db-path", str(h.cfg.db_path)])
        self.assertEqual(rc_ok, 0)
        self.assertIn("2", "\n".join(out))
        self.assertEqual(len(h.runtime.db.list_login_history(50)), before_rows)
        st_ok, _, _ = h.login(password="TestPassword#2026!", headers={"X-Forwarded-For": "198.51.100.51"})
        self.assertEqual(st_ok, 200)

    def test_private_webhook_toggle_allows_rfc1918_but_still_blocks_loopback_and_metadata(self) -> None:
        self.assertFalse(notifier.is_safe_webhook_url("http://192.168.1.10/hook"))
        self.assertTrue(notifier.is_safe_webhook_url("http://192.168.1.10/hook", allow_private=True))
        self.assertTrue(notifier.is_safe_webhook_url("http://10.0.0.5:9000/hook", allow_private=True))
        for always_bad in (
            "http://127.0.0.1/hook",
            "http://[::1]/hook",
            "http://localhost/hook",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/hook",
        ):
            self.assertFalse(notifier.is_safe_webhook_url(always_bad, allow_private=True), always_bad)
        fake_loopback = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 80))]
        with patch.object(notifier.socket, "getaddrinfo", return_value=fake_loopback):
            with self.assertRaises(OSError):
                notifier._resolve_public_webhook_addrs("internal.service", 80, allow_private=True)

    def test_login_attempts_cleanup_preserves_recent_windows(self) -> None:
        h = _HubTestHarness(
            login_max_failures=100,
            login_username_max_failures=2,
            login_username_lock_seconds=60,
        )
        self.addCleanup(h.close)
        now = int(time.time())
        with h.runtime.db.tx(immediate=True) as conn:
            conn.execute(
                "INSERT INTO login_attempts(ip, ts, success, username, username_norm, user_agent, reason) VALUES (?, ?, 0, 'admin', 'admin', 'old', 'bad_password')",
                ("198.51.100.1", now - 10 * 86400),
            )
            conn.execute(
                "INSERT INTO login_attempts(ip, ts, success, username, username_norm, user_agent, reason) VALUES (?, ?, 0, 'admin', 'admin', 'new', 'bad_password')",
                ("198.51.100.2", now - 10),
            )
            conn.execute(
                "INSERT INTO login_attempts(ip, ts, success, username, username_norm, user_agent, reason) VALUES (?, ?, 0, 'admin', 'admin', 'new', 'bad_password')",
                ("198.51.100.3", now - 5),
            )
        h.runtime.db.cleanup_expired(high_days=90, medium_days=30, info_days=14)
        self.assertEqual(len(h.runtime.db.list_login_history(50)), 2)
        allowed, _ = auth.check_login_rate_limit(h.runtime.db, h.cfg, "198.51.100.9", username="admin")
        self.assertFalse(allowed)

    def test_sudo_repeated_failures_escalate_to_high_per_actor(self) -> None:
        state_map: dict[str, list[int]] = {}
        line_alice = "sudo: alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id"
        line_bob = "sudo: bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/id"
        ev1 = agent.parse_ssh_auth_lines([line_alice], now=1000, sudo_fail_state=state_map)[0]
        ev2 = agent.parse_ssh_auth_lines([line_alice], now=1060, sudo_fail_state=state_map)[0]
        ev_bob = agent.parse_ssh_auth_lines([line_bob], now=1070, sudo_fail_state=state_map)[0]
        ev3 = agent.parse_ssh_auth_lines([line_alice], now=1120, sudo_fail_state=state_map)[0]
        self.assertEqual(ev1["severity"], "medium")
        self.assertEqual(ev2["severity"], "medium")
        self.assertEqual(ev_bob["severity"], "medium")
        self.assertEqual(ev3["severity"], "high")
        self.assertEqual(ev3["raw"]["recent_fail_count"], 3)
        self.assertIn("累计失败 3 次", ev3["summary"])
        pres = rules.event_presentation(ev3)
        self.assertIn("累计失败 3 次", pres["display_summary"])

    def test_thread_local_rate_limit_delay_isolation(self) -> None:
        results = {}
        barrier = threading.Barrier(2)
        def worker(name, val):
            agent._set_rate_limit_delay(val)
            barrier.wait(timeout=5)
            results[name] = agent._get_rate_limit_delay()
            agent._set_rate_limit_delay(None)
        t1 = threading.Thread(target=worker, args=("a", 12.0))
        t2 = threading.Thread(target=worker, args=("b", 45.0))
        t1.start(); t2.start(); t1.join(); t2.join()
        self.assertEqual(results, {"a": 12.0, "b": 45.0})

    def test_known_login_ip_exempt_from_global_flood_but_still_subject_to_ip_lock(self) -> None:
        h = _HubTestHarness(
            login_max_failures=2,
            login_lock_seconds=60,
            login_username_max_failures=100,
            login_global_soft_failures=2,
            login_global_max_failures=4,
            login_global_window_seconds=60,
        )
        self.addCleanup(h.close)
        user = h.runtime.db.get_user_by_username("admin")
        secret = auth.generate_totp_secret()
        now = int(time.time())
        step = now // 30
        h.runtime.db.set_user_totp(user["id"], secret, True, auth_version=user["auth_version"], matched_step=step - 1)
        # First successful login from known admin IP.
        first = auth.attempt_login(
            h.runtime.db, h.cfg, username="admin", password="TestPassword#2026!",
            ip="198.51.100.5", user_agent="ua", totp_input=auth.totp_code(secret, for_time=now),
        )
        self.assertTrue(first["ok"])
        # Flood global bucket from rotating unknown IPs.
        for idx in range(4):
            res = auth.attempt_login(
                h.runtime.db, h.cfg, username="admin", password="wrong",
                ip=f"198.51.100.{idx + 10}", user_agent="ua", sleep_fn=lambda _: None,
            )
            self.assertEqual(res["status"], 401)
        # Unknown IP is blocked BEFORE PBKDF2.
        with patch.object(auth, "verify_password", side_effect=AssertionError("must not verify")) as vp:
            blocked = auth.attempt_login(
                h.runtime.db, h.cfg, username="admin", password="TestPassword#2026!",
                ip="198.51.100.250", user_agent="ua",
                totp_input=auth.totp_code(secret, for_time=now + 30),
                sleep_fn=lambda _: None,
            )
        self.assertEqual(blocked["status"], 429)
        vp.assert_not_called()
        # Known IP without session cookie bypasses global soft delay and hard cap.
        sleeps: list[float] = []
        allowed_known = auth.attempt_login(
            h.runtime.db, h.cfg, username="admin", password="TestPassword#2026!",
            ip="198.51.100.5", user_agent="ua",
            totp_input=auth.totp_code(secret, for_time=now + 30),
            sleep_fn=sleeps.append,
        )
        self.assertTrue(allowed_known["ok"])
        self.assertEqual(sleeps, [])
        # Successful login from known IP does NOT clear global bucket for unknown IPs.
        still_blocked = auth.attempt_login(
            h.runtime.db, h.cfg, username="admin", password="TestPassword#2026!",
            ip="198.51.100.251", user_agent="ua",
            totp_input=auth.totp_code(secret, for_time=now + 60),
            sleep_fn=lambda _: None,
        )
        self.assertEqual(still_blocked["status"], 429)
        # Spoofing the known IP with wrong passwords still hits the per-IP hard lock.
        for _ in range(2):
            bad = auth.attempt_login(
                h.runtime.db, h.cfg, username="admin", password="wrong",
                ip="198.51.100.5", user_agent="ua", sleep_fn=lambda _: None,
            )
            self.assertEqual(bad["status"], 401)
        ip_locked = auth.attempt_login(
            h.runtime.db, h.cfg, username="admin", password="TestPassword#2026!",
            ip="198.51.100.5", user_agent="ua",
            totp_input=auth.totp_code(secret, for_time=now + 60),
            sleep_fn=lambda _: None,
        )
        self.assertEqual(ip_locked["status"], 429)

    def test_sudo_cursor_reset_recovery_does_not_double_count_persistent_state(self) -> None:
        sudo_rec = {
            "SYSLOG_IDENTIFIER": "sudo",
            "_EXE": "/usr/bin/sudo",
            "_UID": "1000",
            "MESSAGE": "alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id",
        }
        state = agent.StateStore("/tmp/secwatch-unused-test-state.json")
        state.data = {}
        with patch.object(agent.shutil, "which", return_value="/usr/bin/journalctl"):
            with patch.object(agent, "_read_journal", return_value=([sudo_rec, sudo_rec], False)):
                ev_round1 = agent.collect_ssh_auth(state, 100)
            priv1 = [e for e in ev_round1 if e["rule_id"] == "PRIV-103"]
            self.assertEqual([e["severity"] for e in priv1], ["medium", "medium"])
            self.assertEqual(len(state.data["sudo_fail_ts"]["alice"]), 2)
            # Simulate cursor_reset recovery re-reading the same 2 records.
            with patch.object(agent, "_read_journal", return_value=([sudo_rec, sudo_rec], True)):
                ev_recovery = agent.collect_ssh_auth(state, 100)
            priv_rec = [e for e in ev_recovery if e["rule_id"] == "PRIV-103"]
            self.assertEqual([e["severity"] for e in priv_rec], ["medium", "medium"])
            self.assertEqual(len(state.data["sudo_fail_ts"]["alice"]), 2)
            # Next normal round with 1 new failure reaches 3 and escalates.
            with patch.object(agent, "_read_journal", return_value=([sudo_rec], False)):
                ev_round3 = agent.collect_ssh_auth(state, 100)
            priv3 = [e for e in ev_round3 if e["rule_id"] == "PRIV-103"]
            self.assertEqual([e["severity"] for e in priv3], ["high"])
            self.assertEqual(priv3[0]["raw"]["recent_fail_count"], 3)

    def test_invalid_recovery_code_under_global_or_ip_lock_does_not_write_db_or_spam_hub901(self) -> None:
        h = _HubTestHarness(
            login_max_failures=2,
            login_lock_seconds=60,
            login_username_max_failures=100,
            login_global_soft_failures=0,
            login_global_max_failures=3,
            login_global_window_seconds=60,
        )
        self.addCleanup(h.close)
        # Lock global bucket with 3 rotating IPs.
        for idx in range(3):
            res = auth.attempt_login(
                h.runtime.db, h.cfg, username=f"u{idx}", password="wrong",
                ip=f"198.51.100.{idx + 10}", user_agent="ua", sleep_fn=lambda _: None,
            )
            self.assertEqual(res["status"], 401)
        before_rows = len(h.runtime.db.list_login_history(50))
        lockout_calls = []
        for idx in range(5):
            r = auth.attempt_login(
                h.runtime.db, h.cfg, username="admin", password="wrong",
                ip=f"203.0.113.{idx + 1}", user_agent="ua", recovery_code="GARBAGE-CODE",
                stage_lockout=lambda ip, lim, scope: lockout_calls.append((ip, lim, scope)),
                sleep_fn=lambda _: None,
            )
            self.assertEqual(r["status"], 429)
        self.assertEqual(len(h.runtime.db.list_login_history(50)), before_rows)
        self.assertEqual(lockout_calls, [])

    def test_x_real_ip_rejects_trusted_proxy_and_loopback(self) -> None:
        h = _HubTestHarness(trusted_proxies=())
        self.addCleanup(h.close)
        handler = object.__new__(h.server.RequestHandlerClass)
        handler.client_address = ("172.18.0.1", 50000)
        for bad in ("127.0.0.1", "10.0.0.5", "192.168.1.1"):
            handler.headers = Message()
            handler.headers["X-Real-IP"] = bad
            self.assertEqual(handler._client_ip(), "172.18.0.1")
        handler.headers = Message()
        handler.headers["X-Real-IP"] = "198.51.100.88"
        self.assertEqual(handler._client_ip(), "198.51.100.88")

    def test_cli_unlock_global_watermark_monotonic_after_cleanup_and_audits(self) -> None:
        from hub import cli
        import os
        h = _HubTestHarness(
            login_max_failures=100,
            login_username_max_failures=100,
            login_global_soft_failures=0,
            login_global_max_failures=2,
            login_global_window_seconds=60,
        )
        self.addCleanup(h.close)
        for idx in range(2):
            r = auth.attempt_login(
                h.runtime.db, h.cfg, username=f"u{idx}", password="wrong",
                ip=f"198.51.100.{idx + 1}", user_agent="ua", sleep_fn=lambda _: None,
            )
            self.assertEqual(r["status"], 401)
        blocked = auth.attempt_login(
            h.runtime.db, h.cfg, username="admin", password="TestPassword#2026!",
            ip="198.51.100.99", user_agent="ua", sleep_fn=lambda _: None,
        )
        self.assertEqual(blocked["status"], 429)
        before_rows = len(h.runtime.db.list_login_history(50))
        self.assertEqual(cli.main(["unlock", "--db-path", str(h.cfg.db_path)]), 2)
        with patch.dict(os.environ, {"SECWATCH_LOGIN_GLOBAL_MAX_FAILURES": "2"}):
            rc = cli.main(["unlock", "--global", "--db-path", str(h.cfg.db_path)])
        self.assertEqual(rc, 0)
        # Audit rows preserved and HUB-900 event recorded.
        self.assertEqual(len(h.runtime.db.list_login_history(50)), before_rows)
        ev_rows = h.runtime.db._conn.execute(
            "SELECT rule_id, status, raw_json FROM events WHERE rule_id = 'HUB-900'"
        ).fetchall()
        self.assertTrue(any('"unlock_global"' in r["raw_json"] and r["status"] == "resolved" for r in ev_rows))
        # New IP can now log in.
        ok = auth.attempt_login(
            h.runtime.db, h.cfg, username="admin", password="TestPassword#2026!",
            ip="198.51.100.99", user_agent="ua", sleep_fn=lambda _: None,
        )
        self.assertEqual(ok["status"], 200)
        # Deleting all login_attempts rows must not regress login_global_reset_id watermark.
        first_reset = h.runtime.db._global_reset_id()
        self.assertGreater(first_reset, 0)
        with h.runtime.db.tx(immediate=True) as conn:
            conn.execute("DELETE FROM login_attempts")
        self.assertEqual(cli.main(["unlock", "--global", "--db-path", str(h.cfg.db_path)]), 0)
        self.assertGreaterEqual(h.runtime.db._global_reset_id(), first_reset)

    def test_login_attempts_success_queries_use_partial_indexes(self) -> None:
        h = _HubTestHarness()
        self.addCleanup(h.close)
        p1 = " ".join(
            r["detail"] for r in h.runtime.db._conn.execute(
                "EXPLAIN QUERY PLAN SELECT COALESCE(MAX(id), 0) AS m FROM login_attempts WHERE username_norm = ? AND success = 1",
                ("admin",),
            ).fetchall()
        )
        p2 = " ".join(
            r["detail"] for r in h.runtime.db._conn.execute(
                "EXPLAIN QUERY PLAN SELECT 1 FROM login_attempts WHERE success = 1 LIMIT 1"
            ).fetchall()
        )
        self.assertIn("idx_login_attempts_unorm_ok_id", p1)
        self.assertIn("USING COVERING INDEX idx_login_attempts_ok_id", p2)

    def test_hub900_cli_unlock_presentation_distinguished_from_login(self) -> None:
        ev_global = {
            "rule_id": "HUB-900",
            "title": "宿主机 CLI 重置全局登录限流",
            "summary": "通过宿主机 CLI 重置全局登录失败计数水位（清除活跃计数 5 条）",
            "status": "resolved",
            "raw": {"action": "unlock_global", "cleared": 5, "reset_id": 10},
        }
        p_global = rules.event_presentation(ev_global)
        self.assertEqual(p_global["display_title"], "宿主机 CLI 重置全局登录限流")
        self.assertIn("清除活跃计数 5 条", p_global["display_summary"])
        self.assertNotIn("看板管理员登录成功", p_global["display_summary"])
        self.assertTrue(any("应急解锁" in s for s in p_global["action_steps"]))

        ev_user = {
            "rule_id": "HUB-900",
            "title": "宿主机 CLI 解锁账号: admin",
            "summary": "通过宿主机 CLI 重置账号 admin 的登录失败计数水位（清除活跃计数 2 条）",
            "status": "resolved",
            "raw": {"action": "unlock_username", "username": "admin", "cleared": 2},
        }
        p_user = rules.event_presentation(ev_user)
        self.assertEqual(p_user["display_title"], "宿主机 CLI 解锁账号: admin")
        self.assertIn("admin", p_user["display_summary"])
        self.assertIn("清除活跃计数 2 条", p_user["display_summary"])
        self.assertNotIn("看板管理员登录成功", p_user["display_summary"])


if __name__ == "__main__":
    unittest.main()
