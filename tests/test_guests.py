"""Isolated HTTP tests of guest creation, session boundaries and projection."""
from contextlib import closing
import http.client
import time
import json
import secrets
import unittest
from test_security_hardening import _HubTestHarness, auth


class GuestTests(unittest.TestCase):
    def setUp(self):
        self.h = _HubTestHarness()
        self.addCleanup(self.h.close)
        self.db = self.h.runtime.db
        self.admin = self.h.login()[1]

    def manage(self, status=200, **data):
        code, _, raw = self.h.request("POST", "/api/guests", data, self.admin)
        self.assertEqual(code, status)
        return json.loads(raw)

    def info(self):
        return json.loads(self.h.request("GET", "/api/guests", cookie=self.admin)[2])

    def create(self):
        password = self.manage(action="create", username="viewer", hours=6, note="private-note")["generated_password"]
        self.assertNotIn(password, json.dumps(self.info()))
        status, cookie, result = self.h.login("viewer", password)
        self.assertEqual(status, 200)
        self.assertTrue(result["guest"])
        return self.info()["accounts"][0]["id"], password, cookie

    def test_lifecycle_and_revocation(self):
        gid, password, cookie = self.create()
        def check(status):
            for path in ("/api/auth/me", "/api/guest/view", "/api/dashboard/summary", "/api/events"):
                self.assertEqual(self.h.request("GET", path, cookie=cookie)[0], status)
        check(200)
        self.manage(action="extend", id=gid, hours=1)
        check(200)
        self.manage(action="disable", id=gid)
        check(401)
        self.assertEqual(self.h.login("viewer", password)[0], 401)
        self.manage(action="enable", id=gid)
        check(401)
        cookie = self.h.login("viewer", password)[1]
        check(200)
        with self.db.tx() as conn:
            conn.execute("UPDATE guests SET expires_at=0")
        check(401)
        self.assertEqual(self.h.login("viewer", password)[0], 401)
        self.manage(action="extend", id=gid, hours=24)
        check(401)
        cookie = self.h.login("viewer", password)[1]
        check(200)
        self.manage(action="delete", id=gid)
        check(401)
        self.assertFalse(self.info()["accounts"])
        self.assertEqual(self.db.count_users(), 1)
        self.assertEqual({a["action"] for a in self.info()["audit"]},
                         {"login", "create", "delete", "extend", "disable", "enable"})

    def test_isolation_and_logout(self):
        _, _, cookie = self.create()
        routes = {
            "GET": "guests events/statuses?ids=1 auth/login-history auth/2fa/status whitelist settings/notifications "
                   "v1/agent/script v1/agent/updater v1/agent/install v1/agent/service-tmpl v1/agent/other",
            "POST": "guests auth/login auth/change-password auth/2fa/setup auth/2fa/enable auth/2fa/disable "
                    "auth/2fa/recovery-codes/regenerate auth/2fa/recovery-rebind/start auth/2fa/recovery-rebind/confirm "
                    "collector-issues/view events/batch-status events/resolve-stale events/1/whitelist nodes nodes/node-12345678/rotate-token "
                    "nodes/node-12345678/collectors/docker/retire whitelist settings/notifications/test "
                    "v1/ingest v2/ingest v3/ingest",
            "PATCH": "events/1 nodes/node-12345678",
            "PUT": "nodes/order settings/notifications nodes/node-12345678/traffic",
            "DELETE": "nodes/node-12345678 whitelist/1",
        }
        for method, paths in routes.items():
            for path in paths.split():
                with self.subTest(method=method, path=path):
                    body = None if method == "GET" else {}
                    self.assertIn(self.h.request(method, "/api/" + path, body, cookie)[0], (401, 403))
        self.assertEqual(self.h.request("POST","/api/guests",{},self.admin,{"X-SecWatch-CSRF":"0"})[0],403)
        self.assertEqual(self.h.request("POST","/api/auth/logout",{},cookie)[0],200)
        self.assertEqual(self.h.request("GET","/api/guest/view",cookie=cookie)[0],401)
        self.assertEqual(self.h.request("GET","/api/guest/view",cookie=self.admin)[0],401)

    def test_full_dashboard(self):
        _, _, cookie = self.create()
        code, headers, _ = self.h.request("GET", "/guest", cookie=cookie)
        self.assertEqual((code, headers["location"]), (302, "/"))
        node = "node-12345678"
        self.db.create_node(node, "server", auth.sha256_hex(secrets.token_urlsafe()))
        with self.db.tx() as conn:
            clients = [dict(service="xray", ip="1.1.1.1", port=443, connections=2)]
            conn.execute("UPDATE nodes SET status='online',ip='192.0.2.1', service_clients_json=?",
                         (json.dumps(clients),))
        ev = self.db.insert_event(node_id=node, node_name="server", rule_id="SSH-101", ts=int(time.time()),
            severity="high", category="ssh", title="login", summary="host 192.0.2.1:22", src_ip="8.8.8.8",
            target="192.0.2.1", count=1, status="open", whitelisted=0, raw={"node_ip":"192.0.2.99"})
        detail = "/api/events/" + str(ev["id"])
        for path in ("/", "/api/auth/me", "/api/rules", "/api/dashboard/summary", "/api/nodes", "/api/events",
                     detail, "/api/traffic/today",
                     "/api/nodes/" + node + "/traffic/today"):
            code, _, raw = self.h.request("GET", path, cookie=cookie)
            self.assertEqual(code, 200, path)
            for hidden in (b"192.0.2.1", b"192.0.2.99", b"1.1.1.1"):
                self.assertNotIn(hidden, raw, path)
            if path == "/":
                self.assertIn(b"guest-clock", raw)
                self.assertNotIn(b'location.replace("/guest")', raw)
            if path == detail:
                self.assertIn(b"8.8.8.8", raw)
            if path == "/api/dashboard/summary":
                self.assertEqual(json.loads(raw)["active_service_visitors"][0]["ip"], "1.1.*.*")
        for path in ("/api/dashboard/summary", "/api/events"):
            code, _, raw = self.h.request("GET", path, cookie=cookie, headers={"X-SecWatch-Base": ""})
            self.assertEqual(code, 200)
            self.assertIn("full", json.loads(raw))
            self.assertNotIn(b"192.0.2.1", raw)
            self.assertNotIn(b"1.1.1.1", raw)
        admin = json.loads(self.h.request("GET", "/api/dashboard/summary", cookie=self.admin)[2])
        self.assertEqual(admin["nodes"][0]["ip"], "192.0.2.1")
        self.assertEqual(admin["active_service_visitors"][0]["ip"], "1.1.1.1")

    def check_stream(self, action, suffix=""):
        gid, _, cookie = self.create()
        with closing(http.client.HTTPConnection("127.0.0.1", self.h.port, timeout=4)) as conn:
            conn.request("GET", "/api/stream" + suffix, headers={"Cookie": cookie})
            response = conn.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(response.readline(), b": connected\n")
            self.assertEqual(response.readline(), b"\n")
            self.h.runtime.sse.publish("event", dict(notify=True, summary="192.0.2.1 1.1.1.1",
                node_ip="192.0.2.1", active_service_visitors=[{"ip": "1.1.1.1"}]))
            self.assertEqual(response.readline(), b"event: event\n")
            self.assertEqual(response.readline(), b"data: {}\n")
            self.assertEqual(response.readline(), b"\n")
            if action == "expire":
                with self.db.tx() as db:
                    db.execute("UPDATE guests SET expires_at=0")
            else:
                self.manage(action=action, id=gid)
            self.assertEqual(response.read(), b"")
        self.assertEqual(self.h.request("GET", "/api/stream", cookie=cookie)[0], 401)

    def test_stream_disable(self):
        self.check_stream("disable")

    def test_stream_expire(self):
        self.check_stream("expire", "?compact=1")

    def test_stream_delete(self):
        self.check_stream("delete")

    def test_projection(self):
        _, _, cookie = self.create()
        self.db.create_node("node-sensitive", "secret-host", auth.sha256_hex(secrets.token_urlsafe()))
        with self.db.tx() as conn:
            conn.execute("""UPDATE nodes SET status='online',ip='192.0.2.1',os_info='private-os',
                service_clients_json=?, metrics_json=?, listening_ports_json=?,collectors_json=?""",
                (json.dumps([dict(service="private-app",ip="1.1.1.1",port=54322,connections=2)]),
                 json.dumps(dict(cpu_pct=28,net_iface="secret-net")),
                 json.dumps([dict(process="private-app",proto="tcp",port=54322)]),
                 json.dumps(["private-app"])))
        code, headers, raw = self.h.request("GET","/api/guest/view?node=1",cookie=cookie)
        self.assertEqual(code,200)
        self.assertEqual(headers["cache-control"],"no-store")
        for hidden in ("node-sensitive","secret-host","192.0.2.1","private-app","1.1.1.1","secret-net",
                       "private-os","private-note","password_hash","listening_ports","top_ips"):
            self.assertNotIn(hidden, raw.decode())
        data = json.loads(raw)
        self.assertEqual(data["nodes"][0]["metrics"]["cpu_pct"],28)
        self.assertEqual(data["visitors"],[{"node":1,"connections":2}])
        self.assertTrue(data["points"])

    def test_validation_and_password(self):
        for name in ("ADMIN", "with space", "", "a"*49):
            self.manage(400, action="create", username=name, hours=1)
        for hours in (0, -1, True, 8761, 0.1):
            self.manage(400, action="create", username="guest", hours=hours)
        self.manage(400, action="create", username="guest", hours=1, password=secrets.token_hex(3))
        pw = secrets.token_urlsafe()
        self.assertEqual(self.manage(action="create", username="guest", hours=1, password=pw),{"ok":True})
        self.manage(400, action="create", username="Guest", hours=1)
        self.assertEqual(self.h.login("guest",pw)[0],200)
        self.assertEqual(self.h.login("guest",secrets.token_urlsafe())[0],401)

    def test_guest_login_never_establishes_admin_history(self):
        password = self.manage(action="create", username="viewer", hours=1)["generated_password"]
        with self.db.tx() as conn:
            conn.execute("DELETE FROM settings WHERE key='admin_login_seen'")
            conn.execute("DELETE FROM known_login_ips")
        ip = "192.0.2.14"
        self.assertEqual(self.h.login("viewer", password, headers={"X-Forwarded-For": ip})[0], 200)
        self.assertEqual(self.db.has_prior_successful_login(ip), (False, False))

    def test_stream_limits_and_release(self):
        def stream(cookie, expected=200):
            conn = http.client.HTTPConnection("127.0.0.1", self.h.port, timeout=4)
            self.addCleanup(conn.close)
            conn.request("GET", "/api/stream?compact=1", headers={"Cookie": cookie})
            response = conn.getresponse()
            self.addCleanup(response.close)
            self.assertEqual(response.status, expected)
            if expected == 200:
                self.assertEqual(response.readline(), b": connected\n")
            return response

        _, password, cookie = self.create()
        second = self.h.login("viewer", password)[1]
        first = stream(cookie)
        stream(cookie)
        stream(second)
        stream(second, 503)
        first.close()
        broker = self.h.runtime.sse
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            broker.publish("heartbeat", {})
            with broker._lock:
                if len(broker._clients) == 2:
                    break
            time.sleep(0.05)
        stream(second)
        for name, count in (("two", 3), ("three", 3), ("four", 1)):
            password = self.manage(action="create", username=name, hours=1)["generated_password"]
            other = self.h.login(name, password)[1]
            for _ in range(count):
                stream(other)
        stream(other, 503)
        stream(self.admin)
        for cookie in ("", self.admin):
            self.assertEqual(self.h.request("GET", "/", cookie=cookie)[0], 200)
        self.assertEqual(self.h.login(cookie=self.admin)[0], 200)
        token = secrets.token_urlsafe()
        self.db.create_node("node-12345678", "server", auth.sha256_hex(token))
        self.assertEqual(self.h.request("GET", "/api/v1/agent/updater",
                                        headers={"Authorization": "Bearer " + token})[0], 200)

    def test_request_pools(self):
        _, _, cookie = self.create()
        server = self.h.server
        slots = [object() for _ in range(16)]
        try:
            for slot in slots[:8]:
                self.assertTrue(server.admit(slot, "ordinary"))
            self.assertEqual(self.h.request("GET", "/", cookie=self.admin)[0], 200)
            self.assertEqual(self.h.request("GET", "/", cookie=cookie)[0], 200)
            self.assertEqual(self.h.login(cookie=self.admin)[0], 503)
            for slot in slots:
                self.assertTrue(server.admit(slot, "guest"))
            self.assertEqual(self.h.request("GET", "/", cookie=cookie)[0], 503)
            self.assertEqual(self.h.request("GET", "/")[0], 200)
        finally:
            with server._changed:
                for slot in slots:
                    server._requests.pop(slot, None)

    def test_service_visitor_addresses_stay_masked(self):
        _, _, cookie = self.create()
        node = "node-12345678"
        self.db.create_node(node, "server", auth.sha256_hex(secrets.token_urlsafe()))
        now = int(time.time())

        def put(rule, ip, category, raw):
            return self.db.insert_event(
                node_id=node, node_name="server", rule_id=rule, ts=now, severity="info", category=category,
                title=f"{rule} record", summary=f"公网 IP {ip} 持续连接", src_ip=ip, target="xray:443", count=1,
                status="resolved", whitelisted=0, raw=raw)["id"]

        def get(path, reader=cookie, headers=None):
            code, _, raw = self.h.request("GET", path, cookie=reader, headers=headers)
            self.assertEqual(code, 200, path)
            return json.loads(raw)

        long_v6 = "2001:0db8:0000:0000:0000:0000:0000:0007"
        for ip, forms, masked in (("203.0.113.44", ("203.0.113.44",), "203.0.*.*"),
                                  ("2001:db8::7", ("2001:db8::7", long_v6, "2001:DB8::7"), "***")):
            with self.subTest(ip=ip):
                visit = put("SVC-501", ip, "service",
                            dict(service="xray", ip=forms[-1], port=443, connections=1, scans=2, note=list(forms)))
                login = put("SSH-101", ip, "ssh", dict(users=["demo"]))
                detail = f"/api/events/{visit}"
                for path, headers in ((detail, None), ("/api/events?rule_id=SVC-501", None),
                                      ("/api/events?rule_id=SVC-501", {"X-SecWatch-Base": ""})):
                    text = json.dumps(get(path, headers=headers), ensure_ascii=False).lower()
                    for form in forms:
                        self.assertNotIn(form.lower(), text, path)
                event = get(detail)["event"]
                self.assertEqual((event["src_ip"], event["raw"]["ip"]), (masked, masked))
                self.assertIn(f"公网 IP {masked} 持续连接", event["summary"])
                self.assertIsNone(event["recent_clues"])
                self.assertTrue(event["remediation_commands"])
                self.assertNotIn("grep -F", json.dumps(event["remediation_commands"]))
                # Searching must not confirm a guessed address. Attack sources stay visible.
                for query in ("src_ip=" + ip, "q=" + ip):
                    self.assertEqual([e["id"] for e in get("/api/events?" + query)["events"]], [login], query)
                    self.assertEqual(get("/api/events?" + query, self.admin)["total"], 2, query)
                self.assertGreaterEqual(get("/api/events?q=SVC-501")["total"], 1)
                source = get(f"/api/events/{login}")["event"]
                self.assertEqual((source["src_ip"], source["recent_clues"]["events"]), (ip, []))
                full = get(detail, self.admin)["event"]
                self.assertEqual((full["src_ip"], full["raw"]["ip"]), (ip, forms[-1]))
                self.assertIn(f"grep -F {ip}", json.dumps(full["remediation_commands"]))
                self.assertEqual([e["rule_id"] for e in full["recent_clues"]["events"]], ["SSH-101"])

    def test_private_login_events_and_caches(self):
        _, _, cookie = self.create()
        ip = "203.0.113.18"
        private = []
        for node, rule in (("hub", "HUB-900"), ("hub", "HUB-901"), ("node-12345678", "HUB-901")):
            private.append(self.db.insert_event(
                node_id=node, node_name=node, rule_id=rule, ts=int(time.time()), severity="high",
                category="hub", title="login", summary="private-login", src_ip=ip, target="private-login",
                count=1, status="open", whitelisted=0, raw={"user_agent": "private-browser"}))
        visible = self.db.insert_event(
            node_id="node-12345678", node_name="server", rule_id="SSH-101", ts=int(time.time()),
            severity="high", category="ssh", title="ssh", summary="public", src_ip="192.0.2.9",
            target="ssh", count=1, status="open", whitelisted=0, raw={})

        def get(path, reader=cookie, status=200, headers=None):
            code, _, raw = self.h.request("GET", path, cookie=reader, headers=headers)
            self.assertEqual(code, status, path)
            if reader == cookie:
                for secret in (ip.encode(), b"private-login", b"private-browser", b"HUB-900", b"HUB-901"):
                    self.assertNotIn(secret, raw, path)
            return raw

        events = "/api/events"
        self.assertEqual(json.loads(get(events, self.admin))["total"], 5)
        data = json.loads(get(events))
        self.assertEqual((data["total"], [e["id"] for e in data["events"]]), (1, [visible["id"]]))
        for query in ("rule_id=HUB-900", "rule_id=HUB-901", "rule_id=HUB-900,HUB-901",
                      "src_ip=" + ip, "q=private-login", "q=HUB-90"):
            self.assertEqual(json.loads(get(events + "?" + query)), {"events": [], "total": 0})
        missing = get(events + "/999999", status=404)
        for event in private:
            path = events + "/" + str(event["id"])
            self.assertEqual(get(path, status=404), missing)
            self.assertIn(b"private-browser", get(path, self.admin))
        summary = "/api/dashboard/summary"
        self.assertEqual(json.loads(get(summary))["kpi"]["attacks_24h"], 1)
        self.assertEqual(json.loads(get("/api/guest/view"))["attacks"], 1)
        for path in (events, summary):
            packet = json.loads(get(path, self.admin, headers={"X-SecWatch-Base": "full"}))
            self.assertIn(ip, json.dumps(packet["full"]))
            result = json.loads(get(path, headers={"X-SecWatch-Base": packet["revision"]}))
            self.assertIn("full", result)
