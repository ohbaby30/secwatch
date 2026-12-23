"""Wire-level checks for opt-in low-bandwidth dashboard and Agent compatibility."""
import gzip
import http.client
import json
from pathlib import Path
import secrets
import subprocess
import unittest
from urllib.parse import urlsplit

from test_security_hardening import _HubTestHarness, agent, auth, hub_app
from hub import transfer


class Transfer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.h = _HubTestHarness()
        cls.addClassCleanup(cls.h.close)
        cls.cookie = cls.h.login()[1]

    def node(self):
        key = secrets.token_urlsafe()
        name = "node-" + secrets.token_hex(5)
        self.h.runtime.db.create_node(name, "fixture", auth.sha256_hex(key))
        return name, agent.AgentConfig("http://127.0.0.1:%d" % self.h.port, key, "fixture", allow_http=True)

    def send(self, path, data, headers):
        conn = http.client.HTTPConnection("127.0.0.1", self.h.port, timeout=5)
        try:
            conn.request("POST", path, data, headers)
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def test_browser_receives_service_labels_without_ports(self):
        node, cfg = self.node()
        report = dict(events=[], collectors=["ssh", "xray", "docker:ssserver", "docker"],
                      listening_ports=[dict(process=name, proto="tcp", port=port)
                                       for name, port in [("xray", 51231), ("docker-proxy", 51232), ("caddy", 51233)]],
                      service_clients=[dict(service="ssserver", ip="1.1.1.1", port=port, connections=2)
                                       for port in [51232, 51234]])
        self.assertTrue(agent.post_ingest(cfg, report))
        for url in ("/api/nodes", "/api/dashboard/summary"):
            status, _, raw = self.h.request("GET", url, cookie=self.cookie)
            self.assertEqual(status, 200)
            data = json.loads(raw)
            item = next(n for n in data["nodes"] if n["id"] == node)
            self.assertEqual(item["monitored_services"], [{"name": "xray", "docker": False},
                                                          {"name": "ssserver", "docker": True}])
            self.assertEqual(item["visitor_count"], 1)
            self.assertTrue({"listening_ports", "service_clients", "collectors"}.isdisjoint(item))
        rows = [v for v in data["active_service_visitors"] if v["node_id"] == node]
        self.assertEqual([v["connections"] for v in rows], [4])
        self.assertNotIn("port", rows[0])
        self.assertNotIn("51232", hub_app._visitor_service("port-51232"))

    def test_arrays_reach_the_dashboard_and_clear_with_a_downgraded_agent(self):
        node, cfg = self.node()
        array = dict(kind="md", name="md0", level="raid1", state="degraded", total=2, active=1)

        def shown():
            _, _, raw = self.h.request("GET", "/api/dashboard/summary", cookie=self.cookie)
            return next(n for n in json.loads(raw)["nodes"] if n["id"] == node)["raid"]

        report = dict(os_info="Debian", events=[], collectors=["ssh"], raid=[array])
        for state in ("degraded", "ok"):  # The second report travels as a delta.
            array["state"] = state
            self.assertTrue(agent.post_ingest(cfg, report))
            self.assertEqual(shown(), [array])
        self.assertNotIn("raid", cfg._report_base[3])
        report["raid"] = "bad"
        self.assertTrue(agent.post_ingest(cfg, report))
        self.assertEqual(shown(), [])

    def test_disk_health_reaches_the_dashboard(self):
        node, cfg = self.node()
        disk = dict(id="ab12", name="sda", model="WDC WD40EFRX", tail="1234", type="hdd", passed=True, pending=8)
        report = dict(os_info="Debian", events=[], collectors=["ssh"], smart=dict(status="on", disks=[disk]))

        def shown():
            _, _, raw = self.h.request("GET", "/api/dashboard/summary", cookie=self.cookie)
            return next(n for n in json.loads(raw)["nodes"] if n["id"] == node)["smart"]

        for pending, state in ((8, "warning"), (0, "ok")):
            disk["pending"] = pending
            self.assertTrue(agent.post_ingest(cfg, report))
            self.assertEqual([(d["name"], d["state"], d["pending"]) for d in shown()["disks"]], [("sda", state, pending)])
        report["smart"] = dict(status="off", disks=[])
        self.assertTrue(agent.post_ingest(cfg, report))
        self.assertEqual(shown(), report["smart"])
        del report["smart"]
        self.assertTrue(agent.post_ingest(cfg, report))
        self.assertEqual(shown(), {})

    def test_agent_negotiation_reuse_clear_and_recovery(self):
        node, cfg = self.node()
        paths = []

        def sender(url, data, headers, ctx):
            path = urlsplit(url).path
            raw = gzip.decompress(data) if "Content-Encoding" in headers else data
            paths.append((path, json.loads(raw), len(data), len(raw)))
            return self.send(path, data, headers)

        payload = dict(os_info="Debian", events=[], collectors=["ssh"], service_clients=[
            dict(ip="192.0.2.1", service="test", port=80, connections=2)])
        self.assertTrue(agent.post_ingest(cfg, payload, sender))
        payload["metrics"] = {f"sample{i}": i for i in range(100)}
        self.assertTrue(agent.post_ingest(cfg, payload, sender))
        self.assertEqual(paths[0][0], "/api/v2/ingest")
        self.assertEqual(paths[1][0], "/api/v3/ingest")
        self.assertLess(paths[1][2], paths[1][3])
        self.assertIn("service_clients", paths[1][1]["reuse"])
        db = self.h.runtime.db
        current = lambda: next(n for n in db.list_nodes() if n["id"] == node)
        self.assertEqual(current()["service_clients"][0]["connections"], 2)
        payload["service_clients"].clear()
        self.assertTrue(agent.post_ingest(cfg, payload, sender))
        self.assertEqual(current()["service_clients"], [])
        self.h.runtime.report_bases = transfer.Baselines()
        payload["events"] = [dict(rule_id="SSH-102", event_uid="uid-one")]
        self.assertTrue(agent.post_ingest(cfg, payload, sender))
        self.assertEqual([r[0] for r in paths[-2:]], ["/api/v3/ingest", "/api/v2/ingest"])
        self.assertTrue(agent.post_ingest(cfg, payload, sender))
        self.assertEqual(db.query_events(node_id=node)[1], 1)

    def test_legacy_hub_and_invalid_ack(self):
        _, cfg = self.node()
        def legacy(url, data, headers, ctx):
            self.assertTrue(url.endswith("/api/v2/ingest"))
            return 200, transfer.encode(dict(ok=True, ingested=0, batch_id=json.loads(data)["batch_id"]))
        for _ in range(2):
            self.assertTrue(agent.post_ingest(cfg, dict(events=[], collectors=[]), legacy))
        self.assertFalse(agent.post_ingest(cfg, dict(events=[]), lambda *args: (200, b'{"ok":true}')))

    def test_rejected_delta_and_lost_response(self):
        _, cfg = self.node()
        report = dict(events=[], collectors=["ssh"])
        paths = []
        def send(url, data, headers, ctx):
            path = urlsplit(url).path
            paths.append(path)
            if path == "/api/v3/ingest":
                return 404, b""
            return self.send(path, data, headers)
        for _ in range(3):
            self.assertTrue(agent.post_ingest(cfg, report, send))
        self.assertEqual(paths, ["/api/v2/ingest","/api/v3/ingest","/api/v2/ingest","/api/v2/ingest"])
        node, cfg = self.node()
        self.assertTrue(agent.post_ingest(cfg, report))
        report["events"] = [dict(rule_id="SSH-102",event_uid="lost-ack")]
        def lost(url, data, headers, ctx):
            self.assertTrue(url.endswith("/api/v3/ingest"))
            self.assertEqual(self.send(urlsplit(url).path, data, headers)[0], 200)
            raise TimeoutError()
        self.assertFalse(agent.post_ingest(cfg, report, lost))
        self.assertTrue(agent.post_ingest(cfg, report))
        self.assertEqual(self.h.runtime.db.query_events(node_id=node)[1], 1)

    def test_compact_alert_during_heartbeat_cooldown(self):
        _, cfg = self.node()
        broker = self.h.runtime.sse
        q = broker.subscribe(compact=True)
        self.addCleanup(broker.unsubscribe, q)
        broker.publish("heartbeat", {"ingested":0})
        q.get_nowait()
        self.assertTrue(agent.post_ingest(cfg, dict(events=[dict(rule_id="SSH-102",event_uid="notify")])))
        self.assertTrue(q.get(timeout=1).startswith("event: event\n"))

    def test_reject_oversize_or_trailing_data(self):
        _, cfg = self.node()
        headers = {"Authorization":"Bearer " + cfg.token, "Content-Encoding":"gzip"}
        for code, data in [(413, gzip.compress(b"x" * (self.h.cfg.max_body_bytes + 1))),
                           (400, gzip.compress(b"{}") + b"tail"), (400, b"bad")]:
            self.assertEqual(self.send("/api/v3/ingest", data, headers)[0], code)

    def test_cache_isolation(self):
        cache = transfer.Baselines(budget=6)
        key = cache.put("a", b"[1]")
        self.assertIsNone(cache.get("b", key))
        self.assertEqual(cache.get("a", key), [1])
        self.assertEqual(cache.put("a", b"[1]", replace=key), key)
        self.assertNotEqual(cache.put("a", b"[2]", replace=key), key)
        self.assertIsNone(cache.get("a", key))
        key = cache.put("a", b"[3]")
        cache.put("b", b"[10]")
        self.assertIsNone(cache.get("a", key))

    def test_dashboard_session_filter_and_compression(self):
        path = "/api/dashboard/summary"
        def read(url, rev, cookie, coding="gzip"):
            code, headers, raw = self.h.request("GET", url, cookie=cookie,
                headers={"X-SecWatch-Base":rev, "Accept-Encoding":coding})
            self.assertEqual(code, 200)
            if headers.get("content-encoding") == "gzip":
                raw = gzip.decompress(raw)
            return json.loads(raw),headers
        first,hdr = read(path,"full",self.cookie)
        self.assertEqual(hdr["content-encoding"], "gzip")
        rev = first["revision"]
        self.assertIn("changes", read(path,rev,self.cookie)[0])
        self.assertIn("full", read(path+"?node_id=other",rev,self.cookie)[0])
        self.assertIn("full", read(path,rev,self.h.login()[1])[0])
        self.assertNotIn("content-encoding", read(path,"full",self.cookie,"gzip;q=0")[1])
        self.assertEqual(self.h.request("GET",path,headers={"X-SecWatch-Base":rev})[0],401)

    def test_detail_retains_evidence(self):
        node,cfg = self.node()
        self.assertTrue(agent.post_ingest(cfg, dict(events=[dict(event_uid="demo",rule_id="SSH-102",
            raw={"example":"evidence"})])))
        path = "/api/events?node_id=" + node
        code,_,data = self.h.request("GET",path,cookie=self.cookie,headers={"X-SecWatch-Base":"full"})
        self.assertEqual(code,200)
        row = json.loads(data)["full"]["events"][0]
        self.assertTrue({"raw","first_raw","instance_samples"}.isdisjoint(row))
        detail = json.loads(self.h.request("GET","/api/events/"+str(row["id"]),cookie=self.cookie)[2])
        self.assertEqual(detail["event"]["raw"]["example"],"evidence")
        self.assertIn("raw",json.loads(self.h.request("GET",path,cookie=self.cookie)[2])["events"][0])

    def test_compact_stream(self):
        broker = hub_app.SSEBroker()
        q = broker.subscribe(compact=True)
        for i in range(20):
            broker.publish("heartbeat",dict(node_id=str(i),ingested=0))
        self.assertEqual(q.qsize(),1)
        q.get_nowait()
        broker.publish("event",dict(notify=True,title="warning",raw={"example":1},severity="high"))
        message=q.get_nowait()
        self.assertIn("warning",message)
        self.assertNotIn("example",message)

    def test_browser_roundtrip(self):
        cache = transfer.Baselines()
        rows = [{"id":i,"title":"sample"*12} for i in range(20)]
        packets = []
        for before,after in [
            (dict(events=rows,total=20),dict(events=[{"id":22}]+rows[:-1],total=21)),
            (dict(nodes=rows,generated_at=42),dict(nodes=[dict(rows[0],title="changed")]+rows[1:],generated_at=44))
        ]:
            key=cache.put("session",transfer.encode(before))
            packet=json.loads(transfer.dashboard_body(cache,"session",key,after,False)[0])
            self.assertIn("changes",packet)
            packets.append([packet,dict(revision=key,data=before),after])
        page=Path(hub_app.STATIC_INDEX_PATH).read_text()
        js=page[page.index("  function decodeDashboard"):page.index("  async function fetchDashboard")]
        js+="""
const assert = require('node:assert/strict');
for (const [packet,base,expected] of JSON.parse(require('fs').readFileSync(0,'utf8'))) {
  const original=JSON.stringify(base);
  assert.deepEqual(decodeDashboard(packet,base),expected);
  assert.equal(JSON.stringify(base),original);
  assert.throws(()=>decodeDashboard(packet,null));
}
"""
        subprocess.run(["node","-e",js],input=json.dumps(packets),text=True,check=True,timeout=10)
