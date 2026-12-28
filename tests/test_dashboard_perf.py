"""Regression tests for P0 dashboard load speed and lock-contention optimizations."""

from __future__ import annotations

import gzip
import http.client
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "secwatch-hub"))

from hub import app, auth
from hub.config import HubConfig
from hub.db import Database


INDEX_HTML = Path(__file__).resolve().parents[1] / "secwatch-hub" / "hub" / "static" / "index.html"


def _cfg(path: Path) -> HubConfig:
    return HubConfig(
        host="127.0.0.1",
        port=0,
        db_path=str(path),
        admin_user="admin",
        admin_pass="fixture-password-123",
        trust_proxy=False,
        secure_cookie=False,
        offline_seconds=90,
        retention_high_days=90,
        retention_medium_days=30,
        retention_info_days=7,
        geoip_enabled=False,
        geoip_endpoint="",
        telegram_bot_token="",
        telegram_chat_id="",
        webhook_url="",
        notify_cooldown_seconds=300,
    )


class EventStatsCacheAndIndexTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Database(str(Path(temp.name) / "hub.db"))
        self.addCleanup(self.db.close)
        self.db.create_node("node-00000001", "alpha", "tok-hash-1")

    def test_status_ts_index_exists_and_avoids_temp_btree(self):
        idx = self.db._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND name='idx_events_status_ts'"
        ).fetchone()
        self.assertIsNotNone(idx)
        plan = " | ".join(
            r[3]
            for r in self.db._conn.execute(
                """EXPLAIN QUERY PLAN
                   SELECT e.*, g.country_code
                   FROM events e
                   LEFT JOIN geoip_cache g ON g.ip = e.src_ip
                   WHERE e.status = 'open'
                   ORDER BY e.ts DESC, e.id DESC
                   LIMIT 50 OFFSET 0"""
            ).fetchall()
        )
        self.assertIn("idx_events_status_ts", plan)
        self.assertNotIn("TEMP B-TREE", plan)

    def test_heartbeat_updates_nodes_without_rebuilding_event_stats(self):
        now = int(time.time())
        self.db.insert_event(
            node_id="node-00000001",
            node_name="alpha",
            rule_id="SSH-101",
            ts=now,
            severity="high",
            category="ssh",
            title="SSH fail",
            summary="failed",
            src_ip="198.51.100.10",
            target="root",
            count=3,
            status="open",
            whitelisted=0,
            raw={},
        )
        with mock.patch.object(self.db, "_build_event_stats", wraps=self.db._build_event_stats) as build_stats:
            first = self.db.get_dashboard_summary()
            self.assertEqual(build_stats.call_count, 1)
            self.assertEqual(first["kpi"]["attacks_24h"], 1)
            self.assertEqual(first["kpi"]["open_high_alerts"], 1)

            # Pure heartbeat (no events written) updates node metrics/status without rebuilding event stats.
            self.db.record_node_heartbeat(
                "node-00000001",
                "Debian 12",
                "203.0.113.10",
                {"cpu_pct": 12.5, "mem_pct": 30.0, "disk_pct": 40.0},
                ["ssh"],
                [],
                [{"service": "xray", "port": 443, "ip": "198.51.100.20", "connections": 2}],
                agent_version="4.5.2",
                now_ts=now + 1,
            )
            second = self.db.get_dashboard_summary()
            self.assertEqual(build_stats.call_count, 1)
            self.assertEqual(second["nodes"][0]["status"], "online")
            self.assertEqual(len(second["active_service_visitors"]), 1)

            # Event status update immediately invalidates event stats cache.
            ev_id = self.db.query_events(status="open", limit=1)[0][0]["id"]
            self.assertTrue(self.db.update_event_status(ev_id, "resolved"))
            third = self.db.get_dashboard_summary()
            self.assertEqual(build_stats.call_count, 2)
            self.assertEqual(third["kpi"]["open_high_alerts"], 0)

    def test_rolled_back_event_write_does_not_pollute_event_stats_cache(self):
        now = int(time.time())
        before = self.db.get_dashboard_summary()
        self.assertEqual(before["kpi"]["attacks_24h"], 0)
        with self.assertRaises(RuntimeError), self.db.tx():
            self.db.insert_event(
                node_id="node-00000001",
                node_name="alpha",
                rule_id="SSH-101",
                ts=now,
                severity="high",
                category="ssh",
                title="draft",
                summary="draft",
                src_ip="198.51.100.11",
                target="root",
                count=1,
                status="open",
                whitelisted=0,
                raw={},
            )
            self.assertEqual(self.db.get_dashboard_summary()["kpi"]["attacks_24h"], 1)
            raise RuntimeError("rollback")
        after = self.db.get_dashboard_summary()
        self.assertEqual(after["kpi"]["attacks_24h"], 0)

    def test_ui_language_cache_tracks_commits_and_ignores_rollbacks(self):
        self.assertEqual(self.db.ui_language(), "")
        self.db.initialize_language("en")
        self.assertEqual(self.db.ui_language(), "en")
        with self.assertRaises(RuntimeError), self.db.tx():
            self.db.set_settings({"ui_lang": "zh"})
            self.assertEqual(self.db.ui_language(), "zh")
            raise RuntimeError("rollback")
        self.assertEqual(self.db.ui_language(), "en")
        self.db.set_settings({"ui_lang": "zh"})
        self.assertEqual(self.db.ui_language(), "zh")

    def test_event_and_language_caches_publish_before_after_commit_callbacks(self):
        now = int(time.time())
        self.assertEqual(self.db.get_dashboard_summary()["kpi"]["attacks_24h"], 0)
        seen_in_callback = {}
        with self.db.tx():
            self.db.insert_event(
                node_id="node-00000001",
                node_name="alpha",
                rule_id="SSH-101",
                ts=now,
                severity="high",
                category="ssh",
                title="atomic",
                summary="atomic",
                src_ip="198.51.100.30",
                target="root",
                count=1,
                status="open",
                whitelisted=0,
                raw={},
            )
            self.db.set_settings({"ui_lang": "en"})
            def _probe():
                seen_in_callback["attacks"] = self.db.get_dashboard_summary()["kpi"]["attacks_24h"]
                seen_in_callback["lang"] = self.db.ui_language()
            self.db.after_commit(_probe)
        self.assertEqual(seen_in_callback, {"attacks": 1, "lang": "en"})

    def test_concurrent_cold_event_stats_singleflight(self):
        now = int(time.time())
        self.db.insert_event(
            node_id="node-00000001",
            node_name="alpha",
            rule_id="SSH-101",
            ts=now,
            severity="high",
            category="ssh",
            title="burst",
            summary="burst",
            src_ip="198.51.100.40",
            target="root",
            count=2,
            status="open",
            whitelisted=0,
            raw={},
        )
        orig_build = self.db._build_event_stats
        calls = 0
        calls_lock = threading.Lock()
        barrier = threading.Barrier(6)

        def slow_build(*args, **kwargs):
            nonlocal calls
            with calls_lock:
                calls += 1
            time.sleep(0.05)
            return orig_build(*args, **kwargs)

        def worker():
            barrier.wait(timeout=5)
            return self.db._get_event_stats("", False, now)

        with mock.patch.object(self.db, "_build_event_stats", side_effect=slow_build):
            threads = [threading.Thread(target=worker) for _ in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=5)
        self.assertEqual(calls, 1)

    def test_singleflight_does_not_cross_event_versions(self):
        now = int(time.time())
        orig_build = self.db._build_event_stats
        entered = threading.Event()
        release = threading.Event()
        results = {}

        def gated_build(node_id, guest, ts):
            res = orig_build(node_id, guest, ts)
            if not entered.is_set():
                entered.set()
                release.wait(timeout=5)
            return res

        with mock.patch.object(self.db, "_build_event_stats", side_effect=gated_build):
            t_old = threading.Thread(target=lambda: results.__setitem__("old", self.db.get_dashboard_summary()))
            t_old.start()
            self.assertTrue(entered.wait(timeout=5))

            # Commit a new high alert while old stats build is still in-flight.
            self.db.insert_event(
                node_id="node-00000001",
                node_name="alpha",
                rule_id="SSH-101",
                ts=now,
                severity="high",
                category="ssh",
                title="new-alert",
                summary="new-alert",
                src_ip="198.51.100.41",
                target="root",
                count=1,
                status="open",
                whitelisted=0,
                raw={},
            )
            fresh = self.db.get_dashboard_summary()
            self.assertEqual(fresh["kpi"]["open_high_alerts"], 1)
            release.set()
            t_old.join(timeout=5)
        # Subsequent reads must still reflect the committed alert, never overwritten by stale old stats.
        self.assertEqual(self.db.get_dashboard_summary()["kpi"]["open_high_alerts"], 1)

    def test_summary_falls_back_to_consistent_snapshot_under_repeated_version_conflicts(self):
        now = int(time.time())
        orig_list_nodes = self.db.list_nodes
        injected = 0

        def conflicting_list_nodes(*args, **kwargs):
            nonlocal injected
            if injected < 2:
                injected += 1
                self.db.insert_event(
                    node_id="node-00000001",
                    node_name="alpha",
                    rule_id="SSH-101",
                    ts=now,
                    severity="high",
                    category="ssh",
                    title=f"race-{injected}",
                    summary="race",
                    src_ip=f"198.51.100.{50 + injected}",
                    target="root",
                    count=1,
                    status="open",
                    whitelisted=0,
                    raw={},
                )
            return orig_list_nodes(*args, **kwargs)

        with mock.patch.object(self.db, "list_nodes", side_effect=conflicting_list_nodes):
            summary = self.db.get_dashboard_summary()
        self.assertEqual(injected, 2)
        self.assertEqual(summary["kpi"]["open_high_alerts"], 2)
        self.assertEqual(summary["nodes"][0]["open_high_count"], 2)

    def test_top_ips_tie_breaking_is_deterministic_with_15_tied_ips(self):
        now = int(time.time())
        for i in range(15):
            self.db.insert_event(
                node_id="node-00000001",
                node_name="alpha",
                rule_id="SSH-101",
                ts=now - (i // 3),
                severity="high",
                category="ssh",
                title="tie",
                summary="tie",
                src_ip=f"198.51.100.{10 + i}",
                target="root",
                count=5,
                status="open",
                whitelisted=0,
                raw={},
            )
        summary = self.db.get_dashboard_summary()
        top_ips = [item["ip"] for item in summary["top_ips"]]
        self.assertEqual(len(top_ips), 12)
        # Newest last_ts first (group of 3 at now: .10, .11, .12 in lexical order).
        self.assertEqual(top_ips[:3], ["198.51.100.10", "198.51.100.11", "198.51.100.12"])


class HubHttpPerfTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.server, self.runtime = app.create_server(_cfg(Path(temp.name) / "hub.db"))
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.runtime.stop)
        thread = threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 10)
        self.addCleanup(self.server.shutdown)
        admin = self.runtime.db.get_user_by_username("admin")
        self.token = "test-admin-session-token"
        self.runtime.db.create_session(
            auth.sha256_hex(self.token),
            admin["id"],
            "127.0.0.1",
            "unittest",
            int(time.time()) + 3600,
            auth_version=admin["auth_version"],
        )
        self.cookie = f"{app.SESSION_COOKIE_NAME}={self.token}"

    def _request(self, method: str, path: str, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        try:
            conn.request(method, path, headers=headers or {})
            resp = conn.getresponse()
            body = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, body
        finally:
            conn.close()

    def test_rules_etag_304_and_auth_required(self):
        code, _, _ = self._request("GET", "/api/rules")
        self.assertEqual(code, 401)

        code, h, raw = self._request(
            "GET",
            "/api/rules",
            headers={"Cookie": self.cookie, "Accept-Encoding": "gzip"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(h["content-encoding"], "gzip")
        self.assertEqual(h["cache-control"], "private, no-cache")
        self.assertIn("etag", h)
        payload = json.loads(gzip.decompress(raw))
        self.assertIn("rules", payload)
        etag = h["etag"]

        for inm in (etag, f"W/{etag}"):
            c304, h304, b304 = self._request(
                "GET",
                "/api/rules",
                headers={"Cookie": self.cookie, "Accept-Encoding": "gzip", "If-None-Match": inm},
            )
            self.assertEqual(c304, 304)
            self.assertEqual(b304, b"")
            self.assertEqual(h304["etag"], etag)

    def test_unauthenticated_index_304_does_not_block_on_db_lock(self):
        code, h, _ = self._request("GET", "/", headers={"Accept-Encoding": "gzip"})
        self.assertEqual(code, 200)
        etag = h["etag"]

        with self.runtime.db._lock:
            start = time.monotonic()
            c304, _, b304 = self._request(
                "GET",
                "/",
                headers={"Accept-Encoding": "gzip", "If-None-Match": etag},
            )
            elapsed = time.monotonic() - start
        self.assertEqual(c304, 304)
        self.assertEqual(b304, b"")
        self.assertLess(elapsed, 0.5)

    def test_single_get_request_deduplicates_session_lookup(self):
        with mock.patch.object(
            self.runtime.db, "get_session_user", wraps=self.runtime.db.get_session_user
        ) as lookup:
            code, _, _ = self._request("GET", "/api/auth/me", headers={"Cookie": self.cookie})
            self.assertEqual(code, 200)
            self.assertEqual(lookup.call_count, 1)

    def test_sensitive_admin_get_revalidates_session_at_route_level(self):
        with mock.patch.object(
            self.runtime.db, "get_session_user", wraps=self.runtime.db.get_session_user
        ) as lookup:
            code, _, _ = self._request("GET", "/api/auth/2fa/status", headers={"Cookie": self.cookie})
            self.assertEqual(code, 200)
            self.assertEqual(lookup.call_count, 2)


class FrontendBootSkeletonAndPrefetchTests(unittest.TestCase):
    def test_html_boot_skeleton_and_single_script_tag(self):
        html = INDEX_HTML.read_text(encoding="utf-8")
        self.assertNotIn("<body hidden>", html)
        self.assertIn('id="boot-screen"', html)
        self.assertIn('<div id="login-screen" class="login-wrap hidden">', html)
        self.assertEqual(html.count("<script>"), 1)
        self.assertEqual(html.count("</script>"), 1)

    def test_parallel_boot_prefetch_and_isolation_branches(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node is required for frontend VM verification")
        script = r"""
const assert = require("assert");
const fs = require("fs");
const vm = require("vm");
const html = fs.readFileSync(process.argv[1], "utf8");
const js = html.split("<script>")[1].split("</script>")[0];

function extract(name) {
  const m = js.match(new RegExp("^  (?:async )?function " + name + "\\([\\s\\S]*?^  }$", "m"));
  if (!m) throw new Error("missing " + name);
  return m[0];
}

function makeEnv(hint, meResp) {
  const store = hint ? { secwatch_has_session: "1" } : {};
  const calls = [];
  let showLoginCount = 0;
  let showRebindCount = 0;
  let startGuestCount = 0;
  const rendered = [];
  const hiddenSet = new Set(["login-screen", "app-screen"]);
  const els = new Proxy({}, {
    get(_, id) {
      return {
        value: id === "f-status" ? "open" : "",
        classList: {
          add(c) { if (c === "hidden") hiddenSet.add(id); },
          remove(c) { if (c === "hidden") hiddenSet.delete(id); },
          contains(c) { return c === "hidden" && hiddenSet.has(id); },
        },
      };
    },
  });
  const state = {
    appActive: false,
    suspended: false,
    isGuest: false,
    focus: false,
    selectedNodeId: "",
    limit: 50,
    offset: 0,
    sessionVersion: 0,
    startedAt: {},
    dashboardBases: {},
    feeds: {},
    kpi: null,
  };
  const ctx = vm.createContext({
    state,
    $: id => els[id],
    document: { hidden: false, body: { hidden: false } },
    location: { hash: "" },
    localStorage: {
      getItem: k => (k in store ? store[k] : null),
      setItem: (k, v) => { store[k] = String(v); },
      removeItem: k => { delete store[k]; },
    },
    preference: k => (k in store ? store[k] : null),
    sessionHintKey: "secwatch_has_session",
    focusKey: "secwatch_focus_mode",
    initialLang: "zh",
    lang: "zh",
    validLang: v => v === "zh" || v === "en",
    applyLanguage: v => { ctx.lang = v; },
    setLayout: f => { state.focus = f; },
    summaryUrl: () => "/api/dashboard/summary",
    eventsUrl: () => ctx._eventsUrl,
    _eventsUrl: "/api/events?status=open&limit=50&offset=0",
    updateFeed: () => {},
    connectSSE: () => {},
    openTraffic: () => {},
    ensureRules: () => {},
    renderSummary: d => rendered.push(["summary", d.kpi.total_nodes]),
    renderEventPage: d => rendered.push(["events", d.total]),
    refreshAll: async () => Promise.all([ctx.loadSummary(), ctx.loadEvents()]),
    showLogin: () => { showLoginCount++; delete store.secwatch_has_session; hiddenSet.add("boot-screen"); hiddenSet.delete("login-screen"); },
    showRecoveryRebind: () => { showRebindCount++; delete store.secwatch_has_session; hiddenSet.add("boot-screen"); },
    startGuest: () => { startGuestCount++; },
    decodeDashboard: p => p.full,
    clearTimeout: () => {},
    Date,
    Promise,
    JSON,
    Object,
    async api(url, opts = {}) {
      calls.push([url, Boolean(opts._silentAuth), Boolean(opts._bootPrefetch)]);
      if (ctx._customApi) return ctx._customApi(url, opts);
      if (url === "/api/auth/me") {
        if (meResp.status === 401) {
          ctx.showLogin();
          throw new Error("未登录");
        }
        return meResp;
      }
      if (meResp.status === 401 || meResp.via_recovery) {
        if (!opts._silentAuth) ctx.showLogin();
        throw new Error("denied");
      }
      if (url.startsWith("/api/dashboard/summary")) {
        return { revision: "rev-sum", full: { lang: "zh", kpi: { total_nodes: 3 } } };
      }
      return { revision: "rev-ev", full: { events: [], total: 7 } };
    },
  });
  state.autoTimers = {};
  state.nodeOrderVersion = 0;
  for (const fn of ["fetchDashboard", "createRefresher", "showApp", "resumeSession"]) {
    vm.runInContext(extract(fn), ctx);
  }
  ctx.loadSummary = ctx.createRefresher(() => ctx.summaryUrl(), d => ctx.renderSummary(d), () => state.nodeOrderVersion, "summary");
  ctx.loadEvents = ctx.createRefresher(() => ctx.eventsUrl(), d => ctx.renderEventPage(d), undefined, "events");
  return { ctx, state, calls, rendered, store, hiddenSet, getCounts: () => ({ showLoginCount, showRebindCount, startGuestCount }) };
}

(async () => {
  // 1. Logged-in admin with session hint prefetches summary & events in parallel and consumes them without duplicate calls.
  const e1 = makeEnv(true, { username: "admin", user_id: 1, lang: "zh", via_recovery: false });
  await e1.ctx.resumeSession({ prefetch: true });
  assert.strictEqual(e1.calls.length, 3);
  assert.deepStrictEqual(e1.rendered, [["summary", 3], ["events", 7]]);
  assert.strictEqual(e1.state.dashboardBases.summary.revision, "rev-sum");
  assert.strictEqual(e1.state.dashboardBases.events.revision, "rev-ev");
  assert.strictEqual(e1.hiddenSet.has("boot-screen"), true);
  assert.strictEqual(e1.hiddenSet.has("app-screen"), false);

  // 2. 2FA recovery session must enter showRecoveryRebind and never render business data.
  const e2 = makeEnv(true, { username: "admin", user_id: 1, lang: "zh", via_recovery: true });
  await e2.ctx.resumeSession({ prefetch: true });
  assert.strictEqual(e2.getCounts().showRebindCount, 1);
  assert.strictEqual(e2.rendered.length, 0);
  assert.strictEqual(e2.store.secwatch_has_session, undefined);

  // 3. Expired session (401) triggers showLogin once (silentAuth prefetches do not double-trigger).
  const e3 = makeEnv(true, { status: 401 });
  await e3.ctx.resumeSession({ prefetch: true }).catch(() => {});
  assert.strictEqual(e3.getCounts().showLoginCount, 1);
  assert.strictEqual(e3.rendered.length, 0);

  // 4. Unauthenticated user without hint only calls /api/auth/me.
  const e4 = makeEnv(false, { status: 401 });
  await e4.ctx.resumeSession({ prefetch: true }).catch(() => {});
  assert.strictEqual(e4.calls.length, 1);
  assert.strictEqual(e4.calls[0][0], "/api/auth/me");

  // 5. Guest session delegates to startGuest without rendering admin prefetches.
  const e5 = makeEnv(true, { guest: true, username: "demo", lang: "en" });
  await e5.ctx.resumeSession({ prefetch: true });
  assert.strictEqual(e5.getCounts().startGuestCount, 1);
  assert.strictEqual(e5.rendered.length, 0);

  // 6. Stale boot prefetch returning AFTER filter switch must NOT overwrite newer filter results or baseline.
  const e6 = makeEnv(true, { username: "admin", user_id: 1, lang: "zh", via_recovery: false });
  let resolveStalePrefetch;
  e6.ctx._customApi = (url) => {
    if (url === "/api/auth/me") return Promise.resolve({ username: "admin", user_id: 1, lang: "zh", via_recovery: false });
    if (url.startsWith("/api/dashboard/summary")) return Promise.resolve({ revision: "rev-sum", full: { lang: "zh", kpi: { total_nodes: 1 } } });
    if (url.includes("status=open")) return new Promise(res => { resolveStalePrefetch = res; });
    return Promise.resolve({ revision: "rev-ignored", full: { events: [], total: 2 } });
  };
  const bootP = e6.ctx.resumeSession({ prefetch: true });
  await new Promise(r => setTimeout(r, 10));
  e6.ctx._eventsUrl = "/api/events?status=ignored&limit=50&offset=0";
  const switchP = e6.ctx.loadEvents();
  resolveStalePrefetch({ revision: "rev-stale-open", full: { events: [], total: 7 } });
  await Promise.all([bootP, switchP]);
  const eventRenders = e6.rendered.filter(x => x[0] === "events");
  assert.deepStrictEqual(eventRenders, [["events", 2]]);
  assert.strictEqual(e6.state.dashboardBases.events.revision, "rev-ignored");
})().catch(err => { console.error(err); process.exit(1); });
"""
        proc = subprocess.run([node, "-e", script, str(INDEX_HTML)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
