"""Verify process matching and optional additions without opening sockets."""
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "secwatch-agent"))
import secwatch_agent as agent


class WatchServicesTest(unittest.TestCase):
    @staticmethod
    def config(extra):
        with patch.dict(os.environ, {"SECWATCH_WATCH_SERVICES": extra}, clear=True):
            return agent.AgentConfig.from_env()

    def test_pending_scan_gap(self):
        peer = {("xray", 443, "1.1.1.1"): 1}
        for interval, gap, confirmed in [(30, 120, True), (30, 121, False), (60, 180, True),
                                         (60, 181, False), (30, -1, False)]:
            cfg = SimpleNamespace(watch_services=(), watch_ports=(), scan_interval=interval)
            state = SimpleNamespace(data={})
            with patch.object(agent.time, "time", side_effect=[1000, 1000 + gap]):
                agent.collect_network_and_services(state, cfg, "", bridge_clients=peer)
                events, _, clients = agent.collect_network_and_services(state, cfg, "", bridge_clients=peer)
            self.assertEqual((bool(events), bool(clients)), (confirmed, confirmed))
            self.assertEqual(state.data["svc_pending"]["xray:443:1.1.1.1"], {
                "first_ts": 1000 if confirmed else 1000 + gap, "last_ts": 1000 + gap,
                "scans": 2 if confirmed else 1})

    def test_bridge_survives_ss_failure(self):
        for binary, reasons in [(None, ["not_installed"]), ("ss", ["command_failed", "failed"])]:
            state = SimpleNamespace(data={"ports": [["tcp", 443, "xray"]],
                                          "critical_ports": {"tcp/443": {"miss": 1, "down": False}}})
            cfg = SimpleNamespace(critical_ports=(("tcp", 443),))
            with patch.object(agent.shutil, "which", return_value=binary), \
                    patch.object(agent, "_stream_log_lines", return_value="failed"):
                for scan in range(2):
                    issues = []
                    events, listening, clients = agent.collect_network_and_services(
                        state, cfg, issues=issues, bridge_clients={("ssserver", 8388, "1.1.1.1"): 2})
                    self.assertEqual(issues, reasons)
                    self.assertEqual(listening, [])
                    self.assertEqual([e["rule_id"] for e in events], ["SVC-501"] * scan)
                    self.assertEqual(len(clients), scan)
                    self.assertEqual(state.data["ports"], [["tcp", 443, "xray"]])
                    self.assertEqual(state.data["critical_ports"]["tcp/443"], {"miss": 0, "down": False})

    def test_merge_before_heartbeat_limit(self):
        host = [dict(service="xray", ip=f"1.1.1.{i}", port=443, connections=1) for i in range(1, 201)]
        bridge = {("xray", 444, "1.1.1.1"): 2, ("ssserver", 8388, "8.8.8.8"): 3}
        cfg = SimpleNamespace(watch_services=(), watch_ports=(), svc_min_scans=1)
        with patch.object(agent, "parse_ss_output", return_value=([], host)):
            _, _, clients = agent.collect_network_and_services(SimpleNamespace(data={}), cfg, "", bridge_clients=bridge)
        self.assertEqual(len(clients), 201)
        self.assertEqual(clients[:2], [dict(service="ssserver", ip="8.8.8.8", port=8388, connections=3),
                                       dict(service="xray", ip="1.1.1.1", port=443, connections=3)])
        self.assertEqual(clients[2]["ip"], "1.1.1.10")

    def test_defaults_match_listeners_without_explicit_ports(self):
        cfg = self.config("")
        self.assertEqual(cfg.watch_ports, ())
        expected = (
            "xray sing-box v2ray frps hysteria hysteria2 tuic trojan realm gost snell-server "
            "ssserver ss-server go-shadowsocks2 trojan-go tuic-server brook "
            "anytls-server shadow-tls danted 3proxy"
        ).split()
        self.assertCountEqual(expected, cfg.watch_services)
        for name in [*expected, "custom-proxy", "naive", "haproxy", "caddy", "nginx"]:
            with self.subTest(name=name):
                rows = (
                    f'tcp LISTEN 0 128 0.0.0.0:8443 0.0.0.0:* users:(("{name}",pid=42,fd=3))\n'
                    f'tcp ESTAB 0 0 10.0.0.1:8443 1.1.1.1:50001 users:(("{name}",pid=42,fd=4))'
                )
                _, clients = agent.parse_ss_output(rows, cfg.watch_services, cfg.watch_ports,
                                                   ephemeral_range=(32768, 65535))
                self.assertEqual([c["service"] for c in clients], [name] if name in expected else [])

    def test_custom_names_extend_defaults_once(self):
        defaults = self.config("").watch_services
        self.assertEqual(defaults, agent.DEFAULT_WATCH_SERVICES)
        cfg = self.config(" xray,SSSERVER, Custom-Proxy,custom-proxy,,")
        self.assertEqual(cfg.watch_services, defaults + ("custom-proxy",))


class DockerBridgeTest(unittest.TestCase):
    def test_published_ports_require_an_actual_container_mapping(self):
        item = {"HostConfig": {"NetworkMode": "bridge"}, "State": {"Pid": 42},
                "NetworkSettings": {"Ports": {"8388/tcp": [{"HostPort": "18388"}],
                                              "8388/udp": [{"HostPort": "18388"}],
                                              "80/tcp": None}}}
        self.assertEqual(agent._published_container(item),
                         (42, {("tcp", 8388): 18388, ("udp", 8388): 18388}))
        item["HostConfig"]["NetworkMode"] = "host"
        self.assertIsNone(agent._published_container(item))

    def test_bridge_owner_and_sustained_visitors(self):
        from tempfile import TemporaryDirectory
        from types import SimpleNamespace
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "42"
            for folder in ("ns", "fd", "net", "task/42"):
                (root / folder).mkdir(parents=True)
            (root / "ns/net").symlink_to("net:[10]")
            (root / "comm").write_text("ssserver\n")
            for inode in ("100", "101", "102"):
                (root / "fd" / inode).symlink_to("socket:[" + inode + "]")
            (root / "net/tcp").write_text(
                "header\n0: 00000000:20C4 00000000:0000 0A 0 0 0 0 0 100\n"
                "1: 020011AC:20C4 01010101:1234 01 0 0 0 0 0 101\n"
                "2: 020011AC:20C4 08080808:1234 01 0 0 0 0 0 999\n")
            (root / "net/udp").write_text("header\n0: 00000000:20C4 00000000:0000 07 0 0 0 0 0 102\n")
            ports = {("tcp", 8388): 18388, ("udp", 8388): 18388}
            names, peers = agent._bridge_services(42, ports, agent.DEFAULT_WATCH_SERVICES, tmp)
            self.assertEqual(names, {"ssserver"})
            self.assertEqual(peers, {("ssserver", 18388, "1.1.1.1"): 1})
            state = SimpleNamespace(data={})
            cfg = agent.AgentConfig.from_env()
            cfg.svc_min_scans = 2
            scan = lambda: agent.collect_network_and_services(state, cfg, ss_stdout="", bridge_clients=peers)
            self.assertEqual(scan()[2], [])
            self.assertEqual(scan()[2][0]["ip"], "1.1.1.1")
            (root / "comm").write_text("nginx")
            self.assertEqual(agent._bridge_services(42, ports, agent.DEFAULT_WATCH_SERVICES, tmp), (set(), {}))

    def test_ssservice_server_vs_local_in_docker_bridge(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "42"
            for folder in ("ns", "fd", "net", "task/42"):
                (root / folder).mkdir(parents=True)
            (root / "ns/net").symlink_to("net:[10]")
            (root / "comm").write_text("ssservice\n")
            for inode in ("100", "101", "102"):
                (root / "fd" / inode).symlink_to("socket:[" + inode + "]")
            # Listening on container port 8388 (0x20C4) mapped to host port 18388, zero visitors
            (root / "net/tcp").write_text("header\n0: 00000000:20C4 00000000:0000 0A 0 0 0 0 0 100\n")
            (root / "net/udp").write_text("header\n0: 00000000:20C4 00000000:0000 07 0 0 0 0 0 102\n")
            ports = {("tcp", 8388): 18388, ("udp", 8388): 18388}

            # Real teddysun/shadowsocks-rust command
            (root / "cmdline").write_bytes(
                b"/usr/bin/ssservice\x00server\x00--log-without-time\x00-c\x00/etc/shadowsocks-rust/config.json\x00"
            )
            names, peers = agent._bridge_services(42, ports, agent.DEFAULT_WATCH_SERVICES, tmp)
            self.assertEqual(names, {"ssserver"})
            self.assertEqual(peers, {})

            # Global flag before subcommand
            (root / "cmdline").write_bytes(b"/usr/bin/ssservice\x00--log-without-time\x00server\x00-c\x00/etc/ss.json\x00")
            names, _ = agent._bridge_services(42, ports, agent.DEFAULT_WATCH_SERVICES, tmp)
            self.assertEqual(names, {"ssserver"})

            # With public TCP visitor
            (root / "net/tcp").write_text(
                "header\n0: 00000000:20C4 00000000:0000 0A 0 0 0 0 0 100\n"
                "1: 020011AC:20C4 01010101:1234 01 0 0 0 0 0 101\n"
            )
            names, peers = agent._bridge_services(42, ports, agent.DEFAULT_WATCH_SERVICES, tmp)
            self.assertEqual(names, {"ssserver"})
            self.assertEqual(peers, {("ssserver", 18388, "1.1.1.1"): 1})

            # Client / manager / flag-value tricks must be rejected
            for bad_cmd in (
                b"/usr/bin/ssservice\x00local\x00-c\x00/etc/ss.json\x00",
                b"/usr/bin/ssservice\x00manager\x00-c\x00/etc/ss.json\x00",
                b"/usr/bin/ssservice\x00--log-config\x00server\x00local\x00",
                b"/usr/bin/ssservice\x00--\x00server\x00",
                b"/usr/bin/ssservice\x00",
            ):
                with self.subTest(cmd=bad_cmd):
                    (root / "cmdline").write_bytes(bad_cmd)
                    self.assertEqual(agent._bridge_services(42, ports, agent.DEFAULT_WATCH_SERVICES, tmp), (set(), {}))

            # Missing cmdline fails closed
            (root / "cmdline").unlink()
            self.assertEqual(agent._bridge_services(42, ports, agent.DEFAULT_WATCH_SERVICES, tmp), (set(), {}))

    def test_ssservice_native_ss_server_vs_local(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            for pid, cmd in (
                ("101", b"/usr/bin/ssservice\x00server\x00-c\x00/etc/ss.json\x00"),
                ("102", b"/usr/bin/ssservice\x00local\x00-c\x00/etc/ss.json\x00"),
            ):
                (Path(tmp) / pid).mkdir()
                (Path(tmp) / pid / "cmdline").write_bytes(cmd)
            rows = (
                'tcp LISTEN 0 128 0.0.0.0:18388 0.0.0.0:* users:(("ssservice",pid=101,fd=3))\n'
                'tcp ESTAB 0 0 10.0.0.1:18388 1.1.1.1:50001 users:(("ssservice",pid=101,fd=4))\n'
                'tcp LISTEN 0 128 127.0.0.1:1080 0.0.0.0:* users:(("ssservice",pid=102,fd=3))\n'
                'tcp ESTAB 0 0 10.0.0.1:1080 8.8.8.8:50002 users:(("ssservice",pid=102,fd=4))\n'
            )
            listening, clients = agent.parse_ss_output(
                rows, agent.DEFAULT_WATCH_SERVICES, (), ephemeral_range=(32768, 65535), proc=tmp
            )
            self.assertEqual(listening[0]["process"], "ssserver")
            self.assertEqual(listening[1]["process"], "ssservice")
            self.assertEqual(clients, [{"service": "ssserver", "port": 18388, "ip": "1.1.1.1", "connections": 1}])
            self.assertNotIn("docker-proxy", agent.DEFAULT_WATCH_SERVICES)

    def test_wrapper_multithreaded_child_and_udp_wildcard_validation(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            # PID 10 wrapper (tini) with non-main thread 11 spawning PID 42 (ssservice server)
            wrapper = Path(tmp) / "10"
            for folder in ("ns", "fd", "net", "task/10", "task/11"):
                (wrapper / folder).mkdir(parents=True)
            (wrapper / "ns/net").symlink_to("net:[99]")
            (wrapper / "comm").write_text("tini\n")
            (wrapper / "task/10/children").write_text("")
            (wrapper / "task/11/children").write_text("42 43")

            child = Path(tmp) / "42"
            for folder in ("ns", "fd", "task/42"):
                (child / folder).mkdir(parents=True)
            (child / "ns/net").symlink_to("net:[99]")
            (child / "comm").write_text("ssservice\n")
            (child / "cmdline").write_bytes(b"/usr/bin/ssservice\x00server\x00")
            (child / "fd/3").symlink_to("socket:[200]")

            # PID 43 in a different netns must be ignored
            other = Path(tmp) / "43"
            for folder in ("ns", "fd", "task/43"):
                (other / folder).mkdir(parents=True)
            (other / "ns/net").symlink_to("net:[100]")
            (other / "comm").write_text("xray\n")
            (other / "fd/3").symlink_to("socket:[201]")

            # Connected UDP (non-zero remote) & inode 0 must be ignored; wildcard UDP 07 matches
            (wrapper / "net/udp").write_text(
                "header\n"
                "0: 00000000:20C4 01010101:0035 07 0 0 0 0 0 200\n"
                "1: 00000000:20C4 00000000:0000 07 0 0 0 0 0 0\n"
            )
            ports = {("udp", 8388): 18388}
            self.assertEqual(agent._bridge_services(10, ports, agent.DEFAULT_WATCH_SERVICES, tmp), (set(), {}))

            (wrapper / "net/udp").write_text("header\n0: 00000000:20C4 00000000:0000 07 0 0 0 0 0 200\n")
            names, peers = agent._bridge_services(10, ports, agent.DEFAULT_WATCH_SERVICES, tmp)
            self.assertEqual(names, {"ssserver"})
            self.assertEqual(peers, {})

    def test_container_stop_clears_service_and_exception_preserves_core_tags(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            cfg = agent.AgentConfig(hub_url="", token="", node_name="n1", state_dir=tmp)
            ag = agent.SecWatchAgent(cfg)
            try:
                def fake_docker_running(state, *, issues=None, published_containers=None):
                    if published_containers is not None:
                        published_containers.append((42, {("tcp", 8388): 18388}))
                    return [], True, [], []

                def fake_docker_stopped(state, *, issues=None, published_containers=None):
                    return [], True, [], []

                with patch.object(agent, "collect_ssh_auth", return_value=[]), \
                     patch.object(agent, "collect_firewall", return_value=([], False)), \
                     patch.object(agent, "collect_web", return_value=([], False)), \
                     patch.object(agent, "collect_fim", return_value=[]), \
                     patch.object(agent, "scan_proc_anomalies", return_value=[]), \
                     patch.object(agent, "collect_network_and_services", return_value=([], [], [])), \
                     patch.object(agent, "collect_frp", return_value=([], [])):
                    with patch.object(agent, "collect_docker", side_effect=fake_docker_running), \
                         patch.object(agent, "_bridge_services", return_value=({"ssserver"}, {})):
                        ag._collect_events(100.0)
                    self.assertIn("docker:ssserver", ag._active_collectors)
                    self.assertIn("docker", ag._active_collectors)

                    # Container stopped on next scan -> docker:ssserver cleared
                    with patch.object(agent, "collect_docker", side_effect=fake_docker_stopped):
                        ag._collect_events(200.0)
                    self.assertNotIn("docker:ssserver", ag._active_collectors)
                    self.assertIn("docker", ag._active_collectors)

                    # PermissionError in bridge scan -> isolated to docker:incomplete-scan, core tags preserved
                    with patch.object(agent, "collect_docker", side_effect=fake_docker_running), \
                         patch.object(agent, "_bridge_services", side_effect=PermissionError("denied")):
                        ag._collect_events(300.0)
                    self.assertIn("docker", ag._active_collectors)
                    self.assertIn("docker:incomplete-scan", ag._active_collectors)
                    self.assertEqual(ag._collector_health["network"]["status"], "ok")
            finally:
                ag.close()
