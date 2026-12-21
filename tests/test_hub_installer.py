"""Isolated tests for install-hub (no real installs, services, or network)."""

from __future__ import annotations

from importlib.machinery import SourceFileLoader
import importlib.util
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
INSTALLER_PATH = REPO_ROOT / "install-hub"


def load_installer():
    name = "secwatch_install_hub"
    spec = importlib.util.spec_from_loader(name, SourceFileLoader(name, str(INSTALLER_PATH)))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


ih = load_installer()
HUB_VERSION = runpy.run_path(str(REPO_ROOT / "secwatch-hub/hub/config.py"))["HUB_VERSION"]


class InstallerEntryTests(unittest.TestCase):
    def test_installer_tracks_hub_release(self):
        self.assertEqual(ih.HUB_VERSION, HUB_VERSION)
        self.assertEqual(ih.HUB_IMAGE, f"ghcr.io/ohbaby30/secwatch-hub:v{HUB_VERSION}")

    def test_executable_from_local_directory_and_path(self):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "install-hub"
            shutil.copy2(INSTALLER_PATH, script)
            for command, cwd in (("./install-hub", directory), ("install-hub", REPO_ROOT)):
                with self.subTest(command=command):
                    result = subprocess.run(
                        [command, "--version"], cwd=cwd, timeout=10, check=True,
                        env=dict(os.environ, PATH=directory + os.pathsep + os.environ["PATH"]),
                        capture_output=True, text=True,
                    )
                    self.assertTrue(result.stdout.startswith("install-hub "))


def make_probe(**overrides):
    probe = {
        "distro": "debian",
        "codename": "bookworm",
        "arch": "amd64",
        "root": True,
        "apt_get": True,
        "systemctl": True,
        "docker": {
            "binary": True,
            "installed": True,
            "broken": False,
            "compose_ok": True,
            "daemon_ok": True,
        },
        "listeners": set(),
        "proxy": {
            "nginx_binary": False,
            "caddy_binary": False,
            "nginx_active": False,
            "caddy_active": False,
        },
        "target_exists": False,
        "parent_exists": True,
        "container_conflict": None,
        "project_conflict": False,
    }
    for key, value in overrides.items():
        if key == "docker":
            probe["docker"].update(value)
        else:
            probe[key] = value
    return probe


def parse_args(argv):
    return ih.build_parser().parse_args(argv)


def make_spec(mode, directory, **overrides):
    ingress = "secwatch-secwatch-hub-ingress" if mode in ("nginx", "host-caddy") else None
    defaults = {
        "domain": "sec.example.com",
        "mode": mode,
        "directory": directory,
        "project_name": "secwatch-hub",
        "email": "",
        "expected_ip": None,
        "hub_bind_ip": "127.0.0.1",
        "trusted_proxies": "127.0.0.1/32",
        "npm_network": "secwatch-proxy" if mode == "npm-same" else None,
        "network_exists": mode == "npm-same",
        "ingress_network": ingress,
        "npm_ip": None,
        "npm_container": None,
    }
    if mode == "npm-same":
        defaults["trusted_proxies"] = "172.28.0.2/32"
        defaults["npm_ip"] = "172.28.0.2"
        defaults["npm_container"] = "npm-app"
    elif mode in ("nginx", "host-caddy"):
        defaults["trusted_proxies"] = "172.30.0.1/32"
    defaults.update(overrides)
    return ih.DeploymentSpec(**defaults)


class ValidationTests(unittest.TestCase):
    def test_domain_validation_is_strict(self):
        self.assertEqual(ih.validate_domain("SEC.Example.COM"), "sec.example.com")
        for bad in [
            "", " sec.example.com", "sec.example.com\n", "https://sec.example.com",
            "sec.example.com/path", "sec.example.com:443", "localhost", "127.0.0.1",
            "-bad.example.com", "bad-.example.com", "a..example.com", "a b.example.com",
        ]:
            with self.subTest(bad=bad):
                with self.assertRaises(ih.ValidationError):
                    ih.validate_domain(bad)

    def test_email_and_directory_validation(self):
        self.assertEqual(ih.validate_email(""), "")
        self.assertEqual(ih.validate_email("ops@example.com"), "ops@example.com")
        for bad in ["ops@example.com\n", "not-an-email", "a@b", "a b@example.com"]:
            with self.assertRaises(ih.ValidationError):
                ih.validate_email(bad)
        self.assertEqual(ih.validate_directory("/opt/secwatch-hub"), "/opt/secwatch-hub")
        for bad in ["opt/secwatch-hub", "/", "/opt/../etc", "/opt/secwatch hub", "/opt//x", "/opt/x\n"]:
            with self.subTest(bad=bad):
                with self.assertRaises(ih.ValidationError):
                    ih.validate_directory(bad)

    def test_project_and_network_validation(self):
        self.assertEqual(ih.validate_project_name("secwatch_hub-2"), "secwatch_hub-2")
        for bad in ["SecWatch", "-bad", "bad name", "../x", ""]:
            with self.assertRaises(ih.ValidationError):
                ih.validate_project_name(bad)
        self.assertEqual(ih.validate_network_name("secwatch-proxy_1"), "secwatch-proxy_1")
        for bad in ["bridge", "host", "none", "default", "bad network", "-bad", ""]:
            with self.assertRaises(ih.ValidationError):
                ih.validate_network_name(bad)

    def test_bind_ip_must_be_private_or_loopback(self):
        for value in ["10.0.0.5", "172.16.1.9", "192.168.1.2", "100.64.0.8", "127.0.0.1"]:
            self.assertEqual(ih.validate_private_bind_ip(value, allow_loopback=True), value)
        self.assertEqual(ih.validate_private_bind_ip("10.0.0.5", allow_loopback=False), "10.0.0.5")
        for bad in ["0.0.0.0", "8.8.8.8", "169.254.169.254", "224.0.0.1", "::1", "10.0.0.256"]:
            with self.assertRaises(ih.ValidationError):
                ih.validate_private_bind_ip(bad, allow_loopback=True)
        with self.assertRaises(ih.ValidationError):
            ih.validate_private_bind_ip("127.0.0.1", allow_loopback=False)

    def test_trusted_proxies_reject_public_and_unbounded_sources(self):
        self.assertEqual(
            ih.validate_trusted_proxies("127.0.0.1/32, 10.0.0.5, 172.16.0.0/12"),
            "127.0.0.1/32,10.0.0.5/32,172.16.0.0/12",
        )
        for bad in [
            "", "0.0.0.0/0", "8.8.8.8/32", "10.0.0.0/7", "169.254.0.0/16",
            "::1", "fc00::/7", "10.0.0.5%eth0", "10.0.0.1,", " 10.0.0.1",
        ]:
            with self.subTest(bad=bad):
                with self.assertRaises(ih.ValidationError):
                    ih.validate_trusted_proxies(bad, allow_loopback=True)
        with self.assertRaises(ih.ValidationError):
            ih.validate_trusted_proxies("127.0.0.1/32", allow_loopback=False)

    def test_dns_only_uses_ipv4_and_checks_expected_ip(self):
        infos = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.11", 443)),
        ]
        with mock.patch.object(ih.socket, "getaddrinfo", return_value=infos) as resolver:
            self.assertEqual(ih.resolve_ipv4("sec.example.com"), ["203.0.113.10", "203.0.113.11"])
            resolver.assert_called_once_with(
                "sec.example.com", 443, family=socket.AF_INET, type=socket.SOCK_STREAM
            )
        with mock.patch.object(ih, "resolve_ipv4", return_value=[]):
            result = ih.check_dns("sec.example.com", "203.0.113.10")
            self.assertTrue(result["blockers"])
        with mock.patch.object(ih, "resolve_ipv4", return_value=["198.51.100.20"]):
            with mock.patch.object(ih, "is_global_v4", return_value=True):
                result = ih.check_dns("sec.example.com", "198.51.100.21")
                self.assertTrue(any("不一致" in item for item in result["blockers"]))
                result = ih.check_dns("sec.example.com", "198.51.100.20")
                self.assertFalse(result["blockers"])
        with mock.patch.object(ih, "resolve_ipv4", return_value=["10.0.0.5"]):
            with mock.patch.object(ih, "is_global_v4", return_value=False):
                result = ih.check_dns("sec.example.com", "10.0.0.5")
                self.assertTrue(any("非公网" in item for item in result["blockers"]))

    def test_npm_same_prompt_reads_container_once_and_allows_empty(self):
        args = parse_args([
            "--domain", "sec.example.com", "--mode", "npm-same", "--dir", "/opt/secwatch-hub",
            "--npm-network", "secwatch-proxy",
        ])
        with mock.patch("builtins.input", return_value="npm-app") as prompt:
            ih.prompt_missing_options(args, interactive=True)
            self.assertEqual(prompt.call_count, 1)
            self.assertEqual(args.npm_container, "npm-app")
        args2 = parse_args([
            "--domain", "sec.example.com", "--mode", "npm-same", "--dir", "/opt/secwatch-hub",
            "--npm-network", "secwatch-proxy",
        ])
        with mock.patch("builtins.input", return_value="") as prompt:
            ih.prompt_missing_options(args2, interactive=True)
            self.assertEqual(prompt.call_count, 1)
            self.assertIsNone(args2.npm_container)

    def test_npm_remote_dns_does_not_compare_local_by_default_but_expected_ip_works(self):
        with mock.patch.object(ih, "resolve_ipv4", return_value=["198.51.100.20"]), \
             mock.patch.object(ih, "is_global_v4", return_value=True), \
             mock.patch.object(ih, "detect_primary_ipv4") as local_ip:
            result = ih.check_dns("sec.example.com", None, compare_local=False)
            self.assertFalse(result["blockers"])
            self.assertTrue(any("不默认比对" in item for item in result["warnings"]))
            local_ip.assert_not_called()
            mismatch = ih.check_dns("sec.example.com", "198.51.100.21", compare_local=False)
            self.assertTrue(any("不一致" in item for item in mismatch["blockers"]))
            match = ih.check_dns("sec.example.com", "198.51.100.20", compare_local=False)
            self.assertFalse(match["blockers"])


class RenderTests(unittest.TestCase):
    def test_geoip_plan_matches_first_start_configuration(self):
        for flags, value, hint in [([], "true", "ipwho.is"), (["--no-geoip"], "false", "GeoIP 已关闭")]:
            with self.subTest(flags=flags):
                args = parse_args(["--domain", "sec.example.com", "--mode", "caddy",
                                   "--dir", "/opt/secwatch-hub", "--yes"] + flags)
                spec = ih.build_spec(args, args.mode, make_probe())
                lines = ih.render_env(spec).splitlines()
                self.assertEqual([s for s in lines if s.startswith("SECWATCH_GEOIP_ENABLED=")],
                                 ["SECWATCH_GEOIP_ENABLED=" + value])
                plan = ih.build_actions(args, make_probe(), spec)
                self.assertIn(hint, plan[0])
                if not flags:
                    self.assertIn("--no-geoip", plan[0])

    def test_geoip_opt_out_cannot_change_a_read_only_check(self):
        with mock.patch.object(sys, "stderr", io.StringIO()), mock.patch.object(ih, "do_check") as check:
            with self.assertRaises(SystemExit) as error:
                ih.main(["--check", "--no-geoip"])
            self.assertEqual(error.exception.code, 2)
            check.assert_not_called()

    def test_env_keeps_initial_password_automatic(self):
        spec = make_spec("caddy", "/opt/secwatch-hub")
        env_text = ih.render_env(spec)
        self.assertIn("SECWATCH_ADMIN_PASS=\n", env_text)
        self.assertNotIn("SECWATCH_ADMIN_PASS=.", env_text)
        self.assertIn("SECWATCH_TRUST_PROXY=true\n", env_text)
        self.assertIn("SECWATCH_TRUSTED_PROXIES=127.0.0.1/32\n", env_text)
        self.assertIn("SECWATCH_SECURE_COOKIE=true\n", env_text)
        self.assertIn("SECWATCH_HOST=127.0.0.1\n", env_text)
        self.assertIn("SECWATCH_BIND_ADDR=127.0.0.1\n", env_text)
        self.assertNotIn("SECWATCH_ADMIN_PASS=admin", env_text)
        self.assertNotIn("sudo", env_text)

    def test_caddy_compose_pins_version_and_keeps_security(self):
        spec = make_spec("caddy", "/opt/secwatch-hub", email="ops@example.com")
        compose = ih.render_compose(spec)
        self.assertIn(f"image: {ih.HUB_IMAGE}", [line.strip() for line in compose.splitlines()])
        self.assertIn("caddy:2.11.9-alpine", compose)
        self.assertIn("read_only: true", compose)
        self.assertIn("cap_drop:\n      - ALL", compose)
        self.assertIn("no-new-privileges:true", compose)
        self.assertIn("/tmp:size=32m,noexec,nosuid,nodev", compose)
        self.assertIn("./data:/data", compose)
        self.assertIn('network_mode: "service:secwatch-hub"', compose)
        self.assertIn('"80:80"', compose)
        self.assertIn('"443:443"', compose)
        self.assertNotIn("8780:8780", compose)
        self.assertNotIn("${SECWATCH", compose)
        self.assertIn("caddy_data:/data", compose)
        self.assertNotIn("override", compose)
        caddyfile = ih.render_caddyfile(spec.domain, spec.email)
        self.assertIn("email ops@example.com", caddyfile)
        self.assertIn("admin off", caddyfile)
        self.assertIn("reverse_proxy 127.0.0.1:8780", caddyfile)
        self.assertIn("flush_interval -1", caddyfile)

    def test_host_proxy_modes_generate_snippets_only(self):
        with tempfile.TemporaryDirectory() as root:
            directory = str(Path(root) / "secwatch-hub")
            spec = make_spec("nginx", directory)
            with mock.patch.object(ih.os, "chown"):
                ih.create_project(spec)
            compose = (Path(directory) / "docker-compose.yml").read_text(encoding="utf-8")
            self.assertIn('"127.0.0.1:8780:8780"', compose)
            self.assertNotIn("${SECWATCH_BIND", compose)
            self.assertIn("external: true", compose)
            self.assertIn('name: "secwatch-secwatch-hub-ingress"', compose)
            self.assertNotIn("secwatch-caddy", compose)
            self.assertIn("read_only: true", compose)
            env_text = (Path(directory) / ".env").read_text(encoding="utf-8")
            self.assertIn("SECWATCH_TRUSTED_PROXIES=172.30.0.1/32\n", env_text)
            snippet = (Path(directory) / "proxy" / "secwatch-hub.nginx.conf").read_text(encoding="utf-8")
            self.assertIn("server_name sec.example.com;", snippet)
            self.assertIn("proxy_pass http://127.0.0.1:8780;", snippet)
            self.assertIn("proxy_buffering off;", snippet)
            self.assertNotIn("listen [::]", snippet)
            readme = (Path(directory) / "proxy" / "README.txt").read_text(encoding="utf-8")
            self.assertIn("不会自动修改或重载", readme)
            self.assertIn("独立 Docker bridge secwatch-secwatch-hub-ingress", readme)
            self.assertNotIn("sudo", readme)
            metadata = json.loads((Path(directory) / "install-hub.json").read_text(encoding="utf-8"))
            self.assertEqual(metadata["mode"], "nginx")
            self.assertEqual(metadata["hub_version"], HUB_VERSION)
            self.assertEqual(metadata["hub_image"], ih.HUB_IMAGE)
            self.assertEqual(metadata["ingress_network"], "secwatch-secwatch-hub-ingress")

            directory2 = str(Path(root) / "host-caddy")
            spec2 = make_spec("host-caddy", directory2)
            with mock.patch.object(ih.os, "chown"):
                ih.create_project(spec2)
            caddy_snippet = (Path(directory2) / "proxy" / "secwatch-hub.caddy").read_text(encoding="utf-8")
            self.assertIn("reverse_proxy 127.0.0.1:8780", caddy_snippet)
            self.assertIn("flush_interval -1", caddy_snippet)
            readme2 = (Path(directory2) / "proxy" / "README.txt").read_text(encoding="utf-8")
            self.assertIn("单独复制", readme2)
            self.assertIn("不要直接 import", readme2)
            self.assertIn("禁止放宽", readme2)
            self.assertIn("0700", readme2)

    def test_npm_same_uses_shared_network_without_host_ports(self):
        spec = make_spec("npm-same", "/opt/secwatch-hub", trusted_proxies="172.28.0.2/32")
        compose = ih.render_compose(spec)
        self.assertIn("external: true", compose)
        self.assertIn('name: "secwatch-proxy"', compose)
        self.assertIn("- proxy", compose)
        self.assertNotIn("ports:", compose)
        self.assertNotIn("8780:", compose)
        self.assertIn("SECWATCH_TRUSTED_PROXIES=172.28.0.2/32\n", ih.render_env(spec))
        self.assertIn("proxy_buffering off;", ih.render_npm_advanced_snippet())

    def test_npm_remote_and_manual_require_private_settings(self):
        with tempfile.TemporaryDirectory() as root:
            directory = str(Path(root) / "remote")
            args = parse_args([
                "--domain", "sec.example.com", "--mode", "npm-remote", "--dir", directory,
                "--hub-bind-ip", "10.0.0.10", "--trusted-proxies", "10.0.0.20/32",
            ])
            spec = ih.build_spec(args, "npm-remote", make_probe(docker={"daemon_ok": False}))
            self.assertEqual(spec.hub_bind_ip, "10.0.0.10")
            self.assertEqual(spec.trusted_proxies, "10.0.0.20/32")
            compose = ih.render_compose(spec)
            self.assertIn('"10.0.0.10:8780:8780"', compose)
            self.assertNotIn("${SECWATCH_BIND", compose)
            self.assertIn("SECWATCH_TRUSTED_PROXIES=10.0.0.20/32\n", ih.render_env(spec))

            bad = parse_args([
                "--domain", "sec.example.com", "--mode", "npm-remote", "--dir", directory,
                "--hub-bind-ip", "10.0.0.10",
            ])
            with self.assertRaises(ih.ValidationError):
                ih.build_spec(bad, "npm-remote", make_probe(docker={"daemon_ok": False}))
            bad_trust = parse_args([
                "--domain", "sec.example.com", "--mode", "npm-remote", "--dir", directory,
                "--hub-bind-ip", "10.0.0.10", "--trusted-proxies", "0.0.0.0/0",
            ])
            with self.assertRaises(ih.ValidationError):
                ih.build_spec(bad_trust, "npm-remote", make_probe(docker={"daemon_ok": False}))

            manual = parse_args(["--domain", "sec.example.com", "--mode", "manual", "--dir", directory])
            manual_spec = ih.build_spec(manual, "manual", make_probe(docker={"daemon_ok": False}))
            self.assertEqual(manual_spec.hub_bind_ip, "127.0.0.1")
            self.assertEqual(manual_spec.trusted_proxies, "")
            self.assertEqual(manual_spec.ingress_network, "secwatch-secwatch-hub-ingress")
            with self.assertRaises(ih.ValidationError):
                ih.build_spec(parse_args([
                    "--domain", "sec.example.com", "--mode", "manual", "--dir", directory,
                    "--trusted-proxies", "127.0.0.1/32",
                ]), "manual", make_probe(docker={"daemon_ok": False}))
            manual_remote = ih.build_spec(parse_args([
                "--domain", "sec.example.com", "--mode", "manual", "--dir", directory,
                "--hub-bind-ip", "10.0.0.10", "--trusted-proxies", "10.0.0.20/32",
            ]), "manual", make_probe(docker={"daemon_ok": False}))
            self.assertEqual(manual_remote.ingress_network, None)
            self.assertIn('"10.0.0.10:8780:8780"', ih.render_compose(manual_remote))
            for loopback in ("127.0.0.2", "127.1.2.3", "127.255.255.254"):
                with self.subTest(loopback=loopback), self.assertRaises(ih.ValidationError):
                    ih.build_spec(parse_args([
                        "--domain", "sec.example.com", "--mode", "manual", "--dir", directory,
                        "--hub-bind-ip", loopback,
                    ]), "manual", make_probe(docker={"daemon_ok": False}))


class IsolationAndComposeTests(unittest.TestCase):
    def test_sanitized_docker_env_is_local_and_ignores_caller_overrides(self):
        base = {
            "PATH": "/usr/bin", "COMPOSE_FILE": "/tmp/evil.yml", "COMPOSE_PROJECT_NAME": "evil",
            "COMPOSE_ENV_FILES": "/tmp/evil.env", "COMPOSE_PROFILES": "x",
            "DOCKER_HOST": "tcp://10.0.0.9:2375", "DOCKER_CONTEXT": "remote",
            "DOCKER_TLS_VERIFY": "1", "SECWATCH_BIND_ADDR": "0.0.0.0",
            "SECWATCH_BIND_PORT": "9999", "TZ": "UTC",
        }
        env = ih.sanitized_docker_env(base)
        self.assertEqual(env["DOCKER_HOST"], "unix:///var/run/docker.sock")
        self.assertEqual(env["PATH"], "/usr/bin")
        for key in [
            "COMPOSE_FILE", "COMPOSE_PROJECT_NAME", "COMPOSE_ENV_FILES", "COMPOSE_PROFILES",
            "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "SECWATCH_BIND_ADDR",
            "SECWATCH_BIND_PORT", "TZ",
        ]:
            self.assertNotIn(key, env)

    def test_compose_command_is_explicit_and_uses_args_list(self):
        cmd = ih.compose_command("secwatch-hub", "/opt/secwatch-hub", "/opt/secwatch-hub/docker-compose.yml", ["config", "--quiet"])
        self.assertEqual(cmd[:2], ["docker", "compose"])
        self.assertIn("--project-directory", cmd)
        self.assertIn("--env-file", cmd)
        self.assertEqual(cmd[cmd.index("-p") + 1], "secwatch-hub")
        self.assertEqual(cmd[cmd.index("-f") + 1], "/opt/secwatch-hub/docker-compose.yml")
        self.assertNotIn("docker-compose.override.yml", " ".join(cmd))
        with mock.patch.object(ih.subprocess, "run") as fake_run:
            fake_run.return_value = subprocess.CompletedProcess(cmd, 0, "ok", "")
            ih.run_command(cmd, env={"PATH": "/usr/bin"})
            args, kwargs = fake_run.call_args
            self.assertIsInstance(args[0], list)
            self.assertIs(kwargs["shell"], False)

    def test_create_project_never_overwrites_and_sets_permissions(self):
        with tempfile.TemporaryDirectory() as root:
            directory = str(Path(root) / "secwatch-hub")
            spec = make_spec("caddy", directory)
            with mock.patch.object(ih.os, "chown") as chown:
                ih.create_project(spec)
                chown.assert_called_once_with(str(Path(directory) / "data"), 10001, 10001)
            state = os.stat(directory)
            self.assertEqual(stat.S_IMODE(state.st_mode), 0o700)
            env_stat = os.stat(str(Path(directory) / ".env"))
            self.assertEqual(stat.S_IMODE(env_stat.st_mode), 0o600)
            meta_stat = os.stat(str(Path(directory) / "install-hub.json"))
            self.assertEqual(stat.S_IMODE(meta_stat.st_mode), 0o600)
            data_stat = os.stat(str(Path(directory) / "data"))
            self.assertEqual(stat.S_IMODE(data_stat.st_mode), 0o700)
            self.assertFalse((Path(directory) / "proxy").exists())
            before = {p.name: p.read_bytes() for p in Path(directory).iterdir() if p.is_file()}
            with mock.patch.object(ih.os, "chown"):
                with self.assertRaises(ih.InstallerError):
                    ih.create_project(spec)
            after = {p.name: p.read_bytes() for p in Path(directory).iterdir() if p.is_file()}
            self.assertEqual(before, after)
            with self.assertRaises(FileExistsError):
                ih.write_new_file(str(Path(directory) / ".env"), "changed", 0o600)
            self.assertEqual((Path(directory) / ".env").read_bytes(), before[".env"])

    def test_existing_non_project_path_is_untouched(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root) / "existing"
            directory.mkdir(mode=0o700)
            marker = directory / "user-data.txt"
            marker.write_text("keep", encoding="utf-8")
            with self.assertRaises(ih.InstallerError):
                ih.create_project(make_spec("caddy", str(directory)))
            self.assertEqual(marker.read_text(encoding="utf-8"), "keep")
            self.assertEqual(sorted(p.name for p in directory.iterdir()), ["user-data.txt"])

    def test_created_compose_files_parse_with_real_compose(self):
        docker = shutil.which("docker")
        if not docker:
            self.skipTest("docker CLI not available for compose config parse")
        try:
            version = subprocess.run(
                ["docker", "compose", "version"], capture_output=True, text=True, timeout=10, env=ih.sanitized_docker_env()
            )
        except Exception:
            self.skipTest("docker compose not available")
        if version.returncode != 0:
            self.skipTest("docker compose not available")
        for mode in ih.MODES:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as root:
                directory = str(Path(root) / "secwatch-hub")
                if mode == "npm-remote":
                    spec = make_spec(mode, directory, hub_bind_ip="10.0.0.10", trusted_proxies="10.0.0.20/32")
                else:
                    spec = make_spec(mode, directory)
                with mock.patch.object(ih.os, "chown"):
                    ih.create_project(spec)
                cmd = ih.compose_command(
                    spec.project_name, directory, str(Path(directory) / "docker-compose.yml"), ["config", "--quiet"]
                )
                proc = subprocess.run(cmd, cwd=directory, capture_output=True, text=True, env=ih.sanitized_docker_env())
                self.assertEqual(proc.returncode, 0, proc.stderr)


class SystemAndPlanTests(unittest.TestCase):
    def test_docker_apt_plan_never_removes_packages_and_uses_official_repo(self):
        plan = ih.build_docker_install_plan("debian", "bookworm", "amd64", True)
        rendered = "\n".join(" ".join(step.get("args", [])) + " " + str(step.get("content", "")) for step in plan)
        self.assertIn("https://download.docker.com/linux/debian", rendered)
        self.assertIn("download.docker.com/linux/debian/gpg", rendered)
        self.assertIn("docker-ce", rendered)
        self.assertIn("docker-compose-plugin", rendered)
        self.assertIn("arch=amd64", rendered)
        self.assertIn("bookworm stable", rendered)
        apt_installs = [step["args"] for step in plan if step.get("apt")]
        self.assertEqual(len(apt_installs), 2)
        for args in apt_installs:
            self.assertIn("--no-remove", args)
        all_arg_words = [word for step in plan for word in step.get("args", [])]
        for forbidden in ["remove", "purge", "autoremove", "dist-upgrade", "--fix-broken", "upgrade"]:
            self.assertNotIn(forbidden, all_arg_words)
        self.assertFalse(any("remove" in word and word != "--no-remove" for word in all_arg_words))
        with mock.patch.object(ih, "docker_query") as docker_query:
            # 已有引擎缺 Compose 时不运行任何 apt 命令。
            with self.assertRaises(ih.InstallerError):
                ih.ensure_docker(make_probe(docker={"compose_ok": False}))
            docker_query.assert_not_called()
        no_source = ih.build_docker_install_plan(
            "ubuntu", "noble", "arm64", True, key_exists=False, docker_source_exists=True
        )
        self.assertFalse(any(step["kind"] in ("download_key", "write_source") for step in no_source))
        with self.assertRaises(ih.ValidationError):
            ih.build_docker_install_plan("arch", "rolling", "amd64", True)

    def test_apt_source_detection_uses_content_and_ignores_disabled(self):
        with tempfile.TemporaryDirectory() as root:
            sources_dir = Path(root) / "sources.list.d"
            sources_dir.mkdir()
            sources_list = Path(root) / "sources.list"
            sources_list.write_text("# deb https://download.docker.com/linux/debian bookworm stable\n\n", encoding="utf-8")
            self.assertEqual(ih.docker_apt_source_files(str(sources_list), str(sources_dir)), [])
            (sources_dir / "company-docker-ce.list").write_text(
                "deb https://mirror.example/docker-ce stable main\n", encoding="utf-8"
            )
            (sources_dir / "docker.sources").write_text(
                "Types: deb\nURIs: https://download.docker.com/linux/debian\nSuites: bookworm\nComponents: stable\nEnabled: no\n\n"
                "# Types: deb\n# URIs: https://download.docker.com/linux/debian\n",
                encoding="utf-8",
            )
            (sources_dir / "docker.list").write_text(
                "\n# deb [arch=amd64] https://download.docker.com/linux/debian bookworm stable\n", encoding="utf-8"
            )
            self.assertEqual(ih.docker_apt_source_files(str(sources_list), str(sources_dir)), [])
            (sources_dir / "docker.list").write_text(
                "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] "
                "https://download.docker.com/linux/debian bookworm stable\n",
                encoding="utf-8",
            )
            self.assertEqual(
                ih.docker_apt_source_files(str(sources_list), str(sources_dir)),
                [str(sources_dir / "docker.list")],
            )
            (sources_dir / "docker.list").unlink()
            (sources_dir / "docker.sources").write_text(
                "Types: deb\nURIs: https://download.docker.com/linux/debian\nSuites: bookworm\nComponents: stable\n\n"
                "Types: deb\nURIs: https://download.docker.com/linux/debian\nSuites: bookworm\nComponents: stable\n"
                "Enabled: no\n",
                encoding="utf-8",
            )
            self.assertEqual(
                ih.docker_apt_source_files(str(sources_list), str(sources_dir)),
                [str(sources_dir / "docker.sources")],
            )
            (sources_dir / "vendor.list").write_text(
                "deb https://download.docker.com/linux/ubuntu noble stable\n", encoding="utf-8"
            )
            self.assertEqual(
                ih.docker_apt_source_files(str(sources_list), str(sources_dir)),
                [str(sources_dir / "docker.sources"), str(sources_dir / "vendor.list")],
            )

    def test_ensure_docker_rejects_occupied_invalid_docker_list(self):
        def lexists(path):
            return path == "/etc/apt/sources.list.d/docker.list"

        with mock.patch.object(ih.os.path, "lexists", side_effect=lexists), \
             mock.patch.object(ih, "docker_apt_source_files", return_value=[]), \
             mock.patch.object(ih, "run_checked") as runner:
            with self.assertRaises(ih.InstallerError) as caught:
                ih.ensure_docker(make_probe(docker={"binary": False, "compose_ok": False, "daemon_ok": False}))
            self.assertIn("docker.list", str(caught.exception))
            self.assertIn("拒绝覆盖", str(caught.exception))
            runner.assert_not_called()

    def test_ensure_docker_skips_source_when_valid_source_exists(self):
        with mock.patch.object(ih.os.path, "lexists", return_value=False), \
             mock.patch.object(ih, "docker_apt_source_files", return_value=["/etc/apt/sources.list.d/docker.sources"]), \
             mock.patch.object(ih, "run_checked") as runner, \
             mock.patch.object(ih, "find_executable", return_value=None), \
             mock.patch.object(ih, "probe_docker", return_value={"installed": True, "compose_ok": True, "daemon_ok": True, "binary": True, "broken": False}):
            ih.ensure_docker(make_probe(docker={"binary": False, "compose_ok": False, "daemon_ok": False}))
            commands = [call.args[0] for call in runner.call_args_list]
            self.assertFalse(any("docker.list" in " ".join(cmd) for cmd in commands))
            self.assertFalse(any("download.docker.com" in " ".join(cmd) for cmd in commands))

    def test_ensure_docker_skips_when_installed(self):
        with mock.patch.object(ih, "run_command") as runner, mock.patch.object(ih, "probe_docker") as probe:
            status = ih.ensure_docker(make_probe())
            self.assertFalse(status["broken"])
            runner.assert_not_called()
            probe.assert_not_called()

    def test_network_inspection_requires_private_ipv4_and_rejects_reserved(self):
        private_payload = json.dumps([{
            "Driver": "bridge",
            "IPAM": {"Config": [{"Subnet": "172.28.0.0/16", "Gateway": "172.28.0.1"}, {"Subnet": "fd00::/64"}]},
            "Containers": {"abc": {"Name": "npm-app", "IPv4Address": "172.28.0.2/16"}},
        }])
        with mock.patch.object(ih, "docker_query", return_value=subprocess.CompletedProcess([], 0, private_payload, "")):
            details = ih.inspect_network_details("secwatch-proxy")
            self.assertEqual(details["subnets"], ["172.28.0.0/16"])
            self.assertEqual(details["gateways"], ["172.28.0.1"])
            self.assertEqual(details["endpoints"], {"npm-app": "172.28.0.2"})
            trusted, ip, container = ih.resolve_npm_same_source("secwatch-proxy", details=details)
            self.assertEqual((trusted, ip, container), ("172.28.0.2/32", "172.28.0.2", "npm-app"))
            with self.assertRaises(ih.ValidationError):
                ih.resolve_npm_same_source("secwatch-proxy", npm_ip="172.28.0.3", details=details)
        public_payload = json.dumps([{"Driver": "bridge", "IPAM": {"Config": [{"Subnet": "8.8.8.0/24"}]}}])
        with mock.patch.object(ih, "docker_query", return_value=subprocess.CompletedProcess([], 0, public_payload, "")):
            with self.assertRaises(ih.InstallerError):
                ih.inspect_network_details("secwatch-proxy")
        host_payload = json.dumps([{"Driver": "host", "IPAM": {"Config": []}}])
        with mock.patch.object(ih, "docker_query", return_value=subprocess.CompletedProcess([], 0, host_payload, "")):
            with self.assertRaises(ih.InstallerError):
                ih.inspect_network_details("secwatch-proxy")
        with mock.patch.object(ih, "docker_query", return_value=subprocess.CompletedProcess([], 1, "", "network x not found")):
            self.assertIsNone(ih.inspect_network_details("x"))
            with self.assertRaises(ih.ValidationError):
                ih.resolve_npm_same_source("x")

    def test_npm_same_requires_existing_network_and_single_source(self):
        empty = {"driver": "bridge", "subnets": ["172.28.0.0/16"], "gateways": ["172.28.0.1"], "endpoints": {}}
        two = {"driver": "bridge", "subnets": ["172.28.0.0/16"], "gateways": ["172.28.0.1"],
               "endpoints": {"npm": "172.28.0.2", "other": "172.28.0.3"}}
        with self.assertRaises(ih.ValidationError):
            ih.resolve_npm_same_source("secwatch-proxy", details=empty)
        with self.assertRaises(ih.ValidationError):
            ih.resolve_npm_same_source("secwatch-proxy", details=two)
        args = parse_args([
            "--domain", "sec.example.com", "--mode", "npm-same", "--dir", "/opt/secwatch-hub",
            "--npm-network", "secwatch-proxy", "--npm-ip", "172.28.0.2",
        ])
        with mock.patch.object(ih, "inspect_network_details", return_value=empty):
            with self.assertRaises(ih.ValidationError):
                ih.build_spec(args, "npm-same", make_probe())
        with mock.patch.object(ih, "inspect_network_details", return_value={"driver": "bridge", "subnets": ["172.28.0.0/16"],
                                               "gateways": ["172.28.0.1"],
                                               "endpoints": {"npm": "172.28.0.2"}}):
            spec = ih.build_spec(args, "npm-same", make_probe())
            self.assertEqual(spec.trusted_proxies, "172.28.0.2/32")
            self.assertEqual(spec.npm_ip, "172.28.0.2")
            self.assertEqual(spec.npm_container, "npm")

    def test_checks_block_existing_paths_ports_and_dns_mismatch(self):
        args = parse_args([
            "--domain", "sec.example.com", "--mode", "caddy", "--dir", "/opt/secwatch-hub",
            "--expected-ip", "203.0.113.10",
        ])
        spec = ih.build_spec(args, "caddy", make_probe(docker={"daemon_ok": False}))
        with mock.patch.object(ih, "check_dns", return_value={"checks": [], "blockers": [], "warnings": [], "addresses": ["203.0.113.10"]}):
            result = ih.build_checks(
                args,
                make_probe(
                    target_exists=True, container_conflict="secwatch-hub", listeners={80, 443},
                    docker={"daemon_ok": True},
                ),
                spec,
            )
        joined = "\n".join(result["blockers"])
        self.assertIn("目标目录已存在", joined)
        self.assertIn("已存在容器名", joined)
        self.assertIn("80/443", joined)
        self.assertIn("拒绝覆盖", joined)

        with mock.patch.object(ih, "check_dns", return_value={"checks": [], "blockers": ["DNS mismatch"], "warnings": [], "addresses": []}):
            result = ih.build_checks(args, make_probe(), spec)
        self.assertIn("DNS mismatch", result["blockers"])

    def test_checks_require_root_and_supported_system(self):
        args = parse_args(["--domain", "sec.example.com", "--mode", "caddy", "--dir", "/opt/secwatch-hub"])
        spec = ih.build_spec(args, "caddy", make_probe(docker={"daemon_ok": False}))
        with mock.patch.object(ih, "check_dns", return_value={"checks": [], "blockers": [], "warnings": [], "addresses": ["203.0.113.10"]}):
            result = ih.build_checks(
                args,
                make_probe(root=False, distro="alpine", codename="", arch="riscv64", listeners=set()),
                spec,
            )
        joined = "\n".join(result["blockers"])
        self.assertIn("root", joined)
        self.assertIn("Debian/Ubuntu", joined)

    def test_dry_run_is_read_only_and_blocks_on_existing_path(self):
        with tempfile.TemporaryDirectory() as root:
            directory = str(Path(root) / "secwatch-hub")
            args = ["--dry-run", "--domain", "sec.example.com", "--mode", "caddy", "--dir", directory,
                    "--expected-ip", "203.0.113.10"]
            dns_ok = {"checks": [("ok", "DNS", "A 203.0.113.10")], "blockers": [], "warnings": [], "addresses": ["203.0.113.10"]}
            with mock.patch.object(ih, "probe_system", return_value=make_probe()), \
                 mock.patch.object(ih, "check_dns", return_value=dns_ok), \
                 mock.patch.object(ih, "run_command") as runner, \
                 mock.patch.object(ih, "write_new_file") as writer, \
                 mock.patch.object(ih, "is_interactive", return_value=False):
                out = io.StringIO()
                with mock.patch.object(sys, "stdout", out):
                    code = ih.main(args)
                self.assertEqual(code, 0)
                self.assertFalse(os.path.lexists(directory))
                runner.assert_not_called()
                writer.assert_not_called()
                self.assertIn("--dry-run", out.getvalue())
                self.assertIn("ipwho.is", out.getvalue())

            Path(directory).mkdir()
            marker = Path(directory) / "keep"
            marker.write_text("user", encoding="utf-8")
            with mock.patch.object(ih, "probe_system", return_value=make_probe(target_exists=True)), \
                 mock.patch.object(ih, "check_dns", return_value=dns_ok), \
                 mock.patch.object(ih, "write_new_file") as writer, \
                 mock.patch.object(ih, "is_interactive", return_value=False):
                with mock.patch.object(sys, "stdout", io.StringIO()):
                    code = ih.main(args)
                self.assertEqual(code, 1)
                writer.assert_not_called()
            self.assertEqual(marker.read_text(encoding="utf-8"), "user")

    def test_install_requires_explicit_consent_and_handles_failure_without_deleting_data(self):
        with tempfile.TemporaryDirectory() as root:
            directory = str(Path(root) / "secwatch-hub")
            dns_ok = {"checks": [("ok", "DNS", "A 203.0.113.10")], "blockers": [], "warnings": [], "addresses": ["203.0.113.10"]}
            base_args = ["--domain", "sec.example.com", "--mode", "caddy", "--dir", directory,
                         "--expected-ip", "203.0.113.10"]
            with mock.patch.object(ih, "probe_system", return_value=make_probe()), \
                 mock.patch.object(ih, "check_dns", return_value=dns_ok), \
                 mock.patch.object(ih, "is_interactive", return_value=False), \
                 mock.patch.object(ih, "apply_install") as apply:
                with mock.patch.object(sys, "stdout", io.StringIO()):
                    code = ih.main(base_args)
                self.assertEqual(code, 1)
                apply.assert_not_called()
                self.assertFalse(os.path.lexists(directory))

            def fail_compose_config(*args, **kwargs):
                raise ih.InstallerError("Compose 配置校验失败（模拟）")

            with mock.patch.object(ih, "probe_system", return_value=make_probe()), \
                 mock.patch.object(ih, "check_dns", return_value=dns_ok), \
                 mock.patch.object(ih, "is_interactive", return_value=False), \
                 mock.patch.object(ih.os, "chown"), \
                 mock.patch.object(ih, "recheck_before_create"), \
                 mock.patch.object(ih, "run_checked", side_effect=fail_compose_config):
                out, err = io.StringIO(), io.StringIO()
                with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
                    code = ih.main(base_args + ["--yes"])
                self.assertEqual(code, 1)
                self.assertFalse(ih.is_interactive())
                self.assertIn("安装失败", err.getvalue())
                self.assertIn("安全重试", err.getvalue())
                self.assertIn("尚未启动容器", err.getvalue())
                self.assertIn("无需执行 docker compose down", err.getvalue())
                self.assertNotIn("--volumes", err.getvalue())
                self.assertIn("--dir", err.getvalue())
                self.assertIn("up", err.getvalue())
                # Partial project files and data directory are preserved for recovery.
                self.assertTrue((Path(directory) / ".env").exists())
                self.assertTrue((Path(directory) / "data").is_dir())

    def test_apt_failure_recovery_never_suggests_compose_down(self):
        spec = make_spec("caddy", "/opt/secwatch-hub")
        lines = "\n".join(ih.failure_recovery_lines(spec, {"failed_stage": "apt"}))
        self.assertIn("安全重试", lines)
        self.assertIn("重新运行同一条安装命令", lines)
        self.assertIn("不会卸载", lines)
        self.assertNotIn(" down", lines)
        self.assertNotIn("logs", lines)
        self.assertNotIn("up -d", lines)
        self.assertNotIn("--volumes", lines)
        started = "\n".join(ih.failure_recovery_lines(spec, {"project_created": True, "compose_started": True}))
        self.assertIn("--dir", started)
        self.assertNotIn("--volumes", started)
        self.assertIn("保留 data/", started)
        self.assertIn("logs --tail=100", started)
        self.assertIn(str(Path("/opt/secwatch-hub/docker-compose.yml")), started)

    def test_failure_recovery_without_created_project_has_no_check_or_compose_commands(self):
        with tempfile.TemporaryDirectory() as root:
            directory = str(Path(root) / "secwatch-hub")
            spec = make_spec("nginx", directory)
            lines = "\n".join(ih.failure_recovery_lines(spec, {"project_created": False}))
            self.assertIn("尚未创建本项目目录", lines)
            self.assertIn("重新运行同一条安装命令", lines)
            self.assertNotIn("--check", lines)
            self.assertNotIn("up -d", lines)
            self.assertNotIn("logs", lines)
            self.assertNotIn("docker-compose.yml", lines)

            Path(directory).mkdir()
            partial = "\n".join(ih.failure_recovery_lines(
                spec, {"project_created": False, "network_created": True}
            ))
            self.assertIn("可能已部分创建", partial)
            self.assertIn("不会自动清理", partial)
            self.assertIn("人工检查", partial)
            self.assertIn(spec.ingress_network, partial)
            self.assertNotIn("--check", partial)
            self.assertNotIn("up -d", partial)
            self.assertNotIn("logs", partial)

    def test_failure_recovery_numbering_is_continuous(self):
        spec = make_spec("nginx", "/opt/secwatch-hub")
        unstarted = ih.failure_recovery_lines(
            spec, {"project_created": True, "compose_started": False, "network_created": True}
        )
        unstarted_numbers = [
            int(line.strip().split(".", 1)[0]) for line in unstarted
            if line.startswith("  ") and line.strip()[:1].isdigit()
        ]
        self.assertEqual(unstarted_numbers, [1, 2, 3, 4])
        started = ih.failure_recovery_lines(
            spec, {"project_created": True, "compose_started": True, "network_created": True}
        )
        started_numbers = [
            int(line.strip().split(".", 1)[0]) for line in started
            if line.startswith("  ") and line.strip()[:1].isdigit()
        ]
        self.assertEqual(started_numbers, [1, 2, 3, 4, 5, 6])

    def test_apply_sets_network_created_only_after_success(self):
        with tempfile.TemporaryDirectory() as root:
            directory = str(Path(root) / "secwatch-hub")
            spec = make_spec("nginx", directory)
            args = parse_args(["--domain", "sec.example.com", "--yes"])
            state = {}
            with mock.patch.object(ih, "recheck_before_create"), \
                 mock.patch.object(ih, "create_ingress_network", side_effect=ih.InstallerError("网络失败")), \
                 mock.patch.object(ih, "create_project") as create:
                with self.assertRaises(ih.InstallerError):
                    ih.apply_install(spec, make_probe(), args, state=state)
                create.assert_not_called()
            self.assertFalse(state.get("network_created"))

            state = {}
            with mock.patch.object(ih, "recheck_before_create"), \
                 mock.patch.object(ih, "create_ingress_network", return_value="172.30.0.1/32"), \
                 mock.patch.object(ih, "create_project", side_effect=ih.InstallerError("目录失败")):
                with self.assertRaises(ih.InstallerError):
                    ih.apply_install(spec, make_probe(), args, state=state)
            self.assertTrue(state.get("network_created"))
            self.assertFalse(state.get("project_created"))

    def test_install_pending_returns_3_and_ready_returns_0(self):
        with tempfile.TemporaryDirectory() as root:
            directory = str(Path(root) / "secwatch-hub")
            dns_ok = {"checks": [("ok", "DNS", "A 203.0.113.10")], "blockers": [], "warnings": [], "addresses": ["203.0.113.10"]}
            args = ["--domain", "sec.example.com", "--mode", "caddy", "--dir", directory,
                    "--expected-ip", "203.0.113.10", "--yes"]
            with mock.patch.object(ih, "probe_system", return_value=make_probe()), \
                 mock.patch.object(ih, "check_dns", return_value=dns_ok), \
                 mock.patch.object(ih, "is_interactive", return_value=False), \
                 mock.patch.object(ih, "apply_install"), \
                 mock.patch.object(ih, "get_container_health", return_value=("healthy", "")), \
                 mock.patch.object(ih, "check_https_health", return_value=(False, "TLS 证书校验失败")):
                out = io.StringIO()
                with mock.patch.object(sys, "stdout", out):
                    code = ih.main(args)
                self.assertEqual(code, 3)
                self.assertIn("状态: 待配置", out.getvalue())
            with mock.patch.object(ih, "probe_system", return_value=make_probe()), \
                 mock.patch.object(ih, "check_dns", return_value=dns_ok), \
                 mock.patch.object(ih, "is_interactive", return_value=False), \
                 mock.patch.object(ih, "apply_install"), \
                 mock.patch.object(ih, "get_container_health", return_value=("healthy", "")), \
                 mock.patch.object(ih, "check_https_health", return_value=(True, "")):
                out = io.StringIO()
                with mock.patch.object(sys, "stdout", out):
                    code = ih.main(args)
                self.assertEqual(code, 0)
                self.assertIn("状态: 已就绪", out.getvalue())

    def test_apply_uses_explicit_compose_file_and_local_env(self):
        with tempfile.TemporaryDirectory() as root:
            directory = str(Path(root) / "secwatch-hub")
            spec = make_spec("caddy", directory)
            calls = []

            def fake_run_checked(args, **kwargs):
                calls.append((list(args), kwargs))
                return subprocess.CompletedProcess(args, 0, "", "")

            with mock.patch.object(ih.os, "chown"), \
                 mock.patch.object(ih, "recheck_before_create"), \
                 mock.patch.object(ih, "run_checked", side_effect=fake_run_checked), \
                 mock.patch.object(ih, "wait_for_hub_health") as wait, \
                 mock.patch.object(ih, "is_interactive", return_value=False):
                ih.apply_install(spec, make_probe(), parse_args(["--domain", "sec.example.com", "--yes"]))
            self.assertEqual(calls[0][0][-2:], ["config", "--quiet"])
            self.assertEqual(calls[1][0][-1], "pull")
            self.assertEqual(calls[2][0][-2:], ["up", "-d"])
            wait.assert_called_once_with("secwatch-hub", directory)
            for cmd, kwargs in calls:
                self.assertEqual(cmd[:2], ["docker", "compose"])
                self.assertIn("-f", cmd)
                self.assertEqual(cmd[cmd.index("-f") + 1], str(Path(directory) / "docker-compose.yml"))
                self.assertEqual(cmd[cmd.index("-p") + 1], "secwatch-hub")
                self.assertEqual(kwargs["env"]["DOCKER_HOST"], "unix:///var/run/docker.sock")
                self.assertIn("--env-file", cmd)
                self.assertEqual(cmd[cmd.index("--env-file") + 1], str(Path(directory) / ".env"))
                self.assertEqual(cmd[cmd.index("--project-directory") + 1], directory)
                for key in kwargs["env"]:
                    self.assertFalse(key.startswith("COMPOSE_"))
                    self.assertFalse(key.startswith("SECWATCH_"))

    def test_recheck_before_create_refuses_existing_or_query_failure(self):
        with tempfile.TemporaryDirectory() as root:
            directory = str(Path(root) / "secwatch-hub")
            spec = make_spec("caddy", directory)
            with mock.patch.object(ih, "docker_query", return_value=subprocess.CompletedProcess([], 1, "", "no such container")):
                with self.assertRaises(ih.InstallerError):
                    ih.recheck_before_create(spec)
            Path(directory).mkdir()
            with self.assertRaises(ih.InstallerError):
                ih.recheck_before_create(spec)
        with tempfile.TemporaryDirectory() as root:
            directory = str(Path(root) / "secwatch-hub")
            spec = make_spec("caddy", directory)
            with mock.patch.object(ih, "docker_query", return_value=subprocess.CompletedProcess([], 0, "secwatch-hub", "")):
                with self.assertRaises(ih.InstallerError):
                    ih.recheck_before_create(spec)
        with tempfile.TemporaryDirectory() as root:
            directory = str(Path(root) / "secwatch-hub")
            spec = make_spec("caddy", directory)
            with mock.patch.object(ih, "docker_query", return_value=subprocess.CompletedProcess([], 1, "", "daemon unavailable")):
                with self.assertRaises(ih.InstallerError):
                    ih.recheck_before_create(spec)

    def test_ingress_network_is_created_once_and_uses_gateway_slash32(self):
        created = subprocess.CompletedProcess([], 0, "id", "")
        missing = subprocess.CompletedProcess([], 1, "", "network secwatch-secwatch-hub-ingress not found")
        payload = json.dumps([{
            "Driver": "bridge",
            "IPAM": {"Config": [{"Subnet": "172.30.0.0/16", "Gateway": "172.30.0.1"}]},
            "Containers": {},
        }])
        present = subprocess.CompletedProcess([], 0, payload, "")
        with mock.patch.object(ih, "run_docker", return_value=created) as run_docker, \
             mock.patch.object(ih, "docker_query", side_effect=[missing, present]) as query:
            trusted = ih.create_ingress_network("secwatch-secwatch-hub-ingress")
            self.assertEqual(trusted, "172.30.0.1/32")
            self.assertEqual(run_docker.call_args.args[0][:2], ["network", "create"])
        with mock.patch.object(ih, "docker_query", return_value=present), \
             mock.patch.object(ih, "run_docker") as run_docker:
            with self.assertRaises(ih.InstallerError):
                ih.create_ingress_network("secwatch-secwatch-hub-ingress")
            run_docker.assert_not_called()

    def test_check_https_requires_healthz_json_status_ok(self):
        self.assertTrue(ih.healthz_payload_is_ok(b'{"status":"ok"}'))
        for bad in [b"", b"ok", b'{"status":"degraded"}', b'{"status":"ok"', b"[]"]:
            self.assertFalse(ih.healthz_payload_is_ok(bad), bad)

        class FakeResponse:
            status = 200
            def __init__(self, body):
                self.body = body
            def read(self, limit):
                return self.body

        class FakeConn:
            def __init__(self, response):
                self.response = response
                self.closed = False
            def request(self, *args, **kwargs):
                pass
            def getresponse(self):
                return self.response
            def close(self):
                self.closed = True

        conn = FakeConn(FakeResponse(b'{"status":"ok"}'))
        with mock.patch.object(ih, "IPv4HTTPSConnection", return_value=conn):
            self.assertEqual(ih.check_https_health("sec.example.com"), (True, ""))
        conn = FakeConn(FakeResponse(b'{"status":"degraded"}'))
        with mock.patch.object(ih, "IPv4HTTPSConnection", return_value=conn):
            ok, detail = ih.check_https_health("sec.example.com")
            self.assertFalse(ok)
            self.assertIn("status=ok", detail)


class CheckModeTests(unittest.TestCase):
    def _make_installed(self, root, mode="caddy"):
        directory = str(Path(root) / "secwatch-hub")
        with mock.patch.object(ih.os, "chown"):
            ih.create_project(make_spec(mode, directory))
        return directory

    def test_check_distinguishes_ready_pending_and_error(self):
        with tempfile.TemporaryDirectory() as root:
            directory = self._make_installed(root)
            with mock.patch.object(ih, "get_container_health", return_value=("healthy", "")), \
                 mock.patch.object(ih, "check_https_health", return_value=(True, "")):
                out = io.StringIO()
                with mock.patch.object(sys, "stdout", out):
                    self.assertEqual(ih.main(["--check", "--dir", directory]), 0)
                self.assertIn("状态: 已就绪", out.getvalue())
            with mock.patch.object(ih, "get_container_health", return_value=("healthy", "")), \
                 mock.patch.object(ih, "check_https_health", return_value=(False, "TLS 证书校验失败")):
                out = io.StringIO()
                with mock.patch.object(sys, "stdout", out):
                    self.assertEqual(ih.main(["--check", "--recheck", "--dir", directory]), 3)
                self.assertIn("状态: 待配置", out.getvalue())
                self.assertIn("TLS 证书校验失败", out.getvalue())
            with mock.patch.object(ih, "get_container_health", return_value=("unhealthy", "Hub 健康检查失败")):
                out = io.StringIO()
                with mock.patch.object(sys, "stdout", out):
                    self.assertEqual(ih.main(["--check", "--dir", directory]), 1)
                self.assertIn("状态: 异常", out.getvalue())
            with mock.patch.object(ih, "get_container_health", return_value=("starting", "启动中")), \
                 mock.patch.object(ih, "check_https_health") as https:
                out = io.StringIO()
                with mock.patch.object(sys, "stdout", out):
                    self.assertEqual(ih.main(["--check", "--dir", directory]), 3)
                https.assert_not_called()
                self.assertIn("状态: 待配置", out.getvalue())

    def test_check_without_dir_uses_default_without_crashing(self):
        with tempfile.TemporaryDirectory() as root:
            err = io.StringIO()
            with mock.patch.object(ih, "DEFAULT_DIR", str(Path(root) / "default-missing")), \
                 mock.patch.object(sys, "stderr", err):
                code = ih.main(["--check"])
            self.assertEqual(code, 1)
            self.assertIn("default-missing", err.getvalue())

    def test_manual_prompt_rejects_other_loopback_before_trusted_prompt(self):
        args = parse_args([
            "--domain", "sec.example.com", "--mode", "manual", "--dir", "/opt/secwatch-hub",
        ])
        out = io.StringIO()
        with mock.patch("builtins.input", side_effect=["127.0.0.2", "127.0.0.1"]) as prompt, \
             mock.patch.object(sys, "stdout", out):
            ih.prompt_missing_options(args, interactive=True)
        self.assertEqual(prompt.call_count, 2)
        self.assertEqual(args.hub_bind_ip, "127.0.0.1")
        self.assertIsNone(args.trusted_proxies)
        self.assertIn("仅支持 127.0.0.1", out.getvalue())

        args2 = parse_args([
            "--domain", "sec.example.com", "--mode", "manual", "--dir", "/opt/secwatch-hub",
        ])
        with mock.patch("builtins.input", side_effect=["127.0.0.2", "10.0.0.10", "10.0.0.20/32"]) as prompt:
            with mock.patch.object(sys, "stdout", io.StringIO()):
                ih.prompt_missing_options(args2, interactive=True)
        self.assertEqual(prompt.call_count, 3)
        self.assertEqual(args2.hub_bind_ip, "10.0.0.10")
        self.assertEqual(args2.trusted_proxies, "10.0.0.20/32")

    def test_check_rejects_foreign_container_project_or_workdir(self):
        with tempfile.TemporaryDirectory() as root:
            directory = str(Path(root) / "secwatch-hub")
            base_entry = {
                "Config": {"Labels": {
                    "com.docker.compose.project": "secwatch-hub",
                    "com.docker.compose.project.working_dir": directory,
                }},
                "State": {"Status": "running", "Health": {"Status": "healthy"}},
            }
            with mock.patch.object(ih, "docker_query", return_value=subprocess.CompletedProcess([], 0, json.dumps([base_entry]), "")):
                self.assertEqual(ih.get_container_health("secwatch-hub", directory), ("healthy", ""))
            wrong_project = json.loads(json.dumps(base_entry))
            wrong_project["Config"]["Labels"]["com.docker.compose.project"] = "other"
            with mock.patch.object(ih, "docker_query", return_value=subprocess.CompletedProcess([], 0, json.dumps([wrong_project]), "")):
                state, detail = ih.get_container_health("secwatch-hub", directory)
                self.assertEqual(state, "error")
                self.assertIn("不属于当前 Compose 项目", detail)
            wrong_dir = json.loads(json.dumps(base_entry))
            wrong_dir["Config"]["Labels"]["com.docker.compose.project.working_dir"] = str(Path(root) / "other")
            with mock.patch.object(ih, "docker_query", return_value=subprocess.CompletedProcess([], 0, json.dumps([wrong_dir]), "")):
                state, detail = ih.get_container_health("secwatch-hub", directory)
                self.assertEqual(state, "error")
                self.assertIn("工作目录", detail)

    def test_check_is_read_only_and_missing_install_fails(self):
        with tempfile.TemporaryDirectory() as root:
            directory = self._make_installed(root, mode="nginx")
            before = {p: p.read_bytes() for p in Path(directory).rglob("*") if p.is_file()}
            with mock.patch.object(ih, "get_container_health", return_value=("healthy", "")), \
                 mock.patch.object(ih, "check_https_health", return_value=(False, "DNS 解析失败（仅 IPv4）")):
                with mock.patch.object(sys, "stdout", io.StringIO()):
                    self.assertEqual(ih.main(["--check", "--dir", directory]), 3)
            after = {p: p.read_bytes() for p in Path(directory).rglob("*") if p.is_file()}
            self.assertEqual(before, after)
            missing = str(Path(root) / "missing")
            err = io.StringIO()
            with mock.patch.object(sys, "stderr", err):
                self.assertEqual(ih.main(["--check", "--dir", missing]), 1)
            self.assertIn("没有", err.getvalue())


if __name__ == "__main__":
    unittest.main()
