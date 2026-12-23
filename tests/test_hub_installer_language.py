"""install-hub language option: translation coverage, identical settings, timezone and full flows."""

import ast
import contextlib
import io
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_hub_installer import INSTALLER_PATH, ih, make_probe, make_spec  # noqa: E402

CHINESE = re.compile(r"[\u3000-\u303f\u4e00-\u9fff\uff00-\uffef]")
PLACEHOLDER = re.compile(r"%[srd]")
MODES = ("caddy", "nginx", "host-caddy", "npm-same", "npm-remote", "manual")
BILINGUAL_HELP = "language / 语言: zh, en (default/默认: zh)"


def display_strings():
    tree = ast.parse(INSTALLER_PATH.read_text(encoding="utf-8"))
    skipped = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr):
            skipped.add(id(node.value))
        elif isinstance(node, ast.AnnAssign) and getattr(node.target, "id", "") == "ENGLISH":
            skipped.update(id(child) for child in ast.walk(node))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str) or id(node) in skipped:
            continue
        if node.value == BILINGUAL_HELP or not CHINESE.search(node.value):
            continue
        lines = node.value.split("\n")
        for line in lines:
            if CHINESE.search(line):
                yield line.strip() if len(lines) > 1 or line.lstrip().startswith("#") else line


class LanguageCase(unittest.TestCase):
    def setUp(self):
        self.addCleanup(ih.set_language, "zh")


class TranslationTests(LanguageCase):
    def test_every_display_string_is_translated(self):
        missing = sorted({text for text in display_strings() if text not in ih.ENGLISH})
        self.assertEqual(missing, [])

    def test_no_stale_translations(self):
        self.assertEqual(sorted(set(ih.ENGLISH) - set(display_strings())), [])

    def test_translations_keep_placeholders_and_contain_no_chinese(self):
        for source, english in ih.ENGLISH.items():
            with self.subTest(source=source):
                self.assertEqual(PLACEHOLDER.findall(source), PLACEHOLDER.findall(english))
                self.assertIsNone(CHINESE.search(english))

    def test_missing_translation_falls_back_to_chinese(self):
        ih.set_language("en")
        self.assertEqual(ih.T("未收录"), "未收录")

    def test_help_and_usage_errors_are_localized(self):
        for argv, code in ((["--lang", "en", "--help"], 0), (["--lang=en", "--check", "--dry-run"], 2)):
            result = subprocess.run([sys.executable, "-B", str(INSTALLER_PATH)] + argv,
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, code)
            self.assertIsNone(CHINESE.search((result.stdout + result.stderr).replace("语言", "").replace("默认", "")))
        result = subprocess.run([sys.executable, "-B", str(INSTALLER_PATH), "--help"],
                                capture_output=True, text=True, timeout=20)
        self.assertIn("只读预检并展示计划", result.stdout)


class GeneratedFileTests(LanguageCase):
    def render(self, mode, language):
        ih.set_language(language)
        spec = make_spec(mode, "/opt/secwatch-hub", email="ops@example.com")
        files = ih.build_proxy_files(spec)
        files["README.txt"] = ih.render_proxy_readme(spec, sorted(files))
        files.update({"docker-compose.yml": ih.render_compose(spec), ".env": ih.render_env(spec)})
        if mode == "caddy":
            files["Caddyfile"] = ih.render_caddyfile(spec.domain, spec.email)
        return files

    def test_settings_do_not_depend_on_language(self):
        def settings(text):
            return [line for line in text.split("\n") if not line.lstrip().startswith("#")]

        for mode in MODES:
            chinese, english = self.render(mode, "zh"), self.render(mode, "en")
            self.assertEqual(set(chinese), set(english))
            for name, text in english.items():
                with self.subTest(mode=mode, file=name):
                    self.assertIsNone(CHINESE.search(text))
                    if name != "README.txt":
                        self.assertEqual(settings(chinese[name]), settings(text))

    def test_timezone_is_written_to_env_and_compose(self):
        for mode in MODES:
            spec = make_spec(mode, "/opt/secwatch-hub", timezone="Europe/Berlin")
            self.assertIn("\nTZ=Europe/Berlin\n", ih.render_env(spec))
            compose = ih.render_compose(spec)
            self.assertEqual(compose.count("TZ=${TZ:-Europe/Berlin}"), 2 if mode == "caddy" else 1)
            self.assertNotIn("Asia/Shanghai", compose)


class TimezoneTests(LanguageCase):
    def setUp(self):
        super().setUp()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.zones = self.root / "zoneinfo"
        (self.zones / "Europe").mkdir(parents=True)
        (self.zones / "Europe/Berlin").write_bytes(b"TZif")
        patcher = mock.patch.object(ih, "ZONEINFO_DIR", str(self.zones))
        patcher.start()
        self.addCleanup(patcher.stop)

    def detect(self):
        return ih.detect_timezone(str(self.root / "localtime"), str(self.root / "timezone"))

    def test_reads_localtime_link_then_timezone_file(self):
        (self.root / "timezone").write_text("Europe/Berlin\n")
        self.assertEqual(self.detect(), "Europe/Berlin")
        (self.zones / "Etc").mkdir()
        (self.zones / "Etc/UTC").write_bytes(b"TZif")
        (self.root / "localtime").symlink_to(self.zones / "Etc/UTC")
        self.assertEqual(self.detect(), "Etc/UTC")

    def test_unusable_values_are_rejected(self):
        self.assertIsNone(self.detect())
        (self.root / "evil").write_text("x")
        for value in ("", "../evil", "/etc/passwd", "Europe/Berlin\nX=1", "Europe/Missing", "\u4e0a\u6d77"):
            with self.subTest(value=value):
                (self.root / "timezone").write_text(value, encoding="utf-8")
                self.assertIsNone(self.detect())

    def test_chinese_mode_never_uses_server_timezone(self):
        args = ih.build_parser().parse_args(["--domain", "sec.example.com", "--dir", "/opt/secwatch-hub"])
        args.project_name = "secwatch-hub"
        with mock.patch.object(ih, "detect_timezone", return_value="Europe/Berlin"):
            self.assertEqual(ih.build_spec(args, "caddy", make_probe()).timezone, "Asia/Shanghai")
            ih.set_language("en")
            self.assertEqual(ih.build_spec(args, "caddy", make_probe()).timezone, "Europe/Berlin")
        with mock.patch.object(ih, "detect_timezone", return_value=None):
            spec = ih.build_spec(args, "caddy", make_probe())
        self.assertEqual((spec.timezone, spec.timezone_detected), ("UTC", False))


class FlowTests(LanguageCase):
    """Runs main() end to end. Docker, DNS and HTTPS are replaced; nothing is installed."""

    def run_main(self, language, extra, answers=(), fail=None, https=(True, "")):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        target = os.path.join(os.path.realpath(temp.name), "hub")

        def checked(args, **kwargs):
            if fail and fail in args:
                raise ih.InstallerError("boom")

        out = io.StringIO()
        argv = ["--lang", language, "--domain", "sec.example.com", "--dir", target] + extra
        with contextlib.ExitStack() as stack:
            for name, value in {
                "probe_system": lambda args: make_probe(),
                "resolve_ipv4": lambda domain: ["8.8.8.8"],
                "detect_primary_ipv4": lambda: "8.8.8.8",
                "detect_timezone": lambda: "Europe/Berlin",
                "is_interactive": lambda: bool(answers),
                "docker_network_exists": lambda name: False,
                "create_ingress_network": lambda name: "172.20.0.1/32",
                "recheck_before_create": lambda spec: None,
                "run_checked": checked,
                "wait_for_hub_health": lambda *args: None,
                "get_container_health": lambda *args: ("healthy", ""),
                "check_https_health": lambda domain: https,
            }.items():
                stack.enter_context(mock.patch.object(ih, name, value))
            stack.enter_context(mock.patch.object(ih.os, "chown", lambda *args: None))
            stack.enter_context(mock.patch("builtins.input", side_effect=list(answers)))
            stack.enter_context(contextlib.redirect_stdout(out))
            stack.enter_context(contextlib.redirect_stderr(out))
            code = ih.main(argv)
        return code, out.getvalue(), target

    def test_flows_have_the_same_result_in_both_languages(self):
        cases = {
            "dry-run": (["--mode", "caddy", "--dry-run"], {}, 0, False),
            "no confirmation": (["--mode", "caddy"], {}, 1, False),
            "declined": (["--mode", "nginx"], {"answers": ["y"]}, 1, False),
            "confirmed": (["--mode", "nginx"], {"answers": ["yes"]}, 0, True),
            "pending": (["--mode", "manual", "--yes"], {"https": (False, "x")}, 3, True),
            "pull failure": (["--mode", "nginx", "--yes"], {"fail": "pull"}, 1, True),
            "start failure": (["--mode", "caddy", "--yes"], {"fail": "up"}, 1, True),
        }
        for name, (extra, options, code, created) in cases.items():
            for language in ("zh", "en"):
                with self.subTest(flow=name, language=language):
                    actual, output, target = self.run_main(language, extra, **options)
                    self.assertEqual(actual, code, output)
                    self.assertEqual(os.path.isdir(target), created)
                    self.assertEqual(bool(CHINESE.search(output)), language == "zh", output)
                    if name == "dry-run":
                        self.assertEqual("Europe/Berlin" in output, language == "en")

    def test_recheck_and_follow_up_commands_keep_english(self):
        code, output, target = self.run_main("en", ["--mode", "nginx", "--yes"])
        self.assertEqual(code, 0)
        self.assertIn("--lang en --check --dir %s" % target, output)
        self.assertIn("TZ=Europe/Berlin", Path(target, ".env").read_text(encoding="utf-8"))
        out = io.StringIO()
        with mock.patch.object(ih, "get_container_health", return_value=("healthy", "")), \
                mock.patch.object(ih, "check_https_health", return_value=(True, "")), \
                contextlib.redirect_stdout(out):
            self.assertEqual(ih.main(["--lang", "en", "--check", "--dir", target]), 0)
        self.assertIn("Status: ready", out.getvalue())
        self.assertIsNone(CHINESE.search(out.getvalue()))


if __name__ == "__main__":
    unittest.main()
