import runpy
import secrets
from pathlib import Path
from unittest.mock import patch

from django.core import checks
from django.test import SimpleTestCase, override_settings
from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "deploy" / "examples"


class DeploymentChecksTests(SimpleTestCase):
    def setUp(self):
        # 使用仓库中的部署示例，避免读取本机配置或改动实际数据库。
        env = {
            **dotenv_values(EXAMPLES / "common.example", interpolate=False),
            **dotenv_values(EXAMPLES / "production.example", interpolate=False),
            "DJANGO_ENV": "production",
            "DJANGO_SECRET_KEY": secrets.token_urlsafe(48),
            "TOTP_DATA_KEY": secrets.token_urlsafe(48),
            "DJANGO_ALLOWED_HOSTS": "test.example.org",
        }
        with patch("project.environment.read_environment", return_value=("production", env)):
            config = runpy.run_path(str(ROOT / "project/settings.py"), run_name="project.test_settings")
        self.sample_keys = (env["DJANGO_SECRET_KEY"], env["TOTP_DATA_KEY"])
        test_settings = {
            name: value
            for name, value in config.items()
            if name in {
                "DEBUG", "MIDDLEWARE", "SECRET_KEY", "TOTP_DATA_KEYS",
                "TOTP_ALLOW_SECRET_KEY_ENCRYPTION_FALLBACK",
            }
            or name.startswith(("CSP_", "AUTH_LOGIN_IP_", "EXTERNAL_"))
        }
        self.enterContext(self.settings(**test_settings))

    def warnings(self, *, deploy=True):
        results = checks.run_checks(tags=[checks.Tags.security], include_deployment_checks=deploy)
        return [item for item in results if item.id.startswith("totp.")]

    def test_production_example_with_or_without_public_tool(self):
        self.assertEqual(self.warnings(), [])
        with self.settings(EXTERNAL_TOOL_ENABLED=True):
            self.assertEqual(self.warnings(), [])

    @override_settings(CSP_REPORT_ONLY=True)
    def test_only_non_debug_deployment_checks_run(self):
        self.assertEqual(self.warnings(deploy=False), [])
        with self.settings(DEBUG=True):
            self.assertEqual(self.warnings(), [])
        self.assertEqual([w.id for w in self.warnings()], ["totp.W001"])

    def test_security_switches_and_login_limits(self):
        for name, value, expected in (
            ("CSP_ENABLED", False, "totp.W001"),
            ("MIDDLEWARE", [], "totp.W001"),
            ("AUTH_LOGIN_IP_RATE_LIMIT", 0, "totp.W002"),
            ("AUTH_LOGIN_IP_RATE_WINDOW_SECONDS", -1, "totp.W002"),
            ("TOTP_ALLOW_SECRET_KEY_ENCRYPTION_FALLBACK", True, "totp.W003"),
        ):
            with self.subTest(name=name), self.settings(**{name: value}):
                self.assertEqual([w.id for w in self.warnings()], [expected])

    def test_public_tool_limits_only_apply_when_enabled(self):
        for name, value, expected in (
            ("EXTERNAL_TOTP_RATE_LIMIT", 0, "totp.W004"),
            ("EXTERNAL_TOTP_RATE_LIMIT_LONG", -1, "totp.W004"),
            ("EXTERNAL_TOTP_RATE_WINDOW_SECONDS", 0, "totp.W004"),
            ("EXTERNAL_TOTP_RATE_WINDOW_SECONDS_LONG", -1, "totp.W004"),
            ("EXTERNAL_TOTP_MAX_BODY_BYTES", 0, "totp.W005"),
            ("EXTERNAL_TOTP_MAX_SECRET_LENGTH", -1, "totp.W005"),
            ("EXTERNAL_TOOL_ALLOW_SECRET_PREFILL", True, "totp.W006"),
        ):
            with self.subTest(name=name), self.settings(**{name: value}):
                self.assertEqual(self.warnings(), [])
                with self.settings(EXTERNAL_TOOL_ENABLED=True):
                    self.assertEqual([w.id for w in self.warnings()], [expected])

    @override_settings(
        AUTH_LOGIN_IP_RATE_LIMIT=-123456,
        TOTP_ALLOW_SECRET_KEY_ENCRYPTION_FALLBACK=True,
    )
    def test_reports_multiple_warnings_without_configuration_values(self):
        warnings = self.warnings()
        self.assertCountEqual([w.id for w in warnings], ["totp.W002", "totp.W003"])
        for item in warnings:
            self.assertIsInstance(item, checks.Warning)
            self.assertTrue(item.hint)
            for value in ("-123456", *self.sample_keys):
                self.assertNotIn(value, str(item))
