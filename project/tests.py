import logging
import runpy
import secrets
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.core.exceptions import ImproperlyConfigured
from django.test import RequestFactory, SimpleTestCase, override_settings

from .environment import read_environment
from .utils import client_ip

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "deploy" / "examples"


class ProxyTests(SimpleTestCase):
    def address(self, peer, forwarded):
        return client_ip(RequestFactory().get(
            "/", REMOTE_ADDR=peer, HTTP_X_FORWARDED_FOR=forwarded,
            HTTP_CF_CONNECTING_IP="192.0.2.40", HTTP_X_REAL_IP="192.0.2.41",
        ))

    @override_settings(TRUST_X_FORWARDED_FOR=True)
    def test_only_single_ip_from_local_proxy(self):
        for peer in ("127.0.0.1", "::1", ""):
            self.assertEqual(self.address(peer, "192.0.2.7"), "192.0.2.7")
            self.assertEqual(self.address(peer, "2001:db8:0::7"), "2001:db8::7")
        for value in ("", "bad", "192.0.2.1, 192.0.2.2", "192.0.2.1:80", "fe80::1%a"):
            self.assertEqual(self.address("127.0.0.1", value), "127.0.0.1")
        self.assertEqual(self.address("192.0.2.2", "192.0.2.1"), "192.0.2.2")

    @override_settings(TRUST_X_FORWARDED_FOR=False)
    def test_untrusted_headers_ignored(self):
        self.assertEqual(self.address("127.0.0.1", "192.0.2.1"), "127.0.0.1")

    def test_permissions_policy(self):
        for path in ("/", "/login/", "/forgot/"):
            response = self.client.get(path, secure=True)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response["Permissions-Policy"],
                             "camera=(self), microphone=(), geolocation=(), payment=(), usb=()")


class RequestLoggingTests(SimpleTestCase):
    @override_settings(ADMIN_PATH="private-value")
    def test_request_logs_omit_private_paths_and_queries(self):
        for logger, path in (
            ("django.server", "/private-value/login/"),
            ("django.server", "/private-value?query=1"),
            ("django.server", "/otp/?secret=private-value"),
            ("django.request", "/s/private-value/"),
            ("django.security.csrf", "/reset/uid.private-value/"),
            ("django.request", "/totp/link/private-value/"),
            ("django.security.csrf", "/auth/reset/uid/private-value/"),
        ):
            with self.assertLogs(logger, level="WARNING") as captured:
                logging.getLogger(logger).warning("GET %s HTTP/1.1 403", path)
            self.assertNotIn("private-value", captured.output[0])
            self.assertIn("HTTP/1.1 403", captured.output[0])


class EnvironmentTests(SimpleTestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def write(self, name, content):
        (self.root / name).write_text(content, encoding="utf-8")

    def config(self, **environ):
        # 只使用临时目录和测试变量，避免读入开发机的实际密钥。
        resolved = read_environment(self.root, environ)
        with patch("project.environment.read_environment", return_value=resolved):
            return runpy.run_path(
                str(ROOT / "project/settings.py"), run_name="project.test_settings"
            )

    def test_defaults_do_not_require_local_files(self):
        settings = self.config()
        self.assertEqual(settings["DJANGO_ENV"], "development")
        self.assertTrue(settings["DEBUG"])
        self.assertTrue(settings["TOTP_ALLOW_SECRET_KEY_ENCRYPTION_FALLBACK"])

    def test_sqlite_connection_settings(self):
        db = self.config()["DATABASES"]["default"]
        self.assertEqual(db["CONN_MAX_AGE"], 0)
        self.assertEqual(db["OPTIONS"]["transaction_mode"], "IMMEDIATE")
        self.assertEqual(db["OPTIONS"]["init_command"], "PRAGMA synchronous=FULL")
        for age in ("0", "15"):
            configured = self.config(DJANGO_SQLITE_CONN_MAX_AGE=age)
            self.assertEqual(configured["DATABASES"]["default"]["CONN_MAX_AGE"], int(age))
        for invalid in ("-1", "NaN", "1.2"):
            with self.assertRaisesMessage(ImproperlyConfigured, "DJANGO_SQLITE_CONN_MAX_AGE"):
                self.config(DJANGO_SQLITE_CONN_MAX_AGE=invalid)

    def test_wsgi_switch_interval_is_opt_in_and_measured_in_milliseconds(self):
        self.assertEqual(self.config()["WSGI_SWITCH_MS"], 0)
        for ms in (0, 1, 5):
            with (
                self.subTest(ms=ms),
                patch("sys.setswitchinterval") as switch,
                patch("django.core.wsgi.get_wsgi_application"),
            ):
                config = self.config(DJANGO_WSGI_SWITCH_MS=str(ms))
                switch.assert_not_called()
                with self.settings(WSGI_SWITCH_MS=config["WSGI_SWITCH_MS"]):
                    runpy.run_path(str(ROOT / "project/wsgi.py"))
                if ms:
                    switch.assert_called_once_with(ms / 1000)
                else:
                    switch.assert_not_called()
        for invalid in ("-1", "6", "1.5", "NaN"):
            with self.assertRaisesMessage(ImproperlyConfigured, "DJANGO_WSGI_SWITCH_MS"):
                self.config(DJANGO_WSGI_SWITCH_MS=invalid)

    def test_admin_path_and_limits(self):
        self.assertFalse(self.config()["ADMIN_TOTP_ENABLED"])
        self.assertTrue(self.config(ADMIN_TOTP_ENABLED="1")["ADMIN_TOTP_ENABLED"])
        self.assertEqual(self.config()["ADMIN_PATH"], "manage-local")
        self.assertEqual(self.config(DJANGO_ADMIN_PATH="")["ADMIN_PATH"], "")
        self.assertEqual(self.config(DJANGO_ADMIN_PATH="/Ops_test-42/")["ADMIN_PATH"], "Ops_test-42")
        for path in ("admin", "/Admin/", "auth", "totp", "static", "project", "/", "../path",
                     "//bad/", "two/parts", "path?q", "path#fragment", "https://example.org"):
            with self.subTest(path=path), self.assertRaisesMessage(ImproperlyConfigured, "DJANGO_ADMIN_PATH"):
                self.config(DJANGO_ADMIN_PATH=path)
        for option in ("ADMIN_LOGIN_FAILURE_LIMIT", "ADMIN_LOGIN_IP_RATE_LIMIT", "ADMIN_LOGIN_WINDOW_SECONDS"):
            for value in ("0", "-1", "NaN", "100000"):
                with self.subTest(option=option, value=value), self.assertRaisesMessage(ImproperlyConfigured, option):
                    self.config(**{option: value})

    def test_process_overrides_profile_and_common_without_mutating_process(self):
        self.write(".env", "DJANGO_ENV=development\nAUTH_LOGIN_IP_RATE_LIMIT=10\n")
        self.write(".env.development", "AUTH_LOGIN_IP_RATE_LIMIT=25\nREDIS_URL=redis://localhost\n")
        self.write(".env.production", "TOTP_DATA_KEY=prod-only\n")
        self.assertEqual(self.config()["AUTH_LOGIN_IP_RATE_LIMIT"], 25)
        environ = {"AUTH_LOGIN_IP_RATE_LIMIT": "30", "REDIS_URL": ""}
        _, merged = read_environment(self.root, environ)
        self.assertEqual(merged["AUTH_LOGIN_IP_RATE_LIMIT"], "30")
        settings = self.config(**environ)
        self.assertEqual(settings["AUTH_LOGIN_IP_RATE_LIMIT"], 30)
        self.assertIn("LocMemCache", settings["CACHES"]["default"]["BACKEND"])
        self.assertEqual(settings["TOTP_DATA_KEYS"], [])
        self.assertNotIn("DJANGO_ENV", environ)

    def test_unicode_comments_and_literal_secret_characters(self):
        self.write(".env", "\ufeff# 通用设置\nTOTP_IMPORT_MAX_ENTRIES=42 # 条数\n")
        self.write(".env.development", "TOTP_DATA_KEY='a # b=${HOME}'\nTOTP_DATA_KEYS=old1, old2\n")
        settings = self.config()
        self.assertEqual(settings["IMPORT_MAX_ENTRIES"], 42)
        self.assertEqual(settings["TOTP_DATA_KEYS"], ["a # b=${HOME}", "old1", "old2"])

    def test_development_templates_load_from_private_copies(self):
        self.write(".env", (EXAMPLES / "common.example").read_text(encoding="utf-8"))
        self.write(".env.development", (EXAMPLES / "development.example").read_text(encoding="utf-8"))
        settings = self.config()
        self.assertEqual(settings["DJANGO_ENV"], "development")
        self.assertTrue(settings["DEBUG"])
        self.assertIn("testserver", settings["ALLOWED_HOSTS"])
        self.assertEqual(len(settings["TOTP_DATA_KEYS"]), 0)

    def test_production_template_requires_credentials_and_disables_debug(self):
        self.write(".env", "DJANGO_ENV=production\n")
        self.write(".env.development", "DJANGO_SECRET_KEY=local\nTOTP_DATA_KEY=local\n")
        self.write(
            ".env.production", (EXAMPLES / "production.example").read_text(encoding="utf-8")
        )
        env = {}
        for name, value in (
            ("DJANGO_SECRET_KEY", secrets.token_urlsafe(48)),
            ("DJANGO_ALLOWED_HOSTS", "test.example.org"),
            ("TOTP_DATA_KEY", "test-data-key"),
        ):
            with self.assertRaisesMessage(ImproperlyConfigured, name):
                self.config(**env)
            env[name] = value
        settings = self.config(**env)
        self.assertFalse(settings["DEBUG"])
        self.assertEqual(settings["ADMIN_PATH"], "")
        self.assertFalse(settings["ADMIN_TOTP_ENABLED"])
        self.assertTrue(settings["SECURE_SSL_REDIRECT"])
        self.assertTrue(settings["USE_MANIFEST_STATIC"])
        self.assertEqual(settings["DATABASES"]["default"]["NAME"], ROOT / "var/production/db.sqlite3")
        self.assertEqual(settings["DATABASES"]["default"]["CONN_MAX_AGE"], 60)
        self.assertEqual(settings["STATIC_ROOT"], ROOT / "var/static")
        self.assertNotIn("SECURE_PROXY_SSL_HEADER", settings)
        self.assertTrue(settings["CSP_ENABLED"])
        self.assertFalse(settings["EXTERNAL_TOOL_ENABLED"])
        self.assertFalse(settings["TOTP_ALLOW_SECRET_KEY_ENCRYPTION_FALLBACK"])
        with self.assertRaisesMessage(ImproperlyConfigured, "DJANGO_DEBUG"):
            self.config(**env, DJANGO_DEBUG="1")

    def test_production_hosts_and_separate_keys(self):
        env = dict(DJANGO_ENV="production", DJANGO_SECRET_KEY=secrets.token_urlsafe(48),
                   TOTP_DATA_KEY=secrets.token_urlsafe(48))
        settings = self.config(**env, DJANGO_ALLOWED_HOSTS="totp.pro, WWW.TOTP.PRO")
        self.assertEqual(settings["ALLOWED_HOSTS"], ["totp.pro", "www.totp.pro"])
        self.assertEqual(settings["PASSWORD_RESET_DOMAIN"], "totp.pro")
        for host in ("*", ".totp.pro", "*.totp.pro", "https://totp.pro", "totp.pro:443", "totp..pro"):
            with self.subTest(host=host), self.assertRaisesMessage(ImproperlyConfigured, "DJANGO_ALLOWED_HOSTS"):
                self.config(**env, DJANGO_ALLOWED_HOSTS="totp.pro," + host)
        env["TOTP_DATA_KEY"] = env["DJANGO_SECRET_KEY"]
        with self.assertRaisesMessage(ImproperlyConfigured, "DJANGO_SECRET_KEY"):
            self.config(**env, DJANGO_ALLOWED_HOSTS="totp.pro")

    def test_production_paths_and_proxy_trust_are_isolated(self):
        env = dict(DJANGO_PRODUCTION_DB_PATH="private/app.db", DJANGO_PRODUCTION_STATIC_ROOT="public",
                   DJANGO_TRUST_X_FORWARDED_PROTO="1")
        dev = self.config(**env)
        self.assertNotIn("SECURE_PROXY_SSL_HEADER", dev)
        self.assertEqual(dev["DATABASES"]["default"]["NAME"], ROOT / "db.sqlite3")
        self.assertEqual(dev["STATIC_ROOT"], ROOT / "staticfiles")
        env.update(DJANGO_ENV="production", DJANGO_ALLOWED_HOSTS="totp.pro",
                   DJANGO_SECRET_KEY=secrets.token_urlsafe(48), TOTP_DATA_KEY=secrets.token_urlsafe(48))
        prod = self.config(**env)
        self.assertEqual(prod["SECURE_PROXY_SSL_HEADER"], ("HTTP_X_FORWARDED_PROTO", "https"))
        self.assertEqual(prod["DATABASES"]["default"]["NAME"], ROOT / "private/app.db")
        self.assertEqual(prod["STATIC_ROOT"], ROOT / "public")
        for invalid in (
            {"DJANGO_PRODUCTION_DB_PATH": "public/app.db"},
            {"DJANGO_PRODUCTION_DB_PATH": "static/app.db"},
            {"DJANGO_PRODUCTION_STATIC_ROOT": "."},
            {"DJANGO_PRODUCTION_STATIC_ROOT": "static/output"},
            {"TOTP_DATA_KEY_FILE": str(ROOT / "public/data.key")},
            {"TOTP_DATA_KEY_FILE": str(ROOT / "static/data.key")},
        ):
            with self.subTest(config=invalid), self.assertRaises(ImproperlyConfigured):
                self.config(**(env | invalid))

    def test_existing_process_only_deployments_skip_development_file(self):
        self.write(".env", "DJANGO_ENV=development\n")
        self.write(".env.development", "DJANGO_SECURE_SSL_REDIRECT=0\nTOTP_DATA_KEY=local\n")
        for selector in ({"DJANGO_ENV": "production"}, {"DJANGO_DEBUG": "False"}):
            settings = self.config(
                DJANGO_SECRET_KEY=secrets.token_urlsafe(48),
                DJANGO_ALLOWED_HOSTS="test.example.org",
                TOTP_ENC_KEY="previous-key",
                **selector,
            )
            self.assertEqual(settings["DJANGO_ENV"], "production")
            self.assertTrue(settings["SECURE_SSL_REDIRECT"])
            self.assertEqual(settings["TOTP_DATA_KEYS"], [])
            self.assertEqual(settings["TOTP_ENC_KEYS"], ["previous-key"])

    def test_invalid_environment_is_rejected(self):
        for value in ("", "prodution", "../other"):
            with (
                self.subTest(value=value),
                self.assertRaisesMessage(ImproperlyConfigured, "DJANGO_ENV"),
            ):
                self.config(DJANGO_ENV=value)

    def test_smtp_config_and_reset_domain(self):
        local_domain = "localhost:8000"
        outside_domain = "untrusted.example.org"
        settings = self.config(EMAIL_HOST="smtp.example.org", EMAIL_PORT="465", EMAIL_USE_SSL="1",
                               EMAIL_HOST_USER="mail@example.org", PASSWORD_RESET_DOMAIN=local_domain)
        self.assertFalse(settings["EMAIL_USE_TLS"])
        self.assertEqual(settings["DEFAULT_FROM_EMAIL"], "mail@example.org")
        self.assertEqual(settings["PASSWORD_RESET_DOMAIN"], local_domain)
        with self.assertRaisesMessage(ImproperlyConfigured, "EMAIL_USE_SSL"):
            self.config(EMAIL_USE_SSL="1", EMAIL_USE_TLS="1")
        with self.assertRaisesMessage(ImproperlyConfigured, "PASSWORD_RESET_DOMAIN"):
            self.config(PASSWORD_RESET_DOMAIN=outside_domain)
