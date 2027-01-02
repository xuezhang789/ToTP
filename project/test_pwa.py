from pathlib import Path
from tempfile import TemporaryDirectory

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse

from .pwa import _build_version


class WorkerTests(SimpleTestCase):
    def test_content_version_covers_manifest_templates_and_unbundled_scripts(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            template = root / "templates" / "page.html"
            script = root / "static" / "js" / "app.js"
            template.parent.mkdir()
            script.parent.mkdir(parents=True)
            template.write_text("first")
            script.write_text("first")

            def build(manifest=""):
                # 模拟新版服务进程。相同内容即使重新打包也应保持同一版本。
                return _build_version.__wrapped__(root, manifest, True)

            original, production = build(), build("manifest-a")
            self.assertEqual(production, build("manifest-a"))
            self.assertNotEqual(production, build("manifest-b"))
            script.write_text("other")
            self.assertNotEqual(original, build())
            template.write_text("other")
            self.assertNotEqual(production, build("manifest-a"))

    def test_version_probe_matches_the_page_and_worker(self):
        url = reverse("pwa_worker")
        probe = self.client.head(url)
        self.assertEqual(probe.status_code, 200)
        self.assertEqual(probe.content, b"")
        self.assertIn("no-store", probe["Cache-Control"])
        self.assertFalse(probe.cookies)
        version = probe["X-PWA-Version"]
        self.assertRegex(version, r"^[0-9a-f]{20}$")
        script = self.client.get(url)
        self.assertEqual(script["X-PWA-Version"], version)
        self.assertContains(script, version)
        home = self.client.get(reverse("dashboard"))
        self.assertIn("no-cache", home["Cache-Control"])
        self.assertContains(home, f'data-version="{version}" data-auto-refresh')
        self.assertContains(self.client.get(reverse("help")), f'data-version="{version}" data-auto-refresh')

    @override_settings(CSP_ENABLED=True, CSP_REPORT_ONLY=False)
    def test_worker_can_be_updated_from_the_root_without_session_data(self):
        url = reverse("pwa_worker")
        self.assertEqual(url, "/sw.js")
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"].split(";")[0], "text/javascript")
        self.assertIn("no-store", response["Cache-Control"])
        self.assertIn("connect-src 'self'", response["Content-Security-Policy"])
        self.assertFalse(response.cookies)
        self.assertEqual(self.client.head(url).status_code, 200)
        self.assertEqual(self.client.post(url).status_code, 405)
        self.assertContains(response, "暂时无法连接")
        self.assertContains(response, "重新连接")
        self.assertNotContains(response, "caches.")
        self.assertNotContains(response, "indexedDB")

    def test_navigation_list_respects_optional_tool_and_omits_non_page_routes(self):
        for enabled in (False, True):
            with self.subTest(enabled=enabled), self.settings(EXTERNAL_TOOL_ENABLED=enabled):
                source = self.client.get(reverse("pwa_worker")).content.decode()
                self.assertEqual(reverse("totp:external_totp_tool") in source, enabled)
                for name in (
                    "dashboard", "help", "accounts:login", "accounts:profile", "accounts:password_reset_done",
                    "accounts:recovery_login", "totp:list", "totp:teams", "totp:trash",
                ):
                    self.assertIn(f"'{reverse(name)}'", source)
                for prefix in ("/api/", "/s/", "/reset/", "/export/", "/logout/", "/import/", "/reauth/", "/recovery/"):
                    self.assertNotIn(prefix, source)


class WorkerPrivacyTests(TestCase):
    @override_settings(EXTERNAL_TOOL_ENABLED=True)
    def test_only_browsing_pages_allow_automatic_reload(self):
        for name in ("accounts:login", "accounts:signup", "accounts:password_reset", "totp:external_totp_tool"):
            with self.subTest(name=name):
                response = self.client.get(reverse(name))
                self.assertContains(response, 'data-worker="/sw.js"')
                self.assertNotContains(response, "data-auto-refresh")
        self.client.force_login(get_user_model().objects.create_user("pwa-refresh"))
        for name in ("dashboard", "totp:list", "totp:teams", "totp:trash"):
            with self.subTest(name=name):
                self.assertContains(self.client.get(reverse(name)), "data-auto-refresh")
        for name in ("accounts:profile", "accounts:passkeys", "totp:backup_center"):
            with self.subTest(name=name):
                self.assertNotContains(self.client.get(reverse(name), follow=True), "data-auto-refresh")

    def test_script_is_identical_across_visitors_sessions_and_query_strings(self):
        url = reverse("pwa_worker")
        anonymous = self.client.get(url).content
        user = get_user_model().objects.create_user("worker-privacy-test")
        self.client.force_login(user)
        with self.assertNumQueries(0):
            response = self.client.get(url, {"q": "private-search", "next": "/s/private/"})
            probe = self.client.head(url)
        self.assertFalse(probe.cookies)
        self.assertEqual(probe["X-PWA-Version"], response["X-PWA-Version"])
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, anonymous)
        self.assertFalse(response.cookies)
        self.assertEqual(self.client.session["_auth_user_id"], str(user.pk))
