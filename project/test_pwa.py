from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse


class WorkerTests(SimpleTestCase):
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
    def test_script_is_identical_across_visitors_sessions_and_query_strings(self):
        url = reverse("pwa_worker")
        anonymous = self.client.get(url).content
        user = get_user_model().objects.create_user("worker-privacy-test")
        self.client.force_login(user)
        with self.assertNumQueries(0):
            response = self.client.get(url, {"q": "private-search", "next": "/s/private/"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, anonymous)
        self.assertFalse(response.cookies)
        self.assertEqual(self.client.session["_auth_user_id"], str(user.pk))
