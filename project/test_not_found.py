from django.contrib.staticfiles import finders
from django.test import Client, TestCase, override_settings
from django.urls import reverse


class NotFoundPageTests(TestCase):
    def test_unmatched_html_uses_same_private_page_in_both_modes(self):
        for debug in (False, True):
            with self.subTest(debug=debug), self.settings(DEBUG=debug):
                client = Client()
                url = "/unlisted-page/?value=private-detail"
                response = client.get(url, HTTP_ACCEPT="text/html")
                self.assertTemplateUsed(response, "404.html")
                self.assertContains(response, "找不到这个页面", status_code=404)
                self.assertContains(response, f'href="{reverse("dashboard")}"', status_code=404)
                for value in ("unlisted-page", "private-detail", "<script"):
                    self.assertNotContains(response, value, status_code=404)
                self.assertIn("no-store", response["Cache-Control"])
                self.assertIn("noindex", response["X-Robots-Tag"])
                self.assertEqual(client.head(url).status_code, 404)

    def test_local_art_and_shortcut_follow_tool_setting(self):
        for enabled in (True, False):
            with self.subTest(enabled=enabled), self.settings(EXTERNAL_TOOL_ENABLED=enabled):
                response = self.client.get("/missing/")
                self.assertEqual(response.status_code, 404)
                self.assertEqual(reverse("totp:external_totp_tool") in response.content.decode(), enabled)
        for theme in ("light", "dark"):
            for width in (768, 1536):
                self.assertTrue(finders.find(f"brand/404-{theme}-{width}.webp"))

    @override_settings(DEBUG=True, EXTERNAL_TOOL_ENABLED=False)
    def test_debug_display_preserves_special_responses_and_redirects(self):
        login = reverse("accounts:login")
        self.assertRedirects(
            self.client.get(login.rstrip("/")), login, status_code=301, fetch_redirect_response=False
        )
        link = reverse("totp:one_time_view", args=["no-such-link"])
        response = self.client.get(link)
        self.assertEqual(response.status_code, 404)
        self.assertTemplateUsed(response, "totp/one_time_link.html")
        response = self.client.post(reverse("totp:external_totp"))
        self.assertEqual(response.status_code, 404)
        self.assertFalse(response.json()["ok"])
        response = self.client.get("/missing/", HTTP_ACCEPT="application/json")
        self.assertEqual(response.status_code, 404)
        self.assertTemplateNotUsed(response, "404.html")
