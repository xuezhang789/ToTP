from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone


class ResponsePrivacyTests(TestCase):
    def assert_not_stored(self, response):
        directives = {part.strip() for part in response["Cache-Control"].split(",")}
        self.assertTrue({"private", "no-store"} <= directives, directives)
        self.assertNotIn("public", directives)

    def test_append_slash_preserves_destination_without_caching_private_url(self):
        for name, query in (("accounts:profile", ""), ("totp:list", "?q=example")):
            with self.subTest(name=name):
                path = reverse(name)
                response = self.client.get(path.rstrip("/") + query)
                self.assertRedirects(
                    response, path + query, status_code=301, fetch_redirect_response=False
                )
                self.assert_not_stored(response)

    def test_login_and_authenticated_refresh_are_private(self):
        login = self.client.get(reverse("accounts:login"))
        self.assertEqual(login.status_code, 200)
        self.assert_not_stored(login)
        self.client.force_login(get_user_model().objects.create_user(username="privacy-check"))
        response = self.client.get(reverse("totp:api_tokens"), {"space": "personal"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["items"], [])
        self.assert_not_stored(response)

    def test_public_content_keeps_its_cache_policy(self):
        for path in ("/", "/robots.txt", "/sitemap.xml", "/favicon.ico"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 301 if path == "/favicon.ico" else 200)
                self.assertNotIn("no-store", response.get("Cache-Control", ""))
        icon = self.client.get(reverse("favicon"))
        self.assertIn("public", icon["Cache-Control"])
        self.assertIn("max-age=86400", icon["Cache-Control"])

    def test_background_icon_requests_leave_idle_expiry_to_foreground(self):
        user = get_user_model().objects.create_user(username="icon-idle")
        self.client.force_login(user)
        self.client.post(reverse("accounts:privacy"), {"minutes": "1"})
        with patch("accounts.privacy.timezone.now", return_value=timezone.now() + timedelta(seconds=65)):
            with self.assertNumQueries(0):
                for path in ("/favicon.ico", reverse("favicon")):
                    for request in (self.client.get, self.client.head):
                        response = request(path)
                        self.assertIn(response.status_code, (200, 301))
                        self.assertFalse(response.cookies)
            response = self.client.post(reverse("accounts:touch"), {"check": "1", "viewer": user.pk})
            self.assertEqual(response.status_code, 302)
            self.assertEqual(self.client.session["login_ended"], "idle")
