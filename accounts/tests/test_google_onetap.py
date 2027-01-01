import json
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse

from accounts.models import GoogleIdentity
from accounts.tests.captcha_helpers import VerifiedClient


@override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com")
class GoogleOneTapTests(TestCase):
    client_class = VerifiedClient

    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_google_onetap_creates_user_with_unusable_password(self, verify_mock):
        verify_mock.return_value = {
            "email": "newuser@example.com",
            "email_verified": True,
            "name": "New User",
            "sub": "sub-123",
        }
        res = self.client.post(
            reverse("accounts:google_onetap"),
            data=json.dumps({"credential": "fake"}),
            content_type="application/json",
        )
        self.assertEqual(res.status_code, 200)
        payload = res.json()
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["created"])

        User = get_user_model()
        user = User.objects.get(email="newuser@example.com")
        self.assertFalse(user.has_usable_password())

        self.client.force_login(user)
        res2 = self.client.get(reverse("accounts:reauth"))
        self.assertEqual(res2.status_code, 200)
        self.assertContains(res2, "该账号未设置本地密码")

    @patch("accounts.views._username_from_email")
    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_google_onetap_retries_when_generated_username_is_taken(self, verify_mock, username_mock):
        User = get_user_model()
        existing = User.objects.create_user(
            username="newuser",
            password="StrongPassword123!",
            email="old@example.com",
        )
        username_mock.side_effect = ["newuser", "newuser1"]
        verify_mock.return_value = {
            "email": "newuser@example.com",
            "email_verified": True,
            "name": "Collision User",
            "sub": "sub-456",
        }

        res = self.client.post(
            reverse("accounts:google_onetap"),
            data=json.dumps({"credential": "fake"}),
            content_type="application/json",
        )

        self.assertEqual(res.status_code, 200)
        payload = res.json()
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["created"])

        created = User.objects.get(email="newuser@example.com")
        self.assertNotEqual(created.pk, existing.pk)
        self.assertEqual(created.username, "newuser1")
        self.assertEqual(self.client.session.get("_auth_user_id"), str(created.pk))

    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_google_onetap_rejects_inactive_existing_user(self, verify_mock):
        user_model = get_user_model()
        inactive_user = user_model.objects.create_user(
            username="inactive_google_user",
            password="StrongPassword123!",
            email="inactive@example.com",
            is_active=False,
        )
        verify_mock.return_value = {
            "email": inactive_user.email,
            "email_verified": True,
            "sub": "sub-inactive",
        }

        response = self.client.post(
            reverse("accounts:google_onetap"),
            data=json.dumps({"credential": "fake"}),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["error"], "account_disabled")
        self.assertNotIn("_auth_user_id", self.client.session)

    @override_settings(GOOGLE_CLIENT_ID="")
    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_disabled_google_avoids_sdk_and_verification(self, verify_mock):
        for page in ("login", "signup"):
            self.assertNotContains(self.client.get(reverse("accounts:" + page)), 'id="googleAuth"')
        response = self.client.post(reverse("accounts:google_onetap"), {"credential": "x"},
                                    content_type="application/json")
        self.assertEqual(response.status_code, 503)
        verify_mock.assert_not_called()
        self.assertNotIn("_auth_user_id", self.client.session)

    @override_settings(CSP_ENABLED=True, CSP_REPORT_ONLY=False)
    def test_login_headers_and_safe_callback(self):
        response = self.client.get(reverse("accounts:login"), {"next": "https://example.org/bad"})
        self.assertContains(response, 'id="googleAuth"')
        self.assertContains(response, f'data-endpoint="{reverse("accounts:google_onetap")}?next=/"')
        self.assertEqual(response["Cross-Origin-Opener-Policy"], "same-origin-allow-popups")
        self.assertIn("https://accounts.google.com/gsi/style", response["Content-Security-Policy"])
        self.assertIn("no-store", response["Cache-Control"])
        self.assertNotEqual(self.client.get("/").get("Cross-Origin-Opener-Policy"), "same-origin-allow-popups")

    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_invalid_unverified_and_unavailable_do_not_create_sessions(self, verify_mock):
        from google.auth.exceptions import TransportError

        verify_mock.side_effect = [ValueError("invalid"), {"email": "user@example.org", "email_verified": "false"},
                                   TransportError("offline")]
        for error in ("invalid_token", "email_not_verified", "google_unavailable"):
            response = self.client.post(reverse("accounts:google_onetap"), {"credential": "x"},
                                        content_type="application/json")
            self.assertEqual(response.json()["error"], error)
            self.assertNotIn("_auth_user_id", self.client.session)
        self.assertFalse(get_user_model().objects.exists())

    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_login_reuses_existing_email_and_rejects_cross_origin_next(self, verify_mock):
        user = get_user_model().objects.create_user(username="original", email="Existing@gmail.com")
        GoogleIdentity.objects.create(user=user, linked_at=None)
        verify_mock.return_value = {"email": "existing@gmail.com", "email_verified": True, "sub": "existing"}
        response = self.client.post(reverse("accounts:google_onetap") + "?next=//example.org/",
                                    {"credential": "x"}, content_type="application/json")
        self.assertEqual(response.json(), {"ok": True, "created": False, "next": "/"})
        self.assertEqual(self.client.session["_auth_user_id"], str(user.pk))
        self.assertEqual(verify_mock.call_args.args[2], "test-web.apps.googleusercontent.com")
        again = self.client.post(reverse("accounts:google_onetap"), {"credential": "x"},
                                 content_type="application/json")
        self.assertEqual(again.status_code, 409)
        verify_mock.assert_called_once()

    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_third_party_address_cannot_auto_link_to_password_account(self, verify_mock):
        user = get_user_model().objects.create_user(username="local", email="test@example.org", password="Local-Test123")
        verify_mock.return_value = {"email": user.email, "email_verified": True, "sub": "subject"}
        response = self.client.post(reverse("accounts:google_onetap"), {"credential": "x"},
                                    content_type="application/json")
        self.assertEqual(response.json()["error"], "password_required")
        self.assertNotIn("_auth_user_id", self.client.session)

    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_google_reauth_requires_original_subject(self, verify_mock):
        claims = {"email": "first@gmail.com", "email_verified": True, "sub": "subject"}
        verify_mock.side_effect = [claims, dict(claims, sub="another")]
        for view, expected in (("google_onetap", 200), ("reauth_google", 403)):
            response = self.client.post(reverse("accounts:" + view), {"credential": "x"},
                                        content_type="application/json")
            self.assertEqual(response.status_code, expected)
        self.assertNotIn("reauth_at", self.client.session)

    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_legacy_google_login_keeps_session(self, verify_mock):
        user = get_user_model().objects.create(username="legacy", email="legacy@gmail.com", password="")
        GoogleIdentity.objects.create(user=user, linked_at=None)
        verify_mock.return_value = {"email": user.email, "email_verified": True, "sub": "legacy-user"}
        response = self.client.post(reverse("accounts:google_onetap"), {"credential": "x"},
                                    content_type="application/json")
        self.assertEqual(response.status_code, 200)
        user.refresh_from_db()
        self.assertFalse(user.has_usable_password())
        self.assertEqual(self.client.get(reverse("accounts:profile")).status_code, 200)
