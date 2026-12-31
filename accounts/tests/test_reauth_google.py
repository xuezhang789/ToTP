import json
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse

from accounts.models import GoogleIdentity


@override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com")
class GoogleReauthTests(TestCase):
    def setUp(self):
        User = get_user_model()
        self.user = User.objects.create_user(username="alice", password="temp12345", email="alice@example.com")
        self.user.set_unusable_password()
        self.user.save(update_fields=["password"])
        GoogleIdentity.objects.create(user=self.user, sub="alice-google")

    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_google_reauth_sets_session(self, verify_mock):
        verify_mock.return_value = {
            "email": "alice@example.com",
            "email_verified": True,
            "sub": "alice-google",
        }
        self.client.force_login(self.user)
        verify_mock.return_value["nonce"] = self.client.get(reverse("accounts:reauth")).context["google_nonce"]
        res = self.client.post(
            reverse("accounts:reauth_google"),
            data=json.dumps({"credential": "fake"}),
            content_type="application/json",
        )
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.json()["ok"])
        session = self.client.session
        self.assertIn("reauth_at", session)

    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_google_reauth_rejects_identity_mismatch(self, verify_mock):
        verify_mock.return_value = {
            "email": "other@example.com",
            "email_verified": True,
            "sub": "other-google",
        }
        self.client.force_login(self.user)
        verify_mock.return_value["nonce"] = self.client.get(reverse("accounts:reauth")).context["google_nonce"]
        res = self.client.post(
            reverse("accounts:reauth_google"),
            data=json.dumps({"credential": "fake"}),
            content_type="application/json",
        )
        self.assertEqual(res.status_code, 403)

