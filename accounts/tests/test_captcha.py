from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core import mail
from django.core.cache import cache
from django.test import Client, RequestFactory, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts import captcha
from accounts.models import CaptchaState
from accounts.tests.captcha_helpers import PuzzleFixture


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class CaptchaTests(TestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        self.url = reverse("accounts:captcha")
        self.puzzle = PuzzleFixture()
        self.enterContext(patch("accounts.captcha._puzzle", self.puzzle))

    def issue(self, scene="login", **extra):
        response = self.client.post(self.url, {"action": "issue", "scene": scene, **extra})
        self.assertEqual(response.status_code, 200)
        self.assertIn("no-store", response["Cache-Control"])
        data = response.json()
        self.assertEqual(set(data), {
            "challenge", "expires_in", "background", "piece", "width", "height", "piece_width", "top",
        })
        self.assertTrue(data["background"].startswith("data:image/jpeg;base64,"))
        self.assertTrue(data["piece"].startswith("data:image/png;base64,"))
        return data["challenge"]

    def verify(self, challenge, scene="login", offset=0):
        return self.client.post(self.url, {
            "action": "verify", "challenge": challenge, "scene": scene, "position": self.puzzle.position + offset,
        })

    def test_first_attempt_required_on_every_business_endpoint(self):
        credentials = {"username": "alice", "password": "Local-Strong123!", "email": "alice@example.org"}
        user = get_user_model().objects.create_user(**credentials)
        for scene in ("login", "signup", "password_reset"):
            data = dict(credentials, captcha_ticket="0" * 48)
            if scene == "signup":
                data.update(username="new", email="new@example.org")
            self.assertEqual(self.client.post(reverse("accounts:" + scene), data).status_code, 400)
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertFalse(mail.outbox)
        self.assertEqual(get_user_model().objects.get(), user)

    @override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com")
    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_google_cannot_use_local_signup_ticket(self, verify_token):
        proof = self.verify(self.issue("signup"), "signup").json()
        response = self.client.post(reverse("accounts:google_onetap"), {
            "credential": "test", "captcha_ticket": proof["ticket"],
        }, content_type="application/json")
        self.assertEqual(response.json()["error"], "captcha_required")
        verify_token.assert_not_called()

    def test_failed_attempt_consumes_puzzle_and_refresh_invalidates_previous(self):
        old = self.issue()
        current = self.issue(previous=old)
        self.assertEqual(self.verify(old).json()["error"], "expired")
        self.assertEqual(self.verify(current, offset=captcha.PADDING + 1).json()["error"], "mismatch")
        self.assertEqual(self.verify(current).json()["error"], "expired")
        fresh = self.issue()
        response = self.verify(fresh, offset=-captcha.PADDING)
        self.assertIn("ticket", response.json())
        self.assertEqual(response.json()["expires_in"], captcha.TICKET_TTL)
        self.assertIn("no-store", response["Cache-Control"])
        self.assertEqual(self.verify(fresh).json()["error"], "expired")

    def test_expired_puzzle_and_ticket_are_rejected_and_cleaned(self):
        challenge = self.issue()
        expired = timezone.now() - timedelta(seconds=1)
        CaptchaState.objects.update(expires_at=expired)
        self.assertEqual(self.verify(challenge).json()["error"], "expired")
        ticket = self.verify(self.issue()).json()["ticket"]
        CaptchaState.objects.update(expires_at=expired)
        self.assertEqual(self.client.post(reverse("accounts:login"), {
            "username": "alice", "password": "pw", "captcha_ticket": ticket,
        }).status_code, 400)
        self.issue()
        self.assertFalse(CaptchaState.objects.filter(expires_at__lte=expired).exists())

    def test_scoped_ticket_allows_exactly_one_reset_email(self):
        email = "owner@example.org"
        get_user_model().objects.create_user(username="owner", email=email, password="Original-123!")
        challenge = self.issue("password_reset")
        self.assertEqual(self.verify(challenge, "login").status_code, 400)
        ticket = self.verify(challenge, "password_reset").json()["ticket"]
        data = {"email": email, "captcha_ticket": ticket}
        url = reverse("accounts:password_reset")
        other = Client()
        other.post(self.url, {"action": "issue", "scene": "password_reset"})
        self.assertEqual(other.post(url, data).status_code, 400)
        self.assertEqual(self.client.post(reverse("accounts:signup"), data).status_code, 400)
        self.assertFalse(mail.outbox)
        self.assertEqual(self.client.post(url, data).status_code, 302)
        self.assertEqual(self.client.post(url, data).status_code, 400)
        self.assertEqual(len(mail.outbox), 1)

    def test_csrf_method_scene_and_invalid_position(self):
        data = {"action": "issue", "scene": "login"}
        self.assertEqual(self.client.get(self.url).status_code, 405)
        self.assertEqual(Client(enforce_csrf_checks=True).post(self.url, data).status_code, 403)
        self.assertEqual(self.client.post(self.url, dict(data, scene="unknown")).status_code, 400)
        for invalid in ("", "-1", "1.5", "0" * 4000):
            challenge = self.issue()
            response = self.client.post(self.url, dict(data, action="verify", challenge=challenge, position=invalid))
            self.assertEqual(response.status_code, 400)
            self.assertEqual(self.verify(challenge).json()["error"], "expired")

    def test_session_limits_across_scenes_and_cache_clear(self):
        for idx in range(15):
            scene = "login" if idx % 2 else "signup"
            self.verify(self.issue(scene), scene, offset=10)
        cache.clear()
        for action in ("issue", "verify"):
            response = self.client.post(self.url, {"action": action, "scene": "password_reset"})
            self.assertEqual(response.status_code, 429)
            self.assertIn(int(response["Retry-After"]), range(1, 61))

    def test_blocked_session_does_not_spend_other_sessions_ip_quota(self):
        request = RequestFactory().post(self.url)
        for action in ("issue", "verify"):
            with self.subTest(action=action):
                for scope in ["busy"] * 15 + ["second"] * 15 + ["third"] * 15 + ["fourth"] * 14:
                    self.assertEqual(captcha._retry_after(request, action, scope), 0)
                self.assertGreater(captcha._retry_after(request, action, "busy"), 0)
                self.assertEqual(captcha._retry_after(request, action, "fourth"), 0)
                self.assertGreater(captcha._retry_after(request, action, "new"), 0)

    def test_retry_after_matches_remaining_window(self):
        now = timezone.now()
        request = RequestFactory().post(self.url)
        with patch("accounts.captcha.timezone.now", return_value=now):
            for _ in range(15):
                self.assertEqual(captcha._retry_after(request, "issue", "same-session"), 0)
        with patch("accounts.captcha.timezone.now", return_value=now + timedelta(seconds=52.3)):
            self.assertEqual(captcha._retry_after(request, "issue", "same-session"), 8)
        with patch("accounts.captcha.timezone.now", return_value=now + timedelta(seconds=60)):
            self.assertEqual(captcha._retry_after(request, "issue", "same-session"), 0)

    def test_ip_limit_does_not_allocate_new_anonymous_sessions(self):
        from django.contrib.sessions.models import Session

        request = RequestFactory().post(self.url)
        for i in range(60):
            self.assertEqual(captcha._retry_after(request, "issue", str(i)), 0)
        count = Session.objects.count()
        response = Client().post(self.url, {"scene": "login", "action": "issue"})
        self.assertEqual(response.status_code, 429)
        self.assertEqual(Session.objects.count(), count)
        self.assertFalse(hasattr(self.puzzle, "position"))

    def test_generator_error_does_not_disclose_details(self):
        with patch("accounts.captcha._puzzle", side_effect=RuntimeError("internal")), self.assertLogs("accounts.captcha"):
            response = self.client.post(self.url, {"action": "issue", "scene": "login"})
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {"error": "unavailable"})
