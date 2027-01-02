from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone


class IdleTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("idle")
        self.client.force_login(self.user)
        self.client.post(reverse("accounts:privacy"), {"minutes": "1", "mask": "1"})

    def test_background_refresh_does_not_extend_session(self):
        now = timezone.now()
        with patch("accounts.privacy.timezone.now", return_value=now + timedelta(seconds=45)):
            self.assertContains(self.client.get("/"), 'id="maskCodes" aria-pressed="true"')
        with patch("accounts.privacy.timezone.now", return_value=now + timedelta(seconds=61)):
            result = self.client.get(reverse("totp:api_tokens"))
            self.assertIn(result.status_code, (302, 401))
            self.assertNotIn("_auth_user_id", self.client.session)

    def test_worker_navigation_displays_idle_notice_after_background_fetch(self):
        login = reverse("accounts:login")
        with patch("accounts.privacy.timezone.now", return_value=timezone.now() + timedelta(seconds=65)):
            background = self.client.get(login, HTTP_SEC_FETCH_DEST="empty", HTTP_SEC_FETCH_MODE="cors")
            page = self.client.get(login, HTTP_SEC_FETCH_DEST="empty", HTTP_SEC_FETCH_MODE="navigate")
        self.assertNotContains(background, "长时间未操作")
        self.assertContains(page, "长时间未操作，已自动锁定")
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertNotIn("login_ended", self.client.session)

    def test_activity_and_invalid_setting(self):
        self.assertEqual(self.client.post(reverse("accounts:privacy"), {"minutes": "-1"}).status_code, 400)
        now = timezone.now()
        with patch("accounts.privacy.timezone.now", return_value=now + timedelta(seconds=45)):
            self.assertEqual(self.client.post(reverse("accounts:touch"), {"viewer": self.user.pk}).status_code, 204)
        with patch("accounts.privacy.timezone.now", return_value=now + timedelta(seconds=62)):
            self.assertEqual(self.client.get(reverse("totp:list")).status_code, 200)

    def test_same_origin_navigation_only_renews_before_expiry(self):
        now = timezone.now()
        headers = {
            "Sec-Fetch-User": "?1", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "same-origin",
        }
        with patch("accounts.privacy.timezone.now", return_value=now + timedelta(seconds=45)):
            response = self.client.get(reverse("accounts:devices"), headers=headers)
            self.assertContains(response, 'data-left="60"')
        with patch("accounts.privacy.timezone.now", return_value=now + timedelta(seconds=65)):
            self.assertEqual(self.client.get(reverse("accounts:devices")).status_code, 200)
        with patch("accounts.privacy.timezone.now", return_value=now + timedelta(seconds=106)):
            self.assertEqual(self.client.get(reverse("accounts:devices"), headers=headers).status_code, 302)

    def test_mask_change_does_not_extend_other_devices(self):
        other = self.client_class()
        other.force_login(self.user)
        now = timezone.now()
        with patch("accounts.privacy.timezone.now", return_value=now + timedelta(seconds=40)):
            self.client.post(reverse("accounts:privacy"), {"minutes": "1"})
            probe = other.post(reverse("accounts:touch"), {"viewer": self.user.pk, "check": "1"})
            self.assertEqual(probe.headers["X-Mask-Codes"], "0")
            self.assertLessEqual(int(probe.headers["X-Idle-Left"]), 20)
        with patch("accounts.privacy.timezone.now", return_value=now + timedelta(seconds=62)):
            self.assertEqual(other.get(reverse("accounts:devices")).status_code, 302)
            self.assertEqual(self.client.get(reverse("accounts:devices")).status_code, 200)

    def test_relaxing_policy_does_not_restore_expired_devices(self):
        stale, active = self.client_class(), self.client_class()
        stale.force_login(self.user)
        active.force_login(self.user)
        now = timezone.now()
        with patch("accounts.privacy.timezone.now", return_value=now + timedelta(seconds=40)):
            for browser in (active, self.client):
                browser.post(reverse("accounts:touch"), {"viewer": self.user.pk})
        with patch("accounts.privacy.timezone.now", return_value=now + timedelta(seconds=62)):
            self.client.post(reverse("accounts:privacy"), {"minutes": "5"})
            self.assertEqual(len(self.client.get(reverse("accounts:devices")).context["devices"]), 2)
            self.client.post(reverse("accounts:privacy"), {"minutes": "0"})
            self.assertEqual(stale.get(reverse("accounts:devices")).status_code, 302)
            self.assertEqual(active.get(reverse("accounts:devices")).status_code, 200)

    def test_device_list_uses_same_idle_deadline(self):
        other = self.client_class()
        other.force_login(self.user)
        now = timezone.now()
        with patch("accounts.privacy.timezone.now", return_value=now + timedelta(seconds=40)):
            self.client.post(reverse("accounts:touch"), {"viewer": self.user.pk})
            self.assertEqual(len(self.client.get(reverse("accounts:devices")).context["devices"]), 2)
        with patch("accounts.privacy.timezone.now", return_value=now + timedelta(seconds=62)):
            devices = self.client.get(reverse("accounts:devices")).context["devices"]
            self.assertEqual(len(devices), 1)
            self.assertTrue(devices[0].current)
            self.assertEqual(other.get(reverse("accounts:devices")).status_code, 302)

    def test_idle_check_does_not_extend_session_and_policy_is_reloaded(self):
        now = timezone.datetime.fromtimestamp(self.client.session["interactive_at"], tz=timezone.get_current_timezone())
        old_revision = self.client.get("/").context["list_options"]
        payload = {"viewer": self.user.pk, "check": "1"}
        with patch("accounts.privacy.timezone.now", return_value=now + timedelta(seconds=40)):
            check = self.client.post(reverse("accounts:touch"), payload)
            self.assertEqual(int(check.headers["X-Idle-Left"]), 20)
            self.assertEqual(self.client.session["interactive_at"], int(now.timestamp()))
            self.client.post(reverse("accounts:privacy"), {"minutes": "0"})
        with patch("accounts.privacy.timezone.now", return_value=now + timedelta(seconds=62)):
            self.assertEqual(self.client.post(reverse("accounts:touch"), payload).headers["X-Idle-Timeout"], "0")
            self.assertNotEqual(self.client.get("/").context["list_options"], old_revision)
