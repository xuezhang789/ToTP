from datetime import timedelta

from django.contrib.auth import get_user_model
from django.contrib.sessions.models import Session
from django.core import mail
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts.devices import _activity
from accounts.models import AuthAudit, LoginDevice, LoginNotice
from accounts.tests.captcha_helpers import VerifiedClient


class DeviceTests(TestCase):
    client_class = VerifiedClient

    def setUp(self):
        self.user = get_user_model().objects.create_user(
            username="devices", email="devices@example.org", password="ExamplePassword!239",
        )
        self.devices = reverse("accounts:devices")
        self.revoke = reverse("accounts:device_revoke")
        self.notices = reverse("accounts:device_notices")
        self.client.force_login(self.user)

    def login(self, client, password="ExamplePassword!239"):
        return client.post(
            reverse("accounts:login"), {"username": self.user.username, "password": password},
            HTTP_USER_AGENT="Mozilla/5.0 (iPhone) Safari/605", REMOTE_ADDR="192.0.2.8",
        )

    def test_session_isolation_and_single_revocation(self):
        phone = VerifiedClient()
        self.assertEqual(self.login(phone).status_code, 302)
        phone_device = LoginDevice.objects.get(session_id=phone.session.session_key)
        stranger = get_user_model().objects.create_user(username="other_user")
        other = Client()
        other.force_login(stranger)
        response = self.client.get(self.devices)
        self.assertContains(response, "iPhone · Safari")
        self.assertContains(response, "192.0.2.8")
        self.assertIn("no-store", response.headers["Cache-Control"])
        self.assertEqual(len(response.context["devices"]), 2)
        for browser in (phone, self.client, other):
            self.assertNotContains(response, browser.session.session_key)
        for browser in (self.client, other):
            target = LoginDevice.objects.get(session_id=browser.session.session_key)
            self.assertEqual(self.client.post(self.revoke, {"device": target.pk}).status_code, 404)
        self.assertEqual(self.client.get(self.revoke).status_code, 405)
        self.assertRedirects(self.client.post(self.revoke, {"device": phone_device.pk}), self.devices)
        self.assertEqual(phone.get(self.devices).status_code, 302)
        self.assertEqual(other.get(self.devices).status_code, 200)
        self.assertEqual(AuthAudit.objects.get(action="logout").metadata["count"], 1)

    def test_revoke_others_and_expired_sessions(self):
        phone = Client()
        phone.force_login(self.user)
        stale = Client()
        stale.force_login(self.user)
        Session.objects.filter(pk=stale.session.session_key).update(expire_date=timezone.now() - timedelta(days=1))
        self.assertEqual(len(self.client.get(self.devices).context["devices"]), 2)
        self.assertRedirects(self.client.post(self.revoke, {"device": "others"}), self.devices)
        self.assertEqual(phone.get(self.devices).status_code, 302)
        self.assertEqual(self.user.login_devices.count(), 1)
        self.client.logout()
        self.assertFalse(self.user.login_devices.exists())
        self.assertEqual(self.client.get(self.devices).status_code, 302)

    def test_password_rotation_does_not_display_stale_session(self):
        phone = Client()
        phone.force_login(self.user)
        response = self.client.post(reverse("accounts:profile"), {
            "password_submit": "1", "old_password": "ExamplePassword!239",
            "new_password1": "Replacement!239", "new_password2": "Replacement!239",
        })
        self.assertEqual(response.status_code, 302)
        devices = self.client.get(self.devices).context["devices"]
        self.assertEqual(len(devices), 1)
        self.assertTrue(devices[0].current)
        self.assertEqual(phone.get(self.devices).status_code, 302)

    def test_history_does_not_include_other_accounts(self):
        phone = VerifiedClient()
        self.login(phone, "WrongPassword")
        other = get_user_model().objects.create_user(username="other_user")
        AuthAudit.objects.create(action="login", user=other, method="password", status="failed", ip_address="192.0.2.33")
        response = self.client.get(self.devices)
        self.assertContains(response, "失败")
        self.assertContains(response, "192.0.2.8")
        self.assertNotContains(response, "192.0.2.33")

    def test_activity_is_throttled_without_extending_session(self):
        device = self.user.login_devices.get()
        old = device.last_active_at
        deadline = device.session.expire_date
        self.client.get(self.devices)
        device.refresh_from_db()
        self.assertEqual(device.last_active_at, old)
        _activity.clear()
        self.client.get(self.devices)
        device.refresh_from_db()
        self.assertGreater(device.last_active_at, old)
        self.assertEqual(device.session.expire_date, deadline)

    def test_background_probes_do_not_report_device_activity(self):
        device = self.user.login_devices.get()
        old = device.last_active_at
        _activity.clear()
        self.client.post(reverse("accounts:touch"), {"viewer": self.user.pk, "check": "1"})
        self.client.get(reverse("totp:api_tokens"), HTTP_X_REQUESTED_WITH="fetch")
        self.client.get(reverse("totp:list"), HTTP_X_REQUESTED_WITH="entry-search")
        self.client.get(reverse("pwa_worker"), HTTP_SEC_FETCH_DEST="serviceworker")
        device.refresh_from_db()
        self.assertEqual(device.last_active_at, old)
        self.client.get(self.devices, HTTP_SEC_FETCH_DEST="empty", HTTP_SEC_FETCH_MODE="navigate")
        device.refresh_from_db()
        self.assertGreater(device.last_active_at, old)

    def test_remote_logout_explained_on_next_login_page(self):
        phone = Client()
        phone.force_login(self.user)
        self.client.post(self.revoke, {"device": "others"})
        response = phone.get(self.devices, follow=True)
        self.assertContains(response, "此设备的登录已失效")
        self.assertTrue(response.context["logged_out"])

    def test_optional_mail_once_per_browser(self):
        self.assertRedirects(self.client.post(self.notices, {"enabled": 1}), self.devices)
        browser = VerifiedClient()
        self.login(browser)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, [self.user.email])
        self.assertNotIn(browser.session.session_key, mail.outbox[0].body)
        browser.post(reverse("accounts:logout"))
        self.login(browser)
        self.assertEqual(len(mail.outbox), 1)
        self.assertRedirects(self.client.post(self.notices, {"enabled": 0}), self.devices)
        self.login(VerifiedClient())
        self.assertEqual(len(mail.outbox), 1)

    @override_settings(EMAIL_HOST="", EMAIL_BACKEND="django.core.mail.backends.smtp.EmailBackend")
    def test_notices_require_mail(self):
        self.client.post(self.notices, {"enabled": 1})
        self.assertFalse(LoginNotice.objects.exists())
