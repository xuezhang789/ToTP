from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from accounts.models import AuthAudit, RecoveryCode
from accounts.tests.captcha_helpers import VerifiedClient


class RecoveryTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("recovery", password="StrongPassword123!")
        self.client.force_login(self.user)
        self.manage = reverse("accounts:recovery")
        self.login = reverse("accounts:recovery_login")

    def issue(self):
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()
        nonce = self.client.get(self.manage).context["nonce"]
        result = self.client.post(self.manage, {"action": "generate", "nonce": nonce})
        self.assertContains(result, "请立即保存")
        self.assertEqual(len(result.context["codes"]), 8)
        return result.context["codes"][0]

    def test_issuance_and_single_use(self):
        self.assertEqual(self.client.post(self.manage, {"action": "generate"}).status_code, 400)
        code = self.issue()
        self.assertNotContains(self.client.get(self.manage), code)
        self.assertFalse(RecoveryCode.objects.filter(digest=code).exists())
        data = {"username": self.user.username, "code": code}
        client = VerifiedClient()
        self.assertEqual(client.post(self.login, data).status_code, 302)
        self.assertNotIn("reauth_at", client.session)
        self.assertTrue(AuthAudit.objects.filter(user=self.user, method="recovery", status="success").exists())
        self.assertEqual(VerifiedClient().post(self.login, data).status_code, 400)
        self.assertEqual(self.user.recovery_codes.count(), 7)

    def test_passkeys_show_only_the_remaining_recovery_count(self):
        code = self.issue()
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()
        url = reverse("accounts:passkeys")
        response = self.client.get(url)
        self.assertContains(response, "可用 8 枚")
        self.assertNotContains(response, code)
        self.assertEqual(VerifiedClient().post(self.login, {"username": self.user.username, "code": code}).status_code, 302)
        self.assertContains(self.client.get(url), "可用 7 枚")
        self.assertContains(self.client.get(self.manage), "剩余 7 枚")

    def test_rotation_and_password_change_invalidate_old_codes(self):
        first = self.issue()
        second = self.issue()
        client = VerifiedClient()
        self.assertEqual(client.post(self.login, {"username": self.user.username, "code": first}).status_code, 400)
        self.user.set_password("AnotherRandomPassword123!")
        self.user.save()
        self.assertEqual(client.post(self.login, {"username": self.user.username, "code": second}).status_code, 400)

    def test_recovery_preserves_destination_after_login_or_error(self):
        destination = reverse("accounts:devices")
        code = self.issue()
        client = VerifiedClient()
        response = client.get(reverse("accounts:login"), {"next": destination})
        self.assertContains(response, self.login + "?next=" + destination)
        page = client.get(self.login, {"next": destination})
        self.assertContains(page, f'name="next" value="{destination}"')
        data = {"username": self.user.username, "next": destination}
        invalid = client.post(self.login, {**data, "code": "mistyped-recovery-code"})
        self.assertEqual(invalid.context["next"], destination)
        self.assertContains(invalid, f'name="username" value="{self.user.username}"', status_code=400)
        self.assertNotContains(invalid, "mistyped-recovery-code", status_code=400)
        self.assertRedirects(client.post(self.login, {**data, "code": code}), destination)
        self.assertNotIn("reauth_at", client.session)

    def test_recovery_fallback_and_expired_form(self):
        code = self.issue()
        invalid = self.client.post(self.manage, {"action": "revoke"})
        self.assertContains(invalid, "确认身份后管理", status_code=400)
        self.assertEqual(invalid.context["remaining"], 8)
        client = VerifiedClient()
        data = {"username": self.user.username, "code": code, "next": self.login}
        self.assertRedirects(client.post(self.login, data), reverse("accounts:profile"))

    def test_return_to_login_keeps_explicit_profile_destination_only(self):
        client = VerifiedClient()
        login = reverse("accounts:login")
        profile = reverse("accounts:profile")

        def back_link(url):
            return f'<a href="{url}"><i class="bi bi-arrow-left" aria-hidden="true"></i>返回登录</a>'

        self.assertContains(client.get(self.login), back_link(login), html=True)
        expected = back_link(f"{login}?next={profile}")
        self.assertContains(client.get(self.login, {"next": profile}), expected, html=True)
        failed = client.post(self.login, {"username": self.user.username, "next": profile, "code": "invalid"})
        self.assertContains(failed, expected, status_code=400, html=True)
