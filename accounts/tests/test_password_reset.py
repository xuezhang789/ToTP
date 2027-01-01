import re
from datetime import datetime, timedelta
from smtplib import SMTPRecipientsRefused
from unittest.mock import patch
from urllib.parse import quote, urlsplit

from django.contrib.auth import get_user_model
from django.contrib.auth.tokens import default_token_generator
from django.core import mail
from django.core.cache import cache
from django.test import Client, TestCase, override_settings
from django.urls import resolve, reverse

from accounts.forms import PasswordSetForm, PasswordUpdateForm
from accounts.tests.captcha_helpers import VerifiedClient


class PasswordResetTests(TestCase):
    client_class = VerifiedClient

    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        self.user = get_user_model().objects.create_user(
            username="alex", email="alex@example.com", password="OldPass99!"
        )
        self.start = reverse("accounts:password_reset")
        self.sent = reverse("accounts:password_reset_done")
        self.new = {"new_password1": "Updated-Pass97", "new_password2": "Updated-Pass97"}

    def request_link(self):
        response = self.client.post(self.start, {"email": "Alex@example.com"})
        self.assertRedirects(response, self.sent)
        self.assertEqual(mail.outbox[-1].to, [self.user.email])
        self.assertIn("totp.pro", mail.outbox[-1].subject)
        self.assertIn("totp.pro", mail.outbox[-1].body)
        return urlsplit(re.search(r"https?://\S+", mail.outbox[-1].body).group())

    def test_reset_steps_preserve_return_page_without_adding_it_to_mail(self):
        target = reverse("totp:list", query={"space": "team:7", "q": "工作 + 邮箱"})
        start = reverse("accounts:password_reset", query={"next": target})
        back = f'{reverse("accounts:login")}?next={quote(target)}'
        self.assertContains(self.client.get(start), f'href="{back}"')
        self.assertContains(self.client.post(start, {"email": "invalid"}), f'href="{back}"')
        sent = self.client.post(start, {"email": self.user.email}, follow=True)
        self.assertRedirects(sent, reverse("accounts:password_reset_done", query={"next": target}))
        self.assertContains(sent, f'href="{self.start}?next={quote(target)}"')
        self.assertContains(sent, f'href="{back}"')
        link = urlsplit(re.search(r"https?://\S+", mail.outbox[-1].body).group())
        self.assertEqual(link.query, "")
        self.assertEqual(resolve(link.path).view_name, "accounts:password_reset_confirm")

    def test_reset_does_not_propagate_private_or_retired_destinations(self):
        for path in (self.start, self.sent):
            for target in ("/auth/profile/", "/s/private-value/", "https://example.org/"):
                with self.subTest(path=path, target=target):
                    response = self.client.get(path, {"next": target})
                    self.assertFalse(response.context["next"])
                    self.assertNotContains(response, "?next=" + quote(target))

    def test_reset_single_use_password_validation_and_session_invalidation(self):
        other_device = Client()
        other_device.force_login(self.user)
        link = self.request_link()
        self.assertEqual(len(link.path.strip("/").split("/")), 2)
        first = self.client.get(link.path)
        self.assertIn("no-store", first["Cache-Control"])
        self.assertIn(first["Referrer-Policy"], {"strict-origin", "no-referrer"})
        self.assertIn("set-password", first.url)
        self.assertNotIn(resolve(link.path).kwargs["token"], first.url)
        weak = self.client.post(first.url, {"new_password1": "weak", "new_password2": "weak"})
        self.assertContains(weak, "密码长度至少")
        self.assertNotContains(weak, 'value="weak"')
        mismatch = self.client.post(first.url, {**self.new, "new_password2": "SomethingElse55"})
        self.assertTrue(mismatch.context["form"].errors)
        success = self.client.post(first.url, self.new, follow=True)
        self.assertContains(success, "密码已重置")
        self.assertContains(success, "原恢复码已失效")
        self.assertContains(success, "已登记的通行密钥和 Google 绑定不变")
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertEqual(other_device.get(reverse("accounts:profile")).status_code, 302)
        self.assertContains(self.client.get(link.path), "重置链接已失效")
        self.assertContains(self.client.get(first.url), "重置链接已失效")
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(self.new["new_password1"]))
        self.assertFalse(self.user.check_password("OldPass99!"))

    def test_overlapping_reset_requests_only_first_save_wins(self):
        other = Client()
        link = self.request_link()
        form_url = self.client.get(link.path).url
        self.assertEqual(other.get(link.path).url, form_url)
        validate = PasswordSetForm.is_valid

        def finish_other_device(form):
            valid = validate(form)
            # 两端同时通过链接校验，让另一端在当前请求写入前完成重置。
            with patch.object(PasswordSetForm, "is_valid", validate):
                self.assertEqual(other.post(form_url, self.new).status_code, 302)
            return valid

        with patch.object(PasswordSetForm, "is_valid", finish_other_device):
            response = self.client.post(form_url, {"new_password1": "LaterPass88!", "new_password2": "LaterPass88!"})
        self.assertContains(response, "重置链接已失效")
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(self.new["new_password1"]))

    def test_reset_in_signed_in_browser_also_ends_current_session(self):
        self.client.force_login(self.user)
        link = self.request_link()
        url = self.client.get(link.path).url
        response = self.client.post(url, self.new, follow=True)
        self.assertContains(response, "密码已重置")
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertEqual(self.client.get(reverse("accounts:profile")).status_code, 302)

    def test_pending_profile_change_cannot_overwrite_completed_reset(self):
        device = Client()
        device.force_login(self.user)
        url = self.client.get(self.request_link().path).url
        validate = PasswordUpdateForm.is_valid

        def reset_before_save(form):
            valid = validate(form)
            self.assertEqual(self.client.post(url, self.new).status_code, 302)
            return valid

        with patch.object(PasswordUpdateForm, "is_valid", reset_before_save):
            response = device.post(reverse("accounts:profile"), {
                "password_submit": "1", "old_password": "OldPass99!",
                "new_password1": "AnotherPass99!", "new_password2": "AnotherPass99!",
            }, follow=True)
        self.assertContains(response, "此设备的登录已失效")
        self.assertNotIn("_auth_user_id", device.session)
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(self.new["new_password1"]))

    def test_same_response_inactive_unknown_and_no_password(self):
        get_user_model().objects.create_user(username="google", email="google@example.com")
        get_user_model().objects.create_user(username="inactive", email="disabled@example.com",
                                             password="Example123!", is_active=False)
        get_user_model().objects.create(username="oldgoogle", email="legacy@example.com", password="")
        for email in ["google@example.com", "unknown@example.com", "disabled@example.com", "legacy@example.com"]:
            self.assertRedirects(self.client.post(self.start, {"email": email}), self.sent)
        self.assertFalse(mail.outbox)
        self.assertContains(self.client.post(self.start, {"email": "wrong"}), "请输入有效的邮箱地址")

    def test_expired_or_disabled_link(self):
        link = self.request_link()
        with patch.object(default_token_generator, "_now", return_value=datetime.now() + timedelta(minutes=31)):
            self.assertContains(self.client.get(link.path), "重置链接已失效")
        self.user.is_active = False
        self.user.save(update_fields=["is_active"])
        self.assertContains(self.client.get(link.path), "重置链接已失效")

    def test_rate_limits(self):
        for _ in range(4):
            self.request_link()
        self.assertEqual(len(mail.outbox), 3)
        for _ in range(6):
            self.client.post(self.start, {"email": "missing@example.com"})
        self.assertEqual(self.client.post(self.start, {"email": self.user.email}).status_code, 429)

    @override_settings(EMAIL_HOST="", EMAIL_BACKEND="django.core.mail.backends.smtp.EmailBackend")
    def test_unconfigured_email_does_not_claim_success(self):
        response = self.client.post(self.start, {"email": self.user.email})
        self.assertContains(response, "尚未启用邮件服务")
        self.assertNotContains(response, "请查收邮件")

    def test_delivery_failure_keeps_response_private_and_redacts_smtp_details(self):
        failure = SMTPRecipientsRefused({self.user.email: (550, b"private-response")})
        with patch("project.mail.send_mail", side_effect=failure), self.assertLogs("project.mail") as logs:
            response = self.client.post(self.start, {"email": self.user.email})
        self.assertRedirects(response, self.sent)
        self.assertRedirects(self.client.post(self.start, {"email": "unknown@example.com"}), self.sent)
        self.assertNotIn(self.user.email, str(logs.output))
        self.assertNotIn("private-response", str(logs.output))
        self.assertFalse(mail.outbox)

    @override_settings(DJANGO_ENV="production", PASSWORD_RESET_DOMAIN="auth.example.org")
    def test_production_mail_uses_fixed_https_origin(self):
        link = self.request_link()
        self.assertEqual((link.scheme, link.netloc), ("https", "auth.example.org"))

    def test_csrf_required(self):
        browser = Client(enforce_csrf_checks=True)
        self.assertEqual(browser.post(self.start, {"email": self.user.email}).status_code, 403)
        self.assertFalse(mail.outbox)
