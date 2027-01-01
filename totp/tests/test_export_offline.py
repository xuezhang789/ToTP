from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from totp.models import TOTPEntry
from totp.utils import encrypt_str


class OfflineExportTests(TestCase):
    def setUp(self):
        User = get_user_model()
        self.user = User.objects.create_user(
            username="bob",
            password="StrongPwd123!",
            email="bob@example.com",
        )
        self.url = reverse("totp:export_offline")

    def test_login_required(self):
        res = self.client.get(self.url)
        self.assertEqual(res.status_code, 302)
        self.assertIn(reverse("accounts:login"), res.url)

    def test_export_html_contains_entries(self):
        self.client.force_login(self.user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()
        entry = TOTPEntry.objects.create(
            user=self.user,
            name="GitLab",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "text/html; charset=utf-8")
        disposition = response["Content-Disposition"]
        self.assertIn("totp-offline", disposition)
        content = response.content.decode("utf-8")
        self.assertIn("GitLab", content)
        self.assertIn("<title>离线验证码包 · totp.pro</title>", content)
        self.assertIn('href="data:image/svg+xml,', content)
        self.assertIn('class="app-wordmark"', content)
        self.assertContains(
            response,
            '<a class="footer-home" href="http://testserver/" target="_blank" rel="noopener noreferrer">返回首页</a>',
            html=True,
        )
        self.assertTrue(entry.audits.filter(action="offline_exported").exists())

    def test_offline_export_skips_undecryptable_entries(self):
        self.client.force_login(self.user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()
        valid_entry = TOTPEntry.objects.create(
            user=self.user,
            name="GitLab",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        TOTPEntry.objects.create(
            user=self.user,
            name="Broken",
            secret_encrypted="not-a-valid-token",
        )

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["X-Exported-Entries"], "1")
        self.assertEqual(response["X-Export-Skipped-Unavailable"], "1")
        content = response.content.decode("utf-8")
        self.assertIn("已跳过 1 条无法解密的密钥", content)
        self.assertIn("GitLab", content)
        self.assertNotIn("Broken", content)
        self.assertTrue(valid_entry.audits.filter(action="offline_exported").exists())

    def test_export_with_no_entries_redirects(self):
        self.client.force_login(self.user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()
        response = self.client.get(self.url, follow=True)
        self.assertEqual(response.resolver_match.view_name, "totp:list")
        messages = list(response.context["messages"])
        self.assertTrue(any("无法生成离线包" in str(m) for m in messages))
