import csv
import re
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core import mail
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from totp.models import OneTimeLink, Team, TOTPEntry
from totp.utils import encrypt_str


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend", REDIS_URL="")
class ShareRecipientTests(TestCase):
    email = "oncall-recipient@example.com"

    @classmethod
    def setUpTestData(cls):
        users = get_user_model().objects
        cls.sender = users.create_user(username="link_sender")
        cls.recipient = users.create_user(username="designated_recipient")
        cls.entry = TOTPEntry.objects.create(
            user=cls.sender, name="Private billing account", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        cls.create_url = reverse("totp:one_time_create", args=[cls.entry.pk])

    def setUp(self):
        self.client.force_login(self.sender)
        self.visitor = Client()

    def _create(self, audience="email", recipient=email, max_views=2):
        response = self.client.post(self.create_url, {
            "audience": audience, "recipient": recipient, "duration": 15, "max_views": max_views,
        })
        self.assertEqual(response.status_code, 200)
        data = response.json()
        link = OneTimeLink.objects.get(pk=data["id"])
        self.assertEqual(link.audience, audience)
        return link, data["path"]

    def _assert_gate(self, response):
        self.assertEqual(response.status_code, 200)
        self.assertIn("no-store", response["Cache-Control"])
        for value in (self.entry.name, self.email, 'id="oneTimeCode"', "当前验证码"):
            self.assertNotContains(response, value)

    def _send(self, path):
        self._assert_gate(self.visitor.get(path))
        response = self.visitor.post(path, {"action": "send"})
        self.assertIn(response.status_code, (200, 302))
        self.assertEqual(len(mail.outbox), 1)
        message = mail.outbox[0]
        self.assertEqual(message.to, [self.email])
        self.assertNotIn(self.entry.name, message.body)
        self.assertNotIn(path, message.body)
        matches = re.findall(r"(?<!\d)\d{8}(?!\d)", message.body)
        self.assertEqual(len(matches), 1)
        return matches[0]

    def _verify(self, path, code):
        response = self.visitor.post(path, {"action": "verify", "code": code})
        self.assertRedirects(response, path, fetch_redirect_response=False)

    def test_invalid_audience_or_recipient_creates_nothing(self):
        get_user_model().objects.create_user(username="disabled_recipient", is_active=False)
        for audience, recipient in (
            ("unexpected", self.email), ("user", ""), ("user", "missing_user"),
            ("user", "disabled_recipient"), ("email", ""), ("email", "bad address"),
        ):
            with self.subTest(audience=audience, recipient=recipient):
                response = self.client.post(self.create_url, {"audience": audience, "recipient": recipient})
                self.assertEqual(response.status_code, 400)
        self.assertFalse(OneTimeLink.objects.exists())

    def test_user_link_requires_matching_account_and_rechecks_quota(self):
        link, path = self._create("user", self.recipient.username, max_views=1)
        self.assertEqual(link.recipient_user, self.recipient)
        self.assertFalse(link.recipient_email)
        self._assert_gate(self.visitor.get(path))
        self._assert_gate(self.client.get(path))
        link.refresh_from_db()
        self.assertEqual(link.view_count, 0)
        self.assertIsNone(link.first_viewed_at)
        self.visitor.force_login(self.recipient)
        self.assertContains(self.visitor.get(path), self.entry.name)
        self.assertEqual(self.visitor.get(path).status_code, 410)
        link.refresh_from_db()
        self.assertEqual(link.view_count, 1)

    def test_email_challenge_and_grant_are_scoped_to_link_and_browser(self):
        link, path = self._create()
        self.assertEqual(link.recipient_email, self.email)
        self.assertIsNone(link.recipient_user)
        other_link, other_path = self._create()
        code = self._send(path)
        other = Client()
        self._assert_gate(other.post(path, {"action": "verify", "code": code}))
        self._assert_gate(self.visitor.post(other_path, {"action": "verify", "code": code}))
        self._assert_gate(self.visitor.post(path, {"action": "verify", "code": "not-a-code"}))
        self._verify(path, code)
        self._assert_gate(other.get(path))
        self._assert_gate(self.visitor.get(other_path))
        for record in (link, other_link):
            record.refresh_from_db()
            self.assertEqual(record.view_count, 0)
        self.assertContains(self.visitor.get(path), "当前验证码")
        self.assertContains(self.visitor.get(path), self.entry.name)
        self.assertEqual(self.visitor.get(path).status_code, 410)
        link.refresh_from_db()
        self.assertEqual(link.view_count, 2)

    def test_email_send_throttled_and_csrf_required(self):
        link, path = self._create()
        self.assertEqual(Client(enforce_csrf_checks=True).post(path, {"action": "send"}).status_code, 403)
        self._send(path)
        self.visitor.post(path, {"action": "send"})
        self.assertEqual(len(mail.outbox), 1)
        link.refresh_from_db()
        self.assertEqual(link.view_count, 0)

    def test_failed_resend_preserves_the_previous_form_and_code(self):
        _, path = self._create()
        code = self._send(path)
        with patch("totp.recipients.database_retry_after", return_value=0), patch(
            "totp.recipients.send_message", return_value=False,
        ):
            failed = self.visitor.post(path, {"action": "send"})
        self.assertContains(failed, "重新发送失败")
        self.assertContains(failed, 'name="code"')
        self._verify(path, code)
        self.assertContains(self.visitor.get(path), self.entry.name)

    def test_throttled_verification_preserves_view_quota(self):
        link, path = self._create()
        code = self._send(path)
        with patch("totp.recipients.database_retry_after", return_value=30):
            self._assert_gate(self.visitor.post(path, {"action": "verify", "code": code}))
        self._assert_gate(self.visitor.get(path))
        link.refresh_from_db()
        self.assertEqual(link.view_count, 0)

    def test_share_picker_indicates_unavailable_mail_delivery(self):
        with patch("totp.views.mail_available", return_value=False):
            result = self.client.get(reverse("totp:list"))
        self.assertContains(result, '<option value="email" disabled>指定邮箱验证（邮件服务未启用）</option>', html=True)
        self.assertContains(result, '<option value="user">指定本站用户</option>', html=True)

    def test_mail_unavailable_does_not_downgrade_to_anyone(self):
        link, path = self._create()
        with patch("totp.recipients.mail_available", return_value=False):
            result = self.client.post(self.create_url, {"audience": "email", "recipient": self.email})
            self.assertEqual(result.status_code, 400)
            self._assert_gate(self.visitor.post(path, {"action": "send"}))
        self._assert_gate(self.visitor.get(path))
        self.assertEqual(OneTimeLink.objects.count(), 1)
        self.assertFalse(mail.outbox)
        link.refresh_from_db()
        self.assertEqual(link.view_count, 0)

    def test_email_code_expires_before_link_and_cannot_grant_access(self):
        link, path = self._create()
        code = self._send(path)
        later = timezone.now() + timedelta(minutes=5, seconds=1)
        with patch("django.utils.timezone.now", return_value=later), patch("time.time", return_value=later.timestamp()):
            self._assert_gate(self.visitor.post(path, {"action": "verify", "code": code}))
            self._assert_gate(self.visitor.get(path))
        link.refresh_from_db()
        self.assertEqual(link.view_count, 0)

    def test_email_approval_expires_and_revocation_keeps_precedence(self):
        link, path = self._create()
        self._verify(path, self._send(path))
        self.assertContains(self.visitor.get(path), self.entry.name)
        later = timezone.now() + timedelta(minutes=5, seconds=1)
        with patch("django.utils.timezone.now", return_value=later), patch("time.time", return_value=later.timestamp()):
            self._assert_gate(self.visitor.get(path))
        OneTimeLink.objects.filter(pk=link.pk).update(revoked_at=timezone.now())
        self.assertEqual(self.visitor.get(path).status_code, 410)
        self.assertEqual(self.visitor.post(path, {"action": "send"}).status_code, 410)
        self.assertEqual(len(mail.outbox), 1)
        link.refresh_from_db()
        self.assertEqual(link.view_count, 1)

    def test_expired_link_does_not_send_or_consume_quota(self):
        link, path = self._create()
        OneTimeLink.objects.filter(pk=link.pk).update(expires_at=timezone.now())
        self.assertEqual(self.visitor.get(path).status_code, 410)
        self.assertEqual(self.visitor.post(path, {"action": "send"}).status_code, 410)
        self.assertFalse(mail.outbox)
        link.refresh_from_db()
        self.assertEqual(link.view_count, 0)

    def test_old_clients_create_unrestricted_links(self):
        data = self.client.post(self.create_url, {"duration": 5, "max_views": 1}).json()
        self.assertEqual(OneTimeLink.objects.get(pk=data["id"]).audience, "anyone")
        self.assertContains(self.visitor.get(data["path"]), self.entry.name)

    def test_deleted_user_link_leaves_audit_but_does_not_count_as_active(self):
        link, path = self._create("user", self.recipient.username)
        self.recipient.delete()
        link.refresh_from_db()
        self.assertFalse(link.is_active)
        self.assertFalse(OneTimeLink.active.exists())
        self.assertEqual(self.visitor.get(path).status_code, 410)
        audit = reverse("totp:one_time_audit")
        self.assertContains(self.client.get(audit, {"status": "revoked"}), "账号已删除")
        self.assertEqual(self.client.get(audit).context["active_count"], 0)
        self.assertEqual(self.client.get(audit, {"status": "active"}).context["total_count"], 0)
        self.assertEqual(self.client.get(audit, {"status": "used"}).context["total_count"], 0)

    def test_audit_and_export_match_recipient_and_mask_email(self):
        named, _ = self._create("user", self.recipient.username)
        email, _ = self._create()
        for team in (None, Team.objects.create(owner=self.sender, name="研发")):
            if team:
                team.memberships.create(user=self.sender, role="owner")
                self.entry.team = team
                self.entry.save()
                audit = reverse("totp:one_time_team_audit", args=[team.pk])
                export = reverse("totp:one_time_team_audit_export", args=[team.pk])
            else:
                audit = reverse("totp:one_time_audit")
                export = reverse("totp:one_time_audit_export")
            params = {"q": self.recipient.username}
            page = self.client.get(audit, params)
            self.assertEqual(page.context["total_count"], 1)
            self.assertContains(page, named.recipient_label)
            self.assertNotContains(page, email.recipient_label)
            filtered = b"".join(self.client.get(export, params).streaming_content).decode()
            rows = list(csv.DictReader(filtered.splitlines()))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["recipient_label"], named.recipient_label)
            self.assertEqual(rows[0]["audience"], "user")
            all_rows = b"".join(self.client.get(export).streaming_content).decode()
            self.assertIn(email.recipient_label, all_rows)
            self.assertNotIn(self.email, all_rows)

    def test_leaving_revokes_team_links_addressed_to_departing_user_only(self):
        personal, _ = self._create("user", self.recipient.username)
        team = Team.objects.create(owner=self.sender, name="研发")
        team.memberships.create(user=self.sender, role="owner")
        membership = team.memberships.create(user=self.recipient, role="admin")
        external = get_user_model().objects.create_user(username="external")
        team_entry = TOTPEntry.objects.create(
            user=self.sender, team=team, name="团队账号", secret_encrypted=self.entry.secret_encrypted,
        )
        self.create_url = reverse("totp:one_time_create", args=[team_entry.pk])
        named, named_path = self._create("user", self.recipient.username)
        email, _ = self._create()
        outside, outside_path = self._create("user", external.username)
        args = [team.pk, membership.pk]
        self.client.post(reverse("totp:team_member_role", args=args), {"role": "member"})
        self.assertEqual(OneTimeLink.active.count(), 4)
        self.client.post(reverse("totp:team_remove_member", args=args))
        self.assertEqual(set(OneTimeLink.active.all()), {personal, email, outside})
        named.refresh_from_db()
        self.assertIsNotNone(named.revoked_at)
        self.assertEqual(team.audits.get(action="member_removed").metadata["revoked_links"], 1)
        team.memberships.create(user=self.recipient)
        self.visitor.force_login(self.recipient)
        self.assertEqual(self.visitor.get(named_path).status_code, 410)
        self.visitor.force_login(external)
        self.assertContains(self.visitor.get(outside_path), team_entry.name)
