import hashlib
import json
from datetime import timedelta
from smtplib import SMTPAuthenticationError
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core import mail
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from totp.models import OneTimeLink, Team, TeamAudit, TeamMembership, TOTPEntry
from totp.utils import encrypt_str


class TeamOneTimeAdminAuditTests(TestCase):
    def setUp(self):
        User = get_user_model()
        self.owner = User.objects.create_user("owner2", password="testpass", email="owner2@example.com")
        self.admin = User.objects.create_user("admin2", password="testpass", email="admin2@example.com")
        self.member = User.objects.create_user("member2", password="testpass", email="member2@example.com")
        self.team = Team.objects.create(owner=self.owner, name="Beta Team")
        TeamMembership.objects.create(team=self.team, user=self.owner, role=TeamMembership.Role.OWNER)
        TeamMembership.objects.create(team=self.team, user=self.admin, role=TeamMembership.Role.ADMIN)
        TeamMembership.objects.create(team=self.team, user=self.member, role=TeamMembership.Role.MEMBER)
        self.entry = TOTPEntry.objects.create(
            user=self.owner,
            team=self.team,
            name="PagerDuty",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )

    def _create_link(self, created_by, token_seed, **kwargs):
        now = timezone.now()
        return OneTimeLink.objects.create(
            entry=self.entry,
            created_by=created_by,
            token_hash=hashlib.sha256(token_seed.encode()).hexdigest(),
            expires_at=now + timedelta(minutes=10),
            max_views=3,
            **kwargs,
        )

    def _reauth(self):
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()

    def _remind(self, *links):
        self.client.force_login(self.owner)
        self._reauth()
        return self.client.post(
            reverse("totp:one_time_team_batch_remind", args=[self.team.id]),
            {"ids": [link.pk for link in links]}, content_type="application/json",
        )

    @override_settings(EMAIL_HOST="", EMAIL_BACKEND="django.core.mail.backends.smtp.EmailBackend")
    def test_disabled_smtp_hides_action_and_never_attempts_delivery(self):
        link = self._create_link(self.admin, "disabled")
        with patch("totp.views_sharing.get_connection") as connect:
            self.assertEqual(self._remind(link).status_code, 503)
            connect.assert_not_called()
        page = self.client.get(reverse("totp:one_time_team_audit", args=[self.team.id]))
        self.assertNotContains(page, "batchRemindBtn")
        self.assertFalse(TeamAudit.objects.exists())

    def test_smtp_connection_failure_does_not_claim_delivery(self):
        link = self._create_link(self.admin, "unavailable")
        for exc in [TimeoutError(), SMTPAuthenticationError(535, b"private-response")]:
            with patch("totp.views_sharing.get_connection", side_effect=exc), self.assertLogs("totp.views_sharing") as logs:
                response = self._remind(link)
            self.assertEqual(response.status_code, 503)
            self.assertFalse(response.json()["ok"])
            self.assertEqual(response.json()["failed_users"], 1)
            self.assertNotIn("private-response", str(logs.output))
            self.assertNotContains(response, "private-response", status_code=503)
        self.assertFalse(TeamAudit.objects.exists())

    def test_partial_delivery_logs_only_accepted_recipient(self):
        links = [self._create_link(u, u.username) for u in (self.admin, self.owner)]
        with patch("project.mail.send_mail", side_effect=[0, 1]) as send, self.assertLogs("project.mail"):
            result = self._remind(*links).json()
        self.assertTrue(result["ok"])
        self.assertEqual((result["reminded_users"], result["reminded_links"], result["failed_users"]), (1, 1, 1))
        self.assertEqual(TeamAudit.objects.get().target_user.email, send.call_args_list[1].args[3][0])

    def test_ignores_former_member_and_deleted_entry(self):
        link = self._create_link(self.admin, "former")
        self.team.memberships.filter(user=self.admin).delete()
        self.assertEqual(self._remind(link).status_code, 400)
        link = self._create_link(self.owner, "deleted")
        self.entry.is_deleted = True
        self.entry.save(update_fields=["is_deleted"])
        self.assertEqual(self._remind(link).status_code, 400)
        self.assertFalse(mail.outbox)
        self.assertFalse(TeamAudit.objects.exists())

    @override_settings(DJANGO_ENV="production", PASSWORD_RESET_DOMAIN="totp.pro")
    def test_grouped_notification_has_private_audit_url_without_notes(self):
        links = [self._create_link(self.admin, seed, note="private-note") for seed in ("first", "second")]
        self.team.memberships.filter(user=self.admin).update(role=TeamMembership.Role.MEMBER)
        result = self._remind(*links).json()
        self.assertEqual((result["reminded_users"], result["reminded_links"]), (1, 2))
        self.assertEqual(len(mail.outbox), 1)
        body = mail.outbox[0].body
        self.assertNotIn("private-note", body)
        self.assertNotIn(self.entry.secret_encrypted, body)
        self.assertNotIn("/totp/link/", body)
        path = reverse("totp:one_time_audit") + f"?space=team&team={self.team.pk}"
        self.assertIn("https://totp.pro" + path, body)
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(path), "PagerDuty")

    def test_team_audit_requires_manage_role(self):
        self.client.force_login(self.member)
        res = self.client.get(reverse("totp:one_time_team_audit", args=[self.team.id]))
        self.assertEqual(res.status_code, 404)

    def test_team_audit_can_filter_by_creator(self):
        self._create_link(self.owner, "t-owner")
        self._create_link(self.admin, "t-admin")
        self.client.force_login(self.owner)
        res_all = self.client.get(reverse("totp:one_time_team_audit", args=[self.team.id]))
        self.assertEqual(res_all.status_code, 200)
        content = res_all.content.decode("utf-8")
        self.assertIn("owner2", content)
        self.assertIn("admin2", content)

        res_owner = self.client.get(
            reverse("totp:one_time_team_audit", args=[self.team.id]) + f"?creator={self.owner.id}"
        )
        content_owner = res_owner.content.decode("utf-8")
        self.assertIn("创建人：owner2", content_owner)
        self.assertNotIn("创建人：admin2", content_owner)
        self.assertNotIn("\n                        admin2\n                    </td>", content_owner)

    def test_team_batch_remind_sends_emails_and_logs_audit(self):
        link1 = self._create_link(self.owner, "remind-1", note="rotate")
        link2 = self._create_link(self.admin, "remind-2")
        self.client.force_login(self.owner)
        self._reauth()
        url = reverse("totp:one_time_team_batch_remind", args=[self.team.id])
        res = self.client.post(
            url,
            data=json.dumps({"ids": [link1.id, link2.id]}),
            content_type="application/json",
        )
        self.assertEqual(res.status_code, 200)
        payload = res.json()
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["reminded_users"], 2)
        self.assertEqual(payload["reminded_links"], 2)
        self.assertEqual(payload["skipped_no_email"], 0)
        self.assertEqual(len(mail.outbox), 2)
        self.assertTrue(all(message.subject.startswith("[totp.pro]") for message in mail.outbox))
        all_bodies = "\n".join(m.body for m in mail.outbox)
        self.assertIn("PagerDuty", all_bodies)
        self.assertIn(str(link1.id), all_bodies)
        self.assertIn(str(link2.id), all_bodies)
        self.assertTrue(
            TeamAudit.objects.filter(team=self.team, action=TeamAudit.Action.LINKS_REVOKE_REMINDER_SENT).exists()
        )
