from django.contrib.auth import get_user_model
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from totp.models import Team, TeamAudit


class TeamQueryPerformanceTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model().objects
        cls.owner = users.create_user("lead", email="lead@example.org")
        cls.member = users.create_user("reader")
        cls.team = Team.objects.create(owner=cls.owner, name="Directory")
        cls.team.memberships.create(user=cls.owner, role="owner")
        cls.membership = cls.team.memberships.create(user=cls.member)

    def test_audit_reuses_totals_and_limits_filter_options_to_team_history(self):
        self.client.force_login(self.owner)
        departed = get_user_model().objects.create_user("alumni")
        other = Team.objects.create(owner=self.member, name="Other")
        TeamAudit.objects.create(team=other, actor=self.member, target_user=self.owner, action="team_created")
        TeamAudit.objects.bulk_create([
            TeamAudit(team=self.team, actor=self.owner, target_user=departed, action="member_removed")
            for _ in range(31)
        ])
        TeamAudit.objects.create(team=self.team, actor=None, action="team_created")
        url = reverse("totp:team_audit", args=[self.team.pk])
        for risk, total in (("", 32), ("high", 31)):
            with self.subTest(risk=risk), CaptureQueriesContext(connection) as ctx:
                response = self.client.get(url, {"risk": risk, "page": 2})
            self.assertEqual(response.context["filtered_count"], total)
            self.assertEqual(len(response.context["records"]), total - 30)
            self.assertEqual(response.context["actor_options"], {str(self.owner.pk): "lead（lead@example.org）"})
            self.assertEqual(response.context["target_options"], {str(departed.pk): "alumni"})
            reads = [q["sql"] for q in ctx if TeamAudit._meta.db_table in q["sql"]]
            self.assertEqual(sum("COUNT(" in sql for sql in reads), 1)
            self.assertFalse(any("SELECT DISTINCT" in sql for sql in reads))
        selected = self.client.get(url, {"actor": self.owner.pk, "target": departed.pk})
        self.assertEqual(selected.context["filtered_count"], 31)
        self.assertContains(selected, "目标：alumni")
        self.assertContains(selected, "操作人：lead（lead@example.org）")

    def test_non_manager_directory_skips_member_emails(self):
        self.client.force_login(self.member)
        response = self.client.get(reverse("totp:team_home", args=[self.team.pk]))
        self.assertIn("email", response.context["page_obj"][0].user.get_deferred_fields())
        self.assertNotContains(response, self.owner.email)
