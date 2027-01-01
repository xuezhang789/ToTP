from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.db import connection
from django.test import RequestFactory, TestCase
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from totp import views
from totp.models import Team, TeamAsset, TeamAudit, TeamMembership, TOTPEntry


class TeamQueryPerformanceTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model().objects
        cls.owner = users.create_user("lead", email="lead@example.org")
        cls.member = users.create_user("reader")
        cls.team = Team.objects.create(owner=cls.owner, name="Directory")
        cls.team.memberships.create(user=cls.owner, role="owner")
        cls.membership = cls.team.memberships.create(user=cls.member)
        cls.asset = TeamAsset.objects.create(team=cls.team, name="Build", access="selected")
        cls.entry = TOTPEntry.objects.create(user=cls.owner, team=cls.team, asset=cls.asset, name="Portal")
        cls.edit_url = reverse("totp:team_asset_entry_edit", args=[cls.team.pk, cls.asset.pk, cls.entry.pk])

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

    def test_asset_sync_checks_visibility_without_materializing_entry_models(self):
        self.client.force_login(self.member)
        self.asset.viewers.add(self.membership)
        TOTPEntry.objects.create(user=self.owner, team=self.team, name="Available")
        hidden = TeamAsset.objects.create(team=self.team, name="Private", access="managers")
        TOTPEntry.objects.create(user=self.owner, team=self.team, asset=hidden, name="Hidden")
        personal = TOTPEntry.objects.create(user=self.owner, name="Shared")
        personal.shared_teams.add(self.team)
        directory = self.client.get(reverse("totp:team_assets", args=[self.team.pk]))
        self.assertEqual(directory.context["asset_summary"]["entry_total"], 2)
        url = reverse("totp:team_asset_detail", args=[self.team.pk, self.asset.pk])
        page = self.client.get(url)
        self.assertEqual(page.context["detail_summary"], {"entry_total": 1, "unassigned_total": 1})
        headers = {
            "HTTP_X_REQUESTED_WITH": "asset-sync", "HTTP_X_TEAM_VIEWER": str(self.member.pk),
            "HTTP_X_ASSET_REVISION": page.context["revision"],
        }
        with patch.object(TOTPEntry, "from_db", side_effect=AssertionError("不应实例化密钥对象")):
            self.assertEqual(self.client.get(url, **headers).status_code, 204)
        self.asset.editors.add(self.membership)
        changed = self.client.get(url, **headers)
        self.assertContains(changed, "编辑资料 Portal")
        self.asset.editors.clear()
        self.asset.viewers.clear()
        self.assertEqual(self.client.get(url, **headers).status_code, 410)

    def test_asset_page_limits_both_lists_and_keeps_full_delete_revision(self):
        self.client.force_login(self.owner)
        TOTPEntry.objects.bulk_create([
            TOTPEntry(user=self.owner, team=self.team, asset=asset, name=f"{label}-{i:03}")
            for label, asset in (("Linked", self.asset), ("Available", None))
            for i in range(205)
        ])
        url = reverse("totp:team_asset_detail", args=[self.team.pk, self.asset.pk])
        first = self.client.get(url)
        self.assertEqual(first.context["detail_summary"], {"entry_total": 206, "unassigned_total": 205})
        self.assertEqual(len(first.context["entries"]), 200)
        self.assertEqual(len(first.context["unassigned_entries"]), 200)
        self.assertNotContains(first, "Linked-204")
        revision = first.context["asset"].delete_revision
        last = self.client.get(url, {"assigned_page": "2", "available_page": "20"})
        self.assertEqual(len(last.context["entries"]), 6)
        self.assertEqual(len(last.context["unassigned_entries"]), 5)
        self.assertEqual(last.context["asset"].delete_revision, revision)
        filtered = self.client.get(url, {"q": "204"})
        self.assertContains(filtered, "Linked-204")
        self.assertContains(filtered, "Available-204")
        self.assertEqual(filtered.context["asset"].delete_revision, revision)
        self.assertEqual(filtered.context["detail_summary"], first.context["detail_summary"])
        headers = {
            "HTTP_X_REQUESTED_WITH": "asset-sync", "HTTP_X_TEAM_VIEWER": str(self.owner.pk),
            "HTTP_X_ASSET_REVISION": first.context["revision"],
        }
        self.assertEqual(self.client.get(url, **headers).status_code, 204)
        TOTPEntry.objects.create(user=self.owner, team=self.team, name="Zebra")
        self.assertEqual(self.client.get(url, **headers).status_code, 200)

    def test_editor_probe_uses_only_reads_and_skips_details(self):
        self.asset.editors.add(self.membership)
        request = RequestFactory().get(
            self.edit_url, HTTP_X_REQUESTED_WITH="asset-entry-access", HTTP_X_TEAM_VIEWER=str(self.member.pk),
        )
        request.user = self.member
        with CaptureQueriesContext(connection) as ctx:
            response = views.team_asset_entry_edit(request, self.team.pk, self.asset.pk, self.entry.pk)
        self.assertEqual(response.status_code, 204)
        self.assertEqual(len(ctx), 2)
        self.assertTrue(all(q["sql"].startswith("SELECT") for q in ctx))
        self.assertNotIn("secret_encrypted", ctx[1]["sql"])
        self.assertNotIn("notes", ctx[1]["sql"])

    def test_edit_and_probe_recheck_permissions_after_initial_membership_read(self):
        self.client.force_login(self.member)
        headers = {"HTTP_X_REQUESTED_WITH": "asset-entry-access", "HTTP_X_TEAM_VIEWER": str(self.member.pk)}
        self.asset.editors.add(self.membership)
        self.assertContains(self.client.get(self.edit_url), self.entry.name)
        self.asset.editors.clear()
        self.assertEqual(self.client.get(self.edit_url, **headers).status_code, 404)
        stale = TeamMembership.objects.get(pk=self.membership.pk)
        stale.role = "admin"
        with patch("totp.views_assets._get_team_membership", return_value=stale):
            self.assertEqual(self.client.get(self.edit_url).status_code, 404)
            self.assertEqual(self.client.get(self.edit_url, **headers).status_code, 404)
