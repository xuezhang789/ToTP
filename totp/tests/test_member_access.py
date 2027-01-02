from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from totp.models import OneTimeLink, Team, TeamAsset, TeamAudit, TeamMembership, TOTPEntry


class MemberAccessTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model().objects
        cls.owner = users.create_user("lead")
        cls.team = Team.objects.create(name="Ops", owner=cls.owner)
        cls.lead = cls.team.memberships.create(user=cls.owner, role="owner")
        cls.reader = cls.team.memberships.create(user=users.create_user("Alex"))
        cls.next = cls.team.memberships.create(user=users.create_user("Sam"))
        cls.other = Team.objects.create(name="Elsewhere", owner=cls.owner)
        cls.outside = cls.other.memberships.create(user=cls.next.user)
        cls.asset = cls.team.assets.create(name="Cloud", access="selected")
        cls.asset.editors.add(cls.reader)
        cls.asset.owners.add(cls.reader.user)
        cls.hidden = cls.team.assets.create(name="Managers", access="managers")
        cls.entry = TOTPEntry.objects.create(user=cls.owner, team=cls.team, asset=cls.asset, name="mail")
        cls.url = reverse("totp:member_access", args=[cls.team.pk, cls.reader.pk])
        cls.remove = reverse("totp:team_remove_member", args=[cls.team.pk, cls.reader.pk])

    def setUp(self):
        self.client.force_login(self.owner)

    def test_report_includes_sources_links_and_only_this_team(self):
        self.team.assets.create(name="Shared")
        self.other.assets.create(name="Other Asset", access="all").owners.add(self.reader.user)
        for audience in ["email", "user"]:
            OneTimeLink.objects.create(
                created_by=self.owner, entry=self.entry, audience=audience, token_hash=audience,
                recipient_user=self.reader.user if audience == "user" else None,
                expires_at=timezone.now() + timedelta(minutes=5),
            )
        response = self.client.get(self.url)
        self.assertContains(response, "单独授权")
        self.assertContains(response, "使用及编辑")
        self.assertContains(response, "全员可用")
        self.assertContains(response, "1 条团队邮箱链接")
        self.assertEqual(response.context["links"]["revoked"], 1)
        self.assertNotContains(response, "Managers")
        self.assertNotContains(response, "Other Asset")
        self.assertIn("no-store", response.headers["Cache-Control"])
        self.client.force_login(self.reader.user)
        self.assertEqual(self.client.get(self.url).status_code, 404)

    def test_removal_transfers_label_without_adding_access(self):
        self.asset.owners.add(self.owner)
        response = self.client.post(self.remove, {
            "previous_role": "member", "successor": self.next.pk,
            "handoff_version": self.client.get(self.url).context["handoff_version"],
        })
        self.assertEqual(response.status_code, 302)
        self.assertFalse(TeamMembership.objects.filter(pk=self.reader.pk).exists())
        self.assertCountEqual(self.asset.owners.all(), [self.owner, self.next.user])
        self.assertFalse(TeamAsset.objects.visible_to(self.next.user).exists())
        event = self.team.audits.get(action=TeamAudit.Action.MEMBER_REMOVED)
        self.assertEqual(event.metadata["transferred_assets"], [self.asset.pk])

    def test_changed_responsibilities_or_foreign_successor_cancel_removal(self):
        data = {"handoff_version": self.client.get(self.url).context["handoff_version"]}
        for successor_id in (self.reader.pk, self.outside.pk, "abc"):
            self.assertRedirects(self.client.post(self.remove, {**data, "successor": successor_id}), self.url)
        self.hidden.owners.add(self.reader.user)
        self.assertRedirects(self.client.post(self.remove, {**data, "successor": self.next.pk}), self.url)
        self.assertCountEqual(self.asset.owners.all(), [self.reader.user])
        self.assertTrue(TeamMembership.objects.filter(pk=self.reader.pk).exists())

    def test_another_admin_changing_departure_impact_requires_review(self):
        version = self.client.get(self.url).context["handoff_version"]
        link = OneTimeLink.objects.create(
            entry=self.entry, audience="user", recipient_user=self.reader.user, created_by=self.owner,
            token_hash="new", expires_at=timezone.now() + timedelta(minutes=10),
        )
        response = self.client.post(self.remove, {"handoff_version": version, "successor": self.next.pk})
        self.assertRedirects(response, self.url)
        self.assertTrue(OneTimeLink.active.filter(pk=link.pk).exists())
        self.assertCountEqual(self.asset.owners.all(), [self.reader.user])
