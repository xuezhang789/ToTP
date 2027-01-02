from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from totp.entry_reads import asset_rows, token_rows
from totp.models import OneTimeLink, Team, TeamAsset, TeamMemberGroup, TOTPEntry
from totp.utils import encrypt_str


class GroupAccessTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model().objects
        cls.owner = users.create_user("lead")
        cls.team = Team.objects.create(name="Ops", owner=cls.owner)
        cls.lead = cls.team.memberships.create(user=cls.owner, role="owner")
        cls.reader = cls.team.memberships.create(user=users.create_user("reader"))
        cls.second = cls.team.memberships.create(user=users.create_user("second"))
        cls.foreign = Team.objects.create(name="Other", owner=cls.owner)
        cls.outside = cls.foreign.memberships.create(user=cls.reader.user)
        cls.asset = cls.team.assets.create(name="Cloud", access="selected")
        cls.hidden = cls.team.assets.create(name="Managers", access="managers")
        cls.entry = TOTPEntry.objects.create(
            user=cls.owner, team=cls.team, asset=cls.asset, name="Mail",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        cls.url = reverse("totp:team_groups", args=[cls.team.pk])
        cls.edit = reverse("totp:team_asset_entry_edit", args=[cls.team.pk, cls.asset.pk, cls.entry.pk])

    def setUp(self):
        self.client.force_login(self.owner)

    def preview(self, *, url=None, status=200, **params):
        url = url or self.url
        data = {
            "action": "preview", "name": "运维组", "members": [self.reader.pk, self.second.pk],
            "usable_assets": [self.asset.pk], "revision": self.client.get(url).context["revision"], **params,
        }
        response = self.client.post(url, data)
        self.assertEqual(response.status_code, status)
        if status == 200:
            data["action"] = "delete" if data["action"] == "preview_delete" else "save"
            data["preview"] = response.context["preview"]
            return data

    def assert_access(self, allowed):
        self.assertEqual(self.entry.user_can_view(self.reader.user), allowed)
        self.assertEqual(bool(asset_rows(self.reader.user, self.team.pk)), allowed)
        self.assertEqual(bool(list(token_rows(self.reader.user, "team", self.team.pk, [self.entry.pk]))), allowed)

    def test_preview_grants_and_revoke_are_applied_across_cached_queries_and_links(self):
        link = OneTimeLink.objects.create(
            created_by=self.owner, entry=self.entry, token_hash="temp", expires_at=timezone.now() + timedelta(minutes=10),
        )
        data = self.preview()
        self.assert_access(False)
        self.assertTrue(OneTimeLink.active.filter(pk=link.pk).exists())
        self.assertRedirects(self.client.post(self.url, data), self.url)
        self.assert_access(True)
        self.assertFalse(OneTimeLink.active.filter(pk=link.pk).exists())
        group = self.team.member_groups.get()
        self.assertTrue(self.entry.user_can_view(self.second.user))
        report = self.client.get(reverse("totp:member_access", args=[self.team.pk, self.reader.pk]))
        self.assertContains(report, "成员组 · 运维组")
        url = self.url + "?group=" + str(group.pk)
        self.assertRedirects(self.client.post(url, self.preview(url=url, members=[self.second.pk])), self.url)
        self.assert_access(False)
        self.assertTrue(self.entry.user_can_view(self.second.user))
        self.asset.viewers.add(self.reader)
        self.assertRedirects(self.client.post(url, self.preview(url=url, action="preview_delete")), self.url)
        self.assertFalse(TeamMemberGroup.objects.exists())
        self.assert_access(True)
        self.assertFalse(self.entry.user_can_view(self.second.user))
        self.assertEqual(self.team.audits.filter(action="asset_access").count(), 3)

    def test_edit_inheritance_does_not_grant_management_and_rejoin_is_clean(self):
        self.client.post(self.url, self.preview(editable_assets=[self.asset.pk]))
        self.client.force_login(self.reader.user)
        self.assertEqual(self.client.get(self.url).status_code, 404)
        self.assertEqual(self.client.get(self.edit).status_code, 200)
        self.assertEqual(self.client.post(self.edit, {"version": self.entry.updated_at.isoformat(), "service": "Mail"}).status_code, 302)
        self.entry.refresh_from_db()
        self.assertEqual(self.entry.service, "Mail")
        self.assertFalse(self.entry.user_can_manage(self.reader.user))
        self.reader.delete()
        self.team.memberships.create(user=self.reader.user)
        self.assert_access(False)

    def test_rejects_changed_scope_and_resubmission(self):
        self.preview(members=[self.outside.pk], status=400)
        self.preview(usable_assets=[self.hidden.pk], status=400)
        data = self.preview()
        self.assertEqual(self.client.post(self.url, {**data, "members": [self.lead.pk]}).status_code, 409)
        self.asset.save()
        self.assertEqual(self.client.post(self.url, data).status_code, 409)
        self.assert_access(False)
        self.assertFalse(TeamMemberGroup.objects.exists())

    def test_member_and_group_must_belong_to_same_team(self):
        stray = self.team.member_groups.create(name="invalid")
        stray.members.add(self.outside)
        stray.editable_assets.add(self.asset)
        self.assert_access(False)
        self.assertFalse(self.asset.can_edit_details(self.reader))
        extra = self.foreign.member_groups.create(name="outside")
        extra.members.add(self.outside)
        extra.usable_assets.add(self.asset)
        self.assert_access(False)

    def test_managers_only_clears_old_delegations(self):
        self.client.post(self.url, self.preview(editable_assets=[self.asset.pk]))
        self.assert_access(True)
        url = reverse("totp:team_asset_edit", args=[self.team.pk, self.asset.pk])
        self.assertContains(self.client.get(url), "使用及编辑 · 运维组")
        for scope in ("managers", "selected"):
            self.client.post(url, {"name": self.asset.name, "access": scope, "revision": self.client.get(url).context["revision"]})
            self.assert_access(False)
        self.assertFalse(TeamAsset.objects.delegated_editable(self.reader).exists())

    def test_existing_grants_visible_on_membership_preview_and_stale_delete_preserves_editor(self):
        self.client.post(self.url, self.preview())
        group = self.team.member_groups.get()
        url = self.url + "?group=" + str(group.pk)
        revision = self.client.get(url).context["revision"]
        res = self.client.post(url, {
            "action": "preview", "revision": revision, "name": group.name,
            "members": self.reader.pk, "usable_assets": self.asset.pk,
        })
        self.assertContains(res, "涉及资产 · Cloud")
        stale = self.client.post(url, {"action": "delete", "revision": revision, "preview": "expired"})
        self.assertEqual(stale.status_code, 409)
        self.assertCountEqual(stale.context["selected"]["members"], [self.reader.pk, self.second.pk])

    def test_manager_role_change_requires_fresh_preview(self):
        preview = self.preview()
        self.lead.role = "admin"
        self.lead.save()
        self.assertEqual(self.client.post(self.url, preview).status_code, 409)
        self.assertFalse(self.team.member_groups.exists())

    def test_deleted_member_or_changed_asset_permission_cannot_apply_old_preview(self):
        self.client.post(self.url, self.preview())
        group = self.team.member_groups.get()
        url = self.url + "?group=" + str(group.pk)
        old = self.preview(url=url, members=[self.reader.pk])
        self.second.delete()
        self.assertEqual(self.client.post(url, old).status_code, 409)
        self.assertCountEqual(group.members.all(), [self.reader])
        old = self.preview(url=url, members=[], usable_assets=[])
        self.asset.access = "managers"
        self.asset.save()
        self.assertEqual(self.client.post(url, old).status_code, 409)
        self.assertCountEqual(group.members.all(), [self.reader])
