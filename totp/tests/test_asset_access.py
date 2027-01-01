from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from totp.models import OneTimeLink, Team, TeamAsset, TeamAudit, TeamMembership, TOTPEntry
from totp.utils import encrypt_str


class AssetAccessTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        user = get_user_model().objects.create_user
        cls.owner, cls.member, cls.other = user("owner"), user("member"), user("other")
        cls.team = Team.objects.create(owner=cls.owner, name="研发")
        cls.team.memberships.create(user=cls.owner, role="owner")
        cls.membership = cls.team.memberships.create(user=cls.member)
        cls.other_membership = cls.team.memberships.create(user=cls.other)
        cls.asset = TeamAsset.objects.create(team=cls.team, name="受限项目", access="selected")
        cls.asset.viewers.add(cls.membership)
        cls.entry = TOTPEntry.objects.create(
            user=cls.other, team=cls.team, asset=cls.asset, name="运维入口",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        cls.args = [cls.team.pk, cls.asset.pk]
        cls.edit = reverse("totp:team_asset_edit", args=cls.args)
        cls.detail = reverse("totp:team_asset_detail", args=cls.args)
        cls.edit_entry = reverse("totp:team_asset_entry_edit", args=[*cls.args, cls.entry.pk])
        cls.space = f"team:{cls.team.pk}"

    def test_restricted_visibility_across_views_and_tokens(self):
        self.asset.owners.add(self.other)
        self.asset.watchers.add(self.other)
        self.client.force_login(self.other)
        self.assertFalse(self.entry.user_can_view(self.other))
        self.assertFalse(TOTPEntry.all_objects.for_user(self.other).exists())
        for space in (self.space, "teams", ""):
            tokens = self.client.get(reverse("totp:api_tokens"), {"ids": self.entry.pk, "space": space})
            self.assertEqual(tokens.json()["items"], [])
            page = self.client.get("/", {"space": space, "q": "运维", "asset": self.asset.pk})
            self.assertNotContains(page, self.entry.name)
            self.assertNotContains(page, self.asset.name)
        assets = self.client.get(reverse("totp:team_assets", args=[self.team.pk]))
        self.assertNotContains(assets, self.asset.name)
        self.assertEqual(assets.context["asset_summary"]["entry_total"], 0)
        self.assertEqual(self.client.get(self.detail).status_code, 404)
        self.assertEqual(self.client.post(reverse("totp:preference", args=[self.entry.pk])).status_code, 404)
        self.assertEqual(self.client.get(reverse("accounts:profile")).context["security_summary"]["team_entries"], 0)

    def test_member_can_use_but_not_edit_then_loses_access_immediately(self):
        self.client.force_login(self.member)
        self.assertEqual(self.client.get(self.edit_entry).status_code, 404)
        page = self.client.get("/", {"space": self.space})
        self.assertContains(page, self.entry.name)
        tokens = self.client.get(reverse("totp:api_tokens"), {"space": self.space})
        self.assertEqual(tokens.json()["items"][0]["id"], self.entry.pk)
        self.asset.viewers.clear()
        synced = self.client.get("/", {"space": self.space}, HTTP_X_REQUESTED_WITH="entry-search",
                                 HTTP_X_LIST_REVISION=page.context["list_revision"])
        self.assertNotContains(synced, self.entry.name)
        self.assertEqual(self.client.get(self.detail, HTTP_X_REQUESTED_WITH="asset-sync",
                                         HTTP_X_TEAM_VIEWER=str(self.member.pk)).status_code, 410)
        self.assertFalse(TOTPEntry.objects.team_codes(self.member).exists())

    def test_asset_version_and_access_invalidate_incremental_results(self):
        self.client.force_login(self.member)
        params = {"space": self.space}
        page = self.client.get("/", params)
        self.assertContains(page, f'data-version="{self.asset.updated_at.isoformat()}"')
        headers = {
            "HTTP_X_REQUESTED_WITH": "entry-search",
            "HTTP_X_LIST_REVISION": page.context["list_revision"],
        }
        self.assertEqual(self.client.get("/", params, **headers).status_code, 204)
        # 改变其他字段时名称和可见性不变，但前端提交所需的版本号必须更新。
        TeamAsset.objects.filter(pk=self.asset.pk).update(updated_at=self.asset.updated_at + timedelta(seconds=1))
        changed = self.client.get("/", params, **headers)
        self.assertEqual(changed.status_code, 200)
        self.assertNotEqual(changed.context["list_options"], page.context["list_options"])
        headers["HTTP_X_LIST_REVISION"] = changed.context["list_revision"]
        TeamAsset.objects.filter(pk=self.asset.pk).update(access=TeamAsset.Access.ALL)
        self.assertEqual(self.client.get("/", params, **headers).status_code, 200)

    def test_editor_can_only_change_details(self):
        self.asset.editors.add(self.other_membership)
        self.client.force_login(self.other)
        self.assertContains(self.client.get(self.detail), self.edit_entry)
        self.assertEqual(self.client.post(self.edit_entry, {"version": "old"}).status_code, 409)
        response = self.client.post(self.edit_entry, {
            "service": "GitHub", "name": "rename", "secret": "ignore", "notes": "内部备注",
            "asset_id": "", "version": self.entry.updated_at.isoformat(),
        })
        self.assertRedirects(response, self.detail)
        original = self.entry.secret_encrypted
        self.entry.refresh_from_db()
        self.assertEqual(self.entry.name, "运维入口")
        self.assertEqual(self.entry.service, "GitHub")
        self.assertEqual(self.entry.asset_id, self.asset.pk)
        self.assertEqual(self.entry.secret_encrypted, original)
        audit = self.team.audits.get(action=TeamAudit.Action.DETAILS_UPDATED)
        self.assertNotIn("内部备注", str(audit.metadata))
        for name in ("update_asset", "rename_entry", "one_time_create", "delete"):
            self.assertEqual(self.client.post(reverse("totp:" + name, args=[self.entry.pk])).status_code, 404)
        self.other_membership.delete()
        self.team.memberships.create(user=self.other)
        self.assertEqual(self.client.get(self.edit_entry).status_code, 404)
        self.assertFalse(self.entry.user_can_view(self.other))

    def test_invalid_draft_cannot_take_the_newer_edit_version(self):
        self.client.force_login(self.owner)
        original = self.entry.updated_at.isoformat()
        self.entry.notes = "另一位管理员已保存的资料"
        self.entry.save()
        draft = {"version": original, "notes": "未提交的草稿", "website": "ftp://example.org"}
        response = self.client.post(self.edit_entry, draft)
        self.assertEqual(response.status_code, 409)
        self.assertTrue(response.context["conflict"])
        self.assertEqual(response.context["details"]["notes"], draft["notes"])
        self.assertContains(response, f'name="version" value="{original}"', status_code=409)
        self.assertContains(response, "重新加载", status_code=409)
        draft["website"] = "https://example.org"
        self.assertEqual(self.client.post(self.edit_entry, draft).status_code, 409)
        self.entry.refresh_from_db()
        self.assertEqual(self.entry.notes, "另一位管理员已保存的资料")
        draft["version"] = self.entry.updated_at.isoformat()
        draft["website"] = "ftp://example.org"
        invalid = self.client.post(self.edit_entry, draft)
        self.assertEqual(invalid.status_code, 400)
        self.assertFalse(invalid.context["conflict"])

    def test_policy_changes_revoke_links_and_preserve_existing_editor_on_old_forms(self):
        self.client.force_login(self.owner)
        link = OneTimeLink.objects.create(
            entry=self.entry, created_by=self.owner, token_hash="a" * 64,
            expires_at=timezone.now() + timedelta(minutes=10),
        )
        old = self.client.get(self.edit).context["revision"]
        self.assertRedirects(self.client.post(self.edit, {
            "name": self.asset.name, "access": "selected", "editors": self.other_membership.pk, "revision": old,
        }), self.detail)
        self.assertEqual(self.client.post(self.edit, {"name": self.asset.name, "revision": old}).status_code, 409)
        self.client.post(self.edit, {"name": "可维护的项目"})
        self.asset.refresh_from_db()
        self.assertEqual(self.asset.access, "selected")
        self.assertTrue(self.asset.can_edit_details(self.other_membership))
        self.assertFalse(self.entry.user_can_view(self.member))
        self.assertEqual(self.team.audits.get(action=TeamAudit.Action.ASSET_ACCESS).metadata["revoked_links"], 1)
        link.refresh_from_db()
        self.assertIsNotNone(link.revoked_at)
        self.client.post(self.edit, {"name": self.asset.name, "access": "managers", "editors": self.other_membership.pk})
        self.assertFalse(self.entry.user_can_view(self.other))
        self.assertTrue(self.entry.user_can_view(self.owner))

    def test_foreign_grants_denied_and_deletion_cannot_publish_restricted_entries(self):
        foreign = Team.objects.create(owner=self.other, name="外部")
        membership = TeamMembership.objects.create(user=self.other, team=foreign)
        self.client.force_login(self.owner)
        self.assertEqual(self.client.post(self.edit, {
            "access": "selected", "name": self.asset.name, "editors": membership.pk,
        }).status_code, 400)
        self.asset.editors.add(membership)
        self.assertFalse(self.entry.user_can_view(self.other))
        for deleted in (False, True):
            TOTPEntry.all_objects.update(is_deleted=deleted)
            delete_url = reverse("totp:team_asset_delete", args=self.args)
            detail = self.client.get(self.detail)
            self.assertNotContains(detail, delete_url)
            self.assertContains(detail, "删除受限资产前")
            self.assertNotContains(self.client.get(reverse("totp:team_assets", args=[self.team.pk])), delete_url)
            self.client.post(delete_url)
            self.assertTrue(TeamAsset.objects.filter(pk=self.asset.pk).exists())

    def test_moving_from_restricted_asset_rechecks_access_version_and_revokes_links(self):
        self.client.force_login(self.owner)
        link = OneTimeLink.objects.create(
            entry=self.entry, created_by=self.owner, token_hash="b" * 64,
            expires_at=timezone.now() + timedelta(minutes=10),
        )
        move = reverse("totp:update_asset", args=[self.entry.pk])
        key = f"asset_version_{self.asset.pk}"
        self.assertEqual(self.client.post(move, {"asset_id": "", key: "stale"}).status_code, 409)
        self.assertTrue(OneTimeLink.active.filter(pk=link.pk).exists())
        self.assertFalse(self.entry.user_can_view(self.other))
        self.assertEqual(self.client.post(move, {"asset_id": "", key: self.asset.updated_at.isoformat()}).status_code, 200)
        self.assertFalse(OneTimeLink.active.filter(pk=link.pk).exists())
        self.assertTrue(self.entry.user_can_view(self.other))
        self.assertEqual(self.team.audits.get(action="asset_changed").metadata["revoked_links"], 1)

    def test_options_show_current_scope_and_version_only_to_team_managers(self):
        url = reverse("totp:team_asset_options", args=[self.team.pk])
        self.client.force_login(self.member)
        self.assertEqual(self.client.get(url).status_code, 404)
        self.client.force_login(self.owner)
        expected = {
            "id": self.asset.pk, "name": self.asset.name, "access": "selected",
            "version": self.asset.updated_at.isoformat(), "access_label": self.asset.get_access_display(),
        }
        self.assertEqual(self.client.get(url).json()["assets"], [expected])
        self.client.post(self.edit, {"name": self.asset.name, "access": "managers"})
        current = self.client.get(url).json()["assets"][0]
        self.assertEqual(current["access"], "managers")
        self.assertNotEqual(current["version"], expected["version"])

    def test_promotion_does_not_silently_remove_grants_when_saving_asset(self):
        self.client.force_login(self.owner)
        self.asset.editors.add(self.other_membership)
        for m in (self.membership, self.other_membership):
            self.client.post(reverse("totp:team_member_role", args=[self.team.pk, m.pk]), {"role": "admin"})
        form = self.client.get(self.edit)
        for m in (self.membership, self.other_membership):
            self.assertContains(form, f'<option value="{m.pk}" selected>{m.user.username}（恢复成员身份后生效）')
        draft = form.context["form"]
        self.client.post(self.edit, {
            **draft, "revision": form.context["revision"], "description": "调整说明",
        })
        self.assertFalse(self.team.audits.filter(action=TeamAudit.Action.ASSET_ACCESS).exists())
        for m in (self.membership, self.other_membership):
            self.client.post(reverse("totp:team_member_role", args=[self.team.pk, m.pk]), {"role": "member"})
        self.assertTrue(self.entry.user_can_view(self.member))
        self.assertTrue(self.asset.can_edit_details(self.other_membership))

    def test_bulk_assignment_revokes_only_moved_restricted_links(self):
        self.client.force_login(self.owner)
        unassigned = TOTPEntry.objects.create(
            user=self.owner, name="新账号", team=self.team, secret_encrypted=self.entry.secret_encrypted,
        )
        first, second = [
            OneTimeLink.objects.create(
                entry=entry, created_by=self.owner, token_hash=f"{entry.pk:064d}",
                expires_at=timezone.now() + timedelta(minutes=10),
            ) for entry in (self.entry, unassigned)
        ]
        assign = reverse("totp:team_asset_assign_entries", args=self.args)
        body = {"entry_ids": [unassigned.pk, self.entry.pk]}
        self.client.post(assign, {**body, "asset_version": "outdated"})
        self.assertEqual(OneTimeLink.active.count(), 2)
        self.client.post(assign, body)
        self.assertEqual(set(OneTimeLink.active.all()), {first})
        second.refresh_from_db()
        self.assertIsNotNone(second.revoked_at)
        self.assertEqual(self.team.audits.get(action="asset_changed").metadata["revoked_links"], 1)
