from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from totp.models import Team, TeamAsset, TeamMembership, TOTPEntry
from totp.utils import encrypt_str


class TeamAssetTests(TestCase):
    def setUp(self):
        User = get_user_model()
        self.owner = User.objects.create_user("asset_owner", password="testpass", email="owner@example.com")
        self.admin = User.objects.create_user("asset_admin", password="testpass", email="admin@example.com")
        self.member = User.objects.create_user("asset_member", password="testpass", email="member@example.com")
        self.team = Team.objects.create(owner=self.owner, name="Assets Team")
        TeamMembership.objects.create(team=self.team, user=self.owner, role=TeamMembership.Role.OWNER)
        TeamMembership.objects.create(team=self.team, user=self.admin, role=TeamMembership.Role.ADMIN)
        TeamMembership.objects.create(team=self.team, user=self.member, role=TeamMembership.Role.MEMBER)
        self.entry = TOTPEntry.objects.create(
            user=self.owner,
            team=self.team,
            name="AWS Root",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )

    def test_member_can_view_assets(self):
        asset = TeamAsset.objects.create(team=self.team, name="AWS", description="cloud")
        self.client.force_login(self.member)
        res = self.client.get(reverse("totp:team_assets", args=[self.team.id]))
        self.assertEqual(res.status_code, 200)
        self.assertContains(res, "资产目录")
        self.assertContains(res, asset.name)

        res2 = self.client.get(reverse("totp:team_asset_detail", args=[self.team.id, asset.id]))
        self.assertEqual(res2.status_code, 200)
        self.assertContains(res2, asset.name)
        self.assertContains(res2, "asset-entry-list")

    def test_asset_search_counts_each_key_once_with_multiple_owners_and_watchers(self):
        asset = TeamAsset.objects.create(team=self.team, name="AWS")
        asset.owners.add(self.owner, self.admin)
        asset.watchers.add(self.admin, self.member)
        self.entry.asset = asset
        self.entry.save(update_fields=["asset"])
        self.client.force_login(self.member)
        for keyword in ("AWS", self.owner.username, self.member.username):
            response = self.client.get(reverse("totp:team_assets", args=[self.team.id]), {"q": keyword})
            self.assertEqual(response.context["assets"][0].entry_count, 1)
        self.assertNotContains(self.client.get(reverse("dashboard"), {"space": "personal"}), self.entry.name)
        self.assertNotContains(self.client.get(reverse("dashboard"), {"q": "AWS"}), self.entry.name)
        self.assertContains(self.client.get(reverse("dashboard"), {"space": "teams", "q": "AWS"}), self.entry.name)
        team_page = self.client.get(reverse("dashboard"), {"space": f"team:{self.team.id}"})
        self.assertContains(team_page, self.entry.name)
        self.assertContains(team_page, 'class="token-category">AWS')

    def test_member_cannot_create_asset(self):
        self.client.force_login(self.member)
        res = self.client.get(reverse("totp:team_asset_create", args=[self.team.id]))
        self.assertEqual(res.status_code, 404)

    def test_admin_can_create_and_assign_entries(self):
        self.client.force_login(self.admin)
        create_url = reverse("totp:team_asset_create", args=[self.team.id])
        res = self.client.post(
            create_url,
            {
                "name": "PagerDuty",
                "description": "oncall",
                "owners": [str(self.admin.id)],
                "watchers": [str(self.owner.id)],
            },
        )
        self.assertEqual(res.status_code, 302)
        asset = TeamAsset.objects.get(team=self.team, name="PagerDuty")
        self.assertTrue(asset.owners.filter(id=self.admin.id).exists())
        self.assertTrue(asset.watchers.filter(id=self.owner.id).exists())

        assign_url = reverse("totp:team_asset_assign_entries", args=[self.team.id, asset.id])
        res2 = self.client.post(assign_url, {"entry_ids": [str(self.entry.id)]})
        self.assertEqual(res2.status_code, 302)
        self.entry.refresh_from_db()
        self.assertEqual(self.entry.asset_id, asset.id)

    def test_admin_cannot_create_duplicate_asset_name(self):
        TeamAsset.objects.create(team=self.team, name="PagerDuty", description="")
        self.client.force_login(self.admin)
        create_url = reverse("totp:team_asset_create", args=[self.team.id])
        res = self.client.post(
            create_url,
            {
                "name": "PagerDuty",
                "description": "duplicate",
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertContains(res, "已存在同名资产", status_code=400)
        self.assertEqual(
            TeamAsset.objects.filter(team=self.team, name="PagerDuty").count(),
            1,
        )

    def test_team_list_can_filter_by_asset(self):
        asset = TeamAsset.objects.create(team=self.team, name="AWS", description="")
        self.entry.asset = asset
        self.entry.save(update_fields=["asset", "updated_at"])
        self.client.force_login(self.member)
        url = reverse("totp:list") + f"?space=team:{self.team.id}&asset={asset.id}"
        res = self.client.get(url)
        self.assertEqual(res.status_code, 200)
        self.assertContains(res, "AWS")
        self.assertContains(res, self.entry.name)

        url2 = reverse("totp:list") + f"?space=team:{self.team.id}&asset=0"
        res2 = self.client.get(url2)
        self.assertEqual(res2.status_code, 200)
        self.assertNotContains(res2, self.entry.name)

    def test_update_asset_endpoint(self):
        asset = TeamAsset.objects.create(team=self.team, name="GitHub", description="")
        self.client.force_login(self.admin)
        url = reverse("totp:update_asset", args=[self.entry.id])
        res = self.client.post(url, {"asset_id": str(asset.id)})
        self.assertEqual(res.status_code, 200)
        self.entry.refresh_from_db()
        self.assertEqual(self.entry.asset_id, asset.id)
        before = self.entry.updated_at
        self.client.post(url, {"asset_id": str(asset.id), "previous": str(asset.id)})
        self.entry.refresh_from_db()
        self.assertEqual(self.entry.updated_at, before)
        self.assertEqual(self.team.audits.filter(action="asset_changed").count(), 1)

    def test_batch_skips_only_stale_selections_after_assignment_round_trip(self):
        self.client.force_login(self.owner)
        asset = TeamAsset.objects.create(team=self.team, name="Ops")
        args = [self.team.pk, asset.pk]
        assign = reverse("totp:team_asset_assign_entries", args=args)
        other = TOTPEntry.objects.create(
            user=self.owner, team=self.team, name="Git", secret_encrypted=self.entry.secret_encrypted,
        )
        data = {
            "entry_ids": [self.entry.pk, other.pk], "asset_version": asset.updated_at.isoformat(),
            f"version_{self.entry.pk}": self.entry.updated_at.isoformat(),
            f"version_{other.pk}": other.updated_at.isoformat(),
        }
        self.client.post(assign, {"entry_ids": [self.entry.pk]})
        self.client.post(reverse("totp:team_asset_remove_entries", args=args), {"entry_ids": [self.entry.pk]})
        self.client.force_login(self.admin)
        response = self.client.post(assign, data, HTTP_X_REQUESTED_WITH="fetch", HTTP_X_TEAM_VIEWER=str(self.admin.pk))
        self.assertIn("已跳过", response.json()["message"])
        self.entry.refresh_from_db()
        self.assertIsNone(self.entry.asset_id)
        self.assertEqual(self.team.audits.get(actor=self.admin).metadata["entry_ids"], [other.pk])
        self.assertEqual(other.audits.get().actor, self.admin)
        single = self.client.post(reverse("totp:update_asset", args=[self.entry.pk]), {
            "asset_id": asset.pk, "previous": "", "version": data[f"version_{self.entry.pk}"],
        })
        self.assertEqual(single.status_code, 409)

    def test_detail_sync_rechecks_identity_role_and_assignment(self):
        asset = TeamAsset.objects.create(team=self.team, name="Ops")
        detail = reverse("totp:team_asset_detail", args=[self.team.pk, asset.pk])
        self.client.force_login(self.admin)
        headers = {
            "HTTP_X_REQUESTED_WITH": "asset-sync", "HTTP_X_TEAM_VIEWER": str(self.admin.pk),
            "HTTP_X_ASSET_REVISION": self.client.get(detail).context["revision"],
        }
        self.assertEqual(self.client.get(detail, **headers).status_code, 204)
        self.entry.asset = asset
        self.entry.save()
        result = self.client.get(detail, **headers)
        self.assertContains(result, 'id="asset-remove"')
        self.assertNotContains(result, self.entry.secret_encrypted)
        headers["HTTP_X_ASSET_REVISION"] = result.context["revision"]
        self.team.memberships.filter(user=self.admin).update(role="member")
        self.assertNotContains(self.client.get(detail, **headers), 'name="entry_ids"')
        self.client.force_login(self.owner)
        self.assertEqual(self.client.get(detail, **headers).status_code, 404)

    def test_add_rejects_inconsistent_destination(self):
        self.client.force_login(self.admin)
        for target, team_id in (("team", ""), ("personal", str(self.team.id))):
            response = self.client.post(reverse("totp:add"), {
                "target_space": target, "team_id": team_id, "name": "Wrong destination",
                "secret": "JBSWY3DPEHPK3PXP",
            }, HTTP_X_REQUESTED_WITH="fetch")
            self.assertEqual(response.status_code, 400)
        self.assertFalse(TOTPEntry.objects.filter(name="Wrong destination").exists())

    def test_add_entry_can_set_asset(self):
        asset = TeamAsset.objects.create(team=self.team, name="Infra", description="")
        self.client.force_login(self.admin)
        url = reverse("totp:add")
        res = self.client.post(
            url,
            {
                "name": "GitLab",
                "team_id": str(self.team.id),
                "asset_id": str(asset.id),
                "group_id": "",
                "secret": "JBSWY3DPEHPK3PXP",
            },
        )
        self.assertEqual(res.status_code, 302)
        entry = TOTPEntry.objects.get(team=self.team, name="GitLab")
        self.assertEqual(entry.asset_id, asset.id)

    def test_removing_member_cleans_asset_roles(self):
        asset = TeamAsset.objects.create(team=self.team, name="PagerDuty", description="")
        asset.owners.add(self.member)
        asset.watchers.add(self.member)
        member_membership = TeamMembership.objects.get(team=self.team, user=self.member)

        self.client.force_login(self.owner)
        url = reverse("totp:team_remove_member", args=[self.team.id, member_membership.id])
        res = self.client.post(url)

        self.assertEqual(res.status_code, 302)
        asset.refresh_from_db()
        self.assertFalse(asset.owners.filter(id=self.member.id).exists())
        self.assertFalse(asset.watchers.filter(id=self.member.id).exists())

    def test_stale_assignment_cannot_move_an_already_assigned_entry(self):
        current = TeamAsset.objects.create(team=self.team, name="Current")
        other = TeamAsset.objects.create(team=self.team, name="Other")
        self.entry.asset = current
        self.entry.save()
        self.client.force_login(self.admin)
        url = reverse("totp:team_asset_assign_entries", args=[self.team.id, other.id])
        self.client.post(url, {"entry_ids": [self.entry.pk]})
        self.entry.refresh_from_db()
        self.assertEqual(self.entry.asset_id, current.pk)
        response = self.client.post(reverse("totp:update_asset", args=[self.entry.pk]), {
            "asset_id": other.pk, "previous": "",
        })
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.client.post(reverse("totp:update_asset", args=[self.entry.pk]), {
            "asset_id": "9" * 30,
        }).status_code, 400)

    def test_old_editor_cannot_overwrite_new_owner_or_name(self):
        asset = TeamAsset.objects.create(team=self.team, name="Before")
        edit = reverse("totp:team_asset_edit", args=[self.team.pk, asset.pk])
        self.client.force_login(self.admin)
        revision = self.client.get(edit).context["revision"]
        self.client.force_login(self.owner)
        self.client.post(edit, {"name": "Current", "owners": [self.member.pk], "revision": revision})
        self.client.force_login(self.admin)
        response = self.client.post(edit, {"name": "My draft", "revision": revision})
        self.assertContains(response, "My draft", status_code=409)
        self.assertContains(response, "载入最新版本", status_code=409)
        asset.refresh_from_db()
        self.assertEqual(asset.name, "Current")
        self.assertEqual(list(asset.owners.all()), [self.member])
        self.assertEqual(self.team.audits.get(action="asset_updated").actor, self.owner)

    def test_assignment_audit_only_tracks_real_changes_and_stale_delete_is_blocked(self):
        asset = TeamAsset.objects.create(team=self.team, name="Ops")
        args = [self.team.pk, asset.pk]
        detail = reverse("totp:team_asset_detail", args=args)
        delete = reverse("totp:team_asset_delete", args=args)
        assign = reverse("totp:team_asset_assign_entries", args=args)
        self.client.force_login(self.owner)
        old = self.client.get(detail).context["asset"].delete_revision
        self.client.force_login(self.admin)
        other = TOTPEntry.objects.create(user=self.admin, name="Private", secret_encrypted=self.entry.secret_encrypted)
        for _ in range(2):
            self.client.post(assign, {"entry_ids": [self.entry.pk, other.pk]})
        self.assertEqual(self.team.audits.get(action="asset_changed").metadata["entry_ids"], [self.entry.pk])
        self.assertEqual(self.entry.audits.get(action="asset_changed").actor, self.admin)
        self.assertFalse(other.audits.exists())
        self.client.force_login(self.owner)
        self.client.post(delete, {"revision": old})
        self.entry.refresh_from_db()
        self.assertEqual(self.entry.asset, asset)
        revision = self.client.get(detail).context["asset"].delete_revision
        self.client.post(delete, {"revision": revision})
        self.entry.refresh_from_db()
        self.assertIsNone(self.entry.asset_id)
        self.assertEqual(self.entry.audits.filter(action="asset_changed").count(), 2)
        self.assertEqual(self.team.audits.get(action="asset_deleted").metadata["unassigned"], 1)
