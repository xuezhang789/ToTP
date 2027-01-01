from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from totp.models import Team, TeamAsset, TOTPEntry


class AssetDestinationTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("team_admin")
        self.team = Team.objects.create(owner=self.user, name="研发")
        self.team.memberships.create(user=self.user, role="owner")
        self.asset = TeamAsset.objects.create(team=self.team, name="服务", access="managers")
        self.client.force_login(self.user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()
        self.secret = "JBSWY3DPEHPK3PXP"
        self.destination = {"asset_id": self.asset.pk, "asset_version": self.asset.updated_at.isoformat()}

    def preview(self):
        return self.client.post(reverse("totp:batch_import_preview"), {
            **self.destination, "space": f"team:{self.team.pk}", "manual_text": self.secret + "|Mail",
        })

    def test_scope_change_invalidates_preview_before_import(self):
        result = self.preview().json()
        self.asset.access = "all"
        self.asset.save()
        response = self.client.post(reverse("totp:batch_import_apply"), {
            "preview_token": result["preview_token"],
        }, content_type="application/json")
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["error"], "invalid_asset")
        self.assertFalse(TOTPEntry.objects.exists())
        self.assertEqual(result["asset_access_label"], "仅拥有者和管理员")

    def test_stale_asset_picker_must_be_reconfirmed_for_both_add_and_preview(self):
        self.asset.access = "all"
        self.asset.save()
        response = self.client.post(reverse("totp:add"), {
            **self.destination, "team_id": self.team.pk, "name": "Mail", "secret": self.secret,
        }, HTTP_X_REQUESTED_WITH="fetch")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["field"], "asset_id")
        self.assertEqual(self.preview().status_code, 400)
        self.assertFalse(TOTPEntry.objects.exists())
        self.destination["asset_version"] = self.asset.updated_at.isoformat()
        self.assertEqual(self.preview().status_code, 200)
