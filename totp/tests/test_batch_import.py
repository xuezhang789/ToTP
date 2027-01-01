import json
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core import signing
from django.db import IntegrityError, connection
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from totp.import_preview_service import (
    IMPORT_PREVIEW_SESSION_KEY,
    IMPORT_PREVIEW_SIGNING_SALT,
)
from totp.models import Group, Team, TeamAsset, TeamMembership, TOTPEntry
from totp.utils import decrypt_str, encrypt_str


class BatchImportTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(
            username="alice", password="password"
        )
        self.client.force_login(self.user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()

    def _preview_manual(self, text: str, space: str | None = None, asset_id: str | None = None):
        url = reverse("totp:batch_import_preview")
        data = {"mode": "manual", "manual_text": text}
        if space:
            data["space"] = space
        if asset_id is not None:
            data["asset_id"] = asset_id
        return self.client.post(url, data, follow=False)

    def _apply_preview_token(self, preview_token: str):
        url = reverse("totp:batch_import_apply")
        return self.client.post(
            url,
            data=json.dumps({"preview_token": preview_token}),
            content_type="application/json",
            follow=False,
        )

    def test_truncation_at_space_matches_preview_duplicate_and_saved_group(self):
        name = "A" * 63
        group = "B" * 39
        secret = "JBSWY3DPEHPK3PXP"
        TOTPEntry.objects.create(user=self.user, name=name, secret_encrypted=encrypt_str(secret))
        data = self._preview_manual(
            f"{secret}|{name} suffix\n{secret}|New|{group} suffix"
        ).json()
        self.assertEqual(data["summary"], {"total": 2, "existing": 1, "new": 1})
        self.assertEqual(data["entries"][0]["name"], name)
        self.assertEqual(data["entries"][1]["group"], group)
        result = self._apply_preview_token(data["preview_token"]).json()
        self.assertEqual((result["created"], result["skipped"]), (1, 1))
        self.assertEqual(TOTPEntry.objects.get(user=self.user, name="New").group.name, group)

    def test_import_otpauth_uri(self):
        secret = "JBSWY3DPEHPK3PXP"
        uri = f"otpauth://totp/Example:alice?secret={secret}"

        preview = self._preview_manual(uri)
        self.assertEqual(preview.status_code, 200)
        payload = preview.json()
        self.assertTrue(payload["ok"])
        self.assertEqual(len(payload["entries"]), 1)
        self.assertTrue(payload["preview_token"])
        self.assertNotIn("secret", payload["entries"][0])
        self.assertNotIn("secret_preview", payload["entries"][0])

        apply_resp = self._apply_preview_token(payload["preview_token"])
        self.assertEqual(apply_resp.status_code, 200)
        self.assertTrue(apply_resp.json()["ok"])

        entry = TOTPEntry.objects.get(user=self.user)
        self.assertEqual(entry.name, "Example:alice")
        self.assertEqual(decrypt_str(entry.secret_encrypted), secret)

    def test_prepare_before_write_lock_and_recheck_concurrent_insert(self):
        secret = "JBSWY3DPEHPK3PXP"
        preview = self._preview_manual(f"{secret}|Mail\n{secret}|Office").json()
        depth = len(connection.atomic_blocks)
        other = encrypt_str("KRUGS4ZANFZSAYJA")

        def prepare(value):
            self.assertEqual(len(connection.atomic_blocks), depth)
            if not TOTPEntry.objects.filter(user=self.user, name="Mail").exists():
                TOTPEntry.objects.create(user=self.user, name="Mail", secret_encrypted=other)
            return encrypt_str(value)

        with patch("totp.views_import_export.encrypt_str", side_effect=prepare) as encrypt:
            response = self._apply_preview_token(preview["preview_token"])
        self.assertEqual(encrypt.call_count, 2)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(TOTPEntry.objects.get(name="Mail").secret_encrypted, other)
        self.assertEqual(decrypt_str(TOTPEntry.objects.get(name="Office").secret_encrypted), secret)

    def test_import_text_with_groups_and_invalid_lines(self):
        existing_secret = "JBSWY3DPEHPK3PXP"
        TOTPEntry.objects.create(
            user=self.user,
            name="Existing",
            group=None,
            secret_encrypted=encrypt_str(existing_secret),
        )

        payload = "\n".join(
            [
                "JBSWY3DPEHPK3PXP|Existing|Team",  # duplicate name, should be skipped
                "JBSWY3DPEHPK3PXQ|New Entry|Team",  # valid new entry
                "INVALIDSECRET123|Bad Entry|Team",  # invalid secret
            ]
        )

        preview = self._preview_manual(payload)
        self.assertEqual(preview.status_code, 200)
        data = preview.json()
        self.assertTrue(data["ok"])
        warnings = data.get("warnings") or []
        # 既提示重复条目，也提示无效密钥
        self.assertTrue(any("重复" in text for text in warnings))
        self.assertTrue(any("无效" in text for text in warnings))

        apply_resp = self._apply_preview_token(data["preview_token"])
        self.assertEqual(apply_resp.status_code, 200)
        self.assertTrue(apply_resp.json()["ok"])

        entries_qs = TOTPEntry.objects.filter(user=self.user)
        self.assertEqual(entries_qs.count(), 2)
        self.assertTrue(entries_qs.filter(name="Existing").exists())
        new_entry = entries_qs.get(name="New Entry")
        self.assertIsNotNone(new_entry.group)
        self.assertEqual(new_entry.group.name, "Team")
        self.assertEqual(decrypt_str(new_entry.secret_encrypted), "JBSWY3DPEHPK3PXQ")

        groups = Group.objects.filter(user=self.user, name="Team")
        self.assertEqual(groups.count(), 1)

    def test_import_into_team_space(self):
        team = Team.objects.create(owner=self.user, name="Dev Team")
        TeamMembership.objects.create(
            team=team, user=self.user, role=TeamMembership.Role.OWNER
        )
        asset = TeamAsset.objects.create(team=team, name="GitHub", description="")
        existing_secret = "JBSWY3DPEHPK3PXP"
        TOTPEntry.objects.create(
            user=self.user,
            team=team,
            name="Existing",
            secret_encrypted=encrypt_str(existing_secret),
        )

        payload = "\n".join(
            [
                "JBSWY3DPEHPK3PXP|Existing|Team",  # duplicate inside team
                "JBSWY3DPEHPK3PXQ|Team Entry|TeamGroup",  # new entry, group ignored
            ]
        )
        space = f"team:{team.id}"

        preview = self._preview_manual(payload, space=space, asset_id=str(asset.id))
        self.assertEqual(preview.status_code, 200)
        data = preview.json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["space"], space)
        self.assertEqual(data.get("asset_id"), str(asset.id))
        warnings = data.get("warnings") or []
        self.assertTrue(any("团队空间不支持分组" in text for text in warnings))

        apply_resp = self._apply_preview_token(data["preview_token"])
        self.assertEqual(apply_resp.status_code, 200)
        apply_data = apply_resp.json()
        self.assertTrue(apply_data["ok"])
        self.assertIn("redirect", apply_data)
        self.assertTrue(apply_data["redirect"].endswith(f"?space=team:{team.id}"))

        team_entries = TOTPEntry.objects.filter(team=team, is_deleted=False)
        self.assertEqual(team_entries.count(), 2)
        created_entry = team_entries.get(name="Team Entry")
        self.assertIsNone(created_entry.group_id)
        self.assertEqual(created_entry.asset_id, asset.id)
        self.assertEqual(decrypt_str(created_entry.secret_encrypted), "JBSWY3DPEHPK3PXQ")

    @override_settings(IMPORT_MAX_ENTRIES=1)
    def test_preview_rejects_batches_that_exceed_entry_limit(self):
        payload = "\n".join(
            [
                "JBSWY3DPEHPK3PXP|Entry One|Team",
                "JBSWY3DPEHPK3PXQ|Entry Two|Team",
            ]
        )

        preview = self._preview_manual(payload)

        self.assertEqual(preview.status_code, 400)
        self.assertIn("单次最多导入 1 条密钥", preview.json()["errors"][0])

    @override_settings(IMPORT_MAX_ENTRIES=1)
    def test_apply_rejects_batches_that_exceed_entry_limit(self):
        preview_id = "preview-limit"
        session = self.client.session
        session[IMPORT_PREVIEW_SESSION_KEY] = {
            preview_id: {
                "user_id": self.user.pk,
                "space": "personal",
                "target_label": "个人空间",
                "asset_id": "",
                "entries": [
                    {
                        "name": "Entry One",
                        "group": "",
                        "secret": "JBSWY3DPEHPK3PXP",
                        "source": "manual",
                    },
                    {
                        "name": "Entry Two",
                        "group": "",
                        "secret": "JBSWY3DPEHPK3PXQ",
                        "source": "manual",
                    },
                ],
                "created_at": int(timezone.now().timestamp()),
            }
        }
        session.save()
        preview_token = signing.dumps(
            {"preview_id": preview_id, "uid": self.user.pk},
            salt=IMPORT_PREVIEW_SIGNING_SALT,
        )
        response = self._apply_preview_token(preview_token)

        self.assertEqual(response.status_code, 400)
        self.assertIn("单次最多导入 1 条密钥", response.json()["error"])
        self.assertFalse(TOTPEntry.objects.filter(user=self.user).exists())

    def test_apply_import_falls_back_when_bulk_insert_hits_integrity_error(self):
        preview = self._preview_manual("JBSWY3DPEHPK3PXP|Race Safe Entry|Ops")
        preview_token = preview.json()["preview_token"]

        with patch.object(
            TOTPEntry.objects,
            "bulk_create",
            side_effect=IntegrityError("simulated race"),
        ):
            response = self._apply_preview_token(preview_token)

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["ok"])

        entry = TOTPEntry.objects.get(user=self.user, name="Race Safe Entry")
        self.assertEqual(entry.group.name, "Ops")
        self.assertEqual(decrypt_str(entry.secret_encrypted), "JBSWY3DPEHPK3PXP")

    def test_apply_rejects_invalid_preview_token(self):
        response = self._apply_preview_token("invalid-preview-token")

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["error"], "preview_expired")

    def test_preview_token_is_consumed_after_successful_apply(self):
        preview = self._preview_manual("JBSWY3DPEHPK3PXP|One Shot Entry|Ops")
        preview_token = preview.json()["preview_token"]

        first = self._apply_preview_token(preview_token)
        second = self._apply_preview_token(preview_token)

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 400)
        self.assertEqual(second.json()["error"], "preview_expired")

    def test_preview_duplicate_deleted_on_other_device_is_not_recreated(self):
        existing = TOTPEntry.objects.create(
            user=self.user, name="Existing", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        preview = self._preview_manual("JBSWY3DPEHPK3PXQ|Existing\nJBSWY3DPEHPK3PXP|New").json()
        self.assertEqual(preview["summary"]["new"], 1)
        self.client.post(reverse("totp:delete", args=[existing.pk]), {"password": "password"})
        self.assertEqual(self._apply_preview_token(preview["preview_token"]).status_code, 200)
        self.assertEqual(list(TOTPEntry.objects.values_list("name", flat=True)), ["New"])
        self.assertTrue(TOTPEntry.all_objects.get(pk=existing.pk).is_deleted)

    def test_unknown_import_target_never_falls_back_to_personal(self):
        response = self._preview_manual("JBSWY3DPEHPK3PXP|Login", space="teams")
        self.assertEqual(response.status_code, 400)
        self.assertNotIn(IMPORT_PREVIEW_SESSION_KEY, self.client.session)

    def test_preview_rejects_deleted_asset_and_personal_target_with_asset(self):
        team = Team.objects.create(owner=self.user, name="Operations")
        TeamMembership.objects.create(team=team, user=self.user, role="owner")
        for space in (f"team:{team.pk}", "personal"):
            response = self._preview_manual("JBSWY3DPEHPK3PXP|Mail", space, "999")
            self.assertEqual(response.status_code, 400)
            self.assertNotIn("preview_token", response.json())
            if space != "personal":
                self.assertEqual(response.json()["error"], "invalid_asset")

    def test_apply_requires_same_team_membership_and_asset_as_preview(self):
        team = Team.objects.create(owner=self.user, name="Operations")
        member = TeamMembership.objects.create(team=team, user=self.user, role="owner")
        asset = TeamAsset.objects.create(team=team, name="Mail")

        def preview():
            return self._preview_manual(
                "JBSWY3DPEHPK3PXP|Account", f"team:{team.pk}", str(asset.pk)
            ).json()["preview_token"]

        token = preview()
        asset.name = "Other"
        asset.save()
        self.assertEqual(self._apply_preview_token(token).status_code, 409)
        self.assertEqual(self._apply_preview_token(token).json()["error"], "preview_expired")

        token = preview()
        team.name = "New team name"
        team.save()
        self.assertEqual(self._apply_preview_token(token).status_code, 409)

        token = preview()
        member.delete()
        member = TeamMembership.objects.create(team=team, user=self.user, role="admin")
        self.assertEqual(self._apply_preview_token(token).status_code, 409)

        token = preview()
        member.role = "member"
        member.save()
        self.assertEqual(self._apply_preview_token(token).status_code, 400)
        self.assertFalse(TOTPEntry.objects.exists())

    def test_import_reports_duplicates_created_after_preview(self):
        token = self._preview_manual("JBSWY3DPEHPK3PXP|Mail\nJBSWY3DPEHPK3PXP|Docs").json()["preview_token"]
        existing = TOTPEntry.objects.create(
            user=self.user, name="Mail", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXQ")
        )
        result = self._apply_preview_token(token).json()
        self.assertEqual((result["created"], result["skipped"]), (1, 1))
        self.assertEqual(TOTPEntry.objects.get(name="Mail").secret_encrypted, existing.secret_encrypted)
