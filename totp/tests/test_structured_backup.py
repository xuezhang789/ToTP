import json
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from totp.backup import decrypt_backup, encrypt_backup, serialize_backup
from totp.details import DETAIL_FIELDS
from totp.import_preview_service import IMPORT_PREVIEW_SESSION_KEY
from totp.importers import parse_backup_rows, validate_backup
from totp.models import Group, Team, TOTPEntry
from totp.utils import decrypt_str, encrypt_str


class StructuredBackupTests(TestCase):
    password = "backup-example"
    secret = "JBSWY3DPEHPK3PXP"
    details = {
        "service": "ExampleCloud",
        "account": "operations@example.org",
        "website": "https://example.org/project",
        "tags": "工作,财务",
        "notes": '私有备注 | "财务"\n第二行',
    }

    @classmethod
    def setUpTestData(cls):
        cls.owner = get_user_model().objects.create_user("source")
        cls.receiver = get_user_model().objects.create_user("destination")
        cls.entry = TOTPEntry.objects.create(
            user=cls.owner, name="主账号", group=Group.objects.create(user=cls.owner, name="部门|分组"),
            secret_encrypted=encrypt_str(cls.secret), **cls.details,
        )
        TOTPEntry.objects.create(user=cls.owner, name="第二个账号", secret_encrypted=encrypt_str(cls.secret))

    def login(self, user):
        self.client.force_login(user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()

    def export(self):
        self.login(self.owner)
        return self.client.post(reverse("totp:export_encrypted"), {
            "passphrase": self.password, "passphrase2": self.password,
        })

    def upload(self, content):
        return SimpleUploadedFile("backup.json", content)

    def preview(self, content, space="personal"):
        self.login(self.receiver)
        return self.client.post(reverse("totp:batch_import_preview"), {
            "mode": "file", "file": self.upload(content), "passphrase": self.password, "space": space,
        })

    def apply(self, response):
        result = self.client.post(reverse("totp:batch_import_apply"), {
            "preview_token": response.json()["preview_token"],
        }, content_type="application/json")
        self.assertEqual(result.json()["created"], 2)

    def test_mixed_backup_round_trip_and_only_encrypted_preview_storage(self):
        response = self.export()
        self.assertEqual(response.json()["version"], 2)
        preview = self.preview(response.content)
        for value in [*self.details.values(), self.secret]:
            self.assertNotIn(value, str(response.json()))
            self.assertNotIn(value, str(preview.json()))
            self.assertNotIn(value, str(self.client.session[IMPORT_PREVIEW_SESSION_KEY]))
        self.apply(preview)
        restored = TOTPEntry.objects.get(user=self.receiver, name=self.entry.name)
        self.assertEqual(decrypt_str(restored.secret_encrypted), self.secret)
        self.assertEqual(restored.group.name, self.entry.group.name)
        self.assertEqual({field: getattr(restored, field) for field in DETAIL_FIELDS}, self.details)

    def test_serialization_does_not_drop_rows_from_single_pass_iterables(self):
        entries = list(TOTPEntry.objects.filter(user=self.owner).order_by("pk"))
        for expected in (2, 1):
            version, body = serialize_backup((entry, self.secret) for entry in entries)
            self.assertEqual(version, expected)
            restored = parse_backup_rows(body.decode(), version).entries
            self.assertEqual([row.name for row in restored], [entry.name for entry in entries])
            for key in DETAIL_FIELDS:
                setattr(entries[0], key, "")

    def test_verification_and_import_reject_malformed_counts(self):
        payload = self.export().json()
        for meta in ({"count": 2.0}, {"skipped_unavailable": -1}, {"skipped_unavailable": "0"}):
            with self.subTest(meta=meta):
                raw = json.dumps({**payload, "meta": meta}).encode()
                with self.assertRaisesRegex(ValueError, "条目数"):
                    validate_backup(self.upload(raw), self.password)
                preview = self.preview(raw)
                self.assertEqual(preview.status_code, 400)
                self.assertNotIn("preview_token", preview.json())

    def test_same_count_does_not_hide_a_lossy_round_trip(self):
        TOTPEntry.objects.filter(pk=self.entry.pk).update(name="主账号 ")
        self.assertRedirects(self.export(), reverse("totp:backup_center"), fetch_redirect_response=False)
        self.assertFalse(self.owner.backup_receipts.exists())
        self.assertFalse(self.entry.audits.exists())

    def test_team_restore_drops_private_details(self):
        team = Team.objects.create(owner=self.receiver, name="Team")
        team.memberships.create(user=self.receiver, role="owner")
        preview = self.preview(self.export().content, f"team:{team.pk}")
        self.assertIn("不会复制", " ".join(preview.json()["warnings"]))
        self.apply(preview)
        restored = TOTPEntry.objects.get(team=team, name=self.entry.name)
        self.assertIsNone(restored.group)
        self.assertTrue(all(not getattr(restored, field) for field in DETAIL_FIELDS))

    def test_verification_is_read_only_and_accepts_both_versions(self):
        legacy = encrypt_backup(f"{self.secret}|Mail\n".encode(), self.password)
        current = self.export().content
        with self.assertNumQueries(0):
            for version, raw in [(1, json.dumps(legacy).encode()), (2, current)]:
                result = validate_backup(self.upload(raw), self.password)
                self.assertEqual(result, {"version": version, "count": version, "warnings": []})
            for raw in [b"{}", b"[]", b"not JSON", f"{self.secret}|Mail".encode(), current]:
                with self.assertRaises(ValueError):
                    validate_backup(self.upload(raw), "different password")
        self.assertNotIn(IMPORT_PREVIEW_SESSION_KEY, self.client.session)
        token = self.preview(current).json()["preview_token"]
        with override_settings(EXPORT_ENCRYPTED_MAX_ENTRIES=1):
            with self.assertRaisesRegex(ValueError, "上限") as raised:
                validate_backup(self.upload(current), self.password)
            result = self.client.post(reverse("totp:batch_import_apply"), {
                "preview_token": token,
            }, content_type="application/json")
            self.assertEqual(result.json()["error"], str(raised.exception))
            self.assertEqual(self.preview(current).json()["errors"], [str(raised.exception)])
            self.assertFalse(TOTPEntry.objects.filter(user=self.receiver).exists())

    def test_invalid_detail_rejects_whole_file_without_leaking_data(self):
        payload = self.export().json()
        data = json.loads(decrypt_backup(payload, self.password))
        for invalid in [{"website": "ftp://example.org/"}, {"notes": "x" * 501}, {"account": 42}, {"unknown": "x"}]:
            data["entries"][0]["details"] = invalid
            bad = encrypt_backup(json.dumps(data).encode(), self.password)
            bad["version"] = 2
            raw = json.dumps(bad).encode()
            with self.assertRaises(ValueError):
                validate_backup(self.upload(raw), self.password)
            preview = self.preview(raw)
            self.assertEqual(preview.status_code, 400)
            self.assertNotIn("preview_token", preview.json())
            self.assertNotIn(self.secret, str(preview.json()))
        self.assertFalse(TOTPEntry.objects.filter(user=self.receiver).exists())

    def test_concurrent_detail_edit_invalidates_download(self):
        def change_during_export(plaintext, password):
            TOTPEntry.objects.filter(pk=self.entry.pk).update(notes="changed")
            return encrypt_backup(plaintext, password)

        with patch("totp.views_import_export.encrypt_backup", side_effect=change_during_export):
            self.assertRedirects(self.export(), reverse("totp:list"), fetch_redirect_response=False)
        self.assertFalse(self.entry.audits.exists())
