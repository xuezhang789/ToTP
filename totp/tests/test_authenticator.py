import base64
import json
from datetime import datetime, timezone as dt_timezone
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from totp.import_preview_service import IMPORT_PREVIEW_SESSION_KEY
from totp.importers import MAX_UPLOAD_BYTES, parse_import_payload
from totp.models import Group, Team, TeamAsset, TeamMembership, TOTPEntry
from totp.utils import decrypt_str, encrypt_str, totp_code_base32

SECRET = "JBSWY3DPEHPK3PXP"


class AuthenticatorFormatTests(SimpleTestCase):
    def test_rfc6238_appendix_b_sha1(self):
        secret = base64.b32encode(b"12345678901234567890").decode()
        for timestamp, expected in (
            (59, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ):
            with self.subTest(timestamp=timestamp):
                self.assertEqual(totp_code_base32(secret, 8, timestamp=timestamp)[0], expected)
                self.assertEqual(totp_code_base32(secret, timestamp=timestamp)[0], expected[-6:])
        self.assertEqual(totp_code_base32(secret, timestamp=59.999)[1], 1)
        self.assertEqual(totp_code_base32(secret, timestamp=60)[1], 30)

    def test_file_formats(self):
        uri = f"otpauth://totp/App%3Auser?secret={SECRET}"
        for name, text, label in [
            ("backup.txt", f"\ufeff{SECRET}|Cloud|Ops", "Cloud"),
            ("authy.json", json.dumps({"tokens": [{"name": "App", "secret": SECRET}]}), "App"),
            ("bw.csv", f"Name,Login_TOTP,Folder\nAWS,{uri},Ops", "AWS"),
            ("1p.csv", f"Title,One-time Password\n,{uri}", "App:user"),
        ]:
            with self.subTest(name=name):
                result = parse_import_payload(uploaded_file=SimpleUploadedFile(name, text.encode()))
                self.assertEqual(len(result.entries), 1)
                self.assertEqual((result.entries[0].name, result.entries[0].secret), (label, SECRET))

    def test_malformed_files_are_not_silently_repaired(self):
        for data in [b"\xff", b"x" * (MAX_UPLOAD_BYTES + 1), b'{"tokens":[{"secret":42}]}',
                     b'{"cipher":null}', b"login_totp\n" + b"x" * 140000]:
            result = parse_import_payload(uploaded_file=SimpleUploadedFile("bad.csv", data))
            self.assertFalse(result.entries)
            self.assertTrue(result.errors or result.warnings)

    def test_unsupported_uris_are_skipped_in_mixed_batch(self):
        uri = f"otpauth://totp/B?secret={SECRET}"
        lines = [uri + suffix for suffix in ("&algorithm=SHA256", "&digits=8", "&period=60", "&secret=bad")]
        lines += [uri + "&Digits=8", uri + "&ALGORITHM=SHA256", uri + "&Period=60"]
        lines += [uri.replace("totp/", "hotp/"), SECRET + "!|Bad", SECRET + "|Good"]
        result = parse_import_payload(manual_text="\n".join(lines))
        self.assertEqual([item.name for item in result.entries], ["Good"])
        self.assertEqual(len(result.warnings), len(lines) - 1)


class AuthenticatorWorkflowTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(username="source")
        self.login(self.user)

    def login(self, user):
        self.client.force_login(user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()

    def entry(self, name="Cloud", **kwargs):
        return TOTPEntry.objects.create(
            user=self.user, name=name, secret_encrypted=encrypt_str(SECRET), **kwargs
        )

    def preview_file(self, name, data, password=""):
        return self.client.post(reverse("totp:batch_import_preview"), {
            "mode": "file", "file": SimpleUploadedFile(name, data), "passphrase": password,
        })

    def export(self):
        return self.client.post(reverse("totp:export_encrypted"), {
            "passphrase": "test backup", "passphrase2": "test backup"
        }).content

    def test_encrypted_restore_preserves_names_groups_secrets_and_skips_duplicates(self):
        group = Group.objects.create(user=self.user, name="工作|项目")
        self.entry('A|"B"\nC', group=group)
        self.entry("Duplicate", group=Group.objects.create(user=self.user, name="Skipped"))
        data = self.export()
        self.assertNotIn(SECRET.encode(), data)
        new_user = get_user_model().objects.create_user(username="target")
        self.login(new_user)
        old = TOTPEntry.objects.create(user=new_user, name="Duplicate", secret_encrypted=encrypt_str("keep"))
        response = self.preview_file("backup.json", data, "test backup")
        self.assertIn("no-store", response.headers["Cache-Control"])
        self.assertNotIn(SECRET.encode(), response.content)
        self.assertNotIn(SECRET, str(self.client.session[IMPORT_PREVIEW_SESSION_KEY]))
        self.assertEqual(response.json()["summary"], {"new": 1, "existing": 1, "total": 2})
        result = self.client.post(reverse("totp:batch_import_apply"), {
            "preview_token": response.json()["preview_token"]
        }, content_type="application/json")
        self.assertEqual(result.status_code, 200)
        entry = TOTPEntry.objects.get(user=new_user, name='A|"B"\nC')
        self.assertEqual(entry.group.name, group.name)
        self.assertEqual(decrypt_str(entry.secret_encrypted), SECRET)
        self.assertFalse(Group.objects.filter(user=new_user, name="Skipped").exists())
        old.refresh_from_db()
        self.assertEqual(decrypt_str(old.secret_encrypted), "keep")

    def test_plain_export_can_be_previewed_as_file(self):
        self.entry("Mail|work")
        data = b"".join(self.client.get(reverse("totp:export")).streaming_content)
        response = self.preview_file("backup.txt", data)
        self.assertEqual(response.json()["entries"][0]["name"], "Mail|work")

    def test_bad_password_or_backup_creates_no_preview(self):
        self.entry()
        data = self.export()
        bad = json.loads(data)
        bad["kdf"]["iterations"] = 0
        for blob, password in ((data, ""), (data, "incorrect"), (json.dumps(bad).encode(), "test backup")):
            response = self.preview_file("backup.json", blob, password)
            self.assertEqual(response.status_code, 400)
            self.assertNotIn(SECRET.encode(), response.content)
            self.assertFalse(self.client.session.get(IMPORT_PREVIEW_SESSION_KEY))
        self.assertEqual(TOTPEntry.objects.count(), 1)

    def test_permission_checked_on_every_refresh(self):
        team = Team.objects.create(owner=self.user, name="Team")
        membership = TeamMembership.objects.create(team=team, user=self.user, role="owner")
        entry = self.entry(team=team)
        api = reverse("totp:api_tokens")
        now = datetime(2026, 1, 1, 0, 0, 29, 750000, tzinfo=dt_timezone.utc)
        with patch("totp.api.timezone.now", return_value=now):
            response = self.client.get(api, {"ids": entry.pk})
            self.assertIn("no-store", response.headers["Cache-Control"])
            self.assertEqual(response.json()["remaining_ms"], 250)
            self.assertEqual(len(response.json()["items"]), 1)
            membership.delete()
            self.assertEqual(self.client.get(api, {"ids": entry.pk}).json()["items"], [])

    def test_empty_invalid_or_recycled_selection_returns_no_codes(self):
        entry = self.entry()
        api = reverse("totp:api_tokens")
        for ids in ("", "abc", "9" * 30):
            self.assertEqual(self.client.get(api, {"ids": ids}).json()["items"], [])
        self.assertEqual(len(self.client.get(api).json()["items"]), 1)
        TOTPEntry.objects.filter(pk=entry.pk).update(is_deleted=True)
        self.assertEqual(self.client.get(api).json()["items"], [])

    def test_search_by_group_and_asset_is_scoped(self):
        group = Group.objects.create(user=self.user, name="Finance")
        personal = self.entry(group=group)
        team = Team.objects.create(owner=self.user, name="Team")
        TeamMembership.objects.create(team=team, user=self.user, role="member")
        asset = TeamAsset.objects.create(team=team, name="Finance Server")
        shared = self.entry("Shared", team=team, asset=asset)
        url = reverse("totp:list")
        result = self.client.get(url, {"q": "finance"})
        self.assertEqual(list(result.context["entries"]), [personal])
        result = self.client.get(url, {"space": "teams", "q": "finance", "asset": "0", "group": "0"})
        self.assertEqual(list(result.context["entries"]), [shared])
        response = self.client.get(url, {"q": "finance", "group": group.pk})
        self.assertEqual(list(response.context["entries"]), [personal])
        response = self.client.get(url, {"q": "finance", "space": f"team:{team.pk}", "asset": asset.pk})
        self.assertEqual(list(response.context["entries"]), [shared])
        self.assertFalse(response.context["can_manage"])
        self.assertNotContains(response, 'class="token-toggle"')
        self.assertContains(self.client.get(url, {"q": "missing"}), "没有匹配的密钥")
        self.assertEqual(self.client.get(url, {"group": "invalid"}).status_code, 404)

    def test_add_rejects_unsupported_parameters(self):
        self.client.post(reverse("totp:add"), {"secret": f"otpauth://totp/Cloud?secret={SECRET}&digits=8"})
        self.assertFalse(TOTPEntry.objects.exists())

    @override_settings(EXTERNAL_TOOL_ENABLED=True)
    def test_malformed_tool_input_is_handled(self):
        for payload in ([], {"secret": [SECRET]}):
            response = self.client.post(reverse("totp:external_totp"), payload, content_type="application/json")
            self.assertEqual(response.status_code, 400)

    @override_settings(EXTERNAL_TOOL_ENABLED=True)
    def test_quick_code_rejects_unsupported_settings_and_omits_secret(self):
        url = reverse("totp:external_totp")
        for params in ({"digits": 9}, {"digits": 6.5}, {"period": 0}, {"period": True}, {"algorithm": "SHA256"}):
            with self.subTest(params=params):
                response = self.client.post(url, {"secret": SECRET, **params}, content_type="application/json")
                self.assertEqual(response.status_code, 400)
                self.assertNotIn("code", response.json())
        response = self.client.post(url, {"secret": SECRET, "digits": 8, "period": 60})
        self.assertEqual(len(response.json()["code"]), 8)
        self.assertEqual(response.json()["period"], 60)
        self.assertNotIn("secret_preview", response.json())
        self.assertIn("no-store", response["Cache-Control"])

    def test_old_page_cannot_receive_new_viewers_search_results(self):
        self.entry()
        response = self.client.get(reverse("totp:list"), HTTP_X_REQUESTED_WITH="entry-search",
                                   HTTP_X_LIST_VIEWER=str(self.user.pk + 1))
        self.assertEqual(response.status_code, 403)
        self.assertNotIn(b"Cloud", response.content)

    def test_stale_edit_cannot_overwrite_another_device(self):
        group = Group.objects.create(user=self.user, name="Work")
        entry = self.entry("Changed", group=group)
        response = self.client.post(reverse("totp:rename_entry", args=[entry.pk]), {"name": "New", "previous": "Old"})
        self.assertEqual(response.status_code, 409)
        response = self.client.post(reverse("totp:update_group", args=[entry.pk]), {"group_id": "", "previous": ""})
        self.assertEqual(response.status_code, 409)
        entry.refresh_from_db()
        self.assertEqual((entry.name, entry.group_id), ("Changed", group.pk))
        self.assertFalse(entry.audits.exists())

    def test_unknown_space_does_not_return_codes(self):
        self.entry()
        response = self.client.get(reverse("totp:api_tokens"), {"space": "deleted-team"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["items"], [])

    def test_backup_metadata_mismatch_and_invalid_text_are_rejected(self):
        self.entry()
        payload = json.loads(self.export())
        payload["meta"]["count"] += 1
        self.assertEqual(self.preview_file("backup.json", json.dumps(payload).encode(), "test backup").status_code, 400)
        for name in ("bad\x00name", "bad\ud800"):
            invalid = json.dumps([{"name": name, "secret": SECRET}]).encode()
            self.assertEqual(self.preview_file("bad.json", invalid).status_code, 400)
