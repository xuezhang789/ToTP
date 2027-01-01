from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.messages import get_messages
from django.db import IntegrityError, connection
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from totp.backup import encrypt_backup
from totp.models import BackupReceipt, Team, TOTPEntry, TOTPEntryAudit
from totp.utils import encrypt_str


class ExportEntriesTests(TestCase):
    def setUp(self):
        User = get_user_model()
        self.user = User.objects.create_user(
            username="bob",
            password="StrongPwd123!",
            email="bob@example.com",
        )
        self.url = reverse("totp:export")

    def test_export_requires_reauth(self):
        self.client.force_login(self.user)
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 302)
        self.assertIn(reverse("accounts:reauth"), response.url)

    def test_export_creates_audit_rows(self):
        self.client.force_login(self.user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()
        entry = TOTPEntry.objects.create(
            user=self.user,
            name="GitLab",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/plain", response["Content-Type"])
        if getattr(response, "streaming", False):
            b"".join(response.streaming_content)
        self.assertTrue(entry.audits.filter(action="exported").exists())

    def test_export_skips_undecryptable_entries(self):
        valid_entry = TOTPEntry.objects.create(
            user=self.user,
            name="Valid",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        TOTPEntry.objects.create(
            user=self.user,
            name="Broken",
            secret_encrypted="not-a-valid-token",
        )

        self.client.force_login(self.user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()
        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["X-Exported-Entries"], "1")
        self.assertEqual(response["X-Export-Skipped-Unavailable"], "1")
        body = b"".join(response.streaming_content).decode("utf-8")
        self.assertIn("Valid", body)
        self.assertNotIn("Broken", body)
        self.assertTrue(valid_entry.audits.filter(action="exported").exists())

    def test_export_redirects_when_all_entries_are_undecryptable(self):
        self.client.force_login(self.user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()
        TOTPEntry.objects.create(
            user=self.user,
            name="Broken",
            secret_encrypted="not-a-valid-token",
        )

        response = self.client.get(self.url, follow=True)

        self.assertEqual(response.status_code, 200)
        messages = [m.message for m in get_messages(response.wsgi_request)]
        self.assertTrue(any("均无法解密" in message for message in messages))

    def test_stream_does_not_write_after_concurrent_permanent_delete(self):
        self.client.force_login(self.user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()
        entry = TOTPEntry.objects.create(
            user=self.user, name="Mail", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP")
        )
        response = self.client.get(self.url)
        self.assertTrue(entry.audits.filter(action="exported").exists())
        entry.delete()
        with self.assertNumQueries(0):
            self.assertEqual(b"".join(response.streaming_content), b"JBSWY3DPEHPK3PXP|Mail\n")

    def test_backup_stops_when_entry_changes_during_encryption(self):
        self.client.force_login(self.user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()
        entry = TOTPEntry.objects.create(
            user=self.user, name="Mail", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP")
        )

        def change_during_backup(plaintext, password):
            TOTPEntry.objects.filter(pk=entry.pk).update(name="Updated")
            return encrypt_backup(plaintext, password)

        with patch("totp.views_import_export.encrypt_backup", side_effect=change_during_backup):
            response = self.client.post(reverse("totp:export_encrypted"), {
                "passphrase": "backup passphrase", "passphrase2": "backup passphrase",
            })
        self.assertRedirects(response, reverse("totp:list"), fetch_redirect_response=False)
        self.assertFalse(entry.audits.exists())


@override_settings(EXPORT_ENCRYPTED_MAX_ENTRIES=2000)
class LargeExportTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = get_user_model().objects.create_user("bulk-export")
        encrypted = encrypt_str("JBSWY3DPEHPK3PXP")
        TOTPEntry.objects.bulk_create([
            TOTPEntry(user=cls.user, name=f"Item-{i:04}", secret_encrypted=encrypted)
            for i in range(1001)
        ])

    def setUp(self):
        self.client.force_login(self.user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()

    def backup(self):
        return self.client.post(reverse("totp:export_encrypted"), {
            "passphrase": "backup passphrase", "passphrase2": "backup passphrase",
        })

    def test_export_bounds_recheck_parameters_and_audit_objects_per_batch(self):
        sizes = []

        def capture(execute, sql, params, many, context):
            if sql.startswith("SELECT") and TOTPEntry._meta.db_table in sql and " IN (" in sql:
                sizes.append(len(params))
            return execute(sql, params, many, context)

        audits = TOTPEntryAudit.objects
        with connection.execute_wrapper(capture), patch.object(
            audits, "bulk_create", wraps=audits.bulk_create,
        ) as write:
            response = self.client.get(reverse("totp:export"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["X-Exported-Entries"], "1001")
        self.assertEqual(len(sizes), 3)
        self.assertLessEqual(max(sizes), 501)  # 每批至多 500 个主键和一个用户编号
        self.assertEqual([len(call.args[0]) for call in write.call_args_list], [500, 500, 1])
        self.assertEqual(audits.filter(actor=self.user, action="exported").count(), 1001)
        with self.assertNumQueries(0):
            self.assertEqual(len(list(response.streaming_content)), 1001)

    def test_last_batch_change_stops_before_any_receipt_or_audit(self):
        other = get_user_model().objects.create_user("other")
        team = Team.objects.create(name="Ops", owner=self.user)
        last = TOTPEntry.all_objects.filter(name="Item-1000")
        for change in ({"notes": "changed"}, {"user": other}, {"team": team}, {"is_deleted": True}):
            with self.subTest(change=change):
                def change_during_backup(plaintext, password):
                    last.update(**change)
                    return encrypt_backup(plaintext, password)

                with patch("totp.views_import_export.encrypt_backup", side_effect=change_during_backup):
                    response = self.backup()
                self.assertRedirects(response, reverse("totp:list"), fetch_redirect_response=False)
                self.assertFalse(BackupReceipt.objects.exists())
                self.assertFalse(TOTPEntryAudit.objects.exists())
                last.update(notes="", user=self.user, team=None, is_deleted=False)

    def test_late_audit_write_failure_rolls_back_package_and_earlier_batches(self):
        write = TOTPEntryAudit.objects.bulk_create

        def fail_last_batch(rows):
            if len(rows) == 1:
                raise IntegrityError("last batch")
            return write(rows)

        with patch.object(TOTPEntryAudit.objects, "bulk_create", side_effect=fail_last_batch):
            with self.assertRaisesMessage(IntegrityError, "last batch"):
                self.backup()
        self.assertFalse(BackupReceipt.objects.exists())
        self.assertFalse(TOTPEntryAudit.objects.exists())
