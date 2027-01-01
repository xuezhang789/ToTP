import json

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from totp.backup import encrypt_backup
from totp.backup_center import _revision, backup_status, record_package
from totp.models import BackupReceipt, Group, Team, TOTPEntry
from totp.utils import encrypt_str


class BackupCenterTests(TestCase):
    def setUp(self):
        self.url = reverse("totp:backup_center")
        self.user = get_user_model().objects.create_user("owner")
        self.client.force_login(self.user)
        self.group = Group.objects.create(user=self.user, name="work")
        self.entry = TOTPEntry.objects.create(
            user=self.user, group=self.group, name="mail", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP")
        )
        self.password = "backup-test-pass"
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()

    def export(self):
        return self.client.post(reverse("totp:export_encrypted"), {
            "passphrase": self.password, "passphrase2": self.password,
        }).content

    def test_changes_and_snapshot(self):
        self.assertTrue(self.client.get(self.url).context["due"])
        self.export()
        self.assertEqual(self.client.get(self.url).context["changed_count"], 0)
        self.group.name = "renamed"
        self.group.save()
        TOTPEntry.objects.create(user=self.user, name="personal")
        TOTPEntry.objects.create(user=self.user, name="team", team=Team.objects.create(owner=self.user, name="test"))
        ctx = self.client.get(self.url).context
        self.assertEqual((ctx["new_count"], ctx["changed_count"], ctx["total"]), (1, 1, 2))
        self.entry.delete()
        self.assertEqual(self.client.get(self.url).context["removed_count"], 1)

    def test_status_reads_only_previous_entries_in_batches_and_keeps_legacy_digests(self):
        items = TOTPEntry.objects.bulk_create([
            TOTPEntry(user=self.user, name=f"item-{i}", group=self.group) for i in range(507)
        ])
        record_package(self.user, [(e, "") for e in items], b"example", 2, 0)
        receipt = self.user.backup_receipts.get()
        receipt.snapshot[str(items[-1].pk)] = _revision(items[-1], legacy=True)
        receipt.save(update_fields=["snapshot"])
        TOTPEntry.objects.filter(pk=items[2].pk).update(notes="更新")
        TOTPEntry.objects.filter(pk=items[500].pk).update(is_deleted=True)
        TOTPEntry.objects.filter(pk=items[501].pk).update(user=get_user_model().objects.create_user("other"))
        TOTPEntry.objects.bulk_create([TOTPEntry(user=self.user, name=f"new-{i}") for i in range(40)])

        # 最新记录、总数、两批快照，无逐条查询分组或读取新账号的密文。
        with self.assertNumQueries(4) as queries:
            result = backup_status(self.user)
        for query in queries.captured_queries[2:]:
            self.assertIn(" IN (", query["sql"])
        self.assertEqual(result["total"], 546)
        self.assertEqual(result["new_count"], 41)
        self.assertEqual(result["changed_count"], 1)
        self.assertEqual(result["removed_count"], 2)

    def test_verify_does_not_restore(self):
        body = self.export()
        self.entry.delete()
        for password in ("wrong", self.password):
            result = self.client.post(self.url, {
                "file": SimpleUploadedFile("backup.json", body), "passphrase": password,
            })
            self.assertEqual(bool(result.context["verified"]), password == self.password)
            self.assertEqual(bool(BackupReceipt.objects.get().verified_at), password == self.password)
            self.assertNotContains(result, "JBSWY3DPEHPK3PXP")
            self.assertFalse(TOTPEntry.objects.exists())

    def test_receipts_are_private_and_verification_requires_reauth(self):
        self.export()
        receipt = BackupReceipt.objects.get()
        data = {"action": "saved", "receipt": receipt.pk}
        self.assertEqual(self.client.post(self.url, data).status_code, 302)
        receipt.refresh_from_db()
        self.assertIsNotNone(receipt.saved_at)
        original = receipt.saved_at
        self.assertEqual(self.client.post(self.url, data).status_code, 302)
        receipt.refresh_from_db()
        self.assertEqual(receipt.saved_at, original)
        self.client.force_login(get_user_model().objects.create_user("other"))
        self.assertEqual(self.client.post(self.url, data).status_code, 404)
        self.assertContains(self.client.get(self.url), "暂无记录")
        self.assertIn(reverse("accounts:reauth"), self.client.post(self.url).url)

    def test_changes_track_file_contents_not_sharing_timestamps(self):
        self.export()
        self.entry.shared_teams.add(Team.objects.create(owner=self.user, name="Ops"))
        self.entry.save(update_fields=["updated_at"])
        self.assertEqual(self.client.get(self.url).context["changed_count"], 0)
        TOTPEntry.objects.filter(pk=self.entry.pk).update(notes="有改动")
        self.assertEqual(self.client.get(self.url).context["changed_count"], 1)
        TOTPEntry.objects.filter(pk=self.entry.pk).update(notes="")
        self.assertEqual(self.client.get(self.url).context["changed_count"], 0)
        TOTPEntry.objects.filter(pk=self.entry.pk).update(secret_encrypted=encrypt_str("KRUGS4ZANFZSAYJA"))
        self.assertEqual(self.client.get(self.url).context["changed_count"], 1)

    def test_invalid_legacy_row_does_not_spoil_other_backups(self):
        TOTPEntry.objects.create(user=self.user, name="legacy", secret_encrypted=encrypt_str("invalid"))
        result = self.client.post(self.url, {
            "file": SimpleUploadedFile("backup.json", self.export()), "passphrase": self.password,
        })
        self.assertIsNotNone(result.context["verified"])
        self.assertEqual(result.context["verified"]["count"], 1)
        self.assertTrue(result.context["verified"]["warnings"])
        self.assertEqual(BackupReceipt.objects.get().skipped, 1)

    def test_verification_distinguishes_old_and_current_files(self):
        old = self.export()
        latest = self.export()
        for data, text in ((old, "匹配历史备份"), (latest, "匹配最近一次备份")):
            result = self.client.post(self.url, {
                "file": SimpleUploadedFile("backup.json", data), "passphrase": self.password,
            })
            self.assertContains(result, text)
        self.assertEqual(BackupReceipt.objects.filter(verified_at__isnull=False).count(), 2)

    def test_unusable_details_prevent_creating_unrestorable_backup(self):
        TOTPEntry.objects.filter(pk=self.entry.pk).update(website="file:///legacy")
        response = self.client.post(reverse("totp:export_encrypted"), {
            "passphrase": self.password, "passphrase2": self.password,
        }, follow=True)
        self.assertContains(response, "备份未通过恢复检查")
        self.assertFalse(BackupReceipt.objects.exists())
        self.assertFalse(self.entry.audits.exists())

    def test_file_without_receipt_can_be_verified_without_marking_latest(self):
        self.export()
        older = encrypt_backup(b"JBSWY3DPEHPK3PXP|Legacy\n", self.password)
        result = self.client.post(self.url, {
            "file": SimpleUploadedFile("legacy.json", json.dumps(older).encode()), "passphrase": self.password,
        })
        self.assertContains(result, "未匹配本账号的生成记录")
        self.assertIsNone(BackupReceipt.objects.get().verified_at)
