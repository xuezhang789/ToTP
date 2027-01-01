import json

from django.urls import reverse

from totp.backup import encrypt_backup
from totp.models import TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.utils import encrypt_str


class ImportDialogTests(BrowserLiveServerTestCase):
    def test_verification_result_belongs_to_one_file_and_renamed_backup_can_be_imported(self):
        password = "StrongPass123!"
        user = self.user_model.objects.create_user(username="backup_recipient", password=password)
        page = self.page
        self._login_via_form(page, user.username, password)
        page.goto(self._absolute_url(reverse("totp:backup_center")))
        page.click(f'a[href^="{reverse("accounts:reauth")}"]')
        page.fill("#reauthPassword", password)
        page.click(".auth-submit-btn")
        phrase = "synthetic backup"
        backup = {
            "name": "archive.json", "mimeType": "application/json",
            "buffer": json.dumps(encrypt_backup(b"JBSWY3DPEHPK3PXP|Mail|Work", phrase)).encode(),
        }
        page.set_input_files("#backupFile", backup)
        page.fill("#backupPassphrase", phrase)
        with page.expect_navigation():
            page.click("#verifyBackup button[type=submit]")
        page.wait_for_selector("#verification [role=status]")
        page.set_input_files("#backupFile", {**backup, "name": "other.json", "buffer": b"{}"})
        self.assertFalse(page.is_visible("#verification [role=status]"))
        self.assertFalse(TOTPEntry.objects.filter(user=user).exists())

        page.click('a[href*="modal=import"]')
        page.wait_for_selector("#importModal.show")
        # Bootstrap 隐藏原生单选框，按用户实际操作点击对应标签。
        page.click('label[for="importModeFile"]')
        self.assertTrue(page.is_checked("#importModeFile"))
        page.wait_for_selector("#importFilePanel")
        page.set_input_files("#importFileInput", {**backup, "name": "archive.txt", "mimeType": "text/plain"})
        page.click("#importPreviewBtn")
        page.wait_for_selector("#backupPassword:focus")
        page.fill("#backupPassword", phrase)
        page.click("#importPreviewBtn")
        page.wait_for_selector("#importApplyBtn:enabled")
        self.assertEqual(page.input_value("#backupPassword"), "")
        with page.expect_navigation():
            page.click("#importApplyBtn")
        self.assertEqual(TOTPEntry.objects.get(user=user, name="Mail").group.name, "Work")

    def test_editing_duplicate_preview_keeps_input_and_requires_a_new_preview(self):
        password = "StrongPass123!"
        user = self.user_model.objects.create_user(username="import_editor", password=password)
        secret = "JBSWY3DPEHPK3PXP"
        TOTPEntry.objects.create(user=user, name="Mail", secret_encrypted=encrypt_str(secret))
        page = self.page
        page.set_viewport_size({"width": 360, "height": 740})
        self._login_via_form(page, user.username, password)
        with page.expect_navigation():
            page.evaluate("bootstrap.Modal.getOrCreateInstance(document.getElementById('importModal')).show()")
        page.fill("#reauthPassword", password)
        with page.expect_navigation():
            page.click(".auth-submit-btn")
        page.wait_for_selector("#importModal.show")

        original = secret + "|Mail"
        page.fill("#importManualText", original)
        page.click("#importPreviewBtn")
        page.wait_for_selector("#importPreviewSummary:focus")
        self.assertFalse(page.is_visible("#importSource"))
        self.assertFalse(page.is_visible("#importApplyBtn"))
        self.assertTrue(page.is_disabled("#importApplyBtn"))
        self.assertTrue(page.is_visible("#importWarningAlert"))
        page.click("#importEditBtn")
        self.assertEqual(page.input_value("#importManualText"), original)
        self.assertFalse(page.is_visible("#importPreviewWrapper"))
        self.assertEqual(page.locator("#importPreviewBody tr").count(), 0)

        page.fill("#importManualText", original + "\nGEZDGNBVGY3TQOJQ|Other")
        page.click("#importPreviewBtn")
        page.wait_for_selector("#importApplyBtn:enabled")
        self.assertEqual(page.locator("#importPreviewBody tr").count(), 2)
        self.assertNotIn(secret, page.inner_text("#importPreviewWrapper"))
        self.assertIn("1", page.inner_text("#importApplyBtn"))
        page.click("#importEditBtn")
        self.assertTrue(page.is_disabled("#importApplyBtn"))
        page.click("#importCancelBtn")
        page.wait_for_function("document.getElementById('importManualText').value === ''")
        self.assertEqual(TOTPEntry.objects.filter(user=user).count(), 1)

    def test_large_preview_pages_rows_and_warnings_but_applies_full_batch(self):
        password = "StrongPass123!"
        user = self.user_model.objects.create_user(username="bulk_import", password=password)
        page = self.page
        page.set_viewport_size({"width": 360, "height": 740})
        self._login_via_form(page, user.username, password)
        with page.expect_navigation():
            page.evaluate("bootstrap.Modal.getOrCreateInstance(document.getElementById('importModal')).show()")
        page.fill("#reauthPassword", password)
        with page.expect_navigation():
            page.click(".auth-submit-btn")
        page.wait_for_selector("#importModal.show")
        lines = [f"JBSWY3DPEHPK3PXP|Mail {idx}" for idx in range(500)]
        page.fill("#importManualText", "\n".join(lines + ["invalid"] * 51))
        page.click("#importPreviewBtn")
        page.wait_for_selector("#importApplyBtn:enabled")
        self.assertEqual(page.locator("#importPreviewBody tr").count(), 50)
        self.assertEqual(page.locator("#importWarningList li").count(), 50)
        page.select_option("#importWarningPage", index=1)
        self.assertIn("551", page.inner_text("#importWarningList"))
        page.select_option("#importPreviewPage", index=9)
        self.assertIn("Mail 499", page.inner_text("#importPreviewBody"))
        self.assertIn("500", page.inner_text("#importApplyBtn"))
        with page.expect_navigation():
            page.click("#importApplyBtn")
        self.assertEqual(TOTPEntry.objects.filter(user=user).count(), 500)
