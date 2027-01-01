from totp.models import TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.utils import encrypt_str


class ImportDialogTests(BrowserLiveServerTestCase):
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
