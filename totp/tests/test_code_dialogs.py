from totp.models import TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.utils import encrypt_str


class CodeDialogBrowserTests(BrowserLiveServerTestCase):
    def setUp(self):
        super().setUp()
        user = self.user_model.objects.create_user(username="dialog_owner", password="StrongPass123!")
        TOTPEntry.objects.create(user=user, name="Mail", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"))
        self._login_via_form(self.page, user.username, "StrongPass123!")
        self.page.wait_for_selector(".copy-btn:enabled")

    def test_share_recipient_copy_focus_and_reset(self):
        page = self.page
        page.click(".token-toggle")
        page.click(".share-link-btn")
        page.select_option("#shareAudience", "user")
        page.fill("#shareRecipient", "recipient")
        page.select_option("#shareAudience", "anyone")
        self.assertEqual(page.input_value("#shareRecipient"), "")
        self.assertTrue(page.is_disabled("#shareRecipient"))
        self.assertTrue(page.is_hidden("#shareRecipientField"))

        page.select_option("#shareLinkDuration", "30")
        page.select_option("#shareLinkMaxViews", "1")
        page.fill("#shareLinkNote", "交接")
        page.click("#shareLinkSubmitBtn")
        page.wait_for_selector('#shareCopyStatus:has-text("已复制")')
        self.assertTrue(page.is_visible("#shareLinkCopyBtn:focus"))
        self.assertTrue(page.input_value("#shareLinkUrl"))
        page.click("#shareLinkModal .modal-footer [data-bs-dismiss]")
        page.wait_for_selector(".share-link-btn:focus")
        self.assertEqual(page.input_value("#shareLinkUrl"), "")

        page.click(".share-link-btn")
        page.wait_for_selector("#shareLinkModal.show #shareLinkOptions")
        self.assertTrue(page.is_visible("#shareLinkSubmitBtn"))
        self.assertEqual(page.input_value("#shareAudience"), "anyone")
        self.assertEqual(page.input_value("#shareLinkDuration"), "10")
        self.assertEqual(page.input_value("#shareLinkMaxViews"), "3")
        self.assertEqual(page.input_value("#shareLinkNote"), "")
        self.assertEqual(page.text_content("#shareCopyStatus"), "")
        self.assertEqual(page.locator("#shareLinkResult.d-none").count(), 1)

    def test_delayed_copy_does_not_update_reopened_share_dialog(self):
        page = self.page
        page.evaluate("""() => {
            navigator.clipboard.writeText = () => new Promise(resolve => window.finishCopy = resolve);
        }""")
        page.click(".token-toggle")
        page.click(".share-link-btn")
        page.click("#shareLinkSubmitBtn")
        page.wait_for_function("typeof window.finishCopy === 'function'")
        page.click("#shareLinkModal .modal-footer [data-bs-dismiss]")
        page.wait_for_selector(".share-link-btn:focus")
        page.click(".share-link-btn")
        page.wait_for_selector("#shareLinkModal.show #shareLinkOptions")
        page.evaluate("window.finishCopy()")
        self.assertEqual(page.text_content("#shareLinkCopyBtn"), "复制")
        self.assertEqual(page.text_content("#shareCopyStatus"), "")
        self.assertEqual(page.input_value("#shareLinkUrl"), "")

    def test_validation_and_cancel_do_not_leave_confirmation_pending(self):
        page = self.page
        page.evaluate("""() => {
            const button = document.getElementById('navbarLogoutButton');
            const input = document.createElement('input');
            input.required = true;
            input.id = 'requiredCheck';
            button.form.append(input);
        }""")
        page.click("#navbarLogoutButton")
        page.click("#appConfirmOkBtn")
        page.wait_for_selector("#requiredCheck:focus")
        self.assertTrue(page.is_enabled("#navbarLogoutButton"))
        self.assertFalse(page.evaluate("document.body.classList.contains('app-nav-busy')"))
        page.fill("#requiredCheck", "完成")
        page.click("#navbarLogoutButton")
        page.click("#appConfirmCancelBtn")
        page.wait_for_selector("#navbarLogoutButton:focus")
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click("#navbarLogoutButton")
            page.click("#appConfirmOkBtn")
        self.assertFalse(page.locator("#navbarLogoutButton").count())

    def test_backup_trimmed_passphrase_and_cancel_unencrypted_exports(self):
        page = self.page
        backup = page.locator('[data-bs-target="#exportEncryptedModal"]')
        page.click('#searchForm button[data-bs-toggle="dropdown"]')
        backup.click()
        page.fill("#reauthPassword", "StrongPass123!")
        page.click(".auth-submit-btn")
        page.wait_for_selector("#exportEncryptedModal.show")
        first = page.locator("#exportPassword")
        second = page.locator("#exportPasswordAgain")
        first.fill(" 1234567 ")
        second.fill(" 1234567 ")
        self.assertFalse(first.evaluate("field => field.checkValidity()"))
        first.fill(" 12345678 ")
        self.assertFalse(second.evaluate("field => field.checkValidity()"))
        self.assertIn("不一致", page.inner_text("#exportMatch"))
        second.fill("12345678")
        self.assertTrue(page.locator("#exportEncryptedModal form").evaluate("form => form.checkValidity()"))
        self.assertIn("口令一致", page.inner_text("#exportMatch"))

        page.click("#exportEncryptedModal .btn-close")
        page.wait_for_function("document.getElementById('exportPassword').value === ''")
        page.click('#searchForm button[data-bs-toggle="dropdown"]')
        backup.click()
        page.wait_for_selector("#exportEncryptedModal.show")
        self.assertEqual(first.input_value(), "")
        self.assertEqual(second.input_value(), "")
        self.assertEqual(page.text_content("#exportMatch"), "")
        page.click("#exportEncryptedModal .btn-close")
        page.wait_for_selector("#exportEncryptedModal", state="hidden")

        original_url = page.url
        for selector, kind in (("#exportPlainBtn", "TXT"), ("#exportOfflineBtn", "离线包")):
            with self.subTest(kind=kind):
                page.click('#searchForm button[data-bs-toggle="dropdown"]')
                page.click(selector)
                page.wait_for_selector("#appConfirmModal.show")
                self.assertIn("全部有效个人密钥", page.inner_text("#appConfirmMessage"))
                self.assertIn(kind, page.inner_text("#appConfirmHint"))
                self.assertIn("未加密", page.inner_text("#appConfirmHint"))
                page.click("#appConfirmCancelBtn")
                page.wait_for_selector("#appConfirmModal", state="hidden")
                self.assertEqual(page.url, original_url)
