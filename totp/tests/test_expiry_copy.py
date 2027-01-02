from totp.models import TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.utils import encrypt_str


class ExpiryCopyTests(BrowserLiveServerTestCase):
    def open_list(self, ms=4800):
        user = self.user_model.objects.create_user(username="expiry_demo", password="StrongPass123!")
        self.entry = TOTPEntry.objects.create(
            user=user, name="Mail", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP")
        )
        self.page.route("**/api/tokens/**", lambda route: route.fulfill(json={
            "remaining_ms": ms, "items": [{"id": self.entry.pk, "code": "123456"}],
        }))
        self._login_via_form(self.page, user.username, "StrongPass123!")
        self.page.wait_for_selector(".copy-btn:enabled")

    def wake(self):
        self.page.evaluate("""() => {
            const now = Date.now;
            Date.now = () => now() + 6000;
            window.dispatchEvent(new Event('focus'));
        }""")

    def test_wait_and_copy_only_after_explicit_click_with_mask_on_mobile(self):
        page = self.page
        page.set_viewport_size({"width": 320, "height": 720})
        self.open_list()
        page.click("#maskCodes")
        page.click(".wait-code")
        self.assertEqual(page.inner_text(".wait-code"), "等待中")
        page.route("**/api/tokens/**", lambda route: route.fulfill(json={
            "remaining_ms": 26000, "items": [{"id": self.entry.pk, "code": "01234567"}],
        }))
        self.wake()
        page.wait_for_selector('.wait-code[data-next="ready"]')
        self.assertEqual(page.text_content(".copy-btn"), "••••••••")
        self.assertEqual(page.evaluate("window.__copiedTexts"), [])
        self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        page.click(".copy-btn")
        self.assertEqual(page.evaluate("window.__copiedTexts"), ["01234567"])
        self.assertFalse(page.is_visible(".wait-code"))

    def test_threshold_cancel_immediate_copy_and_access_loss(self):
        self.open_list(9200)
        page = self.page
        self.assertFalse(page.is_visible(".wait-code"))
        page.click("#expirySettings")
        page.select_option("#expirySeconds", "10")
        page.click('#expiryDialog button[type="submit"]')
        page.click(".wait-code")
        page.click(".wait-code")
        self.assertEqual(page.evaluate("window.__copiedTexts"), [])
        page.click(".copy-btn")
        self.assertEqual(page.evaluate("window.__copiedTexts"), ["123456"])
        page.reload()
        page.click(".wait-code")
        page.evaluate("document.querySelector('#tbody').dispatchEvent(new Event('accesslost'))")
        self.assertFalse(page.is_visible(".wait-code"))
        self.assertTrue(page.is_disabled(".copy-btn"))
        self.assertEqual(page.get_attribute(".copy-btn", "data-code"), "")

    def test_refresh_error_cancels_wait_and_never_copies(self):
        self.open_list()
        page = self.page
        page.click(".wait-code")
        page.route("**/api/tokens/**", lambda route: route.fulfill(status=503, body=""))
        self.wake()
        page.wait_for_selector('#refreshStatus[data-state="error"]')
        self.assertTrue(page.is_disabled(".copy-btn"))
        self.assertFalse(page.is_visible(".wait-code"))
        self.assertEqual(page.evaluate("window.__copiedTexts"), [])

    def test_expired_response_preserves_wait_until_retry_and_offline_clears_result(self):
        self.open_list()
        page = self.page
        page.click(".wait-code")
        calls = []

        def respond(route):
            calls.append(1)
            late = len(calls) == 1
            route.fulfill(json={
                "remaining_ms": 0.001 if late else 25000,
                "items": [{"id": self.entry.pk, "code": "01234567", "period": 60, "remaining": 1 if late else 55}],
            })

        page.route("**/api/tokens/**", respond)
        self.wake()
        page.wait_for_selector('.wait-code[data-next="ready"]')
        self.assertEqual(len(calls), 2)
        self.assertIn(int(page.text_content(".token-life span")), range(53, 56))
        self.assertEqual(page.evaluate("window.__copiedTexts"), [])
        page.evaluate("window.dispatchEvent(new Event('offline'))")
        self.assertEqual(page.get_attribute(".copy-btn", "data-code"), "")
        self.assertFalse(page.is_visible(".wait-code"))
