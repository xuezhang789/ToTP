from django.urls import reverse

from totp.models import TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.utils import encrypt_str


class ListPreferenceBrowserTests(BrowserLiveServerTestCase):
    def setUp(self):
        super().setUp()
        user = self.user_model.objects.create_user(username="pref_demo", password="StrongPass123!")
        for name in ("Alpha", "Bravo"):
            TOTPEntry.objects.create(user=user, name=name, secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"))
        self._login_via_form(self.page, user.username, "StrongPass123!")
        self.page.wait_for_selector(".copy-btn:enabled")

    def test_manual_mask_survives_navigation_and_sort_override_survives_search(self):
        page = self.page
        page.click("#maskCodes")
        with page.expect_navigation():
            page.select_option("#sortForm select", "custom")
        page.wait_for_selector(".copy-btn:enabled")
        self.assertEqual(page.locator(".code-text > span").first.inner_text(), "••••••")
        page.goto(self._absolute_url(reverse("totp:list")) + "?sort=name")
        page.fill("#q", "Alpha")
        page.click("#searchBtn")
        page.wait_for_function("document.querySelectorAll('.entry-name').length === 1")
        self.assertIn("sort=name", page.url)
        self.assertEqual(page.get_attribute("#maskCodes", "aria-pressed"), "true")
        page.click("#maskCodes")
        page.reload()
        page.wait_for_selector(".copy-btn:enabled")
        self.assertEqual(page.get_attribute("#maskCodes", "aria-pressed"), "false")

    def test_opening_preferences_during_search_keeps_the_latest_keyword(self):
        page = self.page
        page.goto(self._absolute_url(reverse("totp:list")) + "?sort=name")
        page.evaluate("""() => {
            const q = document.getElementById('q');
            q.value = 'Alpha';
            q.dispatchEvent(new Event('input'));
            document.querySelector('.entry-pref').click();
        }""")
        self.assertEqual(page.inner_text("#preferenceAccount"), "Alpha")
        self.assertIn("q=Alpha", page.get_attribute("#preferenceDialog form", "action"))
        # 切回前台先恢复验证码，原生偏好弹窗未关闭前不替换正在编辑的列表。
        page.evaluate("""() => {
            Object.defineProperty(document, 'hidden', {configurable: true, value: true});
            document.dispatchEvent(new Event('visibilitychange'));
            delete document.hidden;
            document.dispatchEvent(new Event('visibilitychange'));
        }""")
        self.assertIsNone(page.get_attribute(".token-panel", "aria-busy"))
        page.wait_for_selector(".copy-btn:enabled")
        self.assertEqual(page.locator(".entry-name").count(), 2)
        page.check('#preferenceDialog [name="favorite"]')
        with page.expect_navigation():
            page.click('#preferenceDialog button[type="submit"]')
        page.wait_for_selector('.entry-pref[data-favorite="1"]')
        self.assertEqual(page.input_value("#q"), "Alpha")
        self.assertIn("sort=name", page.url)
        self.assertEqual(page.locator(".entry-name").all_text_contents(), ["Alpha"])

    def test_enter_saves_rename_and_reorders_while_invalid_details_expand(self):
        page = self.page
        page.goto(self._absolute_url(reverse("totp:list")) + "?sort=name")
        page.locator(".token-toggle").first.click()
        page.locator(".rename-btn").first.click()
        page.click("#renameForm summary")
        page.fill('#renameForm [name=website]', "invalid")
        page.click("#renameForm summary")
        page.press("#renameNameInput", "Enter")
        page.wait_for_selector('#renameForm details[open] [name=website]:focus')
        page.fill('#renameForm [name=website]', "https://example.org")
        page.fill("#renameNameInput", "Zulu")
        page.press("#renameNameInput", "Enter")
        page.wait_for_function("document.querySelector('.entry-name').textContent === 'Bravo'")
        self.assertIn("Zulu", page.locator(".reveal-code").last.get_attribute("aria-label"))
