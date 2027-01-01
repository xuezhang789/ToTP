from django.urls import reverse

from totp.tests.test_browser_e2e import BrowserLiveServerTestCase


class ShellNavigationTests(BrowserLiveServerTestCase):
    def test_keyboard_can_skip_navigation_without_starting_progress(self):
        page = self.page
        page.set_viewport_size({"width": 320, "height": 640})
        page.goto(reverse("dashboard"))
        page.keyboard.press("Tab")
        page.wait_for_selector(".app-skip-link:focus")
        page.keyboard.press("Enter")
        page.wait_for_selector("main:focus")
        self.assertIsNone(page.get_attribute("main", "aria-busy"))
        self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))

    def test_link_without_new_document_does_not_leave_page_busy(self):
        page = self.page
        page.clock.install()
        page.goto(reverse("dashboard"))
        page.route("**/no-content/", lambda route: route.fulfill(status=204))
        with page.expect_response("**/no-content/"):
            page.evaluate("""() => {
                const link = document.createElement('a');
                link.href = '/no-content/';
                link.id = 'noContent';
                document.body.append(link);
                link.click();
            }""")
        self.assertEqual(page.get_attribute("main", "aria-busy"), "true")
        page.clock.fast_forward(15100)
        self.assertIsNone(page.get_attribute("#noContent", "aria-disabled"))
        self.assertIsNone(page.get_attribute("main", "aria-busy"))
        self.assertFalse(page.locator(".app-nav-busy, .app-nav-pending, .app-nav-progress.is-active").count())

    def test_mobile_menu_still_works_without_external_assets(self):
        user = self.user_model.objects.create_user(username="nav_mobile", password="StrongPass123!")
        # 新建不带 Bootstrap 测试桩的页面，模拟 CDN 资源均不可用。
        page = self._browser.new_page(base_url=self.live_server_url, viewport={"width": 375, "height": 720})
        self.addCleanup(page.close)
        page.set_default_timeout(6000)
        page.route("https://cdn.jsdelivr.net/**", lambda route: route.abort())
        page.route("https://accounts.google.com/**", lambda route: route.abort())
        self._login_via_form(page, user.username, "StrongPass123!")
        page.goto(reverse("accounts:profile"))
        toggle = page.locator('.app-navbar-toggler')
        self.assertFalse(page.locator('#nav').is_visible())
        self.assertFalse(page.locator('#appConfirmModal').is_visible())
        toggle.click()
        self.assertEqual(toggle.get_attribute('aria-expanded'), 'true')
        self.assertTrue(page.locator('#navbarLogoutButton').is_visible())
        page.keyboard.press("Escape")
        self.assertEqual(toggle.get_attribute('aria-expanded'), 'false')
        page.wait_for_selector(".app-navbar-toggler:focus")
