import json
from pathlib import Path

from django.contrib.staticfiles import finders
from django.templatetags.static import static
from django.test import RequestFactory, SimpleTestCase, override_settings
from django.urls import reverse
from django.views import csrf, defaults

from totp.tests.test_browser_e2e import BrowserLiveServerTestCase


class BrandPageTests(SimpleTestCase):
    def test_homepage_has_responsive_art_and_local_icons(self):
        response = self.client.get(reverse("dashboard"))
        self.assertContains(response, "一处管理，随时取用")
        self.assertContains(response, 'fetchpriority="high"', count=1)
        self.assertNotContains(response, "bootstrap.min.css")
        self.assertContains(response, static("js/shell.js"), count=1)
        self.assertNotContains(response, static("js/ui.js"))
        self.assertNotContains(response, "authenticator.svg")
        self.assertContains(response, 'rel="apple-touch-icon"', count=1)
        self.assertContains(response, 'rel="manifest"', count=1)
        manifest = json.loads(Path(finders.find("brand/app.webmanifest")).read_text())
        self.assertEqual(manifest["display"], "standalone")
        for key in ("id", "start_url", "scope"):
            self.assertEqual(manifest[key], reverse("dashboard"))
        self.assertEqual(
            [entry["url"] for entry in manifest["shortcuts"]],
            [reverse("totp:list"), reverse("totp:teams")],
        )
        regular = {icon["sizes"] for icon in manifest["icons"] if icon.get("purpose", "any") == "any"}
        self.assertTrue({"192x192", "512x512"} <= regular)
        self.assertTrue(any(icon.get("purpose") == "maskable" for icon in manifest["icons"]))
        for icon in manifest["icons"]:
            self.assertTrue(finders.find("brand/" + icon["src"]))
        for theme in ("light", "dark"):
            for width in (360, 720, 1080, 1536):
                image = f"brand/dial-{theme}-{width}.webp"
                self.assertTrue(finders.find(image))
                self.assertContains(response, f"{static(image)} {width}w")

    def test_homepage_shortcuts_follow_external_tool_setting(self):
        login = reverse("accounts:login")
        for enabled in (False, True):
            with self.subTest(enabled=enabled), override_settings(EXTERNAL_TOOL_ENABLED=enabled):
                response = self.client.get(reverse("dashboard"))
                navigation = response.content.decode().partition('id="guestLinks"')[2].partition("</ul>")[0]
                self.assertIn(f'href="{reverse("help")}"', navigation)
                self.assertNotIn('href="#guide"', navigation)
                shortcuts = response.content.decode().partition('class="welcome-links"')[2].partition("</nav>")[0]
                self.assertEqual(shortcuts.count('class="welcome-link"'), 3 if enabled else 2)
                for target in ("totp:list", "totp:teams"):
                    self.assertIn(f'href="{login}?next={reverse(target)}"', shortcuts)
                self.assertEqual(reverse("totp:external_totp_tool") in shortcuts, enabled)

    def test_branded_errors_do_not_echo_request_or_exception(self):
        request = RequestFactory().get("/private-test-path/")
        for handler, status in (
            (defaults.bad_request, 400), (defaults.permission_denied, 403),
            (defaults.page_not_found, 404), (defaults.server_error, 500), (csrf.csrf_failure, 403),
        ):
            with self.subTest(status=status, handler=handler.__name__):
                args = () if handler == defaults.server_error else (Exception("test-debug-reason"),)
                if handler == csrf.csrf_failure:
                    args = ("test-debug-reason",)
                response = handler(request, *args)
                self.assertContains(response, "返回首页", status_code=status)
                self.assertNotContains(response, "private-test-path", status_code=status)
                self.assertNotContains(response, "test-debug-reason", status_code=status)
                self.assertNotContains(response, "<script", status_code=status)


class BrandNavigationTests(BrowserLiveServerTestCase):
    @override_settings(EXTERNAL_TOOL_ENABLED=True)
    def test_guest_navigation_icons_across_breakpoints(self):
        page = self.page
        page.goto(self._absolute_url(reverse("dashboard")))
        for width in (1200, 820, 320):
            with self.subTest(width=width):
                page.set_viewport_size({"width": width, "height": 740})
                if page.is_visible(".guest-toggle"):
                    page.click(".guest-toggle")
                links = page.locator(".guest-nav .nav-link")
                self.assertEqual(links.count(), 4)
                for link in links.all():
                    icon = link.locator('svg[aria-hidden="true"]')
                    self.assertTrue(icon.is_visible(), link.inner_text())
                    self.assertTrue(icon.evaluate("svg => svg.getBBox().width > 0"), link.inner_text())
                self.assertTrue(page.locator(".app-navbar-shell").evaluate(
                    "el => el.scrollWidth <= el.clientWidth && document.documentElement.scrollWidth <= innerWidth"
                ))

    @override_settings(EXTERNAL_TOOL_ENABLED=True)
    def test_homepage_controls_fit_with_larger_text_and_landscape_insets(self):
        page = self.page
        page.goto(self._absolute_url(reverse("dashboard")))
        page.evaluate("document.documentElement.style.fontSize = '20px'")
        for width, height, inset in ((320, 640, 0), (390, 844, 0), (768, 1024, 0),
                                     (844, 390, 58), (992, 768, 0), (1180, 820, 0)):
            with self.subTest(width=width):
                page.set_viewport_size({"width": width, "height": height})
                page.evaluate("x => document.documentElement.style.setProperty('--app-safe-inline', x + 'px')", inset)
                self.assertTrue(page.evaluate("""() => {
                    const box = el => el.getBoundingClientRect();
                    const bar = document.querySelector('.app-navbar-shell');
                    const demo = box(document.querySelector('.welcome-demo'));
                    return bar.scrollWidth <= bar.clientWidth &&
                        bar.offsetHeight <= parseFloat(getComputedStyle(bar).minHeight) + 1 &&
                        [...document.querySelectorAll('.welcome-actions > *')].every(el => {
                            const r = box(el);
                            return !r.width || r.right <= demo.left || r.bottom <= demo.top || r.top >= demo.bottom;
                        });
                }"""))

    def test_mobile_guide_keyboard_and_demo_refresh(self):
        page = self.page
        page.set_viewport_size({"width": 320, "height": 740})
        page.clock.install(time="2026-01-01T12:00:00Z")
        page.clock.pause_at("2026-01-01T12:00:28Z")
        page.goto(self._absolute_url(reverse("dashboard")))
        page.locator('input[name="guide-step"]:checked').focus()
        for step in ("enable", "add", "verify"):
            if step != "enable":
                page.keyboard.press("ArrowDown")
            self.assertTrue(page.locator(f"#guide-{step}").is_checked())
            self.assertEqual(page.locator(".guide-window:visible").count(), 1)
            self.assertTrue(page.is_visible(f".guide-window.guide-{step}"))
        code = page.inner_text(".guide-code")
        self.assertEqual(code, page.inner_text(".welcome-demo strong"))
        page.clock.fast_forward(2000)
        self.assertNotEqual(page.inner_text(".guide-code"), code)
        self.assertEqual(page.inner_text(".guide-code"), page.inner_text(".welcome-demo strong"))
        self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))

    def test_theme_follows_system_until_manually_changed_and_syncs_tabs(self):
        def check_art(tab, theme, *, first_load=False):
            tab.wait_for_function("""theme => {
                const image = document.getElementById('brandDial');
                return image.complete && image.naturalWidth && image.currentSrc.includes('/dial-' + theme + '-');
            }""", arg=theme)
            if first_load:
                self.assertEqual(tab.evaluate("""performance.getEntriesByType('resource')
                    .filter(entry => entry.name.endsWith('.webp')).length"""), 1)

        page = self.page
        page.set_viewport_size({"width": 320, "height": 680})
        page.emulate_media(color_scheme="dark")
        page.goto(self._absolute_url(reverse("dashboard")))
        check_art(page, "dark", first_load=True)
        toggle = page.locator("#themeToggle")
        self.assertEqual(toggle.get_attribute("aria-pressed"), "true")
        self.assertEqual(toggle.get_attribute("title"), "切换到浅色模式")
        self.assertTrue(toggle.evaluate("el => el.offsetWidth >= 44 && el.offsetHeight >= 44"))
        page.emulate_media(color_scheme="light")
        page.wait_for_selector('#themeToggle[aria-pressed="false"]')
        check_art(page, "light")
        toggle.press("Space")
        check_art(page, "dark")
        self.assertEqual(page.locator("html").get_attribute("data-bs-theme"), "dark")
        self.assertEqual(page.locator('meta[name="theme-color"]').get_attribute("content"), "#0b1426")
        page.reload()
        self.assertEqual(toggle.get_attribute("aria-pressed"), "true")
        check_art(page, "dark", first_load=True)

        other = self.context.new_page()
        other.emulate_media(color_scheme="light")
        other.goto(self._absolute_url(reverse("accounts:login")))
        self.assertEqual(other.locator("#themeToggle").get_attribute("aria-pressed"), "true")
        check_art(other, "dark", first_load=True)
        other.click("#themeToggle")
        page.wait_for_selector('#themeToggle[aria-pressed="false"]')
        check_art(other, "light")
        check_art(page, "light")
        page.emulate_media(color_scheme="dark")
        page.reload()
        self.assertEqual(page.locator("html").get_attribute("data-bs-theme"), "light")

    def test_theme_works_when_browser_blocks_storage(self):
        page = self.page
        page.emulate_media(color_scheme="light")
        page.add_init_script("""Object.defineProperty(window, 'localStorage', {
            get() { throw new DOMException('Storage unavailable', 'SecurityError'); }
        })""")
        page.goto(self._absolute_url(reverse("dashboard")))
        page.click("#themeToggle")
        self.assertEqual(page.locator("html").get_attribute("data-bs-theme"), "dark")
        page.click("#themeToggle")
        self.assertEqual(page.locator("html").get_attribute("data-bs-theme"), "light")

    def test_shared_ui_timeout_and_visible_focus_fallback(self):
        page = self.page
        page.add_init_script("Object.defineProperty(AbortSignal, 'timeout', { value: undefined })")
        page.goto(self._absolute_url(reverse("accounts:login")))
        self.assertTrue(page.evaluate("""async () => {
            const signal = window.appTimeoutSignal(5);
            await new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
            return signal.aborted;
        }"""))
        page.evaluate("""() => {
            const modal = document.createElement('div');
            modal.innerHTML = '<input data-autofocus disabled><div class="modal-body">' +
                '<input hidden required><input id="visible-field" required></div>';
            document.body.appendChild(modal);
            modal.dispatchEvent(new Event('shown.bs.modal', { bubbles: true }));
        }""")
        self.assertTrue(page.is_visible('#visible-field:focus'))

    def test_guest_menu_keyboard_escape_and_help(self):
        page = self.page
        page.set_viewport_size({"width": 320, "height": 740})
        page.goto(self._absolute_url(reverse("dashboard")))
        toggle = page.locator(".guest-toggle")
        self.assertTrue(page.is_hidden("#guestLinks"))
        self.assertTrue(toggle.locator(".menu-close").is_hidden())
        title = page.locator("#welcome-title")
        title_top = title.bounding_box()["y"]
        toggle.press("ArrowDown")
        self.assertTrue(page.is_visible("#guestLinks a:focus"))
        self.assertTrue(toggle.locator(".menu-close").is_visible())
        self.assertTrue(toggle.locator(".menu-open").is_hidden())
        self.assertEqual(title.bounding_box()["y"], title_top)
        page.keyboard.press("Escape")
        self.assertTrue(page.is_hidden("#guestLinks"))
        self.assertTrue(toggle.evaluate("el => document.activeElement === el"))
        toggle.click()
        toggle.evaluate("el => el.blur()")
        page.keyboard.press("Escape")
        self.assertTrue(page.is_hidden("#guestLinks"))
        toggle.click()
        help_link = page.locator("#guestLinks").get_by_role("link", name="帮助", exact=True)
        help_link.click()
        page.wait_for_url(self._absolute_url(reverse("help")))
        self.assertEqual(page.locator("main h1").inner_text(), "使用帮助")
        self.assertTrue(page.is_hidden("#guestLinks"))
        page.set_viewport_size({"width": 1200, "height": 840})
        self.assertTrue(page.is_visible("#guestLinks"))
        self.assertTrue(toggle.is_hidden())
        self.assertEqual(help_link.get_attribute("aria-current"), "page")
