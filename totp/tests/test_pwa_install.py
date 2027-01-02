from django.test import override_settings
from django.urls import reverse

from totp.models import Team, TeamMembership
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase


@override_settings(CSP_ENABLED=True, CSP_REPORT_ONLY=False)
class AppInstallTests(BrowserLiveServerTestCase):
    def test_install_event_requires_confirmation_and_is_single_use(self):
        page = self.page
        page.goto(reverse("dashboard"))
        trigger = page.locator("[data-install-app]")
        dialog = page.locator("#installApp")
        confirm = dialog.locator("[data-install-confirm]")
        page.evaluate("""() => {
            window.prompts = 0;
            window.offer = outcome => {
                const event = new Event('beforeinstallprompt', { cancelable: true });
                event.prompt = async () => {
                    window.prompts++;
                    if (outcome === 'error') throw new Error('unavailable');
                    return { outcome };
                };
                window.dispatchEvent(event);
            };
            window.offer('dismissed');
        }""")
        self.assertFalse(dialog.is_visible())
        trigger.click()
        self.assertTrue(confirm.is_visible())
        self.assertEqual(page.evaluate("window.prompts"), 0)
        confirm.click()
        self.assertEqual(page.evaluate("window.prompts"), 1)
        self.assertFalse(confirm.is_visible())
        self.assertIn("取消", dialog.get_by_role("status").inner_text())
        self.assertEqual(dialog.locator("[data-guide]:visible").count(), 1)
        page.keyboard.press("Escape")
        self.assertTrue(trigger.evaluate("el => el === document.activeElement"))

        trigger.click()
        self.assertFalse(confirm.is_visible())
        page.evaluate("window.offer('error')")
        confirm.click()
        self.assertIn("手动添加", dialog.get_by_role("status").inner_text())
        page.evaluate("window.offer('accepted')")
        confirm.click()
        self.assertFalse(dialog.is_visible())
        self.assertFalse(trigger.is_visible())

    def test_mobile_instructions_and_installation_from_browser(self):
        page = self.page
        page.set_viewport_size({"width": 320, "height": 568})
        page.add_init_script("Object.defineProperty(navigator, 'userAgent', {value: 'iPhone Safari'})")
        page.goto(reverse("dashboard"))
        page.click("[data-install-app]")
        self.assertTrue(page.is_visible('[data-guide="ios"]'))
        self.assertEqual(page.locator("[data-guide]:visible").count(), 1)
        self.assertTrue(page.locator("#installApp").evaluate("el => el.clientWidth >= el.scrollWidth"))
        page.evaluate("window.dispatchEvent(new Event('appinstalled'))")
        self.assertFalse(page.is_visible("#installApp"))
        self.assertFalse(page.is_visible("[data-install-app]"))

    def test_standalone_launch_and_unavailable_storage_do_not_break_home(self):
        page = self.page
        page.add_init_script("""
            Object.defineProperty(navigator, 'standalone', {value: true});
            Object.defineProperty(navigator, 'serviceWorker', {
                get() { throw new DOMException('unavailable', 'SecurityError'); }
            });
        """)
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(reverse("dashboard"))
        self.assertFalse(page.is_visible("[data-install-app]"))
        self.assertTrue(page.get_by_role("link", name="登录使用").is_visible())
        self.assertEqual(errors, [])

    def test_display_mode_change_closes_guide_and_restores_browser_entry(self):
        page = self.page
        page.add_init_script("""
            const originalMatchMedia = window.matchMedia.bind(window);
            window.matchMedia = query => {
                if (!query.includes('display-mode')) return originalMatchMedia(query);
                const media = new EventTarget();
                media.matches = false;
                window.changeDisplay = mode => {
                    media.matches = query.includes('(display-mode: ' + mode + ')');
                    media.dispatchEvent(new Event('change'));
                };
                return media;
            };
        """)
        page.goto(reverse("dashboard"))
        trigger = page.locator("[data-install-app]")
        for mode in ("standalone", "minimal-ui", "window-controls-overlay", "fullscreen"):
            with self.subTest(mode=mode):
                trigger.click()
                page.evaluate("mode => window.changeDisplay(mode)", mode)
                self.assertFalse(page.is_visible("#installApp"))
                self.assertFalse(trigger.is_visible())
                page.evaluate("window.changeDisplay('browser')")
                self.assertTrue(trigger.is_visible())

    def test_manual_install_copies_only_home_and_handles_denied_or_delayed_clipboard(self):
        page = self.page
        home = self._absolute_url(reverse("dashboard"))
        original = home + "?q=private-search#section"
        page.goto(original)
        trigger = page.locator("[data-install-app]")
        trigger.click()
        copy = page.get_by_role("button", name="复制首页地址")
        address = page.get_by_role("textbox", name="首页地址")
        status = page.locator("#installApp [role=status]")
        self.assertEqual(address.input_value(), home)
        copy.click()
        self.assertIn("已复制", status.inner_text())
        self.assertEqual(page.evaluate("window.__copiedTexts"), [home])

        page.evaluate("() => { navigator.clipboard.writeText = async () => { throw new Error('denied'); }; }")
        copy.click()
        self.assertIn("手动复制", status.inner_text())
        self.assertTrue(address.evaluate("""el => el === document.activeElement
            && el.selectionStart === 0 && el.selectionEnd === el.value.length"""))

        page.evaluate("""() => {
            navigator.clipboard.writeText = () => new Promise(resolve => window.finishCopy = resolve);
        }""")
        copy.click()
        self.assertFalse(copy.is_enabled())
        page.keyboard.press("Escape")
        trigger.click()
        page.evaluate("window.finishCopy()")
        self.assertTrue(copy.is_enabled())
        self.assertNotIn("已复制", status.inner_text())
        self.assertEqual(page.url, original)

    def test_landscape_safe_areas_keep_navigation_and_dialog_in_view(self):
        page = self.page
        page.set_viewport_size({"width": 800, "height": 375})
        page.goto(reverse("dashboard"))
        page.evaluate("""() => {
            document.documentElement.style.setProperty('--app-safe-left', '59px');
            document.documentElement.style.setProperty('--app-safe-bottom', '21px');
        }""")
        for selector in (".app-navbar-shell", ".welcome-copy", ".welcome-links", ".app-footer-shell"):
            with self.subTest(selector=selector):
                box = page.locator(selector).bounding_box()
                self.assertGreaterEqual(box["x"], 59)
                self.assertLessEqual(box["x"] + box["width"], 800 - 59)
        self.assertLessEqual(page.locator(".app-navbar-shell").bounding_box()["height"], 72)
        page.click("[data-install-app]")
        box = page.locator("#installApp").bounding_box()
        self.assertGreaterEqual(box["y"], 0)
        self.assertLessEqual(box["y"] + box["height"], 375 - 21)
        page.click("[data-copy-home]")
        self.assertIn("已复制", page.locator("#installApp [role=status]").inner_text())

    def test_install_available_from_codes_and_settings(self):
        user = self.user_model.objects.create_user(username="install-demo", password="StrongPass123!")
        page = self.page
        self._login_via_form(page, user.username, "StrongPass123!")
        for name in ("totp:list", "accounts:profile"):
            with self.subTest(name=name):
                page.goto(reverse(name))
                trigger = page.locator("[data-install-app]")
                self.assertEqual(trigger.count(), 1)
                if name == "totp:list":
                    page.click('#searchForm [data-bs-toggle="dropdown"]')
                trigger.click()
                self.assertTrue(page.is_visible("#installApp"))
                page.keyboard.press("/")
                self.assertFalse(page.is_visible("#q:focus"))
                page.keyboard.press("Escape")
                self.assertFalse(page.is_visible("#installApp"))
                if name == "totp:list":
                    page.wait_for_selector("#searchForm .dropdown-toggle:focus")

    def test_read_only_and_cross_team_views_do_not_require_management_access_to_install(self):
        user = self.user_model.objects.create_user(username="install-member", password="StrongPass123!")
        owner = self.user_model.objects.create_user(username="team-owner")
        team = Team.objects.create(owner=owner, name="Example")
        TeamMembership.objects.create(user=owner, team=team, role=TeamMembership.Role.OWNER)
        TeamMembership.objects.create(user=user, team=team, role=TeamMembership.Role.MEMBER)
        page = self.page
        self._login_via_form(page, user.username, "StrongPass123!")
        page.set_viewport_size({"width": 320, "height": 568})
        for space in ("teams", f"team:{team.pk}"):
            with self.subTest(space=space):
                url = reverse("totp:list", query={"space": space, "q": "example"})
                page.goto(url)
                self.assertEqual(page.locator("#addModal, .code-actions").count(), 0)
                self.assertTrue(page.get_by_role("link", name="我的团队", exact=True).is_visible())
                page.get_by_role("button", name="安装应用").click()
                page.click("[data-copy-home]")
                self.assertEqual(page.evaluate("window.__copiedText"), self._absolute_url(reverse("dashboard")))
                page.keyboard.press("Escape")
                self.assertEqual(page.url, self._absolute_url(url))
                self.assertEqual(page.input_value("#q"), "example")
