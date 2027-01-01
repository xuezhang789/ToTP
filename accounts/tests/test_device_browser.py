from datetime import timedelta
from unittest.mock import patch

from django.urls import reverse
from django.utils import timezone

from totp.models import TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.utils import encrypt_str


class DeviceBrowserTests(BrowserLiveServerTestCase):
    def setUp(self):
        super().setUp()
        self.user = self.user_model.objects.create_user(username="device_demo", password="StrongPass123!")
        TOTPEntry.objects.create(
            user=self.user, name="Mail", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        self._login_via_form(self.page, self.user.username, "StrongPass123!")
        self.page.wait_for_selector(".copy-btn:enabled")

    def test_profile_mobile_privacy_controls_and_desktop_links(self):
        page = self.page
        page.set_viewport_size({"width": 320, "height": 680})
        page.goto(reverse("accounts:profile"))
        page.click('.profile-jumps a[href="#privacySettings"]')
        page.wait_for_function("""() => {
            const top = document.querySelector('#privacyTitle').getBoundingClientRect().top;
            const nav = document.querySelector('.profile-jumps').getBoundingClientRect();
            const highlighted = document.querySelector('.profile-jumps a[aria-current="location"]');
            return location.hash === '#privacySettings' && highlighted?.hash === location.hash
                && top >= nav.bottom && top < innerHeight;
        }""", timeout=5000)
        self.assertEqual(page.locator('.profile-jumps a[aria-current="location"]').count(), 1)
        mask = page.locator("#maskDefault")
        mask.press("Space")
        self.assertTrue(mask.is_checked())
        minutes = page.locator("#idleMinutes")
        for value, valid in (("-1", False), ("0", True), ("1441", False), ("1440", True)):
            minutes.fill(value)
            self.assertEqual(minutes.evaluate("input => input.validity.valid"), valid, value)
        with page.expect_navigation():
            page.click("#privacySettings button[type=submit]")
        self.assertTrue(mask.is_checked())
        self.assertEqual(minutes.input_value(), "1440")

        # 高屏上最后两个分区可能同时可见，跳转后仍应标出选中的一栏。
        page.set_viewport_size({"width": 390, "height": 1100})
        for target in ("#security", "#accountData"):
            page.click(f'.profile-jumps a[href="{target}"]')
            page.wait_for_selector(f'.profile-jumps a[aria-current="location"][href="{target}"]')

        page.set_viewport_size({"width": 1280, "height": 900})
        self.assertGreater(
            page.locator("#security").bounding_box()["x"], page.locator("#personal").bounding_box()["x"],
        )
        for label, route in (
            ("登录设备", "accounts:devices"), ("通行密钥", "accounts:passkeys"),
            ("备份与恢复中心", "totp:backup_center"), ("分享链接", "totp:one_time_audit"),
        ):
            link = page.locator("a.profile-link").filter(has_text=label)
            self.assertEqual(link.get_attribute("href"), reverse(route))

    def test_mobile_settings_subpages_return_to_profile(self):
        page = self.page
        page.set_viewport_size({"width": 320, "height": 680})
        page.goto(reverse("accounts:profile"))
        for route in ("accounts:devices", "accounts:passkeys", "accounts:recovery",
                      "totp:backup_center", "totp:one_time_audit"):
            with self.subTest(route=route):
                entry = "accounts:passkeys" if route == "accounts:recovery" else route
                page.click(f'.profile-link[href="{reverse(entry)}"]')
                if route == "accounts:passkeys":
                    page.fill("#reauthPassword", "StrongPass123!")
                    page.click(".auth-submit-btn")
                elif route == "accounts:recovery":
                    page.click(f'main a[href="{reverse(route)}"]')
                page.wait_for_function("path => location.pathname === path", arg=reverse(route))
                header = page.locator(".settings-workspace > .account-header")
                self.assertTrue(header.locator("h1").is_visible())
                section = header.locator(".settings-sections a[aria-current]")
                self.assertEqual(section.count(), 1)
                self.assertEqual(section.get_attribute("href"), reverse(entry))
                # 测试环境不加载 Bootstrap，仅检查各页共用的标题和返回操作。
                self.assertTrue(header.evaluate(
                    "el => el.scrollWidth <= el.clientWidth && el.getBoundingClientRect().right <= innerWidth"
                ))
                header.get_by_role("link", name="返回账号设置", exact=True).click()
                self.assertEqual(page.evaluate("location.pathname"), reverse("accounts:profile"))
                self.assertEqual(page.evaluate("location.hash"), "#accountData" if route.startswith("totp:") else "#security")

    def test_recovery_sheet_cannot_print_an_empty_list_after_history_restore(self):
        page = self.page
        page.set_viewport_size({"width": 320, "height": 680})
        page.goto(reverse("accounts:recovery"))
        page.click(f'a[href^="{reverse("accounts:reauth")}"]')
        page.fill("#reauthPassword", "StrongPass123!")
        page.click(".auth-submit-btn")
        page.click('button[value="generate"]')
        page.wait_for_selector("#printRecovery")
        self.assertEqual(page.locator("#recoveryCodes code").count(), 8)
        page.evaluate("""() => {
            for (const event of ['pagehide', 'pageshow']) {
                window.dispatchEvent(new PageTransitionEvent(event, { persisted: true }));
            }
        }""")
        self.assertEqual(page.locator("#recoveryCodes code").count(), 0)
        self.assertFalse(page.is_visible("#printRecovery"))
        self.assertIn("无法再次查看", page.inner_text("#issuedHint"))
        page.get_by_role("link", name="返回恢复码管理").click()
        page.wait_for_selector("#availableTitle")
        self.assertEqual(self.user.recovery_codes.count(), 8)

    def test_remote_logout_detected_when_static_page_resumes(self):
        page = self.page
        page.goto(reverse("accounts:devices"))
        page.wait_for_selector("#loginHistory")
        page.evaluate("""() => {
            Object.defineProperty(document, 'hidden', {configurable: true, value: true});
            document.dispatchEvent(new Event('visibilitychange'));
        }""")
        self.client.force_login(self.user)
        self.client.post(reverse("accounts:device_revoke"), {"device": "others"})
        page.evaluate("delete document.hidden; document.dispatchEvent(new Event('visibilitychange'))")
        page.wait_for_url(f"**{reverse('accounts:login')}**")
        self.assertIn("此设备的登录已失效", page.inner_text("main"))

    def test_manual_lock_failure_can_retry_and_close_other_tabs(self):
        page = self.page
        other = self.context.new_page()
        other.goto(reverse("accounts:devices"))
        page.route("**" + reverse("accounts:logout"), lambda route: route.abort(), times=1)
        page.click("#lockNow")
        page.wait_for_selector('main [role="alert"]')
        self.assertIn("暂时无法确认此设备已退出", page.inner_text("main"))
        self.assertEqual(page.locator(".copy-btn").count(), 0)
        self.assertTrue(other.is_visible("#loginHistory"))
        page.get_by_role("button", name="重新锁定").click()
        for tab in (page, other):
            tab.wait_for_url(f"**{reverse('accounts:login')}**")

    def test_new_timeout_is_picked_up_on_a_previously_unlocked_settings_page(self):
        page = self.page
        page.goto(reverse("accounts:devices"))
        other = self.context.new_page()
        other.goto(reverse("accounts:profile"))
        other.fill("#idleMinutes", "1")
        with other.expect_navigation():
            other.click("#privacySettings button")
        touch = reverse("accounts:touch")
        with page.expect_response(lambda resp: resp.url.endswith(touch)) as probe:
            page.evaluate("window.dispatchEvent(new Event('online'))")
        self.assertEqual(probe.value.header_value("X-Idle-Timeout"), "60")
        self.assertIn("check=1", probe.value.request.post_data)
        with page.expect_response(lambda resp: resp.url.endswith(touch)) as response:
            page.click("#loginHistory h2")
        self.assertIn("check=0", response.value.request.post_data)

    def test_failed_periodic_check_does_not_discard_page_or_restart_login(self):
        page = self.page
        page.goto(reverse("accounts:devices"))
        touch = reverse("accounts:touch")
        page.route("**" + touch, lambda route: route.fulfill(status=503), times=1)
        with page.expect_response(lambda resp: resp.url.endswith(touch)) as probe:
            page.evaluate("window.dispatchEvent(new Event('online'))")
        self.assertEqual(probe.value.status, 503)
        with page.expect_response(lambda resp: resp.url.endswith(touch)) as probe:
            page.evaluate("window.dispatchEvent(new Event('online'))")
        self.assertEqual(probe.value.status, 204)
        self.assertTrue(page.is_visible("#loginHistory"))

    def _pause_idle_probe(self):
        self.client.force_login(self.user)
        self.client.post(reverse("accounts:privacy"), {"minutes": "1"})
        page = self.page
        page.goto(reverse("accounts:devices"))
        page.evaluate("""() => {
            const fetch = window.fetch;
            window.fetch = async (url, options) => {
                const result = await fetch(url, options);
                if (options?.body?.get?.('check') === '1') {
                    window.fetch = fetch;
                    await new Promise(resolve => window.releaseProbe = resolve);
                }
                return result;
            };
            window.dispatchEvent(new Event('online'));
        }""")
        page.wait_for_function("!!window.releaseProbe")

    def test_interaction_during_a_slow_probe_still_refreshes_activity(self):
        self._pause_idle_probe()
        page = self.page
        touch = reverse("accounts:touch")
        page.click("#loginHistory h2")
        with page.expect_response(lambda resp: resp.url.endswith(touch), timeout=3000) as activity:
            page.evaluate("window.releaseProbe()")
        self.assertEqual(activity.value.status, 204)
        self.assertIn("check=0", activity.value.request.post_data)

    def test_idle_deadline_during_a_slow_probe_needs_a_fresh_result(self):
        self._pause_idle_probe()
        page = self.page
        page.evaluate("""() => {
            const now = Date.now;
            Date.now = () => now() + 65000;
            document.dispatchEvent(new Event('visibilitychange'));
            document.addEventListener('sessionverified', () => sessionStorage.prematureResume = '1');
        }""")
        self.assertTrue(page.evaluate("document.body.hidden"))
        with patch("accounts.privacy.timezone.now", return_value=timezone.now() + timedelta(seconds=65)):
            page.evaluate("window.releaseProbe()")
            page.wait_for_url(f"**{reverse('accounts:login')}**")
        self.assertIsNone(page.evaluate("sessionStorage.getItem('prematureResume')"))
        self.assertIn("长时间未操作，已自动锁定", page.inner_text("main"))

    def test_default_mask_enabled_elsewhere_hides_codes_during_use(self):
        self.client.force_login(self.user)
        self.client.post(reverse("accounts:privacy"), {"minutes": "1"})
        page = self.page
        page.reload()
        page.wait_for_selector(".copy-btn:enabled")
        self.assertRegex(page.inner_text(".code-text > span"), r"^\d{6}$")
        self.client.post(reverse("accounts:privacy"), {"minutes": "1", "mask": "1"})
        page.click("#q")
        page.wait_for_selector('#maskCodes[aria-pressed="true"]')
        self.assertEqual(page.inner_text(".code-text > span"), "••••••")

    def test_idle_deadline_after_background_requires_login_again(self):
        self.client.force_login(self.user)
        self.client.post(reverse("accounts:privacy"), {"minutes": "1"})
        page = self.page
        page.goto(reverse("accounts:devices"))
        page.evaluate("""() => {
            Object.defineProperty(document, 'hidden', {configurable: true, value: true});
            document.dispatchEvent(new Event('visibilitychange'));
        }""")
        later = timezone.now() + timedelta(seconds=65)
        with patch("accounts.privacy.timezone.now", return_value=later):
            page.evaluate("""() => {
                const now = Date.now;
                Date.now = () => now() + 65000;
                delete document.hidden;
                document.dispatchEvent(new Event('visibilitychange'));
            }""")
            page.wait_for_url(f"**{reverse('accounts:login')}**")
        self.assertIn("长时间未操作，已自动锁定", page.inner_text("main"))

    def test_hidden_list_recovers_when_another_tab_extended_the_deadline(self):
        self.client.force_login(self.user)
        self.client.post(reverse("accounts:privacy"), {"minutes": "1"})
        page = self.page
        page.reload()
        page.wait_for_selector(".copy-btn:enabled")
        page.evaluate("""() => {
            const now = Date.now;
            Date.now = () => now() + 65000;
            Object.defineProperty(document, 'hidden', {configurable: true, value: true});
            document.dispatchEvent(new Event('visibilitychange'));
            const viewer = document.querySelector('#tbody').dataset.viewer;
            window.listener = new BroadcastChannel('workspace-' + viewer);
            window.listener.onmessage = event => window.lastDeadline = event.data;
            const fetch = window.fetch;
            window.earlyRefresh = false;
            window.verified = 0;
            document.addEventListener('sessionverified', () => window.verified++);
            window.fetch = (url, options) => {
                if (document.body.hidden && options?.headers?.['X-List-Viewer']) window.earlyRefresh = true;
                return fetch(url, options);
            };
        }""")
        self.assertTrue(page.evaluate("document.body.hidden"))
        other = self.context.new_page()
        other.add_init_script("const now = Date.now; Date.now = () => now() + 65000;")
        other.goto(reverse("accounts:devices"))
        other.click("#loginHistory h2")
        page.wait_for_function("window.lastDeadline > Date.now()")
        with page.expect_response(lambda resp: resp.url.endswith(reverse("accounts:touch"))) as probe:
            page.evaluate("delete document.hidden; document.dispatchEvent(new Event('visibilitychange'))")
        self.assertIn("check=1", probe.value.request.post_data)
        page.wait_for_selector(".copy-btn:enabled")
        self.assertFalse(page.evaluate("document.body.hidden"))
        self.assertFalse(page.evaluate("window.earlyRefresh"))
        self.assertEqual(page.evaluate("window.verified"), 1)
