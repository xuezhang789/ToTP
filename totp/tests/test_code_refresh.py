from django.test import override_settings
from django.urls import reverse

from totp.models import TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.utils import encrypt_str


class CodeRefreshTests(BrowserLiveServerTestCase):
    def open_list(self, *names):
        user = self.user_model.objects.create_user(username="refresh_demo", password="StrongPass123!")
        entries = [
            TOTPEntry.objects.create(user=user, name=name, secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"))
            for name in names
        ]
        self.page.route("**/api/tokens/**", lambda route: route.fulfill(json={
            "remaining_ms": 29000, "items": [{"id": e.pk, "code": "123456"} for e in entries],
        }))
        self._login_via_form(self.page, user.username, "StrongPass123!")
        self.page.wait_for_selector(".copy-btn:enabled")
        return entries

    def defer_copy(self):
        self.page.evaluate("""() => {
            window.feedback = [];
            window.appAnnounce = text => feedback.push(text);
            window.appToast = (type, text) => feedback.push(text);
            navigator.clipboard.writeText = () => new Promise(resolve => { window.finishCopy = resolve; });
        }""")

    def test_entry_delimiters_preserve_original_text_and_full_service_name(self):
        cases = [
            ("GitHub·工作", "GitHub", "工作", ".bi-github"),
            ("Open AI　·  私人", "Open AI", "私人", 'use[href$="#openai"]'),
            ("Google ： 工作", "Google", "工作", ".bi-google"),
        ]
        self.open_list(*(name for name, *_ in cases))
        for name, provider, account, icon in cases:
            with self.subTest(name=name):
                label = self.page.locator(f'.entry-name[title="{name}"]')
                self.assertEqual(label.text_content(), name)
                self.assertEqual(label.locator("b").all_text_contents(), [provider])
                self.assertEqual(label.inner_text(), f"{provider}\n{account}")
                self.assertEqual(self.page.locator(".token-identity").filter(has=label).locator(icon).count(), 1)

    def test_old_copy_completion_does_not_mark_the_next_code_as_copied(self):
        entry, = self.open_list("Mail")
        page = self.page
        self.defer_copy()
        page.click(".copy-btn")
        page.route("**/api/tokens/**", lambda route: route.fulfill(json={
            "remaining_ms": 25000, "items": [{"id": entry.pk, "code": "01234567"}],
        }))
        page.evaluate("document.querySelector('#tbody').dispatchEvent(new Event('refreshcodes'))")
        page.wait_for_selector('.copy-btn[data-code="01234567"]')
        page.evaluate("finishCopy()")
        self.assertEqual(page.locator(".copy-btn .bi-check-lg").count(), 0)
        self.assertEqual(page.evaluate("feedback"), [])

    def test_window_switch_hides_revealed_code_and_wake_checks_expiry(self):
        entry, = self.open_list("Mail")
        page = self.page
        page.click("#maskCodes")
        page.click(".reveal-code")
        self.assertEqual(page.text_content(".code-text"), "123456")
        page.evaluate("window.dispatchEvent(new Event('blur'))")
        self.assertEqual(page.text_content(".code-text"), "••••••")
        page.route("**/api/tokens/**", lambda route: route.fulfill(json={
            "remaining_ms": 24000, "items": [{"id": entry.pk, "code": "65432100"}],
        }))
        self.assertTrue(page.evaluate("""() => {
            const now = Date.now;
            Date.now = () => now() + 31000;
            window.dispatchEvent(new Event('focus'));
            return document.querySelector('.copy-btn').disabled;
        }"""))
        page.wait_for_selector('.copy-btn[data-code="65432100"]')
        self.assertEqual(page.text_content(".code-text"), "••••••••")
        page.click(".copy-btn")
        self.assertEqual(page.evaluate("window.__copiedTexts"), ["65432100"])

    @override_settings(EXTERNAL_TOOL_ENABLED=True)
    def test_expiry_during_quick_tool_refresh_preserves_busy_state(self):
        page = self.page
        page.route("**" + reverse("totp:external_totp"), lambda route: route.fulfill(json={
            "ok": True, "digits": 6, "period": 30, "timestamp": 1700000000,
            "code": "123456", "remaining_ms": 25000,
        }))
        page.goto(reverse("totp:external_totp_tool"))
        page.get_by_text("本站计算", exact=True).click()
        page.fill("#secret-input", "TESTINPUT")
        page.click("#refresh-btn")
        page.wait_for_selector("#copy-btn:enabled")
        result = page.evaluate("""() => {
            let calls = 0;
            window.fetch = () => {
                calls++;
                return new Promise(() => {});
            };
            document.querySelector('#refresh-btn').click();
            const now = Date.now;
            Date.now = () => now() + 31000;
            window.dispatchEvent(new Event('focus'));
            return [calls, document.querySelector('#quickStatus').textContent,
                    document.querySelector('#otp-code').textContent, document.querySelector('#copy-btn').disabled];
        }""")
        self.assertEqual(result, [1, "刷新中…", "••••••", True])

    def test_hidden_session_waits_for_verification_and_recovers_from_denied_copy(self):
        self.open_list("Mail")
        page = self.page
        page.evaluate("""() => {
            document.body.hidden = true;
            const tbody = document.querySelector('#tbody');
            tbody.dispatchEvent(new Event('accesslost'));
            tbody.dispatchEvent(new Event('refreshcodes'));
        }""")
        self.assertEqual(page.get_attribute("#manualRefreshBtn", "aria-busy"), "false")
        self.assertEqual(page.get_attribute(".copy-btn", "data-code"), "")
        page.evaluate("document.body.hidden = false; document.dispatchEvent(new Event('sessionverified'))")
        page.wait_for_selector(".copy-btn:enabled")
        page.evaluate("""() => {
            const write = navigator.clipboard.writeText;
            navigator.clipboard.writeText = () => {
                navigator.clipboard.writeText = write;
                return Promise.reject(new Error('denied'));
            };
        }""")
        page.click(".copy-btn")
        page.wait_for_selector(".copy-btn .bi-exclamation-circle", state="attached")
        page.click(".copy-btn")
        page.wait_for_selector(".copy-btn .bi-check-lg", state="attached")
        self.assertEqual(page.evaluate("window.__copiedTexts"), ["123456"])

    def test_repeated_expiry_in_transit_backs_off_without_losing_other_codes(self):
        self.check_partial_refresh()

    def test_partial_refresh_failure_preserves_other_valid_codes(self):
        self.check_partial_refresh(status=503)

    def check_partial_refresh(self, status=None):
        first, other = self.open_list("Slow", "Other")
        calls = []

        def respond(route):
            calls.append(route.request.url)
            if len(calls) == 2 and status:
                route.fulfill(status=status, body="")
                return
            if len(calls) > 2:
                route.fulfill(json={"remaining_ms": 15000, "items": [{"id": first.pk, "code": "654321"}]})
                return
            route.fulfill(json={"remaining_ms": 0.001, "items": [
                {"id": first.pk, "period": 15, "remaining": 1, "code": "123456"},
                {"id": other.pk, "period": 60, "remaining": 45, "code": "01234567"},
            ]})

        page = self.page
        page.route("**/api/tokens/**", respond)
        page.evaluate("document.querySelector('#tbody').dispatchEvent(new Event('refreshcodes'))")
        page.wait_for_selector('#refreshStatus[data-state="error"]:enabled', timeout=2500)
        self.assertEqual(len(calls), 2)
        self.assertIn(f"ids={first.pk}&", calls[1])
        self.assertEqual(page.locator(".copy-btn:enabled").get_attribute("data-code"), "01234567")
        self.assertEqual(page.locator(".copy-btn:disabled").get_attribute("data-code"), "")
        page.click(".copy-btn:enabled")
        self.assertEqual(page.evaluate("window.__copiedTexts"), ["01234567"])
        page.click("#refreshStatus")
        page.wait_for_selector('.copy-btn[data-code="654321"]')
        self.assertIn(f"ids={first.pk}&", calls[2])
        self.assertEqual(page.locator(".copy-btn:enabled").count(), 2)
        self.assertEqual(page.get_attribute("#refreshStatus", "data-state"), "ok")

    @override_settings(EXTERNAL_TOOL_ENABLED=True)
    def test_quick_tool_fits_eight_digits_and_three_digit_timer(self):
        page = self.page
        page.route("**" + reverse("totp:external_totp"), lambda route: route.fulfill(json={
            "ok": True, "digits": 8, "period": 120, "code": "01234567",
            "timestamp": 1700000000, "remaining_ms": 119000,
        }))
        url = reverse("totp:external_totp_tool", query={"digits": 8, "period": 120})
        for width in (1440, 320):
            with self.subTest(width=width):
                page.set_viewport_size({"width": width, "height": 800})
                page.goto(url)
                page.get_by_text("本站计算", exact=True).click()
                self.assertEqual(page.text_content("#otp-code"), "•" * 8)
                self.assertTrue(page.is_disabled("#copy-btn"))
                page.fill("#secret-input", "TESTINPUT")
                page.click("#refresh-btn")
                page.wait_for_selector("#copy-btn:enabled")
                self.assertTrue(page.is_visible("#otp-code"))
                self.assertTrue(page.is_visible("#otp-remaining"))
                self.assertEqual(page.text_content("#otp-code"), "01234567")
                self.assertRegex(page.text_content("#otp-remaining"), r"^\d{3}$")
                self.assertTrue(page.locator(".quick-display").evaluate("""display => {
                    const code = display.querySelector('#otp-code').getBoundingClientRect();
                    const timer = display.querySelector('.token-life').getBoundingClientRect();
                    return document.documentElement.scrollWidth <= innerWidth
                        && display.scrollWidth <= display.clientWidth
                        && (code.right <= timer.left || timer.right <= code.left
                            || code.bottom <= timer.top || timer.bottom <= code.top);
                }"""))
                page.click("#copy-btn")
                self.assertEqual(page.evaluate("window.__copiedText"), "01234567")
                page.select_option("#period-input", "90")
                self.assertIn("90 秒", page.inner_text("#generated-at"))
                self.assertTrue(page.is_disabled("#copy-btn"))
                page.click("#totp-form button[type=reset]")
                self.assertEqual(page.text_content("#otp-code"), "•" * 8)
                self.assertIn("120 秒", page.inner_text("#generated-at"))
                self.assertTrue(page.is_disabled("#copy-btn"))

    @override_settings(EXTERNAL_TOOL_ENABLED=True)
    def test_quick_tool_retries_a_transient_auto_refresh_failure_and_cancels_on_edit(self):
        page = self.page
        page.clock.install(time="2026-01-01T00:00:01Z")
        calls = []

        def respond(route):
            calls.append(route.request.method)
            if len(calls) % 2 == 0:
                route.fulfill(status=503, body="")
            else:
                route.fulfill(json={"ok": True, "digits": 6, "period": 30, "timestamp": 1700000000,
                                    "code": "123456", "remaining_ms": 25000})

        page.route("**" + reverse("totp:external_totp"), respond)
        page.goto(reverse("totp:external_totp_tool"))
        page.get_by_text("本站计算", exact=True).click()
        page.fill("#secret-input", "TESTINPUT")
        page.click("#refresh-btn")
        for edit in (False, True):
            page.wait_for_selector("#copy-btn:enabled")
            page.clock.fast_forward(30000)
            page.wait_for_selector('#quickStatus:has-text("等待重试")', timeout=2000)
            self.assertTrue(page.is_disabled("#copy-btn"))
            self.assertEqual(page.text_content("#otp-code"), "••••••")
            if edit:
                page.fill("#secret-input", "CHANGED")
            page.clock.fast_forward(3100)
        self.assertTrue(page.is_disabled("#copy-btn"))
        self.assertEqual(len(calls), 4)

    @override_settings(EXTERNAL_TOOL_ENABLED=True)
    def test_quick_tool_reconnects_only_while_active_and_ignores_old_feedback(self):
        page = self.page
        calls = []

        def respond(route):
            calls.append(route.request.method)
            route.fulfill(json={"ok": True, "digits": 6, "period": 30, "timestamp": 1700000000,
                                "code": "123456", "remaining_ms": 25000})

        page.route("**" + reverse("totp:external_totp"), respond)
        page.goto(reverse("totp:external_totp_tool"))
        page.get_by_text("本站计算", exact=True).click()
        page.fill("#secret-input", "JBSWY3DPEHPK3PXP")
        page.click("#refresh-btn")
        page.wait_for_selector("#copy-btn:enabled")
        self.defer_copy()
        page.click("#copy-btn")
        page.evaluate("window.dispatchEvent(new Event('offline'))")
        self.assertTrue(page.is_disabled("#copy-btn"))
        self.assertEqual(page.text_content("#otp-code"), "••••••")
        page.evaluate("finishCopy()")
        self.assertEqual(page.evaluate("feedback"), [])
        page.evaluate("document.body.hidden = true; window.dispatchEvent(new Event('online'))")
        self.assertEqual(page.get_attribute("#result-card", "aria-busy"), "false")
        page.evaluate("document.body.hidden = false; document.dispatchEvent(new Event('sessionverified'))")
        page.wait_for_selector("#copy-btn:enabled")
        self.assertEqual(calls, ["POST", "POST"])
        page.evaluate("window.dispatchEvent(new Event('offline'))")
        page.click("#totp-form button[type=reset]")
        page.evaluate("window.dispatchEvent(new Event('online'))")
        self.assertEqual(page.get_attribute("#result-card", "aria-busy"), "false")
        self.assertTrue(page.is_disabled("#copy-btn"))
        self.assertEqual(calls, ["POST", "POST"])
