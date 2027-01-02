from django.test import override_settings
from django.urls import reverse

from totp.tests.test_browser_e2e import BrowserLiveServerTestCase


@override_settings(GOOGLE_CLIENT_ID="")
class AccessDialogBrowserTests(BrowserLiveServerTestCase):
    def test_passkey_network_wait_can_time_out_and_retry(self):
        page = self.page
        page.clock.install()
        page.goto(reverse("accounts:login"))
        start = "**" + reverse("accounts:passkey_ceremony", args=["login", "start"])
        pending = []
        page.route(start, lambda route: pending.append(route), times=1)
        button = page.locator("#passkeyLogin")
        with page.expect_request(start):
            button.click()
        self.assertTrue(button.is_disabled())
        self.assertEqual(button.get_attribute("aria-busy"), "true")
        page.clock.fast_forward(16000)
        page.locator("[data-passkey-error]").wait_for(timeout=2000)
        self.assertIn("超时", page.inner_text("[data-passkey-error]"))
        self.assertTrue(button.is_enabled())
        self.assertIsNone(button.get_attribute("aria-busy"))
        # 客户端已超时，显式结束被测试夹具挂起的请求，避免关闭浏览器时残留路由任务。
        pending.pop().abort()
        page.route(start, lambda route: route.abort(), times=1)
        button.click()
        page.locator("[data-passkey-error]").filter(has_text="网络").wait_for(timeout=2000)
        self.assertTrue(button.is_enabled())
        self.assertTrue(page.locator(".auth-submit-btn").is_enabled())

    def test_guest_forms_load_one_background_per_viewport(self):
        page = self.page
        for view, width, theme, asset in (
            ("login", 1440, "dark", "dial-dark-1080.webp"),
            ("signup", 1024, "light", "dial-light-720.webp"),
            ("password_reset", 390, "dark", "dial-dark-360.webp"),
            ("recovery_login", 320, "light", "dial-light-360.webp"),
        ):
            with self.subTest(view=view, width=width):
                page.emulate_media(color_scheme=theme)
                page.set_viewport_size({"width": width, "height": 800})
                page.goto(reverse(f"accounts:{view}"))
                page.locator("#brandDial").evaluate("img => img.decode()")
                self.assertTrue(page.is_visible("#accessTitle"))
                self.assertEqual(page.is_visible(".access-art"), width >= 992)
                self.assertEqual(page.evaluate("""() => performance.getEntriesByType('resource')
                    .filter(entry => entry.name.endsWith('.webp'))
                    .map(entry => entry.name.split('/').pop())"""), [asset])
                self.assertTrue(page.locator(".auth-panel").evaluate(
                    "panel => panel.scrollWidth <= panel.clientWidth && panel.getBoundingClientRect().right <= innerWidth"
                ))

    def test_corrections_keep_relevant_feedback_and_clear_old_messages(self):
        page = self.page
        page.goto(reverse("accounts:signup"))
        page.fill("#signup-username", "test user")
        page.click(".auth-submit-btn")
        self.assertTrue(page.is_visible("#signup-password-feedback"))
        page.fill("#signup-username", "still invalid")
        self.assertTrue(page.is_visible("#signup-username-feedback"))
        page.fill("#signup-username", "testuser")
        self.assertFalse(page.is_visible("#signup-username-feedback"))
        page.fill("#signup-password", "few")
        self.assertFalse(page.is_visible("#signup-password-feedback"))
        self.assertIn("还需", page.inner_text("#password-strength-label"))
        self.assertEqual(page.get_attribute("#signup-password", "aria-describedby"), "passwordHint password-strength-label")
        page.fill("#signup-password", "Start-12more!")
        self.assertIsNone(page.get_attribute("#signup-password", "aria-invalid"))

    def test_password_caps_hint_follows_keyboard_state_and_focus(self):
        page = self.page
        page.set_viewport_size({"width": 320, "height": 700})
        page.goto(reverse("accounts:login"))
        field = page.locator("#loginPassword")
        field.focus()
        field.dispatch_event("keydown", {"key": "A", "modifierCapsLock": True})
        self.assertTrue(page.is_visible("#loginPassword[data-caps-lock]"))
        field.dispatch_event("keyup", {"key": "CapsLock", "modifierCapsLock": False})
        self.assertFalse(page.is_visible("#loginPassword[data-caps-lock]"))
        field.dispatch_event("keydown", {"key": "A", "modifierCapsLock": True})
        page.focus("#loginUsername")
        self.assertFalse(page.is_visible("#loginPassword[data-caps-lock]"))

    def test_signup_invalid_fields_and_generated_password_feedback(self):
        page = self.page
        page.goto(reverse("accounts:signup"))
        page.click(".auth-submit-btn")
        self.assertTrue(page.is_visible("#signup-username:focus"))
        page.fill("#signup-username", "testuser")
        page.fill("#signup-email", "example@")
        page.press("#signup-email", "Enter")
        self.assertTrue(page.is_visible("#signup-email-feedback"))
        self.assertFalse(page.is_visible("#slideCheck"))
        page.fill("#signup-email", "test@example.org")
        self.assertFalse(page.is_visible("#signup-email-feedback"))
        page.click("#password-generate-btn")
        self.assertEqual(page.get_attribute("#signup-password", "type"), "password")
        self.assertTrue(page.is_visible("#signup-password:valid"))
        self.assertIn("保存", page.inner_text("#password-strength-label"))
        page.fill("#signup-password", "test")
        self.assertNotIn("保存", page.inner_text("#password-strength-label"))
        self.assertEqual(page.get_attribute("#signup-password", "aria-describedby"), "passwordHint password-strength-label")

    @override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
    def test_reset_validation_preserves_email_hint_and_uses_current_step(self):
        page = self.page
        page.goto(reverse("accounts:password_reset"))
        active = '.reset-progress [aria-current="step"]'
        self.assertIn("填写邮箱", page.inner_text(active))
        page.fill("#id_email", "not-an-email")
        page.press("#id_email", "Enter")
        self.assertTrue(page.is_visible('#id_email[aria-invalid="true"]:focus'))
        self.assertFalse(page.is_visible("#slideCheck"))
        page.fill("#id_email", "test@example.org")
        self.assertEqual(page.get_attribute("#id_email", "aria-describedby"), "resetEmailHint")
        self.assertFalse(page.is_visible(".invalid-feedback"))
        page.goto(reverse("accounts:password_reset_done"))
        self.assertIn("查收邮件", page.inner_text(active))

    def test_workspace_hint_follows_sign_up_switch(self):
        page = self.page
        for target, label in (("totp:teams", "团队空间"), ("totp:list", "个人空间")):
            with self.subTest(target=target):
                page.goto(reverse("accounts:login", query={"next": reverse(target)}))
                self.assertIn(f"登录后将进入{label}", page.inner_text(".access-header"))
                page.locator(".auth-panel-foot a").click()
                page.wait_for_url(f"**{reverse('accounts:signup')}?**")
                self.assertIn(f"注册后将进入{label}", page.inner_text(".access-header"))

    def test_switching_sign_in_methods_preserves_filtered_destination(self):
        page = self.page
        target = reverse("totp:list", query={"space": "personal", "q": "工作 + 邮箱"})
        page.goto(reverse("accounts:login", query={"next": target}))
        for view in ("signup", "login", "recovery_login", "login"):
            path = reverse(f"accounts:{view}")
            page.locator(f'main a[href^="{path}"]').click()
            page.wait_for_url(f"**{path}?**")
            self.assertEqual(page.input_value('main input[name="next"]'), target)

    @override_settings(EMAIL_HOST="", EMAIL_BACKEND="django.core.mail.backends.smtp.EmailBackend")
    def test_forgot_password_keeps_destination_when_switching_back_or_using_recovery_code(self):
        page = self.page
        target = reverse("totp:list", query={"space": "team:5", "q": "工作 + 邮箱"})
        page.goto(reverse("accounts:login", query={"next": target}))
        for view in ("login", "recovery_login"):
            page.locator(f'main a[href^="{reverse("accounts:password_reset")}"]').click()
            page.locator(f'main a[href^="{reverse("accounts:" + view)}"]').click()
            self.assertEqual(page.input_value('main input[name="next"]'), target)

    def test_recovery_code_is_masked_again_before_verification(self):
        page = self.page
        page.set_viewport_size({"width": 360, "height": 740})
        page.goto(reverse("accounts:recovery_login"))
        page.fill('main input[name="username"]', "demo")
        page.press('main input[name="username"]', "Enter")
        code = page.locator("#recoveryCode")
        toggle = page.locator('[aria-controls="recoveryCode"]')
        self.assertTrue(page.is_visible("#recoveryCode:focus"))
        sample = "01234567-89abcdef-01234567-89abcdef"
        code.fill(sample)
        toggle.click()
        self.assertEqual(code.get_attribute("type"), "text")
        self.assertEqual(toggle.get_attribute("aria-pressed"), "true")
        toggle.press("Space")
        self.assertEqual(code.get_attribute("type"), "password")
        toggle.click()
        self.assertEqual(code.get_attribute("type"), "text")
        code.press("Enter")
        page.wait_for_selector('#slideCheck[data-state="ready"]')
        self.assertEqual(code.get_attribute("type"), "password")
        self.assertEqual(toggle.get_attribute("aria-pressed"), "false")
        page.keyboard.press("Escape")
        page.wait_for_selector("#slideCheck", state="hidden")
        self.assertEqual(code.input_value(), sample)

    @override_settings(EMAIL_HOST="", EMAIL_BACKEND="django.core.mail.backends.smtp.EmailBackend")
    def test_unconfigured_mail_offers_a_way_back_without_a_send_form(self):
        page = self.page
        page.goto(reverse("accounts:password_reset"))
        self.assertFalse(page.is_visible('main input[name="email"]'))
        self.assertFalse(page.is_visible('main button[type="submit"]'))
        page.locator(f'main a[href="{reverse("accounts:login")}"]').click()
        page.wait_for_selector("#loginUsername")

    @override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
    def test_reset_receipt_allows_correcting_email_or_returning_to_login(self):
        page = self.page
        sent = reverse("accounts:password_reset_done")
        page.goto(sent)
        page.locator(f'main a[href="{reverse("accounts:password_reset")}"]').click()
        page.wait_for_selector('main input[name="email"]:enabled')
        page.go_back()
        page.wait_for_url(sent)
        page.locator(f'main a[href="{reverse("accounts:login")}"]').click()
        page.wait_for_selector("#loginPassword")
